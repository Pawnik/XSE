#include "xse/cpu_interpreter.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <iostream>
#include <iomanip>
#include <utility>

namespace xse::cpu {

namespace {

constexpr std::array<int, 16> GUEST_REGISTERS = {
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RBX,
    UC_X86_REG_RSP,
    UC_X86_REG_RBP,
    UC_X86_REG_RSI,
    UC_X86_REG_RDI,
    UC_X86_REG_R8,
    UC_X86_REG_R9,
    UC_X86_REG_R10,
    UC_X86_REG_R11,
    UC_X86_REG_R12,
    UC_X86_REG_R13,
    UC_X86_REG_R14,
    UC_X86_REG_R15
};

struct GuestWriteRecord {
    uint64_t rip = 0;
    uint64_t address = 0;
    int64_t value = 0;
    int size = 0;
};

constexpr size_t GuestWriteCapacity = 8192;
std::array<GuestWriteRecord, GuestWriteCapacity> guestWrites{};
uint64_t guestWriteNext = 0;

}

CPUInterpreter::CPUInterpreter(
    CPUState& state,
    memory::GuestMemory& memory
)
: state_(state),
  memory_(memory) {

    if (uc_open(UC_ARCH_X86, UC_MODE_64, &engine_) != UC_ERR_OK) {
        engine_ = nullptr;
        return;
    }

    if (uc_hook_add(
        engine_,
        &codeHook_,
        UC_HOOK_CODE,
        reinterpret_cast<void*>(CodeHook),
        this,
        1,
        0
    ) != UC_ERR_OK) {
        uc_close(engine_);
        engine_ = nullptr;
        return;
    }

    if (uc_hook_add(
        engine_,
        &memoryWriteHook_,
        UC_HOOK_MEM_WRITE,
        reinterpret_cast<void*>(MemoryWriteHook),
        this,
        1,
        0
    ) != UC_ERR_OK) {
        uc_close(engine_);
        engine_ = nullptr;
        return;
    }

    if (uc_hook_add(
        engine_,
        &memoryInvalidHook_,
        UC_HOOK_MEM_READ_UNMAPPED |
        UC_HOOK_MEM_WRITE_UNMAPPED |
        UC_HOOK_MEM_FETCH_UNMAPPED |
        UC_HOOK_MEM_READ_PROT |
        UC_HOOK_MEM_WRITE_PROT |
        UC_HOOK_MEM_FETCH_PROT,
        reinterpret_cast<void*>(MemoryInvalidHook),
        this,
        1,
        0
    ) != UC_ERR_OK) {
        uc_close(engine_);
        engine_ = nullptr;
        return;
    }

    if (!SaveContext(initialContext_)) {
        initialContext_.reset();
        uc_close(engine_);
        engine_ = nullptr;
    }
}

CPUInterpreter::~CPUInterpreter() {
    initialContext_.reset();
    if (engine_) {
        uc_close(engine_);
        engine_ = nullptr;
    }
}

void CPUInterpreter::ContextDeleter::operator()(uc_context* context) const noexcept {
    uc_context_free(context);
}

bool CPUInterpreter::SaveContext(NativeContext& context) {
    if (!engine_) {
        return false;
    }
    if (!context) {
        uc_context* storage = nullptr;
        if (uc_context_alloc(engine_, &storage) != UC_ERR_OK) {
            return false;
        }
        context.reset(storage);
    }
    return uc_context_save(engine_, context.get()) == UC_ERR_OK;
}

bool CPUInterpreter::RestoreContext(const NativeContext& context) {
    auto* source = context ? context.get() : initialContext_.get();
    return engine_ && source && uc_context_restore(engine_, source) == UC_ERR_OK;
}

bool CPUInterpreter::ReadRegister(int id, std::span<std::byte> output) const {
    size_t size = output.size();
    return engine_ && uc_reg_read2(engine_, id, output.data(), &size) == UC_ERR_OK;
}

bool CPUInterpreter::WriteRegister(int id, std::span<const std::byte> input) {
    size_t size = input.size();
    return engine_ && uc_reg_write2(engine_, id, input.data(), &size) == UC_ERR_OK;
}

void CPUInterpreter::RequestYield() noexcept {
    yieldRequested_ = true;
}

void CPUInterpreter::SetContinueBreakpoints(bool enabled) noexcept {
    continueBreakpoints_ = enabled;
}

uint64_t CPUInterpreter::ContinuedBreakpointCount() const noexcept {
    return continuedBreakpointCount_;
}

uint32_t CPUInterpreter::ConvertPermissions(
    memory::MemoryPermission permissions
) {
    uint32_t result = UC_PROT_NONE;

    if (memory::HasPermission(
        permissions, memory::MemoryPermission::Read)) {
        result |= UC_PROT_READ;
    }

    if (memory::HasPermission(
        permissions, memory::MemoryPermission::Write)) {
        result |= UC_PROT_WRITE;
    }

    if (memory::HasPermission(
        permissions, memory::MemoryPermission::Execute)) {
        result |= UC_PROT_EXEC;
    }

    return result;
}

bool CPUInterpreter::SyncMemoryToEngine() {
    if (!engine_) {
        return false;
    }
    const auto revision = memory_.GetMemoryRevision();
    if (revision == synchronizedMemoryRevision_) {
        return true;
    }

    auto changed = memory_.PagesChangedSince(synchronizedMemoryRevision_);
    if (!changed) {
        changed = memory_.SnapshotPageMetadata();

        std::unordered_set<uint64_t> currentPages;
        currentPages.reserve(changed->size());
        for (const auto& page : *changed) {
            currentPages.insert(page.address);
        }

        for (auto it = mappedPages_.begin(); it != mappedPages_.end();) {
            const uint64_t address = *it;
            if (currentPages.contains(address)) {
                ++it;
                continue;
            }

            if (uc_mem_unmap(engine_, address, memory::GuestMemory::PAGE_SIZE) != UC_ERR_OK) {
                return false;
            }
            pageVersions_.erase(address);
            pagePermissions_.erase(address);
            dirtyPages_.erase(address);
            it = mappedPages_.erase(it);
        }
    }
    const auto& pages = *changed;

    std::array<std::byte, memory::GuestMemory::PAGE_SIZE> buffer{};

    for (size_t index = 0; index < pages.size(); ++index) {
        const auto& page = pages[index];
        const uint64_t address = page.address;
        const auto versionIt = pageVersions_.find(address);
        const bool alreadyMapped = versionIt != pageVersions_.end();

        if (!alreadyMapped) {
            size_t end = index + 1;
            while (end < pages.size() && pages[end].permissions == page.permissions &&
                   pages[end].address - pages[end - 1].address == buffer.size() &&
                   !pageVersions_.contains(pages[end].address)) {
                ++end;
            }
            const size_t size = (end - index) * buffer.size();
            if (uc_mem_map(engine_, address, size, UC_PROT_ALL) != UC_ERR_OK) {
                return false;
            }
            for (size_t next = index; next < end; ++next) {
                const uint64_t nextAddress = pages[next].address;
                if (!memory_.ReadPage(nextAddress, buffer) ||
                    uc_mem_write(engine_, nextAddress, buffer.data(), buffer.size()) != UC_ERR_OK) {
                    uc_mem_unmap(engine_, address, size);
                    return false;
                }
            }
            if (uc_mem_protect(engine_, address, size,
                               ConvertPermissions(page.permissions)) != UC_ERR_OK) {
                uc_mem_unmap(engine_, address, size);
                return false;
            }
            for (size_t next = index; next < end; ++next) {
                const auto& mapped = pages[next];
                mappedPages_.push_back(mapped.address);
                pageVersions_.emplace(mapped.address, mapped.version);
                pagePermissions_[mapped.address] = mapped.permissions;
                
            }
            index = end - 1;
            continue;
        }

        const auto permissionIt = pagePermissions_.find(address);
        if (versionIt->second != page.version) {
            if (!memory_.ReadPage(address, buffer)) {
                return false;
            }

            if (uc_mem_write(
                engine_,
                address,
                buffer.data(),
                buffer.size()
            ) != UC_ERR_OK) {
                return false;
            }

            const bool wasExecutable = permissionIt != pagePermissions_.end() &&
                memory::HasPermission(permissionIt->second, memory::MemoryPermission::Execute);
            const bool isExecutable =
                memory::HasPermission(page.permissions, memory::MemoryPermission::Execute);
            if ((wasExecutable || isExecutable) &&
                uc_ctl_remove_cache(engine_, address, address + buffer.size()) != UC_ERR_OK) {
                return false;
            }

            versionIt->second = page.version;
            dirtyPages_.erase(address);
        }

        if (permissionIt == pagePermissions_.end() ||
            permissionIt->second != page.permissions) {

            if (uc_mem_protect(
                engine_,
                address,
                memory::GuestMemory::PAGE_SIZE,
                ConvertPermissions(page.permissions)
            ) != UC_ERR_OK) {
                return false;
            }

            pagePermissions_[address] = page.permissions;
        }
    }

    synchronizedMemoryRevision_ = revision;
    return true;
}

bool CPUInterpreter::SyncMemoryFromEngine() {
    if (!engine_) {
        return false;
    }

    if (dirtyPages_.empty()) {
        return true;
    }

    const bool memoryWasSynchronized = synchronizedMemoryRevision_ == memory_.GetMemoryRevision();
    std::array<std::byte, memory::GuestMemory::PAGE_SIZE> buffer{};

    for (const uint64_t address : dirtyPages_) {
        if (!pageVersions_.contains(address)) {
            continue;
        }

        if (uc_mem_read(
            engine_,
            address,
            buffer.data(),
            buffer.size()
        ) != UC_ERR_OK) {
            return false;
        }

        if (!memory_.CommitPage(address, buffer)) {
            return false;
        }

        const uint64_t newVersion = memory_.GetPageVersion(address);

        if (newVersion == 0) {
            return false;
        }

        pageVersions_[address] = newVersion;
    }

    dirtyPages_.clear();
    if (memoryWasSynchronized) {
        synchronizedMemoryRevision_ = memory_.GetMemoryRevision();
    }
    return true;
}

bool CPUInterpreter::SyncStateToEngine() {
    for (size_t i = 0; i < GUEST_REGISTERS.size(); ++i) {
        uint64_t value = state_.ReadRegister(
            static_cast<GPR>(i),
            RegisterWidth::Qword
        );

        if (uc_reg_write(engine_, GUEST_REGISTERS[i], &value) != UC_ERR_OK) {
            return false;
        }
    }

        for (uint32_t i = 0; i < 16; ++i) {
        std::array<std::byte, 32> value{};
        if (!state_.ReadVectorRegister(i, value)) return false;
        size_t size = value.size();
        if (uc_reg_write2(engine_, UC_X86_REG_YMM0 + i, value.data(), &size) != UC_ERR_OK) return false;
    }
uint64_t rip = state_.GetRIP();

    if (uc_reg_write(engine_, UC_X86_REG_RIP, &rip) != UC_ERR_OK) {
        return false;
    }

    uint32_t flags = static_cast<uint32_t>(state_.GetRFLAGS());

    return uc_reg_write(engine_, UC_X86_REG_EFLAGS, &flags) == UC_ERR_OK;
}

bool CPUInterpreter::SyncStateFromEngine() {
    for (size_t i = 0; i < GUEST_REGISTERS.size(); ++i) {
        uint64_t value = 0;

        if (uc_reg_read(engine_, GUEST_REGISTERS[i], &value) != UC_ERR_OK) {
            return false;
        }

        state_.WriteRegister(
            static_cast<GPR>(i),
            RegisterWidth::Qword,
            value
        );
    }

        for (uint32_t i = 0; i < 16; ++i) {
        std::array<std::byte, 32> value{};
        size_t size = value.size();
        if (uc_reg_read2(engine_, UC_X86_REG_YMM0 + i, value.data(), &size) != UC_ERR_OK) return false;
        if (!state_.WriteVectorRegister(i, value)) return false;
    }
uint64_t rip = 0;

    if (uc_reg_read(engine_, UC_X86_REG_RIP, &rip) != UC_ERR_OK) {
        return false;
    }

    state_.SetRIP(rip);

    uint32_t flags = 0;

    if (uc_reg_read(engine_, UC_X86_REG_EFLAGS, &flags) != UC_ERR_OK) {
        return false;
    }

    state_.SetRFLAGS(flags);
    return true;
}

void CPUInterpreter::CodeHook(
    uc_engine* engine,
    uint64_t address,
    uint32_t size,
    void* userData
) {
    auto* self = static_cast<CPUInterpreter*>(userData);
    ++self->instructionsExecuted_;

    // Focused forensic trace of the corrupted intrusive-list node.
    if (address == 0x144dac76f ||
        address == 0x144dac77b ||
        address == 0x144dac783) {
        static uint32_t forensicHits = 0;
        if (forensicHits++ < 24) {
            uint64_t rdi = 0, r14 = 0, r15 = 0, rcx = 0;
            uc_reg_read(engine, UC_X86_REG_RDI, &rdi);
            uc_reg_read(engine, UC_X86_REG_R14, &r14);
            uc_reg_read(engine, UC_X86_REG_R15, &r15);
            uc_reg_read(engine, UC_X86_REG_RCX, &rcx);

            std::cerr << "\n=== LIST NODE TRACE ===\n"
                      << "RIP=0x" << std::hex << address
                      << " RDI=0x" << rdi
                      << " R14=0x" << r14
                      << " R15=0x" << r15
                      << " RCX=0x" << rcx << '\n';

            if (r14 != 0 && r14 <= UINT64_MAX - 0x18) {
                uint64_t node[3]{};
                if (uc_mem_read(engine, r14, node, sizeof(node)) == UC_ERR_OK) {
                    std::cerr << "NODE[0]=0x" << node[0]
                              << " NODE[8]=0x" << node[1]
                              << " NODE[10]=0x" << node[2] << '\n';
                } else {
                    std::cerr << "NODE READ FAILED\n";
                }
            }

            if (rdi != 0 && rdi <= UINT64_MAX - 0x88) {
                uint64_t fields[4]{};
                if (uc_mem_read(engine, rdi + 0x68,
                                fields, sizeof(fields)) == UC_ERR_OK) {
                    std::cerr << "OBJECT[68]=0x" << fields[0]
                              << " OBJECT[70]=0x" << fields[1]
                              << " OBJECT[78]=0x" << fields[2]
                              << " OBJECT[80]=0x" << fields[3] << '\n';
                }
            }
            std::cerr << "=== END LIST NODE TRACE ===\n";
        }
    }

    if (!self->dirtyPages_.empty() && !self->SyncMemoryFromEngine()) {
        self->hookStopReason_ = StepResult::MemoryFault;
        self->stopAddress_ = address;
        self->stopSize_ = size;
        uc_emu_stop(engine);
        return;
    }

    const auto handler = self->importHandlers_.find(address);

    if (handler != self->importHandlers_.end()) {
        // Сначала переносим актуальное состояние Unicorn в гостевую память.
        // Иначе последующая синхронизация затрёт изменения, сделанные API.
        if (!self->SyncStateFromEngine() ||
            !self->SyncMemoryFromEngine()) {
            self->hookStopReason_ = StepResult::MemoryFault;
            self->stopAddress_ = address;
            self->stopSize_ = size;
            uc_emu_stop(engine);
            return;
        }

        bool handled = false;

        try {
            handled = handler->second(self->state_, self->memory_);
        } catch (...) {
            handled = false;
        }

        if (!handled) {
            self->hookStopReason_ = StepResult::UnsupportedImport;
            self->stopAddress_ = address;
            self->stopSize_ = size;
            uc_emu_stop(engine);
            return;
        }

        // Возвращаем изменения API в Unicorn до продолжения выполнения.
        if (!self->SyncMemoryToEngine() ||
            !self->SyncStateToEngine()) {
            self->hookStopReason_ = StepResult::MemoryFault;
            self->stopAddress_ = address;
            self->stopSize_ = size;
            uc_emu_stop(engine);
            return;
        }

        self->instructionHandled_ = true;
        uc_emu_stop(engine);
        return;
    }

    if (self->importStubs_.contains(address)) {
        self->hookStopReason_ = StepResult::UnsupportedImport;
        self->stopAddress_ = address;
        self->stopSize_ = size;
        uc_emu_stop(engine);
        return;
    }

    uint8_t opcode = 0;

    if (uc_mem_read(engine, address, &opcode, sizeof(opcode)) != UC_ERR_OK) {
        return;
    }

    // Keep a bounded instruction history for real guest breakpoints.
    // Import trampolines are dispatched above and never enter this trace.
    uint64_t traceRsp = 0;
    uc_reg_read(engine, UC_X86_REG_RSP, &traceRsp);
    self->trace_[self->traceNext_] = CPUInterpreter::TraceEntry{
        address, traceRsp, size, opcode
    };
    self->traceNext_ = (self->traceNext_ + 1) % CPUInterpreter::TraceCapacity;
    self->traceCount_ = std::min(self->traceCount_ + 1, CPUInterpreter::TraceCapacity);

    if (opcode == 0xC4 || opcode == 0xC5) {
        const auto result = self->ExecuteVectorInstruction(address);
        if (result == StepResult::Executed) {
            self->instructionHandled_ = true;
            uc_emu_stop(engine);
        } else if (result == StepResult::MemoryFault) {
            self->hookStopReason_ = result;
            self->stopAddress_ = address;
            self->stopSize_ = size;
            uc_emu_stop(engine);
        }
    } else if (opcode == 0xF4) {
        self->hookStopReason_ = StepResult::Halted;
        self->stopAddress_ = address;
        self->stopSize_ = size;
        uc_emu_stop(engine);
    } else if (opcode == 0xCC) {
        if (self->continueBreakpoints_ &&
            self->continuedBreakpointCount_ < MaximumContinuedBreakpoints) {
            ++self->continuedBreakpointCount_;
            const uint64_t resumeAddress = address + size;
            if (uc_reg_write(engine, UC_X86_REG_RIP, &resumeAddress) != UC_ERR_OK) {
                self->hookStopReason_ = StepResult::MemoryFault;
                self->stopAddress_ = address;
                self->stopSize_ = size;
            } else {
                self->instructionHandled_ = true;
            }
            uc_emu_stop(engine);
            return;
        }
        std::cerr << "\n=== GUEST BREAKPOINT INSTRUCTION TRACE ===\n"
                  << "Breakpoint: 0x" << std::hex << address
                  << "  instruction size: 0x" << size << '\n';
        const size_t first =
            (self->traceNext_ + CPUInterpreter::TraceCapacity - self->traceCount_) %
            CPUInterpreter::TraceCapacity;
        for (size_t i = 0; i < self->traceCount_; ++i) {
            const auto& entry = self->trace_[
                (first + i) % CPUInterpreter::TraceCapacity
            ];
            std::cerr << (i + 1) << ": 0x" << std::hex << entry.address
                      << "  +" << std::dec << entry.size
                      << "  op=0x" << std::hex << static_cast<unsigned>(entry.opcode)
                      << "  rsp=0x" << entry.rsp << '\n';
        }
        std::cerr << "=== END BREAKPOINT TRACE ===\n" << std::flush;
        self->hookStopReason_ = StepResult::Breakpoint;
        self->stopAddress_ = address;
        self->stopSize_ = size;
        uc_emu_stop(engine);
    }
}


void CPUInterpreter::MemoryWriteHook(
    uc_engine* engine,
    uc_mem_type,
    uint64_t address,
    int size,
    int64_t value,
    void* userData
) {
    if (size <= 0 || !userData) {
        return;
    }

    auto* self = static_cast<CPUInterpreter*>(userData);
    uint64_t writeRip = 0;
    uc_reg_read(engine, UC_X86_REG_RIP, &writeRip);
    guestWrites[guestWriteNext % GuestWriteCapacity] =
        GuestWriteRecord{writeRip, address, value, size};
    ++guestWriteNext;
    constexpr uint64_t pageSize = memory::GuestMemory::PAGE_SIZE;

    if (address > UINT64_MAX - static_cast<uint64_t>(size - 1)) {
        return;
    }

    const uint64_t firstPage = address & ~(pageSize - 1);
    const uint64_t lastAddress =
        address + static_cast<uint64_t>(size - 1);
    const uint64_t lastPage = lastAddress & ~(pageSize - 1);

    try {
        for (uint64_t page = firstPage;; page += pageSize) {
            self->dirtyPages_.insert(page);

            if (page == lastPage ||
                page > UINT64_MAX - pageSize) {
                break;
            }
        }
    } catch (...) {
        self->hookStopReason_ = StepResult::MemoryFault;
        uc_emu_stop(self->engine_);
    }
}bool CPUInterpreter::MemoryInvalidHook(
    uc_engine*,
    uc_mem_type type,
    uint64_t address,
    int size,
    int64_t,
    void* userData
) {
    if (!userData || size <= 0) {
        return false;
    }

    auto* self = static_cast<CPUInterpreter*>(userData);
    self->memoryFaultAddress_ = address;
    self->memoryFaultSize_ = size;
    self->memoryFaultType_ = type;
    self->memoryFaultValid_ = true;

    const bool unmapped =
        type == UC_MEM_READ_UNMAPPED ||
        type == UC_MEM_WRITE_UNMAPPED ||
        type == UC_MEM_FETCH_UNMAPPED;

    if (!unmapped) {
        return false;
    }

    constexpr uint64_t pageSize = memory::GuestMemory::PAGE_SIZE;
    const uint64_t accessSize = static_cast<uint64_t>(size);

    if (accessSize - 1 > UINT64_MAX - address) {
        return false;
    }

    const uint64_t lastAddress = address + accessSize - 1;
    const uint64_t firstPage = address & ~(pageSize - 1);
    const uint64_t lastPage = lastAddress & ~(pageSize - 1);

    for (uint64_t page = firstPage;; page += pageSize) {
        if (!self->memory_.CommitDemandPage(page)) {
            return false;
        }
        if (page == lastPage) {
            break;
        }
        if (page > UINT64_MAX - pageSize) {
            return false;
        }
    }

    return self->SyncMemoryToEngine();
}
StepResult CPUInterpreter::ConvertError(uc_err error) {
    switch (error) {
    case UC_ERR_OK:
        return StepResult::Executed;

    case UC_ERR_INSN_INVALID:
        return StepResult::InvalidOpcode;

    case UC_ERR_READ_UNMAPPED:
    case UC_ERR_WRITE_UNMAPPED:
    case UC_ERR_FETCH_UNMAPPED:
    case UC_ERR_READ_PROT:
    case UC_ERR_WRITE_PROT:
    case UC_ERR_FETCH_PROT:
    case UC_ERR_READ_UNALIGNED:
    case UC_ERR_WRITE_UNALIGNED:
    case UC_ERR_FETCH_UNALIGNED:
        return StepResult::MemoryFault;

    default:
        return StepResult::MemoryFault;
    }
}

void CPUInterpreter::RegisterImportApi(
    std::string name,
    kernel::ImportDispatcher::Handler handler
) {
    importDispatcher_.Register(std::move(name), std::move(handler));
}

bool CPUInterpreter::UnregisterImportApi(std::string_view name) {
    return importDispatcher_.Unregister(name);
}

bool CPUInterpreter::HasImportApi(std::string_view name) const {
    return importDispatcher_.Contains(name);
}

bool CPUInterpreter::RegisterNamedImport(
    uint64_t address,
    std::string name
) {
    if (name.empty() || !importDispatcher_.Contains(name)) {
        return false;
    }

    RegisterImportHandler(
        address,
        [this, name = std::move(name)](
            CPUState& state,
            memory::GuestMemory& guestMemory
        ) -> bool {
            return importDispatcher_.Dispatch(name, state, guestMemory);
        }
    );

    return true;
}
void CPUInterpreter::RegisterImportStub(uint64_t address) {
    importStubs_.insert(address);
}

void CPUInterpreter::RegisterImportHandler(
    uint64_t address,
    ImportHandler handler
) {
    if (address == 0 || !handler) {
        return;
    }

    importStubs_.erase(address);
    importHandlers_.insert_or_assign(address, std::move(handler));
}

void CPUInterpreter::UnregisterImportHandler(uint64_t address) {
    importHandlers_.erase(address);
    importStubs_.erase(address);
}

StepResult CPUInterpreter::Step() {
    const RunResult result = Run(1);

    if (result.reason == StepResult::InstructionLimit &&
        result.instructionsExecuted == 1) {
        return StepResult::Executed;
    }

    return result.reason;
}

RunResult CPUInterpreter::Run(uint64_t maximumInstructions) {
    RunResult result{};

    if (!engine_ || maximumInstructions == 0) {
        result.reason = StepResult::InstructionLimit;
        return result;
    }

    if (!SyncMemoryToEngine() || !SyncStateToEngine()) {
        result.reason = StepResult::MemoryFault;
        return result;
    }

    instructionsExecuted_ = 0;
    stopAddress_ = 0;
    stopSize_ = 0;
    memoryFaultAddress_ = 0;
    memoryFaultSize_ = 0;
    memoryFaultType_ = UC_MEM_READ;
    memoryFaultValid_ = false;
    hookStopReason_ = StepResult::Executed;
    instructionHandled_ = false;
    yieldRequested_ = false;
    continuedBreakpointCount_ = 0;

    while (instructionsExecuted_ < maximumInstructions) {
        const uint64_t remaining =
            maximumInstructions - instructionsExecuted_;

        const size_t count = static_cast<size_t>(
            std::min<uint64_t>(
                remaining,
                static_cast<uint64_t>(
                    std::numeric_limits<size_t>::max()
                )
            )
        );

        const uc_err executionResult = uc_emu_start(
            engine_,
            state_.GetRIP(),
            UINT64_MAX,
            0,
            count
        );

        if (!SyncStateFromEngine() || !SyncMemoryFromEngine()) {
            result.reason = StepResult::MemoryFault;
            result.instructionsExecuted = instructionsExecuted_;
            return result;
        }

        if (hookStopReason_ == StepResult::Halted ||
            hookStopReason_ == StepResult::Breakpoint) {
            state_.SetRIP(stopAddress_ + stopSize_);
            result.reason = hookStopReason_;
            result.instructionsExecuted = instructionsExecuted_;
            return result;
        }

        if (hookStopReason_ == StepResult::UnsupportedImport) {
            state_.SetRIP(stopAddress_);
            result.reason = StepResult::UnsupportedImport;
            result.instructionsExecuted = instructionsExecuted_;
            return result;
        }

        if (hookStopReason_ == StepResult::MemoryFault) {
            result.reason = StepResult::MemoryFault;
            result.instructionsExecuted = instructionsExecuted_;
            return result;
        }

        if (executionResult != UC_ERR_OK) {
            std::cerr << "\n=== UNICORN EXECUTION FAULT ===\n"
                      << "Error: " << uc_strerror(executionResult) << '\n';

            uint64_t faultRip = 0;
            if (uc_reg_read(engine_, UC_X86_REG_RIP, &faultRip) == UC_ERR_OK) {
                std::cerr << "RIP: 0x" << std::hex << faultRip << '\n';
            }

            if (memoryFaultValid_) {
                const char* access = "UNKNOWN";
                switch (memoryFaultType_) {
                case UC_MEM_READ_UNMAPPED:
                case UC_MEM_READ_PROT: access = "READ"; break;
                case UC_MEM_WRITE_UNMAPPED:
                case UC_MEM_WRITE_PROT: access = "WRITE"; break;
                case UC_MEM_FETCH_UNMAPPED:
                case UC_MEM_FETCH_PROT: access = "FETCH"; break;
                default: break;
                }

                std::cerr << "Access: " << access
                          << "\nAddress: 0x" << std::hex << memoryFaultAddress_
                          << "\nSize: " << std::dec << memoryFaultSize_ << '\n';
            } else {
                std::cerr << "No memory hook details were captured.\n";
            }

            std::cerr << "\n=== LAST GUEST INSTRUCTIONS ===\n";
            {
                const size_t first =
                    (traceNext_ + TraceCapacity - traceCount_) % TraceCapacity;

                for (size_t i = 0; i < traceCount_; ++i) {
                    const auto& entry =
                        trace_[(first + i) % TraceCapacity];

                    std::cerr << std::dec << i
                              << ": RIP=0x" << std::hex << entry.address
                              << " SIZE=" << std::dec << entry.size
                              << " OPCODE=0x" << std::hex
                              << static_cast<unsigned>(entry.opcode)
                              << " RSP=0x" << entry.rsp << '\n';
                }
            }
            std::cerr << "=== END LAST GUEST INSTRUCTIONS ===\n";

            uint64_t faultRdi = 0;
            if (uc_reg_read(engine_, UC_X86_REG_RDI, &faultRdi) == UC_ERR_OK &&
                faultRdi <= UINT64_MAX - 0x88) {
                const uint64_t watched = faultRdi + 0x70;
                const uint64_t available =
                    std::min<uint64_t>(guestWriteNext, GuestWriteCapacity);
                const uint64_t first = guestWriteNext - available;
                bool found = false;

                std::cerr << "\n=== OBJECT FIELD WRITE HISTORY ===\n"
                          << "Object=0x" << std::hex << faultRdi
                          << " Field=0x" << watched << '\n';

                for (uint64_t i = first; i < guestWriteNext; ++i) {
                    const auto& w = guestWrites[i % GuestWriteCapacity];
                    if (w.size <= 0 ||
                        w.address > UINT64_MAX - static_cast<uint64_t>(w.size)) {
                        continue;
                    }
                    const uint64_t end = w.address + static_cast<uint64_t>(w.size);
                    if (w.address < watched + 8 && end > watched) {
                        found = true;
                        std::cerr << "RIP=0x" << std::hex << w.rip
                                  << " ADDR=0x" << w.address
                                  << " SIZE=" << std::dec << w.size
                                  << " VALUE=0x" << std::hex
                                  << static_cast<uint64_t>(w.value) << '\n';
                    }
                }

                if (!found) {
                    std::cerr << "No writes to watched field in history.\n";
                }

                std::array<uint64_t, 4> fields{};
                if (uc_mem_read(engine_, faultRdi + 0x68,
                                fields.data(), sizeof(fields)) == UC_ERR_OK) {
                    std::cerr << "Object +68=0x" << std::hex << fields[0]
                              << " +70=0x" << fields[1]
                              << " +78=0x" << fields[2]
                              << " +80=0x" << fields[3] << '\n';
                }
                std::cerr << "=== END OBJECT FIELD WRITE HISTORY ===\n";
            }
            std::cerr << "=== END UNICORN FAULT ===\n" << std::flush;
            result.reason = ConvertError(executionResult);
            result.instructionsExecuted = instructionsExecuted_;
            return result;
        }

        if (instructionHandled_) {
            if (yieldRequested_) {
                return {StepResult::Yielded, instructionsExecuted_};
            }
            instructionHandled_ = false;
            continue;
        }

        result.reason = StepResult::InstructionLimit;
        result.instructionsExecuted = instructionsExecuted_;
        return result;
    }

    result.reason = StepResult::InstructionLimit;
    result.instructionsExecuted = instructionsExecuted_;
    return result;
}

}


