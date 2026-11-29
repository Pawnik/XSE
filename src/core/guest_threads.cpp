#include "xse/guest_threads.hpp"

#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#include <algorithm>
#include <cerrno>
#include <new>
#include <span>
#include <thread>
#include <utility>

namespace xse::kernel {
namespace {

using memory::GuestMemory;
using memory::MemoryPermission;

constexpr uint32_t CreateSuspended = 0x00000004;
constexpr uint32_t StackSizeIsReservation = 0x00010000;
constexpr uint64_t DefaultStackReserve = 1024 * 1024;
constexpr uint64_t MaximumStackReserve = 64 * DefaultStackReserve;
constexpr uint64_t InitializerReturnOffset = 16;
constexpr uint64_t CallbackReturnOffset = 32;
constexpr auto CallbackReturnImport = "XSE.InternalCallbackReturn";
constexpr GuestHandle CurrentThreadHandle = UINT64_MAX - 1;
constexpr uint32_t Infinite = UINT32_MAX;
constexpr uint32_t WaitFailed = UINT32_MAX;
constexpr uint32_t StillActive = 259;
constexpr uint32_t ErrorAccessDenied = 5;
constexpr uint32_t ErrorInvalidHandle = 6;
constexpr uint32_t ErrorNotEnoughMemory = 8;
constexpr uint32_t ErrorNotSupported = 50;
constexpr uint32_t ErrorInvalidParameter = 87;
constexpr uint32_t ErrorNoAccess = 998;
constexpr uint32_t ThreadSuspendResume = 0x0002;
constexpr uint32_t ThreadSetInformation = 0x0020;
constexpr uint32_t ThreadQueryInformation = 0x0040;
constexpr uint32_t ThreadSetLimitedInformation = 0x0400;
constexpr uint32_t ThreadQueryLimitedInformation = 0x0800;
constexpr uint32_t Synchronize = 0x00100000;
constexpr uint32_t ThreadAllAccess = 0x001FFFFF;
constexpr uint32_t MaximumAllowed = 0x02000000;
constexpr uint32_t ThreadPriorityError = INT32_MAX;

struct SecurityAttributes {
    uint32_t length;
    uint32_t padding;
    uint64_t descriptor;
    uint32_t inheritHandle;
    uint32_t tailPadding;
};

uint64_t AlignUp(uint64_t value, uint64_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

} // namespace

GuestThreadRuntime::GuestThreadRuntime(
    Emulator& emulator, cpu::CPUInterpreter& interpreter, KernelServices& services
)
    : emulator_(emulator),
      interpreter_(interpreter),
      services_(services),
      threads_(services.Threads()),
      objects_(services.Objects()),
      environment_(emulator) {
    ConfigureStack(0, 0);
    RegisterImports();
    RegisterSynchronizationImports();
    RegisterFlsImports();
}

void GuestThreadRuntime::ConfigureImage(uint64_t base) noexcept {
    environment_.SetExecutableBase(base);
}

void GuestThreadRuntime::SetExecutablePath(const std::filesystem::path& path) {
    environment_.SetExecutablePath(path);
}

void GuestThreadRuntime::ConfigureStack(uint64_t reserve, uint64_t commit) {
    stackReserve_ = reserve == 0 ? DefaultStackReserve : reserve;
    stackCommit_ = commit == 0 ? GuestMemory::PAGE_SIZE : commit;
}

void GuestThreadRuntime::RequestProcessExit(uint32_t exitCode) {
    processExitCode_ = exitCode;
    interpreter_.RequestYield();
}

void GuestThreadRuntime::RegisterImports() {
    emulator_.RegisterImportApi(CallbackReturnImport, [this](GuestCallContext& call) {
        return CompleteCallback(call);
    });
    auto& modules = emulator_.GetModuleManager();
    modules.RegisterSystemImport("ucrtbase.dll", "_beginthreadex", [this](GuestCallContext& call) {
        return CreateThread(call, true);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_endthreadex", [this](GuestCallContext& call) {
        return ExitThread(call);
    });
    modules.RegisterApiSet("api-ms-win-core-handle-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-synch-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-synch-l1-2-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-synch-l1-2-1", "kernelbase.dll");

    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(library, "CreateThread", [this](GuestCallContext& call) {
            return CreateThread(call);
        });
        modules.RegisterSystemImport(library, "ExitThread", [this](GuestCallContext& call) {
            return ExitThread(call);
        });
        modules.RegisterSystemImport(library, "GetCurrentThread", [](GuestCallContext& call) {
            return call.Return(CurrentThreadHandle);
        });
        modules.RegisterSystemImport(library, "GetCurrentThreadId", [this](GuestCallContext& call) {
            return call.Return(threads_.CurrentThread());
        });
        modules.RegisterSystemImport(library, "GetExitCodeThread", [this](GuestCallContext& call) {
            return GetExitCodeThread(call);
        });
        modules.RegisterSystemImport(library, "OpenThread", [this](GuestCallContext& call) {
            return OpenThread(call);
        });
        modules.RegisterSystemImport(library, "GetThreadPriority", [this](GuestCallContext& call) {
            return ThreadPriority(call, false);
        });
        modules.RegisterSystemImport(library, "SetThreadPriority", [this](GuestCallContext& call) {
            return ThreadPriority(call, true);
        });
        modules.RegisterSystemImport(library, "SuspendThread", [this](GuestCallContext& call) {
            return AdjustSuspendCount(call, true);
        });
        modules.RegisterSystemImport(library, "ResumeThread", [this](GuestCallContext& call) {
            return AdjustSuspendCount(call, false);
        });
        modules.RegisterSystemImport(library, "WaitForSingleObject", [this](GuestCallContext& call) {
            return WaitForSingleObject(call);
        });
        modules.RegisterSystemImport(library, "WaitForSingleObjectEx", [this](GuestCallContext& call) {
            if (static_cast<uint32_t>(call.Argument(2)) != 0) {
                return Fail(call, ErrorNotSupported, WaitFailed);
            }
            return WaitForSingleObject(call);
        });
        modules.RegisterSystemImport(library, "Sleep", [this](GuestCallContext& call) {
            const auto timeout = static_cast<uint32_t>(call.Argument(0));
            if (timeout == 0) {
                interpreter_.RequestYield();
                return call.Return(0);
            }
            return Wait(call, {}, timeout, [](NTSTATUS) { return 0; });
        });
        modules.RegisterSystemImport(library, "CloseHandle", [this](GuestCallContext& call) {
            if (!objects_.Close(call.Argument(0))) {
                return Fail(call, ErrorInvalidHandle);
            }
            return call.Return(1);
        });
    }
}

bool GuestThreadRuntime::Fail(GuestCallContext& call, uint32_t error, uint32_t result) {
    threads_.SetCurrentLastError(error);
    return call.Return(result);
}

bool GuestThreadRuntime::PrepareReturnTrap() {
    if (returnTrap_ != 0) {
        return true;
    }

    auto& memory = emulator_.GetMemory();
    const auto trap = memory.Allocate(
        GuestMemory::PAGE_SIZE, GuestMemory::PAGE_SIZE,
        GuestMemory::USER_ADDRESS_MIN, GuestMemory::USER_ADDRESS_MAX, true
    );
    if (!trap) {
        return false;
    }

    const std::byte halt{0xF4};
    const std::byte breakpoint{0xCC};
    if (!memory.Commit(*trap, GuestMemory::PAGE_SIZE, MemoryPermission::Read | MemoryPermission::Write) ||
        !memory.Write(*trap, std::span(&halt, 1)) ||
        !memory.Write(*trap + InitializerReturnOffset, std::span(&halt, 1)) ||
        !memory.Write(*trap + CallbackReturnOffset, std::span(&breakpoint, 1)) ||
        !memory.Protect(*trap, GuestMemory::PAGE_SIZE, MemoryPermission::Read | MemoryPermission::Execute) ||
        !emulator_.RegisterNamedImport(*trap + CallbackReturnOffset, CallbackReturnImport)) {
        memory.Release(*trap);
        return false;
    }

    returnTrap_ = *trap;
    return true;
}

bool GuestThreadRuntime::InvokeGuest(
    GuestCallContext& call, uint64_t target, const std::array<uint64_t, 4>& arguments,
    std::function<bool(GuestCallContext&, uint64_t)> continuation, std::span<const uint64_t> stackArguments
) {
    const auto thread = executions_.find(threads_.CurrentThread());
    const auto stack = call.cpu.ReadRegister(cpu::GPR::RSP, cpu::RegisterWidth::Qword);
    const auto alignedStack = stack & ~uint64_t(15);
    if (thread == executions_.end() || stack < 0x38 || !continuation ||
        stackArguments.size_bytes() > alignedStack - 0x30 ||
        !call.memory.IsMapped(target, 1, MemoryPermission::Execute) || !PrepareReturnTrap()) {
        return false;
    }

    Execution::Callback callback;
    callback.caller = call.cpu;
    callback.resume = std::move(continuation);
    if (!interpreter_.SaveContext(callback.registers)) {
        return false;
    }

    const auto stackBytes = (stackArguments.size_bytes() + 15) & ~uint64_t(15);
    const auto childStack = alignedStack - 0x28 - stackBytes;
    const auto childReturn = returnTrap_ + CallbackReturnOffset;
    if (!call.memory.Write(childStack, std::as_bytes(std::span(&childReturn, 1))) ||
        (!stackArguments.empty() && !call.memory.Write(childStack + 0x28, std::as_bytes(stackArguments)))) {
        return false;
    }
    thread->second.callbacks.push_back(std::move(callback));
    constexpr std::array argumentRegisters{cpu::GPR::RCX, cpu::GPR::RDX, cpu::GPR::R8, cpu::GPR::R9};
    for (size_t index = 0; index < argumentRegisters.size(); ++index) {
        call.cpu.WriteRegister(argumentRegisters[index], cpu::RegisterWidth::Qword, arguments[index]);
    }
    call.cpu.WriteRegister(cpu::GPR::RSP, cpu::RegisterWidth::Qword, childStack);
    call.cpu.SetRIP(target);
    return true;
}

bool GuestThreadRuntime::CompleteCallback(GuestCallContext& call) {
    const auto thread = executions_.find(threads_.CurrentThread());
    if (thread == executions_.end() || thread->second.callbacks.empty()) {
        return false;
    }

    auto callback = std::move(thread->second.callbacks.back());
    thread->second.callbacks.pop_back();
    const auto result = call.cpu.ReadRegister(cpu::GPR::RAX, cpu::RegisterWidth::Qword);
    if (!interpreter_.RestoreContext(callback.registers)) {
        return false;
    }
    call.cpu = callback.caller;
    return callback.resume(call, result);
}

void GuestThreadRuntime::DiscardCallbacks(uint64_t stackPointer) {
    const auto thread = executions_.find(threads_.CurrentThread());
    if (thread == executions_.end()) {
        return;
    }
    auto& callbacks = thread->second.callbacks;
    while (!callbacks.empty() && callbacks.back().caller.ReadRegister(
        cpu::GPR::RSP, cpu::RegisterWidth::Qword) < stackPointer) {
        callbacks.pop_back();
    }
}

bool GuestThreadRuntime::CreateThread(GuestCallContext& call, bool fromCrt) {
    const auto fail = [&](uint32_t error) {
        if (fromCrt) {
            emulator_.SetCrtErrno(error == ErrorNotEnoughMemory ? ENOMEM : EINVAL);
        }
        return Fail(call, error);
    };
    const uint64_t entry = call.Argument(2);
    const auto flags = static_cast<uint32_t>(call.Argument(4));
    if (entry == 0 || (flags & ~(CreateSuspended | StackSizeIsReservation)) != 0) {
        return fail(ErrorInvalidParameter);
    }
    if (call.Argument(0) != 0) {
        SecurityAttributes attributes{};
        if (!call.ReadArgument(0, &attributes, sizeof(attributes))) {
            return fail(ErrorNoAccess);
        }
        if (attributes.length != sizeof(attributes)) {
            return fail(ErrorInvalidParameter);
        }
        if (attributes.descriptor != 0 || attributes.inheritHandle != 0) {
            return fail(ErrorNotSupported);
        }
    }

    auto& memory = call.memory;
    const uint64_t idAddress = call.Argument(5);
    if (idAddress != 0 && !memory.IsMapped(idAddress, sizeof(uint32_t), MemoryPermission::Write)) {
        return fail(ErrorNoAccess);
    }

    const uint64_t requested = fromCrt ? static_cast<uint32_t>(call.Argument(1)) : call.Argument(1);
    if (requested > MaximumStackReserve || stackReserve_ > MaximumStackReserve ||
        stackCommit_ > MaximumStackReserve) {
        return fail(ErrorNotEnoughMemory);
    }

    uint64_t reserve = stackReserve_;
    uint64_t commit = stackCommit_;
    if (requested != 0) {
        if ((flags & StackSizeIsReservation) != 0) {
            reserve = requested;
        } else {
            commit = requested;
            if (commit > reserve) {
                reserve = AlignUp(commit, DefaultStackReserve);
            }
        }
    }
    reserve = AlignUp(std::max(reserve, commit), GuestMemory::ALLOCATION_GRANULARITY);

    if (!PrepareReturnTrap()) {
        return fail(ErrorNotEnoughMemory);
    }

    const auto stack = memory.Allocate(reserve + GuestMemory::PAGE_SIZE);
    if (!stack) {
        return fail(ErrorNotEnoughMemory);
    }

    const uint64_t stackBase = *stack + GuestMemory::PAGE_SIZE;
    // Leave an inaccessible page below the stack. XSE backs the usable stack up front.
    if (!memory.Commit(stackBase, reserve, MemoryPermission::Read | MemoryPermission::Write) ||
        !memory.Write(stackBase + reserve - 0x28, std::as_bytes(std::span(&returnTrap_, 1)))) {
        memory.Release(*stack);
        return fail(ErrorNotEnoughMemory);
    }

    ThreadCreateInfo info;
    info.entryPoint = entry;
    info.stackBase = stackBase;
    info.stackSize = reserve;
    info.parameter = call.Argument(3);
    info.suspended = (flags & CreateSuspended) != 0;
    GuestHandle handle = 0;
    ThreadId id = 0;
    uint64_t teb = 0;
    const auto rollback = [&] {
        if (handle != 0) {
            objects_.Close(handle);
        }
        if (id != 0) {
            executions_.erase(id);
            threads_.Terminate(id, 0);
            threads_.RemoveTerminated(id);
        }
        if (teb != 0) {
            memory.Release(teb);
        }
        memory.Release(*stack);
    };

    try {
        id = threads_.CreateThread(info);
        if (id != 0) {
            teb = environment_.AttachThread(static_cast<uint32_t>(id), stackBase, reserve);
            if (!teb || !threads_.BindLastError(id, memory, teb + GuestEnvironment::LastErrorOffset)) {
                rollback();
                return fail(ErrorNotEnoughMemory);
            }
            auto object = std::make_shared<ThreadObject>(id);
            handle = objects_.Insert(object, ThreadAllAccess);
            if (handle != 0) {
                auto& execution = executions_.try_emplace(id).first->second;
                execution.object = std::move(object);
                execution.stack = *stack;
                execution.teb = teb;
            }
        }
    } catch (const std::bad_alloc&) {
        rollback();
        return fail(ErrorNotEnoughMemory);
    }

    if (handle == 0) {
        rollback();
        return fail(ErrorNotEnoughMemory);
    }

    const auto guestId = static_cast<uint32_t>(id);
    if (idAddress != 0 && !memory.Write(idAddress, std::as_bytes(std::span(&guestId, 1)))) {
        rollback();
        return fail(ErrorNoAccess);
    }
    if (!call.Return(handle)) {
        rollback();
        return false;
    }
    if (!info.suspended) {
        interpreter_.RequestYield();
    }
    return true;
}

bool GuestThreadRuntime::ExitThread(GuestCallContext& call) {
    const auto entry = executions_.find(threads_.CurrentThread());
    if (entry == executions_.end() || !PrepareReturnTrap()) {
        return false;
    }
    entry->second.explicitExit = true;
    call.cpu.WriteRegister(cpu::GPR::RAX, cpu::RegisterWidth::Qword,
                           static_cast<uint32_t>(call.Argument(0)));
    call.cpu.SetRIP(returnTrap_);
    return true;
}

std::shared_ptr<ThreadObject> GuestThreadRuntime::ReferenceThread(GuestHandle handle, uint32_t& access) const {
    if (handle == CurrentThreadHandle) {
        access = ThreadAllAccess;
        const auto entry = executions_.find(threads_.CurrentThread());
        return entry == executions_.end() ? nullptr : entry->second.object;
    }
    return std::dynamic_pointer_cast<ThreadObject>(objects_.Reference(handle, &access));
}

bool GuestThreadRuntime::OpenThread(GuestCallContext& call) {
    const auto id = static_cast<uint32_t>(call.Argument(2));
    const auto entry = executions_.find(id);
    if (entry == executions_.end()) {
        return Fail(call, ErrorInvalidParameter);
    }

    const auto desired = static_cast<uint32_t>(call.Argument(0));
    if ((desired & ~(ThreadAllAccess | MaximumAllowed)) != 0) {
        return Fail(call, ErrorAccessDenied);
    }

    uint32_t access = (desired & MaximumAllowed) != 0 ? ThreadAllAccess : desired;
    if ((access & ThreadQueryInformation) != 0) {
        access |= ThreadQueryLimitedInformation;
    }
    if ((access & ThreadSetInformation) != 0) {
        access |= ThreadSetLimitedInformation;
    }

    try {
        const auto handle = objects_.Insert(entry->second.object, access);
        return handle == 0 ? Fail(call, ErrorNotEnoughMemory) : call.Return(handle);
    } catch (const std::bad_alloc&) {
        return Fail(call, ErrorNotEnoughMemory);
    }
}

bool GuestThreadRuntime::ThreadPriority(GuestCallContext& call, bool setPriority) {
    const uint32_t failure = setPriority ? 0 : ThreadPriorityError;
    uint32_t access = 0;
    const auto thread = ReferenceThread(call.Argument(0), access);
    if (!thread) {
        return Fail(call, ErrorInvalidHandle, failure);
    }

    const uint32_t required = setPriority ? ThreadSetInformation | ThreadSetLimitedInformation
        : ThreadQueryInformation | ThreadQueryLimitedInformation;
    if ((access & required) == 0) {
        return Fail(call, ErrorAccessDenied, failure);
    }

    if (!setPriority) {
        const auto state = threads_.GetThread(thread->Id());
        return state ? call.Return(static_cast<uint32_t>(state->priority))
            : Fail(call, ErrorInvalidHandle, failure);
    }

    const auto priority = static_cast<int32_t>(call.Argument(1));
    if ((priority < -2 || priority > 2) && priority != -15 && priority != 15) {
        return Fail(call, ErrorInvalidParameter);
    }
    return threads_.SetPriority(thread->Id(), priority) ? call.Return(1)
        : Fail(call, ErrorInvalidHandle);
}

bool GuestThreadRuntime::AdjustSuspendCount(GuestCallContext& call, bool suspend) {
    uint32_t access = 0;
    const auto thread = ReferenceThread(call.Argument(0), access);
    if (!thread || thread->ExitCode()) {
        return Fail(call, ErrorInvalidHandle, UINT32_MAX);
    }
    if ((access & ThreadSuspendResume) == 0) {
        return Fail(call, ErrorAccessDenied, UINT32_MAX);
    }

    const auto current = threads_.CurrentThread();
    uint32_t previous = 0;
    const bool success = suspend ? threads_.Suspend(thread->Id(), &previous)
                                 : threads_.Resume(thread->Id(), &previous);
    if (!success) {
        return Fail(call, ErrorInvalidParameter, UINT32_MAX);
    }

    if (!call.Return(previous)) {
        return false;
    }
    if ((suspend && thread->Id() == current) || (!suspend && previous == 1)) {
        interpreter_.RequestYield();
    }
    return true;
}

bool GuestThreadRuntime::GetExitCodeThread(GuestCallContext& call) {
    uint32_t access = 0;
    const auto thread = ReferenceThread(call.Argument(0), access);
    if (!thread) {
        return Fail(call, ErrorInvalidHandle);
    }
    if ((access & (ThreadQueryInformation | ThreadQueryLimitedInformation)) == 0) {
        return Fail(call, ErrorAccessDenied);
    }

    const auto code = thread->ExitCode().value_or(StillActive);
    if (!call.WriteArgument(1, &code, sizeof(code))) {
        return Fail(call, ErrorNoAccess);
    }
    return call.Return(1);
}

bool GuestThreadRuntime::WaitForSingleObject(GuestCallContext& call) {
    const auto handle = call.Argument(0);
    const auto timeout = static_cast<uint32_t>(call.Argument(1));
    uint32_t access = 0;
    std::shared_ptr<KernelObject> object = handle == CurrentThreadHandle
        ? ReferenceThread(handle, access) : objects_.Reference(handle, &access);
    if (!object) {
        return Fail(call, ErrorInvalidHandle, WaitFailed);
    }
    if ((access & Synchronize) == 0) {
        return Fail(call, ErrorAccessDenied, WaitFailed);
    }
    return Wait(call, std::move(object), timeout, [this](NTSTATUS status) -> uint64_t {
        if (status == STATUS_SUCCESS || status == STATUS_TIMEOUT) {
            return static_cast<uint32_t>(status);
        }
        threads_.SetCurrentLastError(ErrorInvalidHandle);
        return WaitFailed;
    });
}

bool GuestThreadRuntime::Wait(GuestCallContext& call, std::shared_ptr<KernelObject> object,
                              uint32_t timeout, WaitCompletion complete) {
    const auto id = threads_.CurrentThread();
    const auto status = object ? services_.WaitForObject(object, 0, id).status : STATUS_TIMEOUT;
    if (status != STATUS_TIMEOUT || timeout == 0) {
        return call.Return(complete(status));
    }
    auto execution = executions_.find(id);
    if (execution == executions_.end() || !call.Return(0) || !threads_.BeginWait(id)) {
        return false;
    }

    execution->second.wait = WaitRequest{std::move(object), std::nullopt};
    execution->second.waitCompletion = std::move(complete);
    if (timeout != Infinite) {
        execution->second.wait->deadline = Clock::now() + std::chrono::milliseconds(timeout);
    }
    interpreter_.RequestYield();
    return true;
}

std::optional<GuestThreadRuntime::Clock::time_point> GuestThreadRuntime::CompleteWaits() {
    std::optional<Clock::time_point> nextDeadline;
    const auto now = Clock::now();
    for (auto& [id, execution] : executions_) {
        if (!execution.wait) {
            continue;
        }

        const auto status = execution.wait->target
            ? services_.WaitForObject(execution.wait->target, 0, id).status : STATUS_TIMEOUT;
        const auto deadline = execution.wait->deadline;
        const bool predicateReady = execution.wait->ready && execution.wait->ready();
        if (status != STATUS_TIMEOUT || predicateReady || (deadline && now >= *deadline)) {
            execution.wait.reset();
            execution.waitResult = (predicateReady || status == STATUS_TIMEOUT)
                ? STATUS_SUCCESS : status;
            threads_.EndWait(id, true);
        } else if (deadline && (!nextDeadline || *deadline < *nextDeadline)) {
            nextDeadline = deadline;
        }
    }
    return nextDeadline;
}

bool GuestThreadRuntime::Activate(ThreadId id) {
    auto& next = executions_.at(id);
    auto& cpu = emulator_.GetCPUState();
    if (id != activeThread_) {
        if (const auto active = executions_.find(activeThread_); active != executions_.end()) {
            if (!threads_.CaptureContext(activeThread_, cpu) ||
                !interpreter_.SaveContext(active->second.registers)) {
                return false;
            }
        }

        if (!interpreter_.RestoreContext(next.registers) || !threads_.RestoreContext(id, cpu) ||
            !interpreter_.WriteRegister(UC_X86_REG_GS_BASE, std::as_bytes(std::span(&next.teb, 1)))) {
            return false;
        }
        activeThread_ = id;
    }

    if (next.waitResult) {
        const auto result = next.waitCompletion(*next.waitResult);
        cpu.WriteRegister(cpu::GPR::RAX, cpu::RegisterWidth::Qword, result);
        next.waitResult.reset();
        next.waitCompletion = {};
    }
    return true;
}

bool GuestThreadRuntime::BeginInitializer(ThreadId id, Execution& execution) {
    const auto initializers = environment_.Initializers();
    if (execution.runningInitializer) {
        return true;
    }
    const bool processAttach = id == entryThread_;
    const auto& modules = emulator_.GetModuleManager();
    while (execution.nextInitializer < initializers.size()) {
        const auto& initializer = initializers[execution.nextInitializer];
        const auto* module = modules.FindByBase(initializer.image);
        if (module && (processAttach || !module->threadNotificationsDisabled)) {
            break;
        }
        ++execution.nextInitializer;
    }
    if (execution.nextInitializer == initializers.size()) {
        if (initializerOwner_ == id) {
            execution.startupState.reset();
            execution.startupRegisters.reset();
            initializerOwner_ = 0;
        }
        return true;
    }
    if (initializerOwner_ != 0 && initializerOwner_ != id) {
        return false;
    }
    initializerOwner_ = id;

    auto& cpu = emulator_.GetCPUState();
    if (!execution.startupState) {
        execution.startupState = cpu;
        if (!interpreter_.SaveContext(execution.startupRegisters)) {
            return false;
        }
    }

    const auto& initializer = initializers[execution.nextInitializer];
    const auto sp = execution.startupState->ReadRegister(cpu::GPR::RSP, cpu::RegisterWidth::Qword);
    if (sp < 0x38 || !PrepareReturnTrap()) {
        return false;
    }

    const uint64_t stackPointer = (sp & ~uint64_t(0xF)) - 0x28;
    const uint64_t resume = returnTrap_ + InitializerReturnOffset;
    if (!emulator_.GetMemory().Write(stackPointer, std::as_bytes(std::span(&resume, 1)))) {
        return false;
    }
    cpu.WriteRegister(cpu::GPR::RSP, cpu::RegisterWidth::Qword, stackPointer);
    cpu.WriteRegister(cpu::GPR::RCX, cpu::RegisterWidth::Qword, initializer.image);
    cpu.WriteRegister(cpu::GPR::RDX, cpu::RegisterWidth::Qword, processAttach ? 1 : 2);
    cpu.WriteRegister(cpu::GPR::R8, cpu::RegisterWidth::Qword,
                      processAttach && initializer.dllEntryPoint ? 1 : 0);
    cpu.SetRIP(initializer.address);
    execution.runningInitializer = true;
    return true;
}

bool GuestThreadRuntime::CompleteInitializer(ThreadId id, Execution& execution) {
    const auto initializers = environment_.Initializers();
    auto& cpu = emulator_.GetCPUState();
    if (id == entryThread_ && initializers[execution.nextInitializer].dllEntryPoint &&
        cpu.ReadRegister(cpu::GPR::RAX, cpu::RegisterWidth::Dword) == 0) {
        return false;
    }

    if (!interpreter_.RestoreContext(execution.startupRegisters)) {
        return false;
    }
    cpu = *execution.startupState;
    execution.runningInitializer = false;
    if (++execution.nextInitializer == initializers.size()) {
        execution.startupState.reset();
        execution.startupRegisters.reset();
        initializerOwner_ = 0;
    }
    return true;
}

void GuestThreadRuntime::Finish(ThreadId id, uint32_t exitCode) {
    const auto execution = executions_.find(id);
    execution->second.object->Complete(exitCode);
    emulator_.GetMemory().Release(execution->second.stack);
    emulator_.GetMemory().Release(execution->second.teb);
    executions_.erase(execution);
    threads_.Terminate(id, exitCode);
    threads_.RemoveTerminated(id);
    activeThread_ = 0;
    if (initializerOwner_ == id) {
        initializerOwner_ = 0;
    }
}

cpu::RunResult GuestThreadRuntime::Run(uint64_t instructionLimit) {
    using cpu::StepResult;

    if (processExitCode_) {
        return {StepResult::Exited, 0, *processExitCode_};
    }
    if (initializationFailed_) {
        return {StepResult::InitializationFailed, 0};
    }
    if (instructionLimit == 0) {
        return {StepResult::InstructionLimit, 0};
    }

    auto& state = emulator_.GetCPUState();
    if (entryThread_ == 0) {
        if (!environment_.Initialize()) {
            initializationFailed_ = true;
            return {StepResult::InitializationFailed, 0};
        }

        entryThread_ = threads_.AdoptCurrentThread(state);
        auto& memory = emulator_.GetMemory();
        const auto stack = memory.Query(state.ReadRegister(cpu::GPR::RSP, cpu::RegisterWidth::Qword));
        auto& execution = executions_.try_emplace(entryThread_).first->second;
        execution.object = std::make_shared<ThreadObject>(entryThread_);
        execution.teb = environment_.AttachThread(static_cast<uint32_t>(entryThread_),
            stack ? stack->allocationBase : 0, stack ? stack->allocationSize : 0);
        if (execution.teb == 0 || !threads_.BindLastError(
                entryThread_, memory, execution.teb + GuestEnvironment::LastErrorOffset)) {
            initializationFailed_ = true;
            return {StepResult::InitializationFailed, 0};
        }
    }

    uint64_t total = 0;
    while (total < instructionLimit) {
        const auto deadline = CompleteWaits();
        auto id = threads_.CurrentThread();
        if (initializerOwner_ != 0) {
            if (id == 0) {
                id = threads_.ScheduleReady(initializerOwner_);
            }
            reschedule_ = false;
        } else if (reschedule_ || id == 0) {
            id = threads_.ScheduleNext();
            reschedule_ = false;
        }

        if (id == 0) {
            if (!deadline) {
                return {StepResult::Waiting, total};
            }
            std::this_thread::sleep_until(*deadline);
            continue;
        }

        if (!Activate(id)) {
            return {StepResult::MemoryFault, total};
        }
        auto& execution = executions_.at(id);
        if (!BeginInitializer(id, execution)) {
            initializationFailed_ = true;
            return {StepResult::InitializationFailed, total};
        }

        const uint64_t remaining = instructionLimit - total;
        const uint64_t quantum = executions_.size() == 1
            ? remaining : std::min(remaining, KernelThreadManager::DEFAULT_QUANTUM);
        const auto result = interpreter_.Run(quantum);
        total += result.instructionsExecuted;

        if (processExitCode_) {
            const auto code = *processExitCode_;
            for (const auto& [threadId, execution] : executions_) {
                execution.object->Complete(code);
                threads_.Terminate(threadId, code);
            }
            Reset();
            processExitCode_ = code;
            return {StepResult::Exited, total, code};
        }

        if (execution.runningInitializer && result.reason == StepResult::Halted &&
            state.GetRIP() == returnTrap_ + InitializerReturnOffset + 1) {
            if (!CompleteInitializer(id, execution)) {
                initializationFailed_ = true;
                return {StepResult::InitializationFailed, total};
            }
            continue;
        }

        // INT3 at the callback return gate is a valid guest-call completion.
        // Normally CPUInterpreter dispatches the named import before decoding
        // the breakpoint. This fallback keeps callback returns correct if the
        // import hook is not present in the interpreter's address table.
        if (result.reason == StepResult::Breakpoint &&
            returnTrap_ != 0 &&
            state.GetRIP() == returnTrap_ + CallbackReturnOffset + 1) {
            GuestCallContext call{state, emulator_.GetMemory()};
            if (!CompleteCallback(call)) {
                return {StepResult::UnsupportedImport, total};
            }
            continue;
        }

        if ((id != entryThread_ || execution.explicitExit) && result.reason == StepResult::Halted &&
            state.GetRIP() == returnTrap_ + 1) {
            const auto code = state.ReadRegister(cpu::GPR::RAX, cpu::RegisterWidth::Dword);
            if (!execution.flsCleanedUp && !execution.flsValues.empty()) {
                GuestCallContext call{state, emulator_.GetMemory()};
                if (!FinishThreadFls(call, execution, static_cast<uint32_t>(code))) {
                    return {StepResult::UnsupportedImport, total};
                }
                continue;
            }
            Finish(id, static_cast<uint32_t>(code));
            if (executions_.empty()) {
                processExitCode_ = static_cast<uint32_t>(code);
                return {StepResult::Exited, total, *processExitCode_};
            }
            continue;
        }

        if (result.reason != StepResult::Yielded && result.reason != StepResult::InstructionLimit) {
            return {result.reason, total};
        }
        if (result.instructionsExecuted == 0) {
            return {result.reason, total};
        }
        if (result.reason == StepResult::Yielded && initializerOwner_ == 0) {
            threads_.Yield(id);
        }
        reschedule_ = true;
    }
    return {StepResult::InstructionLimit, total};
}

void GuestThreadRuntime::Reset() {
    srwLocks_.clear();
    auto& memory = emulator_.GetMemory();
    for (const auto& [id, execution] : executions_) {
        if (execution.stack != 0) {
            memory.Release(execution.stack);
        }
        if (execution.teb != 0) {
            memory.Release(execution.teb);
        }
    }
    if (returnTrap_ != 0) {
        emulator_.UnregisterImportHandler(returnTrap_ + CallbackReturnOffset);
        memory.Release(returnTrap_);
    }

    executions_.clear();
    criticalSections_.clear();
    localeLock_.reset();
    flsSlots_ = {};
    threads_.Reset();
    objects_.Reset();
    environment_.Reset();
    ConfigureStack(0, 0);
    entryThread_ = 0;
    activeThread_ = 0;
    returnTrap_ = 0;
    reschedule_ = false;
    initializerOwner_ = 0;
    initializationFailed_ = false;
    processExitCode_.reset();
}

} // namespace xse::kernel
