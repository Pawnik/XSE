#include "xse/kernel_api.hpp"

#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <iterator>
#include <memory>
#include <span>
#include <vector>

namespace xse::kernel {
namespace {

using loader::LoadedModule;
using loader::RuntimeFunction;
using memory::GuestMemory;

constexpr std::array<DWORD64 CONTEXT::*, 16> Registers{
    &CONTEXT::Rax, &CONTEXT::Rcx, &CONTEXT::Rdx, &CONTEXT::Rbx,
    &CONTEXT::Rsp, &CONTEXT::Rbp, &CONTEXT::Rsi, &CONTEXT::Rdi,
    &CONTEXT::R8, &CONTEXT::R9, &CONTEXT::R10, &CONTEXT::R11,
    &CONTEXT::R12, &CONTEXT::R13, &CONTEXT::R14, &CONTEXT::R15
};
constexpr uint8_t ExceptionHandler = 1;
constexpr uint8_t UnwindHandler = 2;
constexpr uint8_t ChainInfo = 4;

static_assert(sizeof(CONTEXT) == 1232 && offsetof(CONTEXT, Rip) == 248);
static_assert(sizeof(RuntimeFunction) == 12);

struct UnwindInfoHeader {
    uint8_t versionAndFlags;
    uint8_t prologSize;
    uint8_t codeCount;
    uint8_t frame;
};

struct ContextPointers {
    std::array<uint64_t, 16> floating{};
    std::array<uint64_t, 16> integer{};
};

struct UnwindFrame {
    CONTEXT context{};
    ContextPointers pointers{};
    uint64_t establisher = 0;
    uint64_t handler = 0;
    uint64_t handlerData = 0;
};

template<typename T>
bool Read(const GuestMemory& memory, uint64_t address, T& value) {
    return memory.Read(address, std::as_writable_bytes(std::span(&value, 1)));
}

template<typename T>
bool ReadImage(const GuestMemory& memory, const LoadedModule& image, uint64_t rva, T& value) {
    return rva <= image.imageSize && sizeof(T) <= image.imageSize - rva &&
        Read(memory, image.base + rva, value);
}

template<typename T>
bool ReadRegister(cpu::CPUInterpreter& interpreter, int id, T& value) {
    return interpreter.ReadRegister(id, std::as_writable_bytes(std::span(&value, 1)));
}

bool Capture(
    GuestCallContext& call, cpu::CPUInterpreter& interpreter, CONTEXT& context
) {
    const auto rsp = call.cpu.ReadRegister(cpu::GPR::RSP, cpu::RegisterWidth::Qword);
    if (rsp > UINT64_MAX - 8 || !Read(call.memory, rsp, context.Rip)) {
        return false;
    }

    for (size_t index = 0; index < Registers.size(); ++index) {
        context.*Registers[index] = call.cpu.ReadRegister(
            static_cast<cpu::GPR>(index), cpu::RegisterWidth::Qword
        );
    }

    context.Rsp = rsp + 8;
    context.EFlags = static_cast<uint32_t>(call.cpu.GetRFLAGS());
    context.ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;
    if (!ReadRegister(interpreter, UC_X86_REG_CS, context.SegCs) ||
        !ReadRegister(interpreter, UC_X86_REG_SS, context.SegSs) ||
        !ReadRegister(interpreter, UC_X86_REG_DS, context.SegDs) ||
        !ReadRegister(interpreter, UC_X86_REG_ES, context.SegEs) ||
        !ReadRegister(interpreter, UC_X86_REG_FS, context.SegFs) ||
        !ReadRegister(interpreter, UC_X86_REG_GS, context.SegGs) ||
        !ReadRegister(interpreter, UC_X86_REG_MXCSR, context.MxCsr) ||
        !ReadRegister(interpreter, UC_X86_REG_FPCW, context.FltSave.ControlWord) ||
        !ReadRegister(interpreter, UC_X86_REG_FPSW, context.FltSave.StatusWord)) {
        return false;
    }
    context.FltSave.MxCsr = context.MxCsr;
    context.FltSave.MxCsr_Mask = 0xFFFF;
    uint16_t tag = 0;
    if (!ReadRegister(interpreter, UC_X86_REG_FPTAG, tag)) {
        return false;
    }
    for (int index = 0; index < 8; ++index) {
        if (((tag >> (2 * index)) & 3) != 3) {
            context.FltSave.TagWord |= static_cast<uint8_t>(1u << index);
        }
        if (!ReadRegister(interpreter, UC_X86_REG_ST0 + index, context.FltSave.FloatRegisters[index])) {
            return false;
        }
    }
    for (int index = 0; index < 16; ++index) {
        if (!ReadRegister(interpreter, UC_X86_REG_XMM0 + index, context.FltSave.XmmRegisters[index])) {
            return false;
        }
    }
    return true;
}

const RuntimeFunction* Lookup(const LoadedModule& module, uint64_t pc) {
    const uint64_t relativePc = pc - module.base;
    const auto& entries = module.runtimeFunctions;
    const auto next = std::upper_bound(entries.begin(), entries.end(), relativePc,
        [](uint64_t rva, const RuntimeFunction& entry) { return rva < entry.beginAddress; });
    if (next == entries.begin()) {
        return nullptr;
    }
    const auto& entry = *std::prev(next);
    return relativePc < entry.endAddress ? &entry : nullptr;
}

bool Add(DWORD64& target, uint64_t value) {
    if (target > UINT64_MAX - value) {
        return false;
    }
    target += value;
    return true;
}

bool ReadReturn(const GuestMemory& memory, CONTEXT& context) {
    return Read(memory, context.Rsp, context.Rip) && Add(context.Rsp, 8);
}

bool PopRegister(const GuestMemory& memory, UnwindFrame& frame, unsigned index) {
    frame.pointers.integer[index] = frame.context.Rsp;
    return Read(memory, frame.context.Rsp, frame.context.*Registers[index]) && Add(frame.context.Rsp, 8);
}

bool IsNonvolatile(unsigned index) {
    return index == 3 || index == 5 || index == 6 || index == 7 || index >= 12;
}

bool TryEpilog(
    const GuestMemory& memory, const LoadedModule& image, const RuntimeFunction& entry, uint64_t pcRva,
    const UnwindInfoHeader& header, UnwindFrame& frame
) {
    UnwindFrame candidate = frame;
    const auto byte = [&](uint64_t offset, uint8_t& value) {
        return offset < entry.endAddress && ReadImage(memory, image, offset, value);
    };

    uint8_t first = 0;
    uint8_t second = 0;
    uint8_t third = 0;
    if (!byte(pcRva, first)) {
        return false;
    }

    if (first == 0x48 && byte(pcRva + 1, second) && byte(pcRva + 2, third) &&
        (second == 0x83 || second == 0x81) && third == 0xC4) {
        int32_t adjustment = 0;
        if (second == 0x83) {
            int8_t shortValue = 0;
            if (!ReadImage(memory, image, pcRva + 3, shortValue)) {
                return false;
            }
            adjustment = shortValue;
            pcRva += 4;
        } else {
            if (!ReadImage(memory, image, pcRva + 3, adjustment)) {
                return false;
            }
            pcRva += 7;
        }
        if (adjustment < 0 || !Add(candidate.context.Rsp, adjustment)) {
            return false;
        }
    } else if ((first == 0x48 || first == 0x49) && byte(pcRva + 1, second) && second == 0x8D &&
        byte(pcRva + 2, third) && (third & 0x38) == 0x20 && (third >> 6) >= 1 && (third >> 6) <= 2) {
        unsigned source = third & 7;
        uint64_t displacement = pcRva + 3;
        if (source == 4) {
            uint8_t sib = 0;
            if (!byte(displacement++, sib) || (sib & 0x38) != 0x20) {
                return false;
            }
            source = sib & 7;
        }
        source += (first & 1) * 8;
        if (!IsNonvolatile(source) || source != (header.frame & 15)) {
            return false;
        }
        int32_t value = 0;
        if ((third >> 6) == 1) {
            int8_t shortValue = 0;
            if (!ReadImage(memory, image, displacement++, shortValue)) {
                return false;
            }
            value = shortValue;
        } else {
            if (!ReadImage(memory, image, displacement, value)) {
                return false;
            }
            displacement += 4;
        }
        candidate.context.Rsp = candidate.context.*Registers[source];
        if (value >= 0) {
            if (!Add(candidate.context.Rsp, value)) {
                return false;
            }
        } else {
            const auto magnitude = static_cast<uint64_t>(-static_cast<int64_t>(value));
            if (candidate.context.Rsp < magnitude) {
                return false;
            }
            candidate.context.Rsp -= magnitude;
        }
        pcRva = displacement;
    }

    for (unsigned count = 0; count < Registers.size(); ++count) {
        uint8_t opcode = 0;
        if (!byte(pcRva, opcode)) {
            return false;
        }
        unsigned registerBase = 0;
        if (opcode == 0x41) {
            if (!byte(pcRva + 1, opcode)) {
                return false;
            }
            registerBase = 8;
        }
        if (opcode < 0x58 || opcode > 0x5F) {
            break;
        }
        const unsigned index = registerBase + opcode - 0x58;
        if (!IsNonvolatile(index) || !PopRegister(memory, candidate, index)) {
            return false;
        }
        pcRva += registerBase ? 2 : 1;
    }

    if (!byte(pcRva, first)) {
        return false;
    }
    if (first == 0xF3 && byte(pcRva + 1, second) && second == 0xC3) {
        ++pcRva;
        first = second;
    }
    uint16_t stackDiscard = 0;
    if (first == 0xC2) {
        if (!ReadImage(memory, image, pcRva + 1, stackDiscard)) {
            return false;
        }
    } else if (first == 0xE9 || first == 0xEB) {
        int32_t relative = 0;
        if (first == 0xEB) {
            int8_t shortValue = 0;
            if (!ReadImage(memory, image, pcRva + 1, shortValue)) {
                return false;
            }
            relative = shortValue;
        } else if (!ReadImage(memory, image, pcRva + 1, relative)) {
            return false;
        }
        const int64_t target = static_cast<int64_t>(pcRva) + (first == 0xEB ? 2 : 5) + relative;
        if (target >= entry.beginAddress && target < entry.endAddress) {
            return false;
        }
    } else if (first != 0xC3 &&
        !(first == 0xFF && byte(pcRva + 1, second) && (second & 0xF8) == 0x20)) {
        return false;
    }

    if (!ReadReturn(memory, candidate.context) || !Add(candidate.context.Rsp, stackDiscard)) {
        return false;
    }
    frame = candidate;
    return true;
}

bool Unwind(
    const GuestMemory& memory, const LoadedModule& image, RuntimeFunction entry, uint64_t pcRva,
    uint32_t handlerType, UnwindFrame& frame
) {
    bool machineFrame = false;
    for (unsigned level = 0; level < 16; ++level) {
        UnwindInfoHeader header{};
        const uint64_t unwindRva = entry.unwindInfoAddress;
        if (!ReadImage(memory, image, unwindRva, header) || (header.versionAndFlags & 7) != 1) {
            return false;
        }
        const uint8_t flags = header.versionAndFlags >> 3;
        if ((flags & ~(ExceptionHandler | UnwindHandler | ChainInfo)) != 0) {
            return false;
        }
        const unsigned frameRegister = header.frame & 15;
        const uint64_t frameOffset = static_cast<uint64_t>(header.frame >> 4) * 16;
        const uint64_t offsetInFunction = pcRva >= entry.beginAddress
            ? pcRva - entry.beginAddress : UINT64_MAX;
        const bool inProlog = level == 0 && offsetInFunction < header.prologSize;
        const uint64_t slots = unwindRva + sizeof(header);

        std::array<uint16_t, 256> codes{};
        for (unsigned index = 0; index < header.codeCount; ++index) {
            if (!ReadImage(memory, image, slots + index * 2, codes[index])) {
                return false;
            }
        }

        bool hasFrame = frameRegister != 0 && !inProlog;
        for (unsigned index = 0; index < header.codeCount;) {
            const auto operation = (codes[index] >> 8) & 15;
            const auto info = codes[index] >> 12;
            if (operation == 3 && (codes[index] & 255) <= offsetInFunction) {
                hasFrame = frameRegister != 0;
            }
            const unsigned extra = operation == 1 ? (info == 0 ? 1u : 2u)
                : operation == 4 || operation == 8 ? 1u : operation == 5 || operation == 9 ? 2u : 0u;
            if (index + extra >= header.codeCount) {
                return false;
            }
            index += 1 + extra;
        }

        uint64_t establisher = frame.context.Rsp;
        if (hasFrame) {
            const auto value = frame.context.*Registers[frameRegister];
            if (value < frameOffset) {
                return false;
            }
            establisher = value - frameOffset;
        }
        if (level == 0) {
            frame.establisher = establisher;
            if (!inProlog && TryEpilog(memory, image, entry, pcRva, header, frame)) {
                return true;
            }
        }

        for (unsigned index = 0; index < header.codeCount;) {
            const uint16_t code = codes[index];
            const unsigned operation = (code >> 8) & 15;
            const unsigned info = code >> 12;
            const unsigned extra = operation == 1 ? (info == 0 ? 1u : 2u)
                : operation == 4 || operation == 8 ? 1u : operation == 5 || operation == 9 ? 2u : 0u;
            const unsigned next = index + 1 + extra;
            if (inProlog && (code & 255) > offsetInFunction) {
                index = next;
                continue;
            }

            uint32_t argument = extra != 0 ? codes[index + 1] : 0;
            if (extra == 2) {
                argument |= static_cast<uint32_t>(codes[index + 2]) << 16;
            }
            switch (operation) {
            case 0: // UWOP_PUSH_NONVOL
                if (!IsNonvolatile(info) || !PopRegister(memory, frame, info)) return false;
                break;
            case 1: // UWOP_ALLOC_LARGE
                if (info > 1 || !Add(frame.context.Rsp, info == 0 ? uint64_t(argument) * 8 : argument)) return false;
                break;
            case 2: // UWOP_ALLOC_SMALL
                if (!Add(frame.context.Rsp, uint64_t(info) * 8 + 8)) return false;
                break;
            case 3: // UWOP_SET_FPREG
                if (frameRegister == 0) return false;
                frame.context.Rsp = establisher;
                break;
            case 4: // UWOP_SAVE_NONVOL
            case 5: { // UWOP_SAVE_NONVOL_FAR
                DWORD64 address = establisher;
                if (!IsNonvolatile(info) || !Add(address, operation == 4 ? uint64_t(argument) * 8 : argument) ||
                    !Read(memory, address, frame.context.*Registers[info])) return false;
                frame.pointers.integer[info] = address;
                break;
            }
            case 8: // UWOP_SAVE_XMM128
            case 9: { // UWOP_SAVE_XMM128_FAR
                DWORD64 address = establisher;
                if (info < 6 || !Add(address, operation == 8 ? uint64_t(argument) * 16 : argument) ||
                    !Read(memory, address, frame.context.FltSave.XmmRegisters[info])) return false;
                frame.pointers.floating[info] = address;
                break;
            }
            case 10: { // UWOP_PUSH_MACHFRAME
                DWORD64 address = frame.context.Rsp;
                if (info > 1 || !Add(address, info * 8) || address > UINT64_MAX - 32 ||
                    !Read(memory, address, frame.context.Rip) ||
                    !Read(memory, address + 8, frame.context.SegCs) ||
                    !Read(memory, address + 16, frame.context.EFlags) ||
                    !Read(memory, address + 24, frame.context.Rsp) ||
                    !Read(memory, address + 32, frame.context.SegSs)) return false;
                machineFrame = true;
                break;
            }
            default:
                return false;
            }
            index = next;
        }

        const uint64_t extraData = slots + 2 * ((header.codeCount + 1u) & ~1u);
        if ((flags & ChainInfo) != 0) {
            if ((flags & (ExceptionHandler | UnwindHandler)) != 0 ||
                !ReadImage(memory, image, extraData, entry)) {
                return false;
            }
            continue;
        }
        if (!inProlog && (flags & handlerType & (ExceptionHandler | UnwindHandler)) != 0) {
            uint32_t handler = 0;
            if (!ReadImage(memory, image, extraData, handler) || handler >= image.imageSize) {
                return false;
            }
            frame.handler = image.base + handler;
            frame.handlerData = image.base + extraData + sizeof(handler);
        }
        return machineFrame || ReadReturn(memory, frame.context);
    }
    return false;
}

bool VirtualUnwind(GuestCallContext& call, const loader::ModuleManager& modules) {
    const auto* image = modules.FindByBase(call.Argument(1));
    const auto controlPc = call.Argument(2);
    if (!image || controlPc < image->base || controlPc - image->base >= image->imageSize) {
        return false;
    }
    const auto rva = controlPc - image->base;

    RuntimeFunction entry{};
    UnwindFrame frame;
    if (!call.ReadArgument(3, &entry, sizeof(entry)) ||
        rva < entry.beginAddress || rva >= entry.endAddress ||
        !call.ReadArgument(4, &frame.context, sizeof(frame.context))) {
        return false;
    }
    if (call.Argument(7) != 0 && !call.ReadArgument(7, &frame.pointers, sizeof(frame.pointers))) {
        return false;
    }
    if (!Unwind(call.memory, *image, entry, rva, static_cast<uint32_t>(call.Argument(0)), frame)) {
        return false;
    }

    return call.WriteArgument(4, &frame.context, sizeof(frame.context)) &&
        call.WriteArgument(5, &frame.handlerData, sizeof(frame.handlerData)) &&
        call.WriteArgument(6, &frame.establisher, sizeof(frame.establisher)) &&
        (call.Argument(7) == 0 || call.WriteArgument(7, &frame.pointers, sizeof(frame.pointers))) &&
        call.Return(frame.handler);
}

bool WalkFrame(const GuestMemory& memory, const loader::ModuleManager& modules, uint32_t handler,
               UnwindFrame& frame) {
    const auto* module = modules.FindImage(frame.context.Rip);
    if (!module) {
        return false;
    }
    const auto* function = Lookup(*module, frame.context.Rip);
    if (!function) {
        frame.establisher = frame.context.Rsp;
        return ReadReturn(memory, frame.context);
    }
    return Unwind(memory, *module, *function, frame.context.Rip - module->base, handler, frame);
}

bool RestoreCallContext(GuestCallContext& call, cpu::CPUInterpreter& interpreter,
                        const CONTEXT& context, bool restoreVolatile = false) {
    for (size_t index = 0; index < Registers.size(); ++index) {
        call.cpu.WriteRegister(static_cast<cpu::GPR>(index), cpu::RegisterWidth::Qword,
                               context.*Registers[index]);
    }
    call.cpu.SetRIP(context.Rip);
    call.cpu.SetRFLAGS(context.EFlags);
    if (restoreVolatile && !interpreter.WriteRegister(
            UC_X86_REG_MXCSR, std::as_bytes(std::span(&context.MxCsr, 1)))) {
        return false;
    }
    for (int index = restoreVolatile ? 0 : 6; index < 16; ++index) {
        const auto& value = context.FltSave.XmmRegisters[index];
        if (!interpreter.WriteRegister(UC_X86_REG_XMM0 + index, std::as_bytes(std::span(&value, 1)))) {
            return false;
        }
    }
    return true;
}

bool UnwindToFrame(
    GuestCallContext& call, Emulator& emulator, cpu::CPUInterpreter& interpreter, bool extended
) {
    const auto& modules = emulator.GetModuleManager();
    const auto targetFrame = call.Argument(0);
    const auto targetIp = call.Argument(1);
    const auto returnValue = call.Argument(3);
    const auto savedContext = extended ? call.Argument(4) : 0;
    CONTEXT current{};
    if (targetFrame == 0 || targetIp == 0 || !Capture(call, interpreter, current)) {
        return false;
    }

    while (current.Rsp <= targetFrame) {
        UnwindFrame frame;
        frame.context = current;
        if (!WalkFrame(call.memory, modules, UnwindHandler, frame) || frame.handler != 0 ||
            frame.context.Rsp <= current.Rsp) {
            return false;
        }
        if (frame.establisher == targetFrame) {
            current.Rip = targetIp;
            current.Rax = returnValue;
            if (savedContext != 0 && !call.memory.Write(savedContext, std::as_bytes(std::span(&current, 1)))) {
                return false;
            }
            emulator.DiscardGuestCallbacks(current.Rsp);
            return RestoreCallContext(call, interpreter, current);
        }
        current = frame.context;
    }
    return false;
}

bool CaptureStackBackTrace(
    GuestCallContext& call, cpu::CPUInterpreter& interpreter, const loader::ModuleManager& modules
) {
    const auto skip = static_cast<uint32_t>(call.Argument(0));
    const auto count = std::min<uint32_t>(static_cast<uint32_t>(call.Argument(1)), UINT16_MAX);
    UnwindFrame frame;
    if (!Capture(call, interpreter, frame.context)) {
        return false;
    }

    std::vector<uint64_t> frames;
    for (uint32_t index = 0; frames.size() < count; ++index) {
        if (!modules.FindImage(frame.context.Rip)) {
            break;
        }
        if (index >= skip) {
            frames.push_back(frame.context.Rip);
        }
        const auto stack = frame.context.Rsp;
        if (!WalkFrame(call.memory, modules, 0, frame) || frame.context.Rsp <= stack) {
            break;
        }
    }
    if (!frames.empty() && !call.memory.Write(call.Argument(2), std::as_bytes(std::span(frames)))) {
        return false;
    }
    if (call.Argument(3) != 0) {
        uint32_t hash = 0;
        for (const auto pc : frames) {
            hash += static_cast<uint32_t>(pc);
        }
        if (!call.WriteArgument(3, &hash, sizeof(hash))) {
            return false;
        }
    }
    return call.Return(frames.size());
}

struct DispatchContext {
    uint64_t controlPc = 0;
    uint64_t image = 0;
    uint64_t function = 0;
    uint64_t frame = 0;
    uint64_t target = 0;
    uint64_t context = 0;
    uint64_t handler = 0;
    uint64_t data = 0;
    uint64_t historyTable = 0;
    uint32_t scopeIndex = 0;
    uint32_t padding = 0;
};

struct ExceptionScratch {
    EXCEPTION_RECORD record{};
    CONTEXT context{};
    DispatchContext dispatch{};
    std::array<uint64_t, 2> pointers{};
};
static_assert(sizeof(ExceptionScratch) < GuestMemory::PAGE_SIZE);

class ExceptionSearch : public std::enable_shared_from_this<ExceptionSearch> {
public:
    ExceptionSearch(Emulator& emulator, cpu::CPUInterpreter& interpreter)
        : emulator_(emulator), interpreter_(interpreter) {}

    ~ExceptionSearch() {
        if (base_ != 0) {
            emulator_.GetMemory().Release(base_);
        }
    }

    bool Start(GuestCallContext& call) {
        ExceptionScratch data;
        if (!Capture(call, interpreter_, data.context)) {
            return false;
        }
        current_ = data.context;

        code_ = static_cast<uint32_t>(call.Argument(0));
        flags_ = static_cast<uint32_t>(call.Argument(1)) & EXCEPTION_NONCONTINUABLE;
        data.record.ExceptionCode = code_;
        data.record.ExceptionFlags = flags_;
        data.record.ExceptionAddress = reinterpret_cast<void*>(data.context.Rip);
        if (call.Argument(3) != 0) {
            data.record.NumberParameters = std::min<uint32_t>(
                static_cast<uint32_t>(call.Argument(2)), EXCEPTION_MAXIMUM_PARAMETERS
            );
            if (!call.ReadArgument(3, data.record.ExceptionInformation,
                    data.record.NumberParameters * sizeof(ULONG_PTR))) {
                return false;
            }
        }

        const auto base = call.memory.Allocate(GuestMemory::PAGE_SIZE);
        if (!base) {
            return false;
        }
        base_ = *base;
        if (!call.memory.Commit(base_, GuestMemory::PAGE_SIZE,
                memory::MemoryPermission::Read | memory::MemoryPermission::Write)) {
            return false;
        }

        data.pointers = {AddressOfRecord(), AddressOfContext()};
        return call.memory.Write(base_, std::as_bytes(std::span(&data, 1))) && Search(call);
    }

private:
    uint64_t AddressOfRecord() const { return base_ + offsetof(ExceptionScratch, record); }
    uint64_t AddressOfContext() const { return base_ + offsetof(ExceptionScratch, context); }

    bool ContinueExecution(GuestCallContext& call) {
        if ((flags_ & EXCEPTION_NONCONTINUABLE) != 0) {
            emulator_.RequestProcessExit(static_cast<uint32_t>(STATUS_NONCONTINUABLE_EXCEPTION));
            return true;
        }
        CONTEXT restored{};
        if (!Read(call.memory, AddressOfContext(), restored)) {
            return false;
        }
        emulator_.DiscardGuestCallbacks(restored.Rsp);
        return RestoreCallContext(call, interpreter_, restored, true);
    }

    bool Search(GuestCallContext& call) {
        const auto& modules = emulator_.GetModuleManager();
        while (const auto* image = modules.FindImage(current_.Rip)) {
            const auto pc = current_.Rip;
            const auto stack = current_.Rsp;
            const auto* function = Lookup(*image, pc);
            UnwindFrame frame;
            frame.context = current_;
            if (!WalkFrame(call.memory, modules, ExceptionHandler, frame) || frame.context.Rsp <= stack) {
                return false;
            }
            current_ = frame.context;
            if (frame.handler == 0 || !function) {
                continue;
            }

            DispatchContext dispatch;
            dispatch.controlPc = pc;
            dispatch.image = image->base;
            dispatch.function = image->base + image->runtimeFunctionRva +
                (function - image->runtimeFunctions.data()) * sizeof(RuntimeFunction);
            dispatch.frame = frame.establisher;
            dispatch.context = AddressOfContext();
            dispatch.handler = frame.handler;
            dispatch.data = frame.handlerData;
            const uint64_t dispatchAddress = base_ + offsetof(ExceptionScratch, dispatch);
            if (!call.memory.Write(dispatchAddress, std::as_bytes(std::span(&dispatch, 1)))) {
                return false;
            }

            return emulator_.InvokeGuest(call, frame.handler,
                {AddressOfRecord(), frame.establisher, AddressOfContext(), dispatchAddress},
                [search = shared_from_this()](GuestCallContext& next, uint64_t disposition) {
                    switch (static_cast<uint32_t>(disposition)) {
                    case ExceptionContinueExecution:
                        return search->ContinueExecution(next);
                    case ExceptionContinueSearch:
                        return search->Search(next);
                    default:
                        return false;
                    }
                });
        }

        const auto filter = emulator_.GetUnhandledExceptionFilter();
        if (filter == 0) {
            emulator_.RequestProcessExit(code_);
            return true;
        }

        const uint64_t pointers = base_ + offsetof(ExceptionScratch, pointers);
        return emulator_.InvokeGuest(call, filter, {pointers, 0, 0, 0},
            [search = shared_from_this()](GuestCallContext& next, uint64_t disposition) {
                if (static_cast<int32_t>(disposition) == EXCEPTION_CONTINUE_EXECUTION) {
                    return search->ContinueExecution(next);
                }
                search->emulator_.RequestProcessExit(search->code_);
                return true;
            });
    }

    Emulator& emulator_;
    cpu::CPUInterpreter& interpreter_;
    uint64_t base_ = 0;
    uint32_t code_ = 0;
    uint32_t flags_ = 0;
    CONTEXT current_{};
};

} // namespace

void RegisterKernelUnwindImports(Emulator& emulator, cpu::CPUInterpreter& interpreter) {
    auto& modules = emulator.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-rtlsupport-l1-1-0", "ntdll.dll");
    for (const auto* library : {"ntdll.dll", "kernelbase.dll", "kernel32.dll"}) {
        modules.RegisterSystemImport(library, "RtlLookupFunctionEntry", [&modules](GuestCallContext& call) {
            const auto pc = call.Argument(0);
            const auto* image = modules.FindImage(pc);
            if (!image) {
                return call.Return(0);
            }
            const auto* function = Lookup(*image, pc);
            if (!function) {
                return call.Return(0);
            }
            const auto index = function - image->runtimeFunctions.data();
            const auto address = image->base + image->runtimeFunctionRva + index * sizeof(RuntimeFunction);
            return call.WriteArgument(1, &image->base, sizeof(image->base)) && call.Return(address);
        });
        modules.RegisterSystemImport(library, "RtlPcToFileHeader", [&modules](GuestCallContext& call) {
            const auto* image = modules.FindImage(call.Argument(0));
            const uint64_t base = image ? image->base : 0;
            return call.WriteArgument(1, &base, sizeof(base)) && call.Return(base);
        });
        modules.RegisterSystemImport(library, "RtlCaptureContext", [&interpreter](GuestCallContext& call) {
            CONTEXT context{};
            return Capture(call, interpreter, context) &&
                call.WriteArgument(0, &context, sizeof(context)) &&
                call.Return(context.Rax);
        });
        modules.RegisterSystemImport(library, "RtlVirtualUnwind", [&modules](GuestCallContext& call) {
            return VirtualUnwind(call, modules);
        });
        modules.RegisterSystemImport(library, "RtlUnwindEx", [&emulator, &interpreter](GuestCallContext& call) {
            return UnwindToFrame(call, emulator, interpreter, true);
        });
        modules.RegisterSystemImport(library, "RtlUnwind", [&emulator, &interpreter](GuestCallContext& call) {
            return UnwindToFrame(call, emulator, interpreter, false);
        });
        modules.RegisterSystemImport(library, "RtlCaptureStackBackTrace", [&interpreter, &modules](GuestCallContext& call) {
            return CaptureStackBackTrace(call, interpreter, modules);
        });
    }
    for (const auto* library : {"kernelbase.dll", "kernel32.dll"}) {
        modules.RegisterSystemImport(library, "SetUnhandledExceptionFilter", [&emulator](GuestCallContext& call) {
            return call.Return(emulator.SetUnhandledExceptionFilter(call.Argument(0)));
        });
        modules.RegisterSystemImport(library, "UnhandledExceptionFilter", [&emulator](GuestCallContext& call) {
            const auto filter = emulator.GetUnhandledExceptionFilter();
            if (filter == 0) {
                return call.Return(EXCEPTION_EXECUTE_HANDLER);
            }
            return emulator.InvokeGuest(call, filter, {call.Argument(0), 0, 0, 0},
                [](GuestCallContext& next, uint64_t disposition) {
                    const auto result = static_cast<uint32_t>(disposition);
                    return next.Return(result == EXCEPTION_CONTINUE_SEARCH ? EXCEPTION_EXECUTE_HANDLER : result);
                });
        });
        modules.RegisterSystemImport(library, "RaiseException", [&emulator, &interpreter](GuestCallContext& call) {
            return std::make_shared<ExceptionSearch>(emulator, interpreter)->Start(call);
        });
    }
}

} // namespace xse::kernel
