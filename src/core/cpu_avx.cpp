#include "xse/cpu_interpreter.hpp"

#include <algorithm>
#include <array>
#include <bit>

namespace xse::cpu {
namespace {

constexpr std::array<int, 16> AddressRegisters{
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

} // namespace

StepResult CPUInterpreter::ExecuteVectorInstruction(uint64_t pc) {
    using memory::MemoryPermission;
    std::array<uint8_t, 15> code{};
    constexpr auto Page = memory::GuestMemory::PAGE_SIZE;
    size_t available = std::min<uint64_t>(code.size(), Page - pc % Page);
    if (available < code.size() && pc <= UINT64_MAX - available &&
        memory_.IsMapped(pc + available, 1, MemoryPermission::Execute)) {
        available = code.size();
    }
    if (available < 3 || uc_mem_read(engine_, pc, code.data(), available) != UC_ERR_OK) {
        return StepResult::InvalidOpcode;
    }
    const bool extendedVex = code[0] == 0xC4;
    if ((extendedVex && (available < 4 || (code[1] & 0x1F) != 1)) ||
        (!extendedVex && code[0] != 0xC5)) {
        return StepResult::InvalidOpcode;
    }
    const auto prefix = code[extendedVex ? 2 : 1];
    const auto extensions = static_cast<uint8_t>(~code[1]);
    const auto source = static_cast<uint8_t>(((prefix ^ 0x78) >> 3) & 15);
    const size_t width = (prefix & 4) ? 32 : 16;
    const auto mandatory = prefix & 3;
    size_t offset = extendedVex ? 3 : 2;
    const auto opcode = code[offset++];
    using Vector = std::array<std::byte, 32>;
    const auto readVector = [&](uint8_t reg, Vector& data) {
        return ReadRegister(UC_X86_REG_YMM0 + reg, data);
    };
    const auto writeVector = [&](uint8_t reg, const Vector& data) {
        return WriteRegister(UC_X86_REG_YMM0 + reg, data);
    };
    const auto advance = [&] {
        const uint64_t next = pc + offset;
        return uc_reg_write(engine_, UC_X86_REG_RIP, &next) == UC_ERR_OK
            ? StepResult::Executed : StepResult::MemoryFault;
    };
    if (opcode == 0x77 && mandatory == 0 && source == 0 && width == 16 && !extendedVex) {
        for (uint8_t reg = 0; reg < 16; ++reg) {
            Vector data{};
            if (!readVector(reg, data)) {
                return StepResult::MemoryFault;
            }
            std::fill(data.begin() + 16, data.end(), std::byte{});
            if (!writeVector(reg, data)) {
                return StepResult::MemoryFault;
            }
        }
        return advance();
    }

    const bool floatingMove = mandatory <= 1 &&
        (opcode == 0x10 || opcode == 0x11 || opcode == 0x28 || opcode == 0x29);
    const bool integerMove = (mandatory == 1 || mandatory == 2) && (opcode == 0x6F || opcode == 0x7F);
    const bool xorOperation = mandatory <= 1 && opcode == 0x57;
    if ((!floatingMove && !integerMove && !xorOperation) || (!xorOperation && source != 0) || offset == available) {
        return StepResult::InvalidOpcode;
    }
    const auto operand = code[offset++];
    const auto mode = operand >> 6;
    const uint8_t reg = ((operand >> 3) & 7) | ((extensions >> 4) & 8);
    const uint8_t base = operand & 7;
    const uint8_t baseExtension = extendedVex ? (extensions >> 2) & 8 : 0;
    const uint8_t indexExtension = extendedVex ? (extensions >> 3) & 8 : 0;
    const bool store = opcode == 0x11 || opcode == 0x29 || opcode == 0x7F;
    const bool aligned = opcode == 0x28 || opcode == 0x29 || (integerMove && mandatory == 1);

    uint64_t address = 0;
    if (mode != 3) {
        uint8_t addressBase = base;
        uint8_t index = 4;
        uint8_t scale = 0;
        if (base == 4) {
            if (offset == available) return StepResult::InvalidOpcode;
            const auto sib = code[offset++];
            addressBase = sib & 7;
            index = ((sib >> 3) & 7) | indexExtension;
            scale = sib >> 6;
        }
        const bool noBase = mode == 0 && addressBase == 5;
        if (!noBase && uc_reg_read(engine_, AddressRegisters[addressBase | baseExtension], &address) != UC_ERR_OK) {
            return StepResult::MemoryFault;
        }
        if (index != 4) {
            uint64_t indexValue = 0;
            if (uc_reg_read(engine_, AddressRegisters[index], &indexValue) != UC_ERR_OK) {
                return StepResult::MemoryFault;
            }
            address += indexValue << scale;
        }
        const size_t displacementSize = mode == 1 ? 1 : (mode == 2 || noBase ? 4 : 0);
        if (offset + displacementSize > available) return StepResult::InvalidOpcode;
        if (noBase && base == 5) address = pc + offset + displacementSize;
        if (displacementSize == 1) {
            address += static_cast<int64_t>(std::bit_cast<int8_t>(code[offset]));
        } else if (displacementSize == 4) {
            uint32_t encoded = 0;
            for (uint32_t i = 0; i < 4; ++i) encoded |= uint32_t(code[offset + i]) << (i * 8);
            address += static_cast<int64_t>(std::bit_cast<int32_t>(encoded));
        }
        offset += displacementSize;
    }

    Vector value{};
    const uint8_t operandReg = base | baseExtension;
    if (store) {
        if (!readVector(reg, value)) return StepResult::MemoryFault;
        if (mode == 3) {
            std::fill(value.begin() + width, value.end(), std::byte{});
            return writeVector(operandReg, value) ? advance() : StepResult::MemoryFault;
        }
        if ((aligned && address % width != 0) || !memory_.IsMapped(address, width, MemoryPermission::Write) ||
            uc_mem_write(engine_, address, value.data(), width) != UC_ERR_OK) {
            return StepResult::MemoryFault;
        }
        MemoryWriteHook(engine_, UC_MEM_WRITE, address, static_cast<int>(width), 0, this);
        return advance();
    }

    if (mode == 3) {
        if (!readVector(operandReg, value)) return StepResult::MemoryFault;
    } else if ((aligned && address % width != 0) || !memory_.IsMapped(address, width, MemoryPermission::Read) ||
               uc_mem_read(engine_, address, value.data(), width) != UC_ERR_OK) {
        return StepResult::MemoryFault;
    }
    if (xorOperation) {
        Vector left{};
        if (!readVector(source, left)) return StepResult::MemoryFault;
        for (size_t i = 0; i < width; ++i) value[i] ^= left[i];
    }
    std::fill(value.begin() + width, value.end(), std::byte{});
    return writeVector(reg, value) ? advance() : StepResult::MemoryFault;
}

} // namespace xse::cpu
