#include "xse/cpu_interpreter.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <limits>

namespace xse::cpu {
namespace {

constexpr std::array<int, 16> AddressRegisters{
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
    UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
    UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
};

using Vector = std::array<std::byte, 32>;

uint64_t LoadU64(const std::byte* p) {
    uint64_t value{};
    std::memcpy(&value, p, sizeof(value));
    return value;
}

uint32_t LoadU32(const std::byte* p) {
    uint32_t value{};
    std::memcpy(&value, p, sizeof(value));
    return value;
}

float LoadF32(const std::byte* p) {
    float value{};
    std::memcpy(&value, p, sizeof(value));
    return value;
}

void StoreF32(std::byte* p, float value) {
    std::memcpy(p, &value, sizeof(value));
}
void StoreU64(std::byte* p, uint64_t value) {
    std::memcpy(p, &value, sizeof(value));
}

void StoreU32(std::byte* p, uint32_t value) {
    std::memcpy(p, &value, sizeof(value));
}

bool AddSigned(uint64_t& address, int64_t displacement) {
    if (displacement >= 0) {
        const auto amount = static_cast<uint64_t>(displacement);
        if (address > UINT64_MAX - amount) return false;
        address += amount;
    } else {
        const auto amount = static_cast<uint64_t>(-(displacement + 1)) + 1;
        if (address < amount) return false;
        address -= amount;
    }
    return true;
}

} // namespace

StepResult CPUInterpreter::ExecuteVectorInstruction(uint64_t pc) {
    using memory::MemoryPermission;

    std::array<uint8_t, 15> code{};
    constexpr size_t Page = memory::GuestMemory::PAGE_SIZE;

    size_t available = std::min<uint64_t>(code.size(), Page - pc % Page);
    if (available < code.size() &&
        pc <= UINT64_MAX - available &&
        memory_.IsMapped(pc + available, 1, MemoryPermission::Execute)) {
        available = code.size();
    }

    if (available < 4 ||
        uc_mem_read(engine_, pc, code.data(), available) != UC_ERR_OK) {
        return StepResult::InvalidOpcode;
    }

    const bool vex3 = code[0] == 0xC4;
    const bool vex2 = code[0] == 0xC5;

    if (!vex3 && !vex2) return StepResult::InvalidOpcode;
    if (vex3 && available < 5) return StepResult::InvalidOpcode;

    const uint8_t vex1 = code[1];
    
    const uint8_t prefix = vex3 ? code[2] : code[1];

    const uint8_t map = vex3 ? (vex1 & 0x1F) : 1;
    if (map < 1 || map > 3) return StepResult::InvalidOpcode;

    const uint8_t invertedExtensions = static_cast<uint8_t>(~vex1);
    const uint8_t regExtension = (invertedExtensions >> 4) & 8;
    const uint8_t baseExtension = vex3 ? ((invertedExtensions >> 2) & 8) : 0;
    const uint8_t indexExtension = vex3 ? ((invertedExtensions >> 3) & 8) : 0;

    const uint8_t vvvv = static_cast<uint8_t>((~prefix >> 3) & 0x0F);
    const uint8_t mandatory = prefix & 3;
    const bool ymm = (prefix & 4) != 0;
    const size_t width = ymm ? 32 : 16;

    size_t offset = vex3 ? 3 : 2;
    if (offset >= available) return StepResult::InvalidOpcode;

    const uint8_t opcode = code[offset++];

    if (opcode == 0x77 && map == 1 && mandatory == 0 &&
        vvvv == 0 && !ymm && vex2) {
        for (uint8_t reg = 0; reg < 16; ++reg) {
            Vector value{};
            if (!ReadRegister(UC_X86_REG_YMM0 + reg, value))
                return StepResult::MemoryFault;
            std::fill(value.begin() + 16, value.end(), std::byte{});
            if (!WriteRegister(UC_X86_REG_YMM0 + reg, value))
                return StepResult::MemoryFault;
        }

        const uint64_t next = pc + offset;
        return uc_reg_write(engine_, UC_X86_REG_RIP, &next) == UC_ERR_OK
            ? StepResult::Executed : StepResult::MemoryFault;
    }

    if (offset >= available) return StepResult::InvalidOpcode;

    const uint8_t modrm = code[offset++];
    const uint8_t mode = modrm >> 6;
    const uint8_t reg = ((modrm >> 3) & 7) | regExtension;
    const uint8_t rm = modrm & 7;

    uint64_t address = 0;
    bool memoryOperand = mode != 3;

    if (memoryOperand) {
        uint8_t addressBase = rm;
        uint8_t index = 4;
        uint8_t scale = 0;
        bool hasSib = false;

        if (rm == 4) {
            if (offset >= available) return StepResult::InvalidOpcode;
            const uint8_t sib = code[offset++];
            hasSib = true;
            addressBase = sib & 7;
            index = ((sib >> 3) & 7) | indexExtension;
            scale = sib >> 6;
        }

        const bool noBase = mode == 0 && addressBase == 5;

        if (!noBase) {
            if (uc_reg_read(
                engine_,
                AddressRegisters[addressBase | baseExtension],
                &address
            ) != UC_ERR_OK) {
                return StepResult::MemoryFault;
            }
        }

        if (hasSib && index != 4) {
            uint64_t indexValue = 0;
            if (uc_reg_read(
                engine_,
                AddressRegisters[index],
                &indexValue
            ) != UC_ERR_OK) {
                return StepResult::MemoryFault;
            }

            address += indexValue << scale;
        }

        const size_t displacementSize =
            mode == 1 ? 1 : ((mode == 2 || noBase) ? 4 : 0);

        if (offset + displacementSize > available)
            return StepResult::InvalidOpcode;

        const bool ripRelative = noBase && !hasSib;

        if (ripRelative) {
            address = pc + offset + displacementSize;
        }

        if (displacementSize == 1) {
            const int64_t displacement =
                std::bit_cast<int8_t>(code[offset]);
            if (!AddSigned(address, displacement))
                return StepResult::MemoryFault;
        } else if (displacementSize == 4) {
            uint32_t raw = 0;
            for (size_t i = 0; i < 4; ++i)
                raw |= uint32_t(code[offset + i]) << (i * 8);

            const int64_t displacement = std::bit_cast<int32_t>(raw);
            if (!AddSigned(address, displacement))
                return StepResult::MemoryFault;
        }

        offset += displacementSize;
    }

    const uint8_t operandReg = rm | baseExtension;

    const auto readRegister = [&](uint8_t index, Vector& output) {
        return ReadRegister(UC_X86_REG_YMM0 + index, output);
    };

    const auto writeRegister = [&](uint8_t index, const Vector& input) {
        return WriteRegister(UC_X86_REG_YMM0 + index, input);
    };

    const auto readMemory = [&](uint64_t target, size_t size, Vector& output) {
        if (!memory_.IsMapped(target, size, MemoryPermission::Read))
            return false;
        return uc_mem_read(engine_, target, output.data(), size) == UC_ERR_OK;
    };

    const auto readRmVector = [&](size_t size, Vector& output) {
        if (!memoryOperand)
            return readRegister(operandReg, output);
        return readMemory(address, size, output);
    };

    const auto advance = [&]() {
        const uint64_t next = pc + offset;
        return uc_reg_write(engine_, UC_X86_REG_RIP, &next) == UC_ERR_OK
            ? StepResult::Executed : StepResult::MemoryFault;
    };

       // VPMOVSXBQ: VEX.128/256.66.0F38.W0 22 /r
   // Sign-extends 2 or 4 packed bytes into 64-bit integer lanes.
   if (map == 2 && mandatory == 1 && opcode == 0x22) {
       const size_t lanes = width / 8;
       Vector source{};
       Vector result{};

       if (!readRmVector(lanes, source))
           return StepResult::MemoryFault;

       for (size_t lane = 0; lane < lanes; ++lane) {
           const int64_t value = static_cast<int8_t>(
               std::to_integer<uint8_t>(source[lane])
           );

           std::memcpy(
               result.data() + lane * 8,
               &value,
               sizeof(value)
           );
       }

       return writeRegister(reg, result)
           ? advance() : StepResult::MemoryFault;
   }

   // VPCMPGTQ: VEX.128/256.66.0F38.W0 37 /r
   // Signed comparison of packed 64-bit integers.
   if (map == 2 && mandatory == 1 && opcode == 0x37) {
       Vector left{};
       Vector right{};
       Vector result{};

       if (!readRegister(vvvv, left) ||
           !readRmVector(width, right)) {
           return StepResult::MemoryFault;
       }

       for (size_t lane = 0; lane < width / 8; ++lane) {
           int64_t a = 0;
           int64_t b = 0;

           std::memcpy(&a, left.data() + lane * 8, sizeof(a));
           std::memcpy(&b, right.data() + lane * 8, sizeof(b));

           const uint64_t value = (a > b)
               ? UINT64_MAX
               : UINT64_C(0);

           std::memcpy(
               result.data() + lane * 8,
               &value,
               sizeof(value)
           );
       }

       return writeRegister(reg, result)
           ? advance() : StepResult::MemoryFault;
   }
// VPCMPEQD: VEX.128/256.66.0F.WIG 76 /r
   // Compares packed unsigned 32-bit integers.
   // Destination = (vvvv == r/m) ? 0xFFFFFFFF : 0.
   if (map == 1 && mandatory == 1 && opcode == 0x76) {
       if (vvvv > 15)
           return StepResult::InvalidOpcode;

       Vector source1{};
       Vector source2{};

       if (!readRegister(vvvv, source1) ||
           !readRmVector(width, source2)) {
           return StepResult::MemoryFault;
       }

       Vector result{};

       for (size_t lane = 0; lane < width / 4; ++lane) {
           uint32_t a = 0;
           uint32_t b = 0;

           std::memcpy(&a, source1.data() + lane * 4, sizeof(a));
           std::memcpy(&b, source2.data() + lane * 4, sizeof(b));

           const uint32_t value = (a == b) ? UINT32_MAX : 0;

           std::memcpy(
               result.data() + lane * 4,
               &value,
               sizeof(value)
           );
       }

       return writeRegister(reg, result)
           ? advance() : StepResult::MemoryFault;
   }
      // VBROADCASTSD: VEX.128/256.66.0F38.W0 19 /r
   // Broadcasts the low 64-bit value to every 64-bit destination lane.
   if (map == 2 && mandatory == 1 && opcode == 0x19) {
       Vector source{};

       if (!readRmVector(8, source))
           return StepResult::MemoryFault;

       Vector result{};

       uint64_t value = 0;
       std::memcpy(&value, source.data(), sizeof(value));

       for (size_t lane = 0; lane < width / 8; ++lane) {
           std::memcpy(
               result.data() + lane * 8,
               &value,
               sizeof(value)
           );
       }

       return writeRegister(reg, result)
           ? advance() : StepResult::MemoryFault;
   }
// VBROADCASTSS: VEX.128/256.66.0F38.W0 18 /r
    // Broadcasts one 32-bit float into every destination lane.
    if (map == 2 && mandatory == 1 && opcode == 0x18) {
        if (vvvv != 0)
            return StepResult::InvalidOpcode;

        Vector scalar{};

        if (memoryOperand) {
            if (!readMemory(address, 4, scalar))
                return StepResult::MemoryFault;
        } else {
            Vector source{};
            if (!readRegister(operandReg, source))
                return StepResult::MemoryFault;
            std::copy_n(source.begin(), 4, scalar.begin());
        }

        Vector result{};
        for (size_t lane = 0; lane < width / 4; ++lane) {
            std::copy_n(
                scalar.begin(),
                4,
                result.begin() + lane * 4
            );
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }
    // VBROADCASTF128 / VBROADCASTI128: broadcast 128-bit memory block.
    if (map == 2 && mandatory == 1 &&
        (opcode == 0x1A || opcode == 0x5A)) {

        if (!ymm || !memoryOperand || vvvv != 0)
            return StepResult::InvalidOpcode;

        Vector source{};
        if (!readMemory(address, 16, source))
            return StepResult::MemoryFault;

        Vector result{};
        std::copy_n(source.begin(), 16, result.begin());
        std::copy_n(source.begin(), 16, result.begin() + 16);

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }
    // VPBROADCASTB: VEX.128/256.66.0F38.W0 78 /r
    // Broadcasts one byte into every byte of the destination vector.
    if (map == 2 && mandatory == 1 && opcode == 0x78) {
        if (vvvv != 0)
            return StepResult::InvalidOpcode;

        Vector scalar{};

        if (memoryOperand) {
            if (!readMemory(address, 1, scalar))
                return StepResult::MemoryFault;
        } else {
            if (!readRegister(operandReg, scalar))
                return StepResult::MemoryFault;
        }

        std::fill_n(scalar.begin(), width, scalar[0]);

        return writeRegister(reg, scalar)
            ? advance() : StepResult::MemoryFault;
    }
    // VPBROADCASTQ: VEX.256.66.0F38.W0 59 /r
    // Broadcasts one 64-bit value into every 64-bit lane.
    if (map == 2 && mandatory == 1 && opcode == 0x59) {
        if (vvvv != 0) return StepResult::InvalidOpcode;

        Vector scalar{};
        if (memoryOperand) {
            if (!readMemory(address, 8, scalar))
                return StepResult::MemoryFault;
        } else {
            Vector source{};
            if (!readRegister(operandReg, source))
                return StepResult::MemoryFault;
            std::copy_n(source.begin(), 8, scalar.begin());
        }

        const uint64_t value = LoadU64(scalar.data());
        Vector result{};

        for (size_t lane = 0; lane < width / 8; ++lane)
            StoreU64(result.data() + lane * 8, value);

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPADDQ: VEX.128/256.66.0F.WIG D4 /r
    // Destination = VEX.vvvv + r/m, modulo 2^64 per lane.
    if (map == 1 && mandatory == 1 && opcode == 0xD4) {
        Vector left{};
        Vector right{};

        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        Vector result{};
        for (size_t lane = 0; lane < width / 8; ++lane) {
            const uint64_t a = LoadU64(left.data() + lane * 8);
            const uint64_t b = LoadU64(right.data() + lane * 8);
            StoreU64(result.data() + lane * 8, a + b);
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPADDD: modulo 32-bit integer addition.
    if (map == 1 && mandatory == 1 && opcode == 0xFE) {
        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) || !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 4; ++lane) {
            StoreU32(
                result.data() + lane * 4,
                LoadU32(left.data() + lane * 4) +
                    LoadU32(right.data() + lane * 4)
            );
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPADDW / VPSUBW: modulo 16-bit integer arithmetic.
    if (map == 1 && mandatory == 1 &&
        (opcode == 0xFD || opcode == 0xF9)) {
        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) || !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 2; ++lane) {
            uint16_t first = 0;
            uint16_t second = 0;
            std::memcpy(&first, left.data() + lane * 2, sizeof(first));
            std::memcpy(&second, right.data() + lane * 2, sizeof(second));
            const uint16_t value = opcode == 0xFD
                ? static_cast<uint16_t>(first + second)
                : static_cast<uint16_t>(first - second);
            std::memcpy(result.data() + lane * 2, &value, sizeof(value));
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPMOVSXBW: sign-extend packed bytes into 16-bit integer lanes.
    if (map == 2 && mandatory == 1 && opcode == 0x20) {
        if (vvvv != 0) {
            return StepResult::InvalidOpcode;
        }

        Vector source{}, result{};
        if (!readRmVector(width / 2, source)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 2; ++lane) {
            const int16_t value = static_cast<int8_t>(
                std::to_integer<uint8_t>(source[lane])
            );
            std::memcpy(result.data() + lane * 2, &value, sizeof(value));
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPMOVSXBD: sign-extend packed bytes into 32-bit integer lanes.
    if (map == 2 && mandatory == 1 && opcode == 0x21) {
        if (vvvv != 0) {
            return StepResult::InvalidOpcode;
        }

        Vector source{}, result{};
        if (!readRmVector(width / 4, source)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 4; ++lane) {
            const int32_t value = static_cast<int8_t>(
                std::to_integer<uint8_t>(source[lane])
            );
            std::memcpy(result.data() + lane * 4, &value, sizeof(value));
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPMOVZXWD: zero-extend packed words into 32-bit integer lanes.
    if (map == 2 && mandatory == 1 && opcode == 0x33) {
        if (vvvv != 0) {
            return StepResult::InvalidOpcode;
        }

        Vector source{}, result{};
        if (!readRmVector(width / 2, source)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 4; ++lane) {
            uint16_t value = 0;
            std::memcpy(&value, source.data() + lane * 2, sizeof(value));
            StoreU32(result.data() + lane * 4, value);
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPMASKMOVD store: write a dword only if the corresponding mask lane
    // has its sign bit set.
    if (map == 2 && mandatory == 1 && opcode == 0x8E) {
        if (!memoryOperand) {
            return StepResult::InvalidOpcode;
        }

        Vector data{}, mask{};
        if (!readRegister(reg, data) || !readRegister(vvvv, mask)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 4; ++lane) {
            if ((LoadU32(mask.data() + lane * 4) & 0x80000000u) == 0) {
                continue;
            }

            const uint64_t target = address + lane * 4;
            if (target < address ||
                !memory_.IsMapped(target, 4, MemoryPermission::Write) ||
                uc_mem_write(engine_, target, data.data() + lane * 4, 4) != UC_ERR_OK) {
                return StepResult::MemoryFault;
            }
            MemoryWriteHook(engine_, UC_MEM_WRITE, target, 4, 0, this);
        }

        return advance();
    }

    // VPSLLD imm8: each dword in r/m is shifted left by an immediate count.
    if (map == 1 && mandatory == 1 && opcode == 0x72) {
        if (reg != 6 || offset >= available) {
            return StepResult::InvalidOpcode;
        }

        const uint8_t count = code[offset++];
        Vector source{}, result{};
        if (!readRmVector(width, source)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 4; ++lane) {
            const uint32_t value = count >= 32 ? 0 :
                LoadU32(source.data() + lane * 4) << count;
            StoreU32(result.data() + lane * 4, value);
        }

        return writeRegister(operandReg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VPBROADCASTW: broadcast one 16-bit integer to every lane.
    if (map == 2 && mandatory == 1 && opcode == 0x79) {
        if (vvvv != 0) {
            return StepResult::InvalidOpcode;
        }

        Vector source{}, result{};
        if (!readRmVector(2, source)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 2; ++lane) {
            std::copy_n(source.begin(), 2, result.begin() + lane * 2);
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // VPERMQ: VEX.256.66.0F3A.W1 00 /r ib
    // Each two-bit immediate field selects one source qword.
    if (map == 3 && mandatory == 1 && opcode == 0x00) {
        if (!ymm || vvvv != 0 || offset >= available)
            return StepResult::InvalidOpcode;

        const uint8_t control = code[offset++];
        Vector source{};

        if (!readRmVector(32, source))
            return StepResult::MemoryFault;

        Vector result{};
        for (size_t lane = 0; lane < 4; ++lane) {
            const size_t selected = (control >> (lane * 2)) & 3;
            std::copy_n(
                source.begin() + selected * 8,
                8,
                result.begin() + lane * 8
            );
        }

        return writeRegister(reg, result) ? advance() : StepResult::MemoryFault;
    }

    // XSE_AVX2_INTEGER_BATCH

    // VPSUBQ: packed 64-bit subtraction.
    if (map == 1 && mandatory == 1 && opcode == 0xFB) {
        Vector left{}, right{}, result{};

        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right))
            return StepResult::MemoryFault;

        for (size_t i = 0; i < width; i += 8) {
            StoreU64(result.data() + i,
                LoadU64(left.data() + i) -
                LoadU64(right.data() + i));
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VPXOR: packed bitwise XOR.
    if (map == 1 && mandatory == 1 && opcode == 0xEF) {
        Vector left{}, right{}, result{};

        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right))
            return StepResult::MemoryFault;

        for (size_t i = 0; i < width; ++i) {
            result[i] = left[i] ^ right[i];
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VPOR: packed bitwise OR.
    if (map == 1 && mandatory == 1 && opcode == 0xEB) {
        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) || !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        for (size_t index = 0; index < width; ++index) {
            result[index] = left[index] | right[index];
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VPACKSSDW: signed saturating dword-to-word packing.
    if (map == 1 && mandatory == 1 && opcode == 0x6B) {
        Vector left{}, right{}, result{};

        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right))
            return StepResult::MemoryFault;

        for (size_t half = 0; half < width; half += 16) {
            for (size_t lane = 0; lane < 4; ++lane) {
                int32_t value = 0;
                std::memcpy(&value, left.data() + half + lane * 4, 4);

                const int16_t packed = static_cast<int16_t>(
                    std::clamp<int64_t>(
                        value, INT16_MIN, INT16_MAX));

                std::memcpy(
                    result.data() + half + lane * 2,
                    &packed, 2
                );
            }

            for (size_t lane = 0; lane < 4; ++lane) {
                int32_t value = 0;
                std::memcpy(&value, right.data() + half + lane * 4, 4);

                const int16_t packed = static_cast<int16_t>(
                    std::clamp<int64_t>(
                        value, INT16_MIN, INT16_MAX));

                std::memcpy(
                    result.data() + half + 8 + lane * 2,
                    &packed, 2
                );
            }
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VPACKSSWB: signed saturating word-to-byte packing.
    if (map == 1 && mandatory == 1 && opcode == 0x63) {
        Vector left{}, right{}, result{};

        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right))
            return StepResult::MemoryFault;

        for (size_t half = 0; half < width; half += 16) {
            for (size_t lane = 0; lane < 8; ++lane) {
                int16_t value = 0;
                std::memcpy(&value, left.data() + half + lane * 2, 2);

                const int8_t packed = static_cast<int8_t>(
                    std::clamp<int>(value, INT8_MIN, INT8_MAX));

                std::memcpy(
                    result.data() + half + lane,
                    &packed, 1
                );
            }

            for (size_t lane = 0; lane < 8; ++lane) {
                int16_t value = 0;
                std::memcpy(&value, right.data() + half + lane * 2, 2);

                const int8_t packed = static_cast<int8_t>(
                    std::clamp<int>(value, INT8_MIN, INT8_MAX));

                std::memcpy(
                    result.data() + half + 8 + lane,
                    &packed, 1
                );
            }
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VPSHUFLW, VPSHUFHW and VPSHUFD share opcode 0x70.  The pp field
    // selects F2, F3 and 66 respectively.  All three operate independently
    // on the 128-bit lanes of a YMM destination.
    if (map == 1 && opcode == 0x70 &&
        (mandatory == 1 || mandatory == 2 || mandatory == 3)) {
        if (offset >= available)
            return StepResult::InvalidOpcode;

        // VEX.vvvv is reserved for this opcode and must decode to 0.
        if (vvvv != 0)
            return StepResult::InvalidOpcode;

        const uint8_t control = code[offset++];
        Vector source{}, result{};

        if (!readRmVector(width, source))
            return StepResult::MemoryFault;

        for (size_t half = 0; half < width; half += 16) {
            if (mandatory == 1) { // VPSHUFD, 4 dwords per 128-bit lane.
                for (size_t lane = 0; lane < 4; ++lane) {
                    const size_t selected = (control >> (lane * 2)) & 3;
                    std::copy_n(
                        source.begin() + half + selected * 4,
                        4,
                        result.begin() + half + lane * 4
                    );
                }
            } else {
                const size_t shuffledStart = mandatory == 3 ? 0 : 8;
                const size_t copiedStart = mandatory == 3 ? 8 : 0;

                for (size_t lane = 0; lane < 4; ++lane) {
                    const size_t selected = (control >> (lane * 2)) & 3;
                    std::copy_n(
                        source.begin() + half + shuffledStart + selected * 2,
                        2,
                        result.begin() + half + shuffledStart + lane * 2
                    );
                }

                std::copy_n(
                    source.begin() + half + copiedStart,
                    8,
                    result.begin() + half + copiedStart
                );
            }
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VMOVD r32, xmm: extract low 32 bits into a general register.
    if (map == 1 && mandatory == 2 && opcode == 0x7E &&
        !memoryOperand && !ymm) {
        Vector source{};

        if (!readRegister(reg, source))
            return StepResult::MemoryFault;

        uint32_t value = 0;
        std::memcpy(&value, source.data(), sizeof(value));

        const uint64_t extended = value;

        return uc_reg_write(
            engine_,
            AddressRegisters[operandReg],
            &extended
        ) == UC_ERR_OK
            ? advance() : StepResult::MemoryFault;
    }

    // VPEXTRB / VPEXTRW: extract a byte or word from an XMM register.
    if (map == 3 && mandatory == 1 &&
        (opcode == 0x14 || opcode == 0x15)) {
        if (offset >= available)
            return StepResult::InvalidOpcode;

        const uint8_t immediate = code[offset++];
        const size_t elementSize = opcode == 0x14 ? 1 : 2;
        const size_t elementCount = 16 / elementSize;
        const size_t selected = immediate & (elementCount - 1);

        Vector source{};

        if (!readRegister(reg, source))
            return StepResult::MemoryFault;

        uint32_t value = 0;
        std::memcpy(
            &value,
            source.data() + selected * elementSize,
            elementSize
        );

        if (memoryOperand) {
            if (!memory_.IsMapped(
                    address, elementSize, MemoryPermission::Write))
                return StepResult::MemoryFault;

            if (uc_mem_write(
                    engine_, address, &value, elementSize) != UC_ERR_OK)
                return StepResult::MemoryFault;
        } else {
            const uint64_t extended = value;

            if (uc_reg_write(
                    engine_,
                    AddressRegisters[operandReg],
                    &extended) != UC_ERR_OK)
                return StepResult::MemoryFault;
        }

        return advance();
    }

    // VEXTRACTI128: extract one 128-bit half from a YMM register.
    if (map == 3 && mandatory == 1 && opcode == 0x39) {
        if (!ymm || offset >= available)
            return StepResult::InvalidOpcode;

        const uint8_t immediate = code[offset++];
        Vector source{}, result{};

        if (!readRegister(reg, source))
            return StepResult::MemoryFault;

        const size_t half = (immediate & 1) ? 16 : 0;
        std::copy_n(source.begin() + half, 16, result.begin());

        if (memoryOperand) {
            if (!memory_.IsMapped(address, 16, MemoryPermission::Write))
                return StepResult::MemoryFault;

            if (uc_mem_write(
                    engine_, address, result.data(), 16) != UC_ERR_OK)
                return StepResult::MemoryFault;

            return advance();
        }

        return writeRegister(operandReg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VPBROADCASTD: broadcast one 32-bit integer to all lanes.
    if (map == 2 && mandatory == 1 && opcode == 0x58) {
        Vector source{}, result{};

        if (!readRmVector(4, source))
            return StepResult::MemoryFault;

        for (size_t lane = 0; lane < width / 4; ++lane) {
            std::copy_n(
                source.begin(), 4,
                result.begin() + lane * 4
            );
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }
    // XSE_AVX_SCALAR_BATCH

    // Scalar FMA3: SS variants share the FMA opcode family.
    if (map == 2 && mandatory == 1 &&
        (opcode == 0x99 || opcode == 0x9B ||
         opcode == 0x9D || opcode == 0x9F ||
         opcode == 0xA9 || opcode == 0xAB ||
         opcode == 0xAD || opcode == 0xAF ||
         opcode == 0xB9 || opcode == 0xBB ||
         opcode == 0xBD || opcode == 0xBF)) {

        Vector destination{}, source1{}, source2{};
        if (!readRegister(reg, destination) ||
            !readRegister(vvvv, source1) ||
            !readRmVector(4, source2)) {
            return StepResult::MemoryFault;
        }

        const unsigned form = opcode & 0xF0;
        const bool subtract = (opcode & 0x02) != 0;
        const bool negateProduct = (opcode & 0x04) != 0;

        float d = LoadF32(destination.data());
        float a = LoadF32(source1.data());
        float b = LoadF32(source2.data());

        float x{}, y{}, z{};
        if (form == 0x90) {
            x = d; y = b; z = a;
        } else if (form == 0xA0) {
            x = a; y = d; z = b;
        } else {
            x = a; y = b; z = d;
        }

        if (negateProduct) x = -x;
        if (subtract) z = -z;

        Vector result = source1;
        StoreF32(result.data(), std::fma(x, y, z));
        std::fill(result.begin() + 16, result.end(), std::byte{});

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VMULSS / VDIVSS.
    if (map == 1 && mandatory == 2 &&
        (opcode == 0x59 || opcode == 0x5E)) {

        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) ||
            !readRmVector(4, right)) {
            return StepResult::MemoryFault;
        }

        result = left;
        const float a = LoadF32(left.data());
        const float b = LoadF32(right.data());

        StoreF32(result.data(),
            opcode == 0x59 ? a * b : a / b);

        std::fill(result.begin() + 16, result.end(), std::byte{});
        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VROUNDSS: immediate rounding mode.
    if (map == 3 && mandatory == 1 && opcode == 0x0A) {
        if (offset >= available)
            return StepResult::InvalidOpcode;

        const uint8_t control = code[offset++];
        Vector source1{}, source2{}, result{};

        if (!readRegister(vvvv, source1) ||
            !readRmVector(4, source2)) {
            return StepResult::MemoryFault;
        }

        const float value = LoadF32(source2.data());
        float rounded{};

        switch (control & 3) {
        case 0:
            rounded = std::nearbyint(value);
            break;
        case 1:
            rounded = std::floor(value);
            break;
        case 2:
            rounded = std::ceil(value);
            break;
        default:
            rounded = std::trunc(value);
            break;
        }

        result = source1;
        StoreF32(result.data(), rounded);
        std::fill(result.begin() + 16, result.end(), std::byte{});

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }
    // XSE_AVX_FMA3_BATCH
    // FMA3 packed single precision: all 132/213/231 variants.
    if (map == 2 && mandatory == 1 &&
        (opcode == 0x98 || opcode == 0x9A ||
         opcode == 0x9C || opcode == 0x9E ||
         opcode == 0xA8 || opcode == 0xAA ||
         opcode == 0xAC || opcode == 0xAE ||
         opcode == 0xB8 || opcode == 0xBA ||
         opcode == 0xBC || opcode == 0xBE)) {

        Vector destination{}, source1{}, source2{};
        if (!readRegister(reg, destination) ||
            !readRegister(vvvv, source1) ||
            !readRmVector(width, source2)) {
            return StepResult::MemoryFault;
        }

        const unsigned form = opcode & 0xF0;
        const bool subtract = (opcode & 0x02) != 0;
        const bool negateProduct = (opcode & 0x04) != 0;

        for (size_t i = 0; i < width; i += 4) {
            float d = LoadF32(destination.data() + i);
            float a = LoadF32(source1.data() + i);
            float b = LoadF32(source2.data() + i);

            float x{}, y{}, z{};
            if (form == 0x90) {       // 132
                x = d; y = b; z = a;
            } else if (form == 0xA0) { // 213
                x = a; y = d; z = b;
            } else {                  // 231
                x = a; y = b; z = d;
            }

            if (negateProduct) x = -x;
            if (subtract) z = -z;

            StoreF32(destination.data() + i, std::fma(x, y, z));
        }

        std::fill(destination.begin() + width, destination.end(), std::byte{});
        return writeRegister(reg, destination)
            ? advance() : StepResult::MemoryFault;
    }

    // VBLENDVPS: VEX.128/256.66.0F3A 4A /r ib
    // Select each 32-bit lane using the sign bit of the corresponding mask lane.
    if (map == 3 && mandatory == 1 && opcode == 0x4A) {
        if (offset >= available)
            return StepResult::InvalidOpcode;

        const uint8_t immediate = code[offset++];
        const uint8_t maskRegister = (immediate >> 4) & 0x0F;

        Vector left{}, right{}, mask{}, result{};

        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right) ||
            !readRegister(maskRegister, mask)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width; lane += 4) {
            const bool selectRight =
                (std::to_integer<uint8_t>(mask[lane + 3]) & 0x80) != 0;

            const Vector& selected = selectRight ? right : left;
            std::copy_n(selected.begin() + lane, 4,
                        result.begin() + lane);
        }

        std::fill(result.begin() + width, result.end(), std::byte{});
        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }
    // VBLENDPS: VEX.256.66.0F3A.W0 0C /r ib
    if (map == 3 && mandatory == 1 && opcode == 0x0C) {
        if (offset >= available) return StepResult::InvalidOpcode;
        const uint8_t mask = code[offset++];

        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        for (size_t lane = 0; lane < width / 4; ++lane) {
            const Vector& selected =
                ((mask >> lane) & 1) ? right : left;
            std::copy_n(selected.begin() + lane * 4, 4,
                        result.begin() + lane * 4);
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VEX.0F arithmetic and shuffle instructions.
    if (map == 1 && opcode == 0x59 && mandatory == 0) {
        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        for (size_t i = 0; i < width; i += 4) {
            StoreF32(result.data() + i,
                LoadF32(left.data() + i) *
                LoadF32(right.data() + i));
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VHADDPS: horizontal pairwise addition.
    if (map == 1 && opcode == 0x7C && mandatory == 3) {
        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        for (size_t half = 0; half < width; half += 16) {
            for (size_t pair = 0; pair < 2; ++pair) {
                const size_t out = half + pair * 4;
                const size_t in = half + pair * 8;
                StoreF32(result.data() + out,
                    LoadF32(left.data() + in) +
                    LoadF32(left.data() + in + 4));
            }

            for (size_t pair = 0; pair < 2; ++pair) {
                const size_t out = half + 8 + pair * 4;
                const size_t in = half + pair * 8;
                StoreF32(result.data() + out,
                    LoadF32(right.data() + in) +
                    LoadF32(right.data() + in + 4));
            }
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VRSQRTPS: reciprocal square root estimate.
    if (map == 1 && opcode == 0x52 && mandatory == 0) {
        if (vvvv != 0) return StepResult::InvalidOpcode;

        Vector source{}, result{};
        if (!readRmVector(width, source))
            return StepResult::MemoryFault;

        for (size_t i = 0; i < width; i += 4) {
            const float value = LoadF32(source.data() + i);
            const float output =
                value == 0.0f ? std::numeric_limits<float>::infinity()
                : (value < 0.0f ? std::numeric_limits<float>::quiet_NaN()
                               : 1.0f / std::sqrt(value));
            StoreF32(result.data() + i, output);
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VSHUFPS: immediate selects two lanes from each input per 128-bit lane.
    if (map == 1 && opcode == 0xC6 && mandatory == 0) {
        if (offset >= available) return StepResult::InvalidOpcode;
        const uint8_t control = code[offset++];

        Vector left{}, right{}, result{};
        if (!readRegister(vvvv, left) ||
            !readRmVector(width, right)) {
            return StepResult::MemoryFault;
        }

        for (size_t half = 0; half < width; half += 16) {
            const size_t selectors[4] = {
                control & 3,
                (control >> 2) & 3,
                (control >> 4) & 3,
                (control >> 6) & 3
            };

            for (size_t lane = 0; lane < 4; ++lane) {
                const Vector& input = lane < 2 ? left : right;
                const size_t sourceLane =
                    selectors[lane] + (lane < 2 ? 0 : 0);
                std::copy_n(
                    input.begin() + half + sourceLane * 4,
                    4,
                    result.begin() + half + lane * 4
                );
            }
        }

        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VCVTSI2SS: signed 32-bit integer to scalar float.
    if (map == 1 && opcode == 0x2A && mandatory == 2) {
        Vector result{};
        if (!readRegister(vvvv, result))
            return StepResult::MemoryFault;

        int32_t integer{};
        if (memoryOperand) {
            Vector raw{};
            if (!readMemory(address, 4, raw))
                return StepResult::MemoryFault;
            std::memcpy(&integer, raw.data(), sizeof(integer));
        } else {
            uint64_t raw{};
            if (uc_reg_read(engine_, AddressRegisters[operandReg], &raw)
                != UC_ERR_OK) {
                return StepResult::MemoryFault;
            }
            integer = static_cast<int32_t>(raw);
        }

        StoreF32(result.data(), static_cast<float>(integer));
        std::fill(result.begin() + 16, result.end(), std::byte{});
        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    // VMOVSS scalar load/store, preserving upper lanes on register loads.
    if (map == 1 && opcode == 0x10 && mandatory == 2) {
        Vector result{};
        if (!readRegister(vvvv, result))
            return StepResult::MemoryFault;

        Vector scalar{};
        if (memoryOperand) {
            if (!readMemory(address, 4, scalar))
                return StepResult::MemoryFault;
        } else {
            if (!readRegister(operandReg, scalar))
                return StepResult::MemoryFault;
        }

        std::copy_n(scalar.begin(), 4, result.begin());
        std::fill(result.begin() + 16, result.end(), std::byte{});
        return writeRegister(reg, result)
            ? advance() : StepResult::MemoryFault;
    }

    if (map == 1 && opcode == 0x11 && mandatory == 2) {
        Vector source{};
        if (!readRegister(reg, source))
            return StepResult::MemoryFault;

        if (memoryOperand) {
            if (!memory_.IsMapped(address, 4, MemoryPermission::Write)) {
                constexpr uint64_t pageSize = memory::GuestMemory::PAGE_SIZE;
                const uint64_t page = address & ~(pageSize - 1);
                if (!memory_.CommitDemandPage(page) || !SyncMemoryToEngine())
                    return StepResult::MemoryFault;
            }

            if (!memory_.IsMapped(address, 4, MemoryPermission::Write) ||
                uc_mem_write(engine_, address, source.data(), 4) != UC_ERR_OK) {
                return StepResult::MemoryFault;
            }

            MemoryWriteHook(engine_, UC_MEM_WRITE, address, 4, 0, this);
            return advance();
        }

        Vector destination{};
        if (!readRegister(operandReg, destination))
            return StepResult::MemoryFault;
        std::copy_n(source.begin(), 4, destination.begin());
        return writeRegister(operandReg, destination)
            ? advance() : StepResult::MemoryFault;
    }
    // Existing VEX.0F vector operations.
    if (map != 1) return StepResult::InvalidOpcode;

    const bool floatingMove = mandatory <= 1 &&
        (opcode == 0x10 || opcode == 0x11 ||
         opcode == 0x28 || opcode == 0x29);

    const bool integerMove =
        (mandatory == 1 || mandatory == 2) &&
        (opcode == 0x6F || opcode == 0x7F);

    const bool xorOperation = mandatory <= 1 && opcode == 0x57;

    if (!floatingMove && !integerMove && !xorOperation)
        return StepResult::InvalidOpcode;

    if (!xorOperation && vvvv != 0)
        return StepResult::InvalidOpcode;

    const bool store =
        opcode == 0x11 || opcode == 0x29 || opcode == 0x7F;

    const bool aligned =
        opcode == 0x28 || opcode == 0x29 ||
        (integerMove && mandatory == 1);

    Vector value{};

    if (store) {
        if (!readRegister(reg, value))
            return StepResult::MemoryFault;

        if (!memoryOperand) {
            std::fill(value.begin() + width, value.end(), std::byte{});
            return writeRegister(operandReg, value)
                ? advance() : StepResult::MemoryFault;
        }

        if (aligned && address % width != 0) {
            return StepResult::MemoryFault;
        }

        if (width == 0 ||
            static_cast<uint64_t>(width - 1) > UINT64_MAX - address) {
            return StepResult::MemoryFault;
        }

        if (!memory_.IsMapped(address, width, MemoryPermission::Write)) {
            constexpr uint64_t pageSize = memory::GuestMemory::PAGE_SIZE;
            const uint64_t lastAddress =
                address + static_cast<uint64_t>(width) - 1;
            const uint64_t firstPage = address & ~(pageSize - 1);
            const uint64_t lastPage = lastAddress & ~(pageSize - 1);

            for (uint64_t page = firstPage;; page += pageSize) {
                if (!memory_.IsMapped(
                        page, 1, MemoryPermission::Write) &&
                    !memory_.CommitDemandPage(page)) {
                    return StepResult::MemoryFault;
                }

                if (page == lastPage) {
                    break;
                }

                if (page > UINT64_MAX - pageSize) {
                    return StepResult::MemoryFault;
                }
            }

            if (!SyncMemoryToEngine()) {
                return StepResult::MemoryFault;
            }
        }

        if (!memory_.IsMapped(address, width, MemoryPermission::Write) ||
            uc_mem_write(engine_, address, value.data(), width) != UC_ERR_OK) {
            return StepResult::MemoryFault;
        }

        MemoryWriteHook(
            engine_, UC_MEM_WRITE, address,
            static_cast<int>(width), 0, this
        );

        return advance();
    }

    if (memoryOperand) {
        if ((aligned && address % width != 0) ||
            !readMemory(address, width, value)) {
            return StepResult::MemoryFault;
        }
    } else if (!readRegister(operandReg, value)) {
        return StepResult::MemoryFault;
    }

    if (xorOperation) {
        Vector left{};
        if (!readRegister(vvvv, left))
            return StepResult::MemoryFault;

        for (size_t i = 0; i < width; ++i)
            value[i] ^= left[i];
    }

    std::fill(value.begin() + width, value.end(), std::byte{});

    return writeRegister(reg, value)
        ? advance() : StepResult::MemoryFault;
}

} // namespace xse::cpu

