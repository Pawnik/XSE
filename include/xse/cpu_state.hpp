
#pragma once

#include <array>
#include <cstdint>


#include <cstddef>
#include <span>
namespace xse::cpu {

enum class RegisterWidth : uint8_t {
    Byte = 8,
    Word = 16,
    Dword = 32,
    Qword = 64
};

enum class GPR : uint8_t {
    RAX = 0,
    RCX = 1,
    RDX = 2,
    RBX = 3,
    RSP = 4,
    RBP = 5,
    RSI = 6,
    RDI = 7,
    R8  = 8,
    R9  = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15
};

class CPUState {
public:
    static constexpr uint64_t RESERVED_RFLAGS_BIT = 1ULL << 1;

    CPUState();

    void Reset();

    uint64_t ReadRegister(
        GPR reg,
        RegisterWidth width,
        bool highByte = false
    ) const;

    bool WriteRegister(
        GPR reg,
        RegisterWidth width,
        uint64_t value,
        bool highByte = false
    );

    uint64_t GetRIP() const;
    void SetRIP(uint64_t value);

    uint64_t GetRFLAGS() const;
    void SetRFLAGS(uint64_t value);

    bool ReadVectorRegister(uint32_t index, std::span<std::byte> output) const;
    bool WriteVectorRegister(uint32_t index, std::span<const std::byte> input);
private:
    std::array<uint64_t, 16> gpr_{};
    std::array<std::array<std::byte, 32>, 16> ymm_{};

    uint64_t rip_ = 0;
    uint64_t rflags_ = RESERVED_RFLAGS_BIT;
};

}
