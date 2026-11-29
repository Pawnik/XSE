#include <algorithm>

#include "xse\cpu_state.hpp"

namespace xse::cpu {

CPUState::CPUState() {
    Reset();
}

void CPUState::Reset() {
    gpr_.fill(0);
    for (auto& reg : ymm_) reg.fill(std::byte{0});

    rip_ = 0;
    rflags_ = RESERVED_RFLAGS_BIT;
}

uint64_t CPUState::ReadRegister(
    GPR reg,
    RegisterWidth width,
    bool highByte
) const {
    const auto index = static_cast<uint8_t>(reg);

    if (index >= gpr_.size()) {
        return 0;
    }

    const uint64_t value = gpr_[index];

    switch (width) {
        case RegisterWidth::Byte:
            return highByte
                ? ((value >> 8) & 0xFFULL)
                : (value & 0xFFULL);

        case RegisterWidth::Word:
            return value & 0xFFFFULL;

        case RegisterWidth::Dword:
            return value & 0xFFFFFFFFULL;

        case RegisterWidth::Qword:
            return value;

        default:
            return 0;
    }
}

bool CPUState::WriteRegister(
    GPR reg,
    RegisterWidth width,
    uint64_t value,
    bool highByte
) {
    const auto index = static_cast<uint8_t>(reg);

    if (index >= gpr_.size()) {
        return false;
    }

    uint64_t& destination = gpr_[index];

    switch (width) {
        case RegisterWidth::Byte:
            if (highByte) {
                destination =
                    (destination & ~0xFF00ULL) |
                    ((value & 0xFFULL) << 8);
            } else {
                destination =
                    (destination & ~0xFFULL) |
                    (value & 0xFFULL);
            }
            return true;

        case RegisterWidth::Word:
            destination =
                (destination & ~0xFFFFULL) |
                (value & 0xFFFFULL);
            return true;

        case RegisterWidth::Dword:
            destination = value & 0xFFFFFFFFULL;
            return true;

        case RegisterWidth::Qword:
            destination = value;
            return true;

        default:
            return false;
    }
}

uint64_t CPUState::GetRIP() const {
    return rip_;
}

void CPUState::SetRIP(uint64_t value) {
    rip_ = value;
}

uint64_t CPUState::GetRFLAGS() const {
    return rflags_;
}

void CPUState::SetRFLAGS(uint64_t value) {
    rflags_ = value | RESERVED_RFLAGS_BIT;
}

bool CPUState::ReadVectorRegister(uint32_t index, std::span<std::byte> output) const {
    if (index >= ymm_.size() || output.size() > ymm_[index].size()) return false;
    std::copy_n(ymm_[index].begin(), output.size(), output.begin());
    return true;
}

bool CPUState::WriteVectorRegister(uint32_t index, std::span<const std::byte> input) {
    if (index >= ymm_.size() || input.size() > ymm_[index].size()) return false;
    std::copy(input.begin(), input.end(), ymm_[index].begin());
    return true;
}

}
