#include "xse/cpu_state.hpp"

#include <cstdint>
#include <iostream>

using namespace xse::cpu;

#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "FAILED: " << #condition             \
                      << " at line " << __LINE__ << '\n';     \
            return 1;                                         \
        }                                                     \
    } while (false)

int main() {
    CPUState cpu;

    CHECK(cpu.GetRIP() == 0);
    CHECK(cpu.GetRFLAGS() == 2);

    CHECK(cpu.WriteRegister(
        GPR::RAX,
        RegisterWidth::Qword,
        0x1122334455667788ULL
    ));

    CHECK(cpu.ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 0x1122334455667788ULL);

    // 32-bit writes zero-extend.
    CHECK(cpu.WriteRegister(
        GPR::RAX,
        RegisterWidth::Dword,
        0xAABBCCDD
    ));

    CHECK(cpu.ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 0xAABBCCDDULL);

    // 16-bit writes preserve upper bits.
    CHECK(cpu.WriteRegister(
        GPR::RAX,
        RegisterWidth::Qword,
        0x1122334455667788ULL
    ));

    CHECK(cpu.WriteRegister(
        GPR::RAX,
        RegisterWidth::Word,
        0xABCD
    ));

    CHECK(cpu.ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 0x112233445566ABCDULL);

    // AH access.
    CHECK(cpu.WriteRegister(
        GPR::RAX,
        RegisterWidth::Byte,
        0xEF,
        true
    ));

    CHECK(cpu.ReadRegister(
        GPR::RAX,
        RegisterWidth::Byte,
        true
    ) == 0xEF);

    CHECK(cpu.ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 0x112233445566EFCDULL);

    // Extended registers.
    CHECK(cpu.WriteRegister(
        GPR::R15,
        RegisterWidth::Qword,
        0xDEADBEEF12345678ULL
    ));

    CHECK(cpu.ReadRegister(
        GPR::R15,
        RegisterWidth::Qword
    ) == 0xDEADBEEF12345678ULL);

    cpu.SetRIP(0x140000000ULL);
    CHECK(cpu.GetRIP() == 0x140000000ULL);

    cpu.SetRFLAGS(0);
    CHECK(cpu.GetRFLAGS() == 2);

    cpu.Reset();

    CHECK(cpu.GetRIP() == 0);
    CHECK(cpu.GetRFLAGS() == 2);

    CHECK(cpu.ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 0);

    std::cout << "All CPU State tests passed.\n";
    return 0;
}
