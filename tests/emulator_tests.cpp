#include "xse/emulator.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "FAILED: " << #condition             \
                      << " at line " << __LINE__ << '\n';     \
            return 1;                                         \
        }                                                     \
    } while (false)

int main() {
    using namespace xse;
    using namespace xse::cpu;
    using namespace xse::memory;

    constexpr uint64_t BASE = 0x10000;
    constexpr uint64_t PAGE = GuestMemory::PAGE_SIZE;

    Emulator emulator;

    CHECK(emulator.MapMemory(
        BASE,
        PAGE,
        MemoryPermission::Read |
        MemoryPermission::Write |
        MemoryPermission::Execute
    ));

    const std::array<std::byte, 11> program{
        // MOV EAX, 40
        std::byte{0xB8},
        std::byte{0x28}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},

        // ADD EAX, 2
        std::byte{0x05},
        std::byte{0x02}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},

        // HLT
        std::byte{0xF4}
    };

    CHECK(emulator.LoadProgram(BASE, program));

    emulator.SetEntryPoint(BASE);

    const RunResult result = emulator.Run(100);

    CHECK(result.reason == StepResult::Halted);
    CHECK(result.instructionsExecuted == 3);

    CHECK(emulator.GetCPUState().ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 42);

    CHECK(emulator.GetCPUState().GetRIP() == BASE + program.size());

    // Reset CPU state.
    emulator.Reset();

    CHECK(emulator.GetCPUState().GetRIP() == 0);

    CHECK(emulator.GetCPUState().ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 0);

    // Empty programs must be rejected.
    const std::array<std::byte, 0> emptyProgram{};

    CHECK(!emulator.LoadProgram(BASE, emptyProgram));

    // Unmapped program memory must reject loading.
    CHECK(!emulator.LoadProgram(0x900000, program));

    std::cout << "All Emulator Core tests passed.\n";
    return 0;
}