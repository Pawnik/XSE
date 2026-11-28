#include "xse/cpu_interpreter.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

using namespace xse::cpu;
using namespace xse::memory;

#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "FAILED: " << #condition             \
                      << " at line " << __LINE__ << '\n';     \
            return 1;                                         \
        }                                                     \
    } while (false)

int main() {
    constexpr uint64_t BASE = 0x10000;
    constexpr uint64_t PAGE = GuestMemory::PAGE_SIZE;

    GuestMemory memory;

    CHECK(memory.Map(
        BASE,
        PAGE,
        MemoryPermission::Read |
        MemoryPermission::Write |
        MemoryPermission::Execute
    ));

    CPUState state;
    state.SetRIP(BASE);

    CPUInterpreter cpu(state, memory);

    // --------------------------------------------------------
    // Original interpreter tests.
    // --------------------------------------------------------

    const std::array<std::byte, 28> basicProgram{
        std::byte{0x48}, std::byte{0xB8},
        std::byte{0x88}, std::byte{0x77},
        std::byte{0x66}, std::byte{0x55},
        std::byte{0x44}, std::byte{0x33},
        std::byte{0x22}, std::byte{0x11},

        std::byte{0xB8},
        std::byte{0x05}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},

        std::byte{0x05},
        std::byte{0x03}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},

        std::byte{0xEB}, std::byte{0x05},

        std::byte{0xB8},
        std::byte{0xFF}, std::byte{0xFF},
        std::byte{0xFF}, std::byte{0xFF},

        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, basicProgram));

    state.SetRIP(BASE);

    const RunResult basicResult = cpu.Run(100);

    CHECK(basicResult.reason == StepResult::Halted);
    CHECK(basicResult.instructionsExecuted == 5);
    CHECK(state.ReadRegister(GPR::RAX, RegisterWidth::Qword) == 8);
    CHECK(state.GetRIP() == BASE + 28);

    // --------------------------------------------------------
    // Arithmetic flags.
    // --------------------------------------------------------

    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 11> arithmeticProgram{
        std::byte{0xB8},
        std::byte{0xFF}, std::byte{0xFF},
        std::byte{0xFF}, std::byte{0xFF},

        std::byte{0x05},
        std::byte{0x01}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},

        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, arithmeticProgram));

    const RunResult arithmeticResult = cpu.Run(10);

    CHECK(arithmeticResult.reason == StepResult::Halted);
    CHECK(state.ReadRegister(GPR::RAX, RegisterWidth::Qword) == 0);

    const uint64_t flags = state.GetRFLAGS();

    CHECK((flags & (1ULL << 0)) != 0);
    CHECK((flags & (1ULL << 2)) != 0);
    CHECK((flags & (1ULL << 4)) != 0);
    CHECK((flags & (1ULL << 6)) != 0);

    // --------------------------------------------------------
    // MOV [RAX], EBX and MOV ECX, [RAX].
    // --------------------------------------------------------

    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 15> memoryProgram{
        // MOV EAX, 0x10300
        std::byte{0xB8},
        std::byte{0x00}, std::byte{0x03},
        std::byte{0x01}, std::byte{0x00},

        // MOV EBX, 0x12345678
        std::byte{0xBB},
        std::byte{0x78}, std::byte{0x56},
        std::byte{0x34}, std::byte{0x12},

        // MOV [RAX], EBX
        std::byte{0x89}, std::byte{0x18},

        // MOV ECX, [RAX]
        std::byte{0x8B}, std::byte{0x08},

        // HLT
        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, memoryProgram));

    const RunResult memoryResult = cpu.Run(20);

    CHECK(memoryResult.reason == StepResult::Halted);

    CHECK(state.ReadRegister(
        GPR::RCX,
        RegisterWidth::Dword
    ) == 0x12345678ULL);

    std::array<std::byte, 4> memoryCheck{};

    CHECK(memory.Read(BASE + 0x300, memoryCheck));

    CHECK(std::to_integer<uint8_t>(memoryCheck[0]) == 0x78);
    CHECK(std::to_integer<uint8_t>(memoryCheck[1]) == 0x56);
    CHECK(std::to_integer<uint8_t>(memoryCheck[2]) == 0x34);
    CHECK(std::to_integer<uint8_t>(memoryCheck[3]) == 0x12);

    // --------------------------------------------------------
    // A demand-paged guest range is committed when the CPU first writes it.
    // --------------------------------------------------------

    constexpr uint64_t DemandPagedBase = 0x4000000000;
    CHECK(memory.Reserve(DemandPagedBase, PAGE * 2));
    CHECK(memory.RegisterDemandPagedRange(
        DemandPagedBase,
        PAGE * 2,
        MemoryPermission::Read | MemoryPermission::Write
    ));

    state.Reset();
    state.SetRIP(BASE);
    const std::array<std::byte, 17> demandPagedProgram{
        // MOV RAX, 0x4000000000
        std::byte{0x48}, std::byte{0xB8},
        std::byte{0x00}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},
        std::byte{0x40}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},
        // MOV DWORD PTR [RAX], 0x12345678
        std::byte{0xC7}, std::byte{0x00},
        std::byte{0x78}, std::byte{0x56},
        std::byte{0x34}, std::byte{0x12},
        std::byte{0xF4}
    };
    CHECK(memory.Write(BASE, demandPagedProgram));
    const RunResult demandPagedResult = cpu.Run(20);
    CHECK(demandPagedResult.reason == StepResult::Halted);
    CHECK(memory.IsMapped(DemandPagedBase, 4, MemoryPermission::Write));
    CHECK(memory.Read(DemandPagedBase, memoryCheck));
    CHECK(std::to_integer<uint8_t>(memoryCheck[0]) == 0x78);
    CHECK(std::to_integer<uint8_t>(memoryCheck[1]) == 0x56);
    CHECK(std::to_integer<uint8_t>(memoryCheck[2]) == 0x34);
    CHECK(std::to_integer<uint8_t>(memoryCheck[3]) == 0x12);

    // --------------------------------------------------------
    // SIB: [RAX + RCX*4 + 8].
    // --------------------------------------------------------

    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 24> sibProgram{
        // MOV EAX, 0x10200
        std::byte{0xB8},
        std::byte{0x00}, std::byte{0x02},
        std::byte{0x01}, std::byte{0x00},

        // MOV ECX, 2
        std::byte{0xB9},
        std::byte{0x02}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},

        // MOV EBX, 0xAABBCCDD
        std::byte{0xBB},
        std::byte{0xDD}, std::byte{0xCC},
        std::byte{0xBB}, std::byte{0xAA},

        // MOV [RAX + RCX*4 + 8], EBX
        std::byte{0x89}, std::byte{0x5C},
        std::byte{0x88}, std::byte{0x08},

        // MOV EDX, [RAX + RCX*4 + 8]
        std::byte{0x8B}, std::byte{0x54},
        std::byte{0x88}, std::byte{0x08},

        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, sibProgram));

    const RunResult sibResult = cpu.Run(20);

    CHECK(sibResult.reason == StepResult::Halted);

    CHECK(state.ReadRegister(
        GPR::RDX,
        RegisterWidth::Dword
    ) == 0xAABBCCDDULL);

    // Target: BASE + 0x200 + 2*4 + 8 = BASE + 0x210.
    std::array<std::byte, 4> sibCheck{};

    CHECK(memory.Read(BASE + 0x210, sibCheck));

    CHECK(std::to_integer<uint8_t>(sibCheck[0]) == 0xDD);
    CHECK(std::to_integer<uint8_t>(sibCheck[1]) == 0xCC);
    CHECK(std::to_integer<uint8_t>(sibCheck[2]) == 0xBB);
    CHECK(std::to_integer<uint8_t>(sibCheck[3]) == 0xAA);

    // --------------------------------------------------------
    // REX.W: 64-bit memory store and load.
    // --------------------------------------------------------

    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 27> qwordProgram{
        // MOV RAX, 0x10380
        std::byte{0x48}, std::byte{0xB8},
        std::byte{0x80}, std::byte{0x03},
        std::byte{0x01}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},

        // MOV RCX, 0x1122334455667788
        std::byte{0x48}, std::byte{0xB9},
        std::byte{0x88}, std::byte{0x77},
        std::byte{0x66}, std::byte{0x55},
        std::byte{0x44}, std::byte{0x33},
        std::byte{0x22}, std::byte{0x11},

        // MOV [RAX], RCX
        std::byte{0x48}, std::byte{0x89}, std::byte{0x08},

        // MOV RDX, [RAX]
        std::byte{0x48}, std::byte{0x8B}, std::byte{0x10},

        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, qwordProgram));

    const RunResult qwordResult = cpu.Run(20);

    CHECK(qwordResult.reason == StepResult::Halted);

    CHECK(state.ReadRegister(
        GPR::RDX,
        RegisterWidth::Qword
    ) == 0x1122334455667788ULL);

    // --------------------------------------------------------
    // RIP-relative addressing.
    // --------------------------------------------------------

    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 7> ripProgram{
        // MOV EAX, [RIP + 0x2FA]
        std::byte{0x8B}, std::byte{0x05},
        std::byte{0xFA}, std::byte{0x02},
        std::byte{0x00}, std::byte{0x00},

        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, ripProgram));

    const std::array<std::byte, 4> ripData{
        std::byte{0xEF},
        std::byte{0xBE},
        std::byte{0xAD},
        std::byte{0xDE}
    };

    CHECK(memory.Write(BASE + 0x300, ripData));

    const RunResult ripResult = cpu.Run(10);

    CHECK(ripResult.reason == StepResult::Halted);

    CHECK(state.ReadRegister(
        GPR::RAX,
        RegisterWidth::Dword
    ) == 0xDEADBEEFULL);

    // --------------------------------------------------------
    // Extended registers through REX.R and REX.B.
    // MOV [R8], R9D; MOV R10D, [R8].
    // --------------------------------------------------------

    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 19> extendedProgram{
        // MOV R8D, 0x103A0
        std::byte{0x41}, std::byte{0xB8},
        std::byte{0xA0}, std::byte{0x03},
        std::byte{0x01}, std::byte{0x00},

        // MOV R9D, 0xCAFEBABE
        std::byte{0x41}, std::byte{0xB9},
        std::byte{0xBE}, std::byte{0xBA},
        std::byte{0xFE}, std::byte{0xCA},

        // MOV [R8], R9D
        std::byte{0x45}, std::byte{0x89}, std::byte{0x08},

        // MOV R10D, [R8]
        std::byte{0x45}, std::byte{0x8B}, std::byte{0x10},

        // HLT
        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, extendedProgram));

    const RunResult extendedResult = cpu.Run(20);

    CHECK(extendedResult.reason == StepResult::Halted);

    CHECK(state.ReadRegister(
        GPR::R10,
        RegisterWidth::Dword
    ) == 0xCAFEBABEULL);

    std::array<std::byte, 4> extendedMemoryCheck{};

    CHECK(memory.Read(BASE + 0x3A0, extendedMemoryCheck));

    CHECK(std::to_integer<uint8_t>(extendedMemoryCheck[0]) == 0xBE);
    CHECK(std::to_integer<uint8_t>(extendedMemoryCheck[1]) == 0xBA);
    CHECK(std::to_integer<uint8_t>(extendedMemoryCheck[2]) == 0xFE);
    CHECK(std::to_integer<uint8_t>(extendedMemoryCheck[3]) == 0xCA);

    // Multiple REX prefixes: the last prefix must take effect.
    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 12> multipleRexProgram{
        std::byte{0x40},
        std::byte{0x48},
        std::byte{0xB8},
        std::byte{0x88}, std::byte{0x77},
        std::byte{0x66}, std::byte{0x55},
        std::byte{0x44}, std::byte{0x33},
        std::byte{0x22}, std::byte{0x11},
        std::byte{0xF4}
    };

    CHECK(memory.Write(BASE, multipleRexProgram));

    const RunResult multipleRexResult = cpu.Run(10);

    CHECK(multipleRexResult.reason == StepResult::Halted);

    CHECK(state.ReadRegister(
        GPR::RAX,
        RegisterWidth::Qword
    ) == 0x1122334455667788ULL);

    // --------------------------------------------------------
    // Memory access fault must not advance RIP.
    // --------------------------------------------------------

    state.Reset();
    state.SetRIP(BASE);

    const std::array<std::byte, 2> faultProgram{
        std::byte{0x8B},
        std::byte{0x08}
    };

    CHECK(memory.Write(BASE, faultProgram));

    CHECK(state.WriteRegister(
        GPR::RAX,
        RegisterWidth::Qword,
        0x20000
    ));

    CHECK(cpu.Step() == StepResult::MemoryFault);
    CHECK(state.GetRIP() == BASE);

    // --------------------------------------------------------
    // Execute permission fault.
    // --------------------------------------------------------

    CHECK(memory.Protect(
        BASE,
        PAGE,
        MemoryPermission::Read | MemoryPermission::Write
    ));

    state.SetRIP(BASE);

    CHECK(cpu.Step() == StepResult::MemoryFault);
    CHECK(state.GetRIP() == BASE);

    CHECK(memory.Protect(
        BASE,
        PAGE,
        MemoryPermission::Read |
        MemoryPermission::Write |
        MemoryPermission::Execute
    ));

    // --------------------------------------------------------
    // Invalid opcode.
    // --------------------------------------------------------

    const std::array<std::byte, 2> invalidProgram{
        std::byte{0x0F}, std::byte{0x0B} // UD2
    };

    CHECK(memory.Write(BASE, invalidProgram));

    state.SetRIP(BASE);

    CHECK(cpu.Step() == StepResult::InvalidOpcode);
    CHECK(state.GetRIP() == BASE);

    // --------------------------------------------------------
    // INT3.
    // --------------------------------------------------------

    const std::array<std::byte, 1> breakpointProgram{
        std::byte{0xCC}
    };

    CHECK(memory.Write(BASE, breakpointProgram));

    state.SetRIP(BASE);

    CHECK(cpu.Step() == StepResult::Breakpoint);
    CHECK(state.GetRIP() == BASE + 1);

    // --------------------------------------------------------
    // Instruction budget.
    // --------------------------------------------------------

    const std::array<std::byte, 2> nopProgram{
        std::byte{0x90},
        std::byte{0x90}
    };

    CHECK(memory.Write(BASE, nopProgram));

    state.SetRIP(BASE);

    const RunResult budgetResult = cpu.Run(1);

    CHECK(budgetResult.reason == StepResult::InstructionLimit);
    CHECK(budgetResult.instructionsExecuted == 1);
    CHECK(state.GetRIP() == BASE + 1);

    const RunResult zeroBudgetResult = cpu.Run(0);

    CHECK(zeroBudgetResult.reason == StepResult::InstructionLimit);
    CHECK(zeroBudgetResult.instructionsExecuted == 0);

    const uint8_t vectorProgram[]{
        0xC5, 0xFC, 0x10, 0x01,       // VMOVUPS YMM0, [RCX]
        0xC5, 0xFC, 0x11, 0x02,       // VMOVUPS [RDX], YMM0
        0xC5, 0xF8, 0x77,             // VZEROUPPER
        0xC5, 0xFC, 0x11, 0x42, 0x20, // VMOVUPS [RDX+32], YMM0
        0xC5, 0xFC, 0x10, 0x01,       // VMOVUPS YMM0, [RCX]
        0xC5, 0xF8, 0x57, 0xC0,       // VXORPS XMM0, XMM0, XMM0
        0xC5, 0xFC, 0x11, 0x42, 0x40, // VMOVUPS [RDX+64], YMM0
        0xF4
    };
    constexpr uint64_t Input = BASE + 0x101;
    constexpr uint64_t Output = BASE + 0x201;
    std::array<std::byte, 32> input{};
    input.fill(std::byte{0xA5});
    CHECK(memory.Write(BASE, std::as_bytes(std::span(vectorProgram))));
    CHECK(memory.Write(Input, input));
    state.SetRIP(BASE);
    state.WriteRegister(GPR::RCX, RegisterWidth::Qword, Input);
    state.WriteRegister(GPR::RDX, RegisterWidth::Qword, Output);
    const auto vectors = cpu.Run(20);
    CHECK(vectors.reason == StepResult::Halted && vectors.instructionsExecuted == 8);
    std::array<std::byte, 32> output{};
    CHECK(memory.Read(Output, output) && output == input);
    std::fill(input.begin() + 16, input.end(), std::byte{});
    CHECK(memory.Read(Output + 32, output) && output == input);
    const std::array<std::byte, 32> zero{};
    CHECK(memory.Read(Output + 64, output) && output == zero);

    std::cout << "All CPU Decoder v2 tests passed.\n";
    return 0;
}
