#include "xse/cpu_interpreter.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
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
    // Bounded INT3 continuation must resume at the next instruction.
    // --------------------------------------------------------

    const std::array<std::byte, 8> continuedBreakpointProgram{
        std::byte{0xCC},                   // INT3
        std::byte{0xB8},                   // MOV EAX, 42
        std::byte{0x2A}, std::byte{0x00},
        std::byte{0x00}, std::byte{0x00},
        std::byte{0xF4},                   // HLT
        std::byte{0x90}
    };
    CHECK(memory.Write(BASE, continuedBreakpointProgram));
    state.Reset();
    state.SetRIP(BASE);
    cpu.SetContinueBreakpoints(true);
    const auto continuedBreakpointResult = cpu.Run(10);
    CHECK(continuedBreakpointResult.reason == StepResult::Halted);
    CHECK(state.ReadRegister(GPR::RAX, RegisterWidth::Dword) == 42);
    CHECK(cpu.ContinuedBreakpointCount() == 1);
    cpu.SetContinueBreakpoints(false);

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

    // AVX2 opcode 0x70 uses pp, not the opcode, to distinguish the three
    // shuffle forms.  This includes the title's C4 41 7F 70 FF E8 encoding.
    std::array<std::byte, 32> shuffleInput{};
    for (size_t index = 0; index < shuffleInput.size(); ++index) {
        shuffleInput[index] = static_cast<std::byte>(index);
    }
    CHECK(memory.Write(Input, shuffleInput));

    const uint8_t shuffleLowProgram[]{
        0xC5, 0xFE, 0x6F, 0x01,             // VMOVDQU YMM0, [RCX]
        0xC5, 0xFF, 0x70, 0xC0, 0xE8,       // VPSHUFLW YMM0, YMM0, 0xE8
        0xC5, 0xFE, 0x7F, 0x02,             // VMOVDQU [RDX], YMM0
        0xF4
    };
    CHECK(memory.Write(BASE, std::as_bytes(std::span(shuffleLowProgram))));
    state.SetRIP(BASE);
    CHECK(cpu.Run(20).reason == StepResult::Halted);
    CHECK(memory.Read(Output, output));
    for (size_t half = 0; half < output.size(); half += 16) {
        CHECK(output[half] == shuffleInput[half]);
        CHECK(output[half + 2] == shuffleInput[half + 4]);
        CHECK(output[half + 4] == shuffleInput[half + 4]);
        CHECK(output[half + 6] == shuffleInput[half + 6]);
        for (size_t byte = 8; byte < 16; ++byte) {
            CHECK(output[half + byte] == shuffleInput[half + byte]);
        }
    }

    // Exact six-byte instruction that stopped the title at RVA 0x24716C2.
    const uint8_t titleShuffleProgram[]{
        0xC4, 0x61, 0x7E, 0x6F, 0x39,       // VMOVDQU YMM15, [RCX]
        0xC4, 0x41, 0x7F, 0x70, 0xFF, 0xE8, // VPSHUFLW YMM15, YMM15, 0xE8
        0xC4, 0x61, 0x7E, 0x7F, 0x3A,       // VMOVDQU [RDX], YMM15
        0xF4
    };
    CHECK(memory.Write(BASE, std::as_bytes(std::span(titleShuffleProgram))));
    state.SetRIP(BASE);
    CHECK(cpu.Run(20).reason == StepResult::Halted);
    CHECK(memory.Read(Output, output));
    CHECK(output[0] == shuffleInput[0]);
    CHECK(output[2] == shuffleInput[4]);
    CHECK(output[4] == shuffleInput[4]);
    CHECK(output[6] == shuffleInput[6]);

    const uint8_t shuffleHighProgram[]{
        0xC5, 0xFE, 0x6F, 0x01,             // VMOVDQU YMM0, [RCX]
        0xC5, 0xFE, 0x70, 0xC0, 0x1B,       // VPSHUFHW YMM0, YMM0, 0x1B
        0xC5, 0xFE, 0x7F, 0x02,             // VMOVDQU [RDX], YMM0
        0xF4
    };
    CHECK(memory.Write(BASE, std::as_bytes(std::span(shuffleHighProgram))));
    state.SetRIP(BASE);
    CHECK(cpu.Run(20).reason == StepResult::Halted);
    CHECK(memory.Read(Output, output));
    for (size_t half = 0; half < output.size(); half += 16) {
        for (size_t byte = 0; byte < 8; ++byte) {
            CHECK(output[half + byte] == shuffleInput[half + byte]);
        }
        CHECK(output[half + 8] == shuffleInput[half + 14]);
        CHECK(output[half + 10] == shuffleInput[half + 12]);
        CHECK(output[half + 12] == shuffleInput[half + 10]);
        CHECK(output[half + 14] == shuffleInput[half + 8]);
    }

    const uint8_t shuffleDwordProgram[]{
        0xC5, 0xFE, 0x6F, 0x01,             // VMOVDQU YMM0, [RCX]
        0xC5, 0xFD, 0x70, 0xC0, 0x1B,       // VPSHUFD YMM0, YMM0, 0x1B
        0xC5, 0xFE, 0x7F, 0x02,             // VMOVDQU [RDX], YMM0
        0xF4
    };
    CHECK(memory.Write(BASE, std::as_bytes(std::span(shuffleDwordProgram))));
    state.SetRIP(BASE);
    CHECK(cpu.Run(20).reason == StepResult::Halted);
    CHECK(memory.Read(Output, output));
    for (size_t half = 0; half < output.size(); half += 16) {
        CHECK(output[half] == shuffleInput[half + 12]);
        CHECK(output[half + 4] == shuffleInput[half + 8]);
        CHECK(output[half + 8] == shuffleInput[half + 4]);
        CHECK(output[half + 12] == shuffleInput[half]);
    }

    // The next game block widens bytes, broadcasts a word, then uses packed
    // 16-bit add/subtract instructions in a loop.
    const uint8_t integerWordProgram[]{
        0xC5, 0xFE, 0x6F, 0x01,             // VMOVDQU YMM0, [RCX]
        0xC4, 0xE2, 0x7D, 0x20, 0xC8,       // VPMOVSXBW YMM1, XMM0
        0xC4, 0xE2, 0x7D, 0x79, 0xD0,       // VPBROADCASTW YMM2, XMM0
        0xC5, 0xF5, 0xFD, 0xDA,             // VPADDW YMM3, YMM1, YMM2
        0xC5, 0xE5, 0xF9, 0xE2,             // VPSUBW YMM4, YMM3, YMM2
        0xC5, 0xFE, 0x7F, 0x22,             // VMOVDQU [RDX], YMM4
        0xF4
    };
    CHECK(memory.Write(BASE, std::as_bytes(std::span(integerWordProgram))));
    state.SetRIP(BASE);
    CHECK(cpu.Run(30).reason == StepResult::Halted);
    CHECK(memory.Read(Output, output));
    for (size_t lane = 0; lane < 16; ++lane) {
        int16_t actual = 0;
        std::memcpy(&actual, output.data() + lane * 2, sizeof(actual));
        CHECK(actual == static_cast<int8_t>(std::to_integer<uint8_t>(shuffleInput[lane])));
    }

    // VPOR is the next vector operation reached by the title after the
    // widened lookup-table initialization above.
    const uint8_t orProgram[]{
        0xC5, 0xFE, 0x6F, 0x01,             // VMOVDQU YMM0, [RCX]
        0xC5, 0xFE, 0x6F, 0x0A,             // VMOVDQU YMM1, [RDX]
        0xC5, 0xFD, 0xEB, 0xD1,             // VPOR YMM2, YMM0, YMM1
        0xC5, 0xFE, 0x7F, 0x12,             // VMOVDQU [RDX], YMM2
        0xF4
    };
    std::array<std::byte, 32> orInput{};
    orInput.fill(std::byte{0xA0});
    CHECK(memory.Write(Input, shuffleInput));
    CHECK(memory.Write(Output, orInput));
    CHECK(memory.Write(BASE, std::as_bytes(std::span(orProgram))));
    state.SetRIP(BASE);
    CHECK(cpu.Run(20).reason == StepResult::Halted);
    CHECK(memory.Read(Output, output));
    for (size_t index = 0; index < output.size(); ++index) {
        CHECK(output[index] == (shuffleInput[index] | orInput[index]));
    }

    // AVX2 conversion and integer operations used by the following allocator
    // initialization loop in the title.
    const uint8_t conversionProgram[]{
        0xC5, 0xFE, 0x6F, 0x01,             // VMOVDQU YMM0, [RCX]
        0xC4, 0xE2, 0x7D, 0x21, 0xC8,       // VPMOVSXBD YMM1, XMM0
        0xC5, 0xF5, 0xFE, 0xD1,             // VPADDD YMM2, YMM1, YMM1
        0xC5, 0xFD, 0x72, 0xF2, 0x01,       // VPSLLD YMM2, 1
        0xC5, 0xED, 0x6B, 0xD2,             // VPACKSSDW YMM2, YMM2, YMM2
        0xC4, 0xE2, 0x7D, 0x33, 0xDA,       // VPMOVZXWD YMM3, XMM2
        0xC5, 0xFE, 0x7F, 0x1A,             // VMOVDQU [RDX], YMM3
        0xF4
    };
    std::array<std::byte, 32> conversionInput{};
    conversionInput[0] = std::byte{0x80};
    conversionInput[1] = std::byte{0xFF};
    conversionInput[2] = std::byte{0x00};
    conversionInput[3] = std::byte{0x01};
    conversionInput[4] = std::byte{0x02};
    conversionInput[5] = std::byte{0x7F};
    CHECK(memory.Write(Input, conversionInput));
    CHECK(memory.Write(BASE, std::as_bytes(std::span(conversionProgram))));
    state.SetRIP(BASE);
    CHECK(cpu.Run(30).reason == StepResult::Halted);
    CHECK(memory.Read(Output, output));
    for (size_t lane = 0; lane < 8; ++lane) {
        uint32_t actual = 0;
        std::memcpy(&actual, output.data() + lane * 4, sizeof(actual));
        const auto expected = static_cast<uint32_t>(static_cast<uint16_t>(
            static_cast<int16_t>(
                static_cast<int8_t>(std::to_integer<uint8_t>(conversionInput[lane % 4])) * 4
            )
        ));
        CHECK(actual == expected);
    }

    // F16C VCVTPS2PH: XMM6 -> four truncated binary16 values in XMM0.
    const uint8_t vcvtps2phProgram[]{
        0xC4, 0xE3, 0x79, 0x1D, 0xF0, 0x03,
        0xF4
    };

    const std::array<float, 4> halfInput{
        1.5f, -2.25f, 65504.0f, 0.3333f
    };

    CHECK(memory.Write(
        BASE,
        std::as_bytes(std::span(vcvtps2phProgram))
    ));

    state.Reset();
    state.SetRIP(BASE);

    CHECK(state.WriteVectorRegister(
        6,
        std::as_bytes(std::span(halfInput))
    ));

    const auto halfResult = cpu.Run(10);
    CHECK(halfResult.reason == StepResult::Halted);

    std::array<std::byte, 16> vectorOutput{};
    CHECK(state.ReadVectorRegister(0, vectorOutput));

    std::array<uint16_t, 8> halfValues{};
    std::memcpy(halfValues.data(), vectorOutput.data(), vectorOutput.size());

    CHECK(halfValues[0] == 0x3E00); // 1.5
    CHECK(halfValues[1] == 0xC080); // -2.25
    CHECK(halfValues[2] == 0x7BFF); // 65504
    CHECK(halfValues[3] == 0x3555); // truncation of 0.3333

    for (size_t i = 4; i < halfValues.size(); ++i)
        CHECK(halfValues[i] == 0);
    // AVX2 VINSERTI128: verify both immediate-selected halves.
    const std::array<uint8_t, 32> insertBase{
        0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23,
        24, 25, 26, 27, 28, 29, 30, 31
    };

    const std::array<uint8_t, 16> insertSource{
        0xA0, 0xA1, 0xA2, 0xA3,
        0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xAB,
        0xAC, 0xAD, 0xAE, 0xAF
    };

    const uint8_t insertUpperProgram[]{
        0xC4, 0xE3, 0x45, 0x38, 0xF6, 0x01,
        0xF4
    };

    const uint8_t insertLowerProgram[]{
        0xC4, 0xE3, 0x45, 0x38, 0xF6, 0x00,
        0xF4
    };

    std::array<std::byte, 32> insertBaseBytes{};
    std::array<std::byte, 16> insertSourceBytes{};

    for (size_t i = 0; i < insertBase.size(); ++i)
        insertBaseBytes[i] = static_cast<std::byte>(insertBase[i]);

    for (size_t i = 0; i < insertSource.size(); ++i)
        insertSourceBytes[i] = static_cast<std::byte>(insertSource[i]);

    const auto runInsertTest = [&](const uint8_t* program,
                                   size_t insertedHalf) {
        CHECK(memory.Write(
            BASE,
            std::as_bytes(std::span(program, size_t{7}))
        ));

        state.Reset();
        state.SetRIP(BASE);

        CHECK(state.WriteVectorRegister(7, insertBaseBytes));
        CHECK(state.WriteVectorRegister(6, insertSourceBytes));

        const auto result = cpu.Run(10);
        CHECK(result.reason == StepResult::Halted);

        std::array<std::byte, 32> actual{};
        CHECK(state.ReadVectorRegister(6, actual));

        for (size_t i = 0; i < 32; ++i) {
            const size_t sourceIndex =
                i >= insertedHalf * 16 &&
                i < (insertedHalf + 1) * 16
                    ? i - insertedHalf * 16
                    : i;

            const uint8_t expected =
                (i >= insertedHalf * 16 &&
                 i < (insertedHalf + 1) * 16)
                    ? insertSource[sourceIndex]
                    : insertBase[i];

            CHECK(actual[i] == static_cast<std::byte>(expected));
        }
    };

    runInsertTest(insertUpperProgram, 1);
    runInsertTest(insertLowerProgram, 0);

    // AVX VINSERTF128: same lane insertion semantics as VINSERTI128.
    const uint8_t insertFloatUpperProgram[]{
        0xC4, 0xE3, 0x45, 0x18, 0xF6, 0x01,
        0xF4
    };

    const uint8_t insertFloatLowerProgram[]{
        0xC4, 0xE3, 0x45, 0x18, 0xF6, 0x00,
        0xF4
    };

    runInsertTest(insertFloatUpperProgram, 1);
    runInsertTest(insertFloatLowerProgram, 0);
    // VPCMPEQQ packed 64-bit test.
    const uint8_t pcmpeqqProgram[] = {
        0xC4, 0xE2, 0x4D, 0x29, 0xF5,
        0xF4
    };

    const std::array<uint64_t, 4> pcmpeqqLeft{
        0x1122334455667788ULL,
        0xAABBCCDDEEFF0011ULL,
        0x123456789ABCDEF0ULL,
        0xFFFFFFFFFFFFFFFFULL
    };

    const std::array<uint64_t, 4> pcmpeqqRight{
        0x1122334455667788ULL,
        0xAABBCCDDEEFF0010ULL,
        0x123456789ABCDEF0ULL,
        0x0000000000000000ULL
    };

    CHECK(memory.Write(
        BASE,
        std::as_bytes(std::span(pcmpeqqProgram))
    ));

    state.Reset();
    state.SetRIP(BASE);

    CHECK(state.WriteVectorRegister(
        6, std::as_bytes(std::span(pcmpeqqLeft))
    ));
    CHECK(state.WriteVectorRegister(
        5, std::as_bytes(std::span(pcmpeqqRight))
    ));

    const auto pcmpeqqResult = cpu.Run(10);
    CHECK(pcmpeqqResult.reason == StepResult::Halted);

    std::array<std::byte, 32> pcmpeqqOutput{};
    CHECK(state.ReadVectorRegister(6, pcmpeqqOutput));

    std::array<uint64_t, 4> pcmpeqqValues{};
    std::memcpy(
        pcmpeqqValues.data(),
        pcmpeqqOutput.data(),
        pcmpeqqOutput.size()
    );

    CHECK(pcmpeqqValues[0] == UINT64_MAX);
    CHECK(pcmpeqqValues[1] == 0);
    CHECK(pcmpeqqValues[2] == UINT64_MAX);
    CHECK(pcmpeqqValues[3] == 0);
    std::cout << "All CPU Decoder v2 tests passed.\n";
    return 0;
}
