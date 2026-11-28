#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <string_view>

#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "FAILED: " << #condition             \
                      << " at line " << __LINE__ << '\n';     \
            return 1;                                         \
        }                                                     \
    } while (false)

namespace {

int TestGuestKernelImports() {
    using namespace xse;
    using namespace xse::cpu;
    using namespace xse::memory;

    constexpr uint64_t Exit = 0x10000;
    constexpr uint64_t Stack = 0x20000;
    constexpr uint64_t StackPointer = Stack + GuestMemory::PAGE_SIZE - 0x48;
    constexpr uint64_t Output = Stack + 0x100;
    constexpr uint64_t ThreadIdOutput = Output + 4;
    constexpr uint64_t ThreadPayload = Output + 8;
    constexpr uint64_t CurrentProcess = UINT64_MAX;
    constexpr std::string_view ProcessApi = "api-ms-win-core-processthreads-l1-1-2.dll";
    constexpr std::string_view ErrorApi = "api-ms-win-core-errorhandling-l1-1-0.dll";
    constexpr std::string_view ThreadApi = "api-ms-win-core-processthreads-l1-1-0.dll";
    constexpr std::string_view WaitApi = "api-ms-win-core-synch-l1-2-0.dll";
    constexpr std::string_view HandleApi = "api-ms-win-core-handle-l1-1-0.dll";
    const std::array halt{std::byte{0xF4}};
    Emulator emulator;

    const auto prepare = [&] {
        return emulator.MapMemory(Exit, GuestMemory::PAGE_SIZE,
                   MemoryPermission::Read | MemoryPermission::Write | MemoryPermission::Execute) &&
               emulator.LoadProgram(Exit, halt) &&
               emulator.MapMemory(Stack, GuestMemory::PAGE_SIZE,
                   MemoryPermission::Read | MemoryPermission::Write) &&
               emulator.GetMemory().Write(StackPointer, std::as_bytes(std::span(&Exit, 1)));
    };

    const auto invoke = [&](std::string_view library, std::string_view name, uint64_t first,
                            uint64_t second) -> std::optional<uint64_t> {
        const auto address = emulator.GetModuleManager().Resolve(library, name);
        if (!address) {
            return std::nullopt;
        }

        auto& cpu = emulator.GetCPUState();
        cpu.WriteRegister(GPR::RSP, RegisterWidth::Qword, StackPointer);
        cpu.WriteRegister(GPR::RCX, RegisterWidth::Qword, first);
        cpu.WriteRegister(GPR::RDX, RegisterWidth::Qword, second);
        emulator.SetEntryPoint(*address);
        if (emulator.Run(32).reason != StepResult::Halted) {
            return std::nullopt;
        }
        return cpu.ReadRegister(GPR::RAX, RegisterWidth::Qword);
    };

    const auto call = [&](std::string_view library, std::string_view name, uint64_t expected,
                          uint64_t first = 0, uint64_t second = 0) {
        return invoke(library, name, first, second) == expected;
    };
    const auto readDword = [&](uint32_t expected, uint64_t address) {
        uint32_t flag = UINT32_MAX;
        return emulator.GetMemory().Read(address, std::as_writable_bytes(std::span(&flag, 1))) &&
               flag == expected;
    };

    CHECK(prepare());
    CHECK(call("xmem.dll", "XMemIsToolsMemAvailable", 0));
    constexpr std::string_view ProcessorApi = "api-ms-win-core-processthreads-l1-1-1.dll";
    CHECK(call(ProcessorApi, "IsProcessorFeaturePresent", 1, 10)); // SSE2
    CHECK(call(ProcessorApi, "IsProcessorFeaturePresent", 0, 23)); // Win32 fast fail
    CHECK(call(ProcessorApi, "IsProcessorFeaturePresent", 0, UINT32_MAX));
    CHECK(call(ProcessApi, "GetCurrentProcess", CurrentProcess));
    CHECK(call(ProcessApi, "SetProcessPriorityBoost", 0, 0, 1));
    CHECK(call(ErrorApi, "GetLastError", 6));
    CHECK(call(ProcessApi, "GetProcessPriorityBoost", 1, CurrentProcess, Output) && readDword(0, Output));
    CHECK(call(ProcessApi, "SetProcessPriorityBoost", 1, CurrentProcess, 1));
    CHECK(call(ProcessApi, "GetProcessPriorityBoost", 1, CurrentProcess, Output) && readDword(1, Output));
    CHECK(call(ErrorApi, "GetLastError", 6)); // Successful calls preserve the last error.
    CHECK(call(ProcessApi, "GetProcessPriorityBoost", 0, CurrentProcess, 0));
    CHECK(call(ErrorApi, "GetLastError", 998));
    CHECK(call(ProcessApi, "SetProcessPriorityBoost", 1, CurrentProcess));
    CHECK(call(ProcessApi, "GetProcessPriorityBoost", 1, CurrentProcess, Output) && readDword(0, Output));
    CHECK(call(ProcessApi, "SetProcessPriorityBoost", 1, CurrentProcess, 1));

    emulator.Reset();
    CHECK(prepare());
    CHECK(call(ProcessApi, "GetProcessPriorityBoost", 1, CurrentProcess, Output) && readDword(0, Output));
    CHECK(call(ErrorApi, "GetLastError", 0));

    constexpr uint64_t Worker = Exit + 16;
    const uint8_t workerCode[]{
        0xC7, 0x01, 123, 0, 0, 0, // MOV DWORD PTR [RCX], 123
        0xB8, 42, 0, 0, 0,        // MOV EAX, 42
        0xC3                     // RET
    };
    CHECK(emulator.LoadProgram(Worker, std::as_bytes(std::span(workerCode))));
    auto& cpu = emulator.GetCPUState();
    cpu.WriteRegister(GPR::R8, RegisterWidth::Qword, Worker);
    cpu.WriteRegister(GPR::R9, RegisterWidth::Qword, ThreadPayload);
    const uint64_t stackArguments[]{4, ThreadIdOutput}; // CREATE_SUSPENDED, lpThreadId
    CHECK(emulator.GetMemory().Write(StackPointer + 0x28, std::as_bytes(std::span(stackArguments))));

    const auto thread = invoke(ThreadApi, "CreateThread", 0, 0);
    CHECK(thread && *thread != 0);
    CHECK(readDword(0, ThreadPayload));
    CHECK(call(WaitApi, "WaitForSingleObject", 258, *thread, 0));
    CHECK(call(ThreadApi, "GetExitCodeThread", 1, *thread, Output) && readDword(259, Output));
    const auto regions = emulator.GetMemory().GetReservedRegionCount();
    CHECK(call(ThreadApi, "ResumeThread", 1, *thread));
    CHECK(readDword(123, ThreadPayload));
    CHECK(emulator.GetMemory().GetReservedRegionCount() + 2 == regions);
    CHECK(call(WaitApi, "WaitForSingleObject", 0, *thread, 0));
    CHECK(call(ThreadApi, "GetExitCodeThread", 1, *thread, Output) && readDword(42, Output));
    CHECK(call(HandleApi, "CloseHandle", 1, *thread));
    CHECK(call(ThreadApi, "GetExitCodeThread", 0, *thread, Output));
    return 0;
}

int TestPriorityBoostScheduling() {
    using namespace xse::kernel;
    KernelThreadManager threads;
    ThreadCreateInfo info;
    info.entryPoint = 0x140001000;
    info.stackBase = 0x100000;
    info.stackSize = 0x1000;
    const auto first = threads.CreateThread(info);
    info.stackBase += info.stackSize;
    const auto second = threads.CreateThread(info);
    CHECK(first != 0 && second != 0);

    const auto waitForBoth = [&](ThreadId running) {
        return threads.CurrentThread() == running && threads.BeginWait(running) &&
               threads.ScheduleNext() == second && threads.BeginWait(second);
    };

    CHECK(threads.ScheduleNext() == first);
    threads.SetCurrentLastError(42);
    CHECK(waitForBoth(first));
    CHECK(threads.EndWait(first, false)); // A timeout doesn't apply a boost.
    CHECK(threads.EndWait(second));
    CHECK(threads.ScheduleNext() == second);
    CHECK(threads.GetCurrentLastError() == 0);
    CHECK(threads.ScheduleNext() == first); // The boosted quantum has elapsed.
    CHECK(threads.GetCurrentLastError() == 42);

    threads.SetProcessPriorityBoostDisabled(true);
    CHECK(waitForBoth(first));
    CHECK(threads.EndWait(first, false));
    CHECK(threads.EndWait(second));
    CHECK(threads.ScheduleNext() == first);

    threads.SetProcessPriorityBoostDisabled(false);
    CHECK(waitForBoth(first));
    CHECK(threads.EndWait(first, false));
    CHECK(threads.EndWait(second));
    CHECK(threads.ScheduleNext() == second);
    return 0;
}

} // namespace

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

    if (TestGuestKernelImports() != 0 || TestPriorityBoostScheduling() != 0) {
        return 1;
    }

    std::cout << "All Emulator Core tests passed.\n";
    return 0;
}
