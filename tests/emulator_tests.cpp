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

    emulator.SetExecutablePath(L"C:\\Guest Title\\entry.exe");
    const auto prepare = [&] {
        return emulator.MapMemory(Exit, GuestMemory::PAGE_SIZE,
                   MemoryPermission::Read | MemoryPermission::Write | MemoryPermission::Execute) &&
               emulator.LoadProgram(Exit, halt) &&
               emulator.MapMemory(Stack, GuestMemory::PAGE_SIZE,
                   MemoryPermission::Read | MemoryPermission::Write) &&
               emulator.GetMemory().Write(StackPointer, std::as_bytes(std::span(&Exit, 1)));
    };

    const auto invoke = [&](std::string_view library, std::string_view name, uint64_t first,
                            uint64_t second, uint64_t third = 0, uint64_t fourth = 0) -> std::optional<uint64_t> {
        const auto address = emulator.GetModuleManager().Resolve(library, name);
        if (!address) {
            return std::nullopt;
        }

        auto& cpu = emulator.GetCPUState();
        cpu.WriteRegister(GPR::RSP, RegisterWidth::Qword, StackPointer);
        cpu.WriteRegister(GPR::RCX, RegisterWidth::Qword, first);
        cpu.WriteRegister(GPR::RDX, RegisterWidth::Qword, second);
        cpu.WriteRegister(GPR::R8, RegisterWidth::Qword, third);
        cpu.WriteRegister(GPR::R9, RegisterWidth::Qword, fourth);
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
    constexpr std::string_view CrtHeap = "api-ms-win-crt-heap-l1-1-0.dll";
    constexpr std::string_view CrtRuntime = "api-ms-win-crt-runtime-l1-1-0.dll";
    CHECK(call(CrtRuntime, "_initialize_narrow_environment", 0));
    CHECK(call(CrtRuntime, "_configure_narrow_argv", 0, 1));
    const auto argcAddress = invoke(CrtRuntime, "__p___argc", 0, 0);
    CHECK(argcAddress && readDword(1, *argcAddress));
    const auto argvAddress = invoke(CrtRuntime, "__p___argv", 0, 0);
    CHECK(argvAddress);
    uint64_t argv = 0;
    CHECK(emulator.GetMemory().Read(*argvAddress, std::as_writable_bytes(std::span(&argv, 1))));
    std::array<uint64_t, 2> arguments{};
    CHECK(emulator.GetMemory().Read(argv, std::as_writable_bytes(std::span(arguments))));
    CHECK(arguments[0] != 0 && arguments[1] == 0);
    constexpr std::string_view expectedPath = "C:\\Guest Title\\entry.exe";
    std::array<char, expectedPath.size() + 1> argument{};
    CHECK(emulator.GetMemory().Read(arguments[0], std::as_writable_bytes(std::span(argument))));
    CHECK(argument.back() == '\0' && std::string_view(argument.data(), expectedPath.size()) == expectedPath);
    constexpr std::string_view CrtLocale = "api-ms-win-crt-locale-l1-1-0.dll";
    const auto locale = invoke(CrtLocale, "setlocale", 0, 0);
    std::array<char, 2> localeName{};
    CHECK(locale && emulator.GetMemory().Read(*locale, std::as_writable_bytes(std::span(localeName))));
    CHECK(std::string_view(localeName.data(), localeName.size()) == std::string_view("C\0", 2));
    CHECK(call(CrtLocale, "_configthreadlocale", 2, 1));
    CHECK(call(CrtLocale, "_configthreadlocale", 1));
    CHECK(call(CrtLocale, "_configthreadlocale", 1, 2));
    CHECK(call(CrtRuntime, "_set_app_type", 0, 2));
    CHECK(call(CrtRuntime, "_query_app_type", 2));
    constexpr std::string_view CrtStdio = "api-ms-win-crt-stdio-l1-1-0.dll";
    constexpr uint64_t CrtOutput = Stack + 0x180;
    CHECK(call(CrtStdio, "_set_fmode", 0, 0x8000));
    CHECK(call(CrtStdio, "_get_fmode", 0, CrtOutput));
    CHECK(readDword(0x8000, CrtOutput));
    const auto standardOutput = invoke(CrtStdio, "__acrt_iob_func", 1, 0);
    CHECK(standardOutput && *standardOutput != 0);
    CHECK(invoke(CrtStdio, "_get_stream_buffer_pointers", *standardOutput, CrtOutput,
                 CrtOutput + 8, CrtOutput + 16) == 0);
    std::array<uint64_t, 3> streamFields{};
    CHECK(emulator.GetMemory().Read(CrtOutput, std::as_writable_bytes(std::span(streamFields))));
    CHECK(streamFields[0] != 0 && streamFields[0] < streamFields[1] && streamFields[1] < streamFields[2]);
    constexpr wchar_t eventName[] = L"XSE test event";
    constexpr uint64_t EventName = Stack + 0x1c0;
    CHECK(emulator.GetMemory().Write(EventName, std::as_bytes(std::span(eventName))));
    const auto event = invoke(WaitApi, "CreateEventW", 0, 1, 0, EventName);
    const auto sameEvent = invoke(WaitApi, "CreateEventW", 0, 0, 1, EventName);
    CHECK(event && sameEvent && *event != 0 && *sameEvent != 0 && *event != *sameEvent);
    CHECK(call(ErrorApi, "GetLastError", 183));
    CHECK(call(WaitApi, "WaitForSingleObject", 258, *sameEvent));
    CHECK(call(WaitApi, "SetEvent", 1, *event));
    CHECK(call(WaitApi, "WaitForSingleObject", 0, *sameEvent));
    CHECK(call(WaitApi, "ResetEvent", 1, *sameEvent));
    CHECK(call(WaitApi, "WaitForSingleObject", 258, *event));
    CHECK(call(HandleApi, "CloseHandle", 1, *sameEvent));
    CHECK(call(HandleApi, "CloseHandle", 1, *event));
    std::array<uint32_t, 8> graphicsConfiguration{};
    graphicsConfiguration[1] = 3;
    CHECK(emulator.GetMemory().Write(CrtOutput, std::as_bytes(std::span(graphicsConfiguration))));
    CHECK(call("d3d12_xs.dll", "D3D12ConfigureVirtualMemoryX", 0, CrtOutput));
    CHECK(call("d3d12_xs.dll", "D3D12ConfigureVirtualMemoryX", 0x80070057, CrtOutput));
    constexpr uint64_t WindowSize = 16ull << 30;
    constexpr uint64_t CpuProtection = 4, GpuProtection = 0x801;
    constexpr uint64_t GraphicsReserveFlags = 0x20402000;
    CHECK(emulator.GetMemory().Write(StackPointer + 0x28, std::as_bytes(std::span(&CpuProtection, 1))));
    const auto cpuWindow = invoke("xmem.dll", "XMemVirtualAlloc", 0, WindowSize, GraphicsReserveFlags, 0x21);
    CHECK(cpuWindow && *cpuWindow != 0);
    CHECK(emulator.GetMemory().Write(StackPointer + 0x28, std::as_bytes(std::span(&GpuProtection, 1))));
    const auto gpuWindow = invoke("xmem.dll", "XMemVirtualAlloc", 0, WindowSize, GraphicsReserveFlags, 3);
    CHECK(gpuWindow && *gpuWindow != 0 && *gpuWindow != *cpuWindow);
    CHECK(emulator.GetMemory().IsReserved(*cpuWindow, WindowSize));
    CHECK(emulator.GetMemory().IsReserved(*gpuWindow, WindowSize));
    CHECK(!emulator.GetMemory().IsMapped(*cpuWindow, GuestMemory::PAGE_SIZE));
    constexpr uint64_t TitleMemorySize = 0x49400000;
    constexpr uint64_t TitleMemoryProtection = 0x22004;
    CHECK(emulator.GetMemory().Write(StackPointer + 0x28, std::as_bytes(std::span(&TitleMemoryProtection, 1))));
    const auto titleMemory = invoke(
        "xmem.dll", "XMemVirtualAlloc", 0, TitleMemorySize, 0x20003000, 0x183);
    CHECK(titleMemory && *titleMemory == *cpuWindow);
    CHECK(emulator.GetMemory().IsReserved(*titleMemory, TitleMemorySize));
    CHECK(!emulator.GetMemory().IsMapped(*titleMemory, GuestMemory::PAGE_SIZE));
    constexpr uint64_t NewHandler = Exit + 32;
    const uint8_t newHandlerCode[]{0x89, 0xC8, 0xC3}; // MOV EAX, ECX; RET
    CHECK(emulator.LoadProgram(NewHandler, std::as_bytes(std::span(newHandlerCode))));
    CHECK(call(CrtHeap, "_callnewh", 0, 42));
    CHECK(call(CrtRuntime, "_set_new_handler", 0, NewHandler));
    CHECK(call(CrtHeap, "_callnewh", 1, 42));
    CHECK(call(CrtHeap, "_callnewh", 0, 0));
    CHECK(call(CrtRuntime, "_query_new_handler", NewHandler));
    constexpr uint64_t InvalidHandler = Exit + 0x40;
    constexpr uint64_t ReservedArgument = Exit + 0x100;
    const uint8_t invalidHandlerCode[]{
        0x48, 0x8B, 0x44, 0x24, 0x28,          // MOV RAX, [RSP+0x28]
        0x48, 0x89, 0x05, 0xB4, 0, 0, 0,      // MOV [RIP+0xB4], RAX
        0xC3                                  // RET
    };
    constexpr uint64_t marker = UINT64_MAX;
    CHECK(emulator.LoadProgram(InvalidHandler, std::as_bytes(std::span(invalidHandlerCode))));
    CHECK(emulator.GetMemory().Write(ReservedArgument, std::as_bytes(std::span(&marker, 1))));
    CHECK(call(CrtRuntime, "_set_invalid_parameter_handler", 0, InvalidHandler));
    CHECK(call(CrtRuntime, "_invalid_parameter_noinfo", 0));
    CHECK(readDword(0, ReservedArgument));
    constexpr uint64_t FailingInitializer = Exit + 0x60;
    constexpr uint64_t MarkerInitializer = Exit + 0x80;
    constexpr uint64_t Table = Output + 0x50;
    const uint8_t failInit[]{0xB8, 17, 0, 0, 0, 0xC3}; // Return 17.
    const uint8_t markInit[]{
        0xC7, 0x05, 0x76, 0, 0, 0, 42, 0, 0, 0, // MOV DWORD PTR [RIP+0x76], 42
        0x31, 0xC0, 0xC3                         // Return 0.
    };
    const uint64_t initializers[]{0, FailingInitializer, MarkerInitializer};
    CHECK(emulator.LoadProgram(FailingInitializer, std::as_bytes(std::span(failInit))));
    CHECK(emulator.LoadProgram(MarkerInitializer, std::as_bytes(std::span(markInit))));
    CHECK(emulator.GetMemory().Write(Table, std::as_bytes(std::span(initializers))));
    CHECK(call(CrtRuntime, "_initterm_e", 17, Table, Table + sizeof(initializers)));
    CHECK(readDword(0, ReservedArgument));
    CHECK(call(CrtRuntime, "_initterm", 0, Table, Table + sizeof(initializers)));
    CHECK(readDword(42, ReservedArgument));
    CHECK(emulator.GetMemory().Write(ReservedArgument, std::as_bytes(std::span(&marker, 1))));
    CHECK(call(CrtRuntime, "_set_new_handler", NewHandler, MarkerInitializer));
    CHECK(call(CrtHeap, "_set_new_mode", 0, 1));
    CHECK(call(CrtHeap, "malloc", 0, UINT64_MAX));
    CHECK(readDword(42, ReservedArgument));
    constexpr uint64_t ExitCallback = Exit + 0xA0;
    const uint8_t exitCallback[]{
        0xC7, 0x05, 0x56, 0, 0, 0, 73, 0, 0, 0, // MOV DWORD PTR [RIP+0x56], 73
        0xC3
    };
    CHECK(emulator.LoadProgram(ExitCallback, std::as_bytes(std::span(exitCallback))));
    CHECK(call(CrtRuntime, "_initialize_onexit_table", 0, Table));
    CHECK(call(CrtRuntime, "_register_onexit_function", 0, Table, MarkerInitializer));
    CHECK(call(CrtRuntime, "_register_onexit_function", 0, Table, ExitCallback));
    CHECK(call(CrtRuntime, "_execute_onexit_table", 0, Table));
    CHECK(readDword(42, ReservedArgument));
    CHECK(call(CrtRuntime, "_execute_onexit_table", UINT32_MAX, Table));
    CHECK(call(CrtRuntime, "_crt_atexit", 0, ExitCallback));
    CHECK(call(CrtRuntime, "_cexit", 0));
    CHECK(readDword(73, ReservedArgument));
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
    CHECK(call(CrtHeap, "_callnewh", 0, 42));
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
    const uint64_t stackArguments[]{4, ThreadIdOutput}; // CREATE_SUSPENDED, lpThreadId
    CHECK(emulator.GetMemory().Write(StackPointer + 0x28, std::as_bytes(std::span(stackArguments))));

    const auto thread = invoke(ThreadApi, "CreateThread", 0, 0, Worker, ThreadPayload);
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

    constexpr uint64_t CrtWorker = Exit + 0x200;
    const auto endThread = emulator.GetModuleManager().Resolve(CrtRuntime, "_endthreadex");
    CHECK(endThread);
    const uint8_t tailJump[]{0xFF, 0x25, 0, 0, 0, 0}; // JMP QWORD PTR [RIP]
    CHECK(emulator.LoadProgram(CrtWorker, std::as_bytes(std::span(tailJump))));
    CHECK(emulator.GetMemory().Write(CrtWorker + sizeof(tailJump), std::as_bytes(std::span(&*endThread, 1))));
    const auto crtThread = invoke(CrtRuntime, "_beginthreadex", 0, 0, CrtWorker, 61);
    CHECK(crtThread && *crtThread);
    CHECK(call(ThreadApi, "ResumeThread", 1, *crtThread));
    CHECK(call(ThreadApi, "GetExitCodeThread", 1, *crtThread, Output) && readDword(61, Output));
    CHECK(call(HandleApi, "CloseHandle", 1, *crtThread));

    const auto invalid = emulator.GetModuleManager().Resolve(CrtRuntime, "_invalid_parameter_noinfo_noreturn");
    CHECK(invalid);
    emulator.SetEntryPoint(*invalid);
    cpu.WriteRegister(GPR::RSP, RegisterWidth::Qword, StackPointer);
    const auto terminated = emulator.Run(32);
    CHECK(terminated.reason == StepResult::Exited && terminated.exitCode == 0xC0000417);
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
