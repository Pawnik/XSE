#include "xse/guest_process.hpp"

#include "xse/emulator.hpp"
#include "xse/pe_loader.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <limits>
#include <span>
#include <vector>

namespace xse::runtime {

int RunPortableExecutable(
    const std::filesystem::path& path,
    uint64_t instructionLimit
) {
    constexpr uint64_t MaximumFileSize = 512ull * 1024ull * 1024ull;
    constexpr uint64_t StackSize = 1024ull * 1024ull;

    if (instructionLimit == 0) {
        std::cerr << "Instruction limit must be greater than zero.\n";
        return 1;
    }

    std::ifstream input(path, std::ios::binary | std::ios::ate);

    if (!input) {
        std::cerr << "Cannot open executable: "
                  << path.string() << '\n';
        return 1;
    }

    const std::streamoff length = input.tellg();

    if (length <= 0 ||
        static_cast<uint64_t>(length) > MaximumFileSize) {
        std::cerr << "Invalid or excessively large executable.\n";
        return 1;
    }

    std::vector<std::byte> image(
        static_cast<size_t>(length)
    );

    input.seekg(0);

    if (!input.read(
        reinterpret_cast<char*>(image.data()),
        static_cast<std::streamsize>(image.size())
    )) {
        std::cerr << "Cannot read executable.\n";
        return 1;
    }

    xse::Emulator emulator;

    std::cout << "XSE: loading " << path.filename().string() << '\n';

    const auto loaded = emulator.LoadExecutable(
        path.filename().string(),
        std::span<const std::byte>(image)
    );

    if (!loaded.success) {
        std::cerr << "PE loading failed: "
                  << loaded.error << '\n';
        return 1;
    }

    if (loaded.entryPoint == 0) {
        std::cerr << "Executable has no entry point.\n";
        return 1;
    }

    auto& memory = emulator.GetMemory();

    const auto stackBase = memory.Allocate(
        StackSize,
        memory::GuestMemory::ALLOCATION_GRANULARITY,
        memory::GuestMemory::USER_ADDRESS_MIN,
        memory::GuestMemory::USER_ADDRESS_MAX,
        true
    );

    if (!stackBase ||
        !memory.Commit(
            *stackBase,
            StackSize,
            memory::MemoryPermission::Read |
            memory::MemoryPermission::Write
        )) {
        std::cerr << "Cannot allocate guest stack.\n";
        return 1;
    }

    const auto returnPage = memory.Allocate(
        memory::GuestMemory::PAGE_SIZE,
        memory::GuestMemory::ALLOCATION_GRANULARITY,
        memory::GuestMemory::USER_ADDRESS_MIN,
        memory::GuestMemory::USER_ADDRESS_MAX,
        true
    );

    if (!returnPage ||
        !memory.Commit(
            *returnPage,
            memory::GuestMemory::PAGE_SIZE,
            memory::MemoryPermission::Read |
            memory::MemoryPermission::Write
        )) {
        std::cerr << "Cannot allocate guest return page.\n";
        return 1;
    }

    const std::array<std::byte, 1> haltInstruction{
        std::byte{0xF4}
    };

    if (!memory.Write(*returnPage, haltInstruction) ||
        !memory.Protect(
            *returnPage,
            memory::GuestMemory::PAGE_SIZE,
            memory::MemoryPermission::Read |
            memory::MemoryPermission::Execute
        )) {
        std::cerr << "Cannot initialize guest return page.\n";
        return 1;
    }

    const uint64_t stackPointer =
        *stackBase + StackSize - sizeof(uint64_t);

    const uint64_t returnAddress = *returnPage;

    std::array<std::byte, sizeof(uint64_t)> returnSlot{};
    std::memcpy(
        returnSlot.data(),
        &returnAddress,
        sizeof(returnAddress)
    );

    if (!memory.Write(stackPointer, returnSlot)) {
        std::cerr << "Cannot initialize guest stack.\n";
        return 1;
    }

    auto& cpu = emulator.GetCPUState();

    cpu.WriteRegister(
        cpu::GPR::RSP,
        cpu::RegisterWidth::Qword,
        stackPointer
    );

    cpu.SetRIP(loaded.entryPoint);

    std::cout << "Image base: 0x" << std::hex
              << loaded.imageBase << '\n';

    std::cout << "Entry point: 0x"
              << loaded.entryPoint << '\n';

    std::cout << "Stack: 0x"
              << *stackBase << " - 0x"
              << (*stackBase + StackSize) << '\n';

    std::cout << std::dec
              << "Starting guest execution...\n";

    const cpu::RunResult result =
        emulator.Run(instructionLimit);

    const uint64_t finalRIP = cpu.GetRIP();

    std::cout << "Instructions executed: "
              << result.instructionsExecuted << '\n';

    if (result.reason == cpu::StepResult::Halted &&
        finalRIP == returnAddress + 1) {
        const int32_t exitCode = static_cast<int32_t>(
            cpu.ReadRegister(
                cpu::GPR::RAX,
                cpu::RegisterWidth::Dword
            )
        );

        std::cout << "Guest returned normally.\n";
        std::cout << "Guest exit code: "
                  << exitCode << '\n';

        return exitCode;
    }

    switch (result.reason) {
    case cpu::StepResult::Halted:
        std::cerr << "Guest executed HLT before normal return.\n";
        break;

    case cpu::StepResult::Breakpoint:
        std::cerr << "Guest breakpoint reached.\n";
        break;

    case cpu::StepResult::InvalidOpcode:
        std::cerr << "Guest invalid instruction.\n";
        break;

    case cpu::StepResult::MemoryFault:
        std::cerr << "Guest memory fault.\n";
        break;

    case cpu::StepResult::AddressOverflow:
        std::cerr << "Guest address overflow.\n";
        break;

    case cpu::StepResult::InstructionLimit:
        std::cerr << "Guest instruction limit reached.\n";
        break;

    case cpu::StepResult::UnsupportedImport:
        std::cerr << "Guest called an unsupported imported API.\n";
        break;

    case cpu::StepResult::Executed:
        std::cerr << "Guest execution stopped unexpectedly.\n";
        break;
    }

    std::cerr << "Final RIP: 0x"
              << std::hex << finalRIP << '\n';

    return 2;
}

}
