#include "xse\platform.hpp"
#ifdef Yield
#undef Yield
#endif
#ifdef STATUS_SUCCESS
#undef STATUS_SUCCESS
#endif
#ifdef STATUS_UNSUCCESSFUL
#undef STATUS_UNSUCCESSFUL
#endif
#ifdef STATUS_INVALID_PARAMETER
#undef STATUS_INVALID_PARAMETER
#endif
#ifdef STATUS_CONFLICTING_ADDRESSES
#undef STATUS_CONFLICTING_ADDRESSES
#endif
#ifdef STATUS_NO_MEMORY
#undef STATUS_NO_MEMORY
#endif
#ifdef STATUS_MEMORY_NOT_ALLOCATED
#undef STATUS_MEMORY_NOT_ALLOCATED
#endif
#ifdef STATUS_ACCESS_VIOLATION
#undef STATUS_ACCESS_VIOLATION
#endif
#ifdef STATUS_NOT_IMPLEMENTED
#undef STATUS_NOT_IMPLEMENTED
#endif
#ifdef STATUS_TIMEOUT
#undef STATUS_TIMEOUT
#endif
#ifdef STATUS_INVALID_HANDLE
#undef STATUS_INVALID_HANDLE
#endif
#ifdef STATUS_ACCESS_DENIED
#undef STATUS_ACCESS_DENIED
#endif
#include "xse\d3d12_backend.hpp"
#include "xse/emulator.hpp"

#include "xse/pe_loader.hpp"
#include "xse/module_manager.hpp"
#include <algorithm>
#include <array>
#include <iomanip>
#include <optional>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <span>
#include <string>
#include <vector>

namespace {

template<typename T>
bool Read(std::span<const std::byte> data, uint64_t offset, T& value) {
    if (offset > data.size() || sizeof(T) > data.size() - offset) {
        return false;
    }

    std::memcpy(&value, data.data() + offset, sizeof(T));
    return true;
}

struct Section {
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawOffset = 0;
    uint32_t characteristics = 0;
};

struct Directory {
    uint32_t rva = 0;
    uint32_t size = 0;
};

bool ReadCString(
    std::span<const std::byte> data,
    uint64_t offset,
    std::string& output,
    size_t maximum = 256
) {
    output.clear();

    if (offset >= data.size()) {
        return false;
    }

    for (size_t i = 0; i < maximum; ++i) {
        if (offset + i >= data.size()) {
            return false;
        }

        char c = static_cast<char>(
            std::to_integer<unsigned char>(data[offset + i])
        );

        if (c == '\0') {
            return true;
        }

        output.push_back(c);
    }

    return false;
}

bool RvaToFileOffset(
    uint32_t rva,
    uint32_t size,
    uint32_t headersSize,
    const std::vector<Section>& sections,
    uint64_t fileSize,
    uint64_t& offset
) {
    if (rva < headersSize &&
        static_cast<uint64_t>(rva) + size <= headersSize &&
        static_cast<uint64_t>(rva) + size <= fileSize) {
        offset = rva;
        return true;
    }

    for (const auto& section : sections) {
        const uint64_t extent = std::max(
            section.virtualSize,
            section.rawSize
        );

        if (rva < section.virtualAddress) {
            continue;
        }

        const uint64_t relative =
            static_cast<uint64_t>(rva) - section.virtualAddress;

        if (relative > section.rawSize ||
            size > section.rawSize - relative) {
            continue;
        }

        const uint64_t candidate =
            static_cast<uint64_t>(section.rawOffset) + relative;

        if (candidate > fileSize || size > fileSize - candidate) {
            return false;
        }

        if (relative + size > extent) {
            return false;
        }

        offset = candidate;
        return true;
    }

    return false;
}

void PrintDirectory(
    const char* name,
    const Directory& directory
) {
    std::cout << std::left << std::setw(24) << name
              << " RVA=0x" << std::hex << directory.rva
              << " Size=0x" << directory.size
              << std::dec << '\n';
}

int InspectPE(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);

    if (!input) {
        std::cerr << "Cannot open file.\n";
        return 1;
    }

    const auto length = input.tellg();

    if (length <= 0 ||
        static_cast<uint64_t>(length) > 1024ull * 1024 * 1024) {
        std::cerr << "Invalid or excessively large file.\n";
        return 1;
    }

    std::vector<std::byte> file(static_cast<size_t>(length));
    input.seekg(0);

    if (!input.read(
        reinterpret_cast<char*>(file.data()),
        static_cast<std::streamsize>(file.size())
    )) {
        std::cerr << "Cannot read file.\n";
        return 1;
    }

    const std::span<const std::byte> data(file);

    uint16_t mz = 0;
    uint32_t peOffset = 0;
    uint32_t signature = 0;

    if (!Read(data, 0, mz) || mz != 0x5A4D ||
        !Read(data, 0x3C, peOffset) ||
        !Read(data, peOffset, signature) ||
        signature != 0x00004550) {
        std::cerr << "Invalid PE file.\n";
        return 1;
    }

    const uint64_t coff = static_cast<uint64_t>(peOffset) + 4;

    uint16_t machine = 0;
    uint16_t sectionCount = 0;
    uint16_t optionalSize = 0;

    if (!Read(data, coff, machine) ||
        !Read(data, coff + 2, sectionCount) ||
        !Read(data, coff + 16, optionalSize)) {
        std::cerr << "Truncated COFF header.\n";
        return 1;
    }

    if (sectionCount == 0 || sectionCount > 96) {
        std::cerr << "Invalid section count.\n";
        return 1;
    }

    const uint64_t optional = coff + 20;
    uint16_t magic = 0;

    if (!Read(data, optional, magic) || magic != 0x20B ||
        optionalSize < 112 ||
        optional > data.size() ||
        optionalSize > data.size() - optional) {
        std::cerr << "Unsupported or truncated optional header.\n";
        return 1;
    }

    uint32_t entryRva = 0;
    uint64_t imageBase = 0;
    uint32_t imageSize = 0;
    uint32_t headersSize = 0;
    uint16_t subsystem = 0;
    uint32_t directoryCount = 0;

    if (!Read(data, optional + 16, entryRva) ||
        !Read(data, optional + 24, imageBase) ||
        !Read(data, optional + 56, imageSize) ||
        !Read(data, optional + 60, headersSize) ||
        !Read(data, optional + 68, subsystem) ||
        !Read(data, optional + 108, directoryCount)) {
        std::cerr << "Truncated optional header fields.\n";
        return 1;
    }

    std::vector<Section> sections;
    const uint64_t sectionTable = optional + optionalSize;

    if (sectionTable > data.size() ||
        static_cast<uint64_t>(sectionCount) * 40 >
            data.size() - sectionTable) {
        std::cerr << "Truncated section table.\n";
        return 1;
    }

    for (uint16_t i = 0; i < sectionCount; ++i) {
        const uint64_t offset = sectionTable +
            static_cast<uint64_t>(i) * 40;

        Section section;
        char name[9]{};

        std::memcpy(name, data.data() + offset, 8);
        section.name = name;

        if (!Read(data, offset + 8, section.virtualSize) ||
            !Read(data, offset + 12, section.virtualAddress) ||
            !Read(data, offset + 16, section.rawSize) ||
            !Read(data, offset + 20, section.rawOffset) ||
            !Read(data, offset + 36, section.characteristics)) {
            std::cerr << "Invalid section header.\n";
            return 1;
        }

        if (section.rawOffset > data.size() ||
            section.rawSize > data.size() - section.rawOffset) {
            std::cerr << "Section raw data exceeds file.\n";
            return 1;
        }

        sections.push_back(std::move(section));
    }

    std::cout << "\n=== XSE READ-ONLY PE INSPECTOR ===\n";
    std::cout << "File: " << path.string() << '\n';
    std::cout << "File size: " << file.size() << " bytes\n";

    std::cout << "\n=== IMAGE ===\n";
    std::cout << "Machine: 0x" << std::hex << machine << '\n';
    std::cout << "PE32+ magic: 0x" << magic << '\n';
    std::cout << "ImageBase: 0x" << imageBase << '\n';
    std::cout << "EntryRVA: 0x" << entryRva << '\n';
    std::cout << "EntryVA: 0x" << imageBase + entryRva << '\n';
    std::cout << "SizeOfImage: 0x" << imageSize << '\n';
    std::cout << "Subsystem: " << std::dec << subsystem << '\n';
    std::cout << "Sections: " << sectionCount << '\n';

    std::cout << "\n=== SECTIONS ===\n";

    for (const auto& section : sections) {
        std::cout << std::left << std::setw(12) << section.name
                  << " RVA=0x" << std::hex << section.virtualAddress
                  << " VS=0x" << section.virtualSize
                  << " RAW=0x" << section.rawSize
                  << " FILE=0x" << section.rawOffset
                  << " FLAGS=0x" << section.characteristics
                  << std::dec << '\n';
    }

    std::vector<Directory> directories(
        std::min<uint32_t>(directoryCount, 16)
    );

    const char* directoryNames[] = {
        "Export",
        "Import",
        "Resource",
        "Exception",
        "Security",
        "Base Relocation",
        "Debug",
        "Architecture",
        "Global Pointer",
        "TLS",
        "Load Config",
        "Bound Import",
        "IAT",
        "Delay Import",
        "CLR",
        "Reserved"
    };

    std::cout << "\n=== DATA DIRECTORIES ===\n";

    for (size_t i = 0; i < directories.size(); ++i) {
        const uint64_t offset = optional + 112 + i * 8;

        if (!Read(data, offset, directories[i].rva) ||
            !Read(data, offset + 4, directories[i].size)) {
            std::cerr << "Directory table truncated.\n";
            return 1;
        }

        PrintDirectory(directoryNames[i], directories[i]);
    }

    std::cout << "\n=== EXCEPTION DIRECTORY ===\n";

    const Directory exception = directories.size() > 3
        ? directories[3] : Directory{};

    if (exception.rva && exception.size) {
        uint64_t offset = 0;

        if (exception.size % 12 == 0 &&
            RvaToFileOffset(
                exception.rva, exception.size, headersSize,
                sections, file.size(), offset
            )) {
            std::cout << "Runtime function records: "
                      << exception.size / 12 << '\n';

            const size_t count = std::min<size_t>(
                exception.size / 12, 8
            );

            for (size_t i = 0; i < count; ++i) {
                uint32_t begin = 0, end = 0, unwind = 0;
                const uint64_t record = offset + i * 12;

                Read(data, record, begin);
                Read(data, record + 4, end);
                Read(data, record + 8, unwind);

                std::cout << "  [" << i << "] Begin=0x"
                          << std::hex << begin
                          << " End=0x" << end
                          << " Unwind=0x" << unwind
                          << std::dec << '\n';
            }
        } else {
            std::cout << "Directory cannot be safely mapped or parsed.\n";
        }
    }

    std::cout << "\n=== TLS DIRECTORY ===\n";

    const Directory tls = directories.size() > 9
        ? directories[9] : Directory{};

    if (tls.rva && tls.size) {
        uint64_t offset = 0;

        if (tls.size >= 40 &&
            RvaToFileOffset(
                tls.rva, 40, headersSize,
                sections, file.size(), offset
            )) {
            uint64_t start = 0, end = 0, index = 0, callbacks = 0;
            uint32_t zeroFill = 0, characteristics = 0;

            Read(data, offset, start);
            Read(data, offset + 8, end);
            Read(data, offset + 16, index);
            Read(data, offset + 24, callbacks);
            Read(data, offset + 32, zeroFill);
            Read(data, offset + 36, characteristics);

            std::cout << "StartAddressOfRawData VA: 0x" << std::hex << start << '\n';
            std::cout << "EndAddressOfRawData VA: 0x" << end << '\n';
            std::cout << "AddressOfIndex VA: 0x" << index << '\n';
            std::cout << "AddressOfCallbacks VA: 0x" << callbacks << '\n';
            std::cout << "SizeOfZeroFill: 0x" << zeroFill << '\n';
            std::cout << "Characteristics: 0x" << characteristics
                      << std::dec << '\n';
            std::cout << "TLS callback execution is NOT performed.\n";
        } else {
            std::cout << "TLS directory cannot be safely mapped.\n";
        }
    }

    std::cout << "\n=== LOAD CONFIGURATION ===\n";

    const Directory config = directories.size() > 10
        ? directories[10] : Directory{};

    if (config.rva && config.size) {
        uint64_t offset = 0;
        uint32_t declaredSize = 0;

        if (RvaToFileOffset(
                config.rva, 4, headersSize,
                sections, file.size(), offset
            ) &&
            Read(data, offset, declaredSize)) {
            std::cout << "Directory declared size: 0x"
                      << std::hex << declaredSize << std::dec << '\n';
            std::cout << "Directory available size: 0x"
                      << std::hex << config.size << std::dec << '\n';
            std::cout << "Full Load Config interpretation is not implemented.\n";
        } else {
            std::cout << "Load Config cannot be safely mapped.\n";
        }
    }

    std::cout << "\n=== XBOX METADATA SECTIONS ===\n";

    for (const auto& section : sections) {
        if (section.name != ".xbld" &&
            section.name != ".voltbl") {
            continue;
        }

        std::cout << "\nSection " << section.name
                  << " raw size: " << section.rawSize << '\n';

        if (section.name == ".voltbl") {
            std::cout << "Binary contents left uninterpreted.\n";
            continue;
        }

        const uint64_t begin = section.rawOffset;
        const uint64_t end = begin + section.rawSize;
        std::string current;

        for (uint64_t i = begin; i < end; ++i) {
            const unsigned char c =
                std::to_integer<unsigned char>(data[i]);

            if (c >= 32 && c <= 126) {
                current.push_back(static_cast<char>(c));
            } else {
                if (current.size() >= 5) {
                    std::cout << "  " << current << '\n';
                }
                current.clear();
            }
        }

        if (current.size() >= 5) {
            std::cout << "  " << current << '\n';
        }
    }

    std::cout << "\nINSPECTION COMPLETE. FILE WAS NOT EXECUTED.\n";
    return 0;
}

}

int RunPE(const std::filesystem::path& path, uint64_t instructionLimit, bool traceImports, bool continueBreakpoints) {
    auto ReadFile = [](const std::filesystem::path& file)
        -> std::optional<std::vector<std::byte>> {
        std::ifstream input(file, std::ios::binary | std::ios::ate);
        if (!input) return std::nullopt;

        const auto length = input.tellg();
        if (length <= 0 ||
            static_cast<uint64_t>(length) > 512ull * 1024 * 1024) {
            return std::nullopt;
        }

        std::vector<std::byte> bytes(static_cast<size_t>(length));
        input.seekg(0);

        if (!input.read(
            reinterpret_cast<char*>(bytes.data()),
            static_cast<std::streamsize>(bytes.size()))) {
            return std::nullopt;
        }

        return bytes;
    };

    const auto image = ReadFile(path);
    if (!image) {
        std::cerr << "Cannot read executable: " << path.string() << '\n';
        return 1;
    }

    xse::Emulator emulator;
    emulator.SetContinueBreakpoints(continueBreakpoints);

    const std::filesystem::path moduleDirectory =
        path.has_parent_path() ? path.parent_path()
                               : std::filesystem::current_path();

    emulator.SetExecutablePath(std::filesystem::absolute(path).lexically_normal());
    emulator.GetModuleManager().SetDeferredImports(traceImports);

    emulator.SetModuleProvider(
        [moduleDirectory, ReadFile](std::string_view name)
            -> std::optional<std::vector<std::byte>> {
            if (name.empty() ||
                name.find_first_of("/\\:") != std::string_view::npos) {
                return std::nullopt;
            }

            return ReadFile(moduleDirectory / std::string(name));
        }
    );

    std::cout << "XSE PE LOADER\n";
    std::cout << "Loading: " << path.filename().string() << '\n';

    const auto loaded = emulator.LoadExecutable(
        path.filename().string(),
        *image
    );

    if (!loaded.success) {
        std::cerr << "PE load failed: " << loaded.error << '\n';
        return 2;
    }

    if (loaded.isDll || loaded.entryPoint == 0) {
        std::cerr << "Invalid executable entry point.\n";
        return 2;
    }

    constexpr uint64_t StackBase = 0x00007FFF00000000ull;
    constexpr uint64_t StackSize = 0x00100000ull;
    constexpr uint64_t ReturnTrap = 0x00007FFEFFFFF000ull;

    using xse::memory::MemoryPermission;

    if (!emulator.MapMemory(
            StackBase,
            StackSize,
            MemoryPermission::Read | MemoryPermission::Write)) {
        std::cerr << "Guest stack allocation failed.\n";
        return 3;
    }

    if (!emulator.MapMemory(
            ReturnTrap,
            0x1000,
            MemoryPermission::Read |
            MemoryPermission::Write |
            MemoryPermission::Execute)) {
        std::cerr << "Guest return trap allocation failed.\n";
        return 3;
    }

    const std::byte haltOpcode{0xF4};

    if (!emulator.LoadProgram(
            ReturnTrap,
            std::span<const std::byte>(&haltOpcode, 1))) {
        std::cerr << "Cannot initialize return trap.\n";
        return 3;
    }

    if (!emulator.GetMemory().Protect(
            ReturnTrap,
            0x1000,
            MemoryPermission::Read | MemoryPermission::Execute)) {
        std::cerr << "Cannot protect return trap.\n";
        return 3;
    }

    // Win64 entry ABI: RSP % 16 == 8 and 32-byte shadow space.
    const uint64_t stackPointer = StackBase + StackSize - 0x28;

    const std::array<std::byte, 8> returnAddress = {
        static_cast<std::byte>(ReturnTrap),
        static_cast<std::byte>(ReturnTrap >> 8),
        static_cast<std::byte>(ReturnTrap >> 16),
        static_cast<std::byte>(ReturnTrap >> 24),
        static_cast<std::byte>(ReturnTrap >> 32),
        static_cast<std::byte>(ReturnTrap >> 40),
        static_cast<std::byte>(ReturnTrap >> 48),
        static_cast<std::byte>(ReturnTrap >> 56)
    };

    if (!emulator.GetMemory().Write(stackPointer, returnAddress)) {
        std::cerr << "Cannot initialize guest stack.\n";
        return 3;
    }

    auto& cpu = emulator.GetCPUState();

    cpu.WriteRegister(xse::cpu::GPR::RSP,
                      xse::cpu::RegisterWidth::Qword, stackPointer);
    cpu.WriteRegister(xse::cpu::GPR::RCX,
                      xse::cpu::RegisterWidth::Qword, 0);
    cpu.WriteRegister(xse::cpu::GPR::RDX,
                      xse::cpu::RegisterWidth::Qword, 0);
    cpu.WriteRegister(xse::cpu::GPR::R8,
                      xse::cpu::RegisterWidth::Qword, 0);
    cpu.WriteRegister(xse::cpu::GPR::R9,
                      xse::cpu::RegisterWidth::Qword, 0);
    cpu.WriteRegister(xse::cpu::GPR::RAX,
                      xse::cpu::RegisterWidth::Qword, 0);
    cpu.SetRFLAGS(0x202);
    cpu.SetRIP(loaded.entryPoint);

    std::cout << "Image base: 0x" << std::hex << loaded.imageBase
              << "\nEntry point: 0x" << loaded.entryPoint
              << "\nImage size: 0x" << loaded.imageSize
              << "\nImports: " << std::dec << loaded.imports.size()
              << "\nStack: 0x" << std::hex << stackPointer
              << std::dec << "\nStarting guest execution...\n" << std::flush;

    const auto result = emulator.Run(instructionLimit);
    if (continueBreakpoints) {
        std::cout << "Continued guest INT3 instructions: "
                  << emulator.ContinuedBreakpointCount() << '\n';
    }
    const uint64_t guestRax = cpu.ReadRegister(
        xse::cpu::GPR::RAX,
        xse::cpu::RegisterWidth::Qword
    );

    std::cout << "\n=== GUEST EXECUTION RESULT ===\n";
    std::cout << "Instructions: " << result.instructionsExecuted << '\n';
    const uint64_t rip = cpu.GetRIP();
    std::cout << "RAX: 0x" << std::hex << guestRax << "\nRIP: 0x" << rip;
    if (const auto* module = emulator.GetModuleManager().FindImage(rip)) {
        std::cout << " (" << module->name << "+0x" << rip - module->base << ')';
    }
    constexpr std::array<const char*, 16> RegisterNames{
        "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI",
        "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"
    };
    std::cout << "\nRegisters:";
    for (size_t index = 0; index < RegisterNames.size(); ++index) {
        std::cout << (index % 4 == 0 ? "\n  " : "  ")
                  << RegisterNames[index] << ": 0x"
                  << cpu.ReadRegister(
                      static_cast<xse::cpu::GPR>(index),
                      xse::cpu::RegisterWidth::Qword
                  );
    }
    std::cout << std::dec << '\n' << std::flush;

    {
        auto& memory = emulator.GetMemory();
        const uint64_t rsp = cpu.ReadRegister(
            xse::cpu::GPR::RSP, xse::cpu::RegisterWidth::Qword);

        const auto dump = [&](uint64_t address, size_t count, const char* label) {
            std::array<std::byte, 256> bytes{};
            if (count > bytes.size() ||
                !memory.Read(address, std::span<std::byte>(bytes.data(), count))) {
                std::cout << "\n" << label << ": unreadable at 0x"
                          << std::hex << address << std::dec << '\n';
                return;
            }

            std::cout << "\n" << label << " at 0x"
                      << std::hex << address << ":\n";

            for (size_t i = 0; i < count; ++i) {
                if (i % 16 == 0) {
                    std::cout << "\n  +" << std::setw(4) << i << ": ";
                }
                std::cout << std::setw(2) << std::setfill('0')
                          << static_cast<unsigned>(
                                 std::to_integer<unsigned char>(bytes[i])) << ' ';
            }
            std::cout << std::setfill(' ') << std::dec << '\n';

            if (count >= 8) {
                std::cout << "  QWORD values:\n";
                for (size_t i = 0; i + 8 <= count; i += 8) {
                    uint64_t value = 0;
                    for (size_t b = 0; b < 8; ++b) {
                        value |= uint64_t(std::to_integer<unsigned char>(
                            bytes[i + b])) << (b * 8);
                    }

                    std::cout << "    [0x" << std::hex << address + i
                              << "] = 0x" << value;

                    if (const auto* module =
                            emulator.GetModuleManager().FindImage(value)) {
                        std::cout << " (" << module->name
                                  << "+0x" << value - module->base << ')';
                    }
                    std::cout << '\n';
                }
            }
            std::cout << std::dec;
        };

        std::cout << "\n=== BREAKPOINT FORENSICS ===\n";
        std::cout << "RIP: 0x" << std::hex << rip
                  << "\nRSP: 0x" << rsp << std::dec << '\n';

        if (rsp >= 0x40) {
            dump(rsp - 0x40, 0x80, "STACK (includes RSP-8)");
        } else {
            dump(rsp, 0x80, "STACK");
        }

        if (rip >= 0x20) {
            dump(rip - 0x20, 0x60, "CODE AROUND RIP");
        } else {
            dump(rip, 0x60, "CODE AT RIP");
        }

        std::cout << "=== END BREAKPOINT FORENSICS ===\n" << std::flush;
    }

    switch (result.reason) {
    case xse::cpu::StepResult::Halted:
        if (cpu.GetRIP() == ReturnTrap + 1) {
            std::cout << "Guest entry point returned successfully.\n";
            return 0;
        }
        std::cout << "Guest executed HLT.\n";
        return 0;

    case xse::cpu::StepResult::InstructionLimit:
        std::cerr << "Guest instruction limit reached.\n";
        return 4;

    case xse::cpu::StepResult::Waiting:
        std::cerr << "Guest has no runnable threads.\n";
        return 9;

    case xse::cpu::StepResult::Exited:
        std::cout << "Guest process exited with code " << result.exitCode << ".\n";
        return static_cast<int32_t>(result.exitCode);

    case xse::cpu::StepResult::InitializationFailed:
        std::cerr << "Guest process or DLL initialization failed.\n";
        return 10;

    case xse::cpu::StepResult::UnsupportedImport:
        if (const auto imported = emulator.GetModuleManager().ImportAt(cpu.GetRIP())) {
            std::cerr << (imported->deferred ? "Unresolved import called: " : "Unsupported import call: ")
                      << imported->name;
            uint64_t returnAddress = 0;
            const auto rsp = cpu.ReadRegister(xse::cpu::GPR::RSP, xse::cpu::RegisterWidth::Qword);
            if (emulator.GetMemory().Read(rsp, std::as_writable_bytes(std::span(&returnAddress, 1)))) {
                if (const auto* caller = emulator.GetModuleManager().FindImage(returnAddress)) {
                    std::cerr << " (return to " << caller->name << "+0x" << std::hex
                              << returnAddress - caller->base << std::dec << ')';
                }
            }
            std::cerr << '\n';
            return 5;
        }
        std::cerr << "Unsupported imported API.\n";
        return 5;

    case xse::cpu::StepResult::InvalidOpcode:
        std::cerr << "Invalid guest instruction.\n";
        return 6;

    case xse::cpu::StepResult::MemoryFault:
        std::cerr << "Guest memory fault.\n";
        return 7;

    case xse::cpu::StepResult::Breakpoint: {
        const uint64_t rip = cpu.GetRIP();
        const uint64_t trapAddress = rip == 0 ? 0 : rip - 1;
        const uint64_t rsp = cpu.ReadRegister(
            xse::cpu::GPR::RSP,
            xse::cpu::RegisterWidth::Qword
        );

        std::cerr << "\n=== GUEST BREAKPOINT / INT3 ===\n";
        std::cerr << "INT3 address: 0x" << std::hex << trapAddress << '\n';
        std::cerr << "Resume RIP:   0x" << rip << '\n';
        std::cerr << "RSP:          0x" << rsp << '\n';

        if (const auto* module =
            emulator.GetModuleManager().FindImage(trapAddress)) {
            std::cerr << "Module:       " << module->name
                      << "+0x" << std::hex
                      << trapAddress - module->base << '\n';
        }

        std::cerr << "\nStack return candidates:\n";
        for (uint64_t i = 0; i < 8; ++i) {
            uint64_t value = 0;
            const uint64_t slot = rsp + i * sizeof(uint64_t);

            if (!emulator.GetMemory().Read(
                slot,
                std::as_writable_bytes(std::span(&value, 1)))) {
                break;
            }

            std::cerr << "  [RSP+" << std::dec << i * 8
                      << "] = 0x" << std::hex << value;

            if (const auto* caller =
                emulator.GetModuleManager().FindImage(value)) {
                std::cerr << " (" << caller->name
                          << "+0x" << value - caller->base << ')';
            }

            std::cerr << '\n';
        }

        std::array<std::byte, 48> code{};
        const uint64_t codeStart =
            trapAddress >= 16 ? trapAddress - 16 : trapAddress;

        if (emulator.GetMemory().Read(codeStart, code)) {
            std::cerr << "\nCode bytes at 0x" << std::hex
                      << codeStart << ":\n  ";

            for (size_t i = 0; i < code.size(); ++i) {
                if (i == 16) std::cerr << "\n  ";
                if (i == 32) std::cerr << "\n  ";

                std::cerr << std::uppercase << std::hex
                          << std::setw(2) << std::setfill('0')
                          << std::to_integer<unsigned>(code[i]) << ' ';
            }
            std::cerr << std::dec << '\n';
        }

        std::cerr << "\nRAX: 0x" << std::hex
                  << cpu.ReadRegister(
                      xse::cpu::GPR::RAX,
                      xse::cpu::RegisterWidth::Qword
                  ) << '\n';

        std::cerr << "Guest execution stopped at INT3.\n";
        return 11;
    }

    default:
        std::cerr << "Unexpected execution stop.\n";
        return 8;
    }
}

int main(int argc, char** argv) {
    if (argc >= 3) {
        const std::string_view mode(argv[1]);
        const bool runPe = mode == "--run-pe" || mode == "--trace-pe" ||
                           mode == "--run-pe-int3" || mode == "--trace-pe-int3";
        if (runPe) {
            uint64_t limit = 100000000ull;

            if (argc >= 4) {
                try {
                    limit = std::stoull(argv[3]);
                } catch (...) {
                    std::cerr << "Invalid instruction limit.\n";
                    return 1;
                }
            }

            if (limit == 0) {
                std::cerr << "Instruction limit must be positive.\n";
                return 1;
            }

            const bool traceImports = mode == "--trace-pe" || mode == "--trace-pe-int3";
            const bool continueBreakpoints = mode == "--run-pe-int3" || mode == "--trace-pe-int3";
            return RunPE(std::filesystem::path(argv[2]), limit, traceImports, continueBreakpoints);
        }
    }

    if (argc == 3 && std::string(argv[1]) == "--inspect") {
        return InspectPE(std::filesystem::path(argv[2]));
    }
    if (argc == 3 && std::string(argv[1]) == "--inspect") {
        return InspectPE(std::filesystem::path(argv[2]));
    }

    std::wcout << L"XSE - Xbox Series Emulator\n";
    std::wcout << L"Initializing platform...\n";

    HINSTANCE instance = GetModuleHandleW(nullptr);

    HWND window = xse::platform::CreateMainWindow(
        instance,
        SW_SHOW
    );

    if (!window) {
        std::wcerr << L"Failed to create application window.\n";
        return 1;
    }

    std::wcout << L"Window created.\n";
    std::wcout << L"Initializing Direct3D 12...\n";

    xse::gpu::D3D12Backend graphics;
    std::wstring adapterName;

    if (!graphics.Initialize(window, adapterName)) {
        std::wcerr << L"Graphics initialization failed.\n";
        DestroyWindow(window);
        return 1;
    }

    std::wcout << L"GPU: " << adapterName << L'\n';
    std::wcout << L"XSE graphics initialization complete.\n";

    return xse::platform::RunMessageLoop([&graphics]() {
        if (!graphics.Render()) {
            std::wcerr << L"Rendering failed.\n";
            PostQuitMessage(1);
        }
    });
}

