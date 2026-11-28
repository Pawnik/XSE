#include "xse/pe_loader.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>
#include <vector>

namespace {

template<typename T>
void Put(std::vector<std::byte>& data, size_t offset, T value) {
    std::memcpy(data.data() + offset, &value, sizeof(T));
}

template<typename T>
T Get(const std::array<std::byte, 24>& data, size_t offset) {
    T value{};
    std::memcpy(&value, data.data() + offset, sizeof(T));
    return value;
}

std::vector<std::byte> MakeTestPE(bool withImports = false) {
    std::vector<std::byte> file(0x400, std::byte{0});

    Put<uint16_t>(file, 0, 0x5A4D);
    Put<uint32_t>(file, 0x3C, 0x80);
    Put<uint32_t>(file, 0x80, 0x00004550);

    const size_t coff = 0x84;
    Put<uint16_t>(file, coff, 0x8664);
    Put<uint16_t>(file, coff + 2, 1);
    Put<uint16_t>(file, coff + 16, 240);

    const size_t optional = coff + 20;

    Put<uint16_t>(file, optional, 0x20B);
    Put<uint32_t>(file, optional + 16, 0x1000);
    Put<uint64_t>(file, optional + 24, 0x140000000ull);
    Put<uint32_t>(file, optional + 32, 0x1000);
    Put<uint32_t>(file, optional + 36, 0x200);
    Put<uint32_t>(file, optional + 56, 0x2000);
    Put<uint32_t>(file, optional + 60, 0x200);
    Put<uint32_t>(file, optional + 108, 16);

    const size_t section = optional + 240;
    const char name[] = ".text";
    std::memcpy(file.data() + section, name, sizeof(name));

    Put<uint32_t>(file, section + 8, 0x200);
    Put<uint32_t>(file, section + 12, 0x1000);
    Put<uint32_t>(file, section + 16, 0x200);
    Put<uint32_t>(file, section + 20, 0x200);
    Put<uint32_t>(file, section + 36, 0x60000020);

    file[0x200] = std::byte{0xF4};

    if (withImports) {
        // Import directory: RVA 0x1100, size 40.
        Put<uint32_t>(file, optional + 112 + 8, 0x1100);
        Put<uint32_t>(file, optional + 112 + 12, 40);

        // Import descriptor at raw offset 0x300.
        Put<uint32_t>(file, 0x300, 0x1140); // OriginalFirstThunk
        Put<uint32_t>(file, 0x30C, 0x1180); // DLL name RVA
        Put<uint32_t>(file, 0x310, 0x1160); // FirstThunk

        // Lookup table: named import, ordinal import, terminator.
        Put<uint64_t>(file, 0x340, 0x11A0);
        Put<uint64_t>(file, 0x348, 0x8000000000000007ull);
        Put<uint64_t>(file, 0x350, 0);

        // IAT: three zeroed entries.
        Put<uint64_t>(file, 0x360, 0);
        Put<uint64_t>(file, 0x368, 0);
        Put<uint64_t>(file, 0x370, 0);

        // Hint/name entry at RVA 0x1168.
        Put<uint16_t>(file, 0x3A0, 0);
        const char functionName[] = "TestFunction";
        std::memcpy(file.data() + 0x3A2, functionName, sizeof(functionName));

        // DLL name at RVA 0x1180.
        const char dllName[] = "kernel32.dll";
        std::memcpy(file.data() + 0x380, dllName, sizeof(dllName));
    }

    return file;
}

bool Check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
        return false;
    }

    return true;
}

}

int main() {
    bool ok = true;

    // Basic PE loading.
    xse::Emulator emulator;
    const auto file = MakeTestPE();

    const auto result = xse::loader::PELoader::Load(
        emulator,
        std::span<const std::byte>(file)
    );

    ok &= Check(result.success, "PE image loads");
    ok &= Check(result.imageBase == 0x140000000ull, "image base");
    ok &= Check(result.entryPoint == 0x140001000ull, "entry point");
    ok &= Check(result.imageSize == 0x2000, "image size");
    ok &= Check(
        emulator.GetCPUState().GetRIP() == 0x140001000ull,
        "CPU RIP set to entry point"
    );

    std::array<std::byte, 1> instruction{};

    ok &= Check(
        emulator.GetMemory().Fetch(result.entryPoint, instruction),
        "entry point is executable"
    );

    ok &= Check(
        instruction[0] == std::byte{0xF4},
        "entry point contains HLT"
    );

    const auto runResult = emulator.Run(1);

    ok &= Check(
        runResult.reason == xse::cpu::StepResult::Halted,
        "loaded program executes"
    );

    // PE with an import directory.
    xse::Emulator importEmulator;
    const auto importFile = MakeTestPE(true);

    const auto importResult = xse::loader::PELoader::Load(
        importEmulator,
        std::span<const std::byte>(importFile)
    );
    if (!importResult.success) std::cerr << "IMPORT ERROR: " << importResult.error << '\n';

    ok &= Check(importResult.success, "PE with imports loads");
    ok &= Check(importResult.imports.size() == 2, "two imports detected");

    if (importResult.success && importResult.imports.size() == 2) {
        const auto& named = importResult.imports[0];
        const auto& ordinal = importResult.imports[1];

        ok &= Check(named.library == "kernel32.dll", "DLL name parsed");
        ok &= Check(named.name == "TestFunction", "function name parsed");
        ok &= Check(!named.byOrdinal, "named import classification");
        ok &= Check(named.iatAddress == 0x140001160ull, "named IAT address");

        ok &= Check(ordinal.library == "kernel32.dll", "ordinal DLL name");
        ok &= Check(ordinal.byOrdinal, "ordinal import classification");
        ok &= Check(ordinal.ordinal == 7, "ordinal value");
        ok &= Check(ordinal.iatAddress == 0x140001168ull, "ordinal IAT address");

        ok &= Check(
            named.stubAddress != ordinal.stubAddress,
            "imports receive distinct stub addresses"
        );

        std::array<std::byte, 24> iat{};

        ok &= Check(
            importEmulator.GetMemory().Read(named.iatAddress, iat),
            "IAT is readable"
        );

        const uint64_t firstIat = Get<uint64_t>(iat, 0);
        const uint64_t secondIat = Get<uint64_t>(iat, 8);

        ok &= Check(firstIat == named.stubAddress, "named IAT value");
        ok &= Check(secondIat == ordinal.stubAddress, "ordinal IAT value");
    }

    // Invalid DOS signature.
    xse::Emulator invalidEmulator;
    auto invalidFile = file;
    invalidFile[0] = std::byte{0};

    const auto invalidResult = xse::loader::PELoader::Load(
        invalidEmulator,
        std::span<const std::byte>(invalidFile)
    );

    ok &= Check(!invalidResult.success, "invalid PE rejected");

    // Wrong machine type.
    xse::Emulator wrongMachineEmulator;
    auto wrongMachine = file;
    Put<uint16_t>(wrongMachine, 0x84, 0x014C);

    const auto wrongMachineResult = xse::loader::PELoader::Load(
        wrongMachineEmulator,
        std::span<const std::byte>(wrongMachine)
    );

    ok &= Check(!wrongMachineResult.success, "non-AMD64 PE rejected");

    if (!ok) {
        return 1;
    }

    std::cout << "All PE loader tests passed.\n";
    return 0;
}


