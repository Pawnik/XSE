#include "xse/pe_loader.hpp"

#include "xse/module_manager.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <span>
#include <string_view>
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

constexpr size_t OptionalHeader = 0x98;
constexpr uint64_t PreferredBase = 0x140000000ull;

void PutString(std::vector<std::byte>& data, size_t offset, std::string_view value) {
    std::memcpy(data.data() + offset, value.data(), value.size());
    data[offset + value.size()] = std::byte{};
}

std::vector<std::byte> MakeTestPE(std::string_view library = {}) {
    std::vector<std::byte> file(0x400, std::byte{0});

    Put<uint16_t>(file, 0, 0x5A4D);
    Put<uint32_t>(file, 0x3C, 0x80);
    Put<uint32_t>(file, 0x80, 0x00004550);

    const size_t coff = 0x84;
    Put<uint16_t>(file, coff, 0x8664);
    Put<uint16_t>(file, coff + 2, 1);
    Put<uint16_t>(file, coff + 16, 240);

    const size_t optional = OptionalHeader;

    Put<uint16_t>(file, optional, 0x20B);
    Put<uint32_t>(file, optional + 16, 0x1000);
    Put<uint64_t>(file, optional + 24, PreferredBase);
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

    if (!library.empty()) {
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

        // Hint/name entry at RVA 0x11A0.
        Put<uint16_t>(file, 0x3A0, 0);
        const char functionName[] = "TestFunction";
        std::memcpy(file.data() + 0x3A2, functionName, sizeof(functionName));

        // DLL name at RVA 0x1180.
        PutString(file, 0x380, library);
    }

    return file;
}

std::vector<std::byte> MakeTestDll(
    uint32_t returnValue, std::string_view library = {}, std::string_view forwarder = {}
) {
    auto file = MakeTestPE(library);
    Put<uint16_t>(file, 0x84 + 18, 0x2000); // IMAGE_FILE_DLL
    Put<uint32_t>(file, OptionalHeader + 16, 0); // No DllMain.

    Put<uint32_t>(file, OptionalHeader + 112, 0x1040);
    Put<uint32_t>(file, OptionalHeader + 116, 0xC0);
    Put<uint32_t>(file, 0x250, 7); // Export ordinal base.
    Put<uint32_t>(file, 0x254, 1); // One function with two names.
    Put<uint32_t>(file, 0x258, 2);
    Put<uint32_t>(file, 0x25C, 0x1068); // Export address table.
    Put<uint32_t>(file, 0x260, 0x106C); // Export name table.
    Put<uint32_t>(file, 0x264, 0x1074); // Export ordinal table (both zero).
    Put<uint32_t>(file, 0x268, forwarder.empty() ? 0x1010 : 0x10B0);
    Put<uint32_t>(file, 0x26C, 0x10A0);
    Put<uint32_t>(file, 0x270, 0x1090);
    PutString(file, 0x290, "TestFunction");
    PutString(file, 0x2A0, "Alias");
    if (!forwarder.empty()) {
        PutString(file, 0x2B0, forwarder);
    }

    file[0x210] = std::byte{0xB8}; // MOV EAX, immediate
    Put<uint32_t>(file, 0x211, returnValue);
    file[0x215] = std::byte{0xC3}; // RET

    Put<uint32_t>(file, OptionalHeader + 112 + 5 * 8, 0x11D0);
    Put<uint32_t>(file, OptionalHeader + 116 + 5 * 8, 12);
    Put<uint32_t>(file, 0x3D0, 0x1000);
    Put<uint32_t>(file, 0x3D4, 12);
    Put<uint16_t>(file, 0x3D8, 0xA1EC); // IMAGE_REL_BASED_DIR64 at RVA 0x11EC.
    Put<uint64_t>(file, 0x3EC, PreferredBase + 0x1010);
    return file;
}

void CallFirstImport(std::vector<std::byte>& file) {
    const uint8_t code[]{
        0x48, 0x83, 0xEC, 0x28,       // Reserve Win64 shadow space and align RSP.
        0xFF, 0x15, 0x56, 0x01, 0, 0, // CALL [RIP+0x156] to the first IAT entry.
        0xF4                          // HLT
    };
    std::memcpy(file.data() + 0x200, code, sizeof(code));
}

bool Check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
        return false;
    }

    return true;
}

bool RunWithStack(xse::Emulator& emulator, uint64_t expected) {
    using namespace xse::cpu;
    using xse::memory::MemoryPermission;
    constexpr uint64_t Stack = 0x00007FFF00000000ull;
    constexpr uint64_t Page = xse::memory::GuestMemory::PAGE_SIZE;
    if (!emulator.GetMemory().IsReserved(Stack, Page) &&
        !emulator.MapMemory(Stack, Page, MemoryPermission::Read | MemoryPermission::Write)) {
        return Check(false, "map stack");
    }
    auto& cpu = emulator.GetCPUState();
    cpu.WriteRegister(GPR::RSP, RegisterWidth::Qword, Stack + Page - 8);
    const auto result = emulator.Run(20);
    return Check(result.reason == StepResult::Halted, "execution reaches HLT after import") &&
        Check(cpu.ReadRegister(GPR::RAX, RegisterWidth::Qword) == expected, "guest return value");
}

bool TestVirtualImports() {
    xse::Emulator emulator;
    auto& modules = emulator.GetModuleManager();
    const auto returnValue = [](uint64_t value) {
        return [value](xse::kernel::GuestCallContext& call) { return call.Return(value); };
    };
    constexpr auto Contract = "API-MS-XSE-EXAMPLE-L1-1-0.dll";
    bool ok = Check(modules.RegisterApiSet(Contract, "Shim"), "register API-set alias");
    ok &= Check(modules.RegisterSystemImport("SHIM.dll", "TestFunction", returnValue(42)),
        "register named system import");

    auto file = MakeTestPE(Contract);
    CallFirstImport(file);
    const auto failed = emulator.LoadExecutable("app.exe", file);
    ok &= Check(!failed.success && failed.error.find("!#7") != std::string::npos,
        "unresolved ordinal reported with library");
    ok &= Check(modules.GetModules().empty() && emulator.GetMemory().GetReservedRegionCount() == 0,
        "failed load rolls back image and virtual thunk page");

    ok &= Check(modules.RegisterSystemImport("shim", 7, returnValue(77)), "register system ordinal");
    ok &= Check(modules.RegisterSystemImport("other", "TestFunction", returnValue(99)),
        "register same symbol in other library");
    const auto loaded = emulator.LoadExecutable("app.exe", file);
    if (!Check(loaded.success && loaded.imports.size() == 2, loaded.error.c_str())) {
        return false;
    }

    const auto named = loaded.imports[0].resolvedAddress;
    const auto ordinal = loaded.imports[1].resolvedAddress;
    const auto other = modules.Resolve("other.dll", "TestFunction");
    ok &= Check(named != ordinal && other && *other != named && *other != ordinal, "distinct thunk keys");
    ok &= Check(modules.Resolve("shim", "TestFunction") == named, "contract and host share a thunk");
    ok &= Check(modules.Resolve(Contract, {}, 7, true) == ordinal, "ordinal lookup reuses thunk");
    ok &= Check(!modules.Resolve("shim", "testfunction"), "function names are case-sensitive");
    ok &= Check(!modules.Resolve("not-shim", "TestFunction"), "unrelated DLL cannot use registered import");
    ok &= RunWithStack(emulator, 42);

    emulator.Reset();
    ok &= Check(emulator.GetMemory().GetReservedRegionCount() == 0, "reset releases thunk pages");
    const auto reloaded = emulator.LoadExecutable("app.exe", file);
    ok &= Check(reloaded.success, "system registrations persist after reset");
    if (reloaded.success) {
        ok &= RunWithStack(emulator, 42);
    }
    return ok;
}

bool TestDeferredImports() {
    using namespace xse::cpu;
    using xse::memory::MemoryPermission;
    xse::Emulator emulator;
    auto& modules = emulator.GetModuleManager();
    modules.SetDeferredImports(true);
    auto file = MakeTestPE("missing.dll");
    CallFirstImport(file);
    const auto loaded = emulator.LoadExecutable("app.exe", file);
    if (!Check(loaded.success && loaded.imports.size() == 2, loaded.error.c_str())) {
        return false;
    }
    constexpr uint64_t Stack = 0x00007FFF00000000ull;
    constexpr uint64_t Page = xse::memory::GuestMemory::PAGE_SIZE;
    if (!Check(emulator.MapMemory(Stack, Page, MemoryPermission::Read | MemoryPermission::Write),
               "map stack for deferred import")) {
        return false;
    }
    auto& cpu = emulator.GetCPUState();
    cpu.WriteRegister(GPR::RSP, RegisterWidth::Qword, Stack + Page - 8);
    const auto result = emulator.Run(20);
    const auto name = modules.ImportAt(cpu.GetRIP());
    const auto ordinal = modules.ImportAt(loaded.imports[1].resolvedAddress);
    return Check(result.reason == StepResult::UnsupportedImport && name && name->deferred &&
                 name->name == "missing.dll!TestFunction", "stop at first called deferred import") &&
           Check(ordinal && ordinal->deferred && ordinal->name == "missing.dll!#7", "identify deferred ordinal") &&
           Check(!modules.Resolve("missing.dll", "TestFunction"), "dynamic lookup rejects missing import");
}

bool TestPhysicalImports() {
    xse::Emulator emulator;
    auto& modules = emulator.GetModuleManager();
    const auto first = MakeTestDll(31, "second.dll");
    const auto second = MakeTestDll(59, "first.dll");
    const auto forwarder = MakeTestDll(0, {}, "first.dll.#7");
    emulator.SetModuleProvider([&](std::string_view name) -> std::optional<std::vector<std::byte>> {
        if (name == "first.dll") return first;
        if (name == "second.dll") return second;
        if (name == "forwarder.dll") return forwarder;
        return std::nullopt;
    });

    auto file = MakeTestPE("FORWARDER.dll");
    CallFirstImport(file);
    auto invalid = file;
    Put<uint64_t>(invalid, 0x348, 0x800000000000004Dull);
    const auto failed = emulator.LoadExecutable("app.exe", invalid);
    bool ok = Check(!failed.success && failed.error.find("FORWARDER.dll!#77") != std::string::npos,
        "missing physical export reported");
    ok &= Check(modules.GetModules().empty() && emulator.GetMemory().GetReservedRegionCount() == 0,
        "failed load rolls back all physical dependencies");

    const auto loaded = emulator.LoadExecutable("app.exe", file);
    if (!Check(loaded.success && loaded.imports.size() == 2, loaded.error.c_str())) {
        return false;
    }
    const auto* child = modules.Find("FIRST");
    if (!Check(child && child->base != PreferredBase, "DLL relocated because preferred range overlaps")) {
        return false;
    }
    ok &= Check(modules.GetModules().size() == 4, "cycle and forwarded dependencies loaded once");
    ok &= Check(loaded.imports[0].resolvedAddress == child->base + 0x1010 &&
        loaded.imports[1].resolvedAddress == child->base + 0x1010, "forward to physical ordinal");
    ok &= Check(modules.Resolve("first", "Alias") == child->base + 0x1010,
        "multiple export names can share an ordinal");

    uint64_t relocated = 0;
    ok &= Check(emulator.GetMemory().Read(child->base + 0x11EC,
        std::as_writable_bytes(std::span(&relocated, 1))) &&
        relocated == child->base + 0x1010, "relocation updates guest pointer");
    ok &= RunWithStack(emulator, 31);

    ok &= Check(emulator.LoadLibrary("Second.DLL", second).success, "add explicit reference to cycle");
    ok &= Check(emulator.UnloadModule("app.exe") && modules.GetModules().size() == 2,
        "explicitly loaded cycle survives removal of first root");
    ok &= Check(!emulator.UnloadModule("first.dll"), "dependency has no explicit reference to release");
    ok &= Check(emulator.UnloadModule("SECOND") && modules.GetModules().empty(),
        "unreferenced cycle is released");
    return ok;
}

bool TestReload() {
    xse::Emulator emulator;
    auto file = MakeTestPE();
    file[0x200] = std::byte{0xB8}; // MOV EAX, immediate
    file[0x205] = std::byte{0xF4}; // HLT
    Put<uint32_t>(file, 0x201, 13);
    const auto first = emulator.LoadExecutable("app.exe", file);
    if (!Check(first.success, first.error.c_str()) || !RunWithStack(emulator, 13)) {
        return false;
    }
    if (!Check(emulator.UnloadModule("app.exe"), "unload first executable")) {
        return false;
    }

    Put<uint32_t>(file, 0x201, 29);
    const auto second = emulator.LoadExecutable("app.exe", file);
    return Check(second.success && second.imageBase == first.imageBase, "reuse image address") &&
        RunWithStack(emulator, 29);
}

}

int main() {
    bool ok = true;

    // Basic PE loading.
    xse::Emulator emulator;
    const auto file = MakeTestPE();

    const auto result = emulator.LoadExecutable(
        "probe.exe",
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
    const auto importFile = MakeTestPE("kernel32.dll");

    const auto importResult = xse::loader::PELoader::Load(
        importEmulator,
        std::span<const std::byte>(importFile),
        0,
        [](std::string_view, std::string_view, uint16_t, bool byOrdinal) {
            return byOrdinal ? 0x22220000ull : 0x11110000ull;
        }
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
            named.resolvedAddress != ordinal.resolvedAddress,
            "imports receive distinct resolved addresses"
        );

        std::array<std::byte, 24> iat{};

        ok &= Check(
            importEmulator.GetMemory().Read(named.iatAddress, iat),
            "IAT is readable"
        );

        const uint64_t firstIat = Get<uint64_t>(iat, 0);
        const uint64_t secondIat = Get<uint64_t>(iat, 8);

        ok &= Check(firstIat == named.resolvedAddress, "named IAT value");
        ok &= Check(secondIat == ordinal.resolvedAddress, "ordinal IAT value");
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

    ok &= TestVirtualImports();
    ok &= TestDeferredImports();
    ok &= TestPhysicalImports();
    ok &= TestReload();

    if (!ok) {
        return 1;
    }

    std::cout << "All PE loader tests passed.\n";
    return 0;
}


