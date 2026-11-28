#include "xse/guest_library.hpp"

#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#include <algorithm>
#include <span>
#include <utility>

namespace xse::kernel {
namespace {

constexpr uint32_t ErrorInvalidHandle = 6;
constexpr uint32_t ErrorNotEnoughMemory = 8;
constexpr uint32_t ErrorNotSupported = 50;
constexpr uint32_t ErrorInvalidParameter = 87;
constexpr uint32_t ErrorInsufficientBuffer = 122;
constexpr uint32_t ErrorModuleNotFound = 126;
constexpr uint32_t ErrorProcedureNotFound = 127;
constexpr uint32_t ErrorBadExeFormat = 193;
constexpr uint32_t ErrorNoAccess = 998;
constexpr uint32_t ErrorDllInitFailed = 1114;

constexpr uint32_t SearchApplicationDir = 0x00000200;
constexpr uint32_t SearchSystem32 = 0x00000800;
constexpr uint32_t SearchDefaultDirs = 0x00001000;

std::optional<std::filesystem::path> ReadPath(GuestCallContext& call, uint64_t address, bool wide) {
    if (!wide) {
        std::string value;
        return call.ReadString(address, value)
            ? std::optional(std::filesystem::path(value)) : std::nullopt;
    }

    static_assert(sizeof(wchar_t) == 2);
    std::wstring value;
    for (uint64_t index = 0; index < 32768; ++index) {
        wchar_t character = 0;
        const uint64_t offset = index * sizeof(character);
        if (address > UINT64_MAX - offset ||
            !call.memory.Read(address + offset, std::as_writable_bytes(std::span(&character, 1)))) {
            return std::nullopt;
        }
        if (character == L'\0') {
            return std::filesystem::path(value);
        }
        value.push_back(character);
    }
    return std::nullopt;
}

} // namespace

GuestLibraryRuntime::GuestLibraryRuntime(Emulator& emulator, KernelThreadManager& threads)
    : emulator_(emulator), threads_(threads) {
    auto& modules = emulator_.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-libraryloader-l1-2-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-libraryloader-l1-2-1", "kernelbase.dll");

    for (const auto* library : {"kernelbase.dll", "kernel32.dll"}) {
        modules.RegisterSystemImport(library, "FreeLibrary", [this](GuestCallContext& call) {
            return FreeLibrary(call);
        });
        modules.RegisterSystemImport(library, "GetProcAddress", [this](GuestCallContext& call) {
            return GetProcAddress(call);
        });
        modules.RegisterSystemImport(library, "DisableThreadLibraryCalls", [this](GuestCallContext& call) {
            auto& manager = emulator_.GetModuleManager();
            const auto base = call.Argument(0);
            if (manager.DisableThreadNotifications(base)) {
                return call.Return(1);
            }
            const auto* module = manager.FindByBase(base);
            return Fail(call, module && module->isDll ? ErrorInvalidParameter : ErrorInvalidHandle);
        });

        for (const bool wide : {false, true}) {
            modules.RegisterSystemImport(library, wide ? "GetModuleHandleW" : "GetModuleHandleA",
                [this, wide](GuestCallContext& call) { return GetModuleHandle(call, wide); });
            modules.RegisterSystemImport(library, wide ? "GetModuleFileNameW" : "GetModuleFileNameA",
                [this, wide](GuestCallContext& call) { return GetModuleFileName(call, wide); });
            modules.RegisterSystemImport(library, wide ? "LoadLibraryExW" : "LoadLibraryExA",
                [this, wide](GuestCallContext& call) { return LoadLibrary(call, wide, true); });
            modules.RegisterSystemImport(library, wide ? "LoadLibraryW" : "LoadLibraryA",
                [this, wide](GuestCallContext& call) { return LoadLibrary(call, wide, false); });
        }
    }
}

void GuestLibraryRuntime::SetExecutablePath(std::filesystem::path path) {
    executablePath_ = std::move(path);
}

void GuestLibraryRuntime::SetExecutableBase(uint64_t base) noexcept {
    executableBase_ = base;
}

bool GuestLibraryRuntime::Fail(GuestCallContext& call, uint32_t error) {
    threads_.SetCurrentLastError(error);
    return call.Return(0);
}

uint64_t GuestLibraryRuntime::VirtualHandle(const std::string& name) {
    for (const auto& [handle, module] : virtualModules_) {
        if (module.name == name) {
            return handle;
        }
    }

    using memory::GuestMemory;
    auto& memory = emulator_.GetMemory();
    const auto address = memory.Allocate(
        GuestMemory::PAGE_SIZE, GuestMemory::ALLOCATION_GRANULARITY,
        0x0000720000000000ull, 0x0000730000000000ull
    );
    if (!address) {
        return 0;
    }

    try {
        virtualModules_.emplace(*address, VirtualModule{name, 0});
    } catch (...) {
        memory.Release(*address);
        throw;
    }
    return *address;
}

bool GuestLibraryRuntime::LoadLibrary(GuestCallContext& call, bool wide, bool extended) {
    const uint32_t flags = extended ? static_cast<uint32_t>(call.Argument(2)) : 0;
    if (extended && call.Argument(1) != 0) {
        return Fail(call, ErrorInvalidParameter);
    }
    if ((flags & ~(SearchApplicationDir | SearchSystem32 | SearchDefaultDirs)) != 0) {
        return Fail(call, ErrorNotSupported);
    }
    if (call.Argument(0) == 0) {
        return Fail(call, ErrorInvalidParameter);
    }

    const auto path = ReadPath(call, call.Argument(0), wide);
    if (!path) {
        return Fail(call, ErrorNoAccess);
    }
    if (path->has_parent_path() &&
        path->parent_path().lexically_normal() != executablePath_.parent_path().lexically_normal()) {
        return Fail(call, ErrorModuleNotFound);
    }

    auto& modules = emulator_.GetModuleManager();
    const auto name = path->filename().string();
    if (const auto system = modules.SystemLibrary(name)) {
        const auto handle = VirtualHandle(*system);
        if (handle == 0) {
            return Fail(call, ErrorNotEnoughMemory);
        }
        auto& module = virtualModules_.at(handle);
        if (module.explicitLoads == UINT32_MAX) {
            return Fail(call, ErrorNotEnoughMemory);
        }
        ++module.explicitLoads;
        return call.Return(handle);
    }
    if (flags == SearchSystem32) {
        return Fail(call, ErrorModuleNotFound);
    }

    const auto firstNewModule = modules.GetModules().size();
    const auto result = modules.LoadProvidedLibrary(name);
    if (!result.success) {
        return Fail(call, result.error.starts_with("Guest DLL unavailable") ||
            result.error.starts_with("Unresolved import") ? ErrorModuleNotFound : ErrorBadExeFormat);
    }
    if (!result.isDll) {
        modules.UnloadModule(result.moduleName);
        return Fail(call, ErrorBadExeFormat);
    }

    const auto added = std::span(modules.GetModules()).subspan(firstNewModule);
    if (std::ranges::any_of(added, [](const auto& module) {
        return module.entryPoint != 0 || module.tls.has_value();
    })) {
        modules.UnloadModule(result.moduleName);
        return Fail(call, ErrorDllInitFailed);
    }
    return call.Return(result.imageBase);
}

bool GuestLibraryRuntime::GetModuleHandle(GuestCallContext& call, bool wide) {
    if (call.Argument(0) == 0) {
        return executableBase_ ? call.Return(executableBase_) : Fail(call, ErrorModuleNotFound);
    }
    const auto path = ReadPath(call, call.Argument(0), wide);
    if (!path) {
        return Fail(call, ErrorNoAccess);
    }
    if (path->has_parent_path() &&
        path->parent_path().lexically_normal() != executablePath_.parent_path().lexically_normal()) {
        return Fail(call, ErrorModuleNotFound);
    }

    const auto name = path->filename().string();
    auto& modules = emulator_.GetModuleManager();
    if (const auto* module = modules.Find(name)) {
        return call.Return(module->base);
    }
    if (const auto system = modules.SystemLibrary(name)) {
        const auto handle = VirtualHandle(*system);
        return handle ? call.Return(handle) : Fail(call, ErrorNotEnoughMemory);
    }
    return Fail(call, ErrorModuleNotFound);
}

bool GuestLibraryRuntime::GetModuleFileName(GuestCallContext& call, bool wide) {
    const auto requested = call.Argument(0);
    const auto handle = requested == 0 ? executableBase_ : requested;
    const auto* module = emulator_.GetModuleManager().FindByBase(handle);
    std::filesystem::path path;
    if (module) {
        path = handle == executableBase_ && !executablePath_.empty()
            ? executablePath_ : executablePath_.parent_path() / module->name;
    } else if (const auto entry = virtualModules_.find(handle); entry != virtualModules_.end()) {
        path = std::filesystem::path(LR"(C:\Windows\System32)") / entry->second.name;
    } else {
        return Fail(call, ErrorInvalidHandle);
    }

    const auto capacity = static_cast<uint32_t>(call.Argument(2));
    if (capacity == 0) {
        return Fail(call, ErrorInsufficientBuffer);
    }
    const auto copy = [&](auto name) {
        const bool truncated = name.size() >= capacity;
        if (truncated) {
            name.resize(capacity - 1);
        }
        const auto backing = std::span(name.c_str(), name.size() + 1);
        if (!call.WriteArgument(1, backing.data(), backing.size_bytes())) {
            return Fail(call, ErrorNoAccess);
        }
        if (truncated) {
            threads_.SetCurrentLastError(ErrorInsufficientBuffer);
        }
        return call.Return(truncated ? capacity : name.size());
    };
    return wide ? copy(path.wstring()) : copy(path.string());
}

bool GuestLibraryRuntime::GetProcAddress(GuestCallContext& call) {
    const auto handle = call.Argument(0);
    auto& modules = emulator_.GetModuleManager();
    std::string_view library;
    if (const auto* module = modules.FindByBase(handle)) {
        library = module->name;
    } else if (const auto entry = virtualModules_.find(handle); entry != virtualModules_.end()) {
        library = entry->second.name;
    } else {
        return Fail(call, ErrorInvalidHandle);
    }

    const auto nameAddress = call.Argument(1);
    const bool ordinal = nameAddress <= UINT16_MAX;
    std::string name;
    if (!ordinal && !call.ReadString(nameAddress, name)) {
        return Fail(call, ErrorNoAccess);
    }
    const auto address = modules.Resolve(library, name, static_cast<uint16_t>(nameAddress), ordinal);
    return address ? call.Return(*address) : Fail(call, ErrorProcedureNotFound);
}

bool GuestLibraryRuntime::FreeLibrary(GuestCallContext& call) {
    const auto handle = call.Argument(0);
    if (const auto entry = virtualModules_.find(handle); entry != virtualModules_.end()) {
        if (entry->second.explicitLoads == 0) {
            return Fail(call, ErrorInvalidHandle);
        }
        --entry->second.explicitLoads;
        return call.Return(1);
    }

    auto& modules = emulator_.GetModuleManager();
    const auto* module = modules.FindByBase(handle);
    if (!module || !module->isDll || !modules.UnloadModule(module->name)) {
        return Fail(call, ErrorInvalidHandle);
    }
    return call.Return(1);
}

void GuestLibraryRuntime::Reset() {
    for (const auto& [handle, module] : virtualModules_) {
        emulator_.GetMemory().Release(handle);
    }
    virtualModules_.clear();
    executableBase_ = 0;
    executablePath_.clear();
}

} // namespace xse::kernel
