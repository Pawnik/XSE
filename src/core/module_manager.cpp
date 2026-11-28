#include "xse/module_manager.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <exception>
#include <unordered_set>
#include <utility>

namespace xse::loader {
namespace {

using memory::GuestMemory;
using memory::MemoryPermission;

constexpr uint64_t ThunkStart = 0x0000700000000000ull;
constexpr uint64_t ThunkEnd = 0x0000710000000000ull;
constexpr size_t ThunkStride = 16;
constexpr size_t ThunksPerPage = GuestMemory::PAGE_SIZE / ThunkStride;

std::string LowerAscii(std::string_view value) {
    std::string result(value);
    for (char& character : result) {
        if (character >= 'A' && character <= 'Z') {
            character += 'a' - 'A';
        }
    }
    return result;
}

std::string NormalizeModule(std::string_view name) {
    if (name.empty() ||
        name.find_first_of("/\\:*?\"<>|") != std::string_view::npos ||
        name.find('\0') != std::string_view::npos ||
        name.back() == '.' || name.back() == ' ') {
        return {};
    }

    auto normalized = LowerAscii(name);
    if (normalized.find('.') == std::string::npos) {
        normalized += ".dll";
    }
    return normalized;
}

std::string_view Basename(std::string_view path) {
    const auto separator = path.find_last_of("/\\");
    return separator == std::string_view::npos ? path : path.substr(separator + 1);
}

bool IsApiSet(std::string_view library) {
    return library.starts_with("api-") || library.starts_with("ext-");
}

std::string ImportKey(
    std::string_view library, std::string_view symbol, uint16_t ordinal, bool byOrdinal
) {
    std::string key(library);
    key += '\0';
    key += byOrdinal ? '#' : ':';
    if (byOrdinal) {
        key += std::to_string(ordinal);
    } else {
        key += symbol;
    }
    return key;
}

LoadResult MakeFailure(std::string message) {
    LoadResult result;
    result.error = std::move(message);
    return result;
}

} // namespace

ModuleManager::ModuleManager(Emulator& emulator)
    : emulator_(emulator) {
}

void ModuleManager::SetModuleProvider(ModuleProvider provider) {
    provider_ = std::move(provider);
}

void ModuleManager::SetDeferredImports(bool enabled) noexcept {
    deferImports_ = enabled;
}

std::optional<ImportThunkInfo> ModuleManager::ImportAt(uint64_t address) const {
    for (const auto& [key, thunk] : importThunks_) {
        if (thunk == address) {
            const bool deferred = key.starts_with('\0');
            auto name = key.substr(deferred ? 1 : 0);
            const auto separator = name.find('\0');
            name[separator] = '!';
            if (name[separator + 1] == ':') {
                name.erase(separator + 1, 1);
            }
            return ImportThunkInfo{std::move(name), deferred};
        }
    }
    return std::nullopt;
}

bool ModuleManager::RegisterApiSet(std::string_view contract, std::string_view host) {
    auto contractName = NormalizeModule(contract);
    auto hostName = NormalizeModule(host);
    if (!IsApiSet(contractName) || hostName.empty() || IsApiSet(hostName) ||
        FindLoaded(contractName)) {
        return false;
    }

    const auto [entry, inserted] = apiSets_.try_emplace(std::move(contractName), hostName);
    return inserted || entry->second == hostName;
}

std::string ModuleManager::ResolveLibrary(std::string_view library) const {
    auto normalized = NormalizeModule(library);
    if (!IsApiSet(normalized)) {
        return normalized;
    }

    const auto contract = apiSets_.find(normalized);
    return contract == apiSets_.end() ? std::string{} : contract->second;
}

bool ModuleManager::RegisterSystemImport(
    std::string_view library, std::string_view name,
    kernel::ImportDispatcher::Handler handler
) {
    const auto module = ResolveLibrary(library);
    if (module.empty() || name.empty() || name.find('\0') != std::string_view::npos || !handler) {
        return false;
    }

    emulator_.RegisterImportApi(ImportKey(module, name, 0, false), std::move(handler));
    systemLibraries_.insert(module);
    return true;
}

bool ModuleManager::RegisterSystemImport(
    std::string_view library, uint16_t ordinal,
    kernel::ImportDispatcher::Handler handler
) {
    const auto module = ResolveLibrary(library);
    if (module.empty() || !handler) {
        return false;
    }

    emulator_.RegisterImportApi(ImportKey(module, {}, ordinal, true), std::move(handler));
    systemLibraries_.insert(module);
    return true;
}

std::optional<std::string> ModuleManager::SystemLibrary(std::string_view library) const {
    auto name = ResolveLibrary(library);
    if (!systemLibraries_.contains(name)) {
        return std::nullopt;
    }
    return name;
}

LoadResult ModuleManager::LoadProvidedLibrary(std::string_view library) {
    const auto name = NormalizeModule(library);
    if (name.empty()) {
        return MakeFailure("Invalid guest library name.");
    }
    if (const auto* existing = FindLoaded(name)) {
        return existing->isDll ? LoadModule(name, {}) : MakeFailure("Module is not a guest DLL.");
    }

    std::optional<std::vector<std::byte>> image;
    try {
        if (provider_) {
            image = provider_(name);
        }
    } catch (const std::exception& error) {
        return MakeFailure("Cannot read " + name + ": " + error.what());
    }
    if (!image || image->empty()) {
        return MakeFailure("Guest DLL unavailable: " + name);
    }
    return LoadModule(name, *image);
}

LoadResult ModuleManager::LoadModule(
    std::string name,
    std::span<const std::byte> image,
    uint64_t requestedBase
) {
    name = NormalizeModule(Basename(name));
    if (name.empty()) {
        return MakeFailure("Invalid module name.");
    }

    if (auto* existing = FindLoaded(name)) {
        if (existing->referenceCount == UINT32_MAX) {
            return MakeFailure("Module reference count overflow.");
        }

        LoadResult result;
        result.success = true;
        result.moduleName = existing->name;
        result.imageBase = existing->base;
        result.entryPoint = existing->entryPoint;
        result.imageSize = existing->imageSize;
        result.stackReserve = existing->stackReserve;
        result.stackCommit = existing->stackCommit;
        result.isDll = existing->isDll;
        result.tls = existing->tls;
        ++existing->referenceCount;
        return result;
    }

    const size_t firstModule = modules_.size();
    const size_t firstThunk = thunkOrder_.size();
    const uint64_t firstLoadOrder = nextLoadOrder_;
    const auto rollback = [&] {
        RollbackModules(firstModule);
        RollbackThunks(firstThunk);
        nextLoadOrder_ = firstLoadOrder;
    };

    try {
        auto result = LoadModuleInternal(std::move(name), image, requestedBase, 0);
        if (result.success) {
            modules_[firstModule].referenceCount = 1;
        } else {
            rollback();
        }
        return result;
    } catch (...) {
        rollback();
        throw;
    }
}

LoadResult ModuleManager::LoadModuleInternal(
    std::string name,
    std::span<const std::byte> image,
    uint64_t requestedBase,
    unsigned depth
) {
    if (depth >= 64) {
        return MakeFailure("Module dependency depth limit exceeded.");
    }

    std::vector<MemoryPermission> permissions;
    auto loaded = PELoader::MapImage(emulator_, image, requestedBase, name, true, permissions);
    if (!loaded.success) {
        return loaded;
    }
    if (depth != 0 && !loaded.isDll) {
        emulator_.GetMemory().Release(loaded.imageBase);
        return MakeFailure("Dependency is not a PE DLL.");
    }

    // Publish exports before binding imports so a dependency can refer back to this image.
    const size_t moduleIndex = modules_.size();
    try {
        LoadedModule module;
        module.name = name;
        module.base = loaded.imageBase;
        module.entryPoint = loaded.entryPoint;
        module.imageSize = loaded.imageSize;
        module.stackReserve = loaded.stackReserve;
        module.stackCommit = loaded.stackCommit;
        module.mappedSize = permissions.size() * GuestMemory::PAGE_SIZE;
        module.isDll = loaded.isDll;
        module.tls = loaded.tls;
        module.loadOrder = nextLoadOrder_++;
        module.exports = loaded.exports;
        module.runtimeFunctionRva = loaded.runtimeFunctionRva;
        module.runtimeFunctions = loaded.runtimeFunctions;
        modules_.push_back(std::move(module));
    } catch (...) {
        emulator_.GetMemory().Release(loaded.imageBase);
        throw;
    }

    std::vector<std::string> dependencies;
    std::string dependencyError;
    bool dependencyFailed = false;
    const ModuleLookup lookupModule = [&](const std::string& dependency) -> const LoadedModule* {
        const auto* module = FindLoaded(dependency);
        if (!module) {
            std::optional<std::vector<std::byte>> dependencyImage;
            try {
                if (provider_) {
                    dependencyImage = provider_(dependency);
                }
            } catch (const std::exception& error) {
                dependencyError = "Cannot read " + dependency + ": " + error.what();
                dependencyFailed = true;
                return nullptr;
            }

            if (!dependencyImage || dependencyImage->empty()) {
                dependencyError = "Guest DLL unavailable: " + dependency;
                return nullptr;
            }

            const auto result = LoadModuleInternal(dependency, *dependencyImage, 0, depth + 1);
            if (!result.success) {
                dependencyError = dependency + ": " + result.error;
                dependencyFailed = true;
                return nullptr;
            }
            module = FindLoaded(dependency);
        }

        if (dependency != name &&
            std::find(dependencies.begin(), dependencies.end(), dependency) == dependencies.end()) {
            dependencies.push_back(dependency);
        }
        return module;
    };

    const ThunkLookup lookupThunk = [this](std::string key) {
        return ResolveImportThunk(std::move(key));
    };
    const ImportResolver resolver = [&](std::string_view library, std::string_view symbol,
                                        uint16_t ordinal, bool byOrdinal) {
        dependencyError.clear();
        dependencyFailed = false;
        auto address = ResolveInternal(library, symbol, ordinal, byOrdinal, lookupModule, lookupThunk);
        if (address || !deferImports_ || dependencyFailed) {
            return address;
        }

        const auto libraryName = NormalizeModule(library);
        if (libraryName.empty() || (!byOrdinal && symbol.empty())) {
            return address;
        }
        return ResolveImportThunk('\0' + ImportKey(libraryName, symbol, ordinal, byOrdinal), true);
    };

    if (auto error = PELoader::BindImports(emulator_, loaded, resolver, permissions); !error.empty()) {
        if (!dependencyError.empty()) {
            error += " (" + dependencyError + ")";
        }
        return MakeFailure(std::move(error));
    }

    modules_[moduleIndex].dependencies = std::move(dependencies);
    return loaded;
}

std::optional<uint64_t> ModuleManager::ResolveImportThunk(std::string key, bool deferred) {
    if (const auto entry = importThunks_.find(key); entry != importThunks_.end()) {
        return entry->second;
    }

    const size_t count = thunkOrder_.size();
    const size_t slot = count % ThunksPerPage;
    if (slot == 0) {
        auto& memory = emulator_.GetMemory();
        const auto page = memory.Allocate(
            GuestMemory::PAGE_SIZE, GuestMemory::PAGE_SIZE, ThunkStart, ThunkEnd
        );
        if (!page) {
            return std::nullopt;
        }

        std::array<std::byte, GuestMemory::PAGE_SIZE> code;
        code.fill(std::byte{0xCC});
        if (!memory.Commit(*page, GuestMemory::PAGE_SIZE,
                           MemoryPermission::Read | MemoryPermission::Write) ||
            !memory.Write(*page, code) ||
            !memory.Protect(*page, GuestMemory::PAGE_SIZE,
                            MemoryPermission::Read | MemoryPermission::Execute)) {
            memory.Release(*page);
            return std::nullopt;
        }

        try {
            thunkPages_.push_back(*page);
        } catch (...) {
            memory.Release(*page);
            throw;
        }
    }

    const uint64_t address = thunkPages_.back() + slot * ThunkStride;
    try {
        thunkOrder_.push_back(key);
        importThunks_.emplace(key, address);
        if (deferred) {
            emulator_.RegisterImportStub(address);
            return address;
        }
        if (emulator_.RegisterNamedImport(address, std::move(key))) {
            return address;
        }
    } catch (...) {
        RollbackThunks(count);
        throw;
    }

    RollbackThunks(count);
    return std::nullopt;
}

std::optional<uint64_t> ModuleManager::Resolve(
    std::string_view library, std::string_view symbol, uint16_t ordinal, bool byOrdinal
) {
    return ResolveInternal(library, symbol, ordinal, byOrdinal,
        [this](const std::string& name) { return FindLoaded(name); },
        [this](std::string key) { return ResolveImportThunk(std::move(key)); });
}

std::optional<uint64_t> ModuleManager::Resolve(
    std::string_view library, std::string_view symbol, uint16_t ordinal, bool byOrdinal
) const {
    return ResolveInternal(library, symbol, ordinal, byOrdinal,
        [this](const std::string& name) { return FindLoaded(name); },
        [this](std::string key) -> std::optional<uint64_t> {
            const auto entry = importThunks_.find(key);
            return entry == importThunks_.end() ? std::nullopt : std::optional(entry->second);
        });
}

std::optional<uint64_t> ModuleManager::ResolveInternal(
    std::string_view library,
    std::string_view symbol,
    uint16_t ordinal,
    bool byOrdinal,
    const ModuleLookup& lookupModule,
    const ThunkLookup& lookupThunk,
    unsigned depth
) const {
    if (depth >= 16 || (!byOrdinal && (symbol.empty() ||
        symbol.find('\0') != std::string_view::npos))) {
        return std::nullopt;
    }

    const auto name = ResolveLibrary(library);
    if (name.empty()) {
        return std::nullopt;
    }

    auto key = ImportKey(name, symbol, ordinal, byOrdinal);
    if (emulator_.HasImportApi(key)) {
        return lookupThunk(std::move(key));
    }

    const auto* module = lookupModule(name);
    if (!module) {
        return std::nullopt;
    }

    const auto entry = std::find_if(module->exports.begin(), module->exports.end(),
        [&](const ExportSymbol& item) {
            return byOrdinal ? item.ordinal == ordinal : item.name == symbol;
        });
    if (entry == module->exports.end()) {
        return std::nullopt;
    }
    if (!entry->IsForwarder()) {
        if (entry->rva >= module->imageSize) {
            return std::nullopt;
        }
        return module->base + entry->rva;
    }

    // Copy the forwarder, since following it can add modules and invalidate the export storage.
    const auto forwarder = entry->forwarder;
    const auto extension = LowerAscii(forwarder).find(".dll.");
    const auto separator = extension == std::string::npos
        ? forwarder.find('.') : extension + 4;
    if (separator == std::string::npos || separator == 0 || separator + 1 == forwarder.size()) {
        return std::nullopt;
    }

    const std::string_view nextLibrary(forwarder.data(), separator);
    const std::string_view nextSymbol(forwarder.data() + separator + 1, forwarder.size() - separator - 1);
    if (nextSymbol.starts_with('#')) {
        uint16_t nextOrdinal = 0;
        const auto [end, error] = std::from_chars(
            nextSymbol.data() + 1, nextSymbol.data() + nextSymbol.size(), nextOrdinal
        );
        if (error != std::errc{} || end != nextSymbol.data() + nextSymbol.size()) {
            return std::nullopt;
        }
        return ResolveInternal(nextLibrary, {}, nextOrdinal, true, lookupModule, lookupThunk, depth + 1);
    }

    return ResolveInternal(nextLibrary, nextSymbol, 0, false, lookupModule, lookupThunk, depth + 1);
}

const LoadedModule* ModuleManager::Find(std::string_view name) const {
    return FindLoaded(NormalizeModule(Basename(name)));
}

bool ModuleManager::DisableThreadNotifications(uint64_t imageBase) {
    const auto module = std::ranges::find(modules_, imageBase, &LoadedModule::base);
    if (module == modules_.end() || !module->isDll || module->tls) {
        return false;
    }
    module->threadNotificationsDisabled = true;
    return true;
}

const LoadedModule* ModuleManager::FindByBase(uint64_t base) const {
    const auto entry = std::find_if(modules_.begin(), modules_.end(),
        [&](const LoadedModule& module) { return module.base == base; });
    return entry == modules_.end() ? nullptr : &*entry;
}

const LoadedModule* ModuleManager::FindImage(uint64_t address) const {
    const auto entry = std::find_if(modules_.begin(), modules_.end(), [&](const LoadedModule& module) {
        return address >= module.base && address - module.base < module.imageSize;
    });
    return entry == modules_.end() ? nullptr : &*entry;
}

LoadedModule* ModuleManager::FindLoaded(const std::string& name) {
    return const_cast<LoadedModule*>(std::as_const(*this).FindLoaded(name));
}

const LoadedModule* ModuleManager::FindLoaded(const std::string& name) const {
    const auto entry = std::find_if(modules_.begin(), modules_.end(),
        [&](const LoadedModule& module) { return module.name == name; });
    return entry == modules_.end() ? nullptr : &*entry;
}

const std::vector<LoadedModule>& ModuleManager::GetModules() const noexcept {
    return modules_;
}

bool ModuleManager::UnloadModule(std::string_view name) {
    auto* module = FindLoaded(NormalizeModule(Basename(name)));
    if (!module || module->referenceCount == 0) {
        return false;
    }
    if (module->referenceCount > 1) {
        --module->referenceCount;
        return true;
    }

    // A cycle remains alive only while it is reachable from an explicit load.
    std::vector<const LoadedModule*> pending;
    std::unordered_set<std::string> reachable;
    for (const auto& candidate : modules_) {
        if (&candidate != module && candidate.referenceCount != 0) {
            pending.push_back(&candidate);
        }
    }

    while (!pending.empty()) {
        const auto* needed = pending.back();
        pending.pop_back();
        if (!reachable.insert(needed->name).second) {
            continue;
        }
        for (const auto& dependency : needed->dependencies) {
            if (const auto* child = FindLoaded(dependency)) {
                pending.push_back(child);
            }
        }
    }

    --module->referenceCount;
    std::erase_if(modules_, [&](const LoadedModule& candidate) {
        if (reachable.contains(candidate.name)) {
            return false;
        }
        emulator_.GetMemory().Release(candidate.base);
        return true;
    });
    return true;
}

void ModuleManager::RollbackModules(size_t count) {
    while (modules_.size() > count) {
        emulator_.GetMemory().Release(modules_.back().base);
        modules_.pop_back();
    }
}

void ModuleManager::RollbackThunks(size_t count) {
    while (thunkOrder_.size() > count) {
        if (const auto entry = importThunks_.find(thunkOrder_.back()); entry != importThunks_.end()) {
            emulator_.UnregisterImportHandler(entry->second);
            importThunks_.erase(entry);
        }
        thunkOrder_.pop_back();
    }

    const size_t pageCount = (count + ThunksPerPage - 1) / ThunksPerPage;
    while (thunkPages_.size() > pageCount) {
        emulator_.GetMemory().Release(thunkPages_.back());
        thunkPages_.pop_back();
    }
}

void ModuleManager::Reset() {
    RollbackModules(0);
    RollbackThunks(0);
    nextLoadOrder_ = 1;
}

} // namespace xse::loader
