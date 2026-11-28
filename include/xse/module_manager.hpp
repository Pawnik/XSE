#pragma once

#include "xse/pe_loader.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <unordered_set>

namespace xse::loader {

using ModuleProvider = std::function<std::optional<std::vector<std::byte>>(
    std::string_view moduleName
)>;

struct LoadedModule {
    std::string name;
    uint64_t base = 0;
    uint64_t entryPoint = 0;
    uint64_t mappedSize = 0;
    uint32_t imageSize = 0;
    uint64_t stackReserve = 0;
    uint64_t stackCommit = 0;
    uint32_t referenceCount = 0; // Explicit loads. Dependency edges are tracked separately.
    bool isDll = false;
    bool threadNotificationsDisabled = false;
    uint64_t loadOrder = 0;
    std::optional<TLSMetadata> tls;

    std::vector<ExportSymbol> exports;
    std::vector<std::string> dependencies;
    uint32_t runtimeFunctionRva = 0;
    std::vector<RuntimeFunction> runtimeFunctions;
};

struct ImportThunkInfo {
    std::string name;
    bool deferred;
};

class ModuleManager {
public:
    explicit ModuleManager(Emulator& emulator);

    ModuleManager(const ModuleManager&) = delete;
    ModuleManager& operator=(const ModuleManager&) = delete;

    void SetModuleProvider(ModuleProvider provider);
    void SetDeferredImports(bool enabled) noexcept;
    std::optional<ImportThunkInfo> ImportAt(uint64_t address) const;

    bool RegisterApiSet(std::string_view contract, std::string_view host);
    bool RegisterSystemImport(
        std::string_view library, std::string_view name,
        kernel::ImportDispatcher::Handler handler
    );
    bool RegisterSystemImport(
        std::string_view library, uint16_t ordinal,
        kernel::ImportDispatcher::Handler handler
    );

    LoadResult LoadModule(
        std::string name,
        std::span<const std::byte> image,
        uint64_t requestedBase = 0
    );

    bool UnloadModule(std::string_view name);
    bool DisableThreadNotifications(uint64_t imageBase);
    LoadResult LoadProvidedLibrary(std::string_view library);
    std::optional<std::string> SystemLibrary(std::string_view library) const;

    std::optional<uint64_t> Resolve(
        std::string_view library,
        std::string_view symbol,
        uint16_t ordinal = 0,
        bool byOrdinal = false
    );

    std::optional<uint64_t> Resolve(
        std::string_view library,
        std::string_view symbol,
        uint16_t ordinal = 0,
        bool byOrdinal = false
    ) const;

    const LoadedModule* Find(std::string_view name) const;
    const LoadedModule* FindByBase(uint64_t base) const;
    const LoadedModule* FindImage(uint64_t address) const;
    const std::vector<LoadedModule>& GetModules() const noexcept;

    void Reset();

private:
    using ModuleLookup = std::function<const LoadedModule*(const std::string&)>;
    using ThunkLookup = std::function<std::optional<uint64_t>(std::string)>;

    LoadResult LoadModuleInternal(
        std::string name,
        std::span<const std::byte> image,
        uint64_t requestedBase,
        unsigned depth
    );

    std::optional<uint64_t> ResolveImportThunk(std::string key, bool deferred = false);
    void RollbackThunks(size_t count);
    void RollbackModules(size_t count);
    LoadedModule* FindLoaded(const std::string& name);
    const LoadedModule* FindLoaded(const std::string& name) const;
    std::string ResolveLibrary(std::string_view library) const;

    std::optional<uint64_t> ResolveInternal(
        std::string_view library,
        std::string_view symbol,
        uint16_t ordinal,
        bool byOrdinal,
        const ModuleLookup& lookupModule,
        const ThunkLookup& lookupThunk,
        unsigned depth = 0
    ) const;

    Emulator& emulator_;
    ModuleProvider provider_;
    bool deferImports_ = false;
    std::vector<LoadedModule> modules_;
    uint64_t nextLoadOrder_ = 1;
    std::unordered_map<std::string, std::string> apiSets_;
    std::unordered_set<std::string> systemLibraries_;
    std::unordered_map<std::string, uint64_t> importThunks_;
    std::vector<std::string> thunkOrder_;
    std::vector<uint64_t> thunkPages_;
};

}

