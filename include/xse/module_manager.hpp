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
    uint32_t referenceCount = 0;
    bool isDll = false;
    uint64_t loadOrder = 0;

    std::vector<ExportSymbol> exports;
    std::vector<std::string> dependencies;
};

class ModuleManager {
public:
    explicit ModuleManager(Emulator& emulator);

    ModuleManager(const ModuleManager&) = delete;
    ModuleManager& operator=(const ModuleManager&) = delete;

    void SetModuleProvider(ModuleProvider provider);

    LoadResult LoadModule(
        std::string name,
        std::span<const std::byte> image,
        uint64_t requestedBase = 0
    );

    bool UnloadModule(std::string_view name);

    std::optional<uint64_t> Resolve(
        std::string_view library,
        std::string_view symbol,
        uint16_t ordinal = 0,
        bool byOrdinal = false
    ) const;

    const LoadedModule* Find(std::string_view name) const;
    const std::vector<LoadedModule>& GetModules() const noexcept;

    void Reset();

private:
    LoadResult LoadModuleInternal(
        std::string name,
        std::span<const std::byte> image,
        uint64_t requestedBase,
        bool rootModule,
        std::vector<std::string>& loadingStack,
        std::vector<std::string>& transaction
    );

    std::optional<uint64_t> ResolveImportThunk(std::string_view symbol);
    bool DestroyModule(std::string_view name);
    bool ReleaseDependency(std::string_view name);

    std::optional<uint64_t> ResolveInternal(
        std::string_view library,
        std::string_view symbol,
        uint16_t ordinal,
        bool byOrdinal,
        unsigned depth
    ) const;

    Emulator& emulator_;
    ModuleProvider provider_;
    std::vector<LoadedModule> modules_;
    uint64_t nextLoadOrder_ = 1;
    uint64_t nextImportThunk_ = 0x0000700000000000ull;
    std::unordered_map<std::string, uint64_t> importThunks_;
    std::unordered_set<uint64_t> mappedImportThunkPages_;
};

}

