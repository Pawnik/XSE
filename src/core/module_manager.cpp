#include "xse/module_manager.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <utility>

namespace xse::loader {
namespace {

std::string Normalize(std::string_view value) {
    std::string result;
    result.reserve(value.size());

    for (unsigned char c : value) {
        result.push_back(static_cast<char>(std::tolower(c)));
    }

    return result;
}

std::string Basename(std::string_view value) {
    const size_t slash = value.find_last_of("/\\");

    return std::string(
        slash == std::string_view::npos
            ? value
            : value.substr(slash + 1)
    );
}

bool ContainsName(
    const std::vector<std::string>& names,
    std::string_view name
) {
    const std::string normalized = Normalize(Basename(name));

    return std::any_of(
        names.begin(),
        names.end(),
        [&](const std::string& item) {
            return Normalize(Basename(item)) == normalized;
        }
    );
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

LoadResult ModuleManager::LoadModule(
    std::string name,
    std::span<const std::byte> image,
    uint64_t requestedBase
) {
    if (name.empty()) {
        return MakeFailure("Module name cannot be empty.");
    }

    name = Basename(name);

    if (name.empty()) {
        return MakeFailure("Invalid module name.");
    }

    if (LoadedModule* existing = nullptr; false) {
        (void)existing;
    }

    if (const LoadedModule* existing = Find(name)) {
        auto iterator = std::find_if(
            modules_.begin(),
            modules_.end(),
            [&](const LoadedModule& module) {
                return &module == existing;
            }
        );

        if (iterator == modules_.end() ||
            iterator->referenceCount == UINT32_MAX) {
            return MakeFailure("Module reference count overflow.");
        }

        ++iterator->referenceCount;

        LoadResult result;
        result.success = true;
        result.moduleName = iterator->name;
        result.imageBase = iterator->base;
        result.entryPoint = iterator->entryPoint;
        result.imageSize = iterator->imageSize;
        result.isDll = iterator->isDll;
        return result;
    }

    std::vector<std::string> loadingStack;
    std::vector<std::string> transaction;

    LoadResult result = LoadModuleInternal(
        std::move(name),
        image,
        requestedBase,
        true,
        loadingStack,
        transaction
    );

    if (!result.success) {
        for (auto iterator = transaction.rbegin();
             iterator != transaction.rend();
             ++iterator) {
            const auto module = std::find_if(
                modules_.begin(),
                modules_.end(),
                [&](const LoadedModule& item) {
                    return Normalize(item.name) == Normalize(*iterator);
                }
            );

            if (module != modules_.end()) {
                emulator_.GetMemory().Unmap(
                    module->base,
                    module->mappedSize
                );

                modules_.erase(module);
            }
        }
    }

    return result;
}

LoadResult ModuleManager::LoadModuleInternal(
    std::string name,
    std::span<const std::byte> image,
    uint64_t requestedBase,
    bool rootModule,
    std::vector<std::string>& loadingStack,
    std::vector<std::string>& transaction
) {
    name = Basename(name);

    if (name.empty()) {
        return MakeFailure("Invalid dependency module name.");
    }

    const std::string normalized = Normalize(name);

    if (Find(name)) {
        return MakeFailure("Module is already loaded: " + name);
    }

    if (loadingStack.size() >= 64) {
        return MakeFailure("Module dependency depth limit exceeded.");
    }

    if (std::any_of(
        loadingStack.begin(),
        loadingStack.end(),
        [&](const std::string& item) {
            return Normalize(item) == normalized;
        })) {
        return MakeFailure(
            "Cyclic module dependency detected: " + name
        );
    }

    loadingStack.push_back(name);

    std::vector<std::string> dependencies;

    ImportResolver resolver =
        [this, &dependencies, &loadingStack, &transaction](
            std::string_view library,
            std::string_view symbol,
            uint16_t ordinal,
            bool byOrdinal
        ) -> std::optional<uint64_t> {
            const std::string dependencyName = Basename(library);

            if (dependencyName.empty()) {
                return std::nullopt;
            }

            if (!ContainsName(dependencies, dependencyName)) {
                if (!Find(dependencyName)) {
                    if (!provider_) {
                        return std::nullopt;
                    }

                    std::optional<std::vector<std::byte>> dependencyImage;

                    try {
                        dependencyImage = provider_(dependencyName);
                    }
                    catch (...) {
                        return std::nullopt;
                    }

                    if (!dependencyImage || dependencyImage->empty()) {
                        return std::nullopt;
                    }

                    LoadResult dependencyResult = LoadModuleInternal(
                        dependencyName,
                        *dependencyImage,
                        0,
                        false,
                        loadingStack,
                        transaction
                    );

                    if (!dependencyResult.success) {
                        return std::nullopt;
                    }
                }

                dependencies.push_back(dependencyName);
            }

            if (auto address = Resolve(
                dependencyName,
                symbol,
                ordinal,
                byOrdinal
            )) {
                return address;
            }

            if (!byOrdinal && !symbol.empty()) {
                return ResolveImportThunk(symbol);
            }

            return std::nullopt;
        };

    LoadResult loaded = PELoader::Load(
        emulator_,
        image,
        requestedBase,
        resolver,
        name
    );

    loadingStack.pop_back();

    if (!loaded.success) {
        return loaded;
    }

    for (const std::string& dependencyName : dependencies) {
        auto dependency = std::find_if(
            modules_.begin(),
            modules_.end(),
            [&](const LoadedModule& module) {
                return Normalize(module.name) ==
                    Normalize(dependencyName);
            }
        );

        if (dependency == modules_.end()) {
            emulator_.GetMemory().Unmap(
                loaded.imageBase,
                ((static_cast<uint64_t>(loaded.imageSize) + 4095) / 4096) * 4096
            );

            return MakeFailure(
                "Resolved dependency disappeared during module loading."
            );
        }

        if (dependency->referenceCount == UINT32_MAX) {
            emulator_.GetMemory().Unmap(
                loaded.imageBase,
                ((static_cast<uint64_t>(loaded.imageSize) + 4095) / 4096) * 4096
            );

            return MakeFailure("Module reference count overflow.");
        }
    }

    LoadedModule module;
    module.name = name;
    module.base = loaded.imageBase;
    module.entryPoint = loaded.entryPoint;
    module.imageSize = loaded.imageSize;
    module.mappedSize =
        ((static_cast<uint64_t>(loaded.imageSize) + 4095) / 4096) * 4096;
    module.referenceCount = rootModule ? 1u : 0u;
    module.isDll = loaded.isDll;
    module.loadOrder = nextLoadOrder_++;
    module.exports = loaded.exports;
    module.dependencies = dependencies;

    modules_.push_back(std::move(module));

    for (const std::string& dependencyName : dependencies) {
        auto dependency = std::find_if(
            modules_.begin(),
            modules_.end(),
            [&](const LoadedModule& item) {
                return Normalize(item.name) ==
                    Normalize(dependencyName);
            }
        );

        if (dependency != modules_.end()) {
            ++dependency->referenceCount;
        }
    }

    transaction.push_back(name);

    return loaded;
}

std::optional<uint64_t> ModuleManager::ResolveImportThunk(
    std::string_view symbol
) {
    if (symbol.empty()) {
        return std::nullopt;
    }

    const std::string key = Normalize(symbol);

    const auto existing = importThunks_.find(key);
    if (existing != importThunks_.end()) {
        return existing->second;
    }

    constexpr uint64_t ThunkLimit = 0x7F000000ull;
    constexpr uint64_t ThunkStride = 16;

    if (nextImportThunk_ > ThunkLimit - ThunkStride) {
        return std::nullopt;
    }

    const uint64_t address = nextImportThunk_;

    if (!emulator_.RegisterNamedImport(address, std::string(symbol))) {
        return std::nullopt;
    }

    nextImportThunk_ += ThunkStride;
    importThunks_.emplace(key, address);

    return address;
}
std::optional<uint64_t> ModuleManager::Resolve(
    std::string_view library,
    std::string_view symbol,
    uint16_t ordinal,
    bool byOrdinal
) const {
    return ResolveInternal(
        library,
        symbol,
        ordinal,
        byOrdinal,
        0
    );
}

std::optional<uint64_t> ModuleManager::ResolveInternal(
    std::string_view library,
    std::string_view symbol,
    uint16_t ordinal,
    bool byOrdinal,
    unsigned depth
) const {
    if (depth >= 16) {
        return std::nullopt;
    }

    const LoadedModule* module = Find(Basename(library));

    if (!module) {
        return std::nullopt;
    }

    for (const ExportSymbol& item : module->exports) {
        const bool match = byOrdinal
            ? item.ordinal == ordinal
            : !item.name.empty() && item.name == symbol;

        if (!match) {
            continue;
        }

        if (!item.IsForwarder()) {
            if (item.rva >= module->imageSize ||
                module->base > UINT64_MAX - item.rva) {
                return std::nullopt;
            }

            return module->base + item.rva;
        }

        const size_t separator = item.forwarder.find('.');

        if (separator == std::string::npos ||
            separator == 0 ||
            separator + 1 >= item.forwarder.size()) {
            return std::nullopt;
        }

        const std::string nextLibrary =
            item.forwarder.substr(0, separator);

        const std::string nextSymbol =
            item.forwarder.substr(separator + 1);

        if (nextSymbol.size() > 1 && nextSymbol[0] == '#') {
            try {
                size_t parsedLength = 0;

                const unsigned long parsed = std::stoul(
                    nextSymbol.substr(1),
                    &parsedLength,
                    10
                );

                if (parsedLength != nextSymbol.size() - 1 ||
                    parsed > UINT16_MAX) {
                    return std::nullopt;
                }

                return ResolveInternal(
                    nextLibrary,
                    {},
                    static_cast<uint16_t>(parsed),
                    true,
                    depth + 1
                );
            }
            catch (...) {
                return std::nullopt;
            }
        }

        return ResolveInternal(
            nextLibrary,
            nextSymbol,
            0,
            false,
            depth + 1
        );
    }

    return std::nullopt;
}

const LoadedModule* ModuleManager::Find(
    std::string_view name
) const {
    const std::string normalized = Normalize(Basename(name));

    const auto iterator = std::find_if(
        modules_.begin(),
        modules_.end(),
        [&](const LoadedModule& module) {
            return Normalize(module.name) == normalized;
        }
    );

    return iterator == modules_.end() ? nullptr : &*iterator;
}

const std::vector<LoadedModule>&
ModuleManager::GetModules() const noexcept {
    return modules_;
}

bool ModuleManager::DestroyModule(std::string_view name) {
    const std::string normalized = Normalize(Basename(name));

    const auto iterator = std::find_if(
        modules_.begin(),
        modules_.end(),
        [&](const LoadedModule& module) {
            return Normalize(module.name) == normalized;
        }
    );

    if (iterator == modules_.end()) {
        return false;
    }

    const uint64_t base = iterator->base;
    const uint64_t mappedSize = iterator->mappedSize;
    const std::vector<std::string> dependencies = iterator->dependencies;

    if (!emulator_.GetMemory().Unmap(base, mappedSize)) {
        return false;
    }

    modules_.erase(iterator);

    for (const std::string& dependency : dependencies) {
        ReleaseDependency(dependency);
    }

    return true;
}

bool ModuleManager::ReleaseDependency(std::string_view name) {
    const std::string normalized = Normalize(Basename(name));

    auto iterator = std::find_if(
        modules_.begin(),
        modules_.end(),
        [&](const LoadedModule& module) {
            return Normalize(module.name) == normalized;
        }
    );

    if (iterator == modules_.end()) {
        return false;
    }

    if (iterator->referenceCount == 0) {
        return false;
    }

    --iterator->referenceCount;

    if (iterator->referenceCount == 0) {
        return DestroyModule(name);
    }

    return true;
}

bool ModuleManager::UnloadModule(std::string_view name) {
    const std::string normalized = Normalize(Basename(name));

    auto iterator = std::find_if(
        modules_.begin(),
        modules_.end(),
        [&](const LoadedModule& module) {
            return Normalize(module.name) == normalized;
        }
    );

    if (iterator == modules_.end() ||
        iterator->referenceCount == 0) {
        return false;
    }

    if (iterator->referenceCount > 1) {
        --iterator->referenceCount;
        return true;
    }

    return DestroyModule(name);
}

void ModuleManager::Reset() {
    std::sort(
        modules_.begin(),
        modules_.end(),
        [](const LoadedModule& a, const LoadedModule& b) {
            return a.loadOrder > b.loadOrder;
        }
    );

    for (const LoadedModule& module : modules_) {
        emulator_.GetMemory().Unmap(
            module.base,
            module.mappedSize
        );
    }

    modules_.clear();
    nextLoadOrder_ = 1;
}

}
