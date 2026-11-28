#pragma once

#include "xse/emulator.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace xse::loader {

struct ImportSymbol {
    std::string library;
    std::string name;
    uint16_t ordinal = 0;
    bool byOrdinal = false;
    uint64_t iatAddress = 0;
    uint64_t resolvedAddress = 0;
};

struct ExportSymbol {
    std::string name;
    uint32_t ordinal = 0;
    uint32_t rva = 0;
    std::string forwarder;

    bool IsForwarder() const noexcept {
        return !forwarder.empty();
    }
};

struct RuntimeFunction {
    uint32_t beginAddress = 0;
    uint32_t endAddress = 0;
    uint32_t unwindInfoAddress = 0;
};

struct TLSMetadata {
    uint64_t startAddressOfRawData = 0;
    uint64_t endAddressOfRawData = 0;
    uint64_t addressOfIndex = 0;
    uint64_t addressOfCallbacks = 0;
    uint32_t sizeOfZeroFill = 0;
    uint32_t characteristics = 0;
};

struct LoadResult {
    bool success = false;
    uint64_t imageBase = 0;
    uint64_t entryPoint = 0;
    uint32_t imageSize = 0;
    uint64_t stackReserve = 0;
    uint64_t stackCommit = 0;
    uint32_t timestamp = 0;
    uint16_t characteristics = 0;
    bool isDll = false;
    std::string moduleName;
    std::string error;

    std::vector<ImportSymbol> imports;
    std::vector<ExportSymbol> exports;
    uint32_t runtimeFunctionRva = 0;
    std::vector<RuntimeFunction> runtimeFunctions;

    std::optional<TLSMetadata> tls;
};

using ImportResolver = std::function<std::optional<uint64_t>(
    std::string_view library,
    std::string_view name,
    uint16_t ordinal,
    bool byOrdinal
)>;

class PELoader {
public:
    static LoadResult Load(
        Emulator& emulator,
        std::span<const std::byte> file,
        uint64_t loadBase = 0,
        const ImportResolver& resolver = {},
        std::string moduleName = {}
    );

private:
    friend class ModuleManager;

    static LoadResult MapImage(
        Emulator& emulator,
        std::span<const std::byte> file,
        uint64_t requestedBase,
        std::string moduleName,
        bool allowRelocation,
        std::vector<memory::MemoryPermission>& permissions
    );

    static std::string BindImports(
        Emulator& emulator,
        LoadResult& image,
        const ImportResolver& resolver,
        std::span<const memory::MemoryPermission> permissions
    );
};

}
