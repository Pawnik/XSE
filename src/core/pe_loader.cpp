#include "xse/pe_loader.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace xse::loader {
namespace {

constexpr uint64_t PageSize = 4096;
constexpr uint16_t MachineAmd64 = 0x8664;
constexpr uint16_t PE32Plus = 0x20B;

constexpr uint32_t SectionExecute = 0x20000000;
constexpr uint32_t SectionRead = 0x40000000;
constexpr uint32_t SectionWrite = 0x80000000;
constexpr uint16_t FileDll = 0x2000;

constexpr uint32_t MaxImageSize = 512u * 1024u * 1024u;
constexpr uint32_t MaxSections = 96;
constexpr uint32_t MaxDirectories = 16;
constexpr uint32_t MaxImports = 65536;
constexpr uint32_t MaxExports = 1000000;

struct ImageReservation {
    memory::GuestMemory& memory;
    uint64_t base;
    bool keep = false;

    ~ImageReservation() {
        if (!keep) {
            memory.Release(base);
        }
    }
};

template<typename T>
bool Read(
    std::span<const std::byte> data,
    uint64_t offset,
    T& value
) {
    if (offset > data.size() ||
        sizeof(T) > data.size() - offset) {
        return false;
    }

    std::memcpy(&value, data.data() + offset, sizeof(T));
    return true;
}

template<typename T>
bool Write(
    std::vector<std::byte>& data,
    uint64_t offset,
    T value
) {
    if (offset > data.size() ||
        sizeof(T) > data.size() - offset) {
        return false;
    }

    std::memcpy(data.data() + offset, &value, sizeof(T));
    return true;
}

bool Range(
    uint64_t offset,
    uint64_t size,
    uint64_t limit
) {
    return offset <= limit && size <= limit - offset;
}

uint64_t AlignUp(uint64_t value, uint64_t alignment) {
    if (alignment == 0) {
        return 0;
    }

    const uint64_t remainder = value % alignment;

    if (remainder == 0) {
        return value;
    }

    const uint64_t addition = alignment - remainder;

    if (value > UINT64_MAX - addition) {
        return 0;
    }

    return value + addition;
}

LoadResult Fail(std::string message) {
    LoadResult result;
    result.error = std::move(message);
    return result;
}

struct Section {
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawOffset = 0;
    uint32_t characteristics = 0;
};

bool ReadString(
    std::span<const std::byte> image,
    uint32_t rva,
    std::string& output,
    size_t maximum = 4096
) {
    output.clear();

    if (rva >= image.size()) {
        return false;
    }

    const size_t available = image.size() - rva;
    const size_t limit = std::min(available, maximum);

    for (size_t i = 0; i < limit; ++i) {
        const unsigned char c =
            std::to_integer<unsigned char>(image[rva + i]);

        if (c == 0) {
            return true;
        }

        if (c < 32 && c != '\t') {
            return false;
        }

        output.push_back(static_cast<char>(c));
    }

    return false;
}

bool IsExecutableRva(
    uint32_t rva,
    const std::vector<Section>& sections
) {
    for (const Section& section : sections) {
        const uint64_t extent =
            std::max(section.virtualSize, section.rawSize);

        if (rva >= section.virtualAddress &&
            static_cast<uint64_t>(rva) <
                static_cast<uint64_t>(section.virtualAddress) + extent) {
            return (section.characteristics & SectionExecute) != 0;
        }
    }

    return false;
}

bool ParseRelocations(
    std::vector<std::byte>& image,
    uint32_t rva,
    uint32_t size,
    uint64_t delta
) {
    if (rva == 0 || size == 0) {
        return false;
    }

    if (!Range(rva, size, image.size())) {
        return false;
    }

    uint64_t cursor = rva;
    const uint64_t end = static_cast<uint64_t>(rva) + size;

    while (cursor < end) {
        uint32_t pageRva = 0;
        uint32_t blockSize = 0;

        if (!Read(std::span<const std::byte>(image), cursor, pageRva) ||
            !Read(std::span<const std::byte>(image), cursor + 4, blockSize)) {
            return false;
        }

        if (blockSize < 8 ||
            (blockSize & 1) != 0 ||
            blockSize > end - cursor) {
            return false;
        }

        const uint32_t count = (blockSize - 8) / 2;

        for (uint32_t i = 0; i < count; ++i) {
            uint16_t item = 0;

            if (!Read(
                std::span<const std::byte>(image),
                cursor + 8 + static_cast<uint64_t>(i) * 2,
                item)) {
                return false;
            }

            const uint16_t type = item >> 12;
            const uint16_t offset = item & 0x0FFF;

            if (type == 0) {
                continue;
            }

            if (type != 10) {
                return false;
            }

            const uint64_t patch =
                static_cast<uint64_t>(pageRva) + offset;

            uint64_t value = 0;

            if (!Read(
                std::span<const std::byte>(image),
                patch,
                value)) {
                return false;
            }

            value += delta;

            if (!Write(image, patch, value)) {
                return false;
            }
        }

        cursor += blockSize;
    }

    return cursor == end;
}

bool ParseRuntimeFunctions(
    std::span<const std::byte> image,
    uint32_t rva,
    uint32_t size,
    std::vector<RuntimeFunction>& output
) {
    if (rva == 0 && size == 0) {
        return true;
    }

    if (rva == 0 || size == 0 || size % 12 != 0 ||
        !Range(rva, size, image.size())) {
        return false;
    }

    const uint32_t count = size / 12;

    if (count > 1000000) {
        return false;
    }

    output.reserve(count);

    uint32_t previousBegin = 0;

    for (uint32_t i = 0; i < count; ++i) {
        const uint64_t offset =
            static_cast<uint64_t>(rva) +
            static_cast<uint64_t>(i) * 12;

        RuntimeFunction item;

        if (!Read(image, offset, item.beginAddress) ||
            !Read(image, offset + 4, item.endAddress) ||
            !Read(image, offset + 8, item.unwindInfoAddress)) {
            return false;
        }

        if (item.beginAddress >= item.endAddress ||
            item.endAddress > image.size() ||
            item.unwindInfoAddress >= image.size() ||
            (i != 0 && item.beginAddress < previousBegin)) {
            return false;
        }

        previousBegin = item.beginAddress;
        output.push_back(item);
    }

    return true;
}

bool ParseTLS(
    std::span<const std::byte> image,
    uint32_t rva,
    uint32_t size,
    uint64_t base,
    TLSMetadata& output
) {
    if (rva == 0 && size == 0) {
        return true;
    }

    if (rva == 0 || size < 40 ||
        !Range(rva, 40, image.size())) {
        return false;
    }

    if (!Read(image, rva, output.startAddressOfRawData) ||
        !Read(image, rva + 8, output.endAddressOfRawData) ||
        !Read(image, rva + 16, output.addressOfIndex) ||
        !Read(image, rva + 24, output.addressOfCallbacks) ||
        !Read(image, rva + 32, output.sizeOfZeroFill) ||
        !Read(image, rva + 36, output.characteristics)) {
        return false;
    }

    auto validVa = [&](uint64_t va) {
        return va == 0 ||
            (va >= base && va - base < image.size());
    };

    if (!validVa(output.startAddressOfRawData) ||
        (output.endAddressOfRawData != 0 &&
            (output.endAddressOfRawData < base ||
             output.endAddressOfRawData - base > image.size())) ||
        !validVa(output.addressOfIndex) ||
        !validVa(output.addressOfCallbacks)) {
        return false;
    }

    if (output.startAddressOfRawData &&
        output.endAddressOfRawData <
            output.startAddressOfRawData) {
        return false;
    }

    return true;
}

bool ParseExports(
    std::span<const std::byte> image,
    uint32_t rva,
    uint32_t size,
    std::vector<ExportSymbol>& output
) {
    if (rva == 0 && size == 0) {
        return true;
    }

    if (rva == 0 || size < 40 ||
        !Range(rva, size, image.size())) {
        return false;
    }

    uint32_t ordinalBase = 0;
    uint32_t functionCount = 0;
    uint32_t nameCount = 0;
    uint32_t functionsRva = 0;
    uint32_t namesRva = 0;
    uint32_t ordinalsRva = 0;

    if (!Read(image, rva + 16, ordinalBase) ||
        !Read(image, rva + 20, functionCount) ||
        !Read(image, rva + 24, nameCount) ||
        !Read(image, rva + 28, functionsRva) ||
        !Read(image, rva + 32, namesRva) ||
        !Read(image, rva + 36, ordinalsRva)) {
        return false;
    }

    if (functionCount > MaxExports ||
        nameCount > MaxExports ||
        (functionCount != 0 && ordinalBase > UINT32_MAX - (functionCount - 1)) ||
        !Range(functionsRva,
            static_cast<uint64_t>(functionCount) * 4,
            image.size()) ||
        !Range(namesRva,
            static_cast<uint64_t>(nameCount) * 4,
            image.size()) ||
        !Range(ordinalsRva,
            static_cast<uint64_t>(nameCount) * 2,
            image.size())) {
        return false;
    }

    std::vector<std::vector<std::string>> names(functionCount);

    for (uint32_t i = 0; i < nameCount; ++i) {
        uint32_t nameRva = 0;
        uint16_t index = 0;
        std::string name;

        if (!Read(image, namesRva + static_cast<uint64_t>(i) * 4, nameRva) ||
            !Read(image, ordinalsRva + static_cast<uint64_t>(i) * 2, index) ||
            index >= functionCount ||
            !ReadString(image, nameRva, name) ||
            name.empty()) {
            return false;
        }

        names[index].push_back(std::move(name));
    }

    output.reserve(std::max(functionCount, nameCount));

    for (uint32_t i = 0; i < functionCount; ++i) {
        uint32_t functionRva = 0;

        if (!Read(
            image,
            functionsRva + static_cast<uint64_t>(i) * 4,
            functionRva)) {
            return false;
        }

        if (functionRva == 0) {
            continue;
        }

        if (functionRva >= image.size()) {
            return false;
        }

        ExportSymbol symbol;
        symbol.ordinal = ordinalBase + i;
        symbol.rva = functionRva;

        const uint64_t exportEnd =
            static_cast<uint64_t>(rva) + size;

        if (functionRva >= rva && functionRva < exportEnd) {
            const auto limit = std::min<uint64_t>(4096, exportEnd - functionRva);
            if (!ReadString(image, functionRva, symbol.forwarder, limit) ||
                symbol.forwarder.empty()) {
                return false;
            }
        }

        if (names[i].empty()) {
            output.push_back(std::move(symbol));
            continue;
        }

        for (auto& name : names[i]) {
            ExportSymbol named = symbol;
            named.name = std::move(name);
            output.push_back(std::move(named));
        }
    }

    return true;
}

bool ParseImports(
    std::span<const std::byte> image,
    uint32_t rva,
    uint32_t size,
    uint64_t base,
    std::vector<ImportSymbol>& imports
) {
    if (rva == 0 && size == 0) {
        return true;
    }

    if (rva == 0 || size < 20 ||
        !Range(rva, size, image.size())) {
        return false;
    }

    const uint64_t descriptorCount = size / 20;
    bool terminated = false;

    for (uint64_t d = 0; d < descriptorCount; ++d) {
        const uint64_t descriptor =
            static_cast<uint64_t>(rva) + d * 20;

        uint32_t originalThunk = 0;
        uint32_t timestamp = 0;
        uint32_t forwarder = 0;
        uint32_t nameRva = 0;
        uint32_t firstThunk = 0;

        if (!Read(image, descriptor, originalThunk) ||
            !Read(image, descriptor + 4, timestamp) ||
            !Read(image, descriptor + 8, forwarder) ||
            !Read(image, descriptor + 12, nameRva) ||
            !Read(image, descriptor + 16, firstThunk)) {
            return false;
        }

        if (originalThunk == 0 && timestamp == 0 &&
            forwarder == 0 && nameRva == 0 && firstThunk == 0) {
            terminated = true;
            break;
        }

        if (nameRva == 0 || firstThunk == 0) {
            return false;
        }

        std::string library;

        if (!ReadString(image, nameRva, library) || library.empty()) {
            return false;
        }

        const uint32_t lookup = originalThunk
            ? originalThunk : firstThunk;

        bool thunkTerminated = false;

        for (uint32_t i = 0; i < MaxImports; ++i) {
            const uint64_t lookupOffset =
                static_cast<uint64_t>(lookup) +
                static_cast<uint64_t>(i) * 8;

            const uint64_t iatOffset =
                static_cast<uint64_t>(firstThunk) +
                static_cast<uint64_t>(i) * 8;

            uint64_t value = 0;

            if (!Read(image, lookupOffset, value)) {
                return false;
            }

            if (value == 0) {
                thunkTerminated = true;
                break;
            }

            if (!Range(iatOffset, 8, image.size()) ||
                imports.size() >= MaxImports) {
                return false;
            }

            ImportSymbol symbol;
            symbol.library = library;
            symbol.iatAddress = base + iatOffset;

            constexpr uint64_t OrdinalFlag =
                0x8000000000000000ull;

            if ((value & OrdinalFlag) != 0) {
                if ((value & 0x7FFFFFFFFFFF0000ull) != 0) {
                    return false;
                }

                symbol.byOrdinal = true;
                symbol.ordinal = static_cast<uint16_t>(value);
            } else {
                if (value > UINT32_MAX ||
                    !Range(value, 3, image.size())) {
                    return false;
                }

                uint16_t hint = 0;

                if (!Read(image, value, hint) ||
                    !ReadString(image, static_cast<uint32_t>(value + 2),
                        symbol.name) ||
                    symbol.name.empty()) {
                    return false;
                }
            }

            imports.push_back(std::move(symbol));
        }

        if (!thunkTerminated) {
            return false;
        }
    }

    return terminated;
}

} // namespace

LoadResult PELoader::Load(
    Emulator& emulator,
    std::span<const std::byte> file,
    uint64_t requestedBase,
    const ImportResolver& resolver,
    std::string moduleName
) {
    std::vector<memory::MemoryPermission> permissions;
    auto image = MapImage(
        emulator, file, requestedBase, std::move(moduleName), false, permissions
    );
    if (!image.success) {
        return image;
    }

    ImageReservation reservation{emulator.GetMemory(), image.imageBase};
    auto error = BindImports(emulator, image, resolver, permissions);
    if (!error.empty()) {
        return Fail(std::move(error));
    }

    reservation.keep = true;
    return image;
}

LoadResult PELoader::MapImage(
    Emulator& emulator,
    std::span<const std::byte> file,
    uint64_t requestedBase,
    std::string moduleName,
    bool allowRelocation,
    std::vector<memory::MemoryPermission>& permissions
) {
    uint16_t mz = 0;
    uint32_t peOffset = 0;
    uint32_t signature = 0;

    if (!Read(file, 0, mz) || mz != 0x5A4D ||
        !Read(file, 0x3C, peOffset) ||
        !Read(file, peOffset, signature) ||
        signature != 0x4550) {
        return Fail("Invalid DOS or PE signature.");
    }

    const uint64_t coff = static_cast<uint64_t>(peOffset) + 4;

    uint16_t machine = 0;
    uint16_t sectionCount = 0;
    uint32_t timestamp = 0;
    uint16_t optionalSize = 0;
    uint16_t characteristics = 0;

    if (!Read(file, coff, machine) ||
        !Read(file, coff + 2, sectionCount) ||
        !Read(file, coff + 4, timestamp) ||
        !Read(file, coff + 16, optionalSize) ||
        !Read(file, coff + 18, characteristics)) {
        return Fail("Truncated COFF header.");
    }

    if (machine != MachineAmd64) {
        return Fail("Unsupported PE machine; AMD64 is required.");
    }

    if (sectionCount == 0 || sectionCount > MaxSections) {
        return Fail("Invalid PE section count.");
    }

    const uint64_t optional = coff + 20;

    uint16_t magic = 0;
    uint32_t entryRva = 0;
    uint64_t preferredBase = 0;
    uint32_t sectionAlignment = 0;
    uint32_t fileAlignment = 0;
    uint32_t imageSize = 0;
    uint64_t stackReserve = 0;
    uint64_t stackCommit = 0;
    uint32_t headersSize = 0;
    uint32_t directoryCount = 0;

    if (optionalSize < 112 ||
        !Range(optional, optionalSize, file.size()) ||
        !Read(file, optional, magic) ||
        magic != PE32Plus ||
        !Read(file, optional + 16, entryRva) ||
        !Read(file, optional + 24, preferredBase) ||
        !Read(file, optional + 32, sectionAlignment) ||
        !Read(file, optional + 36, fileAlignment) ||
        !Read(file, optional + 56, imageSize) ||
        !Read(file, optional + 60, headersSize) ||
        !Read(file, optional + 72, stackReserve) ||
        !Read(file, optional + 80, stackCommit) ||
        !Read(file, optional + 108, directoryCount)) {
        return Fail("Invalid or truncated PE32+ optional header.");
    }

    if (directoryCount > MaxDirectories ||
        directoryCount > (static_cast<uint32_t>(optionalSize) - 112u) / 8u) {
        return Fail("Invalid PE data-directory count.");
    }

    if (imageSize == 0 || imageSize > MaxImageSize ||
        headersSize == 0 || headersSize > imageSize ||
        headersSize > file.size() ||
        sectionAlignment == 0 || fileAlignment == 0 ||
        preferredBase % PageSize != 0) {
        return Fail("Invalid PE image dimensions or alignment.");
    }

    if (sectionAlignment < PageSize &&
        sectionAlignment != fileAlignment) {
        return Fail("Invalid PE section/file alignment combination.");
    }

    if (entryRva >= imageSize && entryRva != 0) {
        return Fail("Entry point exceeds image bounds.");
    }

    uint64_t base =
        requestedBase != 0 ? requestedBase : preferredBase;

    if (base % PageSize != 0 ||
        base > UINT64_MAX - imageSize) {
        return Fail("Invalid requested image base.");
    }

    const uint64_t mappedSize = AlignUp(imageSize, PageSize);

    if (mappedSize == 0 || base > UINT64_MAX - mappedSize) {
        return Fail("Image mapping range overflow.");
    }

    const uint64_t sectionTable = optional + optionalSize;
    const uint64_t sectionTableSize =
        static_cast<uint64_t>(sectionCount) * 40;

    if (!Range(sectionTable, sectionTableSize, file.size())) {
        return Fail("Truncated section table.");
    }

    std::vector<Section> sections;
    sections.reserve(sectionCount);

    for (uint16_t i = 0; i < sectionCount; ++i) {
        const uint64_t offset =
            sectionTable + static_cast<uint64_t>(i) * 40;

        Section section;

        if (!Read(file, offset + 8, section.virtualSize) ||
            !Read(file, offset + 12, section.virtualAddress) ||
            !Read(file, offset + 16, section.rawSize) ||
            !Read(file, offset + 20, section.rawOffset) ||
            !Read(file, offset + 36, section.characteristics)) {
            return Fail("Invalid section header.");
        }

        const uint64_t extent =
            std::max(section.virtualSize, section.rawSize);

        if (extent != 0 &&
            (!Range(section.virtualAddress, extent, imageSize) ||
             section.virtualAddress < headersSize)) {
            return Fail("Section virtual range is invalid or overlaps headers.");
        }

        if (section.rawSize != 0 &&
            (!Range(section.rawOffset, section.rawSize, file.size()) ||
             section.rawOffset < headersSize)) {
            return Fail("Section raw range exceeds file or overlaps headers.");
        }

        for (const Section& previous : sections) {
            const uint64_t previousExtent =
                std::max(previous.virtualSize, previous.rawSize);

            if (extent != 0 && previousExtent != 0) {
                const uint64_t a0 = section.virtualAddress;
                const uint64_t a1 = a0 + extent;
                const uint64_t b0 = previous.virtualAddress;
                const uint64_t b1 = b0 + previousExtent;

                if (a0 < b1 && b0 < a1) {
                    return Fail("Overlapping PE virtual sections are unsupported.");
                }
            }
        }

        sections.push_back(section);
    }

    std::vector<std::byte> image(imageSize, std::byte{0});
    std::memcpy(image.data(), file.data(), headersSize);

    for (const Section& section : sections) {
        if (section.rawSize != 0) {
            std::memcpy(
                image.data() + section.virtualAddress,
                file.data() + section.rawOffset,
                section.rawSize
            );
        }
    }

    std::array<uint32_t, MaxDirectories> directoryRva{};
    std::array<uint32_t, MaxDirectories> directorySize{};

    for (uint32_t i = 0; i < directoryCount; ++i) {
        const uint64_t offset = optional + 112 + i * 8;

        if (!Read(file, offset, directoryRva[i]) ||
            !Read(file, offset + 4, directorySize[i])) {
            return Fail("Truncated data directory.");
        }

        if ((directoryRva[i] == 0) != (directorySize[i] == 0)) {
            return Fail("Incomplete PE data directory.");
        }

        if (i != 4 && directoryRva[i] != 0 &&
            !Range(directoryRva[i], directorySize[i], image.size())) {
            return Fail("Data directory exceeds image bounds.");
        }
    }

    auto& guestMemory = emulator.GetMemory();
    if (!guestMemory.Reserve(base, mappedSize)) {
        if (requestedBase != 0 || !allowRelocation) {
            return Fail("Guest address range is already occupied or cannot be mapped.");
        }

        auto availableBase = guestMemory.Allocate(mappedSize);
        if (!availableBase) {
            return Fail("No free guest address range for PE image.");
        }
        base = *availableBase;
    }

    ImageReservation reservation{guestMemory, base};
    const uint64_t delta = base - preferredBase;

    if (delta != 0) {
        if (directoryCount <= 5 ||
            !ParseRelocations(
                image,
                directoryRva[5],
                directorySize[5],
                delta)) {
            return Fail("Image relocation failed or relocation data is absent.");
        }
    }

    LoadResult result;
    result.imageBase = base;
    result.imageSize = imageSize;
    result.stackReserve = stackReserve;
    result.stackCommit = stackCommit;
    result.timestamp = timestamp;
    result.characteristics = characteristics;
    result.isDll = (characteristics & FileDll) != 0;
    result.moduleName = std::move(moduleName);

    const auto imageView = std::span<const std::byte>(image);

    if (directoryCount > 0 &&
        !ParseExports(
            imageView,
            directoryRva[0],
            directorySize[0],
            result.exports)) {
        return Fail("Export directory is malformed.");
    }

    if (directoryCount > 3 &&
        !ParseRuntimeFunctions(
            imageView,
            directoryRva[3],
            directorySize[3],
            result.runtimeFunctions)) {
        return Fail("AMD64 exception directory is malformed.");
    }
    result.runtimeFunctionRva = directoryRva[3];

    if (directoryCount > 9 && directoryRva[9] != 0) {
        TLSMetadata metadata;

        if (!ParseTLS(
            imageView,
            directoryRva[9],
            directorySize[9],
            base,
            metadata)) {
            return Fail("TLS directory is malformed.");
        }

        result.tls = metadata;
    }

    if (directoryCount > 1 &&
        !ParseImports(
            imageView,
            directoryRva[1],
            directorySize[1],
            base,
            result.imports)) {
        return Fail("Import directory is malformed.");
    }

    if (entryRva != 0 && !IsExecutableRva(entryRva, sections)) {
        return Fail("Entry point does not belong to an executable section.");
    }

    const uint64_t pageCount = mappedSize / PageSize;

    permissions.assign(
        static_cast<size_t>(pageCount),
        memory::MemoryPermission::None
    );

    auto addPermissions = [&](uint64_t start, uint64_t size,
                              memory::MemoryPermission value) {
        if (size == 0) {
            return;
        }

        const uint64_t first = start / PageSize;
        const uint64_t last = (start + size - 1) / PageSize;

        for (uint64_t page = first; page <= last; ++page) {
            permissions[static_cast<size_t>(page)] =
                permissions[static_cast<size_t>(page)] | value;
        }
    };

    addPermissions(0, headersSize, memory::MemoryPermission::Read);

    for (const Section& section : sections) {
        const uint64_t extent =
            std::max(section.virtualSize, section.rawSize);

        memory::MemoryPermission value =
            memory::MemoryPermission::None;

        if (section.characteristics & SectionRead) {
            value = value | memory::MemoryPermission::Read;
        }

        if (section.characteristics & SectionWrite) {
            value = value | memory::MemoryPermission::Write;
        }

        if (section.characteristics & SectionExecute) {
            value = value | memory::MemoryPermission::Execute;
        }

        addPermissions(section.virtualAddress, extent, value);
    }

    // TLS AddressOfIndex may reside in an image gap outside every
    // section's declared virtual extent. The Windows loader still
    // initializes and accesses this DWORD at runtime.
    if (result.tls && result.tls->addressOfIndex != 0) {
        const uint64_t tlsIndexVa = result.tls->addressOfIndex;
        if (tlsIndexVa < base ||
            tlsIndexVa - base > mappedSize ||
            sizeof(uint32_t) > mappedSize - (tlsIndexVa - base)) {
            return Fail("TLS index address is outside the mapped image.");
        }

        addPermissions(
            tlsIndexVa - base,
            sizeof(uint32_t),
            memory::MemoryPermission::Read |
            memory::MemoryPermission::Write
        );
    }
    if (!guestMemory.Commit(
        base,
        mappedSize,
        memory::MemoryPermission::Read |
        memory::MemoryPermission::Write)) {
        return Fail("Could not commit guest memory for PE image.");
    }

    if (!guestMemory.Write(base, image)) {
        return Fail("Could not copy PE image into guest memory.");
    }

    result.entryPoint = entryRva ? base + entryRva : 0;
    result.success = true;
    reservation.keep = true;
    return result;
}

std::string PELoader::BindImports(
    Emulator& emulator,
    LoadResult& image,
    const ImportResolver& resolver,
    std::span<const memory::MemoryPermission> permissions
) {
    auto& guestMemory = emulator.GetMemory();
    for (auto& symbol : image.imports) {
        const auto address = resolver ? resolver(
            symbol.library, symbol.name, symbol.ordinal, symbol.byOrdinal
        ) : std::nullopt;
        if (!address || *address == 0) {
            return "Unresolved import " + symbol.library + "!" +
                (symbol.byOrdinal ? "#" + std::to_string(symbol.ordinal) : symbol.name);
        }

        if (!guestMemory.Write(symbol.iatAddress, std::as_bytes(std::span(&*address, 1)))) {
            return "Could not write resolved import address.";
        }
        symbol.resolvedAddress = *address;
    }

    for (size_t page = 0; page < permissions.size(); ++page) {
        if (!guestMemory.Protect(
            image.imageBase + page * PageSize,
            PageSize,
            permissions[page])) {
            return "Could not apply final PE page permissions.";
        }
    }

    return {};
}

}
