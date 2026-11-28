#include "xse/xex_scanner.hpp"

#include <algorithm>
#include <cstring>
#include <cwctype>
#include <limits>

namespace xse {
namespace {

bool Fits(size_t total, uint64_t offset, uint64_t length) {
    return offset <= total && length <= total - offset;
}

constexpr uint32_t XEX2_MAGIC = 0x58455832;
constexpr uint32_t XEX_HEADER_ENTRY_POINT = 0x00010100;
constexpr uint32_t XEX_HEADER_IMAGE_BASE_ADDRESS = 0x00010201;
constexpr uint32_t XEX_HEADER_DEFAULT_STACK_SIZE = 0x00020200;

}

uint32_t XboxTitleScanner::ReadBE32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) |
           (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) |
           uint32_t(p[3]);
}

bool XboxTitleScanner::IsXexName(const std::wstring& name) {
    if (name.size() < 4) return false;
    const size_t p = name.size() - 4;

    return std::towlower(name[p]) == L'.' &&
           std::towlower(name[p + 1]) == L'x' &&
           std::towlower(name[p + 2]) == L'e' &&
           std::towlower(name[p + 3]) == L'x';
}

bool XboxTitleScanner::ReadModule(
    NtfsReader& volume,
    uint64_t mftRecord,
    const NtfsFile& file,
    XexModule& module,
    std::string& error
) {
    std::vector<uint8_t> bytes;

    if (!volume.ReadFile(mftRecord, bytes, error))
        return false;

    if (bytes.size() < 0x18 ||
        ReadBE32(bytes.data()) != XEX2_MAGIC) {
        error = "Unsupported executable format: expected XEX2";
        return false;
    }

    const uint32_t moduleFlags = ReadBE32(bytes.data() + 0x04);
    const uint32_t headerSize = ReadBE32(bytes.data() + 0x08);
    const uint32_t reserved = ReadBE32(bytes.data() + 0x0C);
    const uint32_t securityOffset = ReadBE32(bytes.data() + 0x10);
    const uint32_t headerCount = ReadBE32(bytes.data() + 0x14);

    if (reserved != 0 ||
        headerSize < 0x18 ||
        headerSize > bytes.size() ||
        headerCount > 4096 ||
        !Fits(bytes.size(), 0x18, uint64_t(headerCount) * 8)) {
        error = "Invalid XEX2 header";
        return false;
    }

    if (!Fits(bytes.size(), securityOffset, 0x184)) {
        error = "XEX2 security header is outside the file";
        return false;
    }

    const uint8_t* security = bytes.data() + securityOffset;

    const uint32_t securitySize = ReadBE32(security + 0x00);
    const uint32_t imageSize = ReadBE32(security + 0x04);
    const uint32_t imageFlags = ReadBE32(security + 0x10C);
    const uint32_t loadAddress = ReadBE32(security + 0x110);
    const uint32_t exportTable = ReadBE32(security + 0x160);
    const uint32_t pageCount = ReadBE32(security + 0x180);

    if (securitySize < 0x184 ||
        !Fits(bytes.size(), securityOffset, securitySize) ||
        imageSize == 0 ||
        imageSize > 0x80000000u ||
        pageCount > 0x100000 ||
        !Fits(securitySize, 0x184, uint64_t(pageCount) * 24)) {
        error = "Invalid XEX2 security information";
        return false;
    }

    module = {};
    module.mftRecord = mftRecord;
    module.fileSize = bytes.size();
    module.moduleFlags = moduleFlags;
    module.headerSize = headerSize;
    module.securityOffset = securityOffset;
    module.optionalHeaderCount = headerCount;
    module.securityHeaderSize = securitySize;
    module.imageSize = imageSize;
    module.imageFlags = imageFlags;
    module.loadAddress = loadAddress;
    module.imageBase = loadAddress;
    module.exportTable = exportTable;
    module.pageDescriptorCount = pageCount;
    module.name = file.name;
    module.rawFile = std::move(bytes);

    module.optionalHeaders.reserve(headerCount);

    for (uint32_t i = 0; i < headerCount; ++i) {
        const size_t offset = 0x18 + size_t(i) * 8;

        XexOptionalHeader entry;
        entry.key = ReadBE32(module.rawFile.data() + offset);
        entry.value = ReadBE32(module.rawFile.data() + offset + 4);

        module.optionalHeaders.push_back(entry);

        switch (entry.key) {
        case XEX_HEADER_ENTRY_POINT:
            module.entryPoint = entry.value;
            break;

        case XEX_HEADER_IMAGE_BASE_ADDRESS:
            module.imageBase = entry.value;
            break;

        case XEX_HEADER_DEFAULT_STACK_SIZE:
            module.stackSize = entry.value;
            break;

        default:
            break;
        }
    }

    module.pageDescriptors.reserve(pageCount);

    for (uint32_t i = 0; i < pageCount; ++i) {
        const size_t offset = securityOffset + 0x184 + size_t(i) * 24;

        XexPageDescriptor descriptor;
        descriptor.value = ReadBE32(module.rawFile.data() + offset);
        descriptor.sectionType = descriptor.value & 0xF;
        descriptor.pageCount = descriptor.value >> 4;

        module.pageDescriptors.push_back(descriptor);
    }

    return true;
}

bool XboxTitleScanner::Scan(
    NtfsReader& volume,
    std::vector<XexModule>& modules,
    std::string& error
) {
    modules.clear();

    std::vector<NtfsFile> files;
    if (!volume.Enumerate(files, error))
        return false;

    for (const NtfsFile& file : files) {
        if (file.directory || !IsXexName(file.name))
            continue;

        XexModule module;
        std::string parseError;

        if (ReadModule(
            volume,
            file.recordNumber,
            file,
            module,
            parseError
        )) {
            modules.push_back(std::move(module));
        }
    }

    return true;
}

}
