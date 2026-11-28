#include "xse/xvc_region_reader.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <utility>

namespace xse {
namespace {

constexpr uint64_t XVC_INFO_SIZE = 0xDA8;
constexpr uint64_t REGION_HEADER_SIZE = 0x80;
constexpr uint32_t MAX_KEYS = 0xC0;
constexpr uint32_t MAX_REGIONS = 65536;

uint16_t Read16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) |
           (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t Read32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t Read64(const uint8_t* p) {
    return static_cast<uint64_t>(Read32(p)) |
           (static_cast<uint64_t>(Read32(p + 4)) << 32);
}

std::string Hex(const uint8_t* data, size_t size) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');

    for (size_t i = 0; i < size; ++i)
        out << std::setw(2) << static_cast<unsigned>(data[i]);

    return out.str();
}

std::string ReadUtf16Ascii(const uint8_t* data, size_t chars) {
    std::string result;

    for (size_t i = 0; i < chars; ++i) {
        const uint16_t c = Read16(data + i * 2);

        if (c == 0)
            break;

        result.push_back(
            c >= 32 && c <= 126 ? static_cast<char>(c) : '?'
        );
    }

    return result;
}

bool ReadAt(
    std::ifstream& file,
    uint64_t offset,
    uint8_t* destination,
    size_t size
) {
    if (offset > static_cast<uint64_t>(
            std::numeric_limits<std::streamoff>::max()))
        return false;

    if (size > static_cast<size_t>(
            std::numeric_limits<std::streamsize>::max()))
        return false;

    file.clear();
    file.seekg(static_cast<std::streamoff>(offset), std::ios::beg);

    if (!file)
        return false;

    file.read(
        reinterpret_cast<char*>(destination),
        static_cast<std::streamsize>(size)
    );

    return file.gcount() == static_cast<std::streamsize>(size);
}

}

bool XvcRegionReader::Open(
    const std::string& path,
    uint64_t xvcInfoOffset,
    uint64_t xvcInfoLength,
    std::string& error
) {
    metadata_ = {};
    error.clear();

    std::ifstream file(path, std::ios::binary);

    if (!file) {
        error = "Cannot open XVD file";
        return false;
    }

    file.seekg(0, std::ios::end);
    const auto fileEnd = file.tellg();

    if (fileEnd < 0) {
        error = "Cannot determine file size";
        return false;
    }

    const uint64_t fileSize = static_cast<uint64_t>(fileEnd);

    if (xvcInfoOffset > fileSize ||
        xvcInfoLength > fileSize - xvcInfoOffset) {
        error = "XVC Info range exceeds file size";
        return false;
    }

    if (xvcInfoLength < XVC_INFO_SIZE) {
        error = "XVC Info section is too small";
        return false;
    }

    std::array<uint8_t, XVC_INFO_SIZE> info{};

    if (!ReadAt(file, xvcInfoOffset, info.data(), info.size())) {
        error = "Cannot read XVC Info header";
        return false;
    }

    metadata_.contentId = Hex(info.data(), 16);
    metadata_.version = Read32(info.data() + 0xD10);
    metadata_.regionCount = Read32(info.data() + 0xD14);
    metadata_.keyCount = Read16(info.data() + 0xD1E);

    if (metadata_.keyCount > MAX_KEYS) {
        error = "Invalid XVC key count";
        return false;
    }

    if (metadata_.regionCount > MAX_REGIONS) {
        error = "Invalid XVC region count";
        return false;
    }

    const uint64_t regionBytes =
        static_cast<uint64_t>(metadata_.regionCount) *
        REGION_HEADER_SIZE;

    if (regionBytes > xvcInfoLength - XVC_INFO_SIZE) {
        error = "XVC region table exceeds section bounds";
        return false;
    }

    for (uint32_t i = 0; i < MAX_KEYS; ++i) {
        const uint8_t* key = info.data() + 0x10 + i * 16;

        bool empty = true;

        for (size_t j = 0; j < 16; ++j) {
            if (key[j] != 0) {
                empty = false;
                break;
            }
        }

        if (!empty) {
            metadata_.keys.push_back({
                i,
                Hex(key, 16)
            });
        }
    }

    std::array<uint8_t, REGION_HEADER_SIZE> raw{};

    for (uint32_t i = 0; i < metadata_.regionCount; ++i) {
        const uint64_t regionOffset =
            xvcInfoOffset + XVC_INFO_SIZE +
            static_cast<uint64_t>(i) * REGION_HEADER_SIZE;

        if (!ReadAt(file, regionOffset, raw.data(), raw.size())) {
            error = "Cannot read XVC region header";
            metadata_ = {};
            return false;
        }

        XvcRegion region;

        region.regionId = Read32(raw.data() + 0x00);
        region.keyId = Read16(raw.data() + 0x04);
        region.flags = Read32(raw.data() + 0x08);
        region.firstSegmentIndex = Read32(raw.data() + 0x0C);

        region.description =
            ReadUtf16Ascii(raw.data() + 0x10, 0x20);

        region.offset = Read64(raw.data() + 0x50);
        region.length = Read64(raw.data() + 0x58);
        region.hash = Read64(raw.data() + 0x60);

        region.encrypted =
            region.keyId != 0xFFFF &&
            region.keyId < MAX_KEYS;

        if (region.length == 0) {
            error = "XVC region has zero length";
            metadata_ = {};
            return false;
        }

        metadata_.regions.push_back(std::move(region));
    }

    return true;
}

const XvcMetadata& XvcRegionReader::Metadata() const {
    return metadata_;
}

}
