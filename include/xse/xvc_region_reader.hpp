#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace xse {

struct XvcKeySlot {
    uint32_t index = 0;
    std::string uuid;
};

struct XvcRegion {
    uint32_t regionId = 0;
    uint16_t keyId = 0xFFFF;
    bool encrypted = false;
    uint32_t flags = 0;
    uint32_t firstSegmentIndex = 0;
    uint64_t offset = 0;
    uint64_t length = 0;
    uint64_t hash = 0;
    std::string description;
};

struct XvcMetadata {
    std::string contentId;
    uint32_t version = 0;
    uint32_t regionCount = 0;
    uint32_t keyCount = 0;
    std::vector<XvcKeySlot> keys;
    std::vector<XvcRegion> regions;
};

class XvcRegionReader {
public:
    bool Open(
        const std::string& path,
        uint64_t xvcInfoOffset,
        uint64_t xvcInfoLength,
        std::string& error
    );

    const XvcMetadata& Metadata() const;

private:
    XvcMetadata metadata_;
};

}
