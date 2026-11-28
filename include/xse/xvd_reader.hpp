#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace xse {

enum class XvdType : uint32_t {
    Fixed = 0,
    Dynamic = 1
};

struct XvdRegion {
    uint64_t offset = 0;
    uint64_t size = 0;
};

struct XvdBatEntry {
    uint32_t logicalIndex = 0;
    uint32_t physicalIndex = 0xFFFFFFFF;
    bool allocated = false;
};

struct XvdMetadata {
    uint32_t formatVersion = 0;
    uint32_t flags = 0;
    uint32_t contentType = 0;
    XvdType type = XvdType::Fixed;

    uint64_t fileSize = 0;
    uint64_t virtualDriveSize = 0;

    uint32_t embeddedLength = 0;
    uint32_t userDataLength = 0;
    uint32_t xvcLength = 0;
    uint32_t dynamicHeaderLength = 0;
    uint32_t blockSize = 0;
    uint32_t odkId = 0;

    uint32_t mutablePageCount = 0;
    uint32_t persistentStorageSize = 0;

    bool encryptionDisabled = false;
    bool integrityDisabled = false;
    bool resilient = false;

    XvdRegion header;
    XvdRegion embeddedXvd;
    XvdRegion mutableData;
    XvdRegion hashTree;
    XvdRegion userData;
    XvdRegion xvcData;
    XvdRegion dynamicHeader;
    XvdRegion virtualDrive;

    std::vector<XvdBatEntry> bat;
    uint64_t allocatedBlocks = 0;
    uint32_t highestPhysicalBlock = 0;


    std::string contentId;
    std::string productId;
};

class XvdReader {
public:
    bool Open(const std::filesystem::path& path, std::string& error);
    const XvdMetadata& Metadata() const noexcept;

    bool ExtractRegion(
        const XvdRegion& region,
        const std::filesystem::path& destination,
        std::string& error
    ) const;

    bool ExtractEmbeddedXvd(
        const std::filesystem::path& destination,
        std::string& error
    ) const;

    bool LoadBat(std::string& error);
    bool ReadVirtualDrive(uint64_t offset, size_t length, std::vector<uint8_t>& output, std::string& error);

    bool ExtractUserData(
        const std::filesystem::path& destination,
        std::string& error
    ) const;

private:
    bool ReadAt(uint64_t offset, void* data, size_t size) const;
    bool ParseHeader(std::string& error);
    bool CalculateLayout(std::string& error);
    bool IsRangeValid(uint64_t offset, uint64_t size) const;

    static uint32_t ReadU32(const uint8_t* data);
    static uint64_t ReadU64(const uint8_t* data);
    static uint64_t AlignPage(uint64_t value);
    static uint64_t CalculateHashTreeSize(uint64_t dataPages, bool resilient);
    static std::string FormatGuid(const uint8_t* data);

    std::filesystem::path path_;
    XvdMetadata metadata_{};
    std::vector<uint8_t> header_;
};

}


