#include "xse/xvd_reader.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>

namespace xse {

namespace {
constexpr uint64_t HeaderSize = 0x3000;
constexpr uint64_t PageSize = 0x1000;
constexpr uint64_t DefaultBlockSize = 0xAA000;
constexpr uint64_t HashesPerPage = 170;
constexpr uint64_t HashLength = 24;
constexpr uint64_t SignatureSize = 0x200;
constexpr uint64_t MagicOffset = 0x200;

bool AddOverflow(uint64_t a, uint64_t b, uint64_t& result) {
    if (b > std::numeric_limits<uint64_t>::max() - a)
        return true;
    result = a + b;
    return false;
}

uint64_t DivideRoundUp(uint64_t value, uint64_t divisor) {
    return value / divisor + ((value % divisor) != 0);
}
}

uint32_t XvdReader::ReadU32(const uint8_t* p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

uint64_t XvdReader::ReadU64(const uint8_t* p) {
    return uint64_t(ReadU32(p)) |
           (uint64_t(ReadU32(p + 4)) << 32);
}

uint64_t XvdReader::AlignPage(uint64_t value) {
    if (value > std::numeric_limits<uint64_t>::max() - (PageSize - 1))
        return 0;
    return (value + PageSize - 1) & ~(PageSize - 1);
}

uint64_t XvdReader::CalculateHashTreeSize(
    uint64_t dataPages,
    bool resilient
) {
    if (dataPages == 0)
        return 0;

    uint64_t level0Pages =
        std::max<uint64_t>(1, DivideRoundUp(dataPages, HashesPerPage));

    uint64_t level1Pages =
        level0Pages <= 1 ? 0 :
        DivideRoundUp(level0Pages, HashesPerPage);

    uint64_t level2Pages =
        level1Pages <= 1 ? 0 :
        DivideRoundUp(level1Pages, HashesPerPage);

    uint64_t level3Pages =
        level2Pages <= 1 ? 0 :
        DivideRoundUp(level2Pages, HashesPerPage);

    if (level3Pages > 1)
        return 0;

    uint64_t totalPages = level0Pages;

    if (AddOverflow(totalPages, level1Pages, totalPages) ||
        AddOverflow(totalPages, level2Pages, totalPages) ||
        AddOverflow(totalPages, level3Pages, totalPages))
        return 0;

    if (resilient) {
        if (totalPages > std::numeric_limits<uint64_t>::max() / 2)
            return 0;
        totalPages *= 2;
    }

    if (totalPages > std::numeric_limits<uint64_t>::max() / PageSize)
        return 0;

    return totalPages * PageSize;
}

std::string XvdReader::FormatGuid(const uint8_t* p) {
    std::ostringstream out;
    out << std::hex << std::setfill('0')
        << std::setw(2) << unsigned(p[3])
        << std::setw(2) << unsigned(p[2])
        << std::setw(2) << unsigned(p[1])
        << std::setw(2) << unsigned(p[0]) << "-"
        << std::setw(2) << unsigned(p[5])
        << std::setw(2) << unsigned(p[4]) << "-"
        << std::setw(2) << unsigned(p[7])
        << std::setw(2) << unsigned(p[6]) << "-";

    for (int i = 8; i < 10; ++i)
        out << std::setw(2) << unsigned(p[i]);

    out << "-";

    for (int i = 10; i < 16; ++i)
        out << std::setw(2) << unsigned(p[i]);

    return out.str();
}

bool XvdReader::IsRangeValid(uint64_t offset, uint64_t size) const {
    if (offset > metadata_.fileSize)
        return false;
    return size <= metadata_.fileSize - offset;
}

bool XvdReader::ReadAt(uint64_t offset, void* data, size_t size) const {
    if (!IsRangeValid(offset, size))
        return false;

    std::ifstream file(path_, std::ios::binary);
    if (!file)
        return false;

    file.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!file)
        return false;

    file.read(static_cast<char*>(data), static_cast<std::streamsize>(size));
    return file.good() || file.gcount() == static_cast<std::streamsize>(size);
}

bool XvdReader::Open(
    const std::filesystem::path& path,
    std::string& error
) {
    path_ = path;
    metadata_ = {};

    std::error_code ec;
    metadata_.fileSize = std::filesystem::file_size(path_, ec);

    if (ec) {
        error = "Cannot read XVD file size: " + ec.message();
        return false;
    }

    if (metadata_.fileSize < HeaderSize) {
        error = "XVD is smaller than its 0x3000-byte header area";
        return false;
    }

    header_.resize(HeaderSize);

    if (!ReadAt(0, header_.data(), header_.size())) {
        error = "Cannot read XVD header";
        return false;
    }

    return ParseHeader(error) && CalculateLayout(error);
}

bool XvdReader::ParseHeader(std::string& error) {
    const auto* p = header_.data();

    static constexpr std::array<uint8_t, 8> magic = {
        'm', 's', 'f', 't', '-', 'x', 'v', 'd'
    };

    if (!std::equal(magic.begin(), magic.end(), p + MagicOffset)) {
        error = "Invalid XVD magic";
        return false;
    }

    metadata_.flags = ReadU32(p + 0x208);
    metadata_.formatVersion = ReadU32(p + 0x20C);
    metadata_.virtualDriveSize = ReadU64(p + 0x218);

    metadata_.contentId = FormatGuid(p + 0x220);
    metadata_.type = static_cast<XvdType>(ReadU32(p + 0x280));
    metadata_.contentType = ReadU32(p + 0x284);

    metadata_.embeddedLength = ReadU32(p + 0x288);
    metadata_.userDataLength = ReadU32(p + 0x28C);
    metadata_.xvcLength = ReadU32(p + 0x290);
    metadata_.dynamicHeaderLength = ReadU32(p + 0x294);
    metadata_.blockSize = ReadU32(p + 0x298);

    metadata_.productId = FormatGuid(p + 0x39C);
    metadata_.persistentStorageSize = ReadU32(p + 0x46C);
    metadata_.mutablePageCount = p[0x470];
    metadata_.odkId = ReadU32(p + 0x49C);

    metadata_.encryptionDisabled = (metadata_.flags & (1u << 1)) != 0;
    metadata_.integrityDisabled = (metadata_.flags & (1u << 2)) != 0;
    metadata_.resilient = (metadata_.flags & (1u << 4)) != 0;

    if (metadata_.type != XvdType::Fixed &&
        metadata_.type != XvdType::Dynamic) {
        error = "Unsupported XVD type";
        return false;
    }

    if (metadata_.formatVersion != 2 &&
        metadata_.formatVersion != 3) {
        error = "Unsupported XVD format version";
        return false;
    }

    if (metadata_.blockSize == 0)
        metadata_.blockSize = static_cast<uint32_t>(DefaultBlockSize);

    metadata_.header = {0, HeaderSize};
    return true;
}

bool XvdReader::CalculateLayout(std::string& error) {
    auto& m = metadata_;

    uint64_t cursor = HeaderSize;

    const uint64_t embeddedSize = AlignPage(m.embeddedLength);
    if (m.embeddedLength && !embeddedSize) {
        error = "Embedded XVD size overflow";
        return false;
    }

    m.embeddedXvd = {cursor, embeddedSize};
    if (!IsRangeValid(cursor, embeddedSize)) {
        error = "Embedded XVD exceeds file boundaries";
        return false;
    }
    cursor += embeddedSize;

    const uint64_t mutableSize =
        uint64_t(m.mutablePageCount) * PageSize;

    m.mutableData = {cursor, mutableSize};
    if (!IsRangeValid(cursor, mutableSize)) {
        error = "Mutable data exceeds file boundaries";
        return false;
    }
    cursor += mutableSize;

    uint64_t hashedPages = 0;

    const uint64_t userPages =
        DivideRoundUp(m.userDataLength, PageSize);

    const uint64_t xvcPages =
        DivideRoundUp(m.xvcLength, PageSize);

    const uint64_t dynamicPages =
        DivideRoundUp(m.dynamicHeaderLength, PageSize);

    const uint64_t drivePages =
        DivideRoundUp(m.virtualDriveSize, PageSize);

    if (AddOverflow(hashedPages, userPages, hashedPages) ||
        AddOverflow(hashedPages, xvcPages, hashedPages) ||
        AddOverflow(hashedPages, dynamicPages, hashedPages) ||
        AddOverflow(hashedPages, drivePages, hashedPages)) {
        error = "XVD hash page count overflow";
        return false;
    }

    const uint64_t hashSize = m.integrityDisabled
        ? 0
        : CalculateHashTreeSize(hashedPages, m.resilient);

    if (!m.integrityDisabled && hashedPages && !hashSize) {
        error = "Unable to calculate XVD hash tree";
        return false;
    }

    m.hashTree = {cursor, hashSize};
    if (!IsRangeValid(cursor, hashSize)) {
        error = "Hash tree exceeds file boundaries";
        return false;
    }
    cursor += hashSize;

    const uint64_t userSize = AlignPage(m.userDataLength);
    m.userData = {cursor, userSize};

    if (!IsRangeValid(cursor, userSize)) {
        error = "UserData exceeds file boundaries";
        return false;
    }
    cursor += userSize;

    const uint64_t xvcSize = AlignPage(m.xvcLength);
    m.xvcData = {cursor, xvcSize};

    if (!IsRangeValid(cursor, xvcSize)) {
        error = "XVC data exceeds file boundaries";
        return false;
    }
    cursor += xvcSize;

    if (m.type == XvdType::Dynamic) {
        const uint64_t dynamicSize = AlignPage(m.dynamicHeaderLength);

        if (m.dynamicHeaderLength && !dynamicSize) {
            error = "Dynamic header size overflow";
            return false;
        }

        m.dynamicHeader = {cursor, m.dynamicHeaderLength};

        if (!IsRangeValid(cursor, dynamicSize)) {
            error = "Dynamic header exceeds file boundaries";
            return false;
        }

        cursor += dynamicSize;
    } else {
        m.dynamicHeader = {cursor, 0};
    }

    if (m.type == XvdType::Fixed) {
        const uint64_t driveSize = AlignPage(m.virtualDriveSize);
        m.virtualDrive = {cursor, driveSize};

        if (!IsRangeValid(cursor, driveSize)) {
            error = "Virtual drive exceeds file boundaries";
            return false;
        }
    } else {
        m.virtualDrive = {cursor, m.virtualDriveSize};
    }

    return true;
}

bool XvdReader::LoadBat(std::string& error) {
    auto& m = metadata_;

    m.bat.clear();
    m.allocatedBlocks = 0;
    m.highestPhysicalBlock = 0;
    error.clear();

    if (m.type != XvdType::Dynamic) {
        error = "BAT is only used by dynamic XVD containers";
        return false;
    }

    if (m.blockSize == 0) {
        error = "Dynamic XVD block size is zero";
        return false;
    }

    if (m.dynamicHeader.size < 4 ||
        (m.dynamicHeader.size % 4) != 0) {
        error = "Invalid dynamic XVD BAT length";
        return false;
    }

    if (!IsRangeValid(m.dynamicHeader.offset, m.dynamicHeader.size)) {
        error = "BAT exceeds XVD file boundaries";
        return false;
    }

    const uint64_t entryCount = m.dynamicHeader.size / 4;
    const uint64_t requiredEntries =
        m.virtualDriveSize / m.blockSize +
        ((m.virtualDriveSize % m.blockSize) != 0);

    if (entryCount < requiredEntries ||
        entryCount > std::numeric_limits<uint32_t>::max()) {
        error = "BAT does not cover the virtual drive";
        return false;
    }

    std::ifstream file(path_, std::ios::binary);

    if (!file) {
        error = "Cannot open XVD for BAT reading";
        return false;
    }

    if (m.dynamicHeader.offset >
        static_cast<uint64_t>(std::numeric_limits<std::streamoff>::max())) {
        error = "BAT offset is too large";
        return false;
    }

    file.seekg(
        static_cast<std::streamoff>(m.dynamicHeader.offset),
        std::ios::beg
    );

    if (!file) {
        error = "Cannot seek to BAT";
        return false;
    }

    m.bat.reserve(static_cast<size_t>(entryCount));

    for (uint64_t i = 0; i < entryCount; ++i) {
        uint8_t bytes[4]{};
        file.read(reinterpret_cast<char*>(bytes), sizeof(bytes));

        if (file.gcount() != sizeof(bytes)) {
            error = "Unexpected end of file while reading BAT";
            m.bat.clear();
            return false;
        }

        const uint32_t value = ReadU32(bytes);

        XvdBatEntry entry;
        entry.logicalIndex = static_cast<uint32_t>(i);
        entry.physicalIndex = value;
        entry.allocated = value != 0xFFFFFFFFu;

        if (entry.allocated) {
            ++m.allocatedBlocks;
            m.highestPhysicalBlock =
                std::max(m.highestPhysicalBlock, value);
        }

        m.bat.push_back(entry);
    }

    return true;
}
bool XvdReader::ReadVirtualDrive(
    uint64_t offset,
    size_t length,
    std::vector<uint8_t>& output,
    std::string& error
) {
    output.clear();
    error.clear();

    auto& m = metadata_;

    if (offset > m.virtualDrive.size ||
        static_cast<uint64_t>(length) > m.virtualDrive.size - offset) {
        error = "Virtual drive read exceeds drive boundaries";
        return false;
    }

    if (length == 0)
        return true;

    if (m.type == XvdType::Fixed) {
        const uint64_t physical = m.virtualDrive.offset + offset;

        if (physical < m.virtualDrive.offset ||
            !IsRangeValid(physical, length)) {
            error = "Fixed XVD drive data exceeds file boundaries";
            return false;
        }

        std::ifstream file(path_, std::ios::binary);

        if (!file) {
            error = "Cannot open XVD file";
            return false;
        }

        if (physical >
            static_cast<uint64_t>(std::numeric_limits<std::streamoff>::max())) {
            error = "Fixed XVD offset is too large";
            return false;
        }

        file.seekg(static_cast<std::streamoff>(physical), std::ios::beg);

        if (!file) {
            error = "Cannot seek to fixed XVD drive data";
            return false;
        }

        output.resize(length);

        file.read(
            reinterpret_cast<char*>(output.data()),
            static_cast<std::streamsize>(length)
        );

        if (static_cast<size_t>(file.gcount()) != length) {
            output.clear();
            error = "Incomplete fixed XVD read";
            return false;
        }

        return true;
    }

    if (m.type != XvdType::Dynamic) {
        error = "Unsupported XVD type";
        return false;
    }

    if (m.blockSize == 0) {
        error = "Dynamic XVD block size is zero";
        return false;
    }

    if (m.bat.empty() && !LoadBat(error))
        return false;

    const uint64_t blockSize = m.blockSize;
    const uint64_t firstBlock = offset / blockSize;
    const uint64_t lastByte = offset + static_cast<uint64_t>(length) - 1;
    const uint64_t lastBlock = lastByte / blockSize;

    if (lastBlock >= m.bat.size()) {
        error = "Virtual drive range exceeds BAT";
        return false;
    }

    std::ifstream file(path_, std::ios::binary);

    if (!file) {
        error = "Cannot open XVD file";
        return false;
    }

    output.assign(length, 0);

    uint64_t currentOffset = offset;
    size_t outputOffset = 0;
    uint64_t remaining = length;

    while (remaining > 0) {
        const uint64_t logicalBlock = currentOffset / blockSize;
        const uint64_t blockOffset = currentOffset % blockSize;

        const uint64_t chunk64 = std::min(
            remaining,
            blockSize - blockOffset
        );

        const size_t chunk = static_cast<size_t>(chunk64);

        if (logicalBlock >= m.bat.size()) {
            output.clear();
            error = "Logical block is missing from BAT";
            return false;
        }

        const XvdBatEntry& entry =
            m.bat[static_cast<size_t>(logicalBlock)];

        if (entry.allocated) {
            const uint64_t physicalBlock = entry.physicalIndex;

            if (physicalBlock >
                (std::numeric_limits<uint64_t>::max() - blockOffset) /
                    blockSize) {
                output.clear();
                error = "Physical BAT block offset overflow";
                return false;
            }

            const uint64_t relativePhysical =
                physicalBlock * blockSize + blockOffset;

            if (relativePhysical >
                std::numeric_limits<uint64_t>::max() -
                    m.virtualDrive.offset) {
                output.clear();
                error = "Physical drive offset overflow";
                return false;
            }

            const uint64_t physical =
                m.virtualDrive.offset + relativePhysical;

            if (!IsRangeValid(physical, chunk)) {
                output.clear();
                error = "Allocated BAT block exceeds XVD file";
                return false;
            }

            if (physical >
                static_cast<uint64_t>(
                    std::numeric_limits<std::streamoff>::max())) {
                output.clear();
                error = "Physical XVD offset is too large";
                return false;
            }

            file.clear();
            file.seekg(
                static_cast<std::streamoff>(physical),
                std::ios::beg
            );

            if (!file) {
                output.clear();
                error = "Cannot seek to allocated BAT block";
                return false;
            }

            file.read(
                reinterpret_cast<char*>(output.data() + outputOffset),
                static_cast<std::streamsize>(chunk)
            );

            if (static_cast<size_t>(file.gcount()) != chunk) {
                output.clear();
                error = "Incomplete dynamic XVD block read";
                return false;
            }
        }

        currentOffset += chunk64;
        outputOffset += chunk;
        remaining -= chunk64;
    }

    return true;
}
const XvdMetadata& XvdReader::Metadata() const noexcept {
    return metadata_;
}

bool XvdReader::ExtractRegion(
    const XvdRegion& region,
    const std::filesystem::path& destination,
    std::string& error
) const {
    if (!IsRangeValid(region.offset, region.size)) {
        error = "Requested region is outside the XVD file";
        return false;
    }

    std::ifstream input(path_, std::ios::binary);
    std::ofstream output(destination, std::ios::binary | std::ios::trunc);

    if (!input || !output) {
        error = "Cannot open input or output file";
        return false;
    }

    input.seekg(static_cast<std::streamoff>(region.offset));

    std::array<char, 1024 * 1024> buffer{};
    uint64_t remaining = region.size;

    while (remaining) {
        const auto chunk = static_cast<std::streamsize>(
            std::min<uint64_t>(remaining, buffer.size())
        );

        input.read(buffer.data(), chunk);

        if (input.gcount() != chunk) {
            error = "Unexpected end of XVD while extracting region";
            return false;
        }

        output.write(buffer.data(), chunk);

        if (!output) {
            error = "Failed writing extracted region";
            return false;
        }

        remaining -= static_cast<uint64_t>(chunk);
    }

    return true;
}

bool XvdReader::ExtractEmbeddedXvd(
    const std::filesystem::path& destination,
    std::string& error
) const {
    if (!metadata_.embeddedXvd.size) {
        error = "This package has no embedded XVD";
        return false;
    }

    return ExtractRegion(metadata_.embeddedXvd, destination, error);
}

bool XvdReader::ExtractUserData(
    const std::filesystem::path& destination,
    std::string& error
) const {
    if (!metadata_.userData.size) {
        error = "This package has no UserData region";
        return false;
    }

    return ExtractRegion(metadata_.userData, destination, error);
}

}





