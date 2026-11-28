#include "xse/msixvc_userdata.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <limits>
#include <system_error>
#include <utility>
#include <vector>

namespace xse {
namespace {

uint16_t U16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) |
           (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t U32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t U64(const uint8_t* p) {
    return static_cast<uint64_t>(U32(p)) |
           (static_cast<uint64_t>(U32(p + 4)) << 32);
}

bool ReadAt(
    std::ifstream& f,
    uint64_t offset,
    void* output,
    size_t size
) {
    if (offset > static_cast<uint64_t>(
            std::numeric_limits<std::streamoff>::max()))
        return false;

    if (size > static_cast<size_t>(
            std::numeric_limits<std::streamsize>::max()))
        return false;

    f.clear();
    f.seekg(static_cast<std::streamoff>(offset), std::ios::beg);

    if (!f)
        return false;

    f.read(
        static_cast<char*>(output),
        static_cast<std::streamsize>(size)
    );

    return f.gcount() == static_cast<std::streamsize>(size);
}

std::wstring Utf16(const uint8_t* p, size_t chars) {
    std::wstring result;
    result.reserve(chars);

    for (size_t i = 0; i < chars; ++i) {
        const uint16_t c = U16(p + i * 2);

        if (!c)
            break;

        result.push_back(static_cast<wchar_t>(c));
    }

    return result;
}

std::wstring Lower(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](wchar_t c) {
            if (c >= L'A' && c <= L'Z')
                return static_cast<wchar_t>(c + 32);
            return c;
        });

    return value;
}

bool Inside(
    uint64_t offset,
    uint64_t length,
    uint64_t begin,
    uint64_t end
) {
    return offset >= begin &&
           offset <= end &&
           length <= end - offset;
}

}

bool MsixvcUserDataReader::Open(
    const std::string& xvdPath,
    uint64_t userDataOffset,
    uint64_t userDataLength,
    std::string& error
) {
    metadata_ = {};
    error.clear();

    std::ifstream file(xvdPath, std::ios::binary);

    if (!file) {
        error = "Cannot open XVD";
        return false;
    }

    file.seekg(0, std::ios::end);
    const auto endPosition = file.tellg();

    if (endPosition < 0) {
        error = "Cannot determine XVD size";
        return false;
    }

    const uint64_t fileSize = static_cast<uint64_t>(endPosition);

    if (!Inside(userDataOffset, userDataLength, 0, fileSize) ||
        userDataLength < 16) {
        error = "Invalid UserData range";
        return false;
    }

    const uint64_t userEnd = userDataOffset + userDataLength;

    std::array<uint8_t, 16> userHeader{};

    if (!ReadAt(file, userDataOffset,
                userHeader.data(), userHeader.size())) {
        error = "Cannot read UserData header";
        return false;
    }

    const uint32_t payloadLength = U32(userHeader.data());
    const uint32_t payloadVersion = U32(userHeader.data() + 4);
    const uint32_t payloadType = U32(userHeader.data() + 8);

    metadata_.version = payloadVersion;

    if (payloadType != 0)
        return true;

    // The UserData header length is the offset of the package table
    // relative to the beginning of the UserData section.
    if (payloadLength < 16 || payloadLength > userDataLength) {
        error = "Invalid UserData payload length";
        return false;
    }

    const uint64_t tableOffset = userDataOffset + payloadLength;

    std::array<uint8_t, 528> tableHeader{};

    if (!Inside(tableOffset, tableHeader.size(),
                userDataOffset, userEnd) ||
        !ReadAt(file, tableOffset,
                tableHeader.data(), tableHeader.size())) {
        error = "Cannot read package file table";
        return false;
    }

    metadata_.version = U32(tableHeader.data());
    metadata_.packageFullName =
        Utf16(tableHeader.data() + 4, 260);

    const uint32_t count = U32(tableHeader.data() + 524);

    if (count > 100000) {
        error = "Package file count exceeds limit";
        return false;
    }

    metadata_.fileCount = count;

    uint64_t entryOffset = tableOffset + 528;
    constexpr uint64_t ENTRY_SIZE = 528;

    const uint64_t entriesLength =
        static_cast<uint64_t>(count) * ENTRY_SIZE;

    if (!Inside(entryOffset, entriesLength,
                userDataOffset, userEnd)) {
        error = "Package file entries exceed UserData section";
        metadata_ = {};
        return false;
    }

    std::array<uint8_t, ENTRY_SIZE> entry{};

    for (uint32_t i = 0; i < count; ++i) {
        if (!ReadAt(file, entryOffset, entry.data(), entry.size())) {
            error = "Cannot read package file entry";
            metadata_ = {};
            return false;
        }

        entryOffset += ENTRY_SIZE;

        UserDataPackageFile item;
        item.path = Utf16(entry.data(), 260);

        const uint32_t size = U32(entry.data() + 520);
        const uint32_t relativeOffset = U32(entry.data() + 524);

        const uint64_t dataBase = userDataOffset + 16;

        if (relativeOffset >
            std::numeric_limits<uint64_t>::max() - dataBase) {
            error = "Package file offset overflow";
            metadata_ = {};
            return false;
        }

        item.offset = dataBase + relativeOffset;
        item.size = size;

        if (!Inside(item.offset, item.size,
                    userDataOffset, userEnd)) {
            error = "Package file points outside UserData";
            metadata_ = {};
            return false;
        }

        metadata_.files.push_back(std::move(item));
    }

    // Locate and parse PFX segment metadata.
    for (const auto& packageFile : metadata_.files) {
        const std::wstring lower = Lower(packageFile.path);

        if (lower.find(L".pfs") == std::wstring::npos &&
            lower.find(L"segment") == std::wstring::npos)
            continue;

        if (packageFile.size < 100 ||
            packageFile.size > 64ull * 1024 * 1024)
            continue;

        std::array<uint8_t, 100> pfxHeader{};

        if (!ReadAt(file, packageFile.offset,
                    pfxHeader.data(), pfxHeader.size()))
            continue;

        if (pfxHeader[0] != ' ' ||
            pfxHeader[1] != 'P' ||
            pfxHeader[2] != 'F' ||
            pfxHeader[3] != 'X')
            continue;

        const uint32_t headerLength = U32(pfxHeader.data() + 12);
        const uint32_t segmentCount = U32(pfxHeader.data() + 16);
        const uint32_t pathsLength = U32(pfxHeader.data() + 20);

        const uint64_t recordsLength =
            static_cast<uint64_t>(segmentCount) * 16;

        if (segmentCount > 100000 ||
            headerLength < 100 ||
            headerLength > packageFile.size ||
            recordsLength > packageFile.size - headerLength ||
            pathsLength >
                packageFile.size - headerLength - recordsLength) {
            error = "Invalid PFX segment metadata";
            metadata_ = {};
            return false;
        }

        const uint64_t recordsOffset =
            packageFile.offset + headerLength;

        const uint64_t pathsOffset =
            recordsOffset + recordsLength;

        std::vector<uint8_t> records(
            static_cast<size_t>(recordsLength)
        );

        if (!records.empty() &&
            !ReadAt(file, recordsOffset,
                    records.data(), records.size())) {
            error = "Cannot read PFX segment records";
            metadata_ = {};
            return false;
        }

        for (uint32_t i = 0; i < segmentCount; ++i) {
            const uint8_t* record = records.data() + i * 16;

            MsixvcSegment segment;
            segment.index = i;
            segment.flags = U16(record);

            const uint16_t pathLength = U16(record + 2);
            const uint32_t pathOffset = U32(record + 4);

            segment.fileSize = U64(record + 8);
            segment.keepEncrypted = (segment.flags & 1u) != 0;

            if (pathOffset > pathsLength ||
                pathLength > (pathsLength - pathOffset) / 2) {
                error = "PFX segment path exceeds path table";
                metadata_ = {};
                return false;
            }

            const size_t pathBytesLength =
                static_cast<size_t>(pathLength) * 2;

            std::vector<uint8_t> pathBytes(pathBytesLength);

            if (!pathBytes.empty() &&
                !ReadAt(file,
                    pathsOffset + pathOffset,
                    pathBytes.data(), pathBytes.size())) {
                error = "Cannot read PFX segment path";
                metadata_ = {};
                return false;
            }

            segment.path = Utf16(pathBytes.data(), pathLength);
            metadata_.segments.push_back(std::move(segment));
        }

        break;
    }

    return true;
}

const MsixvcUserDataMetadata&
MsixvcUserDataReader::Metadata() const {
    return metadata_;
}

bool MsixvcUserDataReader::ExtractFile(
    const std::string& xvdPath,
    const std::wstring& packagePath,
    const std::string& outputPath,
    std::string& error
) const {
    error.clear();

    const std::wstring wantedPath = Lower(packagePath);

    const UserDataPackageFile* selected = nullptr;

    for (const auto& item : metadata_.files) {
        if (Lower(item.path) == wantedPath) {
            selected = &item;
            break;
        }
    }

    if (!selected) {
        error = "Package file was not found";
        return false;
    }

    std::ifstream input(xvdPath, std::ios::binary);

    if (!input) {
        error = "Cannot open XVD";
        return false;
    }

    std::error_code ec;
    const auto parent =
        std::filesystem::path(outputPath).parent_path();

    if (!parent.empty()) {
        std::filesystem::create_directories(parent, ec);

        if (ec) {
            error = "Cannot create output directory: " + ec.message();
            return false;
        }
    }

    std::ofstream output(
        outputPath,
        std::ios::binary | std::ios::trunc
    );

    if (!output) {
        error = "Cannot create output file";
        return false;
    }

    constexpr size_t BUFFER_SIZE = 1024 * 1024;
    std::array<char, BUFFER_SIZE> buffer{};

    uint64_t remaining = selected->size;
    uint64_t position = selected->offset;

    while (remaining > 0) {
        const size_t chunk = static_cast<size_t>(
            std::min<uint64_t>(remaining, BUFFER_SIZE)
        );

        if (position > static_cast<uint64_t>(
                std::numeric_limits<std::streamoff>::max())) {
            error = "Input file offset is too large";
            output.close();
            std::filesystem::remove(outputPath, ec);
            return false;
        }

        input.clear();
        input.seekg(static_cast<std::streamoff>(position), std::ios::beg);

        if (!input) {
            error = "Cannot seek to package file data";
            output.close();
            std::filesystem::remove(outputPath, ec);
            return false;
        }

        input.read(buffer.data(), static_cast<std::streamsize>(chunk));

        if (input.gcount() != static_cast<std::streamsize>(chunk)) {
            error = "Unexpected end of XVD while extracting file";
            output.close();
            std::filesystem::remove(outputPath, ec);
            return false;
        }

        output.write(
            buffer.data(),
            static_cast<std::streamsize>(chunk)
        );

        if (!output) {
            error = "Cannot write extracted file";
            output.close();
            std::filesystem::remove(outputPath, ec);
            return false;
        }

        position += chunk;
        remaining -= chunk;
    }

    output.close();

    if (!output) {
        error = "Failed to finalize extracted file";
        std::filesystem::remove(outputPath, ec);
        return false;
    }

    return true;
}

}
