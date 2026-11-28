#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace xse {

struct UserDataPackageFile {
    std::wstring path;
    uint64_t offset = 0;
    uint64_t size = 0;
};

struct MsixvcSegment {
    uint32_t index = 0;
    uint32_t flags = 0;
    std::wstring path;
    uint64_t fileSize = 0;
    bool keepEncrypted = false;
};

struct MsixvcUserDataMetadata {
    uint32_t version = 0;
    uint32_t fileCount = 0;
    std::wstring packageFullName;
    std::vector<UserDataPackageFile> files;
    std::vector<MsixvcSegment> segments;
};

class MsixvcUserDataReader {
public:
    bool Open(
        const std::string& xvdPath,
        uint64_t userDataOffset,
        uint64_t userDataLength,
        std::string& error
    );

    const MsixvcUserDataMetadata& Metadata() const;
    bool ExtractFile(const std::string& xvdPath, const std::wstring& packagePath, const std::string& outputPath, std::string& error) const;

private:
    MsixvcUserDataMetadata metadata_;
};

}


