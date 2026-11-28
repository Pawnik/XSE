#pragma once

#include "xse/ntfs_reader.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace xse {

struct XexPageDescriptor {
    uint32_t value = 0;
    uint32_t pageCount = 0;
    uint32_t sectionType = 0;
};

struct XexOptionalHeader {
    uint32_t key = 0;
    uint32_t value = 0;
};

struct XexModule {
    uint64_t mftRecord = 0;
    uint64_t fileSize = 0;

    uint32_t moduleFlags = 0;
    uint32_t headerSize = 0;
    uint32_t securityOffset = 0;
    uint32_t optionalHeaderCount = 0;

    uint32_t securityHeaderSize = 0;
    uint32_t imageSize = 0;
    uint32_t imageFlags = 0;
    uint32_t loadAddress = 0;
    uint32_t exportTable = 0;
    uint32_t pageDescriptorCount = 0;

    uint32_t entryPoint = 0;
    uint32_t imageBase = 0;
    uint32_t stackSize = 0;

    std::wstring name;
    std::vector<XexOptionalHeader> optionalHeaders;
    std::vector<XexPageDescriptor> pageDescriptors;
    std::vector<uint8_t> rawFile;
};

class XboxTitleScanner {
public:
    bool Scan(NtfsReader& volume,
              std::vector<XexModule>& modules,
              std::string& error);

    bool ReadModule(NtfsReader& volume,
                    uint64_t mftRecord,
                    const NtfsFile& file,
                    XexModule& module,
                    std::string& error);

private:
    static uint32_t ReadBE32(const uint8_t* data);
    static bool IsXexName(const std::wstring& name);
};

}
