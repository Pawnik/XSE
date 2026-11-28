#pragma once

#include "xse/ntfs_reader.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace xse {

struct XboxPackageApplication {
    std::wstring id;
    std::wstring executable;
    std::wstring entryPoint;
    std::wstring startPage;
};

struct XboxPackageMetadata {
    std::wstring identityName;
    std::wstring publisher;
    std::wstring version;
    std::wstring architecture;
    std::wstring resourceId;
    std::wstring publisherDisplayName;
    std::wstring displayName;
    std::wstring description;
    std::vector<XboxPackageApplication> applications;
    std::wstring manifestPath;
};

class MsixvcManifestReader {
public:
    bool Parse(const std::vector<uint8_t>& data,
               XboxPackageMetadata& metadata,
               std::string& error) const;

    bool FindAndParse(NtfsReader& volume,
                      const std::wstring& manifestPath,
                      XboxPackageMetadata& metadata,
                      std::string& error) const;

private:
    static std::wstring DecodeText(const std::vector<uint8_t>& data,
                                   std::string& error);
    static std::wstring Attribute(const std::wstring& tag,
                                  const std::wstring& name);
    static std::wstring ElementText(const std::wstring& xml,
                                    const std::wstring& element);
    static std::wstring Trim(std::wstring value);
    static std::wstring DecodeEntities(std::wstring value);
};

}
