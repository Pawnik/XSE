#include "xse/msixvc_manifest.hpp"

#include <algorithm>
#include <cstdint>
#include <cwctype>
#include <limits>

namespace xse {
namespace {

bool StartsWith(const std::wstring& value,
                const std::wstring& prefix,
                size_t position = 0) {
    return position + prefix.size() <= value.size() &&
           value.compare(position, prefix.size(), prefix) == 0;
}

void AppendCodePoint(std::wstring& out, uint32_t cp) {
#if WCHAR_MAX <= 0xFFFF
    if (cp <= 0xFFFF) {
        out.push_back(static_cast<wchar_t>(cp));
    } else {
        cp -= 0x10000;
        out.push_back(static_cast<wchar_t>(0xD800 + (cp >> 10)));
        out.push_back(static_cast<wchar_t>(0xDC00 + (cp & 0x3FF)));
    }
#else
    out.push_back(static_cast<wchar_t>(cp));
#endif
}

bool IsNameChar(wchar_t c) {
    return std::iswalnum(c) || c == L'_' || c == L'-' ||
           c == L':' || c == L'.';
}

}

std::wstring MsixvcManifestReader::Trim(std::wstring value) {
    auto first = std::find_if_not(
        value.begin(), value.end(),
        [](wchar_t c) { return std::iswspace(c); }
    );

    auto last = std::find_if_not(
        value.rbegin(), value.rend(),
        [](wchar_t c) { return std::iswspace(c); }
    ).base();

    if (first >= last) return {};
    return std::wstring(first, last);
}

std::wstring MsixvcManifestReader::DecodeEntities(std::wstring value) {
    struct Entity {
        const wchar_t* encoded;
        const wchar_t* decoded;
    };

    static const Entity entities[] = {
        {L"&amp;", L"&"},
        {L"&lt;", L"<"},
        {L"&gt;", L">"},
        {L"&quot;", L"\""},
        {L"&apos;", L"'"}
    };

    for (const auto& entity : entities) {
        size_t pos = 0;
        const std::wstring encoded = entity.encoded;
        const std::wstring decoded = entity.decoded;

        while ((pos = value.find(encoded, pos)) != std::wstring::npos) {
            value.replace(pos, encoded.size(), decoded);
            pos += decoded.size();
        }
    }

    size_t pos = 0;
    while ((pos = value.find(L"&#", pos)) != std::wstring::npos) {
        const size_t end = value.find(L';', pos + 2);
        if (end == std::wstring::npos) break;

        const std::wstring number = value.substr(pos + 2, end - pos - 2);
        uint32_t cp = 0;

        try {
            size_t consumed = 0;
            if (!number.empty() && (number[0] == L'x' || number[0] == L'X'))
                cp = static_cast<uint32_t>(std::stoul(number.substr(1), &consumed, 16));
            else
                cp = static_cast<uint32_t>(std::stoul(number, &consumed, 10));

            std::wstring replacement;
            AppendCodePoint(replacement, cp);
            value.replace(pos, end - pos + 1, replacement);
            pos += replacement.size();
        } catch (...) {
            pos = end + 1;
        }
    }

    return value;
}

std::wstring MsixvcManifestReader::DecodeText(
    const std::vector<uint8_t>& data,
    std::string& error
) {
    if (data.empty()) {
        error = "Manifest is empty";
        return {};
    }

    std::wstring output;

    if (data.size() >= 2 && data[0] == 0xFF && data[1] == 0xFE) {
        if ((data.size() - 2) % 2 != 0) {
            error = "Invalid UTF-16LE manifest";
            return {};
        }

        for (size_t i = 2; i < data.size(); i += 2)
            output.push_back(static_cast<wchar_t>(
                data[i] | (uint16_t(data[i + 1]) << 8)
            ));

        return output;
    }

    if (data.size() >= 2 && data[0] == 0xFE && data[1] == 0xFF) {
        if ((data.size() - 2) % 2 != 0) {
            error = "Invalid UTF-16BE manifest";
            return {};
        }

        for (size_t i = 2; i < data.size(); i += 2)
            output.push_back(static_cast<wchar_t>(
                (uint16_t(data[i]) << 8) | data[i + 1]
            ));

        return output;
    }

    size_t offset = 0;
    if (data.size() >= 3 &&
        data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF)
        offset = 3;

    while (offset < data.size()) {
        uint32_t cp = data[offset++];
        unsigned extra = 0;

        if (cp < 0x80) {
            AppendCodePoint(output, cp);
            continue;
        } else if ((cp & 0xE0) == 0xC0) {
            cp &= 0x1F;
            extra = 1;
        } else if ((cp & 0xF0) == 0xE0) {
            cp &= 0x0F;
            extra = 2;
        } else if ((cp & 0xF8) == 0xF0) {
            cp &= 0x07;
            extra = 3;
        } else {
            error = "Invalid UTF-8 manifest";
            return {};
        }

        if (offset + extra > data.size()) {
            error = "Truncated UTF-8 manifest";
            return {};
        }

        for (unsigned i = 0; i < extra; ++i) {
            const uint8_t c = data[offset++];
            if ((c & 0xC0) != 0x80) {
                error = "Invalid UTF-8 continuation byte";
                return {};
            }
            cp = (cp << 6) | (c & 0x3F);
        }

        if ((extra == 1 && cp < 0x80) ||
            (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) ||
            cp > 0x10FFFF ||
            (cp >= 0xD800 && cp <= 0xDFFF)) {
            error = "Invalid UTF-8 code point";
            return {};
        }

        AppendCodePoint(output, cp);
    }

    return output;
}

std::wstring MsixvcManifestReader::Attribute(
    const std::wstring& tag,
    const std::wstring& name
) {
    size_t pos = 0;

    while ((pos = tag.find(name, pos)) != std::wstring::npos) {
        const bool leftBoundary =
            pos == 0 || !IsNameChar(tag[pos - 1]);

        size_t p = pos + name.size();
        while (p < tag.size() && std::iswspace(tag[p])) ++p;

        if (!leftBoundary || p >= tag.size() || tag[p] != L'=' ) {
            pos += name.size();
            continue;
        }

        ++p;
        while (p < tag.size() && std::iswspace(tag[p])) ++p;

        if (p >= tag.size() || (tag[p] != L'"' && tag[p] != L'\'')) {
            pos += name.size();
            continue;
        }

        const wchar_t quote = tag[p++];
        const size_t end = tag.find(quote, p);
        if (end == std::wstring::npos) return {};

        return DecodeEntities(tag.substr(p, end - p));
    }

    return {};
}

std::wstring MsixvcManifestReader::ElementText(
    const std::wstring& xml,
    const std::wstring& element
) {
    const std::wstring opening = L"<" + element;
    const size_t start = xml.find(opening);
    if (start == std::wstring::npos) return {};

    const size_t tagEnd = xml.find(L'>', start);
    if (tagEnd == std::wstring::npos) return {};

    const size_t contentEnd = xml.find(L"</" + element + L">", tagEnd + 1);
    if (contentEnd == std::wstring::npos) return {};

    return DecodeEntities(Trim(
        xml.substr(tagEnd + 1, contentEnd - tagEnd - 1)
    ));
}

bool MsixvcManifestReader::Parse(
    const std::vector<uint8_t>& data,
    XboxPackageMetadata& metadata,
    std::string& error
) const {
    metadata = {};

    const std::wstring xml = DecodeText(data, error);
    if (xml.empty()) return false;

    const size_t identityStart = xml.find(L"<Identity");
    if (identityStart == std::wstring::npos) {
        error = "AppxManifest has no Identity element";
        return false;
    }

    const size_t identityEnd = xml.find(L'>', identityStart);
    if (identityEnd == std::wstring::npos) {
        error = "Malformed Identity element";
        return false;
    }

    const std::wstring identityTag =
        xml.substr(identityStart, identityEnd - identityStart + 1);

    metadata.identityName = Attribute(identityTag, L"Name");
    metadata.publisher = Attribute(identityTag, L"Publisher");
    metadata.version = Attribute(identityTag, L"Version");
    metadata.architecture = Attribute(identityTag, L"ProcessorArchitecture");
    metadata.resourceId = Attribute(identityTag, L"ResourceId");

    if (metadata.identityName.empty() || metadata.version.empty()) {
        error = "Manifest Identity is incomplete";
        return false;
    }

    metadata.publisherDisplayName =
        ElementText(xml, L"PublisherDisplayName");
    metadata.displayName = ElementText(xml, L"DisplayName");
    metadata.description = ElementText(xml, L"Description");

    size_t pos = 0;
    while ((pos = xml.find(L"<Application", pos)) != std::wstring::npos) {
        const size_t boundary = pos + 12;
        if (boundary < xml.size() &&
            (IsNameChar(xml[boundary]) || xml[boundary] == L'-')) {
            pos = boundary;
            continue;
        }

        const size_t end = xml.find(L'>', pos);
        if (end == std::wstring::npos) break;

        const std::wstring tag = xml.substr(pos, end - pos + 1);

        XboxPackageApplication app;
        app.id = Attribute(tag, L"Id");
        app.executable = Attribute(tag, L"Executable");
        app.entryPoint = Attribute(tag, L"EntryPoint");
        app.startPage = Attribute(tag, L"StartPage");

        metadata.applications.push_back(std::move(app));
        pos = end + 1;
    }

    return true;
}

bool MsixvcManifestReader::FindAndParse(
    NtfsReader& volume,
    const std::wstring& manifestPath,
    XboxPackageMetadata& metadata,
    std::string& error
) const {
    std::vector<uint8_t> data;

    if (!volume.ReadFile(manifestPath, data, error))
        return false;

    if (!Parse(data, metadata, error))
        return false;

    metadata.manifestPath = manifestPath;
    return true;
}

}
