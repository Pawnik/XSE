#include "xse\platform.hpp"
#include "xse\d3d12_backend.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <span>
#include <string>
#include <vector>

namespace {

template<typename T>
bool Read(std::span<const std::byte> data, uint64_t offset, T& value) {
    if (offset > data.size() || sizeof(T) > data.size() - offset) {
        return false;
    }

    std::memcpy(&value, data.data() + offset, sizeof(T));
    return true;
}

struct Section {
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawOffset = 0;
    uint32_t characteristics = 0;
};

struct Directory {
    uint32_t rva = 0;
    uint32_t size = 0;
};

bool ReadCString(
    std::span<const std::byte> data,
    uint64_t offset,
    std::string& output,
    size_t maximum = 256
) {
    output.clear();

    if (offset >= data.size()) {
        return false;
    }

    for (size_t i = 0; i < maximum; ++i) {
        if (offset + i >= data.size()) {
            return false;
        }

        char c = static_cast<char>(
            std::to_integer<unsigned char>(data[offset + i])
        );

        if (c == '\0') {
            return true;
        }

        output.push_back(c);
    }

    return false;
}

bool RvaToFileOffset(
    uint32_t rva,
    uint32_t size,
    uint32_t headersSize,
    const std::vector<Section>& sections,
    uint64_t fileSize,
    uint64_t& offset
) {
    if (rva < headersSize &&
        static_cast<uint64_t>(rva) + size <= headersSize &&
        static_cast<uint64_t>(rva) + size <= fileSize) {
        offset = rva;
        return true;
    }

    for (const auto& section : sections) {
        const uint64_t extent = std::max(
            section.virtualSize,
            section.rawSize
        );

        if (rva < section.virtualAddress) {
            continue;
        }

        const uint64_t relative =
            static_cast<uint64_t>(rva) - section.virtualAddress;

        if (relative > section.rawSize ||
            size > section.rawSize - relative) {
            continue;
        }

        const uint64_t candidate =
            static_cast<uint64_t>(section.rawOffset) + relative;

        if (candidate > fileSize || size > fileSize - candidate) {
            return false;
        }

        if (relative + size > extent) {
            return false;
        }

        offset = candidate;
        return true;
    }

    return false;
}

void PrintDirectory(
    const char* name,
    const Directory& directory
) {
    std::cout << std::left << std::setw(24) << name
              << " RVA=0x" << std::hex << directory.rva
              << " Size=0x" << directory.size
              << std::dec << '\n';
}

int InspectPE(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);

    if (!input) {
        std::cerr << "Cannot open file.\n";
        return 1;
    }

    const auto length = input.tellg();

    if (length <= 0 ||
        static_cast<uint64_t>(length) > 1024ull * 1024 * 1024) {
        std::cerr << "Invalid or excessively large file.\n";
        return 1;
    }

    std::vector<std::byte> file(static_cast<size_t>(length));
    input.seekg(0);

    if (!input.read(
        reinterpret_cast<char*>(file.data()),
        static_cast<std::streamsize>(file.size())
    )) {
        std::cerr << "Cannot read file.\n";
        return 1;
    }

    const std::span<const std::byte> data(file);

    uint16_t mz = 0;
    uint32_t peOffset = 0;
    uint32_t signature = 0;

    if (!Read(data, 0, mz) || mz != 0x5A4D ||
        !Read(data, 0x3C, peOffset) ||
        !Read(data, peOffset, signature) ||
        signature != 0x00004550) {
        std::cerr << "Invalid PE file.\n";
        return 1;
    }

    const uint64_t coff = static_cast<uint64_t>(peOffset) + 4;

    uint16_t machine = 0;
    uint16_t sectionCount = 0;
    uint16_t optionalSize = 0;

    if (!Read(data, coff, machine) ||
        !Read(data, coff + 2, sectionCount) ||
        !Read(data, coff + 16, optionalSize)) {
        std::cerr << "Truncated COFF header.\n";
        return 1;
    }

    if (sectionCount == 0 || sectionCount > 96) {
        std::cerr << "Invalid section count.\n";
        return 1;
    }

    const uint64_t optional = coff + 20;
    uint16_t magic = 0;

    if (!Read(data, optional, magic) || magic != 0x20B ||
        optionalSize < 112 ||
        optional > data.size() ||
        optionalSize > data.size() - optional) {
        std::cerr << "Unsupported or truncated optional header.\n";
        return 1;
    }

    uint32_t entryRva = 0;
    uint64_t imageBase = 0;
    uint32_t imageSize = 0;
    uint32_t headersSize = 0;
    uint16_t subsystem = 0;
    uint32_t directoryCount = 0;

    if (!Read(data, optional + 16, entryRva) ||
        !Read(data, optional + 24, imageBase) ||
        !Read(data, optional + 56, imageSize) ||
        !Read(data, optional + 60, headersSize) ||
        !Read(data, optional + 68, subsystem) ||
        !Read(data, optional + 108, directoryCount)) {
        std::cerr << "Truncated optional header fields.\n";
        return 1;
    }

    std::vector<Section> sections;
    const uint64_t sectionTable = optional + optionalSize;

    if (sectionTable > data.size() ||
        static_cast<uint64_t>(sectionCount) * 40 >
            data.size() - sectionTable) {
        std::cerr << "Truncated section table.\n";
        return 1;
    }

    for (uint16_t i = 0; i < sectionCount; ++i) {
        const uint64_t offset = sectionTable +
            static_cast<uint64_t>(i) * 40;

        Section section;
        char name[9]{};

        std::memcpy(name, data.data() + offset, 8);
        section.name = name;

        if (!Read(data, offset + 8, section.virtualSize) ||
            !Read(data, offset + 12, section.virtualAddress) ||
            !Read(data, offset + 16, section.rawSize) ||
            !Read(data, offset + 20, section.rawOffset) ||
            !Read(data, offset + 36, section.characteristics)) {
            std::cerr << "Invalid section header.\n";
            return 1;
        }

        if (section.rawOffset > data.size() ||
            section.rawSize > data.size() - section.rawOffset) {
            std::cerr << "Section raw data exceeds file.\n";
            return 1;
        }

        sections.push_back(std::move(section));
    }

    std::cout << "\n=== XSE READ-ONLY PE INSPECTOR ===\n";
    std::cout << "File: " << path.string() << '\n';
    std::cout << "File size: " << file.size() << " bytes\n";

    std::cout << "\n=== IMAGE ===\n";
    std::cout << "Machine: 0x" << std::hex << machine << '\n';
    std::cout << "PE32+ magic: 0x" << magic << '\n';
    std::cout << "ImageBase: 0x" << imageBase << '\n';
    std::cout << "EntryRVA: 0x" << entryRva << '\n';
    std::cout << "EntryVA: 0x" << imageBase + entryRva << '\n';
    std::cout << "SizeOfImage: 0x" << imageSize << '\n';
    std::cout << "Subsystem: " << std::dec << subsystem << '\n';
    std::cout << "Sections: " << sectionCount << '\n';

    std::cout << "\n=== SECTIONS ===\n";

    for (const auto& section : sections) {
        std::cout << std::left << std::setw(12) << section.name
                  << " RVA=0x" << std::hex << section.virtualAddress
                  << " VS=0x" << section.virtualSize
                  << " RAW=0x" << section.rawSize
                  << " FILE=0x" << section.rawOffset
                  << " FLAGS=0x" << section.characteristics
                  << std::dec << '\n';
    }

    std::vector<Directory> directories(
        std::min<uint32_t>(directoryCount, 16)
    );

    const char* directoryNames[] = {
        "Export",
        "Import",
        "Resource",
        "Exception",
        "Security",
        "Base Relocation",
        "Debug",
        "Architecture",
        "Global Pointer",
        "TLS",
        "Load Config",
        "Bound Import",
        "IAT",
        "Delay Import",
        "CLR",
        "Reserved"
    };

    std::cout << "\n=== DATA DIRECTORIES ===\n";

    for (size_t i = 0; i < directories.size(); ++i) {
        const uint64_t offset = optional + 112 + i * 8;

        if (!Read(data, offset, directories[i].rva) ||
            !Read(data, offset + 4, directories[i].size)) {
            std::cerr << "Directory table truncated.\n";
            return 1;
        }

        PrintDirectory(directoryNames[i], directories[i]);
    }

    std::cout << "\n=== EXCEPTION DIRECTORY ===\n";

    const Directory exception = directories.size() > 3
        ? directories[3] : Directory{};

    if (exception.rva && exception.size) {
        uint64_t offset = 0;

        if (exception.size % 12 == 0 &&
            RvaToFileOffset(
                exception.rva, exception.size, headersSize,
                sections, file.size(), offset
            )) {
            std::cout << "Runtime function records: "
                      << exception.size / 12 << '\n';

            const size_t count = std::min<size_t>(
                exception.size / 12, 8
            );

            for (size_t i = 0; i < count; ++i) {
                uint32_t begin = 0, end = 0, unwind = 0;
                const uint64_t record = offset + i * 12;

                Read(data, record, begin);
                Read(data, record + 4, end);
                Read(data, record + 8, unwind);

                std::cout << "  [" << i << "] Begin=0x"
                          << std::hex << begin
                          << " End=0x" << end
                          << " Unwind=0x" << unwind
                          << std::dec << '\n';
            }
        } else {
            std::cout << "Directory cannot be safely mapped or parsed.\n";
        }
    }

    std::cout << "\n=== TLS DIRECTORY ===\n";

    const Directory tls = directories.size() > 9
        ? directories[9] : Directory{};

    if (tls.rva && tls.size) {
        uint64_t offset = 0;

        if (tls.size >= 40 &&
            RvaToFileOffset(
                tls.rva, 40, headersSize,
                sections, file.size(), offset
            )) {
            uint64_t start = 0, end = 0, index = 0, callbacks = 0;
            uint32_t zeroFill = 0, characteristics = 0;

            Read(data, offset, start);
            Read(data, offset + 8, end);
            Read(data, offset + 16, index);
            Read(data, offset + 24, callbacks);
            Read(data, offset + 32, zeroFill);
            Read(data, offset + 36, characteristics);

            std::cout << "StartAddressOfRawData VA: 0x" << std::hex << start << '\n';
            std::cout << "EndAddressOfRawData VA: 0x" << end << '\n';
            std::cout << "AddressOfIndex VA: 0x" << index << '\n';
            std::cout << "AddressOfCallbacks VA: 0x" << callbacks << '\n';
            std::cout << "SizeOfZeroFill: 0x" << zeroFill << '\n';
            std::cout << "Characteristics: 0x" << characteristics
                      << std::dec << '\n';
            std::cout << "TLS callback execution is NOT performed.\n";
        } else {
            std::cout << "TLS directory cannot be safely mapped.\n";
        }
    }

    std::cout << "\n=== LOAD CONFIGURATION ===\n";

    const Directory config = directories.size() > 10
        ? directories[10] : Directory{};

    if (config.rva && config.size) {
        uint64_t offset = 0;
        uint32_t declaredSize = 0;

        if (RvaToFileOffset(
                config.rva, 4, headersSize,
                sections, file.size(), offset
            ) &&
            Read(data, offset, declaredSize)) {
            std::cout << "Directory declared size: 0x"
                      << std::hex << declaredSize << std::dec << '\n';
            std::cout << "Directory available size: 0x"
                      << std::hex << config.size << std::dec << '\n';
            std::cout << "Full Load Config interpretation is not implemented.\n";
        } else {
            std::cout << "Load Config cannot be safely mapped.\n";
        }
    }

    std::cout << "\n=== XBOX METADATA SECTIONS ===\n";

    for (const auto& section : sections) {
        if (section.name != ".xbld" &&
            section.name != ".voltbl") {
            continue;
        }

        std::cout << "\nSection " << section.name
                  << " raw size: " << section.rawSize << '\n';

        if (section.name == ".voltbl") {
            std::cout << "Binary contents left uninterpreted.\n";
            continue;
        }

        const uint64_t begin = section.rawOffset;
        const uint64_t end = begin + section.rawSize;
        std::string current;

        for (uint64_t i = begin; i < end; ++i) {
            const unsigned char c =
                std::to_integer<unsigned char>(data[i]);

            if (c >= 32 && c <= 126) {
                current.push_back(static_cast<char>(c));
            } else {
                if (current.size() >= 5) {
                    std::cout << "  " << current << '\n';
                }
                current.clear();
            }
        }

        if (current.size() >= 5) {
            std::cout << "  " << current << '\n';
        }
    }

    std::cout << "\nINSPECTION COMPLETE. FILE WAS NOT EXECUTED.\n";
    return 0;
}

}

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--inspect") {
        return InspectPE(std::filesystem::path(argv[2]));
    }

    std::wcout << L"XSE - Xbox Series Emulator\n";
    std::wcout << L"Initializing platform...\n";

    HINSTANCE instance = GetModuleHandleW(nullptr);

    HWND window = xse::platform::CreateMainWindow(
        instance,
        SW_SHOW
    );

    if (!window) {
        std::wcerr << L"Failed to create application window.\n";
        return 1;
    }

    std::wcout << L"Window created.\n";
    std::wcout << L"Initializing Direct3D 12...\n";

    xse::gpu::D3D12Backend graphics;
    std::wstring adapterName;

    if (!graphics.Initialize(window, adapterName)) {
        std::wcerr << L"Graphics initialization failed.\n";
        DestroyWindow(window);
        return 1;
    }

    std::wcout << L"GPU: " << adapterName << L'\n';
    std::wcout << L"XSE graphics initialization complete.\n";

    return xse::platform::RunMessageLoop([&graphics]() {
        if (!graphics.Render()) {
            std::wcerr << L"Rendering failed.\n";
            PostQuitMessage(1);
        }
    });
}
