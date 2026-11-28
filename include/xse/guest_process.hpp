#pragma once

#include <cstdint>
#include <filesystem>

namespace xse::runtime {

int RunPortableExecutable(
    const std::filesystem::path& path,
    uint64_t instructionLimit
);

}
