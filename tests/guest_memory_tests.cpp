#include "xse/guest_memory.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>

using namespace xse::memory;

#define CHECK(condition)                                      \
    do {                                                      \
        if (!(condition)) {                                   \
            std::cerr << "FAILED: " << #condition             \
                      << " at line " << __LINE__ << '\n';     \
            return 1;                                         \
        }                                                     \
    } while (false)

int main() {
    GuestMemory memory;

    constexpr uint64_t Base = 0x10000;
    constexpr uint64_t Page = GuestMemory::PAGE_SIZE;

    // Map two pages.
    CHECK(memory.Map(
        Base,
        Page * 2,
        MemoryPermission::Read | MemoryPermission::Write
    ));

    CHECK(memory.GetMappedPageCount() == 2);

    // Overlapping mapping must fail.
    CHECK(!memory.Map(
        Base,
        Page,
        MemoryPermission::Read
    ));

    // Unaligned mapping must fail.
    CHECK(!memory.Map(
        Base + 1,
        Page,
        MemoryPermission::Read
    ));

    // Write data across a page boundary.
    std::array<std::byte, 8> source{
        std::byte{0x10},
        std::byte{0x20},
        std::byte{0x30},
        std::byte{0x40},
        std::byte{0x50},
        std::byte{0x60},
        std::byte{0x70},
        std::byte{0x80}
    };

    const uint64_t crossPageAddress = Base + Page - 4;

    CHECK(memory.Write(crossPageAddress, source));

    std::array<std::byte, 8> destination{};

    CHECK(memory.Read(crossPageAddress, destination));
    CHECK(destination == source);

    // Execute permission is initially absent.
    std::array<std::byte, 4> instruction{};

    CHECK(!memory.Fetch(Base, instruction));

    // Add execute permission.
    CHECK(memory.Protect(
        Base,
        Page * 2,
        MemoryPermission::Read |
        MemoryPermission::Write |
        MemoryPermission::Execute
    ));

    CHECK(memory.Fetch(Base, instruction));

    // Remove write permission.
    CHECK(memory.Protect(
        Base,
        Page * 2,
        MemoryPermission::Read |
        MemoryPermission::Execute
    ));

    CHECK(!memory.Write(crossPageAddress, source));

    // Failed cross-page write must not partially modify memory.
    CHECK(memory.Protect(
        Base,
        Page,
        MemoryPermission::Read | MemoryPermission::Write
    ));

    CHECK(memory.Protect(
        Base + Page,
        Page,
        MemoryPermission::Read
    ));

    std::array<std::byte, 8> before{};
    CHECK(memory.Read(crossPageAddress, before));

    std::array<std::byte, 8> replacement{
        std::byte{1},
        std::byte{2},
        std::byte{3},
        std::byte{4},
        std::byte{5},
        std::byte{6},
        std::byte{7},
        std::byte{8}
    };

    CHECK(!memory.Write(crossPageAddress, replacement));

    std::array<std::byte, 8> after{};
    CHECK(memory.Read(crossPageAddress, after));
    CHECK(after == before);

    // Unmapped memory must reject access.
    CHECK(!memory.Read(0x900000, destination));

    // Address overflow must be rejected.
    CHECK(!memory.IsMapped(
        std::numeric_limits<uint64_t>::max() - 2,
        8
    ));

    // Unmap.
    CHECK(memory.Unmap(Base, Page * 2));
    CHECK(memory.GetMappedPageCount() == 0);
    CHECK(!memory.Read(Base, destination));

    std::cout << "All Guest Memory tests passed.\n";
    return 0;
}
