#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <vector>

namespace xse::memory {

enum class MemoryPermission : uint8_t {
    None    = 0,
    Read    = 1,
    Write   = 2,
    Execute = 4
};

constexpr MemoryPermission operator|(
    MemoryPermission left,
    MemoryPermission right
) {
    return static_cast<MemoryPermission>(
        static_cast<uint8_t>(left) |
        static_cast<uint8_t>(right)
    );
}

constexpr MemoryPermission operator&(
    MemoryPermission left,
    MemoryPermission right
) {
    return static_cast<MemoryPermission>(
        static_cast<uint8_t>(left) &
        static_cast<uint8_t>(right)
    );
}

constexpr bool HasPermission(
    MemoryPermission permissions,
    MemoryPermission requested
) {
    return (permissions & requested) == requested;
}

enum class RegionState : uint8_t {
    Reserved,
    Committed
};

struct MemoryRegionInfo {
    uint64_t allocationBase = 0;
    uint64_t allocationSize = 0;
    uint64_t pageAddress = 0;
    RegionState state = RegionState::Reserved;
    MemoryPermission permissions = MemoryPermission::None;
};

class GuestMemory {
public:
    static constexpr uint64_t PAGE_SIZE = 4096;
    static constexpr uint64_t ALLOCATION_GRANULARITY = 0x10000;
    static constexpr uint64_t USER_ADDRESS_MIN = 0x10000;
    static constexpr uint64_t USER_ADDRESS_MAX = 0x0000800000000000ULL;

    struct PageSnapshot {
        uint64_t address = 0;
        MemoryPermission permissions = MemoryPermission::None;
        std::array<std::byte, PAGE_SIZE> bytes{};
    };

    struct PageMetadata {
        uint64_t address = 0;
        MemoryPermission permissions = MemoryPermission::None;
        uint64_t version = 0;
    };

    GuestMemory() = default;
    GuestMemory(const GuestMemory&) = delete;
    GuestMemory& operator=(const GuestMemory&) = delete;

    bool Reserve(uint64_t address, uint64_t size);

    bool RegisterDemandPagedRange(
        uint64_t address,
        uint64_t size,
        MemoryPermission permissions
    );
    bool CommitDemandPage(uint64_t address);

    std::optional<uint64_t> Allocate(
        uint64_t size,
        uint64_t alignment = ALLOCATION_GRANULARITY,
        uint64_t minimumAddress = USER_ADDRESS_MIN,
        uint64_t maximumAddress = USER_ADDRESS_MAX,
        bool topDown = false
    );

    bool Commit(
        uint64_t address,
        uint64_t size,
        MemoryPermission permissions
    );

    bool Decommit(uint64_t address, uint64_t size);
    bool Release(uint64_t allocationBase);

    bool Map(
        uint64_t address,
        uint64_t size,
        MemoryPermission permissions
    );

    bool Unmap(uint64_t address, uint64_t size);

    bool Protect(
        uint64_t address,
        uint64_t size,
        MemoryPermission permissions
    );

    bool IsMapped(
        uint64_t address,
        uint64_t size,
        MemoryPermission required = MemoryPermission::Read
    ) const;

    bool IsReserved(uint64_t address, uint64_t size) const;

    std::optional<MemoryRegionInfo> Query(uint64_t address) const;

    std::vector<MemoryRegionInfo> QueryAll() const;

    bool Read(uint64_t address, std::span<std::byte> output) const;
    bool Write(uint64_t address, std::span<const std::byte> input);
    bool Fetch(uint64_t address, std::span<std::byte> output) const;

    uint64_t GetMappedPageCount() const;
    uint64_t GetReservedRegionCount() const;

    std::vector<PageSnapshot> SnapshotPages() const;
    std::vector<PageMetadata> SnapshotPageMetadata() const;
    std::optional<std::vector<PageMetadata>> PagesChangedSince(uint64_t revision) const;

    bool ReadPage(
        uint64_t address,
        std::array<std::byte, PAGE_SIZE>& output
    ) const;

    uint64_t GetPageVersion(uint64_t address) const;
    uint64_t GetMemoryRevision() const noexcept { return nextPageVersion_; }

    bool CommitPage(
        uint64_t address,
        const std::array<std::byte, PAGE_SIZE>& bytes
    );

    void Clear() noexcept;

private:
    struct Page {
        std::array<std::byte, PAGE_SIZE> bytes{};
        MemoryPermission permissions = MemoryPermission::None;
        uint64_t version = 0;
    };

    struct Reservation {
        uint64_t size = 0;
    };

    struct DemandPagedRange {
        uint64_t size = 0;
        MemoryPermission permissions = MemoryPermission::None;
    };

    static bool IsValidPageRange(uint64_t address, uint64_t size);
    static bool IsPowerOfTwo(uint64_t value);
    static bool AlignUp(uint64_t value, uint64_t alignment, uint64_t& result);

    bool IsInsideReservation(uint64_t address, uint64_t size) const;
    uint64_t RecordPageChange(uint64_t pageNumber) noexcept;

    bool ReadInternal(
        uint64_t address,
        std::span<std::byte> output,
        MemoryPermission required
    ) const;

    std::map<uint64_t, Reservation> reservations_;
    std::map<uint64_t, DemandPagedRange> demandPagedRanges_;
    std::map<uint64_t, Page> pages_;
    // Keep versions distinct when an address is released and reused between CPU runs.
    uint64_t nextPageVersion_ = 1;
    uint64_t firstRevisionAfterUnmap_ = 1;
    std::array<uint64_t, 1024> recentlyChangedPages_{};
};

}
