#include "xse/guest_memory.hpp"

#include <limits>
#include <utility>

namespace xse::memory {

uint64_t GuestMemory::RecordPageChange(uint64_t pageNumber) noexcept {
    const auto version = nextPageVersion_++;
    recentlyChangedPages_[version % recentlyChangedPages_.size()] = pageNumber;
    return version;
}

bool GuestMemory::IsValidPageRange(uint64_t address, uint64_t size) {
    if (size == 0 ||
        address % PAGE_SIZE != 0 ||
        size % PAGE_SIZE != 0) {
        return false;
    }

    return size <= std::numeric_limits<uint64_t>::max() - address;
}

bool GuestMemory::IsPowerOfTwo(uint64_t value) {
    return value != 0 && (value & (value - 1)) == 0;
}

bool GuestMemory::AlignUp(
    uint64_t value,
    uint64_t alignment,
    uint64_t& result
) {
    if (!IsPowerOfTwo(alignment)) {
        return false;
    }

    const uint64_t mask = alignment - 1;

    if (value > std::numeric_limits<uint64_t>::max() - mask) {
        return false;
    }

    result = (value + mask) & ~mask;
    return true;
}

bool GuestMemory::IsInsideReservation(
    uint64_t address,
    uint64_t size
) const {
    if (!IsValidPageRange(address, size)) {
        return false;
    }

    const auto next = reservations_.upper_bound(address);

    if (next == reservations_.begin()) {
        return false;
    }

    const auto current = std::prev(next);
    const uint64_t base = current->first;
    const uint64_t regionSize = current->second.size;

    if (address < base || size > regionSize) {
        return false;
    }

    const uint64_t offset = address - base;
    return offset <= regionSize - size;
}

bool GuestMemory::Reserve(uint64_t address, uint64_t size) {
    if (!IsValidPageRange(address, size)) {
        return false;
    }

    const uint64_t end = address + size;

    auto next = reservations_.lower_bound(address);

    if (next != reservations_.end() && next->first < end) {
        return false;
    }

    if (next != reservations_.begin()) {
        const auto previous = std::prev(next);
        const uint64_t previousEnd =
            previous->first + previous->second.size;

        if (previousEnd > address) {
            return false;
        }
    }

    try {
        reservations_.emplace(address, Reservation{size});
    } catch (...) {
        return false;
    }

    return true;
}

bool GuestMemory::RegisterDemandPagedRange(
    uint64_t address,
    uint64_t size,
    MemoryPermission permissions
) {
    if (permissions == MemoryPermission::None ||
        !IsInsideReservation(address, size)) {
        return false;
    }

    const uint64_t end = address + size;
    auto next = demandPagedRanges_.lower_bound(address);
    if (next != demandPagedRanges_.end() && next->first < end) {
        return false;
    }
    if (next != demandPagedRanges_.begin()) {
        const auto previous = std::prev(next);
        if (previous->second.size > address - previous->first) {
            return false;
        }
    }

    try {
        return demandPagedRanges_.emplace(
            address,
            DemandPagedRange{size, permissions}
        ).second;
    } catch (...) {
        return false;
    }
}

bool GuestMemory::CommitDemandPage(uint64_t address) {
    const uint64_t pageAddress = address & ~(PAGE_SIZE - 1);
    const auto next = demandPagedRanges_.upper_bound(pageAddress);
    if (next == demandPagedRanges_.begin()) {
        return false;
    }

    const auto range = std::prev(next);
    if (pageAddress - range->first >= range->second.size) {
        return false;
    }

    const auto page = pages_.find(pageAddress / PAGE_SIZE);
    if (page != pages_.end()) {
        return HasPermission(page->second.permissions, range->second.permissions);
    }

    return Commit(pageAddress, PAGE_SIZE, range->second.permissions);
}

std::optional<uint64_t> GuestMemory::Allocate(
    uint64_t size,
    uint64_t alignment,
    uint64_t minimumAddress,
    uint64_t maximumAddress,
    bool topDown
) {
    if (size == 0 ||
        size > std::numeric_limits<uint64_t>::max() - (PAGE_SIZE - 1) ||
        !IsPowerOfTwo(alignment) ||
        alignment < PAGE_SIZE ||
        minimumAddress >= maximumAddress) {
        return std::nullopt;
    }

    size = (size + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);

    if (size > maximumAddress - minimumAddress) {
        return std::nullopt;
    }

    if (!topDown) {
        uint64_t candidate = 0;

        if (!AlignUp(minimumAddress, alignment, candidate)) {
            return std::nullopt;
        }

        for (const auto& [base, reservation] : reservations_) {
            const uint64_t reservationEnd = base + reservation.size;

            if (reservationEnd <= candidate) {
                continue;
            }

            if (candidate <= maximumAddress &&
                size <= maximumAddress - candidate &&
                candidate <= base &&
                size <= base - candidate) {
                if (Reserve(candidate, size)) {
                    return candidate;
                }
            }

            if (reservationEnd > candidate &&
                !AlignUp(reservationEnd, alignment, candidate)) {
                return std::nullopt;
            }

            if (candidate >= maximumAddress) {
                return std::nullopt;
            }
        }

        if (candidate <= maximumAddress &&
            size <= maximumAddress - candidate &&
            Reserve(candidate, size)) {
            return candidate;
        }

        return std::nullopt;
    }

    uint64_t cursor = maximumAddress;

    for (auto it = reservations_.rbegin();
         it != reservations_.rend();
         ++it) {
        const uint64_t base = it->first;
        const uint64_t reservationEnd = base + it->second.size;

        if (base >= cursor) {
            continue;
        }

        const uint64_t gapStart = std::max(
            minimumAddress,
            reservationEnd
        );

        if (cursor >= gapStart && cursor - gapStart >= size) {
            const uint64_t rawCandidate = cursor - size;
            const uint64_t candidate =
                rawCandidate & ~(alignment - 1);

            if (candidate >= gapStart &&
                candidate >= minimumAddress &&
                candidate <= maximumAddress &&
                size <= maximumAddress - candidate &&
                Reserve(candidate, size)) {
                return candidate;
            }
        }

        cursor = std::min(cursor, base);

        if (cursor <= minimumAddress) {
            return std::nullopt;
        }
    }

    if (cursor >= minimumAddress && cursor - minimumAddress >= size) {
        const uint64_t rawCandidate = cursor - size;
        const uint64_t candidate = rawCandidate & ~(alignment - 1);

        if (candidate >= minimumAddress &&
            candidate <= maximumAddress &&
            size <= maximumAddress - candidate &&
            Reserve(candidate, size)) {
            return candidate;
        }
    }

    return std::nullopt;
}

bool GuestMemory::Commit(
    uint64_t address,
    uint64_t size,
    MemoryPermission permissions
) {
    if (!IsInsideReservation(address, size)) {
        return false;
    }

    const uint64_t firstPage = address / PAGE_SIZE;
    const uint64_t pageCount = size / PAGE_SIZE;

    for (uint64_t i = 0; i < pageCount; ++i) {
        if (pages_.contains(firstPage + i)) {
            return false;
        }
    }

    try {
        for (uint64_t i = 0; i < pageCount; ++i) {
            Page page{};
            page.permissions = permissions;
            page.version = RecordPageChange(firstPage + i);

            const auto [it, inserted] =
                pages_.emplace(firstPage + i, std::move(page));

            if (!inserted) {
                for (uint64_t rollback = 0; rollback < i; ++rollback) {
                    pages_.erase(firstPage + rollback);
                }
                return false;
            }
        }
    } catch (...) {
        for (uint64_t i = 0; i < pageCount; ++i) {
            pages_.erase(firstPage + i);
        }
        return false;
    }

    return true;
}

bool GuestMemory::Decommit(uint64_t address, uint64_t size) {
    if (!IsInsideReservation(address, size)) {
        return false;
    }

    const uint64_t firstPage = address / PAGE_SIZE;
    const uint64_t pageCount = size / PAGE_SIZE;

    for (uint64_t i = 0; i < pageCount; ++i) {
        pages_.erase(firstPage + i);
    }
    firstRevisionAfterUnmap_ = ++nextPageVersion_;
    return true;
}

bool GuestMemory::Release(uint64_t allocationBase) {
    if (allocationBase % PAGE_SIZE != 0) {
        return false;
    }

    const auto it = reservations_.find(allocationBase);

    if (it == reservations_.end()) {
        return false;
    }

    const uint64_t firstPage = allocationBase / PAGE_SIZE;
    const uint64_t pageCount = it->second.size / PAGE_SIZE;

    const uint64_t allocationEnd = allocationBase + it->second.size;
    for (auto demand = demandPagedRanges_.lower_bound(allocationBase);
         demand != demandPagedRanges_.end() && demand->first < allocationEnd;) {
        demand = demandPagedRanges_.erase(demand);
    }

    for (uint64_t i = 0; i < pageCount; ++i) {
        pages_.erase(firstPage + i);
    }

    reservations_.erase(it);
    firstRevisionAfterUnmap_ = ++nextPageVersion_;
    return true;
}

bool GuestMemory::Map(
    uint64_t address,
    uint64_t size,
    MemoryPermission permissions
) {
    if (permissions == MemoryPermission::None ||
        !Reserve(address, size)) {
        return false;
    }

    if (!Commit(address, size, permissions)) {
        Release(address);
        return false;
    }

    return true;
}

bool GuestMemory::Unmap(uint64_t address, uint64_t size) {
    if (!IsValidPageRange(address, size)) {
        return false;
    }

    const auto it = reservations_.find(address);

    if (it != reservations_.end() && it->second.size == size) {
        return Release(address);
    }

    return Decommit(address, size);
}

bool GuestMemory::Protect(
    uint64_t address,
    uint64_t size,
    MemoryPermission permissions
) {
    if (!IsInsideReservation(address, size)) {
        return false;
    }

    const uint64_t firstPage = address / PAGE_SIZE;
    const uint64_t pageCount = size / PAGE_SIZE;

    for (uint64_t i = 0; i < pageCount; ++i) {
        if (!pages_.contains(firstPage + i)) {
            return false;
        }
    }

    for (uint64_t i = 0; i < pageCount; ++i) {
        Page& page = pages_.at(firstPage + i);
        page.permissions = permissions;
        page.version = RecordPageChange(firstPage + i);
    }

    return true;
}

bool GuestMemory::IsMapped(
    uint64_t address,
    uint64_t size,
    MemoryPermission required
) const {
    if (size == 0) {
        return true;
    }

    if (size > std::numeric_limits<uint64_t>::max() - address) {
        return false;
    }

    const uint64_t firstPage = address / PAGE_SIZE;
    const uint64_t lastPage = (address + size - 1) / PAGE_SIZE;

    for (uint64_t pageNumber = firstPage;; ++pageNumber) {
        const auto it = pages_.find(pageNumber);

        if (it == pages_.end() ||
            !HasPermission(it->second.permissions, required)) {
            return false;
        }

        if (pageNumber == lastPage) {
            break;
        }
    }

    return true;
}

bool GuestMemory::IsReserved(uint64_t address, uint64_t size) const {
    return IsInsideReservation(address, size);
}

std::optional<MemoryRegionInfo> GuestMemory::Query(
    uint64_t address
) const {
    const auto next = reservations_.upper_bound(address);

    if (next == reservations_.begin()) {
        return std::nullopt;
    }

    const auto it = std::prev(next);
    const uint64_t base = it->first;

    if (address < base || address - base >= it->second.size) {
        return std::nullopt;
    }

    const uint64_t pageAddress = address & ~(PAGE_SIZE - 1);
    const auto page = pages_.find(pageAddress / PAGE_SIZE);

    MemoryRegionInfo result;
    result.allocationBase = base;
    result.allocationSize = it->second.size;
    result.pageAddress = pageAddress;

    if (page != pages_.end()) {
        result.state = RegionState::Committed;
        result.permissions = page->second.permissions;
    } else {
        result.state = RegionState::Reserved;
        result.permissions = MemoryPermission::None;
    }

    return result;
}

std::vector<MemoryRegionInfo> GuestMemory::QueryAll() const {
    std::vector<MemoryRegionInfo> result;
    result.reserve(reservations_.size());

    for (const auto& [base, reservation] : reservations_) {
        MemoryRegionInfo info;
        info.allocationBase = base;
        info.allocationSize = reservation.size;
        info.pageAddress = base;
        info.state = RegionState::Reserved;

        const auto page = pages_.find(base / PAGE_SIZE);

        if (page != pages_.end()) {
            info.state = RegionState::Committed;
            info.permissions = page->second.permissions;
        }

        result.push_back(info);
    }

    return result;
}

bool GuestMemory::ReadInternal(
    uint64_t address,
    std::span<std::byte> output,
    MemoryPermission required
) const {
    if (output.empty()) {
        return true;
    }

    if (!IsMapped(address, output.size(), required)) {
        return false;
    }

    size_t copied = 0;

    while (copied < output.size()) {
        const uint64_t currentAddress = address + copied;
        const uint64_t pageNumber = currentAddress / PAGE_SIZE;
        const size_t pageOffset =
            static_cast<size_t>(currentAddress % PAGE_SIZE);

        const size_t chunkSize = std::min(
            static_cast<size_t>(PAGE_SIZE) - pageOffset,
            output.size() - copied
        );

        const Page& page = pages_.at(pageNumber);

        std::copy_n(
            page.bytes.data() + pageOffset,
            chunkSize,
            output.data() + copied
        );

        copied += chunkSize;
    }

    return true;
}

bool GuestMemory::Read(
    uint64_t address,
    std::span<std::byte> output
) const {
    return ReadInternal(address, output, MemoryPermission::Read);
}

bool GuestMemory::Fetch(
    uint64_t address,
    std::span<std::byte> output
) const {
    return ReadInternal(address, output, MemoryPermission::Execute);
}

bool GuestMemory::Write(
    uint64_t address,
    std::span<const std::byte> input
) {
    if (input.empty()) {
        return true;
    }

    if (!IsMapped(address, input.size(), MemoryPermission::Write)) {
        return false;
    }

    size_t copied = 0;

    while (copied < input.size()) {
        const uint64_t currentAddress = address + copied;
        const uint64_t pageNumber = currentAddress / PAGE_SIZE;
        const size_t pageOffset =
            static_cast<size_t>(currentAddress % PAGE_SIZE);

        const size_t chunkSize = std::min(
            static_cast<size_t>(PAGE_SIZE) - pageOffset,
            input.size() - copied
        );

        Page& page = pages_.at(pageNumber);

        std::copy_n(
            input.data() + copied,
            chunkSize,
            page.bytes.data() + pageOffset
        );

        page.version = RecordPageChange(pageNumber);
        copied += chunkSize;
    }

    return true;
}

uint64_t GuestMemory::GetMappedPageCount() const {
    return static_cast<uint64_t>(pages_.size());
}

uint64_t GuestMemory::GetReservedRegionCount() const {
    return static_cast<uint64_t>(reservations_.size());
}

std::vector<GuestMemory::PageSnapshot> GuestMemory::SnapshotPages() const {
    std::vector<PageSnapshot> result;
    result.reserve(pages_.size());

    for (const auto& [pageNumber, page] : pages_) {
        PageSnapshot snapshot;
        snapshot.address = pageNumber * PAGE_SIZE;
        snapshot.permissions = page.permissions;
        snapshot.bytes = page.bytes;
        result.push_back(std::move(snapshot));
    }

    std::sort(
        result.begin(),
        result.end(),
        [](const PageSnapshot& left, const PageSnapshot& right) {
            return left.address < right.address;
        }
    );

    return result;
}

std::vector<GuestMemory::PageMetadata>
GuestMemory::SnapshotPageMetadata() const {
    std::vector<PageMetadata> result;
    result.reserve(pages_.size());

    for (const auto& [pageNumber, page] : pages_) {
        result.push_back(PageMetadata{
            pageNumber * PAGE_SIZE,
            page.permissions,
            page.version
        });
    }

    return result;
}

std::optional<std::vector<GuestMemory::PageMetadata>> GuestMemory::PagesChangedSince(uint64_t revision) const {
    if (revision < firstRevisionAfterUnmap_ || revision > nextPageVersion_ ||
        nextPageVersion_ - revision > recentlyChangedPages_.size()) {
        return std::nullopt;
    }

    std::vector<uint64_t> numbers;
    numbers.reserve(static_cast<size_t>(nextPageVersion_ - revision));
    for (auto version = revision; version < nextPageVersion_; ++version) {
        numbers.push_back(recentlyChangedPages_[version % recentlyChangedPages_.size()]);
    }
    std::ranges::sort(numbers);
    numbers.erase(std::unique(numbers.begin(), numbers.end()), numbers.end());

    std::vector<PageMetadata> result;
    result.reserve(numbers.size());
    for (const auto number : numbers) {
        if (const auto page = pages_.find(number); page != pages_.end()) {
            result.push_back({number * PAGE_SIZE, page->second.permissions, page->second.version});
        }
    }
    return result;
}

bool GuestMemory::ReadPage(
    uint64_t address,
    std::array<std::byte, PAGE_SIZE>& output
) const {
    if (address % PAGE_SIZE != 0) {
        return false;
    }

    const auto it = pages_.find(address / PAGE_SIZE);

    if (it == pages_.end()) {
        return false;
    }

    output = it->second.bytes;
    return true;
}

uint64_t GuestMemory::GetPageVersion(uint64_t address) const {
    if (address % PAGE_SIZE != 0) {
        return 0;
    }

    const auto it = pages_.find(address / PAGE_SIZE);
    return it == pages_.end() ? 0 : it->second.version;
}
bool GuestMemory::CommitPage(
    uint64_t address,
    const std::array<std::byte, PAGE_SIZE>& bytes
) {
    if (address % PAGE_SIZE != 0) {
        return false;
    }

    const auto it = pages_.find(address / PAGE_SIZE);

    if (it == pages_.end()) {
        return false;
    }

    it->second.bytes = bytes;
    it->second.version = RecordPageChange(address / PAGE_SIZE);
    return true;
}

void GuestMemory::Clear() noexcept {
    pages_.clear();
    reservations_.clear();
    demandPagedRanges_.clear();
    firstRevisionAfterUnmap_ = ++nextPageVersion_;
}

}
