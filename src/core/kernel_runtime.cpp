#include "xse/kernel_runtime.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace xse::kernel {

namespace {

constexpr uint32_t MEM_COMMIT   = 0x1000;
constexpr uint32_t MEM_RESERVE  = 0x2000;
constexpr uint32_t MEM_DECOMMIT = 0x4000;
constexpr uint32_t MEM_RELEASE  = 0x8000;

constexpr uint32_t MEM_FREE      = 0x10000;
constexpr uint32_t MEM_RESERVE_STATE = 0x2000;
constexpr uint32_t MEM_COMMIT_STATE  = 0x1000;
constexpr uint32_t MEM_PRIVATE   = 0x20000;

bool AddOverflow(uint64_t a, uint64_t b, uint64_t& result) {
    if (b > std::numeric_limits<uint64_t>::max() - a) {
        return true;
    }
    result = a + b;
    return false;
}

uint64_t AlignPage(uint64_t value) {
    return (value + memory::GuestMemory::PAGE_SIZE - 1) &
           ~(memory::GuestMemory::PAGE_SIZE - 1);
}

}

KernelMemory::KernelMemory(memory::GuestMemory& memory)
    : memory_(memory) {
}

bool KernelMemory::ConfigureGraphicsAddressSpace(uint32_t configuration) {
    if (graphicsWindowSize_ != 0 || (configuration != 3 && configuration != 4)) {
        return false;
    }
    constexpr uint64_t GiB = 1ull << 30;
    graphicsWindowSize_ = (configuration == 3 ? 16 : 24) * GiB;
    return true;
}

uint64_t KernelMemory::ReserveGraphicsAddressSpace(uint64_t size, bool gpuWindow) {
    auto& window = gpuWindow ? gpuGraphicsWindow_ : cpuGraphicsWindow_;
    if (size == 0 || size != graphicsWindowSize_ ||
        (window != 0 && memory_.IsReserved(window, size))) {
        return 0;
    }
    // Keep the two sparse windows disjoint while leaving guest addresses in range.
    constexpr uint64_t CpuBase = 0x0000004000000000ull;
    constexpr uint64_t GpuBase = 0x0000001000000000ull;
    constexpr uint64_t Alignment = 64ull * 1024;
    constexpr uint64_t SearchSpan = 64ull << 30;
    const auto minimum = gpuWindow ? GpuBase : CpuBase;
    const auto reservation = memory_.Allocate(size, Alignment, minimum, minimum + SearchSpan);
    if (!reservation) {
        return 0;
    }
    window = *reservation;
    return window;
}

uint64_t KernelMemory::AllocateGraphicsMemory(uint64_t size) {
    constexpr uint64_t Alignment = 64ull * 1024;
    if (cpuGraphicsWindow_ == 0 || size == 0 ||
        size > std::numeric_limits<uint64_t>::max() - (Alignment - 1)) {
        return 0;
    }

    const uint64_t alignedSize = (size + Alignment - 1) & ~(Alignment - 1);
    if (alignedSize > graphicsWindowSize_ - cpuGraphicsOffset_) {
        return 0;
    }

    const uint64_t address = cpuGraphicsWindow_ + cpuGraphicsOffset_;
    if (!memory_.RegisterDemandPagedRange(
        address,
        alignedSize,
        memory::MemoryPermission::Read | memory::MemoryPermission::Write
    )) {
        return 0;
    }
    cpuGraphicsOffset_ += alignedSize;
    return address;
}

void KernelMemory::Reset() noexcept {
    allocationProtections_.clear();
    graphicsWindowSize_ = 0;
    cpuGraphicsWindow_ = 0;
    gpuGraphicsWindow_ = 0;
    cpuGraphicsOffset_ = 0;
}

bool KernelMemory::IsValidProtection(uint32_t protection) {
    const uint32_t base = protection & 0xFF;
    return base == 0x01 || base == 0x02 || base == 0x04 ||
           base == 0x08 || base == 0x10 || base == 0x20 ||
           base == 0x40 || base == 0x80;
}

memory::MemoryPermission KernelMemory::ConvertProtection(
    uint32_t protection
) {
    switch (protection & 0xFF) {
    case 0x01:
        return memory::MemoryPermission::None;
    case 0x02:
        return memory::MemoryPermission::Read;
    case 0x04:
    case 0x08:
        return memory::MemoryPermission::Read |
               memory::MemoryPermission::Write;
    case 0x10:
        return memory::MemoryPermission::Execute;
    case 0x20:
        return memory::MemoryPermission::Read |
               memory::MemoryPermission::Execute;
    case 0x40:
    case 0x80:
        return memory::MemoryPermission::Read |
               memory::MemoryPermission::Write |
               memory::MemoryPermission::Execute;
    default:
        return memory::MemoryPermission::None;
    }
}

NTSTATUS KernelMemory::NtAllocateVirtualMemory(
    uint64_t* baseAddress,
    uint64_t* regionSize,
    uint32_t allocationType,
    uint32_t protection
) {
    if (!baseAddress || !regionSize || *regionSize == 0 ||
        !IsValidProtection(protection)) {
        return STATUS_INVALID_PARAMETER;
    }

    const bool reserve = (allocationType & MEM_RESERVE) != 0;
    const bool commit = (allocationType & MEM_COMMIT) != 0;

    if ((!reserve && !commit) ||
        (allocationType & ~(MEM_RESERVE | MEM_COMMIT)) != 0) {
        return STATUS_INVALID_PARAMETER;
    }

    const uint64_t requestedSize = AlignPage(*regionSize);

    if (requestedSize < *regionSize) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t address = *baseAddress;

    if (reserve) {
        if (address == 0) {
            const auto allocated = memory_.Allocate(
                requestedSize,
                memory::GuestMemory::ALLOCATION_GRANULARITY
            );

            if (!allocated) {
                return STATUS_NO_MEMORY;
            }

            address = *allocated;
        } else {
            address &= ~(memory::GuestMemory::ALLOCATION_GRANULARITY - 1);

            if (!memory_.Reserve(address, requestedSize)) {
                return STATUS_CONFLICTING_ADDRESSES;
            }
        }
    } else {
        address &= ~(memory::GuestMemory::PAGE_SIZE - 1);

        if (!memory_.IsReserved(address, requestedSize)) {
            return STATUS_MEMORY_NOT_ALLOCATED;
        }
    }

    if (commit) {
        const auto permissions = ConvertProtection(protection);

        if (reserve) {
            if (!memory_.Commit(address, requestedSize, permissions)) {
                memory_.Release(address);
                return STATUS_NO_MEMORY;
            }
        } else if (!memory_.Commit(address, requestedSize, permissions)) {
            return STATUS_CONFLICTING_ADDRESSES;
        }
    }

    allocationProtections_[address] = protection;
    *baseAddress = address;
    *regionSize = requestedSize;
    return STATUS_SUCCESS;
}

NTSTATUS KernelMemory::NtFreeVirtualMemory(
    uint64_t* baseAddress,
    uint64_t* regionSize,
    uint32_t freeType
) {
    if (!baseAddress || !regionSize || *baseAddress == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t address = *baseAddress & ~(memory::GuestMemory::PAGE_SIZE - 1);

    if (freeType == MEM_RELEASE) {
        if (*regionSize != 0) {
            return STATUS_INVALID_PARAMETER;
        }

        if (!memory_.Release(address)) {
            return STATUS_MEMORY_NOT_ALLOCATED;
        }

        allocationProtections_.erase(address);
        *baseAddress = address;
        *regionSize = 0;
        return STATUS_SUCCESS;
    }

    if (freeType == MEM_DECOMMIT) {
        if (*regionSize == 0) {
            return STATUS_INVALID_PARAMETER;
        }

        const uint64_t size = AlignPage(*regionSize);

        if (size < *regionSize || !memory_.Decommit(address, size)) {
            return STATUS_MEMORY_NOT_ALLOCATED;
        }

        *baseAddress = address;
        *regionSize = size;
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_PARAMETER;
}

NTSTATUS KernelMemory::NtProtectVirtualMemory(
    uint64_t* baseAddress,
    uint64_t* regionSize,
    uint32_t newProtection,
    uint32_t* oldProtection
) {
    if (!baseAddress || !regionSize || !oldProtection ||
        *regionSize == 0 || !IsValidProtection(newProtection)) {
        return STATUS_INVALID_PARAMETER;
    }

    const uint64_t address =
        *baseAddress & ~(memory::GuestMemory::PAGE_SIZE - 1);
    const uint64_t size = AlignPage(*regionSize);

    if (size < *regionSize) {
        return STATUS_INVALID_PARAMETER;
    }

    const auto previous = memory_.Query(address);

    if (!previous ||
        previous->state != memory::RegionState::Committed) {
        return STATUS_MEMORY_NOT_ALLOCATED;
    }

    *oldProtection = allocationProtections_.contains(previous->allocationBase)
        ? allocationProtections_.at(previous->allocationBase)
        : 0x04;

    if (!memory_.Protect(
        address,
        size,
        ConvertProtection(newProtection))) {
        return STATUS_ACCESS_VIOLATION;
    }

    allocationProtections_[previous->allocationBase] = newProtection;
    *baseAddress = address;
    *regionSize = size;
    return STATUS_SUCCESS;
}

NTSTATUS KernelMemory::NtQueryVirtualMemory(
    uint64_t address,
    MemoryBasicInformation* information
) const {
    if (!information) {
        return STATUS_INVALID_PARAMETER;
    }

    *information = {};

    const auto region = memory_.Query(address);

    if (!region) {
        information->baseAddress =
            address & ~(memory::GuestMemory::PAGE_SIZE - 1);
        information->regionSize = memory::GuestMemory::PAGE_SIZE;
        information->state = MEM_FREE;
        return STATUS_SUCCESS;
    }

    information->baseAddress = region->pageAddress;
    information->allocationBase = region->allocationBase;
    information->allocationProtect =
        allocationProtections_.contains(region->allocationBase)
        ? allocationProtections_.at(region->allocationBase)
        : 0;

    information->regionSize = memory::GuestMemory::PAGE_SIZE;
    information->type = MEM_PRIVATE;

    if (region->state == memory::RegionState::Committed) {
        information->state = MEM_COMMIT_STATE;

        const auto permissions = region->permissions;
        uint32_t protection = 0x01;

        const bool read = memory::HasPermission(
            permissions, memory::MemoryPermission::Read);
        const bool write = memory::HasPermission(
            permissions, memory::MemoryPermission::Write);
        const bool execute = memory::HasPermission(
            permissions, memory::MemoryPermission::Execute);

        if (execute && write) protection = 0x40;
        else if (execute && read) protection = 0x20;
        else if (execute) protection = 0x10;
        else if (write) protection = 0x04;
        else if (read) protection = 0x02;

        information->protect = protection;
    } else {
        information->state = MEM_RESERVE_STATE;
    }

    return STATUS_SUCCESS;
}

NTSTATUS KernelMemory::NtReadVirtualMemory(
    uint64_t address,
    void* output,
    uint64_t size
) const {
    if ((!output && size != 0) ||
        size > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
        return STATUS_INVALID_PARAMETER;
    }

    auto* bytes = static_cast<std::byte*>(output);

    return memory_.Read(
        address,
        std::span<std::byte>(bytes, static_cast<size_t>(size))
    ) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

NTSTATUS KernelMemory::NtWriteVirtualMemory(
    uint64_t address,
    const void* input,
    uint64_t size
) {
    if ((!input && size != 0) ||
        size > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
        return STATUS_INVALID_PARAMETER;
    }

    const auto* bytes = static_cast<const std::byte*>(input);

    return memory_.Write(
        address,
        std::span<const std::byte>(bytes, static_cast<size_t>(size))
    ) ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}

KernelRuntime::KernelRuntime(memory::GuestMemory& memory)
    : memoryServices_(memory) {
    RegisterService("NtAllocateVirtualMemory", 0);
    RegisterService("NtFreeVirtualMemory", 0);
    RegisterService("NtProtectVirtualMemory", 0);
    RegisterService("NtQueryVirtualMemory", 0);
    RegisterService("NtReadVirtualMemory", 0);
    RegisterService("NtWriteVirtualMemory", 0);
}

KernelMemory& KernelRuntime::Memory() {
    return memoryServices_;
}

const KernelMemory& KernelRuntime::Memory() const {
    return memoryServices_;
}

void KernelRuntime::RegisterService(std::string name, uint64_t address) {
    services_.insert_or_assign(std::move(name), address);
}

uint64_t KernelRuntime::ResolveService(std::string_view name) const {
    const auto it = services_.find(std::string(name));
    return it == services_.end() ? 0 : it->second;
}

const std::unordered_map<std::string, uint64_t>&
KernelRuntime::Services() const {
    return services_;
}

}
