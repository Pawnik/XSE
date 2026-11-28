#pragma once

#include "xse/guest_memory.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace xse::kernel {

using GuestHandle = uint64_t;
using NTSTATUS = int32_t;

inline constexpr NTSTATUS STATUS_SUCCESS                  = 0;
inline constexpr NTSTATUS STATUS_UNSUCCESSFUL             = static_cast<NTSTATUS>(0xC0000001);
inline constexpr NTSTATUS STATUS_INVALID_PARAMETER        = static_cast<NTSTATUS>(0xC000000D);
inline constexpr NTSTATUS STATUS_CONFLICTING_ADDRESSES     = static_cast<NTSTATUS>(0xC0000018);
inline constexpr NTSTATUS STATUS_NO_MEMORY                 = static_cast<NTSTATUS>(0xC0000017);
inline constexpr NTSTATUS STATUS_MEMORY_NOT_ALLOCATED      = static_cast<NTSTATUS>(0xC00000A0);
inline constexpr NTSTATUS STATUS_ACCESS_VIOLATION          = static_cast<NTSTATUS>(0xC0000005);
inline constexpr NTSTATUS STATUS_NOT_IMPLEMENTED           = static_cast<NTSTATUS>(0xC0000002);

enum class AllocationType : uint32_t {
    Commit   = 0x1000,
    Reserve  = 0x2000,
    Decommit = 0x4000,
    Release  = 0x8000
};

enum class PageProtection : uint32_t {
    NoAccess          = 0x01,
    ReadOnly          = 0x02,
    ReadWrite         = 0x04,
    WriteCopy         = 0x08,
    Execute           = 0x10,
    ExecuteRead       = 0x20,
    ExecuteReadWrite  = 0x40,
    ExecuteWriteCopy  = 0x80,
    Guard             = 0x100,
    NoCache           = 0x200,
    WriteCombine      = 0x400
};

struct MemoryBasicInformation {
    uint64_t baseAddress = 0;
    uint64_t allocationBase = 0;
    uint32_t allocationProtect = 0;
    uint32_t partitionId = 0;
    uint64_t regionSize = 0;
    uint32_t state = 0;
    uint32_t protect = 0;
    uint32_t type = 0;
};

class KernelMemory {
public:
    explicit KernelMemory(memory::GuestMemory& memory);

    bool ConfigureGraphicsAddressSpace(uint32_t configuration);
    uint64_t ReserveGraphicsAddressSpace(uint64_t size, bool gpuWindow);
    uint64_t AllocateGraphicsMemory(uint64_t size);
    void Reset() noexcept;

    NTSTATUS NtAllocateVirtualMemory(
        uint64_t* baseAddress,
        uint64_t* regionSize,
        uint32_t allocationType,
        uint32_t protection
    );

    NTSTATUS NtFreeVirtualMemory(
        uint64_t* baseAddress,
        uint64_t* regionSize,
        uint32_t freeType
    );

    NTSTATUS NtProtectVirtualMemory(
        uint64_t* baseAddress,
        uint64_t* regionSize,
        uint32_t newProtection,
        uint32_t* oldProtection
    );

    NTSTATUS NtQueryVirtualMemory(
        uint64_t address,
        MemoryBasicInformation* information
    ) const;

    NTSTATUS NtReadVirtualMemory(
        uint64_t address,
        void* output,
        uint64_t size
    ) const;

    NTSTATUS NtWriteVirtualMemory(
        uint64_t address,
        const void* input,
        uint64_t size
    );

    static memory::MemoryPermission ConvertProtection(uint32_t protection);
    static bool IsValidProtection(uint32_t protection);

private:
    memory::GuestMemory& memory_;
    std::unordered_map<uint64_t, uint32_t> allocationProtections_;
    uint64_t graphicsWindowSize_ = 0;
    uint64_t cpuGraphicsWindow_ = 0;
    uint64_t gpuGraphicsWindow_ = 0;
    uint64_t cpuGraphicsOffset_ = 0;
};

class KernelRuntime {
public:
    explicit KernelRuntime(memory::GuestMemory& memory);

    KernelMemory& Memory();
    const KernelMemory& Memory() const;

    void RegisterService(std::string name, uint64_t address);
    uint64_t ResolveService(std::string_view name) const;

    const std::unordered_map<std::string, uint64_t>& Services() const;

private:
    KernelMemory memoryServices_;
    std::unordered_map<std::string, uint64_t> services_;
};

}
