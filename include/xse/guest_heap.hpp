#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <unordered_map>
#include <vector>

namespace xse {
class Emulator;

namespace kernel {
class KernelThreadManager;
struct GuestCallContext;
}

namespace runtime {

class GuestHeap {
public:
    GuestHeap(Emulator& emulator, kernel::KernelThreadManager& threads);
    void Reset();
    bool SetErrno(int32_t error);

private:
    struct Allocation {
        uint64_t size;
        uint64_t alignedSize;
    };

    using FreeBlocks = std::map<uint64_t, uint64_t>;

    uint64_t Allocate(uint64_t size, bool zero = false);
    bool Free(uint64_t address);
    void AddFreeBlock(uint64_t address, uint64_t size);
    bool Grow(uint64_t minimumSize);
    uint64_t Reallocate(uint64_t address, uint64_t size);
    uint64_t ErrnoAddress();
    bool CopyString(kernel::GuestCallContext& call);
    bool RunInitializers(kernel::GuestCallContext& call, uint64_t first, uint64_t last, bool checkResult);
    bool AllocateForMalloc(kernel::GuestCallContext& call, uint64_t size);
    bool RunExitTable(kernel::GuestCallContext& call, const std::shared_ptr<std::vector<uint64_t>>& callbacks,
                       size_t count);
    bool RunProcessExitCallbacks(kernel::GuestCallContext& call, std::optional<uint32_t> exitCode);

    Emulator& emulator_;
    kernel::KernelThreadManager& threads_;
    uint64_t newHandler_ = 0;
    uint64_t invalidParameterHandler_ = 0;
    uint32_t newMode_ = 0;
    uint64_t tlsExitCallback_ = 0;
    std::vector<uint64_t> processExitCallbacks_;
    std::unordered_map<uint64_t, std::vector<uint64_t>> exitTables_;
    FreeBlocks free_;
    std::unordered_map<uint64_t, Allocation> allocations_;
    std::unordered_map<uint64_t, uint64_t> errnoAddresses_;
    std::vector<uint64_t> arenas_;
};

} // namespace runtime
} // namespace xse
