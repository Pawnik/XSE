#pragma once

#include <cstdint>
#include <map>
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

    Emulator& emulator_;
    kernel::KernelThreadManager& threads_;
    FreeBlocks free_;
    std::unordered_map<uint64_t, Allocation> allocations_;
    std::unordered_map<uint64_t, uint64_t> errnoAddresses_;
    std::vector<uint64_t> arenas_;
};

} // namespace runtime
} // namespace xse
