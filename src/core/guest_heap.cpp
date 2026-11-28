#include "xse/guest_heap.hpp"

#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <new>
#include <span>

namespace xse::runtime {
namespace {

using kernel::GuestCallContext;
using kernel::ImportDispatcher;
using memory::GuestMemory;
using memory::MemoryPermission;

constexpr uint64_t Alignment = 16;
constexpr uint64_t ArenaSize = 1024 * 1024;
constexpr uint64_t HeapStart = 0x0000200000000000ull;
constexpr uint64_t HeapEnd = 0x0000210000000000ull;
constexpr int32_t ErrorNoMemory = 12;
constexpr int32_t ErrorInvalidArgument = 22;
constexpr int32_t ErrorRange = 34;

uint64_t AlignUp(uint64_t size, uint64_t alignment) {
    return (size + alignment - 1) & ~(alignment - 1);
}

bool CopyMemory(GuestMemory& memory, uint64_t from, uint64_t to, uint64_t size) {
    std::array<std::byte, GuestMemory::PAGE_SIZE> buffer;
    while (size != 0) {
        const size_t count = std::min<uint64_t>(size, buffer.size());
        auto data = std::span(buffer).first(count);
        if (!memory.Read(from, data) || !memory.Write(to, data)) {
            return false;
        }
        from += count;
        to += count;
        size -= count;
    }
    return true;
}

} // namespace

GuestHeap::GuestHeap(Emulator& emulator, kernel::KernelThreadManager& threads)
    : emulator_(emulator), threads_(threads) {
    auto& modules = emulator.GetModuleManager();
    const auto add = [&](const char* name, ImportDispatcher::Handler handler) {
        modules.RegisterSystemImport("ucrtbase.dll", name, handler);
        emulator.RegisterImportApi(name, std::move(handler));
    };
    const auto memoryResult = [this](GuestCallContext& call, uint64_t address) {
        if (address == 0) {
            SetErrno(ErrorNoMemory);
        }
        return call.Return(address);
    };

    add("malloc", [this, memoryResult](GuestCallContext& call) {
        return memoryResult(call, Allocate(call.Argument(0)));
    });
    add("calloc", [this, memoryResult](GuestCallContext& call) {
        const auto count = call.Argument(0);
        const auto size = call.Argument(1);
        if (count != 0 && size > UINT64_MAX / count) {
            return memoryResult(call, 0);
        }
        return memoryResult(call, Allocate(count * size, true));
    });
    add("realloc", [this, memoryResult](GuestCallContext& call) {
        const auto address = call.Argument(0);
        const auto size = call.Argument(1);
        if (address != 0 && !allocations_.contains(address)) {
            SetErrno(ErrorInvalidArgument);
            return call.Return(0);
        }
        if (address != 0 && size == 0) {
            if (!Free(address)) {
                SetErrno(ErrorNoMemory);
            }
            return call.Return(0);
        }
        return memoryResult(call, Reallocate(address, size));
    });
    add("free", [this](GuestCallContext& call) {
        if (!Free(call.Argument(0))) {
            SetErrno(ErrorInvalidArgument);
        }
        return call.Return(0);
    });
    add("_msize", [this](GuestCallContext& call) {
        const auto block = allocations_.find(call.Argument(0));
        if (block == allocations_.end()) {
            SetErrno(ErrorInvalidArgument);
            return call.Return(UINT64_MAX);
        }
        return call.Return(block->second.size);
    });
    add("_errno", [this](GuestCallContext& call) {
        return call.Return(ErrnoAddress());
    });
    add("_set_errno", [this](GuestCallContext& call) {
        return call.Return(SetErrno(static_cast<int32_t>(call.Argument(0))) ? 0 : ErrorNoMemory);
    });
    add("_get_errno", [this](GuestCallContext& call) {
        const auto address = ErrnoAddress();
        if (address == 0) {
            return call.Return(ErrorNoMemory);
        }
        int32_t error = 0;
        if (!call.memory.Read(address, std::as_writable_bytes(std::span(&error, 1))) ||
            !call.WriteArgument(0, &error, sizeof(error))) {
            return call.Return(ErrorInvalidArgument);
        }
        return call.Return(0);
    });
    add("strcpy_s", [this](GuestCallContext& call) { return CopyString(call); });
}

bool GuestHeap::Grow(uint64_t minimumSize) {
    const uint64_t size = AlignUp(std::max(ArenaSize, minimumSize), GuestMemory::PAGE_SIZE);
    auto& memory = emulator_.GetMemory();
    const auto base = memory.Allocate(size, GuestMemory::ALLOCATION_GRANULARITY, HeapStart, HeapEnd);
    if (!base) {
        return false;
    }

    if (!memory.Commit(*base, size, MemoryPermission::Read | MemoryPermission::Write)) {
        memory.Release(*base);
        return false;
    }

    try {
        arenas_.push_back(*base);
        try {
            AddFreeBlock(*base, size);
        } catch (...) {
            arenas_.pop_back();
            throw;
        }
    } catch (const std::bad_alloc&) {
        memory.Release(*base);
        return false;
    }
    return true;
}

uint64_t GuestHeap::Allocate(uint64_t size, bool zero) {
    if (size > HeapEnd - HeapStart) {
        return 0;
    }
    const auto aligned = AlignUp(std::max<uint64_t>(1, size), Alignment);
    const auto fits = [&](const auto& block) { return block.second >= aligned; };
    auto block = std::ranges::find_if(free_, fits);
    if (block == free_.end()) {
        if (!Grow(aligned)) {
            return 0;
        }
        block = std::ranges::find_if(free_, fits);
    }

    const auto address = block->first;
    if (zero) {
        constexpr std::array<std::byte, GuestMemory::PAGE_SIZE> padding{};
        for (uint64_t offset = 0; offset < size; offset += padding.size()) {
            const auto count = std::min<uint64_t>(padding.size(), size - offset);
            if (!emulator_.GetMemory().Write(address + offset, std::span(padding).first(count))) {
                return 0;
            }
        }
    }

    try {
        allocations_.emplace(address, Allocation{size, aligned});
    } catch (const std::bad_alloc&) {
        return 0;
    }

    if (block->second == aligned) {
        free_.erase(block);
    } else {
        auto remainder = free_.extract(block);
        remainder.key() += aligned;
        remainder.mapped() -= aligned;
        free_.insert(std::move(remainder));
    }
    return address;
}

void GuestHeap::AddFreeBlock(uint64_t address, uint64_t size) {
    auto next = free_.lower_bound(address);
    if (next != free_.begin()) {
        auto previous = std::prev(next);
        if (previous->first + previous->second == address) {
            previous->second += size;
            if (next != free_.end() && address + size == next->first) {
                previous->second += next->second;
                free_.erase(next);
            }
            return;
        }
    }

    if (next != free_.end() && address + size == next->first) {
        auto merged = free_.extract(next);
        merged.key() = address;
        merged.mapped() += size;
        free_.insert(std::move(merged));
    } else {
        free_.emplace_hint(next, address, size);
    }
}

bool GuestHeap::Free(uint64_t address) {
    if (address == 0) {
        return true;
    }
    const auto block = allocations_.find(address);
    if (block == allocations_.end()) {
        return false;
    }

    try {
        AddFreeBlock(address, block->second.alignedSize);
    } catch (const std::bad_alloc&) {
        return false;
    }
    allocations_.erase(block);
    return true;
}

uint64_t GuestHeap::Reallocate(uint64_t address, uint64_t size) {
    if (address == 0) {
        return Allocate(size);
    }
    const auto block = allocations_.find(address);
    const auto old = block->second;
    if (size <= old.alignedSize) {
        block->second.size = size;
        return address;
    }

    const auto replacement = Allocate(size);
    if (replacement == 0) {
        return 0;
    }
    if (!CopyMemory(emulator_.GetMemory(), address, replacement, old.size) || !Free(address)) {
        Free(replacement);
        return 0;
    }
    return replacement;
}

uint64_t GuestHeap::ErrnoAddress() {
    const auto id = threads_.CurrentThread();
    if (const auto slot = errnoAddresses_.find(id); slot != errnoAddresses_.end()) {
        return slot->second;
    }

    const auto address = Allocate(sizeof(int32_t), true);
    if (address == 0) {
        return 0;
    }
    try {
        errnoAddresses_.emplace(id, address);
    } catch (const std::bad_alloc&) {
        Free(address);
        return 0;
    }
    return address;
}

bool GuestHeap::SetErrno(int32_t error) {
    const auto address = ErrnoAddress();
    return address != 0 && emulator_.GetMemory().Write(address, std::as_bytes(std::span(&error, 1)));
}

bool GuestHeap::CopyString(GuestCallContext& call) {
    const auto destination = call.Argument(0);
    const auto capacity = call.Argument(1);
    const auto source = call.Argument(2);
    const auto fail = [&](int32_t error) {
        constexpr std::byte nul{};
        if (destination != 0 && capacity != 0) {
            call.memory.Write(destination, std::span(&nul, 1));
        }
        SetErrno(error);
        return call.Return(error);
    };

    if (destination == 0 || capacity == 0 || source == 0) {
        return fail(ErrorInvalidArgument);
    }

    std::vector<std::byte> output;
    for (uint64_t i = 0; i < capacity; ++i) {
        std::byte character{};
        if (source > UINT64_MAX - i || !call.memory.Read(source + i, std::span(&character, 1))) {
            return fail(ErrorInvalidArgument);
        }

        output.push_back(character);
        if (character == std::byte{}) {
            return call.memory.Write(destination, output) ? call.Return(0) : fail(ErrorInvalidArgument);
        }
    }
    return fail(ErrorRange);
}

void GuestHeap::Reset() {
    for (const uint64_t base : arenas_) {
        emulator_.GetMemory().Release(base);
    }
    arenas_.clear();
    allocations_.clear();
    errnoAddresses_.clear();
    free_.clear();
}

} // namespace xse::runtime
