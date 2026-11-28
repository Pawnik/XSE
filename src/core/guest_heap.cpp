#include "xse/guest_heap.hpp"

#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <new>
#include <span>
#include <utility>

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
constexpr uint32_t InvalidCrtParameter = 0xC0000417;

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

    add("_set_new_handler", [this](GuestCallContext& call) {
        return call.Return(std::exchange(newHandler_, call.Argument(0)));
    });
    add("_query_new_handler", [this](GuestCallContext& call) {
        return call.Return(newHandler_);
    });
    add("_callnewh", [this](GuestCallContext& call) {
        if (newHandler_ == 0) {
            return call.Return(0);
        }
        return emulator_.InvokeGuest(call, newHandler_, {call.Argument(0), 0, 0, 0},
            [](GuestCallContext& resume, uint64_t result) {
                return resume.Return(static_cast<uint32_t>(result) != 0);
            });
    });
    add("_set_invalid_parameter_handler", [this](GuestCallContext& call) {
        return call.Return(std::exchange(invalidParameterHandler_, call.Argument(0)));
    });
    const auto invalidParameter = [this](GuestCallContext& call, bool terminate, uint32_t returnValue = 0) {
        if (invalidParameterHandler_ == 0) {
            emulator_.RequestProcessExit(InvalidCrtParameter);
            return true;
        }
        constexpr uint64_t reserved = 0;
        return emulator_.InvokeGuest(call, invalidParameterHandler_, {},
            [this, terminate, returnValue](GuestCallContext& resume, uint64_t) {
                if (terminate) {
                    emulator_.RequestProcessExit(InvalidCrtParameter);
                    return true;
                }
                return resume.Return(returnValue);
            }, std::span(&reserved, 1));
    };
    add("_invalid_parameter_noinfo", [invalidParameter](GuestCallContext& call) {
        return invalidParameter(call, false);
    });
    add("_invalid_parameter_noinfo_noreturn", [invalidParameter](GuestCallContext& call) {
        return invalidParameter(call, true);
    });
    add("_set_new_mode", [this, invalidParameter](GuestCallContext& call) {
        const auto mode = static_cast<uint32_t>(call.Argument(0));
        if (mode > 1) {
            SetErrno(ErrorInvalidArgument);
            return invalidParameter(call, false, UINT32_MAX);
        }
        return call.Return(std::exchange(newMode_, mode));
    });
    add("_query_new_mode", [this](GuestCallContext& call) {
        return call.Return(newMode_);
    });
    add("_initterm", [this](GuestCallContext& call) {
        return RunInitializers(call, call.Argument(0), call.Argument(1), false);
    });
    add("_initterm_e", [this](GuestCallContext& call) {
        return RunInitializers(call, call.Argument(0), call.Argument(1), true);
    });
    const auto registerExit = [this](GuestCallContext& call) {
        if (call.Argument(0) == 0) {
            return call.Return(UINT32_MAX);
        }
        try {
            processExitCallbacks_.push_back(call.Argument(0));
        } catch (const std::bad_alloc&) {
            return call.Return(UINT32_MAX);
        }
        return call.Return(0);
    };
    add("_crt_atexit", registerExit);
    add("atexit", registerExit);
    add("_register_thread_local_exe_atexit_callback", [this](GuestCallContext& call) {
        tlsExitCallback_ = call.Argument(0);
        return call.Return(0);
    });
    add("_cexit", [this](GuestCallContext& call) {
        return RunProcessExitCallbacks(call, std::nullopt);
    });
    add("exit", [this](GuestCallContext& call) {
        return RunProcessExitCallbacks(call, static_cast<uint32_t>(call.Argument(0)));
    });
    add("_initialize_onexit_table", [this](GuestCallContext& call) {
        constexpr std::array<uint64_t, 3> empty{};
        const auto address = call.Argument(0);
        if (address == 0 || !call.WriteArgument(0, empty.data(), sizeof(empty))) {
            return call.Return(UINT32_MAX);
        }
        try {
            exitTables_.try_emplace(address);
        } catch (const std::bad_alloc&) {
            return call.Return(UINT32_MAX);
        }
        return call.Return(0);
    });
    add("_register_onexit_function", [this](GuestCallContext& call) {
        const auto table = exitTables_.find(call.Argument(0));
        if (table == exitTables_.end() || call.Argument(1) == 0) {
            return call.Return(UINT32_MAX);
        }
        try {
            table->second.push_back(call.Argument(1));
        } catch (const std::bad_alloc&) {
            return call.Return(UINT32_MAX);
        }
        return call.Return(0);
    });
    add("_execute_onexit_table", [this](GuestCallContext& call) {
        const auto table = exitTables_.find(call.Argument(0));
        if (table == exitTables_.end()) {
            return call.Return(UINT32_MAX);
        }
        auto callbacks = std::make_shared<std::vector<uint64_t>>(std::move(table->second));
        exitTables_.erase(table);
        return RunExitTable(call, callbacks, callbacks->size());
    });

    add("malloc", [this](GuestCallContext& call) {
        return AllocateForMalloc(call, call.Argument(0));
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

bool GuestHeap::RunInitializers(GuestCallContext& call, uint64_t first, uint64_t last, bool checkResult) {
    if (first > last || ((first | last) & 7) != 0) {
        return false;
    }

    while (first < last) {
        uint64_t initializer = 0;
        if (!call.memory.Read(first, std::as_writable_bytes(std::span(&initializer, 1)))) {
            return false;
        }
        first += sizeof(initializer);
        if (initializer != 0) {
            return emulator_.InvokeGuest(call, initializer, {},
                [this, first, last, checkResult](GuestCallContext& resume, uint64_t result) {
                    const auto status = static_cast<uint32_t>(result);
                    if (checkResult && status != 0) {
                        return resume.Return(status);
                    }
                    return RunInitializers(resume, first, last, checkResult);
                });
        }
    }
    return call.Return(0);
}

bool GuestHeap::RunExitTable(GuestCallContext& call,
                            const std::shared_ptr<std::vector<uint64_t>>& callbacks, size_t count) {
    if (count == 0) {
        return call.Return(0);
    }
    return emulator_.InvokeGuest(call, (*callbacks)[count - 1], {},
        [this, callbacks, count](GuestCallContext& resume, uint64_t) {
            return RunExitTable(resume, callbacks, count - 1);
        });
}

bool GuestHeap::RunProcessExitCallbacks(GuestCallContext& call, std::optional<uint32_t> exitCode) {
    if (const auto target = std::exchange(tlsExitCallback_, 0)) {
        return emulator_.InvokeGuest(call, target, {0, 0, 0, 0}, // DLL_PROCESS_DETACH
            [this, exitCode](GuestCallContext& resume, uint64_t) {
                return RunProcessExitCallbacks(resume, exitCode);
            });
    }
    if (!processExitCallbacks_.empty()) {
        const auto target = processExitCallbacks_.back();
        processExitCallbacks_.pop_back();
        return emulator_.InvokeGuest(call, target, {},
            [this, exitCode](GuestCallContext& resume, uint64_t) {
                return RunProcessExitCallbacks(resume, exitCode);
            });
    }
    if (exitCode) {
        emulator_.RequestProcessExit(*exitCode);
        return true;
    }
    return call.Return(0);
}

bool GuestHeap::AllocateForMalloc(GuestCallContext& call, uint64_t size) {
    const auto address = Allocate(size);
    if (address != 0) {
        return call.Return(address);
    }
    if (newMode_ == 0 || newHandler_ == 0) {
        SetErrno(ErrorNoMemory);
        return call.Return(0);
    }
    return emulator_.InvokeGuest(call, newHandler_, {size, 0, 0, 0},
        [this, size](GuestCallContext& resume, uint64_t result) {
            if (static_cast<uint32_t>(result) != 0) {
                return AllocateForMalloc(resume, size);
            }
            SetErrno(ErrorNoMemory);
            return resume.Return(0);
        });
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
    newHandler_ = 0;
    invalidParameterHandler_ = 0;
    newMode_ = 0;
    tlsExitCallback_ = 0;
    processExitCallbacks_.clear();
    exitTables_.clear();
    for (const uint64_t base : arenas_) {
        emulator_.GetMemory().Release(base);
    }
    arenas_.clear();
    allocations_.clear();
    errnoAddresses_.clear();
    free_.clear();
}

} // namespace xse::runtime
