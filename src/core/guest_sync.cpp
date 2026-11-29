#include "xse/guest_threads.hpp"

#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#include <algorithm>
#include <filesystem>
#include <new>
#include <span>

namespace xse::kernel {
namespace {

constexpr uint32_t ErrorNotEnoughMemory = 8;
constexpr uint32_t ErrorInvalidParameter = 87;
constexpr uint32_t ErrorAccessDenied = 5;
constexpr uint32_t ErrorInvalidHandle = 6;
constexpr uint32_t ErrorNotSupported = 50;
constexpr uint32_t ErrorAlreadyExists = 183;
constexpr uint32_t ErrorNoAccess = 998;
constexpr uint32_t EventModifyState = 2;
constexpr uint32_t NoDebugInfo = 0x01000000;

struct EventSecurityAttributes {
    uint32_t length;
    uint32_t padding;
    uint64_t descriptor;
    uint32_t inheritHandle;
    uint32_t tailPadding;
};

struct CriticalSectionLayout {
    uint64_t debugInfo = 0;
    int32_t lockCount = -1;
    int32_t recursionCount = 0;
    uint64_t owner = 0;
    uint64_t semaphore = 0;
    uint64_t spinCount = 0;
};
static_assert(sizeof(CriticalSectionLayout) == 40);

} // namespace

void GuestThreadRuntime::RegisterSynchronizationImports() {
    auto& modules = emulator_.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-synch-l1-1-0", "kernelbase.dll");
    modules.RegisterSystemImport("ucrtbase.dll", "_lock_locales", [this](GuestCallContext& call) {
        if (!localeLock_) {
            localeLock_ = std::make_shared<MutantObject>();
        }
        return Wait(call, localeLock_, UINT32_MAX, [](NTSTATUS) { return 0; });
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_unlock_locales", [this](GuestCallContext& call) {
        return localeLock_ && localeLock_->Release(threads_.CurrentThread()) && call.Return(0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_configthreadlocale", [this](GuestCallContext& call) {
        const auto option = static_cast<uint32_t>(call.Argument(0));
        if (option > 2) {
            emulator_.SetCrtErrno(22);
            return call.Return(UINT32_MAX);
        }
        auto& execution = executions_.at(threads_.CurrentThread());
        const uint32_t previous = execution.perThreadLocale ? 1 : 2;
        if (option != 0) {
            execution.perThreadLocale = option == 1;
        }
        return call.Return(previous);
    });
    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(library, "InitializeSRWLock", [this](GuestCallContext& call) {
            const uint64_t address = call.Argument(0);
            if (address == 0 ||
                !call.memory.IsMapped(address, sizeof(uint64_t), memory::MemoryPermission::Write)) {
                return Fail(call, ErrorNoAccess);
            }
            srwLocks_.erase(address);
            const uint64_t empty = 0;
            if (!emulator_.GetMemory().Write(address, std::as_bytes(std::span(&empty, 1)))) {
                return Fail(call, ErrorNoAccess);
            }
            return call.Return(0);
        });
        modules.RegisterSystemImport(library, "AcquireSRWLockExclusive", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, true, false);
        });
        modules.RegisterSystemImport(library, "AcquireSRWLockShared", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, false, false);
        });
        modules.RegisterSystemImport(library, "TryAcquireSRWLockExclusive", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, true, true);
        });
        modules.RegisterSystemImport(library, "TryAcquireSRWLockShared", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, false, true);
        });
        modules.RegisterSystemImport(library, "ReleaseSRWLockExclusive", [this](GuestCallContext& call) {
            return ReleaseSRWLock(call, true);
        });
        modules.RegisterSystemImport(library, "ReleaseSRWLockShared", [this](GuestCallContext& call) {
            return ReleaseSRWLock(call, false);
        });
        modules.RegisterSystemImport(library, "CreateEventW", [this](GuestCallContext& call) {
            return CreateEvent(call, true);
        });
        modules.RegisterSystemImport(library, "CreateEventA", [this](GuestCallContext& call) {
            return CreateEvent(call, false);
        });
        modules.RegisterSystemImport(library, "CreateMutexA", [this](GuestCallContext& call) {
            return CreateMutex(call, false);
        });
        modules.RegisterSystemImport(library, "CreateMutexW", [this](GuestCallContext& call) {
            return CreateMutex(call, true);
        });
        modules.RegisterSystemImport(library, "OpenMutexA", [this](GuestCallContext& call) {
            return OpenMutex(call, false);
        });
        modules.RegisterSystemImport(library, "OpenMutexW", [this](GuestCallContext& call) {
            return OpenMutex(call, true);
        });
        modules.RegisterSystemImport(library, "ReleaseMutex", [this](GuestCallContext& call) {
            return ReleaseMutex(call);
        });
        modules.RegisterSystemImport(library, "CreateSemaphoreExW", [this](GuestCallContext& call) {
            return CreateSemaphore(call, true);
        });
        modules.RegisterSystemImport(library, "CreateSemaphoreW", [this](GuestCallContext& call) {
            return CreateSemaphore(call, false);
        });
        modules.RegisterSystemImport(library, "ReleaseSemaphore", [this](GuestCallContext& call) {
            const GuestHandle handle = call.Argument(0);
            const int32_t count = static_cast<int32_t>(call.Argument(1));
            const uint64_t previousAddress = call.Argument(2);

            if (count <= 0) {
                return Fail(call, ErrorInvalidParameter);
            }

            uint32_t access = 0;
            auto semaphore = std::dynamic_pointer_cast<SemaphoreObject>(
                objects_.Reference(handle, &access));

            if (!semaphore) {
                return Fail(call, ErrorInvalidHandle);
            }
            if ((access & 2u) == 0) {
                return Fail(call, ErrorAccessDenied);
            }

            int32_t previousCount = 0;
            if (!semaphore->Release(count, &previousCount)) {
                return Fail(call, 298);
            }

            if (previousAddress != 0 &&
                !call.WriteArgument(2, &previousCount, sizeof(previousCount))) {
                return Fail(call, ErrorNoAccess);
            }

            return call.Return(1);
        });        modules.RegisterSystemImport(library, "SetEvent", [this](GuestCallContext& call) {
            return ChangeEventState(call, true);
        });
        modules.RegisterSystemImport(library, "ResetEvent", [this](GuestCallContext& call) {
            return ChangeEventState(call, false);
        });
        modules.RegisterSystemImport(library, "InitializeCriticalSectionEx", [this](GuestCallContext& call) {
            return InitializeCriticalSection(call, static_cast<uint32_t>(call.Argument(1)),
                                             static_cast<uint32_t>(call.Argument(2)));
        });
        modules.RegisterSystemImport(library, "InitializeCriticalSectionAndSpinCount",
            [this](GuestCallContext& call) {
                return InitializeCriticalSection(call, static_cast<uint32_t>(call.Argument(1)), 0);
            });
        modules.RegisterSystemImport(library, "InitializeCriticalSection", [this](GuestCallContext& call) {
            return InitializeCriticalSection(call, 0, 0);
        });
        modules.RegisterSystemImport(library, "EnterCriticalSection", [this](GuestCallContext& call) {
            return EnterCriticalSection(call, false);
        });
        modules.RegisterSystemImport(library, "TryEnterCriticalSection", [this](GuestCallContext& call) {
            return EnterCriticalSection(call, true);
        });
        modules.RegisterSystemImport(library, "LeaveCriticalSection", [this](GuestCallContext& call) {
            return LeaveCriticalSection(call);
        });
        modules.RegisterSystemImport(library, "DeleteCriticalSection", [this](GuestCallContext& call) {
            const auto section = criticalSections_.find(call.Argument(0));
            if (section == criticalSections_.end() || section->second.lock->Owner() != 0) {
                return false;
            }
            criticalSections_.erase(section);
            return call.Return(0);
        });
    }
}

bool GuestThreadRuntime::CreateEvent(GuestCallContext& call, bool wide) {
    if (call.Argument(0) != 0) {
        EventSecurityAttributes attributes{};
        if (!call.ReadArgument(0, &attributes, sizeof(attributes))) {
            return Fail(call, ErrorNoAccess);
        }
        if (attributes.length != sizeof(attributes)) {
            return Fail(call, ErrorInvalidParameter);
        }
        if (attributes.descriptor != 0 || attributes.inheritHandle != 0) {
            return Fail(call, ErrorNotSupported);
        }
    }

    try {
        std::string name;
        const auto address = call.Argument(3);

        if (address != 0) {
            if (wide) {
                std::wstring guestName;
                if (!call.ReadString(address, guestName, 261)) {
                    return Fail(call, ErrorInvalidParameter);
                }

                const auto utf8 = std::filesystem::path(guestName).u8string();
                name.assign(utf8.begin(), utf8.end());
            } else {
                if (!call.ReadString(address, name, 261)) {
                    return Fail(call, ErrorInvalidParameter);
                }
            }
        }

        if (const auto existing = objects_.FindNamed(name)) {
            auto event = objects_.ReferenceAs<EventObject>(existing);
            if (!event) {
                return Fail(call, ErrorInvalidHandle);
            }

            const auto handle = objects_.Insert(std::move(event));
            if (handle == 0) {
                return Fail(call, ErrorNotEnoughMemory);
            }

            threads_.SetCurrentLastError(ErrorAlreadyExists);
            return call.Return(handle);
        }

        const auto handle = services_.CreateEvent(
            static_cast<uint32_t>(call.Argument(1)) != 0,
            static_cast<uint32_t>(call.Argument(2)) != 0,
            std::move(name));

        return handle != 0
            ? call.Return(handle)
            : Fail(call, ErrorNotEnoughMemory);
    } catch (const std::filesystem::filesystem_error&) {
        return Fail(call, ErrorInvalidParameter);
    } catch (const std::bad_alloc&) {
        return Fail(call, ErrorNotEnoughMemory);
    }
}
bool GuestThreadRuntime::CreateMutex(GuestCallContext& call, bool wide) {
    constexpr uint32_t MutexAllAccess = 0x001F0001;

    const uint64_t attributesAddress = call.Argument(0);
    const bool initialOwner = static_cast<uint32_t>(call.Argument(1)) != 0;
    const uint64_t nameAddress = call.Argument(2);

    if (attributesAddress != 0) {
        EventSecurityAttributes attributes{};
        if (!call.ReadArgument(0, &attributes, sizeof(attributes))) {
            return Fail(call, ErrorNoAccess);
        }
        if (attributes.length != sizeof(attributes)) {
            return Fail(call, ErrorInvalidParameter);
        }
        if (attributes.descriptor != 0 || attributes.inheritHandle != 0) {
            return Fail(call, ErrorNotSupported);
        }
    }

    try {
        std::string name;

        if (nameAddress != 0) {
            if (wide) {
                std::wstring guestName;
                if (!call.ReadString(nameAddress, guestName, 261)) {
                    return Fail(call, ErrorInvalidParameter);
                }

                const auto utf8 = std::filesystem::path(guestName).u8string();
                name.assign(utf8.begin(), utf8.end());
            } else {
                if (!call.ReadString(nameAddress, name, 261)) {
                    return Fail(call, ErrorInvalidParameter);
                }
            }
        }

        if (!name.empty()) {
            const GuestHandle existingHandle = objects_.FindNamed(name);

            if (existingHandle != 0) {
                auto existing = objects_.ReferenceAs<MutantObject>(existingHandle);
                if (!existing) {
                    return Fail(call, ErrorInvalidHandle);
                }

                const GuestHandle handle = objects_.Insert(
                    std::move(existing), MutexAllAccess);

                if (handle == 0) {
                    return Fail(call, ErrorNotEnoughMemory);
                }

                threads_.SetCurrentLastError(ErrorAlreadyExists);
                return call.Return(handle);
            }
        }

        const GuestHandle handle = services_.CreateMutant(std::move(name));
        if (handle == 0) {
            return Fail(call, ErrorNotEnoughMemory);
        }

        if (initialOwner) {
            auto mutant = objects_.ReferenceAs<MutantObject>(handle);
            if (!mutant || mutant->Acquire(threads_.CurrentThread(), 0) !=
                               WaitResult::Signaled) {
                objects_.Close(handle);
                return Fail(call, ErrorInvalidHandle);
            }
        }

        return call.Return(handle);
    } catch (const std::filesystem::filesystem_error&) {
        return Fail(call, ErrorInvalidParameter);
    } catch (const std::bad_alloc&) {
        return Fail(call, ErrorNotEnoughMemory);
    }
}

bool GuestThreadRuntime::OpenMutex(GuestCallContext& call, bool wide) {
    constexpr uint32_t MutexAllAccess = 0x001F0001;
    constexpr uint32_t MaximumAllowed = 0x02000000;

    const uint32_t desiredAccess = static_cast<uint32_t>(call.Argument(0));
    const uint32_t inheritHandle = static_cast<uint32_t>(call.Argument(1));
    const uint64_t nameAddress = call.Argument(2);

    if (inheritHandle != 0) {
        return Fail(call, ErrorNotSupported);
    }
    if (nameAddress == 0) {
        return Fail(call, ErrorInvalidParameter);
    }

    uint32_t access = desiredAccess;
    if ((access & MaximumAllowed) != 0) {
        access = MutexAllAccess;
    }

    if ((access & ~MutexAllAccess) != 0) {
        return Fail(call, ErrorAccessDenied);
    }

    try {
        std::string name;

        if (wide) {
            std::wstring guestName;
            if (!call.ReadString(nameAddress, guestName, 261) || guestName.empty()) {
                return Fail(call, ErrorInvalidParameter);
            }

            const auto utf8 = std::filesystem::path(guestName).u8string();
            name.assign(utf8.begin(), utf8.end());
        } else {
            if (!call.ReadString(nameAddress, name, 261) || name.empty()) {
                return Fail(call, ErrorInvalidParameter);
            }
        }

        const GuestHandle existingHandle = objects_.FindNamed(name);
        if (existingHandle == 0) {
            return Fail(call, 2);
        }

        auto mutant = objects_.ReferenceAs<MutantObject>(existingHandle);
        if (!mutant) {
            return Fail(call, ErrorInvalidHandle);
        }

        const GuestHandle handle = objects_.Insert(std::move(mutant), access);
        if (handle == 0) {
            return Fail(call, ErrorNotEnoughMemory);
        }

        return call.Return(handle);
    } catch (const std::filesystem::filesystem_error&) {
        return Fail(call, ErrorInvalidParameter);
    } catch (const std::bad_alloc&) {
        return Fail(call, ErrorNotEnoughMemory);
    }
}

bool GuestThreadRuntime::ReleaseMutex(GuestCallContext& call) {
    constexpr uint32_t MutexModifyState = 0x00000001;

    uint32_t access = 0;
    const GuestHandle handle = call.Argument(0);

    auto mutant = std::dynamic_pointer_cast<MutantObject>(
        objects_.Reference(handle, &access));

    if (!mutant) {
        return Fail(call, ErrorInvalidHandle);
    }

    if ((access & MutexModifyState) == 0) {
        return Fail(call, ErrorAccessDenied);
    }

    if (!mutant->Release(threads_.CurrentThread())) {
        return Fail(call, 288);
    }

    return call.Return(1);
}
bool GuestThreadRuntime::CreateSemaphore(
    GuestCallContext& call,
    bool extended
) {
    const uint64_t attributesAddress = call.Argument(0);
    const int32_t initialCount = static_cast<int32_t>(
        call.Argument(1));
    const int32_t maximumCount = static_cast<int32_t>(
        call.Argument(2));
    const uint64_t nameAddress = call.Argument(3);
    const uint32_t flags = extended
        ? static_cast<uint32_t>(call.Argument(4)) : 0;
    const uint32_t desiredAccess = extended
        ? static_cast<uint32_t>(call.Argument(5)) : 0x001F0003;

    if (flags != 0 || initialCount < 0 ||
        maximumCount <= 0 || initialCount > maximumCount) {
        return Fail(call, ErrorInvalidParameter);
    }

    if (attributesAddress != 0) {
        EventSecurityAttributes attributes{};
        if (!call.ReadArgument(0, &attributes, sizeof(attributes))) {
            return Fail(call, ErrorNoAccess);
        }
        if (attributes.length != sizeof(attributes)) {
            return Fail(call, ErrorInvalidParameter);
        }
        if (attributes.descriptor != 0 || attributes.inheritHandle != 0) {
            return Fail(call, ErrorNotSupported);
        }
    }

    try {
        std::string name;

        if (nameAddress != 0) {
            std::wstring wide;
            if (!call.ReadString(nameAddress, wide, 261)) {
                return Fail(call, ErrorInvalidParameter);
            }
            const auto utf8 = std::filesystem::path(wide).u8string();
            name.assign(utf8.begin(), utf8.end());
        }

        if (!name.empty()) {
            const GuestHandle existingHandle = objects_.FindNamed(name);

            if (existingHandle != 0) {
                auto existing = objects_.ReferenceAs<SemaphoreObject>(
                    existingHandle);

                if (!existing) {
                    return Fail(call, ErrorInvalidHandle);
                }

                const GuestHandle handle = objects_.Insert(
                    std::move(existing), desiredAccess);

                if (handle == 0) {
                    return Fail(call, ErrorNotEnoughMemory);
                }

                threads_.SetCurrentLastError(ErrorAlreadyExists);
                return call.Return(handle);
            }
        }

        auto semaphore = std::make_shared<SemaphoreObject>(
            initialCount, maximumCount, std::move(name));

        const GuestHandle handle = objects_.Insert(
            std::move(semaphore), desiredAccess);

        if (handle == 0) {
            return Fail(call, ErrorNotEnoughMemory);
        }

        return call.Return(handle);
    } catch (const std::filesystem::filesystem_error&) {
        return Fail(call, ErrorInvalidParameter);
    } catch (const std::bad_alloc&) {
        return Fail(call, ErrorNotEnoughMemory);
    }
}
bool GuestThreadRuntime::UpdateSRWLock(uint64_t address, const SRWLockState& state) {
    const uint64_t value = state.writer != 0
        ? 1
        : static_cast<uint64_t>(state.readers) << 1;
    return emulator_.GetMemory().Write(address, std::as_bytes(std::span(&value, 1)));
}

bool GuestThreadRuntime::AcquireSRWLock(
    GuestCallContext& call, bool exclusive, bool tryOnly
) {
    const uint64_t address = call.Argument(0);
    if (address == 0 ||
        !call.memory.IsMapped(address, sizeof(uint64_t), memory::MemoryPermission::Write)) {
        return Fail(call, ErrorNoAccess);
    }

    auto& state = srwLocks_[address];
    const ThreadId current = threads_.CurrentThread();

    const auto acquire = [exclusive, current](SRWLockState& lock) {
        if (exclusive) {
            if (lock.writer != 0 || lock.readers != 0)
                return false;
            lock.writer = current;
            return true;
        }

        if (lock.writer != 0 || lock.readers == UINT32_MAX)
            return false;
        ++lock.readers;
        return true;
    };

    if (acquire(state)) {
        if (!UpdateSRWLock(address, state))
            return Fail(call, ErrorNoAccess);
        return call.Return(0);
    }

    if (tryOnly)
        return call.Return(0);

    auto execution = executions_.find(current);
    if (execution == executions_.end() || !call.Return(0) || !threads_.BeginWait(current))
        return false;

    execution->second.wait = WaitRequest{
        nullptr,
        std::nullopt,
        [this, address, exclusive, current]() {
            auto it = srwLocks_.find(address);
            if (it == srwLocks_.end())
                return false;

            auto& lock = it->second;
            if (exclusive) {
                if (lock.writer != 0 || lock.readers != 0)
                    return false;
                lock.writer = current;
            } else {
                if (lock.writer != 0 || lock.readers == UINT32_MAX)
                    return false;
                ++lock.readers;
            }

            return UpdateSRWLock(address, lock);
        }
    };
    execution->second.waitCompletion = [](NTSTATUS) -> uint64_t { return 0; };
    interpreter_.RequestYield();
    return true;
}

bool GuestThreadRuntime::ReleaseSRWLock(GuestCallContext& call, bool exclusive) {
    const uint64_t address = call.Argument(0);
    const ThreadId current = threads_.CurrentThread();
    const auto it = srwLocks_.find(address);

    if (it == srwLocks_.end())
        return Fail(call, ErrorInvalidParameter);

    auto& state = it->second;
    if (exclusive) {
        if (state.writer != current)
            return Fail(call, ErrorInvalidParameter);
        state.writer = 0;
    } else {
        if (state.readers == 0)
            return Fail(call, ErrorInvalidParameter);
        --state.readers;
    }

    if (!UpdateSRWLock(address, state))
        return Fail(call, ErrorNoAccess);

    if (state.writer == 0 && state.readers == 0)
        srwLocks_.erase(it);

    return call.Return(0);
}
bool GuestThreadRuntime::ChangeEventState(GuestCallContext& call, bool set) {
    uint32_t access = 0;
    const auto event = std::dynamic_pointer_cast<EventObject>(objects_.Reference(call.Argument(0), &access));
    if (!event) {
        return Fail(call, ErrorInvalidHandle);
    }
    if ((access & EventModifyState) == 0) {
        return Fail(call, ErrorAccessDenied);
    }
    if (set) {
        event->Set();
    } else {
        event->Reset();
    }
    return call.Return(1);
}

bool GuestThreadRuntime::InitializeCriticalSection(
    GuestCallContext& call, uint32_t spinCount, uint32_t flags
) {
    const auto address = call.Argument(0);
    if (address == 0 || (flags & ~NoDebugInfo) != 0 || criticalSections_.contains(address)) {
        return Fail(call, ErrorInvalidParameter);
    }
    try {
        auto section = CriticalSection{std::make_shared<MutantObject>(), spinCount};
        if (!UpdateCriticalSection(address, section)) {
            return Fail(call, ErrorInvalidParameter);
        }
        criticalSections_.emplace(address, std::move(section));
    } catch (const std::bad_alloc&) {
        return Fail(call, ErrorNotEnoughMemory);
    }
    return call.Return(1);
}

bool GuestThreadRuntime::EnterCriticalSection(GuestCallContext& call, bool tryOnly) {
    const auto address = call.Argument(0);
    const auto entry = criticalSections_.find(address);
    if (entry == criticalSections_.end() || !call.memory.IsMapped(address,
            sizeof(CriticalSectionLayout), memory::MemoryPermission::Write)) {
        return false;
    }
    const auto section = entry->second;
    return Wait(call, section.lock, tryOnly ? 0 : UINT32_MAX,
        [this, address, section](NTSTATUS status) -> uint64_t {
            return status == STATUS_SUCCESS && UpdateCriticalSection(address, section) ? 1 : 0;
        });
}

bool GuestThreadRuntime::LeaveCriticalSection(GuestCallContext& call) {
    const auto address = call.Argument(0);
    const auto entry = criticalSections_.find(address);
    return entry != criticalSections_.end() &&
        entry->second.lock->Release(threads_.CurrentThread()) &&
        UpdateCriticalSection(address, entry->second) &&
        call.Return(0);
}

bool GuestThreadRuntime::UpdateCriticalSection(uint64_t address, const CriticalSection& section) {
    CriticalSectionLayout layout;
    const auto count = section.lock->RecursionCount();
    layout.recursionCount = static_cast<int32_t>(count);
    layout.lockCount = static_cast<int32_t>(count - 1);
    layout.owner = section.lock->Owner();
    layout.spinCount = section.spinCount;
    return emulator_.GetMemory().Write(address, std::as_bytes(std::span(&layout, 1)));
}

void GuestThreadRuntime::RegisterFlsImports() {
    auto& modules = emulator_.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-synch-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-fibers-l1-1-0", "kernelbase.dll");
    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(library, "InitializeSRWLock", [this](GuestCallContext& call) {
            const uint64_t address = call.Argument(0);
            if (address == 0 ||
                !call.memory.IsMapped(address, sizeof(uint64_t), memory::MemoryPermission::Write)) {
                return Fail(call, ErrorNoAccess);
            }
            srwLocks_.erase(address);
            const uint64_t empty = 0;
            if (!emulator_.GetMemory().Write(address, std::as_bytes(std::span(&empty, 1)))) {
                return Fail(call, ErrorNoAccess);
            }
            return call.Return(0);
        });
        modules.RegisterSystemImport(library, "AcquireSRWLockExclusive", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, true, false);
        });
        modules.RegisterSystemImport(library, "AcquireSRWLockShared", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, false, false);
        });
        modules.RegisterSystemImport(library, "TryAcquireSRWLockExclusive", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, true, true);
        });
        modules.RegisterSystemImport(library, "TryAcquireSRWLockShared", [this](GuestCallContext& call) {
            return AcquireSRWLock(call, false, true);
        });
        modules.RegisterSystemImport(library, "ReleaseSRWLockExclusive", [this](GuestCallContext& call) {
            return ReleaseSRWLock(call, true);
        });
        modules.RegisterSystemImport(library, "ReleaseSRWLockShared", [this](GuestCallContext& call) {
            return ReleaseSRWLock(call, false);
        });
        modules.RegisterSystemImport(library, "FlsAlloc", [this](GuestCallContext& call) {
            const auto slot = std::ranges::find_if(flsSlots_, [](const auto& entry) { return !entry; });
            if (slot == flsSlots_.end()) {
                return Fail(call, ErrorNotEnoughMemory, UINT32_MAX);
            }
            slot->emplace(FlsSlot{call.Argument(0)});
            return call.Return(static_cast<uint32_t>(slot - flsSlots_.begin()));
        });
        modules.RegisterSystemImport(library, "FlsGetValue", [this](GuestCallContext& call) {
            const auto index = static_cast<uint32_t>(call.Argument(0));
            if (index >= flsSlots_.size() || !flsSlots_[index] || flsSlots_[index]->freeing) {
                return Fail(call, ErrorInvalidParameter);
            }
            const auto& values = executions_.at(threads_.CurrentThread()).flsValues;
            const auto entry = values.find(index);
            threads_.SetCurrentLastError(0);
            return call.Return(entry == values.end() ? 0 : entry->second);
        });
        modules.RegisterSystemImport(library, "FlsSetValue", [this](GuestCallContext& call) {
            const auto index = static_cast<uint32_t>(call.Argument(0));
            if (index >= flsSlots_.size() || !flsSlots_[index] || flsSlots_[index]->freeing) {
                return Fail(call, ErrorInvalidParameter);
            }
            auto& values = executions_.at(threads_.CurrentThread()).flsValues;
            const auto value = call.Argument(1);
            if (value == 0) {
                values.erase(index);
            } else {
                try {
                    values.insert_or_assign(index, value);
                } catch (const std::bad_alloc&) {
                    return Fail(call, ErrorNotEnoughMemory);
                }
            }
            return call.Return(1);
        });
        modules.RegisterSystemImport(library, "FlsFree", [this](GuestCallContext& call) {
            return FreeFls(call);
        });
    }
}

bool GuestThreadRuntime::FreeFls(GuestCallContext& call) {
    const auto index = static_cast<uint32_t>(call.Argument(0));
    if (index >= flsSlots_.size() || !flsSlots_[index] || flsSlots_[index]->freeing) {
        return Fail(call, ErrorInvalidParameter);
    }

    auto callbacks = std::make_shared<FlsCallbacks>();
    const auto target = flsSlots_[index]->callback;
    if (target != 0) {
        for (const auto& [id, execution] : executions_) {
            if (const auto value = execution.flsValues.find(index); value != execution.flsValues.end()) {
                callbacks->emplace_back(target, value->second);
            }
        }
    }
    flsSlots_[index]->freeing = true;
    for (auto& [id, execution] : executions_) {
        execution.flsValues.erase(index);
    }

    if (RunFlsCallbacks(call, std::move(callbacks), 0, [this, index](GuestCallContext& next) {
            flsSlots_[index].reset();
            return next.Return(1);
        })) {
        return true;
    }
    flsSlots_[index].reset();
    return false;
}

bool GuestThreadRuntime::FinishThreadFls(GuestCallContext& call, Execution& execution, uint32_t exitCode) {
    auto callbacks = std::make_shared<FlsCallbacks>();
    for (const auto& [index, value] : execution.flsValues) {
        const auto& slot = flsSlots_[index];
        if (slot && !slot->freeing && slot->callback != 0) {
            callbacks->emplace_back(slot->callback, value);
        }
    }
    execution.flsValues.clear();
    execution.flsCleanedUp = true;
    return RunFlsCallbacks(call, std::move(callbacks), 0, [this, exitCode](GuestCallContext& next) {
        next.cpu.WriteRegister(cpu::GPR::RAX, cpu::RegisterWidth::Qword, exitCode);
        next.cpu.SetRIP(returnTrap_);
        return true;
    });
}

bool GuestThreadRuntime::RunFlsCallbacks(GuestCallContext& call, std::shared_ptr<FlsCallbacks> callbacks,
                                        size_t next, std::function<bool(GuestCallContext&)> finish) {
    if (next == callbacks->size()) {
        return finish(call);
    }
    const auto [target, value] = (*callbacks)[next];
    return InvokeGuest(call, target, {value, 0, 0, 0},
        [this, callbacks = std::move(callbacks), next, finish = std::move(finish)]
        (GuestCallContext& resume, uint64_t) {
            return RunFlsCallbacks(resume, callbacks, next + 1, finish);
        });
}

} // namespace xse::kernel
