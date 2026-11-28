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
        modules.RegisterSystemImport(library, "CreateEventW", [this](GuestCallContext& call) {
            return CreateEvent(call);
        });
        modules.RegisterSystemImport(library, "SetEvent", [this](GuestCallContext& call) {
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

bool GuestThreadRuntime::CreateEvent(GuestCallContext& call) {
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
        if (const auto address = call.Argument(3)) {
            std::wstring wide;
            if (!call.ReadString(address, wide, 261)) {
                return Fail(call, ErrorInvalidParameter);
            }
            const auto utf8 = std::filesystem::path(wide).u8string();
            name.assign(utf8.begin(), utf8.end());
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
        const auto handle = services_.CreateEvent(static_cast<uint32_t>(call.Argument(1)) != 0,
                                                   static_cast<uint32_t>(call.Argument(2)) != 0,
                                                   std::move(name));
        return handle != 0 ? call.Return(handle) : Fail(call, ErrorNotEnoughMemory);
    } catch (const std::filesystem::filesystem_error&) {
        return Fail(call, ErrorInvalidParameter);
    } catch (const std::bad_alloc&) {
        return Fail(call, ErrorNotEnoughMemory);
    }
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
    modules.RegisterApiSet("api-ms-win-core-fibers-l1-1-0", "kernelbase.dll");
    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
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
