#include "xse/kernel_services.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <thread>
#include <vector>

namespace xse::kernel {

namespace {

WaitResultInfo ConvertWaitResult(WaitResult result) {
    switch (result) {
    case WaitResult::Signaled:
        return {STATUS_SUCCESS, 0};

    case WaitResult::Timeout:
        return {STATUS_TIMEOUT, 0};

    case WaitResult::InvalidHandle:
        return {STATUS_INVALID_HANDLE, 0};

    case WaitResult::InvalidObject:
    default:
        return {STATUS_INVALID_PARAMETER, 0};
    }
}

}

KernelServices::KernelServices(
    KernelObjectManager& objects,
    KernelThreadManager& threads
)
    : objects_(objects), threads_(threads) {
}

GuestHandle KernelServices::CreateEvent(
    bool manualReset,
    bool initialState,
    std::string name
) {
    return objects_.CreateEvent(
        manualReset,
        initialState,
        std::move(name)
    );
}

GuestHandle KernelServices::CreateSemaphore(
    int32_t initialCount,
    int32_t maximumCount,
    std::string name
) {
    return objects_.CreateSemaphore(
        initialCount,
        maximumCount,
        std::move(name)
    );
}

GuestHandle KernelServices::CreateMutant(std::string name) {
    return objects_.CreateMutant(std::move(name));
}

NTSTATUS KernelServices::SetEvent(GuestHandle handle) {
    auto event = objects_.ReferenceAs<EventObject>(handle);

    if (!event) {
        return STATUS_INVALID_HANDLE;
    }

    event->Set();
    return STATUS_SUCCESS;
}

NTSTATUS KernelServices::ResetEvent(GuestHandle handle) {
    auto event = objects_.ReferenceAs<EventObject>(handle);

    if (!event) {
        return STATUS_INVALID_HANDLE;
    }

    event->Reset();
    return STATUS_SUCCESS;
}

NTSTATUS KernelServices::PulseEvent(GuestHandle handle) {
    auto event = objects_.ReferenceAs<EventObject>(handle);

    if (!event) {
        return STATUS_INVALID_HANDLE;
    }

    event->Pulse();
    return STATUS_SUCCESS;
}

NTSTATUS KernelServices::ReleaseSemaphore(
    GuestHandle handle,
    int32_t releaseCount,
    int32_t* previousCount
) {
    auto semaphore = objects_.ReferenceAs<SemaphoreObject>(handle);

    if (!semaphore) {
        return STATUS_INVALID_HANDLE;
    }

    return semaphore->Release(releaseCount, previousCount)
        ? STATUS_SUCCESS
        : STATUS_INVALID_PARAMETER;
}

NTSTATUS KernelServices::ReleaseMutant(
    GuestHandle handle,
    ThreadId threadId
) {
    auto mutant = objects_.ReferenceAs<MutantObject>(handle);

    if (!mutant) {
        return STATUS_INVALID_HANDLE;
    }

    return mutant->Release(threadId)
        ? STATUS_SUCCESS
        : STATUS_ACCESS_DENIED;
}

WaitResultInfo KernelServices::WaitForObject(
    const std::shared_ptr<KernelObject>& object,
    uint64_t timeoutMilliseconds,
    ThreadId threadId
) {
    if (!object) {
        return {STATUS_INVALID_HANDLE, 0};
    }

    switch (object->Type()) {
    case ObjectType::Event: {
        auto event = std::static_pointer_cast<EventObject>(object);
        return ConvertWaitResult(event->Wait(timeoutMilliseconds));
    }

    case ObjectType::Semaphore: {
        auto semaphore =
            std::static_pointer_cast<SemaphoreObject>(object);

        return ConvertWaitResult(
            semaphore->Wait(timeoutMilliseconds)
        );
    }

    case ObjectType::Mutant: {
        if (threadId == 0) {
            return {STATUS_INVALID_PARAMETER, 0};
        }

        auto mutant = std::static_pointer_cast<MutantObject>(object);

        return ConvertWaitResult(
            mutant->Acquire(threadId, timeoutMilliseconds)
        );
    }
    case ObjectType::Thread:
        return ConvertWaitResult(
            std::static_pointer_cast<ThreadObject>(object)->Wait(timeoutMilliseconds)
        );
    case ObjectType::RegistryKey:
        return {STATUS_INVALID_HANDLE, 0};
    }

    return {STATUS_INVALID_PARAMETER, 0};
}

WaitResultInfo KernelServices::WaitForSingleObject(
    GuestHandle handle,
    uint64_t timeoutMilliseconds,
    ThreadId threadId
) {
    return WaitForObject(objects_.Reference(handle), timeoutMilliseconds, threadId);
}

WaitResultInfo KernelServices::WaitForMultipleObjects(
    const GuestHandle* handles,
    uint32_t count,
    WaitMode mode,
    uint64_t timeoutMilliseconds,
    ThreadId threadId
) {
    if (!handles || count == 0 || count > 64) {
        return {STATUS_INVALID_PARAMETER, 0};
    }

    std::vector<std::shared_ptr<KernelObject>> objects;
    objects.reserve(count);

    for (uint32_t i = 0; i < count; ++i) {
        auto object = objects_.Reference(handles[i]);

        if (!object || object->Type() == ObjectType::RegistryKey) {
            return {STATUS_INVALID_HANDLE, i};
        }

        objects.push_back(std::move(object));
    }

    const auto start = std::chrono::steady_clock::now();

    for (;;) {
        uint32_t signaledCount = 0;
        uint32_t firstSignaled = 0;

        for (uint32_t i = 0; i < count; ++i) {
            bool signaled = false;

            switch (objects[i]->Type()) {
            case ObjectType::Event: {
                auto event =
                    std::static_pointer_cast<EventObject>(objects[i]);

                signaled = event->IsSignaled();
                break;
            }

            case ObjectType::Semaphore: {
                auto semaphore =
                    std::static_pointer_cast<SemaphoreObject>(objects[i]);

                signaled = semaphore->Count() > 0;
                break;
            }

            case ObjectType::Mutant: {
                auto mutant =
                    std::static_pointer_cast<MutantObject>(objects[i]);

                signaled =
                    mutant->Owner() == 0 ||
                    (threadId != 0 && mutant->Owner() == threadId);
                break;
            }
            case ObjectType::Thread:
                signaled = std::static_pointer_cast<ThreadObject>(objects[i])->ExitCode().has_value();
                break;
            case ObjectType::RegistryKey:
                return {STATUS_INVALID_HANDLE, i};
            }

            if (signaled) {
                if (signaledCount == 0) {
                    firstSignaled = i;
                }

                ++signaledCount;

                if (mode == WaitMode::Any) {
                    auto result = WaitForObject(objects[i], 0, threadId);
                    result.index = i;
                    return result;
                }
            } else if (mode == WaitMode::All) {
                break;
            }
        }

        if (mode == WaitMode::All && signaledCount == count) {
            for (uint32_t i = 0; i < count; ++i) {
                auto result = WaitForObject(objects[i], 0, threadId);

                if (result.status != STATUS_SUCCESS) {
                    return {result.status, i};
                }
            }

            return {STATUS_SUCCESS, 0};
        }

        if (timeoutMilliseconds == 0) {
            return {STATUS_TIMEOUT, firstSignaled};
        }

        if (timeoutMilliseconds != UINT64_MAX) {
            const auto elapsed =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - start
                ).count();

            if (elapsed >= 0 &&
                static_cast<uint64_t>(elapsed) >= timeoutMilliseconds) {
                return {STATUS_TIMEOUT, firstSignaled};
            }
        }

        std::this_thread::yield();
    }
}

NTSTATUS KernelServices::CloseHandle(GuestHandle handle) {
    return objects_.Close(handle)
        ? STATUS_SUCCESS
        : STATUS_INVALID_HANDLE;
}

NTSTATUS KernelServices::DuplicateHandle(
    GuestHandle source,
    GuestHandle* destination
) {
    return objects_.Duplicate(source, destination)
        ? STATUS_SUCCESS
        : STATUS_INVALID_HANDLE;
}

ThreadId KernelServices::CreateGuestThread(
    const ThreadCreateInfo& info
) {
    return threads_.CreateThread(info);
}

NTSTATUS KernelServices::SuspendThread(ThreadId id) {
    return threads_.Suspend(id)
        ? STATUS_SUCCESS
        : STATUS_INVALID_PARAMETER;
}

NTSTATUS KernelServices::ResumeThread(ThreadId id) {
    return threads_.Resume(id)
        ? STATUS_SUCCESS
        : STATUS_INVALID_PARAMETER;
}

NTSTATUS KernelServices::TerminateThread(
    ThreadId id,
    uint64_t exitCode
) {
    return threads_.Terminate(id, exitCode)
        ? STATUS_SUCCESS
        : STATUS_INVALID_PARAMETER;
}

NTSTATUS KernelServices::SetThreadPriority(
    ThreadId id,
    int32_t priority
) {
    return threads_.SetPriority(id, priority)
        ? STATUS_SUCCESS
        : STATUS_INVALID_PARAMETER;
}

NTSTATUS KernelServices::SetThreadAffinity(
    ThreadId id,
    uint64_t affinityMask
) {
    return threads_.SetAffinity(id, affinityMask)
        ? STATUS_SUCCESS
        : STATUS_INVALID_PARAMETER;
}

KernelObjectManager& KernelServices::Objects() noexcept {
    return objects_;
}

KernelThreadManager& KernelServices::Threads() noexcept {
    return threads_;
}

}
