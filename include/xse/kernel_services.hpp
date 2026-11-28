#include "xse/kernel_runtime.hpp"
#pragma once

#include "xse/kernel_objects.hpp"
#include "xse/kernel_threads.hpp"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

namespace xse::kernel {

using NTSTATUS = int32_t;

inline constexpr NTSTATUS STATUS_TIMEOUT = 0x00000102;
inline constexpr NTSTATUS STATUS_INVALID_HANDLE =
    static_cast<NTSTATUS>(0xC0000008);
inline constexpr NTSTATUS STATUS_ACCESS_DENIED =
    static_cast<NTSTATUS>(0xC0000022);
enum class WaitMode : uint8_t {
    Any,
    All
};

enum class WaitReason : uint8_t {
    Executive,
    UserRequest,
    Synchronization
};

struct WaitResultInfo {
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    uint32_t index = 0;
};

class KernelServices {
public:
    KernelServices(
        KernelObjectManager& objects,
        KernelThreadManager& threads
    );

    GuestHandle CreateEvent(
        bool manualReset,
        bool initialState,
        std::string name = {}
    );

    GuestHandle CreateSemaphore(
        int32_t initialCount,
        int32_t maximumCount,
        std::string name = {}
    );

    GuestHandle CreateMutant(std::string name = {});

    NTSTATUS SetEvent(GuestHandle handle);
    NTSTATUS ResetEvent(GuestHandle handle);
    NTSTATUS PulseEvent(GuestHandle handle);

    NTSTATUS ReleaseSemaphore(
        GuestHandle handle,
        int32_t releaseCount,
        int32_t* previousCount = nullptr
    );

    NTSTATUS ReleaseMutant(GuestHandle handle, ThreadId threadId);

    WaitResultInfo WaitForSingleObject(
        GuestHandle handle,
        uint64_t timeoutMilliseconds,
        ThreadId threadId = 0
    );
    WaitResultInfo WaitForObject(
        const std::shared_ptr<KernelObject>& object,
        uint64_t timeoutMilliseconds,
        ThreadId threadId
    );

    WaitResultInfo WaitForMultipleObjects(
        const GuestHandle* handles,
        uint32_t count,
        WaitMode mode,
        uint64_t timeoutMilliseconds,
        ThreadId threadId = 0
    );

    NTSTATUS CloseHandle(GuestHandle handle);
    NTSTATUS DuplicateHandle(
        GuestHandle source,
        GuestHandle* destination
    );

    ThreadId CreateGuestThread(const ThreadCreateInfo& info);
    NTSTATUS SuspendThread(ThreadId id);
    NTSTATUS ResumeThread(ThreadId id);
    NTSTATUS TerminateThread(ThreadId id, uint64_t exitCode);
    NTSTATUS SetThreadPriority(ThreadId id, int32_t priority);
    NTSTATUS SetThreadAffinity(ThreadId id, uint64_t affinityMask);

    KernelObjectManager& Objects() noexcept;
    KernelThreadManager& Threads() noexcept;

private:
    KernelObjectManager& objects_;
    KernelThreadManager& threads_;
};

}

