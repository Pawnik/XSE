#pragma once

#include "xse/cpu_state.hpp"

#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

namespace xse::kernel {

using ThreadId = uint64_t;

enum class ThreadState : uint8_t {
    Created,
    Ready,
    Running,
    Waiting,
    Suspended,
    Terminated
};

struct ThreadContext {
    std::array<uint64_t, 16> gpr{};
    uint64_t rip = 0;
    uint64_t rflags = cpu::CPUState::RESERVED_RFLAGS_BIT;

    void Capture(const cpu::CPUState& state);
    void Restore(cpu::CPUState& state) const;
};

struct ThreadCreateInfo {
    uint64_t entryPoint = 0;
    uint64_t stackBase = 0;
    uint64_t stackSize = 0;
    uint64_t parameter = 0;
    int32_t priority = 0;
    uint64_t affinityMask = UINT64_MAX;
};

struct ThreadInfo {
    ThreadId id = 0;
    ThreadState state = ThreadState::Created;
    ThreadContext context;
    uint64_t stackBase = 0;
    uint64_t stackSize = 0;
    uint64_t tlsBase = 0;
    int32_t priority = 0;
    uint64_t affinityMask = UINT64_MAX;
    uint64_t quantumRemaining = 0;
    uint32_t suspendCount = 0;
    uint64_t exitCode = 0;
};

class KernelThreadManager {
public:
    static constexpr uint64_t DEFAULT_QUANTUM = 10000;

    KernelThreadManager() = default;
    KernelThreadManager(const KernelThreadManager&) = delete;
    KernelThreadManager& operator=(const KernelThreadManager&) = delete;

    ThreadId CreateThread(const ThreadCreateInfo& info);

    bool CaptureContext(ThreadId id, const cpu::CPUState& state);
    bool RestoreContext(ThreadId id, cpu::CPUState& state) const;

    bool MakeReady(ThreadId id);
    bool Yield(ThreadId id);
    ThreadId ScheduleNext(uint64_t processorMask = UINT64_MAX);

    bool Suspend(ThreadId id);
    bool Resume(ThreadId id);

    bool SetPriority(ThreadId id, int32_t priority);
    bool SetAffinity(ThreadId id, uint64_t affinityMask);

    bool BeginWait(ThreadId id);
    bool EndWait(ThreadId id);

    bool Terminate(ThreadId id, uint64_t exitCode);
    bool WaitForTermination(
        ThreadId id,
        uint64_t timeoutMilliseconds,
        uint64_t* exitCode = nullptr
    );

    bool SetTlsBase(ThreadId id, uint64_t tlsBase);
    std::optional<ThreadInfo> GetThread(ThreadId id) const;
    std::vector<ThreadInfo> GetThreads() const;

    ThreadId CurrentThread() const;
    size_t ThreadCount() const;

private:
    struct ThreadRecord {
        ThreadInfo info;
        std::condition_variable terminationCondition;
    };

    static bool IsRunnable(const ThreadInfo& info);
    ThreadId SelectNextLocked(uint64_t processorMask);
    std::shared_ptr<ThreadRecord> FindLocked(ThreadId id) const;

    mutable std::mutex mutex_;
    std::unordered_map<ThreadId, std::shared_ptr<ThreadRecord>> threads_;

    ThreadId nextThreadId_ = 1;
    ThreadId currentThread_ = 0;
};

}
