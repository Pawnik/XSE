#pragma once

#include "xse/cpu_state.hpp"

namespace xse::memory { class GuestMemory; }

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
    bool suspended = false;
};

struct ThreadInfo {
    ThreadId id = 0;
    ThreadState state = ThreadState::Created;
    ThreadContext context;
    uint64_t stackBase = 0;
    uint64_t stackSize = 0;
    uint64_t tlsBase = 0;
    int32_t priority = 0;
    int32_t priorityBoost = 0;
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
    ThreadId AdoptCurrentThread(const cpu::CPUState& state);
    bool BindLastError(ThreadId id, memory::GuestMemory& memory, uint64_t address);

    bool CaptureContext(ThreadId id, const cpu::CPUState& state);
    bool RestoreContext(ThreadId id, cpu::CPUState& state) const;

    bool MakeReady(ThreadId id);
    bool Yield(ThreadId id);
    ThreadId ScheduleNext(uint64_t processorMask = UINT64_MAX);
    ThreadId ScheduleReady(ThreadId id);

    bool Suspend(ThreadId id, uint32_t* previousCount = nullptr);
    bool Resume(ThreadId id, uint32_t* previousCount = nullptr);

    bool SetPriority(ThreadId id, int32_t priority);
    bool SetAffinity(ThreadId id, uint64_t affinityMask);

    void SetProcessPriorityBoostDisabled(bool disabled);
    bool IsProcessPriorityBoostDisabled() const;
    void SetCurrentLastError(uint32_t error);
    uint32_t GetCurrentLastError() const;
    void Reset();

    bool BeginWait(ThreadId id);
    bool EndWait(ThreadId id, bool satisfied = true);

    bool Terminate(ThreadId id, uint64_t exitCode);
    void RemoveTerminated(ThreadId id);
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
        uint64_t readyOrder = 0;
        uint32_t lastError = 0;
        memory::GuestMemory* lastErrorMemory = nullptr;
        uint64_t lastErrorAddress = 0;
        std::condition_variable terminationCondition;
    };

    static bool IsRunnable(const ThreadInfo& info);
    ThreadId InsertLocked(std::shared_ptr<ThreadRecord> record);
    void MakeReadyLocked(ThreadRecord& record);
    ThreadId SelectNextLocked(uint64_t processorMask);
    std::shared_ptr<ThreadRecord> FindLocked(ThreadId id) const;

    mutable std::mutex mutex_;
    std::unordered_map<ThreadId, std::shared_ptr<ThreadRecord>> threads_;

    ThreadId nextThreadId_ = 1;
    ThreadId currentThread_ = 0;
    uint64_t nextReadyOrder_ = 1;
    bool processPriorityBoostDisabled_ = false;
    // The PE runner can execute its entry thread without a scheduled thread record.
    uint32_t entryThreadLastError_ = 0;
};

}
