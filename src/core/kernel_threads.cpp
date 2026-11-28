#include "xse/kernel_threads.hpp"

#include <algorithm>
#include <limits>

namespace xse::kernel {

namespace {

constexpr std::array<cpu::GPR, 16> RegisterOrder = {
    cpu::GPR::RAX, cpu::GPR::RCX, cpu::GPR::RDX, cpu::GPR::RBX,
    cpu::GPR::RSP, cpu::GPR::RBP, cpu::GPR::RSI, cpu::GPR::RDI,
    cpu::GPR::R8, cpu::GPR::R9, cpu::GPR::R10, cpu::GPR::R11,
    cpu::GPR::R12, cpu::GPR::R13, cpu::GPR::R14, cpu::GPR::R15
};

}

void ThreadContext::Capture(const cpu::CPUState& state) {
    for (size_t i = 0; i < RegisterOrder.size(); ++i) {
        gpr[i] = state.ReadRegister(
            RegisterOrder[i],
            cpu::RegisterWidth::Qword
        );
    }

    rip = state.GetRIP();
    rflags = state.GetRFLAGS();
}

void ThreadContext::Restore(cpu::CPUState& state) const {
    state.Reset();

    for (size_t i = 0; i < RegisterOrder.size(); ++i) {
        state.WriteRegister(
            RegisterOrder[i],
            cpu::RegisterWidth::Qword,
            gpr[i]
        );
    }

    state.SetRIP(rip);
    state.SetRFLAGS(rflags);
}

bool KernelThreadManager::IsRunnable(const ThreadInfo& info) {
    return info.state == ThreadState::Ready &&
           info.suspendCount == 0 &&
           info.affinityMask != 0;
}

std::shared_ptr<KernelThreadManager::ThreadRecord>
KernelThreadManager::FindLocked(ThreadId id) const {
    const auto it = threads_.find(id);
    return it == threads_.end() ? nullptr : it->second;
}

ThreadId KernelThreadManager::CreateThread(
    const ThreadCreateInfo& info
) {
    if (info.entryPoint == 0 ||
        info.stackBase == 0 ||
        info.stackSize < 0x1000 ||
        info.stackBase > UINT64_MAX - info.stackSize ||
        info.affinityMask == 0) {
        return 0;
    }

    const uint64_t stackTop = info.stackBase + info.stackSize;
    const uint64_t alignedTop = stackTop & ~uint64_t(0xF);

    if (alignedTop < info.stackBase + 0x100) {
        return 0;
    }

    auto record = std::make_shared<ThreadRecord>();

    record->info.state = ThreadState::Ready;
    record->info.context.rip = info.entryPoint;
    record->info.context.rflags =
        cpu::CPUState::RESERVED_RFLAGS_BIT;

    record->info.context.gpr[
        static_cast<size_t>(cpu::GPR::RCX)
    ] = info.parameter;

    // Windows x64 guest entry stack alignment.
    record->info.context.gpr[
        static_cast<size_t>(cpu::GPR::RSP)
    ] = alignedTop - sizeof(uint64_t);

    record->info.stackBase = info.stackBase;
    record->info.stackSize = info.stackSize;
    record->info.priority = std::clamp(info.priority, -15, 15);
    record->info.affinityMask = info.affinityMask;
    record->info.quantumRemaining = DEFAULT_QUANTUM;

    std::lock_guard lock(mutex_);

    ThreadId id = nextThreadId_++;

    if (id == 0) {
        id = nextThreadId_++;
    }

    while (threads_.contains(id)) {
        id = nextThreadId_++;

        if (id == 0) {
            id = nextThreadId_++;
        }
    }

    record->info.id = id;
    threads_.emplace(id, std::move(record));

    return id;
}

bool KernelThreadManager::CaptureContext(
    ThreadId id,
    const cpu::CPUState& state
) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record || record->info.state == ThreadState::Terminated) {
        return false;
    }

    record->info.context.Capture(state);
    return true;
}

bool KernelThreadManager::RestoreContext(
    ThreadId id,
    cpu::CPUState& state
) const {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record || record->info.state == ThreadState::Terminated) {
        return false;
    }

    record->info.context.Restore(state);
    return true;
}

bool KernelThreadManager::MakeReady(ThreadId id) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record ||
        record->info.state == ThreadState::Terminated ||
        record->info.suspendCount != 0) {
        return false;
    }

    if (record->info.state == ThreadState::Running &&
        currentThread_ == id) {
        currentThread_ = 0;
    }

    record->info.state = ThreadState::Ready;
    record->info.quantumRemaining = DEFAULT_QUANTUM;
    return true;
}

bool KernelThreadManager::Yield(ThreadId id) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record ||
        record->info.state != ThreadState::Running ||
        currentThread_ != id) {
        return false;
    }

    record->info.state = ThreadState::Ready;
    record->info.quantumRemaining = DEFAULT_QUANTUM;
    currentThread_ = 0;
    return true;
}

ThreadId KernelThreadManager::SelectNextLocked(
    uint64_t processorMask
) {
    if (processorMask == 0) {
        return 0;
    }

    std::shared_ptr<ThreadRecord> selected;
    ThreadId selectedId = 0;

    for (auto& [id, record] : threads_) {
        const auto& info = record->info;

        if (!IsRunnable(info) ||
            (info.affinityMask & processorMask) == 0) {
            continue;
        }

        if (!selected ||
            info.priority > selected->info.priority ||
            (info.priority == selected->info.priority &&
             id < selectedId)) {
            selected = record;
            selectedId = id;
        }
    }

    if (!selected) {
        currentThread_ = 0;
        return 0;
    }

    selected->info.state = ThreadState::Running;

    if (selected->info.quantumRemaining == 0) {
        selected->info.quantumRemaining = DEFAULT_QUANTUM;
    }

    currentThread_ = selectedId;
    return selectedId;
}

ThreadId KernelThreadManager::ScheduleNext(
    uint64_t processorMask
) {
    std::lock_guard lock(mutex_);

    if (currentThread_ != 0) {
        auto current = FindLocked(currentThread_);

        if (current &&
            current->info.state == ThreadState::Running) {
            current->info.state = ThreadState::Ready;
        }

        currentThread_ = 0;
    }

    return SelectNextLocked(processorMask);
}

bool KernelThreadManager::Suspend(ThreadId id) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record || record->info.state == ThreadState::Terminated ||
        record->info.suspendCount == UINT32_MAX) {
        return false;
    }

    ++record->info.suspendCount;

    if (record->info.state == ThreadState::Running &&
        currentThread_ == id) {
        currentThread_ = 0;
        record->info.state = ThreadState::Suspended;
    } else if (record->info.state == ThreadState::Ready) {
        record->info.state = ThreadState::Suspended;
    }

    return true;
}

bool KernelThreadManager::Resume(ThreadId id) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record ||
        record->info.state == ThreadState::Terminated ||
        record->info.suspendCount == 0) {
        return false;
    }

    --record->info.suspendCount;

    if (record->info.suspendCount == 0 &&
        record->info.state == ThreadState::Suspended) {
        record->info.state = ThreadState::Ready;
    }

    return true;
}

bool KernelThreadManager::SetPriority(
    ThreadId id,
    int32_t priority
) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record || record->info.state == ThreadState::Terminated) {
        return false;
    }

    record->info.priority = std::clamp(priority, -15, 15);
    return true;
}

bool KernelThreadManager::SetAffinity(
    ThreadId id,
    uint64_t affinityMask
) {
    if (affinityMask == 0) {
        return false;
    }

    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record || record->info.state == ThreadState::Terminated) {
        return false;
    }

    record->info.affinityMask = affinityMask;
    return true;
}

bool KernelThreadManager::BeginWait(ThreadId id) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record ||
        record->info.state != ThreadState::Running ||
        currentThread_ != id) {
        return false;
    }

    record->info.state = ThreadState::Waiting;
    currentThread_ = 0;
    return true;
}

bool KernelThreadManager::EndWait(ThreadId id) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record ||
        record->info.state != ThreadState::Waiting ||
        record->info.state == ThreadState::Terminated) {
        return false;
    }

    record->info.state =
        record->info.suspendCount == 0
            ? ThreadState::Ready
            : ThreadState::Suspended;

    return true;
}

bool KernelThreadManager::Terminate(
    ThreadId id,
    uint64_t exitCode
) {
    std::shared_ptr<ThreadRecord> record;

    {
        std::lock_guard lock(mutex_);
        record = FindLocked(id);

        if (!record ||
            record->info.state == ThreadState::Terminated) {
            return false;
        }

        record->info.exitCode = exitCode;
        record->info.state = ThreadState::Terminated;
        record->info.suspendCount = 0;

        if (currentThread_ == id) {
            currentThread_ = 0;
        }
    }

    record->terminationCondition.notify_all();
    return true;
}

bool KernelThreadManager::WaitForTermination(
    ThreadId id,
    uint64_t timeoutMilliseconds,
    uint64_t* exitCode
) {
    std::shared_ptr<ThreadRecord> record;

    {
        std::lock_guard lock(mutex_);
        record = FindLocked(id);
    }

    if (!record) {
        return false;
    }

    std::unique_lock lock(mutex_);

    const auto predicate = [&] {
        return record->info.state == ThreadState::Terminated;
    };

    bool completed = false;

    if (timeoutMilliseconds == UINT64_MAX) {
        record->terminationCondition.wait(lock, predicate);
        completed = true;
    } else if (timeoutMilliseconds == 0) {
        completed = predicate();
    } else {
        const auto maxDuration =
            static_cast<uint64_t>(
                std::chrono::milliseconds::max().count()
            );

        const auto duration = std::chrono::milliseconds(
            static_cast<int64_t>(
                std::min(timeoutMilliseconds, maxDuration)
            )
        );

        completed = record->terminationCondition.wait_for(
            lock,
            duration,
            predicate
        );
    }

    if (completed && exitCode) {
        *exitCode = record->info.exitCode;
    }

    return completed;
}

bool KernelThreadManager::SetTlsBase(
    ThreadId id,
    uint64_t tlsBase
) {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record || record->info.state == ThreadState::Terminated) {
        return false;
    }

    record->info.tlsBase = tlsBase;
    return true;
}

std::optional<ThreadInfo> KernelThreadManager::GetThread(
    ThreadId id
) const {
    std::lock_guard lock(mutex_);
    auto record = FindLocked(id);

    if (!record) {
        return std::nullopt;
    }

    return record->info;
}

std::vector<ThreadInfo> KernelThreadManager::GetThreads() const {
    std::lock_guard lock(mutex_);

    std::vector<ThreadInfo> result;
    result.reserve(threads_.size());

    for (const auto& [id, record] : threads_) {
        result.push_back(record->info);
    }

    std::sort(
        result.begin(),
        result.end(),
        [](const ThreadInfo& a, const ThreadInfo& b) {
            return a.id < b.id;
        }
    );

    return result;
}

ThreadId KernelThreadManager::CurrentThread() const {
    std::lock_guard lock(mutex_);
    return currentThread_;
}

size_t KernelThreadManager::ThreadCount() const {
    std::lock_guard lock(mutex_);
    return threads_.size();
}

}
