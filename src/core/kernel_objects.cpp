#include "xse/kernel_objects.hpp"

#include <algorithm>
#include <limits>
#include <utility>
#include <vector>

namespace xse::kernel {

namespace {

template<typename Condition>
WaitResult WaitCondition(
    std::condition_variable& condition,
    std::unique_lock<std::mutex>& lock,
    uint64_t timeoutMilliseconds,
    Condition&& predicate
) {
    if (predicate()) {
        return WaitResult::Signaled;
    }

    if (timeoutMilliseconds == 0) {
        return WaitResult::Timeout;
    }

    if (timeoutMilliseconds == UINT64_MAX) {
        condition.wait(lock, std::forward<Condition>(predicate));
        return WaitResult::Signaled;
    }

    const auto maximum = static_cast<uint64_t>(
        std::chrono::milliseconds::max().count()
    );

    const auto duration = std::chrono::milliseconds(
        static_cast<int64_t>(std::min(timeoutMilliseconds, maximum))
    );

    return condition.wait_for(
        lock,
        duration,
        std::forward<Condition>(predicate)
    ) ? WaitResult::Signaled : WaitResult::Timeout;
}

}

KernelObject::KernelObject(ObjectType type, std::string name)
    : type_(type), name_(std::move(name)) {
}

ObjectType KernelObject::Type() const noexcept {
    return type_;
}

const std::string& KernelObject::Name() const noexcept {
    return name_;
}

EventObject::EventObject(
    bool manualReset,
    bool initialState,
    std::string name
)
    : KernelObject(ObjectType::Event, std::move(name)),
      manualReset_(manualReset),
      signaled_(initialState) {
}

void EventObject::Set() {
    {
        std::lock_guard lock(mutex_);
        signaled_ = true;
    }

    if (manualReset_) {
        condition_.notify_all();
    } else {
        condition_.notify_one();
    }
}

void EventObject::Reset() {
    std::lock_guard lock(mutex_);
    signaled_ = false;
}

void EventObject::Pulse() {
    {
        std::lock_guard lock(mutex_);
        ++pulseGeneration_;
    }

    condition_.notify_all();
}

bool EventObject::IsSignaled() const {
    std::lock_guard lock(mutex_);
    return signaled_;
}

WaitResult EventObject::Wait(uint64_t timeoutMilliseconds) {
    std::unique_lock lock(mutex_);
    const uint64_t observedPulse = pulseGeneration_;

    const auto result = WaitCondition(
        condition_,
        lock,
        timeoutMilliseconds,
        [&] {
            return signaled_ || pulseGeneration_ != observedPulse;
        }
    );

    if (result != WaitResult::Signaled) {
        return result;
    }

    if (!manualReset_ && signaled_) {
        signaled_ = false;
    }

    return WaitResult::Signaled;
}

SemaphoreObject::SemaphoreObject(
    int32_t initialCount,
    int32_t maximumCount,
    std::string name
)
    : KernelObject(ObjectType::Semaphore, std::move(name)),
      count_(initialCount),
      maximumCount_(maximumCount) {
    if (maximumCount <= 0 ||
        initialCount < 0 ||
        initialCount > maximumCount) {
        count_ = 0;
        maximumCount_ = 0;
    }
}

bool SemaphoreObject::Release(
    int32_t count,
    int32_t* previousCount
) {
    if (count <= 0) {
        return false;
    }

    {
        std::lock_guard lock(mutex_);

        if (maximumCount_ <= 0 ||
            count > maximumCount_ - count_) {
            return false;
        }

        if (previousCount) {
            *previousCount = count_;
        }

        count_ += count;
    }

    for (int32_t i = 0; i < count; ++i) {
        condition_.notify_one();
    }

    return true;
}

int32_t SemaphoreObject::Count() const {
    std::lock_guard lock(mutex_);
    return count_;
}

WaitResult SemaphoreObject::Wait(uint64_t timeoutMilliseconds) {
    std::unique_lock lock(mutex_);

    const auto result = WaitCondition(
        condition_,
        lock,
        timeoutMilliseconds,
        [&] { return count_ > 0; }
    );

    if (result == WaitResult::Signaled) {
        --count_;
    }

    return result;
}

MutantObject::MutantObject(std::string name)
    : KernelObject(ObjectType::Mutant, std::move(name)) {
}

WaitResult MutantObject::Acquire(
    GuestThreadId threadId,
    uint64_t timeoutMilliseconds
) {
    if (threadId == 0) {
        return WaitResult::InvalidObject;
    }

    std::unique_lock lock(mutex_);

    const auto result = WaitCondition(
        condition_,
        lock,
        timeoutMilliseconds,
        [&] { return owner_ == 0 || owner_ == threadId; }
    );

    if (result != WaitResult::Signaled) {
        return result;
    }

    if (owner_ == threadId) {
        if (recursionCount_ == UINT32_MAX) {
            return WaitResult::InvalidObject;
        }

        ++recursionCount_;
    } else {
        owner_ = threadId;
        recursionCount_ = 1;
    }

    return WaitResult::Signaled;
}

bool MutantObject::Release(GuestThreadId threadId) {
    if (threadId == 0) {
        return false;
    }

    bool released = false;

    {
        std::lock_guard lock(mutex_);

        if (owner_ != threadId || recursionCount_ == 0) {
            return false;
        }

        --recursionCount_;

        if (recursionCount_ == 0) {
            owner_ = 0;
            released = true;
        }
    }

    if (released) {
        condition_.notify_one();
    }

    return true;
}

GuestThreadId MutantObject::Owner() const {
    std::lock_guard lock(mutex_);
    return owner_;
}

uint32_t MutantObject::RecursionCount() const {
    std::lock_guard lock(mutex_);
    return recursionCount_;
}

ThreadObject::ThreadObject(GuestThreadId id)
    : KernelObject(ObjectType::Thread), id_(id) {
}

GuestThreadId ThreadObject::Id() const noexcept {
    return id_;
}

std::optional<uint32_t> ThreadObject::ExitCode() const {
    std::lock_guard lock(mutex_);
    return exitCode_;
}

void ThreadObject::Complete(uint32_t code) {
    {
        std::lock_guard lock(mutex_);
        exitCode_ = code;
    }
    condition_.notify_all();
}

WaitResult ThreadObject::Wait(uint64_t timeoutMilliseconds) {
    std::unique_lock lock(mutex_);
    return WaitCondition(condition_, lock, timeoutMilliseconds,
        [&] { return exitCode_.has_value(); });
}

void KernelObjectManager::Reset() {
    std::lock_guard lock(mutex_);
    handles_.clear();
}

GuestHandle KernelObjectManager::EncodeHandle(
    uint32_t index,
    uint32_t generation
) {
    return (static_cast<uint64_t>(generation) << 32) | index;
}

uint32_t KernelObjectManager::DecodeIndex(GuestHandle handle) {
    return static_cast<uint32_t>(handle & 0xFFFFFFFFULL);
}

uint32_t KernelObjectManager::DecodeGeneration(GuestHandle handle) {
    return static_cast<uint32_t>(handle >> 32);
}

GuestHandle KernelObjectManager::Insert(
    std::shared_ptr<KernelObject> object,
    uint32_t access
) {
    if (!object) {
        return 0;
    }

    std::lock_guard lock(mutex_);

    uint32_t index = nextIndex_++;

    if (index == 0) {
        index = nextIndex_++;
    }

    while (handles_.contains(index)) {
        index = nextIndex_++;

        if (index == 0) {
            index = nextIndex_++;
        }
    }

    HandleEntry entry;
    entry.object = std::move(object);
    entry.generation = 1;
    entry.access = access;

    handles_.emplace(index, std::move(entry));
    return EncodeHandle(index, 1);
}

GuestHandle KernelObjectManager::CreateEvent(
    bool manualReset,
    bool initialState,
    std::string name
) {
    return Insert(std::make_shared<EventObject>(
        manualReset,
        initialState,
        std::move(name)
    ));
}

GuestHandle KernelObjectManager::CreateSemaphore(
    int32_t initialCount,
    int32_t maximumCount,
    std::string name
) {
    if (maximumCount <= 0 ||
        initialCount < 0 ||
        initialCount > maximumCount) {
        return 0;
    }

    return Insert(std::make_shared<SemaphoreObject>(
        initialCount,
        maximumCount,
        std::move(name)
    ));
}

GuestHandle KernelObjectManager::CreateMutant(std::string name) {
    return Insert(std::make_shared<MutantObject>(std::move(name)));
}

std::shared_ptr<KernelObject> KernelObjectManager::Reference(
    GuestHandle handle,
    uint32_t* access
) const {
    if (handle == 0) {
        return {};
    }

    const uint32_t index = DecodeIndex(handle);
    const uint32_t generation = DecodeGeneration(handle);

    std::lock_guard lock(mutex_);

    const auto it = handles_.find(index);

    if (it == handles_.end() ||
        it->second.generation != generation) {
        return {};
    }

    if (access) {
        *access = it->second.access;
    }
    return it->second.object;
}

bool KernelObjectManager::Close(GuestHandle handle) {
    if (handle == 0) {
        return false;
    }

    const uint32_t index = DecodeIndex(handle);
    const uint32_t generation = DecodeGeneration(handle);

    std::lock_guard lock(mutex_);

    const auto it = handles_.find(index);

    if (it == handles_.end() ||
        it->second.generation != generation) {
        return false;
    }

    handles_.erase(it);
    return true;
}

bool KernelObjectManager::Duplicate(
    GuestHandle source,
    GuestHandle* destination
) {
    if (!destination) {
        return false;
    }

    uint32_t access = 0;
    const auto object = Reference(source, &access);

    if (!object) {
        return false;
    }

    *destination = Insert(object, access);
    return *destination != 0;
}

GuestHandle KernelObjectManager::FindNamed(
    std::string_view name
) const {
    if (name.empty()) {
        return 0;
    }

    std::lock_guard lock(mutex_);

    for (const auto& [index, entry] : handles_) {
        if (entry.object && entry.object->Name() == name) {
            return EncodeHandle(index, entry.generation);
        }
    }

    return 0;
}

size_t KernelObjectManager::ObjectCount() const {
    std::lock_guard lock(mutex_);
    return handles_.size();
}

}
