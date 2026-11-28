#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace xse::kernel {

using GuestHandle = uint64_t;
using GuestThreadId = uint64_t;

enum class ObjectType : uint8_t {
    Event,
    Semaphore,
    Mutant,
    Thread,
    RegistryKey
};

enum class WaitResult : uint8_t {
    Signaled,
    Timeout,
    InvalidHandle,
    InvalidObject
};

class KernelObject {
public:
    explicit KernelObject(ObjectType type, std::string name = {});
    virtual ~KernelObject() = default;

    ObjectType Type() const noexcept;
    const std::string& Name() const noexcept;

private:
    ObjectType type_;
    std::string name_;
};

class EventObject final : public KernelObject {
public:
    EventObject(bool manualReset, bool initialState, std::string name = {});

    void Set();
    void Reset();
    void Pulse();
    bool IsSignaled() const;
    WaitResult Wait(uint64_t timeoutMilliseconds);

private:
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    bool manualReset_;
    bool signaled_;
    uint64_t pulseGeneration_ = 0;
};

class SemaphoreObject final : public KernelObject {
public:
    SemaphoreObject(
        int32_t initialCount,
        int32_t maximumCount,
        std::string name = {}
    );

    bool Release(int32_t count, int32_t* previousCount = nullptr);
    int32_t Count() const;
    WaitResult Wait(uint64_t timeoutMilliseconds);

private:
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    int32_t count_;
    int32_t maximumCount_;
};

class MutantObject final : public KernelObject {
public:
    explicit MutantObject(std::string name = {});

    WaitResult Acquire(
        GuestThreadId threadId,
        uint64_t timeoutMilliseconds
    );

    bool Release(GuestThreadId threadId);
    GuestThreadId Owner() const;
    uint32_t RecursionCount() const;

private:
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    GuestThreadId owner_ = 0;
    uint32_t recursionCount_ = 0;
};

class ThreadObject final : public KernelObject {
public:
    explicit ThreadObject(GuestThreadId id);

    GuestThreadId Id() const noexcept;
    std::optional<uint32_t> ExitCode() const;
    void Complete(uint32_t code);
    WaitResult Wait(uint64_t timeoutMilliseconds);

private:
    GuestThreadId id_;
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    std::optional<uint32_t> exitCode_;
};

class KernelObjectManager {
public:
    KernelObjectManager() = default;
    KernelObjectManager(const KernelObjectManager&) = delete;
    KernelObjectManager& operator=(const KernelObjectManager&) = delete;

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

    GuestHandle Insert(std::shared_ptr<KernelObject> object, uint32_t access = UINT32_MAX);
    std::shared_ptr<KernelObject> Reference(GuestHandle handle, uint32_t* access = nullptr) const;

    template<typename T>
    std::shared_ptr<T> ReferenceAs(GuestHandle handle) const {
        return std::dynamic_pointer_cast<T>(Reference(handle));
    }

    bool Close(GuestHandle handle);
    bool Duplicate(
        GuestHandle source,
        GuestHandle* destination
    );

    GuestHandle FindNamed(std::string_view name) const;
    size_t ObjectCount() const;
    void Reset();

private:
    struct HandleEntry {
        std::shared_ptr<KernelObject> object;
        uint32_t generation = 1;
        uint32_t access = 0;
    };

    static GuestHandle EncodeHandle(uint32_t index, uint32_t generation);
    static uint32_t DecodeIndex(GuestHandle handle);
    static uint32_t DecodeGeneration(GuestHandle handle);

    mutable std::mutex mutex_;
    std::unordered_map<uint32_t, HandleEntry> handles_;
    uint32_t nextIndex_ = 1;
};

}
