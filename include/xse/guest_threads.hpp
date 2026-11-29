#pragma once

#include "xse/cpu_interpreter.hpp"
#include "xse/guest_environment.hpp"
#include "xse/kernel_services.hpp"

#include <chrono>
#include <functional>
#include <optional>
#include <unordered_map>

namespace xse {
class Emulator;

namespace kernel {

class GuestThreadRuntime {
public:
    GuestThreadRuntime(Emulator& emulator, cpu::CPUInterpreter& interpreter, KernelServices& services);

    void ConfigureStack(uint64_t reserve, uint64_t commit);
    void ConfigureImage(uint64_t base) noexcept;
    void SetExecutablePath(const std::filesystem::path& path);
    void RequestProcessExit(uint32_t exitCode);
    bool InvokeGuest(GuestCallContext& call, uint64_t target, const std::array<uint64_t, 4>& arguments,
                     std::function<bool(GuestCallContext&, uint64_t)> continuation,
                     std::span<const uint64_t> stackArguments = {});
    void DiscardCallbacks(uint64_t stackPointer);
    cpu::RunResult Run(uint64_t instructionLimit);
    void Reset();

private:
    using Clock = std::chrono::steady_clock;
    using WaitCompletion = std::function<uint64_t(NTSTATUS)>;
    using FlsCallbacks = std::vector<std::pair<uint64_t, uint64_t>>;

    struct FlsSlot {
        uint64_t callback;
        bool freeing = false;
    };

    struct SRWLockState {
        uint32_t readers = 0;
        ThreadId writer = 0;
    };

    struct WaitRequest {
        std::shared_ptr<KernelObject> target;
        std::optional<Clock::time_point> deadline;
        std::function<bool()> ready;
    };

    struct CriticalSection {
        std::shared_ptr<MutantObject> lock;
        uint64_t spinCount = 0;
    };

    struct Execution {
        struct Callback {
            cpu::CPUState caller;
            cpu::CPUInterpreter::NativeContext registers;
            std::function<bool(GuestCallContext&, uint64_t)> resume;
        };

        cpu::CPUInterpreter::NativeContext registers;
        std::shared_ptr<ThreadObject> object;
        uint64_t stack = 0;
        uint64_t teb = 0;
        std::optional<WaitRequest> wait;
        std::optional<NTSTATUS> waitResult;
        WaitCompletion waitCompletion;
        std::optional<cpu::CPUState> startupState;
        cpu::CPUInterpreter::NativeContext startupRegisters;
        size_t nextInitializer = 0;
        bool runningInitializer = false;
        std::vector<Callback> callbacks;
        std::unordered_map<uint32_t, uint64_t> flsValues;
        bool flsCleanedUp = false;
        bool perThreadLocale = false;
        bool explicitExit = false;
    };

    void RegisterImports();
    void RegisterSynchronizationImports();
    bool CreateEvent(GuestCallContext& call, bool wide);
    bool CreateMutex(GuestCallContext& call, bool wide);
    bool OpenMutex(GuestCallContext& call, bool wide);
    bool ReleaseMutex(GuestCallContext& call);
    bool CreateSemaphore(GuestCallContext& call, bool extended);
    bool ChangeEventState(GuestCallContext& call, bool set);
    void RegisterFlsImports();
    bool FreeFls(GuestCallContext& call);
    bool FinishThreadFls(GuestCallContext& call, Execution& execution, uint32_t exitCode);
    bool RunFlsCallbacks(GuestCallContext& call, std::shared_ptr<FlsCallbacks> callbacks,
                         size_t next, std::function<bool(GuestCallContext&)> finish);
    bool CreateThread(GuestCallContext& call, bool fromCrt = false);
    bool ExitThread(GuestCallContext& call);
    bool AdjustSuspendCount(GuestCallContext& call, bool suspend);
    bool WaitForSingleObject(GuestCallContext& call);
    bool GetExitCodeThread(GuestCallContext& call);
    bool OpenThread(GuestCallContext& call);
    bool ThreadPriority(GuestCallContext& call, bool setPriority);
    std::shared_ptr<ThreadObject> ReferenceThread(GuestHandle handle, uint32_t& access) const;
    bool Fail(GuestCallContext& call, uint32_t error, uint32_t result = 0);
    bool Wait(GuestCallContext& call, std::shared_ptr<KernelObject> object,
              uint32_t timeout, WaitCompletion complete);
    bool InitializeCriticalSection(GuestCallContext& call, uint32_t spinCount, uint32_t flags);
    bool EnterCriticalSection(GuestCallContext& call, bool tryOnly);
    bool LeaveCriticalSection(GuestCallContext& call);
    bool UpdateCriticalSection(uint64_t address, const CriticalSection& section);
    bool AcquireSRWLock(GuestCallContext& call, bool exclusive, bool tryOnly);
    bool ReleaseSRWLock(GuestCallContext& call, bool exclusive);
    bool UpdateSRWLock(uint64_t address, const SRWLockState& state);

    bool PrepareReturnTrap();
    bool CompleteCallback(GuestCallContext& call);
    bool Activate(ThreadId id);
    bool BeginInitializer(ThreadId id, Execution& execution);
    bool CompleteInitializer(ThreadId id, Execution& execution);
    void Finish(ThreadId id, uint32_t exitCode);
    std::optional<Clock::time_point> CompleteWaits();

    Emulator& emulator_;
    cpu::CPUInterpreter& interpreter_;
    KernelServices& services_;
    KernelThreadManager& threads_;
    KernelObjectManager& objects_;
    GuestEnvironment environment_;
    std::unordered_map<ThreadId, Execution> executions_;
    std::unordered_map<uint64_t, CriticalSection> criticalSections_;
    std::unordered_map<uint64_t, SRWLockState> srwLocks_;
    std::shared_ptr<MutantObject> localeLock_;
    std::array<std::optional<FlsSlot>, 128> flsSlots_;
    ThreadId entryThread_ = 0;
    ThreadId activeThread_ = 0;
    uint64_t returnTrap_ = 0;
    uint64_t stackReserve_ = 0;
    uint64_t stackCommit_ = 0;
    ThreadId initializerOwner_ = 0;
    bool initializationFailed_ = false;
    bool reschedule_ = false;
    std::optional<uint32_t> processExitCode_;
};

} // namespace kernel
} // namespace xse
