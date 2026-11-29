#pragma once

#include "xse/cpu_state.hpp"
#include "xse/guest_memory.hpp"
#include "xse/import_dispatcher.hpp"


#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <unicorn/unicorn.h>
#include <cstdint>
#include <functional>
#include <memory>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace xse::cpu {

enum class StepResult {
    Executed,
    Halted,
    Breakpoint,
    InvalidOpcode,
    MemoryFault,
    AddressOverflow,
    InstructionLimit,
    UnsupportedImport,
    Yielded,
    Waiting,
    Exited,
    InitializationFailed
};

struct RunResult {
    StepResult reason = StepResult::Executed;
    uint64_t instructionsExecuted = 0;
    uint32_t exitCode = 0;
};

class CPUInterpreter {
public:
    using ImportHandler =
        std::function<bool(CPUState&, memory::GuestMemory&)>;

    struct ContextDeleter {
        void operator()(uc_context* context) const noexcept;
    };
    using NativeContext = std::unique_ptr<uc_context, ContextDeleter>;

    CPUInterpreter(
        CPUState& state,
        memory::GuestMemory& memory
    );

    ~CPUInterpreter();

    CPUInterpreter(const CPUInterpreter&) = delete;
    CPUInterpreter& operator=(const CPUInterpreter&) = delete;

    StepResult Step();
    void RegisterImportApi(std::string name, kernel::ImportDispatcher::Handler handler);
    bool UnregisterImportApi(std::string_view name);
    bool HasImportApi(std::string_view name) const;
    bool RegisterNamedImport(uint64_t address, std::string name);

    void RegisterImportStub(uint64_t address);
    void RegisterImportHandler(uint64_t address, ImportHandler handler);
    void UnregisterImportHandler(uint64_t address);

    RunResult Run(uint64_t maximumInstructions);
    bool SaveContext(NativeContext& context);
    bool RestoreContext(const NativeContext& context);
    bool ReadRegister(int id, std::span<std::byte> output) const;
    bool WriteRegister(int id, std::span<const std::byte> input);
    void RequestYield() noexcept;
    void SetContinueBreakpoints(bool enabled) noexcept;
    uint64_t ContinuedBreakpointCount() const noexcept;

private:
    struct TraceEntry {
        uint64_t address = 0;
        uint64_t rsp = 0;
        uint32_t size = 0;
        uint8_t opcode = 0;
    };
    static constexpr size_t TraceCapacity = 96;
    std::array<TraceEntry, TraceCapacity> trace_{};
    size_t traceNext_ = 0;
    size_t traceCount_ = 0;

    kernel::ImportDispatcher importDispatcher_;

    static void CodeHook(
        uc_engine* engine,
        uint64_t address,
        uint32_t size,
        void* userData
    );
    StepResult ExecuteVectorInstruction(uint64_t address);

    
    static void MemoryWriteHook(
        uc_engine* engine,
        uc_mem_type type,
        uint64_t address,
        int size,
        int64_t value,
        void* userData
    );
    static bool MemoryInvalidHook(
        uc_engine* engine,
        uc_mem_type type,
        uint64_t address,
        int size,
        int64_t value,
        void* userData
    );
bool SyncMemoryToEngine();
    bool SyncMemoryFromEngine();
    bool SyncStateToEngine();
    bool SyncStateFromEngine();

    static uint32_t ConvertPermissions(
        memory::MemoryPermission permissions
    );

    static StepResult ConvertError(uc_err error);

    CPUState& state_;
    memory::GuestMemory& memory_;

    uc_engine* engine_ = nullptr;
    NativeContext initialContext_;
    uc_hook codeHook_ = 0;

    uc_hook memoryWriteHook_{};
    uc_hook memoryInvalidHook_{};
    std::vector<uint64_t> mappedPages_;
    
    std::unordered_set<uint64_t> dirtyPages_;
    std::unordered_map<uint64_t, uint64_t> pageVersions_;
    std::unordered_map<uint64_t, memory::MemoryPermission> pagePermissions_;std::unordered_set<uint64_t> importStubs_;
    std::unordered_map<uint64_t, ImportHandler> importHandlers_;
    uint64_t synchronizedMemoryRevision_ = 0;

    uint64_t instructionsExecuted_ = 0;
    uint64_t stopAddress_ = 0;
    uint32_t stopSize_ = 0;
    uint64_t memoryFaultAddress_ = 0;
    int memoryFaultSize_ = 0;
    uc_mem_type memoryFaultType_ = UC_MEM_READ;
    bool memoryFaultValid_ = false;

    StepResult hookStopReason_ = StepResult::Executed;
    bool instructionHandled_ = false;
    bool yieldRequested_ = false;
    bool continueBreakpoints_ = false;
    uint64_t continuedBreakpointCount_ = 0;
    static constexpr uint64_t MaximumContinuedBreakpoints = 4096;
};

}


