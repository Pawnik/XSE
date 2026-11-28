#pragma once

#include "xse/cpu_state.hpp"
#include "xse/guest_memory.hpp"
#include "xse/import_dispatcher.hpp"


#include <string>
#include <string_view>
#include <unicorn/unicorn.h>
#include <cstdint>
#include <functional>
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
    UnsupportedImport
};

struct RunResult {
    StepResult reason = StepResult::Executed;
    uint64_t instructionsExecuted = 0;
};

class CPUInterpreter {
public:
    using ImportHandler =
        std::function<bool(CPUState&, memory::GuestMemory&)>;

    CPUInterpreter(
        CPUState& state,
        memory::GuestMemory& memory
    );

    ~CPUInterpreter();

    CPUInterpreter(const CPUInterpreter&) = delete;
    CPUInterpreter& operator=(const CPUInterpreter&) = delete;

    StepResult Step();    void RegisterImportApi(std::string name, kernel::ImportDispatcher::Handler handler);
    bool UnregisterImportApi(std::string_view name);
    bool RegisterNamedImport(uint64_t address, std::string name);

    void RegisterImportStub(uint64_t address);
    void RegisterImportHandler(uint64_t address, ImportHandler handler);
    void UnregisterImportHandler(uint64_t address);

    RunResult Run(uint64_t maximumInstructions);

private:
    kernel::ImportDispatcher importDispatcher_;

    static void CodeHook(
        uc_engine* engine,
        uint64_t address,
        uint32_t size,
        void* userData
    );

    
    static void MemoryWriteHook(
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
    uc_hook codeHook_ = 0;

    uc_hook memoryWriteHook_{};
    std::vector<uint64_t> mappedPages_;
    
    std::unordered_set<uint64_t> dirtyPages_;
    std::unordered_map<uint64_t, uint64_t> pageVersions_;
    std::unordered_map<uint64_t, memory::MemoryPermission> pagePermissions_;std::unordered_set<uint64_t> importStubs_;
    std::unordered_map<uint64_t, ImportHandler> importHandlers_;

    uint64_t instructionsExecuted_ = 0;
    uint64_t stopAddress_ = 0;
    uint32_t stopSize_ = 0;

    StepResult hookStopReason_ = StepResult::Executed;
    bool importDispatched_ = false;
};

}


