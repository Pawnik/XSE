#pragma once

#include "xse/cpu_interpreter.hpp"
#include "xse/import_dispatcher.hpp"
#include "xse/kernel_runtime.hpp"


#include "xse/kernel_services.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <vector>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace xse::loader {
class ModuleManager;
struct LoadResult;
}

namespace xse::kernel {
class GuestThreadRuntime;
class GuestLibraryRuntime;
}

namespace xse::runtime {
class GuestHeap;
}

namespace xse {

class Emulator {
public:
    using GuestContinuation = std::function<bool(kernel::GuestCallContext&, uint64_t)>;
    Emulator();
    ~Emulator();

    Emulator(const Emulator&) = delete;
    Emulator& operator=(const Emulator&) = delete;
    Emulator(Emulator&&) = delete;
    Emulator& operator=(Emulator&&) = delete;

    void RegisterImportApi(
        std::string name,
        kernel::ImportDispatcher::Handler handler
    ) {
        interpreter_.RegisterImportApi(std::move(name), std::move(handler));
    }

    bool UnregisterImportApi(std::string_view name) {
        return interpreter_.UnregisterImportApi(name);
    }

    bool HasImportApi(std::string_view name) const {
        return interpreter_.HasImportApi(name);
    }

    bool RegisterNamedImport(uint64_t address, std::string name) {
        return interpreter_.RegisterNamedImport(address, std::move(name));
    }

    bool MapMemory(
        uint64_t address,
        uint64_t size,
        memory::MemoryPermission permissions
    );

    bool LoadProgram(
        uint64_t address,
        std::span<const std::byte> program
    );

    void SetEntryPoint(uint64_t address);
    cpu::RunResult Run(uint64_t instructionLimit);
    void RequestProcessExit(uint32_t exitCode);
    void SetCrtErrno(int32_t error);
    bool InvokeGuest(kernel::GuestCallContext& call, uint64_t target,
                     const std::array<uint64_t, 4>& arguments, GuestContinuation continuation,
                     std::span<const uint64_t> stackArguments = {});
    void DiscardGuestCallbacks(uint64_t stackPointer);
    uint64_t SetUnhandledExceptionFilter(uint64_t filter) noexcept;
    uint64_t GetUnhandledExceptionFilter() const noexcept;
    void RegisterImportStub(uint64_t address);
    void SetContinueBreakpoints(bool enabled) noexcept;
    uint64_t ContinuedBreakpointCount() const noexcept;
    void UnregisterImportHandler(uint64_t address) {
        interpreter_.UnregisterImportHandler(address);
    }

    cpu::CPUState& GetCPUState();
    const cpu::CPUState& GetCPUState() const;

    memory::GuestMemory& GetMemory();
    const memory::GuestMemory& GetMemory() const;

    loader::LoadResult LoadExecutable(std::string name, std::span<const std::byte> image, uint64_t requestedBase = 0);
    loader::LoadResult LoadLibrary(std::string name, std::span<const std::byte> image, uint64_t requestedBase = 0);
    bool UnloadModule(std::string_view name);
    void SetModuleProvider(std::function<std::optional<std::vector<std::byte>>(std::string_view)> provider);
    void SetExecutablePath(std::filesystem::path path);
    loader::ModuleManager& GetModuleManager();
    const loader::ModuleManager& GetModuleManager() const;

    void Reset();

private:
    cpu::CPUState cpuState_;
    memory::GuestMemory memory_;
    kernel::KernelRuntime kernelRuntime_;
    
kernel::KernelObjectManager kernelObjects_;
kernel::KernelThreadManager kernelThreads_;
kernel::KernelServices kernelServices_;
cpu::CPUInterpreter interpreter_;
    std::unique_ptr<loader::ModuleManager> modules_;
    std::unique_ptr<kernel::GuestThreadRuntime> guestThreads_;
    std::unique_ptr<kernel::GuestLibraryRuntime> guestLibraries_;
    std::unique_ptr<runtime::GuestHeap> guestHeap_;
    uint64_t unhandledExceptionFilter_ = 0;
};

}





