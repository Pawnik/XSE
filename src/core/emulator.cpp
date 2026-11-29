#include "xse/emulator.hpp"
#include "xse/guest_crt.hpp"
#include "xse/guest_heap.hpp"
#include "xse/guest_library.hpp"
#include "xse/guest_threads.hpp"
#include "xse/module_manager.hpp"
#include "xse/kernel_api.hpp"


#include "xse/kernel_object_api.hpp"
namespace xse {

Emulator::Emulator()
    : cpuState_(),
  memory_(),
  kernelRuntime_(memory_),
  kernelServices_(kernelObjects_, kernelThreads_),
      interpreter_(cpuState_, memory_),
      modules_(std::make_unique<loader::ModuleManager>(*this)),
      guestThreads_(std::make_unique<kernel::GuestThreadRuntime>(*this, interpreter_, kernelServices_)),
      guestLibraries_(std::make_unique<kernel::GuestLibraryRuntime>(*this, kernelThreads_)),
      guestHeap_(std::make_unique<runtime::GuestHeap>(*this, kernelThreads_)) {
    runtime::RegisterGuestCRT(*this);
    runtime::RegisterGuestFormattedOutput(*this, *guestHeap_);
    kernel::RegisterKernelMemoryImports(*this, kernelRuntime_);
    kernel::RegisterKernelObjectImports(*this, kernelServices_);
    kernel::RegisterKernelPerformanceImports(*this);
    kernel::RegisterKernelProcessImports(*this, kernelThreads_);
    kernel::RegisterKernelUnwindImports(*this, interpreter_);
    kernel::RegisterInterlockedListImports(*this);
}

Emulator::~Emulator() {
    if (modules_) {
        modules_->Reset();
    }
}

bool Emulator::MapMemory(
    uint64_t address,
    uint64_t size,
    memory::MemoryPermission permissions
) {
    return memory_.Map(address, size, permissions);
}

bool Emulator::LoadProgram(
    uint64_t address,
    std::span<const std::byte> program
) {
    if (program.empty()) {
        return false;
    }

    return memory_.Write(address, program);
}

void Emulator::SetEntryPoint(uint64_t address) {
    cpuState_.SetRIP(address);
}

cpu::RunResult Emulator::Run(uint64_t instructionLimit) {
    return guestThreads_->Run(instructionLimit);
}

void Emulator::RequestProcessExit(uint32_t exitCode) {
    guestThreads_->RequestProcessExit(exitCode);
}

void Emulator::SetCrtErrno(int32_t error) {
    guestHeap_->SetErrno(error);
}

bool Emulator::InvokeGuest(kernel::GuestCallContext& call, uint64_t target,
                           const std::array<uint64_t, 4>& arguments, GuestContinuation continuation,
                           std::span<const uint64_t> stackArguments) {
    return guestThreads_->InvokeGuest(call, target, arguments, std::move(continuation), stackArguments);
}

void Emulator::DiscardGuestCallbacks(uint64_t stackPointer) {
    guestThreads_->DiscardCallbacks(stackPointer);
}

uint64_t Emulator::SetUnhandledExceptionFilter(uint64_t filter) noexcept {
    return std::exchange(unhandledExceptionFilter_, filter);
}

uint64_t Emulator::GetUnhandledExceptionFilter() const noexcept {
    return unhandledExceptionFilter_;
}

void Emulator::RegisterImportStub(uint64_t address) {
    interpreter_.RegisterImportStub(address);
}

void Emulator::SetContinueBreakpoints(bool enabled) noexcept {
    interpreter_.SetContinueBreakpoints(enabled);
}

uint64_t Emulator::ContinuedBreakpointCount() const noexcept {
    return interpreter_.ContinuedBreakpointCount();
}

cpu::CPUState& Emulator::GetCPUState() {
    return cpuState_;
}

const cpu::CPUState& Emulator::GetCPUState() const {
    return cpuState_;
}

memory::GuestMemory& Emulator::GetMemory() {
    return memory_;
}

const memory::GuestMemory& Emulator::GetMemory() const {
    return memory_;
}

loader::LoadResult Emulator::LoadExecutable(
    std::string name,
    std::span<const std::byte> image,
    uint64_t requestedBase
) {
    loader::LoadResult result =
        modules_->LoadModule(std::move(name), image, requestedBase);

    if (result.success && !result.isDll && result.entryPoint != 0) {
        guestThreads_->ConfigureStack(result.stackReserve, result.stackCommit);
        guestThreads_->ConfigureImage(result.imageBase);
        guestLibraries_->SetExecutableBase(result.imageBase);
        SetEntryPoint(result.entryPoint);
    }

    return result;
}

loader::LoadResult Emulator::LoadLibrary(
    std::string name,
    std::span<const std::byte> image,
    uint64_t requestedBase
) {
    return modules_->LoadModule(std::move(name), image, requestedBase);
}

bool Emulator::UnloadModule(std::string_view name) {
    return modules_->UnloadModule(name);
}

void Emulator::SetModuleProvider(loader::ModuleProvider provider) {
    modules_->SetModuleProvider(std::move(provider));
}

void Emulator::SetExecutablePath(std::filesystem::path path) {
    guestThreads_->SetExecutablePath(path);
    guestLibraries_->SetExecutablePath(std::move(path));
}

loader::ModuleManager& Emulator::GetModuleManager() {
    return *modules_;
}

const loader::ModuleManager& Emulator::GetModuleManager() const {
    return *modules_;
}

void Emulator::Reset() {
    modules_->Reset();
    guestLibraries_->Reset();
    guestHeap_->Reset();
    unhandledExceptionFilter_ = 0;
    guestThreads_->Reset();
    kernelRuntime_.Memory().Reset();
    cpuState_.Reset();
    memory_.Clear();
}

}




