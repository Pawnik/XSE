#include "xse/emulator.hpp"
#include "xse/guest_crt.hpp"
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
      modules_(std::make_unique<loader::ModuleManager>(*this)) {
    runtime::RegisterGuestCRT(*this);
    kernel::RegisterKernelMemoryImports(*this, kernelRuntime_);
    kernel::RegisterKernelObjectImports(*this, kernelServices_);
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
    return interpreter_.Run(instructionLimit);
}

void Emulator::RegisterImportStub(uint64_t address) {
    interpreter_.RegisterImportStub(address);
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

loader::ModuleManager& Emulator::GetModuleManager() {
    return *modules_;
}

const loader::ModuleManager& Emulator::GetModuleManager() const {
    return *modules_;
}

void Emulator::Reset() {
    modules_->Reset();
    cpuState_.Reset();
    memory_.Clear();
}

}




