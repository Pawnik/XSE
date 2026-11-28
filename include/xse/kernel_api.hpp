#pragma once

namespace xse {
class Emulator;
namespace cpu { class CPUInterpreter; }
namespace kernel {
class KernelRuntime;
class KernelThreadManager;
void RegisterKernelMemoryImports(Emulator& emulator, KernelRuntime& runtime);
void RegisterKernelPerformanceImports(Emulator& emulator);
void RegisterKernelProcessImports(Emulator& emulator, KernelThreadManager& threads);
void RegisterKernelUnwindImports(Emulator& emulator, cpu::CPUInterpreter& interpreter);
void RegisterInterlockedListImports(Emulator& emulator);
}
}
