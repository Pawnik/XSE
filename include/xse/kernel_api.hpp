#pragma once

namespace xse {
class Emulator;
namespace kernel {
class KernelRuntime;
void RegisterKernelMemoryImports(Emulator& emulator, KernelRuntime& runtime);
}
}
