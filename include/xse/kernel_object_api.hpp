#pragma once

namespace xse {
class Emulator;
namespace kernel {
class KernelServices;
void RegisterKernelObjectImports(Emulator& emulator, KernelServices& services);
}
}
