#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <unordered_map>

namespace xse {
class Emulator;

namespace kernel {
struct GuestCallContext;
class KernelThreadManager;

class GuestLibraryRuntime {
public:
    GuestLibraryRuntime(Emulator& emulator, KernelThreadManager& threads);

    void SetExecutablePath(std::filesystem::path path);
    void SetExecutableBase(uint64_t base) noexcept;
    void Reset();

private:
    struct VirtualModule {
        std::string name;
        uint32_t explicitLoads = 0;
    };

    bool Fail(GuestCallContext& call, uint32_t error);
    bool LoadLibrary(GuestCallContext& call, bool wide, bool extended);
    bool GetModuleHandle(GuestCallContext& call, bool wide);
    bool GetModuleFileName(GuestCallContext& call, bool wide);
    bool GetProcAddress(GuestCallContext& call);
    bool FreeLibrary(GuestCallContext& call);
    uint64_t VirtualHandle(const std::string& name);

    Emulator& emulator_;
    KernelThreadManager& threads_;
    std::filesystem::path executablePath_;
    uint64_t executableBase_ = 0;
    std::unordered_map<uint64_t, VirtualModule> virtualModules_;
};

} // namespace kernel
} // namespace xse
