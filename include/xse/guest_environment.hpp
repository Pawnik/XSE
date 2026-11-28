#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <vector>

namespace xse {
class Emulator;

namespace kernel {

class GuestEnvironment {
public:
    struct Initializer {
        uint64_t address;
        uint64_t image;
        bool dllEntryPoint;
    };

    explicit GuestEnvironment(Emulator& emulator);

    void SetExecutablePath(std::filesystem::path path);
    void SetExecutableBase(uint64_t base) noexcept;
    bool Initialize();
    uint64_t AttachThread(uint32_t id, uint64_t stackBase, uint64_t stackSize);
    std::span<const Initializer> Initializers() const noexcept;
    void Reset();

    static constexpr uint64_t LastErrorOffset = 0x68;

private:
    struct TlsTemplate {
        uint64_t offset = 0;
        uint64_t alignment = 0;
        uint64_t size = 0;
        std::vector<std::byte> data;
    };

    Emulator& emulator_;
    std::filesystem::path executablePath_;
    uint64_t executableBase_ = 0;
    uint64_t processEnvironment_ = 0;
    uint64_t commandLineA_ = 0;
    uint64_t commandLineW_ = 0;
    uint64_t commandLineEndA_ = 0;
    uint64_t narrowCrt_ = 0;
    uint64_t threadEnvironmentSize_ = 0;
    std::vector<TlsTemplate> tls_;
    std::vector<Initializer> initializers_;
};

} // namespace kernel
} // namespace xse
