#pragma once

#include "xse/cpu_state.hpp"
#include "xse/guest_memory.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace xse::kernel {

struct GuestCallContext {
    cpu::CPUState& cpu;
    memory::GuestMemory& memory;

    uint64_t Argument(uint32_t index) const;
    bool ReadArgument(uint32_t index, void* output, uint64_t size) const;
    bool WriteArgument(uint32_t index, const void* input, uint64_t size);
    bool ReadString(uint64_t address, std::string& output,
                    uint64_t maximumLength = 4096) const;
    bool ReadString(uint64_t address, std::wstring& output,
                    uint64_t maximumLength = 4096) const;

    bool Return(uint64_t value);
    bool ReturnStatus(int32_t status);
};

class ImportDispatcher {
public:
    using Handler = std::function<bool(GuestCallContext&)>;

    void Register(std::string name, Handler handler);
    bool Unregister(std::string_view name);

    bool Dispatch(
        std::string_view name,
        cpu::CPUState& cpu,
        memory::GuestMemory& memory
    ) const;

    bool Contains(std::string_view name) const;
    size_t Size() const;

private:
    std::unordered_map<std::string, Handler> handlers_;
};

}
