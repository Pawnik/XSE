#include "xse/import_dispatcher.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <span>
#include <utility>

namespace xse::kernel {

namespace {

constexpr uint64_t STACK_ARGUMENT_BASE = 0x28;
constexpr uint64_t MAX_GUEST_STRING = 4096;

bool AddOverflow(uint64_t a, uint64_t b, uint64_t& result) {
    if (b > UINT64_MAX - a) {
        return true;
    }

    result = a + b;
    return false;
}

}

uint64_t GuestCallContext::Argument(uint32_t index) const {
    switch (index) {
    case 0:
        return cpu.ReadRegister(cpu::GPR::RCX, cpu::RegisterWidth::Qword);
    case 1:
        return cpu.ReadRegister(cpu::GPR::RDX, cpu::RegisterWidth::Qword);
    case 2:
        return cpu.ReadRegister(cpu::GPR::R8, cpu::RegisterWidth::Qword);
    case 3:
        return cpu.ReadRegister(cpu::GPR::R9, cpu::RegisterWidth::Qword);
    default: {
        const uint64_t stack = cpu.ReadRegister(
            cpu::GPR::RSP,
            cpu::RegisterWidth::Qword
        );

        uint64_t offset = 0;
        uint64_t address = 0;

        if (index - 4 > (UINT64_MAX - STACK_ARGUMENT_BASE) / 8) {
            return 0;
        }

        offset = STACK_ARGUMENT_BASE +
                 static_cast<uint64_t>(index - 4) * 8;

        if (AddOverflow(stack, offset, address)) {
            return 0;
        }

        uint64_t value = 0;

        if (!memory.Read(
            address,
            std::span<std::byte>(
                reinterpret_cast<std::byte*>(&value),
                sizeof(value)
            )
        )) {
            return 0;
        }

        return value;
    }
    }
}

bool GuestCallContext::ReadArgument(
    uint32_t index,
    void* output,
    uint64_t size
) const {
    if ((!output && size != 0) ||
        size > static_cast<uint64_t>(
            std::numeric_limits<size_t>::max()
        )) {
        return false;
    }

    const uint64_t address = Argument(index);

    if (address == 0 && size != 0) {
        return false;
    }

    return memory.Read(
        address,
        std::span<std::byte>(
            static_cast<std::byte*>(output),
            static_cast<size_t>(size)
        )
    );
}

bool GuestCallContext::WriteArgument(
    uint32_t index,
    const void* input,
    uint64_t size
) {
    if ((!input && size != 0) ||
        size > static_cast<uint64_t>(
            std::numeric_limits<size_t>::max()
        )) {
        return false;
    }

    const uint64_t address = Argument(index);

    if (address == 0 && size != 0) {
        return false;
    }

    return memory.Write(
        address,
        std::span<const std::byte>(
            static_cast<const std::byte*>(input),
            static_cast<size_t>(size)
        )
    );
}

template<typename Character>
static bool ReadGuestString(
    const memory::GuestMemory& memory,
    uint64_t address,
    std::basic_string<Character>& output,
    uint64_t maximumLength
) {
    output.clear();

    if (address == 0 || maximumLength == 0 ||
        maximumLength > MAX_GUEST_STRING) {
        return false;
    }

    output.reserve(static_cast<size_t>(maximumLength));

    for (uint64_t i = 0; i < maximumLength; ++i) {
        uint64_t current = 0;

        if (AddOverflow(address, i * sizeof(Character), current)) {
            return false;
        }

        Character character = 0;

        if (!memory.Read(
            current,
            std::span<std::byte>(
                reinterpret_cast<std::byte*>(&character),
                sizeof(character)
            )
        )) {
            return false;
        }

        if (character == '\0') {
            return true;
        }

        output.push_back(character);
    }

    output.clear();
    return false;
}

bool GuestCallContext::ReadString(uint64_t address, std::string& output, uint64_t maximumLength) const {
    return ReadGuestString(memory, address, output, maximumLength);
}

bool GuestCallContext::ReadString(uint64_t address, std::wstring& output, uint64_t maximumLength) const {
    return ReadGuestString(memory, address, output, maximumLength);
}

bool GuestCallContext::Return(uint64_t value) {
    const uint64_t stack = cpu.ReadRegister(
        cpu::GPR::RSP,
        cpu::RegisterWidth::Qword
    );

    uint64_t returnAddress = 0;

    if (!memory.Read(
        stack,
        std::span<std::byte>(
            reinterpret_cast<std::byte*>(&returnAddress),
            sizeof(returnAddress)
        )
    )) {
        return false;
    }

    if (stack > UINT64_MAX - sizeof(uint64_t)) {
        return false;
    }

    cpu.WriteRegister(
        cpu::GPR::RAX,
        cpu::RegisterWidth::Qword,
        value
    );

    cpu.WriteRegister(
        cpu::GPR::RSP,
        cpu::RegisterWidth::Qword,
        stack + sizeof(uint64_t)
    );

    cpu.SetRIP(returnAddress);
    return true;
}

bool GuestCallContext::ReturnStatus(int32_t status) {
    return Return(static_cast<uint64_t>(
        static_cast<int64_t>(status)
    ));
}

void ImportDispatcher::Register(
    std::string name,
    Handler handler
) {
    if (name.empty() || !handler) {
        return;
    }

    handlers_.insert_or_assign(
        std::move(name),
        std::move(handler)
    );
}

bool ImportDispatcher::Unregister(std::string_view name) {
    return handlers_.erase(std::string(name)) != 0;
}

bool ImportDispatcher::Dispatch(
    std::string_view name,
    cpu::CPUState& cpuState,
    memory::GuestMemory& memory
) const {
    const auto it = handlers_.find(std::string(name));

    if (it == handlers_.end()) {
        return false;
    }

    GuestCallContext context{cpuState, memory};
    return it->second(context);
}

bool ImportDispatcher::Contains(std::string_view name) const {
    return handlers_.contains(std::string(name));
}

size_t ImportDispatcher::Size() const {
    return handlers_.size();
}

}
