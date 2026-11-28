#include "xse/kernel_api.hpp"
#include "xse/emulator.hpp"
#include "xse/kernel_runtime.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

namespace xse::kernel {
namespace {

constexpr uint64_t MaximumTransfer = 256ull * 1024ull * 1024ull;

template<typename T>
bool ReadGuest(
    memory::GuestMemory& memory,
    uint64_t address,
    T& value
) {
    return address != 0 && memory.Read(
        address,
        std::span<std::byte>(
            reinterpret_cast<std::byte*>(&value),
            sizeof(T)
        )
    );
}

template<typename T>
bool WriteGuest(
    memory::GuestMemory& memory,
    uint64_t address,
    const T& value
) {
    return address != 0 && memory.Write(
        address,
        std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(&value),
            sizeof(T)
        )
    );
}

bool CurrentProcess(uint64_t handle) {
    return handle == 0 || handle == UINT64_MAX;
}

void Register(
    Emulator& emulator,
    const char* name,
    ImportDispatcher::Handler handler
) {
    emulator.RegisterImportApi(name, std::move(handler));
}

}

void RegisterKernelMemoryImports(
    Emulator& emulator,
    KernelRuntime& runtime
) {
    KernelMemory& memory = runtime.Memory();

    Register(emulator, "NtAllocateVirtualMemory",
        [&memory](GuestCallContext& c) {
            if (!CurrentProcess(c.Argument(0)))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            uint64_t base = 0;
            uint64_t size = 0;

            if (!ReadGuest(c.memory, c.Argument(1), base) ||
                !ReadGuest(c.memory, c.Argument(3), size))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            const NTSTATUS status = memory.NtAllocateVirtualMemory(
                &base, &size,
                static_cast<uint32_t>(c.Argument(4)),
                static_cast<uint32_t>(c.Argument(5))
            );

            if (status == STATUS_SUCCESS &&
                (!WriteGuest(c.memory, c.Argument(1), base) ||
                 !WriteGuest(c.memory, c.Argument(3), size)))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            return c.ReturnStatus(status);
        });

    Register(emulator, "NtFreeVirtualMemory",
        [&memory](GuestCallContext& c) {
            if (!CurrentProcess(c.Argument(0)))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            uint64_t base = 0;
            uint64_t size = 0;

            if (!ReadGuest(c.memory, c.Argument(1), base) ||
                !ReadGuest(c.memory, c.Argument(2), size))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            const NTSTATUS status = memory.NtFreeVirtualMemory(
                &base, &size,
                static_cast<uint32_t>(c.Argument(3))
            );

            if (status == STATUS_SUCCESS &&
                (!WriteGuest(c.memory, c.Argument(1), base) ||
                 !WriteGuest(c.memory, c.Argument(2), size)))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            return c.ReturnStatus(status);
        });

    Register(emulator, "NtProtectVirtualMemory",
        [&memory](GuestCallContext& c) {
            if (!CurrentProcess(c.Argument(0)))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            uint64_t base = 0;
            uint64_t size = 0;
            uint32_t oldProtection = 0;

            if (!ReadGuest(c.memory, c.Argument(1), base) ||
                !ReadGuest(c.memory, c.Argument(2), size))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            const NTSTATUS status = memory.NtProtectVirtualMemory(
                &base, &size,
                static_cast<uint32_t>(c.Argument(3)),
                &oldProtection
            );

            if (status == STATUS_SUCCESS &&
                (!WriteGuest(c.memory, c.Argument(1), base) ||
                 !WriteGuest(c.memory, c.Argument(2), size) ||
                 !WriteGuest(c.memory, c.Argument(4), oldProtection)))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            return c.ReturnStatus(status);
        });

    Register(emulator, "NtQueryVirtualMemory",
        [&memory](GuestCallContext& c) {
            if (!CurrentProcess(c.Argument(0)) ||
                c.Argument(2) != 0 ||
                c.Argument(4) < sizeof(MemoryBasicInformation))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            MemoryBasicInformation information{};

            const NTSTATUS status = memory.NtQueryVirtualMemory(
                c.Argument(1), &information
            );

            if (status != STATUS_SUCCESS)
                return c.ReturnStatus(status);

            if (!c.memory.Write(
                c.Argument(3),
                std::span<const std::byte>(
                    reinterpret_cast<const std::byte*>(&information),
                    sizeof(information)
                )
            ))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            if (c.Argument(5) != 0) {
                const uint64_t returned = sizeof(information);
                if (!WriteGuest(c.memory, c.Argument(5), returned))
                    return c.ReturnStatus(STATUS_ACCESS_VIOLATION);
            }

            return c.ReturnStatus(STATUS_SUCCESS);
        });

    Register(emulator, "NtReadVirtualMemory",
        [&memory](GuestCallContext& c) {
            if (!CurrentProcess(c.Argument(0)))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            const uint64_t remote = c.Argument(1);
            const uint64_t destination = c.Argument(2);
            const uint64_t size = c.Argument(3);

            if (size > MaximumTransfer ||
                size > static_cast<uint64_t>(
                    std::numeric_limits<size_t>::max()))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            std::vector<std::byte> buffer(static_cast<size_t>(size));

            const NTSTATUS status = memory.NtReadVirtualMemory(
                remote, buffer.data(), size
            );

            if (status != STATUS_SUCCESS)
                return c.ReturnStatus(status);

            if (!c.memory.Write(destination, buffer))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            if (c.Argument(4) != 0 &&
                !WriteGuest(c.memory, c.Argument(4), size))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            return c.ReturnStatus(STATUS_SUCCESS);
        });

    Register(emulator, "NtWriteVirtualMemory",
        [&memory](GuestCallContext& c) {
            if (!CurrentProcess(c.Argument(0)))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            const uint64_t remote = c.Argument(1);
            const uint64_t source = c.Argument(2);
            const uint64_t size = c.Argument(3);

            if (size > MaximumTransfer ||
                size > static_cast<uint64_t>(
                    std::numeric_limits<size_t>::max()))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            std::vector<std::byte> buffer(static_cast<size_t>(size));

            if (!c.memory.Read(source, buffer))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            const NTSTATUS status = memory.NtWriteVirtualMemory(
                remote, buffer.data(), size
            );

            if (status != STATUS_SUCCESS)
                return c.ReturnStatus(status);

            if (c.Argument(4) != 0 &&
                !WriteGuest(c.memory, c.Argument(4), size))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            return c.ReturnStatus(STATUS_SUCCESS);
        });

    Register(emulator, "NtAllocateVirtualMemory",
        [&memory](GuestCallContext& c) {
            if (!CurrentProcess(c.Argument(0)))
                return c.ReturnStatus(STATUS_INVALID_PARAMETER);

            uint64_t base = 0;
            uint64_t size = 0;

            if (!ReadGuest(c.memory, c.Argument(1), base) ||
                !ReadGuest(c.memory, c.Argument(3), size))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            const NTSTATUS status = memory.NtAllocateVirtualMemory(
                &base, &size,
                static_cast<uint32_t>(c.Argument(4)),
                static_cast<uint32_t>(c.Argument(5))
            );

            if (status == STATUS_SUCCESS &&
                (!WriteGuest(c.memory, c.Argument(1), base) ||
                 !WriteGuest(c.memory, c.Argument(3), size)))
                return c.ReturnStatus(STATUS_ACCESS_VIOLATION);

            return c.ReturnStatus(status);
        });
}

}
