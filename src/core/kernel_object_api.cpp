#include "xse/kernel_object_api.hpp"
#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"
#include "xse/kernel_services.hpp"
#include "xse/import_dispatcher.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>

namespace xse::kernel {
namespace {

template<typename T>
bool WriteGuest(memory::GuestMemory& memory, uint64_t address, const T& value) {
    if (address == 0) return false;
    return memory.Write(address, std::as_bytes(std::span<const T>(&value, 1)));
}

template<typename T>
bool ReadGuest(memory::GuestMemory& memory, uint64_t address, T& value) {
    if (address == 0) return false;
    return memory.Read(address, std::as_writable_bytes(std::span<T>(&value, 1)));
}

constexpr NTSTATUS StatusInvalidParameter =
    static_cast<NTSTATUS>(0xC000000D);

constexpr NTSTATUS StatusInvalidHandle =
    static_cast<NTSTATUS>(0xC0000008);

constexpr NTSTATUS StatusUnsuccessful =
    static_cast<NTSTATUS>(0xC0000001);

}

void RegisterKernelObjectImports(Emulator& emulator, KernelServices& services) {
    const auto registerImport = [&emulator](const char* name, ImportDispatcher::Handler handler) {
        emulator.GetModuleManager().RegisterSystemImport("ntdll.dll", name, handler);
        emulator.RegisterImportApi(name, std::move(handler));
    };

    registerImport("NtCreateEvent",
        [&services](GuestCallContext& call) -> bool {
            const uint64_t outputHandle = call.Argument(0);
            const uint32_t eventType = static_cast<uint32_t>(call.Argument(3));
            const bool initialState = call.Argument(4) != 0;

            if (outputHandle == 0) return call.ReturnStatus(StatusInvalidParameter);

            const GuestHandle handle =
                services.CreateEvent(eventType == 0, initialState);

            if (handle == 0 || !WriteGuest(call.memory, outputHandle, handle)) {
                if (handle != 0) services.CloseHandle(handle);
                return call.ReturnStatus(StatusUnsuccessful);
            }

            return call.ReturnStatus(STATUS_SUCCESS);
        });

    registerImport("NtSetEvent",
        [&services](GuestCallContext& call) -> bool {
            return call.ReturnStatus(
                services.SetEvent(call.Argument(0)));
        });

    registerImport("NtClearEvent",
        [&services](GuestCallContext& call) -> bool {
            return call.ReturnStatus(
                services.ResetEvent(call.Argument(0)));
        });

    registerImport("NtPulseEvent",
        [&services](GuestCallContext& call) -> bool {
            return call.ReturnStatus(
                services.PulseEvent(call.Argument(0)));
        });

    registerImport("NtClose",
        [&services](GuestCallContext& call) -> bool {
            return call.ReturnStatus(
                services.CloseHandle(call.Argument(0)));
        });

    registerImport("NtCreateSemaphore",
        [&services](GuestCallContext& call) -> bool {
            const uint64_t outputHandle = call.Argument(0);
            const int32_t initialCount =
                static_cast<int32_t>(call.Argument(3));
            const int32_t maximumCount =
                static_cast<int32_t>(call.Argument(4));

            if (outputHandle == 0 ||
                initialCount < 0 ||
                maximumCount <= 0 ||
                initialCount > maximumCount) {
                return call.ReturnStatus(StatusInvalidParameter);
            }

            const GuestHandle handle =
                services.CreateSemaphore(initialCount, maximumCount);

            if (handle == 0 || !WriteGuest(call.memory, outputHandle, handle)) {
                if (handle != 0) services.CloseHandle(handle);
                return call.ReturnStatus(StatusUnsuccessful);
            }

            return call.ReturnStatus(STATUS_SUCCESS);
        });

    registerImport("NtReleaseSemaphore",
        [&services](GuestCallContext& call) -> bool {
            const GuestHandle handle = call.Argument(0);
            const int32_t releaseCount =
                static_cast<int32_t>(call.Argument(1));
            const uint64_t previousCountAddress = call.Argument(2);

            if (releaseCount <= 0)
                return call.ReturnStatus(StatusInvalidParameter);

            int32_t previousCount = 0;
            const NTSTATUS status = services.ReleaseSemaphore(
                handle, releaseCount,
                previousCountAddress ? &previousCount : nullptr);

            if (status == STATUS_SUCCESS && previousCountAddress &&
                !WriteGuest(call.memory, previousCountAddress, previousCount)) {
                return call.ReturnStatus(StatusInvalidParameter);
            }

            return call.ReturnStatus(status);
        });

    registerImport("NtDuplicateObject",
        [&services](GuestCallContext& call) -> bool {
            const uint64_t sourceProcess = call.Argument(0);
            const GuestHandle sourceHandle = call.Argument(1);
            const uint64_t targetProcess = call.Argument(2);
            const uint64_t targetHandleAddress = call.Argument(3);
            const uint32_t desiredAccess =
                static_cast<uint32_t>(call.Argument(4));
            const uint32_t options =
                static_cast<uint32_t>(call.Argument(6));

            const auto isCurrentProcess = [](uint64_t handle) {
                return handle == 0 || handle == UINT64_MAX;
            };

            if (!isCurrentProcess(sourceProcess) ||
                !isCurrentProcess(targetProcess)) {
                return call.ReturnStatus(STATUS_INVALID_HANDLE);
            }

            if (targetHandleAddress == 0) {
                return call.ReturnStatus(StatusInvalidParameter);
            }

            constexpr uint32_t DuplicateCloseSource = 0x1;
            constexpr uint32_t DuplicateSameAccess = 0x2;

            if ((options & ~(DuplicateCloseSource | DuplicateSameAccess)) != 0 ||
                (desiredAccess != 0 &&
                 (options & DuplicateSameAccess) == 0)) {
                return call.ReturnStatus(STATUS_ACCESS_DENIED);
            }

            GuestHandle duplicatedHandle = 0;
            const NTSTATUS status =
                services.DuplicateHandle(sourceHandle, &duplicatedHandle);

            if (status != STATUS_SUCCESS) {
                return call.ReturnStatus(status);
            }

            if (!WriteGuest(call.memory, targetHandleAddress, duplicatedHandle)) {
                services.CloseHandle(duplicatedHandle);
                return call.ReturnStatus(StatusInvalidParameter);
            }

            if ((options & DuplicateCloseSource) != 0) {
                services.CloseHandle(sourceHandle);
            }

            return call.ReturnStatus(STATUS_SUCCESS);
        });
    registerImport("NtCreateMutant",
        [&services](GuestCallContext& call) -> bool {
            const uint64_t outputHandle = call.Argument(0);
            if (outputHandle == 0)
                return call.ReturnStatus(StatusInvalidParameter);

            const GuestHandle handle = services.CreateMutant();

            if (handle == 0 || !WriteGuest(call.memory, outputHandle, handle)) {
                if (handle != 0) services.CloseHandle(handle);
                return call.ReturnStatus(StatusUnsuccessful);
            }

            return call.ReturnStatus(STATUS_SUCCESS);
        });

    registerImport("NtReleaseMutant",
        [&services](GuestCallContext& call) -> bool {
            return call.ReturnStatus(
                services.ReleaseMutant(
                    call.Argument(0),
                    services.Threads().CurrentThread()));
        });
}

}

