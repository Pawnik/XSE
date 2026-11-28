#include "xse/kernel_object_api.hpp"
#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"
#include "xse/kernel_services.hpp"
#include "xse/import_dispatcher.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>
#include <string>
#include <string_view>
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

constexpr uint32_t ErrorFileNotFound = 2;
constexpr uint32_t ErrorInvalidHandle = 6;
constexpr uint32_t ErrorNotEnoughMemory = 8;
constexpr uint32_t ErrorInvalidParameter = 87;
constexpr uint32_t ErrorMoreData = 234;
constexpr uint64_t LocalMachine = 0xFFFFFFFF80000002ull;
constexpr uint32_t LockhartConsoleMode = 0x60;

bool RegistryNameMatches(std::wstring_view name, std::wstring_view expected) {
    const auto lower = [](wchar_t c) { return c >= L'A' && c <= L'Z' ? c + (L'a' - L'A') : c; };
    return std::ranges::equal(name, expected, {}, lower, lower);
}

void RegisterGuestRegistry(Emulator& emulator, KernelObjectManager& objects) {
    auto& modules = emulator.GetModuleManager();
    modules.RegisterSystemImport("advapi32.dll", "RegOpenKeyW", [&objects](GuestCallContext& call) {
        const auto root = call.Argument(0);
        const auto subkey = call.Argument(1);
        const auto output = call.Argument(2);
        if (root != LocalMachine && root != static_cast<uint32_t>(LocalMachine)) {
            return call.Return(ErrorInvalidHandle);
        }
        std::wstring name;
        if (output == 0 || (subkey != 0 && !call.ReadString(subkey, name))) {
            return call.Return(ErrorInvalidParameter);
        }
        const auto returnRoot = [&] {
            return call.Return(WriteGuest(call.memory, output, root) ? 0 : ErrorInvalidParameter);
        };
        if (name.empty()) {
            return returnRoot();
        }
        if (!RegistryNameMatches(name, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\OEM")) {
            return call.Return(ErrorFileNotFound);
        }
        GuestHandle handle = 0;
        try {
            handle = objects.Insert(std::make_shared<KernelObject>(ObjectType::RegistryKey));
        } catch (const std::bad_alloc&) {
            return call.Return(ErrorNotEnoughMemory);
        }
        if (handle == 0) {
            return call.Return(ErrorNotEnoughMemory);
        }
        if (!WriteGuest(call.memory, output, handle)) {
            objects.Close(handle);
            return call.Return(ErrorInvalidParameter);
        }
        return call.Return(0);
    });
    modules.RegisterSystemImport("advapi32.dll", "RegQueryValueExW", [&objects](GuestCallContext& call) {
        const auto key = objects.Reference(call.Argument(0));
        if (!key || key->Type() != ObjectType::RegistryKey) {
            return call.Return(ErrorInvalidHandle);
        }
        std::wstring name;
        const auto value = call.Argument(1);
        if (call.Argument(2) != 0 || (value != 0 && !call.ReadString(value, name))) {
            return call.Return(ErrorInvalidParameter);
        }
        if (!RegistryNameMatches(name, L"ConsoleMode")) {
            return call.Return(ErrorFileNotFound);
        }
        const auto type = call.Argument(3);
        const auto data = call.Argument(4);
        const auto byteCount = call.Argument(5);
        uint32_t capacity = 0;
        if (data != 0 && !ReadGuest(call.memory, byteCount, capacity)) {
            return call.Return(ErrorInvalidParameter);
        }
        constexpr uint32_t RegistryDword = 4;
        constexpr uint32_t required = sizeof(LockhartConsoleMode);
        if ((type != 0 && !WriteGuest(call.memory, type, RegistryDword)) ||
            (byteCount != 0 && !WriteGuest(call.memory, byteCount, required))) {
            return call.Return(ErrorInvalidParameter);
        }
        if (data == 0) {
            return call.Return(0);
        }
        if (capacity < required) {
            return call.Return(ErrorMoreData);
        }
        return call.Return(WriteGuest(call.memory, data, LockhartConsoleMode) ? 0 : ErrorInvalidParameter);
    });
    modules.RegisterSystemImport("advapi32.dll", "RegCloseKey", [&objects](GuestCallContext& call) {
        const auto handle = call.Argument(0);
        if (handle == LocalMachine || handle == static_cast<uint32_t>(LocalMachine)) {
            return call.Return(0);
        }
        const auto key = objects.Reference(handle);
        return call.Return(key && key->Type() == ObjectType::RegistryKey && objects.Close(handle)
            ? 0 : ErrorInvalidHandle);
    });
}

}

void RegisterKernelObjectImports(Emulator& emulator, KernelServices& services) {
    RegisterGuestRegistry(emulator, services.Objects());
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

