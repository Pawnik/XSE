#include "xse/kernel_api.hpp"
#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"
#include "xse/kernel_runtime.hpp"
#include "xse/kernel_threads.hpp"

#include <atomic>
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <system_error>
#include <string>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <random>
#include <span>
#include <utility>

#include <thread>
#include <vector>

namespace xse::kernel {
namespace {

constexpr uint64_t MaximumTransfer = 256ull * 1024ull * 1024ull;

struct StartupInfoW {
    uint32_t size = 104;
    uint32_t padding = 0;
    uint64_t reserved = 0;
    uint64_t desktop = 0;
    uint64_t title = 0;
    uint32_t x = 0;
    uint32_t y = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    uint32_t consoleWidth = 0;
    uint32_t consoleHeight = 0;
    uint32_t fillAttribute = 0;
    uint32_t flags = 0;
    uint16_t showWindow = 0;
    uint16_t reservedLength = 0;
    uint32_t reservedPadding = 0;
    uint64_t reservedData = 0;
    GuestHandle input = 0;
    GuestHandle output = 0;
    GuestHandle error = 0;
};
static_assert(sizeof(StartupInfoW) == 104 && offsetof(StartupInfoW, input) == 80);

struct SListHeader {
    uint64_t depthAndSequence = 0;
    uint64_t nextAndFlags = 1;

    uint64_t First() const { return nextAndFlags & ~uint64_t(15); }
    uint16_t Depth() const { return static_cast<uint16_t>(depthAndSequence); }
    void Update(uint64_t next, uint16_t depth) {
        depthAndSequence = ((depthAndSequence + 0x10000) & ~uint64_t(0xFFFF)) | depth;
        nextAndFlags = next | (nextAndFlags & 15);
    }
};

std::mutex g_guestAtomicMutex;

template<typename T, typename Operation>
void RegisterAtomicImport(
    loader::ModuleManager& modules,
    const char* library,
    const char* name,
    Operation operation,
    bool returnsNewValue = false
) {
    const auto handler = [operation, returnsNewValue](GuestCallContext& call) {
        const uint64_t address = call.Argument(0);
        if (!address || address % alignof(T) != 0)
            return false;

        std::lock_guard lock(g_guestAtomicMutex);

        T original{};
        if (!call.memory.Read(address, std::as_writable_bytes(std::span(&original, 1))))
            return false;

        const T a = static_cast<T>(call.Argument(1));
        const T b = static_cast<T>(call.Argument(2));
        const T updated = operation(original, a, b);

        if (updated != original &&
            !call.memory.Write(address, std::as_bytes(std::span(&updated, 1))))
            return false;

        std::atomic_thread_fence(std::memory_order_seq_cst);
        return call.Return(static_cast<uint64_t>(
            returnsNewValue ? updated : original));
    };

    modules.RegisterSystemImport(library, name, handler);
    for (const char* suffix : {"Acquire", "Release", "NoFence"})
        modules.RegisterSystemImport(library, std::string(name) + suffix, handler);
}

void RegisterAtomicFamily(loader::ModuleManager& modules, const char* library) {
    using U32 = uint32_t;
    using U64 = uint64_t;

#define XSE_ATOMIC32(name, expression, newValue) \
    RegisterAtomicImport<U32>(modules, library, name, \
        [](U32 oldValue, U32 a, U32 b) { return (expression); }, newValue)

#define XSE_ATOMIC64(name, expression, newValue) \
    RegisterAtomicImport<U64>(modules, library, name, \
        [](U64 oldValue, U64 a, U64 b) { return (expression); }, newValue)

    XSE_ATOMIC32("InterlockedCompareExchange",
        oldValue == b ? a : oldValue, false);
    XSE_ATOMIC32("InterlockedExchange", a, false);
    XSE_ATOMIC32("InterlockedExchangeAdd", oldValue + a, false);
    XSE_ATOMIC32("InterlockedIncrement", oldValue + 1, true);
    XSE_ATOMIC32("InterlockedDecrement", oldValue - 1, true);
    XSE_ATOMIC32("InterlockedAdd", oldValue + a, true);
    XSE_ATOMIC32("InterlockedAnd", oldValue & a, false);
    XSE_ATOMIC32("InterlockedOr", oldValue | a, false);
    XSE_ATOMIC32("InterlockedXor", oldValue ^ a, false);

    XSE_ATOMIC64("InterlockedCompareExchange64",
        oldValue == b ? a : oldValue, false);
    XSE_ATOMIC64("InterlockedExchange64", a, false);
    XSE_ATOMIC64("InterlockedExchangeAdd64", oldValue + a, false);
    XSE_ATOMIC64("InterlockedIncrement64", oldValue + 1, true);
    XSE_ATOMIC64("InterlockedDecrement64", oldValue - 1, true);
    XSE_ATOMIC64("InterlockedAdd64", oldValue + a, true);
    XSE_ATOMIC64("InterlockedAnd64", oldValue & a, false);
    XSE_ATOMIC64("InterlockedOr64", oldValue | a, false);
    XSE_ATOMIC64("InterlockedXor64", oldValue ^ a, false);

    XSE_ATOMIC64("InterlockedCompareExchangePointer",
        oldValue == b ? a : oldValue, false);
    XSE_ATOMIC64("InterlockedExchangePointer", a, false);

#undef XSE_ATOMIC32
#undef XSE_ATOMIC64

    modules.RegisterSystemImport(library, "MemoryBarrier",
        [](GuestCallContext& call) {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            return call.Return(0);
        });

    modules.RegisterSystemImport(library, "FlushProcessWriteBuffers",
        [](GuestCallContext& call) {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            return call.Return(0);
        });
}
uint64_t DetectProcessorFeatures() {
    // The default Unicorn x86-64 model also backs the guest interpreter.
    uc_engine* raw = nullptr;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &raw) != UC_ERR_OK) {
        return 0;
    }
    const std::unique_ptr<uc_engine, decltype(&uc_close)> engine(raw, uc_close);
    constexpr uint64_t address = 0x10000;
    constexpr uint8_t probe[]{0x0F, 0xA2, 0x0F, 0x01, 0xD0}; // CPUID; XGETBV
    if (uc_mem_map(raw, address, 4096, UC_PROT_READ | UC_PROT_EXEC) != UC_ERR_OK ||
        uc_mem_write(raw, address, probe, sizeof(probe)) != UC_ERR_OK) {
        return 0;
    }

    struct Cpuid {
        uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    };
    const auto query = [&](uint32_t leaf) {
        uint32_t subleaf = 0;
        Cpuid result;
        if (uc_reg_write(raw, UC_X86_REG_EAX, &leaf) != UC_ERR_OK ||
            uc_reg_write(raw, UC_X86_REG_ECX, &subleaf) != UC_ERR_OK ||
            uc_emu_start(raw, address, address + 2, 0, 1) != UC_ERR_OK ||
            uc_reg_read(raw, UC_X86_REG_EAX, &result.eax) != UC_ERR_OK ||
            uc_reg_read(raw, UC_X86_REG_EBX, &result.ebx) != UC_ERR_OK ||
            uc_reg_read(raw, UC_X86_REG_ECX, &result.ecx) != UC_ERR_OK ||
            uc_reg_read(raw, UC_X86_REG_EDX, &result.edx) != UC_ERR_OK) {
            return Cpuid{};
        }
        return result;
    };
    const auto maximum = query(0).eax;
    if (maximum < 1) {
        return 0;
    }
    const auto standard = query(1);
    const auto extended = query(0x80000000).eax >= 0x80000001 ? query(0x80000001) : Cpuid{};
    const auto structured = maximum >= 7 ? query(7) : Cpuid{};
    const auto bit = [](uint32_t value, unsigned index) { return (value & (1u << index)) != 0; };

    const bool xsave = bit(standard.ecx, 26) && bit(standard.ecx, 27);
    uint32_t xcr0 = 0;
    uint32_t zero = 0;
    if (xsave && uc_reg_write(raw, UC_X86_REG_ECX, &zero) == UC_ERR_OK &&
        uc_emu_start(raw, address + 2, address + sizeof(probe), 0, 1) == UC_ERR_OK) {
        if (uc_reg_read(raw, UC_X86_REG_EAX, &xcr0) != UC_ERR_OK) {
            xcr0 = 0;
        }
    }
    const bool avx = bit(standard.ecx, 28) && (xcr0 & 0x06) == 0x06;
    uint64_t cr4 = 0;
    uc_reg_read(raw, UC_X86_REG_CR4, &cr4);

    // Map the Win32 PF_* selectors to the guest CPU and execution environment.
    uint64_t supported = 0;
    const auto add = [&](unsigned feature, bool available) {
        supported |= static_cast<uint64_t>(available) << feature;
    };
    add(2, bit(standard.edx, 8));       // PF_COMPARE_EXCHANGE_DOUBLE
    add(3, bit(standard.edx, 23));      // PF_MMX_INSTRUCTIONS_AVAILABLE
    add(6, bit(standard.edx, 25));      // PF_XMMI_INSTRUCTIONS_AVAILABLE
    add(7, bit(extended.edx, 31));      // PF_3DNOW_INSTRUCTIONS_AVAILABLE
    add(8, bit(standard.edx, 4));       // PF_RDTSC_INSTRUCTION_AVAILABLE
    add(9, true);                      // PF_PAE_ENABLED, x86-64 guest
    add(10, bit(standard.edx, 26));     // PF_XMMI64_INSTRUCTIONS_AVAILABLE
    add(12, true);                     // PF_NX_ENABLED, guest execute permissions
    add(13, bit(standard.ecx, 0));      // PF_SSE3_INSTRUCTIONS_AVAILABLE
    add(14, bit(standard.ecx, 13));     // PF_COMPARE_EXCHANGE128
    add(17, xsave);                    // PF_XSAVE_ENABLED
    add(22, bit(structured.ebx, 0) && bit(static_cast<uint32_t>(cr4), 16)); // PF_RDWRFSGSBASE_AVAILABLE
    add(28, bit(standard.ecx, 30));     // PF_RDRAND_INSTRUCTION_AVAILABLE
    add(32, bit(extended.edx, 27));     // PF_RDTSCP_INSTRUCTION_AVAILABLE
    add(33, bit(structured.ecx, 22));   // PF_RDPID_INSTRUCTION_AVAILABLE
    add(35, bit(extended.ecx, 29));     // PF_MONITORX_INSTRUCTION_AVAILABLE
    add(36, bit(standard.ecx, 9));      // PF_SSSE3_INSTRUCTIONS_AVAILABLE
    add(37, bit(standard.ecx, 19));     // PF_SSE4_1_INSTRUCTIONS_AVAILABLE
    add(38, bit(standard.ecx, 20));     // PF_SSE4_2_INSTRUCTIONS_AVAILABLE
    add(39, avx);                      // PF_AVX_INSTRUCTIONS_AVAILABLE
    add(40, avx && bit(structured.ebx, 5)); // PF_AVX2_INSTRUCTIONS_AVAILABLE
    add(41, avx && bit(structured.ebx, 16) && (xcr0 & 0xE0) == 0xE0); // PF_AVX512F_INSTRUCTIONS_AVAILABLE
    add(42, bit(structured.ebx, 9));    // PF_ERMS_AVAILABLE
    add(60, bit(structured.ebx, 8));    // PF_BMI2_INSTRUCTIONS_AVAILABLE
    add(61, bit(structured.ecx, 28));   // PF_MOVDIR64B_INSTRUCTION_AVAILABLE
    return supported;
}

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
    emulator.GetModuleManager().RegisterSystemImport("ntdll.dll", name, handler);
    emulator.RegisterImportApi(name, std::move(handler));
}

} // namespace

void RegisterKernelPerformanceImports(Emulator& emulator) {
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    auto& modules = emulator.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-profile-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-sysinfo-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-sysinfo-l1-2-0", "kernelbase.dll");

    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(library, "GetTickCount64", [start](GuestCallContext& call) {
            const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                Clock::now() - start
            ).count();
            return call.Return(static_cast<uint64_t>(milliseconds));
        });
        modules.RegisterSystemImport(library, "GetTickCount", [start](GuestCallContext& call) {
            const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                Clock::now() - start
            ).count();
            return call.Return(static_cast<uint32_t>(milliseconds));
        });        const auto fileTime = [](GuestCallContext& call) {
            using FileTimeTicks = std::chrono::duration<int64_t, std::ratio<1, 10'000'000>>;
            constexpr auto EpochOffset = std::chrono::seconds(11'644'473'600LL);
            const auto unixTime = std::chrono::duration_cast<FileTimeTicks>(
                std::chrono::system_clock::now().time_since_epoch()
            );
            const uint64_t ticks = (unixTime + std::chrono::duration_cast<FileTimeTicks>(EpochOffset)).count();
            const uint32_t parts[] = {
                static_cast<uint32_t>(ticks), static_cast<uint32_t>(ticks >> 32)
            };
            return call.WriteArgument(0, parts, sizeof(parts)) && call.Return(0);
        };
        modules.RegisterSystemImport(library, "GetSystemTimeAsFileTime", fileTime);
        modules.RegisterSystemImport(library, "GetSystemTimePreciseAsFileTime", fileTime);
        modules.RegisterSystemImport(library, "QueryPerformanceCounter", [start](GuestCallContext& call) {
            const int64_t ticks = std::chrono::duration_cast<std::chrono::nanoseconds>(
                Clock::now() - start
            ).count();
            return call.WriteArgument(0, &ticks, sizeof(ticks)) && call.Return(1);
        });
        modules.RegisterSystemImport(library, "QueryPerformanceFrequency", [](GuestCallContext& call) {
            constexpr int64_t frequency = std::chrono::nanoseconds::period::den;
            return call.WriteArgument(0, &frequency, sizeof(frequency)) && call.Return(1);
        });
    }
}

void RegisterKernelProcessImports(Emulator& emulator, KernelThreadManager& threads) {
    constexpr GuestHandle ProcessHandle = UINT64_MAX;
    constexpr uint32_t ProcessId = 0x1000;
    constexpr uint32_t ErrorInvalidHandle = 6;
    constexpr uint32_t ErrorNoAccess = 998;
    auto& modules = emulator.GetModuleManager();
    for (const auto* contract : {
        "api-ms-win-core-processthreads-l1-1-0",
        "api-ms-win-core-processthreads-l1-1-1",
        "api-ms-win-core-processthreads-l1-1-2",
        "api-ms-win-core-processtopology-l1-1-0",
        "api-ms-win-core-errorhandling-l1-1-0",
    }) {
        modules.RegisterApiSet(contract, "kernelbase.dll");
    }
    modules.RegisterApiSet("api-ms-win-core-util-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet(
        "api-ms-win-core-psm-appnotify-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-psm-appnotify-l1-1-1", "kernelbase.dll");
    // Basic Winsock initialization and lifecycle.
    static std::atomic<uint32_t> winsockStartupCount{0};
    static thread_local int32_t winsockLastError = 0;

    struct GuestWSAData {
        uint16_t version = 0x0202;
        uint16_t highVersion = 0x0202;
        uint16_t maxSockets = 0xFFFF;
        uint16_t maxUdpDg = 0xFFFF;
        uint64_t vendorInfo = 0;
        char description[257]{};
        char systemStatus[129]{};
    };
    static_assert(sizeof(GuestWSAData) == 408);
    static_assert(offsetof(GuestWSAData, vendorInfo) == 8);
    static_assert(offsetof(GuestWSAData, description) == 16);

    const auto wsaStartup = [](GuestCallContext& call) {
        constexpr uint32_t WSAEFAULT = 10014;
        constexpr uint32_t WSAVERNOTSUPPORTED = 10092;

        const uint16_t requested = static_cast<uint16_t>(call.Argument(0));
        const uint64_t output = call.Argument(1);

        if (output == 0)
            return call.Return(WSAEFAULT);

        if (requested != 0x0202 && requested != 0x0200)
            return call.Return(WSAVERNOTSUPPORTED);

        GuestWSAData data{};
        data.version = requested;
        data.highVersion = 0x0202;

        const char description[] = "XSE Winsock Compatibility Layer";
        const char status[] = "Winsock initialized";

        std::copy(
            std::begin(description), std::end(description),
            std::begin(data.description)
        );
        std::copy(
            std::begin(status), std::end(status),
            std::begin(data.systemStatus)
        );

        if (!call.WriteArgument(1, &data, sizeof(data)))
            return call.Return(WSAEFAULT);

        winsockStartupCount.fetch_add(1, std::memory_order_relaxed);
        return call.Return(0);
    };

    const auto wsaCleanup = [](GuestCallContext& call) {
        constexpr uint32_t WSANOTINITIALISED = 10093;

        uint32_t current = winsockStartupCount.load(std::memory_order_relaxed);

        while (current != 0) {
            if (winsockStartupCount.compare_exchange_weak(
                    current, current - 1,
                    std::memory_order_relaxed)) {
                return call.Return(0);
            }
        }

        winsockLastError = WSANOTINITIALISED;
        return call.Return(static_cast<uint32_t>(-1));
    };

    const auto wsaGetLastError = [](GuestCallContext& call) {
        return call.Return(static_cast<uint32_t>(winsockLastError));
    };

    const auto wsaSetLastError = [](GuestCallContext& call) {
        winsockLastError = static_cast<int32_t>(call.Argument(0));
        return call.Return(0);
    };

    modules.RegisterSystemImport("ws2_32.dll", "WSAStartup", wsaStartup);
    modules.RegisterSystemImport("ws2_32.dll", uint16_t{115}, wsaStartup);

    modules.RegisterSystemImport("ws2_32.dll", "WSACleanup", wsaCleanup);
    modules.RegisterSystemImport("ws2_32.dll", uint16_t{116}, wsaCleanup);

    modules.RegisterSystemImport("ws2_32.dll", "WSAGetLastError", wsaGetLastError);
    modules.RegisterSystemImport("ws2_32.dll", uint16_t{111}, wsaGetLastError);

    modules.RegisterSystemImport("ws2_32.dll", "WSASetLastError", wsaSetLastError);
    modules.RegisterSystemImport("ws2_32.dll", uint16_t{112}, wsaSetLastError);
    std::random_device entropy;
    const uint64_t pointerCookie = (static_cast<uint64_t>(entropy()) << 32) | entropy();
    const int pointerRotation = static_cast<int>(pointerCookie & 63);

    const auto fail = [&threads](GuestCallContext& call, uint32_t error) {
        threads.SetCurrentLastError(error);
        return call.Return(0);
    };

    struct LogicalProcessorInformation {
        uint64_t processorMask = 0;
        uint32_t relationship = 0;
        uint32_t padding = 0;
        uint64_t reserved[2]{};
    };
    static_assert(sizeof(LogicalProcessorInformation) == 32);

    const auto getLogicalProcessorInformation =
        [&threads](GuestCallContext& call) {
            constexpr uint32_t ErrorInsufficientBuffer = 122;
            constexpr uint32_t ErrorNoAccess = 998;

            const uint64_t buffer = call.Argument(0);
            const uint64_t returnedLength = call.Argument(1);

            if (returnedLength == 0) {
                threads.SetCurrentLastError(ErrorNoAccess);
                return call.Return(0);
            }

            uint32_t bufferLength = 0;
            if (!call.ReadArgument(1, &bufferLength, sizeof(bufferLength))) {
                threads.SetCurrentLastError(ErrorNoAccess);
                return call.Return(0);
            }

            const uint32_t processorCount = std::clamp(
                std::thread::hardware_concurrency(), 1u, 64u);

            std::vector<LogicalProcessorInformation> records(processorCount);
            for (uint32_t i = 0; i < processorCount; ++i) {
                records[i].processorMask = uint64_t{1} << i;
                records[i].relationship = 0;
            }

            const uint32_t required = static_cast<uint32_t>(
                records.size() * sizeof(LogicalProcessorInformation));

            if (!call.WriteArgument(1, &required, sizeof(required))) {
                threads.SetCurrentLastError(ErrorNoAccess);
                return call.Return(0);
            }

            if (buffer == 0 || bufferLength < required) {
                threads.SetCurrentLastError(ErrorInsufficientBuffer);
                return call.Return(0);
            }

            if (!call.memory.Write(
                    buffer,
                    std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(records.data()),
                        required))) {
                threads.SetCurrentLastError(ErrorNoAccess);
                return call.Return(0);
            }

            return call.Return(1);
        };
    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(
            library, "RegisterAppStateChangeNotification",
            [](GuestCallContext& call) {
                constexpr uint32_t E_POINTER = 0x80004003u;
                constexpr uint32_t E_INVALIDARG = 0x80070057u;
                constexpr uint32_t S_OK = 0;
                static std::atomic<uint64_t> nextRegistration{
                    0x584E530000000001ull
                };

                const uint64_t callback = call.Argument(0);
                const uint64_t output = call.Argument(2);

                if (callback == 0)
                    return call.Return(E_INVALIDARG);

                if (output == 0)
                    return call.Return(E_POINTER);

                const uint64_t registration =
                    nextRegistration.fetch_add(1, std::memory_order_relaxed);

                if (!call.WriteArgument(2, &registration, sizeof(registration)))
                    return call.Return(E_POINTER);

                return call.Return(S_OK);
            });

        modules.RegisterSystemImport(
            library, "UnregisterAppStateChangeNotification",
            [](GuestCallContext& call) {
                constexpr uint32_t E_INVALIDARG = 0x80070057u;
                const uint64_t registration = call.Argument(0);

                return call.Return(
                    registration >= 0x584E530000000001ull
                        ? 0u : E_INVALIDARG
                );
            });
        modules.RegisterSystemImport(
            library, "RegisterAppConstrainedChangeNotification",
            [](GuestCallContext& call) {
                constexpr uint32_t E_POINTER = 0x80004003u;
                constexpr uint32_t E_INVALIDARG = 0x80070057u;
                static std::atomic<uint64_t> nextRegistration{
                    0x584E540000000001ull
                };

                const uint64_t callback = call.Argument(0);
                const uint64_t output = call.Argument(2);

                if (callback == 0)
                    return call.Return(E_INVALIDARG);

                if (output == 0)
                    return call.Return(E_POINTER);

                const uint64_t registration =
                    nextRegistration.fetch_add(1, std::memory_order_relaxed);

                if (!call.WriteArgument(2, &registration, sizeof(registration)))
                    return call.Return(E_POINTER);

                return call.Return(0);
            });

        modules.RegisterSystemImport(
            library, "UnregisterAppConstrainedChangeNotification",
            [](GuestCallContext& call) {
                constexpr uint32_t E_INVALIDARG = 0x80070057u;
                const uint64_t registration = call.Argument(0);

                return call.Return(
                    registration >= 0x584E540000000001ull &&
                    registration < 0x584E550000000001ull
                        ? 0u : E_INVALIDARG
                );
            });
        modules.RegisterSystemImport(
            library, "GetThreadGroupAffinity",
            [&threads](GuestCallContext& call) {
                constexpr uint32_t ErrorInvalidHandle = 6;
                constexpr uint32_t ErrorNoAccess = 998;
                constexpr uint64_t CurrentThreadPseudoHandle = UINT64_MAX - 1;

                struct GuestGroupAffinity {
                    uint64_t mask = 0;
                    uint16_t group = 0;
                    uint16_t reserved[3]{};
                };
                static_assert(sizeof(GuestGroupAffinity) == 16);
                static_assert(offsetof(GuestGroupAffinity, group) == 8);

                const uint64_t handle = call.Argument(0);
                const uint64_t output = call.Argument(1);

                if (output == 0) {
                    threads.SetCurrentLastError(ErrorNoAccess);
                    return call.Return(0);
                }

                uint64_t affinityMask = UINT64_MAX;

                if (handle == CurrentThreadPseudoHandle) {
                    const auto currentId = threads.CurrentThread();
                    if (currentId != 0) {
                        const auto current = threads.GetThread(currentId);
                        if (!current) {
                            threads.SetCurrentLastError(ErrorInvalidHandle);
                            return call.Return(0);
                        }
                        affinityMask = current->affinityMask;
                    }
                } else {
                    const auto thread = threads.GetThread(handle);
                    if (!thread) {
                        threads.SetCurrentLastError(ErrorInvalidHandle);
                        return call.Return(0);
                    }
                    affinityMask = thread->affinityMask;
                }

                if (affinityMask == 0)
                    affinityMask = 1;

                GuestGroupAffinity affinity{};
                affinity.mask = affinityMask;
                affinity.group = 0;

                if (!call.WriteArgument(1, &affinity, sizeof(affinity))) {
                    threads.SetCurrentLastError(ErrorNoAccess);
                    return call.Return(0);
                }

                return call.Return(1);
            });
        modules.RegisterSystemImport(
            library, "SetThreadGroupAffinity",
            [&threads](GuestCallContext& call) {
                constexpr uint32_t ErrorInvalidHandle = 6;
                constexpr uint32_t ErrorInvalidParameter = 87;
                constexpr uint32_t ErrorNoAccess = 998;
                constexpr uint64_t CurrentThreadPseudoHandle = UINT64_MAX - 1;

                struct GuestGroupAffinity {
                    uint64_t mask = 0;
                    uint16_t group = 0;
                    uint16_t reserved[3]{};
                };
                static_assert(sizeof(GuestGroupAffinity) == 16);

                const uint64_t handle = call.Argument(0);
                const uint64_t inputAddress = call.Argument(1);
                const uint64_t previousAddress = call.Argument(2);

                GuestGroupAffinity requested{};
                if (inputAddress == 0 ||
                    !call.ReadArgument(1, &requested, sizeof(requested))) {
                    threads.SetCurrentLastError(ErrorNoAccess);
                    return call.Return(0);
                }

                if (requested.group != 0 || requested.mask == 0) {
                    threads.SetCurrentLastError(ErrorInvalidParameter);
                    return call.Return(0);
                }

                const ThreadId threadId =
                    handle == CurrentThreadPseudoHandle
                        ? threads.CurrentThread() : handle;

                if (threadId == 0) {
                    threads.SetCurrentLastError(ErrorInvalidHandle);
                    return call.Return(0);
                }

                const auto current = threads.GetThread(threadId);
                if (!current) {
                    threads.SetCurrentLastError(ErrorInvalidHandle);
                    return call.Return(0);
                }

                if (previousAddress != 0) {
                    GuestGroupAffinity previous{};
                    previous.mask = current->affinityMask
                        ? current->affinityMask : 1;

                    if (!call.WriteArgument(2, &previous, sizeof(previous))) {
                        threads.SetCurrentLastError(ErrorNoAccess);
                        return call.Return(0);
                    }
                }

                if (!threads.SetAffinity(threadId, requested.mask)) {
                    threads.SetCurrentLastError(ErrorInvalidParameter);
                    return call.Return(0);
                }

                return call.Return(1);
            });
        modules.RegisterSystemImport(library, "IsProcessorFeaturePresent", [](GuestCallContext& call) {
            static const auto features = DetectProcessorFeatures();
            const auto feature = static_cast<uint32_t>(call.Argument(0));
            return call.Return(
                feature < 64 && (features & (uint64_t{1} << feature)) != 0
            );
        });
        modules.RegisterSystemImport(
            library,
            "GetLogicalProcessorInformation",
            getLogicalProcessorInformation
        );
        modules.RegisterSystemImport(library, "EncodePointer", [pointerCookie, pointerRotation](GuestCallContext& call) {
            return call.Return(std::rotl(call.Argument(0) ^ pointerCookie, pointerRotation));
        });
        modules.RegisterSystemImport(library, "DecodePointer", [pointerCookie, pointerRotation](GuestCallContext& call) {
            return call.Return(std::rotr(call.Argument(0), pointerRotation) ^ pointerCookie);
        });
        modules.RegisterSystemImport(library, "GetCurrentProcess", [](GuestCallContext& call) {
            return call.Return(ProcessHandle);
        });
        modules.RegisterSystemImport(library, "GetCurrentProcessId", [](GuestCallContext& call) {
            return call.Return(ProcessId);
        });
        modules.RegisterSystemImport(library, "GetProcessId", [fail](GuestCallContext& call) {
            return call.Argument(0) == ProcessHandle ? call.Return(ProcessId)
                : fail(call, ErrorInvalidHandle);
        });
        modules.RegisterSystemImport(library, "GetStartupInfoW", [](GuestCallContext& call) {
            // The PE runner starts a process with default window settings and no inherited handles.
            const StartupInfoW startup;
            return call.WriteArgument(0, &startup, sizeof(startup)) && call.Return(0);
        });
        modules.RegisterSystemImport(library, "TerminateProcess", [&emulator, fail](GuestCallContext& call) {
            if (call.Argument(0) != ProcessHandle) {
                return fail(call, ErrorInvalidHandle);
            }
            emulator.RequestProcessExit(static_cast<uint32_t>(call.Argument(1)));
            return true;
        });
        modules.RegisterSystemImport(library, "SetProcessPriorityBoost", [&threads, fail](GuestCallContext& call) {
            if (call.Argument(0) != ProcessHandle) {
                return fail(call, ErrorInvalidHandle);
            }

            threads.SetProcessPriorityBoostDisabled(static_cast<uint32_t>(call.Argument(1)) != 0);
            return call.Return(1);
        });
        modules.RegisterSystemImport(library, "GetProcessPriorityBoost", [&threads, fail](GuestCallContext& call) {
            if (call.Argument(0) != ProcessHandle) {
                return fail(call, ErrorInvalidHandle);
            }

            const uint32_t disabled = threads.IsProcessPriorityBoostDisabled() ? 1 : 0;
            if (!call.WriteArgument(1, &disabled, sizeof(disabled))) {
                return fail(call, ErrorNoAccess);
            }
            return call.Return(1);
        });
        modules.RegisterSystemImport(library, "GetLastError", [&threads](GuestCallContext& call) {
            return call.Return(threads.GetCurrentLastError());
        });
        modules.RegisterSystemImport(library, "SetLastError", [&threads](GuestCallContext& call) {
            threads.SetCurrentLastError(static_cast<uint32_t>(call.Argument(0)));
            return call.Return(0);
        });
    }
}

void RegisterInterlockedListImports(Emulator& emulator) {
    auto& modules = emulator.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-interlocked-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-interlocked-l1-2-0", "kernelbase.dll");

    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(library, "InitializeSListHead", [](GuestCallContext& call) {
            const SListHeader header;
            return (call.Argument(0) & 15) == 0 &&
                call.WriteArgument(0, &header, sizeof(header)) &&
                call.Return(0);
        });
modules.RegisterSystemImport(library, "InterlockedPushEntrySList", [](GuestCallContext& call) {
            SListHeader header;
            const uint64_t entry = call.Argument(1);
            if (((call.Argument(0) | entry) & 15) != 0 ||
                !call.ReadArgument(0, &header, sizeof(header))) {
                return false;
            }
            const uint64_t previous = header.First();
            header.Update(entry, static_cast<uint16_t>(header.Depth() + 1));
            return call.WriteArgument(1, &previous, sizeof(previous)) &&
                call.WriteArgument(0, &header, sizeof(header)) && call.Return(previous);
        });
        modules.RegisterSystemImport(library, "InterlockedFlushSList", [](GuestCallContext& call) {
            SListHeader header;
            if ((call.Argument(0) & 15) != 0 || !call.ReadArgument(0, &header, sizeof(header))) {
                return false;
            }
            const auto previous = header.First();
            if (previous != 0) {
                header.Update(0, 0);
                if (!call.WriteArgument(0, &header, sizeof(header))) {
                    return false;
                }
            }
            return call.Return(previous);
        });
        modules.RegisterSystemImport(library, "InterlockedPopEntrySList", [](GuestCallContext& call) {
            SListHeader header;
            if ((call.Argument(0) & 15) != 0 || !call.ReadArgument(0, &header, sizeof(header))) {
                return false;
            }
            const auto previous = header.First();
            if (previous == 0) {
                return call.Return(0);
            }
            uint64_t next = 0;
            if (!ReadGuest(call.memory, previous, next) || (next & 15) != 0) {
                return false;
            }
            header.Update(next, static_cast<uint16_t>(header.Depth() - 1));
            return call.WriteArgument(0, &header, sizeof(header)) && call.Return(previous);
        });
        modules.RegisterSystemImport(library, "QueryDepthSList", [](GuestCallContext& call) {
            SListHeader header;
            return (call.Argument(0) & 15) == 0 &&
                call.ReadArgument(0, &header, sizeof(header)) && call.Return(header.Depth());
});
        RegisterAtomicFamily(modules, library);
    }
}

void RegisterKernelMemoryImports(
    Emulator& emulator,
    KernelRuntime& runtime
) {
    KernelMemory& memory = runtime.Memory();

    auto& modules = emulator.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-file-l1-1-0", "kernelbase.dll");
    modules.RegisterApiSet("api-ms-win-core-file-l1-2-0", "kernelbase.dll");

    const auto getFileAttributesW = [](GuestCallContext& call) {
        constexpr uint32_t InvalidFileAttributes = 0xFFFFFFFFu;
        constexpr uint64_t MaximumPath = 32768;

        const uint64_t address = call.Argument(0);
        if (!address) return call.Return(InvalidFileAttributes);

        std::string utf8;
        utf8.reserve(260);

        for (uint64_t i = 0; i < MaximumPath; ++i) {
            uint16_t ch = 0;
            if (!call.memory.Read(
                    address + i * sizeof(uint16_t),
                    std::span<std::byte>(
                        reinterpret_cast<std::byte*>(&ch), sizeof(ch)))) {
                return call.Return(InvalidFileAttributes);
            }

            if (ch == 0) break;

            uint32_t cp = ch;
            if (ch >= 0xD800 && ch <= 0xDBFF) {
                uint16_t low = 0;
                if (!call.memory.Read(
                        address + (i + 1) * sizeof(uint16_t),
                        std::span<std::byte>(
                            reinterpret_cast<std::byte*>(&low), sizeof(low))) ||
                    low < 0xDC00 || low > 0xDFFF) {
                    return call.Return(InvalidFileAttributes);
                }
                cp = 0x10000 + ((ch - 0xD800) << 10) + (low - 0xDC00);
                ++i;
            } else if (ch >= 0xDC00 && ch <= 0xDFFF) {
                return call.Return(InvalidFileAttributes);
            }

            if (cp <= 0x7F) {
                utf8.push_back(static_cast<char>(cp));
            } else if (cp <= 0x7FF) {
                utf8.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else if (cp <= 0xFFFF) {
                utf8.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                utf8.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            } else {
                utf8.push_back(static_cast<char>(0xF0 | (cp >> 18)));
                utf8.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
                utf8.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                utf8.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
            }

            if (i + 1 == MaximumPath)
                return call.Return(InvalidFileAttributes);
        }

        if (utf8.empty())
            return call.Return(InvalidFileAttributes);

        try {
            std::filesystem::path path = std::filesystem::u8path(utf8);
            std::error_code ec;
            const auto status = std::filesystem::status(path, ec);

            if (ec || !std::filesystem::exists(status))
                return call.Return(InvalidFileAttributes);

            uint32_t attributes = 0;
            if (std::filesystem::is_directory(status)) {
                attributes |= 0x10; // FILE_ATTRIBUTE_DIRECTORY
            } else {
                attributes |= 0x80; // FILE_ATTRIBUTE_NORMAL
            }

            const auto permissions = status.permissions();
            constexpr auto writable =
                std::filesystem::perms::owner_write |
                std::filesystem::perms::group_write |
                std::filesystem::perms::others_write;

            if ((permissions & writable) == std::filesystem::perms::none)
                attributes |= 0x1; // FILE_ATTRIBUTE_READONLY

            return call.Return(attributes);
        } catch (...) {
            return call.Return(InvalidFileAttributes);
        }
    };

    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(library, "GetFileAttributesW", getFileAttributesW);
    }


    emulator.GetModuleManager().RegisterSystemImport(
        "xmem.dll", "XMemIsToolsMemAvailable", [](GuestCallContext& call) {
            // XSE exposes retail title memory only, without a devkit tools memory pool.
            return call.Return(0);
        });
    emulator.GetModuleManager().RegisterSystemImport(
        "d3d12_xs.dll", "D3D12ConfigureVirtualMemoryX", [&memory](GuestCallContext& call) {
            constexpr uint32_t InvalidArgument = 0x80070057;
            std::array<uint32_t, 8> configuration{};
            if (!call.ReadArgument(0, configuration.data(), sizeof(configuration))) {
                return call.Return(InvalidArgument);
            }
            const auto window = std::exchange(configuration[1], 0);
            if (std::ranges::any_of(configuration, [](uint32_t value) { return value != 0; }) ||
                !memory.ConfigureGraphicsAddressSpace(window)) {
                return call.Return(InvalidArgument);
            }
            return call.Return(0);
        });
    emulator.GetModuleManager().RegisterSystemImport(
        "xmem.dll", "XMemVirtualAlloc", [&memory](GuestCallContext& call) {
            const auto allocationType = static_cast<uint32_t>(call.Argument(2));
            const auto attributes = static_cast<uint32_t>(call.Argument(3));
            const auto protection = static_cast<uint32_t>(call.Argument(4));
            const bool cpuWindow = attributes == 0x21 && protection == 4;
            const bool gpuWindow = attributes == 3 && protection == 0x801;
            const bool graphicsAllocation =
                allocationType == 0x20003000 &&
                (attributes & 0x83) == 0x83 &&
                (protection & 4) != 0;
            if (call.Argument(0) != 0) {
                return false;
            }
            if (allocationType == 0x20402000 && (cpuWindow || gpuWindow)) {
                return call.Return(memory.ReserveGraphicsAddressSpace(call.Argument(1), gpuWindow));
            }
                        if (allocationType == 0x20403000 &&
                attributes == 0x181 &&
                protection == 0x4) {
                uint64_t baseAddress = 0;
                uint64_t regionSize = call.Argument(1);

                const NTSTATUS status = memory.NtAllocateVirtualMemory(
                    &baseAddress,
                    &regionSize,
                    0x3000,
                    protection
                );

                return call.Return(status == STATUS_SUCCESS ? baseAddress : 0);
            }
if (graphicsAllocation) {
                return call.Return(memory.AllocateGraphicsMemory(call.Argument(1)));
            }
            return false;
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
