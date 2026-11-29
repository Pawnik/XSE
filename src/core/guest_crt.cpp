#include <cmath>
#include <array>
#include <cstring>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include "xse/guest_crt.hpp"
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include "xse/emulator.hpp"
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include "xse/import_dispatcher.hpp"
#include "xse/module_manager.hpp"
#include <array>
#include <string_view>

#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstddef>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <span>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <string>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <utility>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cerrno>
#include <cctype>
#include <cerrno>
#include <vector>

namespace xse::runtime {
namespace {

using GuestCallContext = kernel::GuestCallContext;
using ImportHandler = kernel::ImportDispatcher::Handler;

constexpr uint64_t MaxTransfer = 16ull * 1024ull * 1024ull;
constexpr uint64_t MaxString = 1024ull * 1024ull;

bool ReadBytes(
    GuestCallContext& ctx,
    uint64_t address,
    void* output,
    uint64_t size
) {
    if (size > MaxTransfer || (size && (!address || !output)))
        return false;

    if (!size) return true;

    return ctx.memory.Read(
        address,
        std::span<std::byte>(
            static_cast<std::byte*>(output),
            static_cast<size_t>(size)
        )
    );
}

bool WriteBytes(
    GuestCallContext& ctx,
    uint64_t address,
    const void* input,
    uint64_t size
) {
    if (size > MaxTransfer || (size && (!address || !input)))
        return false;

    if (!size) return true;

    return ctx.memory.Write(
        address,
        std::span<const std::byte>(
            static_cast<const std::byte*>(input),
            static_cast<size_t>(size)
        )
    );
}

bool ReadCString(
    GuestCallContext& ctx,
    uint64_t address,
    std::string& output,
    uint64_t maximum = MaxString
) {
    output.clear();

    if (!address || !maximum || maximum > MaxString)
        return false;

    for (uint64_t offset = 0; offset < maximum; ++offset) {
        char ch = 0;

        if (!ReadBytes(ctx, address + offset, &ch, 1))
            return false;

        if (ch == '\0')
            return true;

        output.push_back(ch);
    }

    return false;
}

void Register(
    Emulator& emulator,
    const char* name,
    ImportHandler handler
) {
    auto& modules = emulator.GetModuleManager();
    modules.RegisterSystemImport("ucrtbase.dll", name, handler);
    constexpr std::array<std::string_view, 6> vcruntimeExports{
        "memchr", "memcmp", "memcpy", "memmove", "memset", "strchr"
    };
    if (std::ranges::find(vcruntimeExports, name) != vcruntimeExports.end()) {
        modules.RegisterSystemImport("vcruntime140.dll", name, handler);
    }
    emulator.RegisterImportApi(name, std::move(handler));
}


template<typename T, typename Fn>
void RegisterUnaryMath(Emulator& emulator, const char* name, Fn function) {
    Register(emulator, name, [function](GuestCallContext& call) -> bool {
        std::array<std::byte, 32> xmm{};
        if (!call.cpu.ReadVectorRegister(0, xmm)) return false;
        T input{};
        std::memcpy(&input, xmm.data(), sizeof(T));
        T output = function(input);
        if (!call.Return(0)) return false;
        std::memcpy(xmm.data(), &output, sizeof(T));
        return call.cpu.WriteVectorRegister(0, xmm);
    });
}

template<typename T, typename Fn>
void RegisterBinaryMath(Emulator& emulator, const char* name, Fn function) {
    Register(emulator, name, [function](GuestCallContext& call) -> bool {
        std::array<std::byte, 32> xmm0{}, xmm1{};
        if (!call.cpu.ReadVectorRegister(0, xmm0)) return false;
        if (!call.cpu.ReadVectorRegister(1, xmm1)) return false;
        T a{}, b{};
        std::memcpy(&a, xmm0.data(), sizeof(T));
        std::memcpy(&b, xmm1.data(), sizeof(T));
        T output = function(a, b);
        if (!call.Return(0)) return false;
        std::memcpy(xmm0.data(), &output, sizeof(T));
        return call.cpu.WriteVectorRegister(0, xmm0);
    });
}

}

void RegisterGuestCRT(Emulator& emulator) {
    auto& modules = emulator.GetModuleManager();
    for (const auto* contract : {
        "api-ms-win-crt-convert-l1-1-0",
        "api-ms-win-crt-filesystem-l1-1-0",
        "api-ms-win-crt-heap-l1-1-0",
        "api-ms-win-crt-locale-l1-1-0",
        "api-ms-win-crt-math-l1-1-0",
        "api-ms-win-crt-runtime-l1-1-0",
        "api-ms-win-crt-stdio-l1-1-0",
        "api-ms-win-crt-string-l1-1-0",
        "api-ms-win-crt-time-l1-1-0",
        "api-ms-win-crt-utility-l1-1-0"
    }) {
        modules.RegisterApiSet(contract, "ucrtbase.dll");
    }

    const auto abort = [&emulator](GuestCallContext&) {
        emulator.RequestProcessExit(3);
        return true;
    };
    Register(emulator, "abort", abort);
    Register(emulator, "terminate", abort);
    Register(emulator, "_seh_filter_dll", [](GuestCallContext& call) {
        // The DLL filter checks C++ exceptions. Those have no CRT signal mapping.
        constexpr uint32_t ContinueSearch = 0;
        return call.Return(ContinueSearch);
    });
    Register(emulator, "_exit", [&emulator](GuestCallContext& call) {
        emulator.RequestProcessExit(static_cast<uint32_t>(call.Argument(0)));
        return true;
    });

    Register(emulator, "memcpy", [](GuestCallContext& c) {
        const uint64_t dst = c.Argument(0);
        const uint64_t src = c.Argument(1);
        const uint64_t size = c.Argument(2);

        if (size > MaxTransfer) return c.ReturnStatus(-1);

        std::vector<std::byte> data(static_cast<size_t>(size));

        if (!ReadBytes(c, src, data.data(), size) ||
            !WriteBytes(c, dst, data.data(), size))
            return c.ReturnStatus(-1);

        return c.Return(dst);
    });

    Register(emulator, "memmove", [](GuestCallContext& c) {
        const uint64_t dst = c.Argument(0);
        const uint64_t src = c.Argument(1);
        const uint64_t size = c.Argument(2);

        if (size > MaxTransfer) return c.ReturnStatus(-1);

        std::vector<std::byte> data(static_cast<size_t>(size));

        if (!ReadBytes(c, src, data.data(), size) ||
            !WriteBytes(c, dst, data.data(), size))
            return c.ReturnStatus(-1);

        return c.Return(dst);
    });

    Register(emulator, "memset", [](GuestCallContext& c) {
        const uint64_t dst = c.Argument(0);
        const int value = static_cast<int>(c.Argument(1) & 0xFF);
        const uint64_t size = c.Argument(2);

        if (size > MaxTransfer) return c.ReturnStatus(-1);

        std::vector<std::byte> data(
            static_cast<size_t>(size),
            static_cast<std::byte>(value)
        );

        if (!WriteBytes(c, dst, data.data(), size))
            return c.ReturnStatus(-1);

        return c.Return(dst);
    });

    Register(emulator, "memcmp", [](GuestCallContext& c) {
        const uint64_t left = c.Argument(0);
        const uint64_t right = c.Argument(1);
        const uint64_t size = c.Argument(2);

        if (size > MaxTransfer) return c.ReturnStatus(-1);

        std::vector<unsigned char> a(static_cast<size_t>(size));
        std::vector<unsigned char> b(static_cast<size_t>(size));

        if (!ReadBytes(c, left, a.data(), size) ||
            !ReadBytes(c, right, b.data(), size))
            return c.ReturnStatus(-1);

        int result = 0;

        for (uint64_t i = 0; i < size; ++i) {
            if (a[static_cast<size_t>(i)] != b[static_cast<size_t>(i)]) {
                result =
                    static_cast<int>(a[static_cast<size_t>(i)]) -
                    static_cast<int>(b[static_cast<size_t>(i)]);
                break;
            }
        }

        return c.Return(static_cast<uint64_t>(
            static_cast<int64_t>(result)
        ));
    });

    Register(emulator, "strlen", [](GuestCallContext& c) {
        std::string value;

        if (!ReadCString(c, c.Argument(0), value))
            return c.ReturnStatus(-1);

        return c.Return(value.size());
    });

    const auto compareIgnoreCase = [&emulator](GuestCallContext& c, uint64_t count) {
        const auto left = c.Argument(0);
        const auto right = c.Argument(1);
        if (left == 0 || right == 0) {
            emulator.SetCrtErrno(EINVAL);
            return c.Return(INT_MAX);
        }
        const auto lower = [](uint8_t value) {
            return value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value;
        };
        for (uint64_t offset = 0; offset < std::min(count, MaxString); ++offset) {
            uint8_t a = 0, b = 0;
            if (left > UINT64_MAX - offset || right > UINT64_MAX - offset ||
                !ReadBytes(c, left + offset, &a, 1) || !ReadBytes(c, right + offset, &b, 1)) {
                return false;
            }
            if (const int difference = lower(a) - lower(b); difference != 0 || a == 0) {
                return c.ReturnStatus(difference);
            }
        }
        return count <= MaxString && c.Return(0);
    };
    Register(emulator, "_strnicmp", [compareIgnoreCase](GuestCallContext& c) {
        const auto count = c.Argument(2);
        return count == 0 ? c.Return(0) : compareIgnoreCase(c, count);
    });
    Register(emulator, "_stricmp", [compareIgnoreCase](GuestCallContext& c) {
        return compareIgnoreCase(c, UINT64_MAX);
    });

    Register(emulator, "strcmp", [](GuestCallContext& c) {
        std::string a, b;

        if (!ReadCString(c, c.Argument(0), a) ||
            !ReadCString(c, c.Argument(1), b))
            return c.ReturnStatus(-1);

        const size_t count = std::min(a.size(), b.size());
        int result = 0;

        for (size_t i = 0; i < count; ++i) {
            const auto x = static_cast<unsigned char>(a[i]);
            const auto y = static_cast<unsigned char>(b[i]);

            if (x != y) {
                result = static_cast<int>(x) - static_cast<int>(y);
                break;
            }
        }

        if (!result && a.size() != b.size()) {
            const unsigned char x = a.size() > count
                ? static_cast<unsigned char>(a[count]) : 0;
            const unsigned char y = b.size() > count
                ? static_cast<unsigned char>(b[count]) : 0;

            result = static_cast<int>(x) - static_cast<int>(y);
        }

        return c.Return(static_cast<uint64_t>(
            static_cast<int64_t>(result)
        ));
    });

    Register(emulator, "strncmp", [](GuestCallContext& c) {
        const uint64_t maximum = c.Argument(2);

        if (maximum > MaxString)
            return c.ReturnStatus(-1);

        if (maximum == 0)
            return c.Return(0);

        std::string a, b;

        if (!ReadCString(c, c.Argument(0), a, maximum) ||
            !ReadCString(c, c.Argument(1), b, maximum))
            return c.ReturnStatus(-1);

        int result = 0;

        for (uint64_t i = 0; i < maximum; ++i) {
            const unsigned char x = i < a.size()
                ? static_cast<unsigned char>(a[static_cast<size_t>(i)]) : 0;
            const unsigned char y = i < b.size()
                ? static_cast<unsigned char>(b[static_cast<size_t>(i)]) : 0;

            if (x != y) {
                result = static_cast<int>(x) - static_cast<int>(y);
                break;
            }

            if (x == 0) break;
        }

        return c.Return(static_cast<uint64_t>(
            static_cast<int64_t>(result)
        ));
    });

    Register(emulator, "memchr", [](GuestCallContext& c) {
        const uint64_t address = c.Argument(0);
        const unsigned char value =
            static_cast<unsigned char>(c.Argument(1) & 0xFF);
        const uint64_t size = c.Argument(2);

        if (size > MaxTransfer)
            return c.ReturnStatus(-1);

        std::vector<unsigned char> data(static_cast<size_t>(size));

        if (!ReadBytes(c, address, data.data(), size))
            return c.ReturnStatus(-1);

        for (uint64_t i = 0; i < size; ++i) {
            if (data[static_cast<size_t>(i)] == value)
                return c.Return(address + i);
        }

        return c.Return(0);
    });

    Register(emulator, "strchr", [](GuestCallContext& c) {
        const uint64_t address = c.Argument(0);
        const unsigned char value =
            static_cast<unsigned char>(c.Argument(1) & 0xFF);

        std::string text;

        if (!ReadCString(c, address, text))
            return c.ReturnStatus(-1);

        for (size_t i = 0; i <= text.size(); ++i) {
            const unsigned char current = i < text.size()
                ? static_cast<unsigned char>(text[i]) : 0;

            if (current == value)
                return c.Return(address + i);
        }

        return c.Return(0);
    });

    Register(emulator, "strcpy", [](GuestCallContext& c) {
        const uint64_t dst = c.Argument(0);
        std::string value;

        if (!ReadCString(c, c.Argument(1), value) ||
            !WriteBytes(c, dst, value.c_str(), value.size() + 1))
            return c.ReturnStatus(-1);

        return c.Return(dst);
    });

    Register(emulator, "strncpy", [](GuestCallContext& c) {
        const uint64_t dst = c.Argument(0);
        const uint64_t src = c.Argument(1);
        const uint64_t count = c.Argument(2);

        if (count > MaxTransfer)
            return c.ReturnStatus(-1);

        std::vector<char> data(static_cast<size_t>(count), '\0');

        for (uint64_t i = 0; i < count; ++i) {
            char ch = 0;

            if (!ReadBytes(c, src + i, &ch, 1))
                return c.ReturnStatus(-1);

            data[static_cast<size_t>(i)] = ch;

            if (ch == '\0')
                break;
        }

        if (!WriteBytes(c, dst, data.data(), count))
            return c.ReturnStatus(-1);

        return c.Return(dst);
    });

    Register(emulator, "atoi", [](GuestCallContext& c) {
        std::string value;
        if (!ReadCString(c, c.Argument(0), value))
            return c.ReturnStatus(-1);

        errno = 0;
        const long long result = std::strtoll(value.c_str(), nullptr, 10);
        return c.Return(static_cast<uint64_t>(result));
    });

    Register(emulator, "atol", [](GuestCallContext& c) {
        std::string value;
        if (!ReadCString(c, c.Argument(0), value))
            return c.ReturnStatus(-1);

        errno = 0;
        const long long result = std::strtoll(value.c_str(), nullptr, 10);
        return c.Return(static_cast<uint64_t>(result));
    });

    Register(emulator, "atoll", [](GuestCallContext& c) {
        std::string value;
        if (!ReadCString(c, c.Argument(0), value))
            return c.ReturnStatus(-1);

        errno = 0;
        const long long result = std::strtoll(value.c_str(), nullptr, 10);
        return c.Return(static_cast<uint64_t>(result));
    });

    Register(emulator, "abs", [](GuestCallContext& c) {
        const int64_t value = static_cast<int64_t>(c.Argument(0));
        const int64_t result = value == INT64_MIN
            ? INT64_MAX
            : (value < 0 ? -value : value);
        return c.Return(static_cast<uint64_t>(result));
    });

    Register(emulator, "labs", [](GuestCallContext& c) {
        const int64_t value = static_cast<int64_t>(c.Argument(0));
        const int64_t result = value == INT64_MIN
            ? INT64_MAX
            : (value < 0 ? -value : value);
        return c.Return(static_cast<uint64_t>(result));
    });

    Register(emulator, "llabs", [](GuestCallContext& c) {
        const int64_t value = static_cast<int64_t>(c.Argument(0));
        const int64_t result = value == INT64_MIN
            ? INT64_MAX
            : (value < 0 ? -value : value);
        return c.Return(static_cast<uint64_t>(result));
    });

    Register(emulator, "tolower", [](GuestCallContext& c) {
        const int value = static_cast<int>(c.Argument(0) & 0xFF);
        return c.Return(static_cast<uint64_t>(
            static_cast<unsigned char>(std::tolower(value))
        ));
    });

    Register(emulator, "toupper", [](GuestCallContext& c) {
        const int value = static_cast<int>(c.Argument(0) & 0xFF);
        return c.Return(static_cast<uint64_t>(
            static_cast<unsigned char>(std::toupper(value))
        ));
    });

    RegisterUnaryMath<float>(emulator, "tanf", [](float x) { return std::tan(x); });
    RegisterUnaryMath<double>(emulator, "tan", [](double x) { return std::tan(x); });
    RegisterUnaryMath<float>(emulator, "sinf", [](float x) { return std::sin(x); });
    RegisterUnaryMath<float>(emulator, "cosf", [](float x) { return std::cos(x); });
    RegisterUnaryMath<float>(emulator, "atanf", [](float x) { return std::atan(x); });
    RegisterUnaryMath<float>(emulator, "sqrtf", [](float x) { return std::sqrt(x); });
    RegisterUnaryMath<float>(emulator, "expf", [](float x) { return std::exp(x); });
    RegisterUnaryMath<float>(emulator, "logf", [](float x) { return std::log(x); });
    RegisterUnaryMath<float>(emulator, "fabsf", [](float x) { return std::fabs(x); });
    RegisterUnaryMath<float>(emulator, "floorf", [](float x) { return std::floor(x); });
    RegisterUnaryMath<float>(emulator, "ceilf", [](float x) { return std::ceil(x); });
    RegisterBinaryMath<float>(emulator, "powf", [](float a, float b) { return std::pow(a,b); });
    RegisterBinaryMath<float>(emulator, "atan2f", [](float a, float b) { return std::atan2(a,b); });
    RegisterBinaryMath<float>(emulator, "fmodf", [](float a, float b) { return std::fmod(a,b); });
}

}

