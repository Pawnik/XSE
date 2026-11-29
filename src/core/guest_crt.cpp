#include <cmath>
#include <chrono>
#include <random>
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

    const auto time64 = [](GuestCallContext& call) {
        const int64_t unixSeconds =
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count();

        const uint64_t destination = call.Argument(0);

        if (destination != 0 &&
            !WriteBytes(call, destination, &unixSeconds, sizeof(unixSeconds))) {
            return call.ReturnStatus(-1);
        }

        return call.Return(static_cast<uint64_t>(unixSeconds));
    };

    Register(emulator, "_time64", time64);
    Register(emulator, "time", time64);
    Register(emulator, "rand_s", [](GuestCallContext& call) {
        const uint64_t destination = call.Argument(0);

        if (destination == 0) {
            return call.ReturnStatus(EINVAL);
        }

        try {
            std::random_device random;
            const uint32_t value = random();

            if (!WriteBytes(call, destination, &value, sizeof(value))) {
                return call.ReturnStatus(EINVAL);
            }

            return call.Return(0);
        } catch (...) {
            return call.ReturnStatus(EIO);
        }
    });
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

    // UTF-16 wide-string CRT routines. Xbox guest wchar_t is 16-bit.
    const auto readWide = [](GuestCallContext& c, uint64_t address,
                             std::vector<uint16_t>& out, uint64_t maximum,
                             bool requireTerminator = true) {
        out.clear();
        if (!address || !maximum || maximum > MaxString ||
            address > UINT64_MAX - maximum * sizeof(uint16_t))
            return false;
        out.reserve(static_cast<size_t>(std::min<uint64_t>(maximum, 4096)));
        for (uint64_t i = 0; i < maximum; ++i) {
            uint16_t ch = 0;
            if (!ReadBytes(c, address + i * sizeof(uint16_t), &ch, sizeof(ch)))
                return false;
            if (ch == 0)
                return true;
            out.push_back(ch);
        }
        return !requireTerminator;
    };

    const auto writeWide = [](GuestCallContext& c, uint64_t address,
                              const std::vector<uint16_t>& value) {
        return !value.empty() &&
            WriteBytes(c, address, value.data(), value.size() * sizeof(uint16_t));
    };

    Register(emulator, "wcslen", [readWide](GuestCallContext& c) {
        std::vector<uint16_t> value;
        if (!readWide(c, c.Argument(0), value, MaxString))
            return c.ReturnStatus(-1);
        return c.Return(value.size());
    });

    Register(emulator, "wcscmp", [readWide](GuestCallContext& c) {
        std::vector<uint16_t> a, b;
        if (!readWide(c, c.Argument(0), a, MaxString) ||
            !readWide(c, c.Argument(1), b, MaxString))
            return c.ReturnStatus(-1);
        const size_t count = std::min(a.size(), b.size());
        for (size_t i = 0; i < count; ++i) {
            if (a[i] != b[i])
                return c.Return(static_cast<uint64_t>(
                    static_cast<int64_t>(static_cast<int>(a[i]) - static_cast<int>(b[i]))));
        }
        const int result = a.size() == b.size() ? 0 :
            (a.size() > count ? static_cast<int>(a[count]) : 0) -
            (b.size() > count ? static_cast<int>(b[count]) : 0);
        return c.Return(static_cast<uint64_t>(static_cast<int64_t>(result)));
    });

    Register(emulator, "wcsncmp", [readWide](GuestCallContext& c) {
        const uint64_t maximum = c.Argument(2);
        if (maximum > MaxString) return c.ReturnStatus(-1);
        if (!maximum) return c.Return(0);
        std::vector<uint16_t> a, b;
        if (!readWide(c, c.Argument(0), a, maximum, false) ||
            !readWide(c, c.Argument(1), b, maximum, false))
            return c.ReturnStatus(-1);
        for (uint64_t i = 0; i < maximum; ++i) {
            const uint16_t x = i < a.size() ? a[static_cast<size_t>(i)] : 0;
            const uint16_t y = i < b.size() ? b[static_cast<size_t>(i)] : 0;
            if (x != y)
                return c.Return(static_cast<uint64_t>(
                    static_cast<int64_t>(static_cast<int>(x) - static_cast<int>(y))));
            if (!x) break;
        }
        return c.Return(0);
    });

    Register(emulator, "wcscpy", [readWide, writeWide](GuestCallContext& c) {
        const uint64_t dst = c.Argument(0);
        std::vector<uint16_t> value;
        if (!readWide(c, c.Argument(1), value, MaxString))
            return c.ReturnStatus(-1);
        value.push_back(0);
        if (!writeWide(c, dst, value)) return c.ReturnStatus(-1);
        return c.Return(dst);
    });

    Register(emulator, "wcsncpy", [readWide, writeWide](GuestCallContext& c) {
        const uint64_t dst = c.Argument(0);
        const uint64_t maximum = c.Argument(2);
        if (maximum > MaxTransfer / sizeof(uint16_t))
            return c.ReturnStatus(-1);
        if (!maximum) return c.Return(dst);
        std::vector<uint16_t> value;
        if (!readWide(c, c.Argument(1), value, maximum, false))
            return c.ReturnStatus(-1);
        value.resize(static_cast<size_t>(maximum), 0);
        if (!writeWide(c, dst, value)) return c.ReturnStatus(-1);
        return c.Return(dst);
    });

    Register(emulator, "wcschr", [readWide](GuestCallContext& c) {
        const uint64_t address = c.Argument(0);
        const uint16_t target = static_cast<uint16_t>(c.Argument(1));
        std::vector<uint16_t> value;
        if (!readWide(c, address, value, MaxString))
            return c.ReturnStatus(-1);
        for (size_t i = 0; i <= value.size(); ++i) {
            const uint16_t current = i < value.size() ? value[i] : 0;
            if (current == target)
                return c.Return(address + i * sizeof(uint16_t));
        }
        return c.Return(0);
    });

    Register(emulator, "wcsrchr", [readWide](GuestCallContext& c) {
        const uint64_t address = c.Argument(0);
        const uint16_t target = static_cast<uint16_t>(c.Argument(1));
        std::vector<uint16_t> value;
        if (!readWide(c, address, value, MaxString))
            return c.ReturnStatus(-1);
        for (size_t i = value.size() + 1; i > 0; --i) {
            const size_t index = i - 1;
            const uint16_t current = index < value.size() ? value[index] : 0;
            if (current == target)
                return c.Return(address + index * sizeof(uint16_t));
        }
        return c.Return(0);
    });

    Register(emulator, "wcsstr", [readWide](GuestCallContext& c) {
        const uint64_t address = c.Argument(0);
        std::vector<uint16_t> haystack, needle;
        if (!readWide(c, address, haystack, MaxString) ||
            !readWide(c, c.Argument(1), needle, MaxString))
            return c.ReturnStatus(-1);
        if (needle.empty()) return c.Return(address);
        if (needle.size() > haystack.size()) return c.Return(0);
        const auto found = std::search(haystack.begin(), haystack.end(),
                                       needle.begin(), needle.end());
        if (found == haystack.end()) return c.Return(0);
        return c.Return(address + static_cast<uint64_t>(
            std::distance(haystack.begin(), found)) * sizeof(uint16_t));
    });

    Register(emulator, "wcscpy_s", [readWide, writeWide](GuestCallContext& c) {
        constexpr uint32_t EINVAL_VALUE = 22;
        constexpr uint32_t ERANGE_VALUE = 34;
        const uint64_t dst = c.Argument(0);
        const uint64_t capacity = c.Argument(1);
        std::vector<uint16_t> value;
        const auto clear = [&]() {
            const uint16_t zero = 0;
            if (dst) WriteBytes(c, dst, &zero, sizeof(zero));
        };
        if (!dst || !capacity || capacity > MaxString ||
            !readWide(c, c.Argument(2), value, MaxString)) {
            clear();
            return c.Return(EINVAL_VALUE);
        }
        if (value.size() + 1 > capacity) {
            clear();
            return c.Return(ERANGE_VALUE);
        }
        value.push_back(0);
        if (!writeWide(c, dst, value)) {
            clear();
            return c.Return(EINVAL_VALUE);
        }
        return c.Return(0);
    });

    Register(emulator, "wcsnlen", [readWide](GuestCallContext& c) {
        const uint64_t maximum = c.Argument(1);
        if (maximum > MaxString) return c.ReturnStatus(-1);
        if (!maximum) return c.Return(0);
        std::vector<uint16_t> value;
        if (!readWide(c, c.Argument(0), value, maximum, false))
            return c.ReturnStatus(-1);
        return c.Return(value.size());
    });
    Register(emulator, "wcscat_s", [](GuestCallContext& c) {
        constexpr uint32_t EINVAL_VALUE = 22;
        constexpr uint32_t ERANGE_VALUE = 34;
        constexpr uint64_t MaxWideChars = MaxString;

        const uint64_t dst = c.Argument(0);
        const uint64_t capacity = c.Argument(1);
        const uint64_t src = c.Argument(2);

        const auto clearDestination = [&]() {
            const uint16_t zero = 0;
            if (dst != 0) {
                WriteBytes(c, dst, &zero, sizeof(zero));
            }
        };

        if (!dst || !src || capacity == 0 || capacity > MaxWideChars ||
            dst > UINT64_MAX - capacity * sizeof(uint16_t)) {
            clearDestination();
            return c.Return(EINVAL_VALUE);
        }

        std::vector<uint16_t> destination;
        destination.reserve(static_cast<size_t>(capacity));

        bool destinationTerminated = false;
        for (uint64_t i = 0; i < capacity; ++i) {
            uint16_t ch = 0;
            if (!ReadBytes(c, dst + i * sizeof(uint16_t), &ch, sizeof(ch))) {
                clearDestination();
                return c.Return(EINVAL_VALUE);
            }
            if (ch == 0) {
                destinationTerminated = true;
                break;
            }
            destination.push_back(ch);
        }

        if (!destinationTerminated) {
            clearDestination();
            return c.Return(EINVAL_VALUE);
        }

        std::vector<uint16_t> source;
        source.reserve(128);

        bool sourceTerminated = false;
        for (uint64_t i = 0; i < MaxWideChars; ++i) {
            if (src > UINT64_MAX - i * sizeof(uint16_t)) {
                clearDestination();
                return c.Return(EINVAL_VALUE);
            }

            uint16_t ch = 0;
            if (!ReadBytes(c, src + i * sizeof(uint16_t), &ch, sizeof(ch))) {
                clearDestination();
                return c.Return(EINVAL_VALUE);
            }
            if (ch == 0) {
                sourceTerminated = true;
                break;
            }
            source.push_back(ch);
        }

        if (!sourceTerminated) {
            clearDestination();
            return c.Return(EINVAL_VALUE);
        }

        const uint64_t destinationEnd =
            dst + (destination.size() + 1) * sizeof(uint16_t);
        const uint64_t sourceEnd =
            src + (source.size() + 1) * sizeof(uint16_t);

        if (src < destinationEnd && dst < sourceEnd) {
            clearDestination();
            return c.Return(EINVAL_VALUE);
        }

        if (destination.size() + source.size() + 1 > capacity) {
            clearDestination();
            return c.Return(ERANGE_VALUE);
        }

        destination.insert(destination.end(), source.begin(), source.end());
        destination.push_back(0);

        if (!WriteBytes(c, dst, destination.data(),
                        destination.size() * sizeof(uint16_t))) {
            clearDestination();
            return c.Return(EINVAL_VALUE);
        }

        return c.Return(0);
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
    RegisterUnaryMath<float>(emulator, "exp2f", [](float x) { return std::exp2(x); });
    RegisterUnaryMath<double>(emulator, "exp2", [](double x) { return std::exp2(x); });
    RegisterUnaryMath<float>(emulator, "log2f", [](float x) { return std::log2(x); });
    RegisterUnaryMath<double>(emulator, "log2", [](double x) { return std::log2(x); });
    RegisterUnaryMath<float>(emulator, "log10f", [](float x) { return std::log10(x); });
    RegisterUnaryMath<double>(emulator, "log10", [](double x) { return std::log10(x); });
    RegisterUnaryMath<float>(emulator, "expm1f", [](float x) { return std::expm1(x); });
    RegisterUnaryMath<double>(emulator, "expm1", [](double x) { return std::expm1(x); });
    RegisterUnaryMath<float>(emulator, "log1pf", [](float x) { return std::log1p(x); });
    RegisterUnaryMath<double>(emulator, "log1p", [](double x) { return std::log1p(x); });
    RegisterUnaryMath<float>(emulator, "cbrtf", [](float x) { return std::cbrt(x); });
    RegisterUnaryMath<double>(emulator, "cbrt", [](double x) { return std::cbrt(x); });

    RegisterUnaryMath<float>(emulator, "asinf", [](float x) { return std::asin(x); });
    RegisterUnaryMath<float>(emulator, "acosf", [](float x) { return std::acos(x); });
    RegisterUnaryMath<float>(emulator, "sinhf", [](float x) { return std::sinh(x); });
    RegisterUnaryMath<float>(emulator, "coshf", [](float x) { return std::cosh(x); });
    RegisterUnaryMath<float>(emulator, "tanhf", [](float x) { return std::tanh(x); });

    RegisterUnaryMath<float>(emulator, "roundf", [](float x) { return std::round(x); });
    RegisterUnaryMath<float>(emulator, "truncf", [](float x) { return std::trunc(x); });
    RegisterUnaryMath<float>(emulator, "nearbyintf", [](float x) { return std::nearbyint(x); });
    RegisterUnaryMath<float>(emulator, "rintf", [](float x) { return std::rint(x); });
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



