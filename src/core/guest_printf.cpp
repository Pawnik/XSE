#include "xse/guest_crt.hpp"

#include "xse/emulator.hpp"
#include "xse/guest_heap.hpp"
#include "xse/module_manager.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <algorithm>
#include <bit>
#include <charconv>
#include <cstdio>
#include <cwchar>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace xse::runtime {
namespace {

using kernel::GuestCallContext;
using namespace std::literals;

constexpr int32_t InvalidArgument = 22;
constexpr int32_t RangeError = 34;
constexpr auto End = std::string_view::npos;

template<typename Char>
bool ReadText(GuestCallContext& call, uint64_t address, size_t limit, std::basic_string<Char>& value,
              bool requireTerminator) {
    for (size_t index = 0; index < limit; ++index) {
        Char character{};
        const uint64_t offset = index * sizeof(Char);
        if (address > UINT64_MAX - offset ||
            !call.memory.Read(address + offset, std::as_writable_bytes(std::span(&character, 1)))) {
            return false;
        }
        if (character == Char{}) {
            return true;
        }
        value.push_back(character);
    }
    return !requireTerminator;
}

bool ReadArgument(GuestCallContext& call, uint64_t& arguments, uint64_t& value) {
    if (arguments == 0 || arguments > UINT64_MAX - sizeof(value) ||
        !call.memory.Read(arguments, std::as_writable_bytes(std::span(&value, 1)))) {
        return false;
    }
    arguments += sizeof(value);
    return true;
}

bool ReadNumber(std::string_view& format, GuestCallContext& call, uint64_t& arguments,
                int32_t& result) {
    if (format.starts_with('*')) {
        format.remove_prefix(1);
        uint64_t value = 0;
        if (!ReadArgument(call, arguments, value)) {
            return false;
        }
        result = static_cast<int32_t>(value);
        return true;
    }
    if (format.empty() || format.front() < '0' || format.front() > '9') {
        result = 0;
        return true;
    }

    const auto* start = format.data();
    const auto [end, error] = std::from_chars(start, start + format.size(), result);
    if (error != std::errc{}) {
        return false;
    }
    format.remove_prefix(static_cast<size_t>(end - start));
    return true;
}

std::string_view ReadLength(std::string_view& format) {
    for (const auto candidate : {"I64"sv, "I32"sv, "hh"sv, "ll"sv, "h"sv, "l"sv,
                               "I"sv, "w"sv, "j"sv, "t"sv, "z"sv, "L"sv}) {
        if (format.starts_with(candidate)) {
            format.remove_prefix(candidate.size());
            return candidate;
        }
    }
    return {};
}

bool NarrowWide(std::wstring_view text, std::string& output) {
    if (text.empty()) {
        return true;
    }
    if (text.size() > INT_MAX) {
        return false;
    }
    const auto count = static_cast<int>(text.size());
    const int required = WideCharToMultiByte(CP_ACP, 0, text.data(), count, nullptr, 0, nullptr, nullptr);
    if (required == 0) {
        return false;
    }
    output.resize(static_cast<size_t>(required));
    return WideCharToMultiByte(CP_ACP, 0, text.data(), count, output.data(), required, nullptr, nullptr) ==
        required;
}

template<typename Arg>
int32_t Append(std::string& output, size_t capacity, const std::string& format, Arg argument) {
    const int count = std::snprintf(nullptr, 0, format.c_str(), argument);
    if (count < 0) {
        return InvalidArgument;
    }
    if (static_cast<size_t>(count) >= capacity - output.size()) {
        return RangeError;
    }
    const size_t start = output.size();
    output.resize(start + count);
    return std::snprintf(output.data() + start, static_cast<size_t>(count) + 1, format.c_str(), argument) ==
        count ? 0 : InvalidArgument;
}

int32_t AppendConversion(GuestCallContext& call, std::string_view& format, uint64_t& arguments,
                         size_t capacity, std::string& output) {
    std::string spec{"%"};
    for (; !format.empty() && "-+ #0"sv.find(format.front()) != End; format.remove_prefix(1)) {
        if (spec.find(format.front()) == End) {
            spec.push_back(format.front());
        }
    }

    int32_t width = 0;
    if (!ReadNumber(format, call, arguments, width)) {
        return InvalidArgument;
    }
    uint64_t fieldWidth = width;
    if (width < 0) {
        fieldWidth = -static_cast<int64_t>(width);
        if (spec.find('-') == End) {
            spec += '-';
        }
    }
    if (fieldWidth >= capacity - output.size()) {
        return RangeError;
    }
    if (fieldWidth != 0) {
        spec += std::to_string(fieldWidth);
    }

    int32_t precision = -1;
    if (format.starts_with('.')) {
        format.remove_prefix(1);
        if (!ReadNumber(format, call, arguments, precision)) {
            return InvalidArgument;
        }
        if (precision >= 0) {
            spec += '.' + std::to_string(precision);
        }
    }
    const auto length = ReadLength(format);
    if (format.empty()) {
        return InvalidArgument;
    }
    const char conversion = format.front();
    format.remove_prefix(1);

    uint64_t value = 0;
    if (!ReadArgument(call, arguments, value)) {
        return InvalidArgument;
    }

    if ("diouxX"sv.find(conversion) != End) {
        if (length == "L" || length == "w") {
            return InvalidArgument;
        }
        if (precision >= 0 && static_cast<size_t>(precision) >= capacity - output.size()) {
            return RangeError;
        }
        const bool isWide = length == "I64" || length == "ll" || length == "I" ||
            length == "j" || length == "z" || length == "t";
        spec += "ll";
        spec += conversion;
        if (conversion == 'd' || conversion == 'i') {
            long long integer = static_cast<int64_t>(value);
            if (!isWide) {
                integer = length == "hh" ? static_cast<int8_t>(value)
                    : length == "h" ? static_cast<int16_t>(value) : static_cast<int32_t>(value);
            }
            return Append(output, capacity, spec, integer);
        }

        unsigned long long integer = value;
        if (!isWide) {
            integer = length == "hh" ? static_cast<uint8_t>(value)
                : length == "h" ? static_cast<uint16_t>(value) : static_cast<uint32_t>(value);
        }
        return Append(output, capacity, spec, integer);
    }

    if ("aAeEfFgG"sv.find(conversion) != End) {
        if (!length.empty() && length != "L" && length != "l") {
            return InvalidArgument;
        }
        if (precision >= 0 && static_cast<size_t>(precision) >= capacity - output.size()) {
            return RangeError;
        }
        spec += conversion;
        return Append(output, capacity, spec, std::bit_cast<double>(value));
    }

    if (conversion == 'p' && length.empty() && precision < 0) {
        std::string pointer;
        const int32_t error = Append(pointer, 17, "%016llX", static_cast<unsigned long long>(value));
        const std::string layout = (spec.find('-') != End ? "%-" : "%") +
            (fieldWidth != 0 ? std::to_string(fieldWidth) : std::string{});
        return error == 0 ? Append(output, capacity, layout + 's', pointer.c_str()) : error;
    }

    if ("csCS"sv.find(conversion) != End) {
        if (!length.empty() && length != "h" && length != "l" && length != "w") {
            return InvalidArgument;
        }
        const bool wide = length == "l" || length == "w" ||
            (length.empty() && (conversion == 'C' || conversion == 'S'));
        std::string layout = spec.find('-') != End ? "%-" : "%";
        if (fieldWidth != 0) {
            layout += std::to_string(fieldWidth);
        }
        if (conversion == 'c' || conversion == 'C') {
            if (precision >= 0) {
                return InvalidArgument;
            }
            if (!wide) {
                return Append(output, capacity, layout + 'c', static_cast<int>(value & 0xFF));
            }
            const auto character = static_cast<wchar_t>(value);
            if (character == 0) {
                return Append(output, capacity, layout + 'c', 0);
            }
            std::string text;
            return NarrowWide(std::wstring_view(&character, 1), text)
                ? Append(output, capacity, layout + 's', text.c_str()) : InvalidArgument;
        }

        const size_t remaining = capacity - output.size();
        const size_t limit = precision >= 0 ? std::min<size_t>(precision, remaining) : remaining;
        const bool requireTerminator = precision < 0 || static_cast<size_t>(precision) > remaining;
        std::string text;
        if (value == 0) {
            text = "(null)";
        } else if (wide) {
            std::wstring guestText;
            if (!ReadText(call, value, limit, guestText, requireTerminator) ||
                !NarrowWide(guestText, text)) {
                return InvalidArgument;
            }
        } else if (!ReadText(call, value, limit, text, requireTerminator)) {
            return InvalidArgument;
        }
        if (precision >= 0) {
            layout += '.' + std::to_string(precision);
        }
        return Append(output, capacity, layout + 's', text.c_str());
    }

    return InvalidArgument;
}

bool FormatSecure(GuestCallContext& call, GuestHeap& heap) {
    const auto destination = call.Argument(1);
    const uint64_t capacity = call.Argument(2);
    const auto formatAddress = call.Argument(3);
    const auto fail = [&](int32_t error) {
        constexpr std::byte nul{};
        if (destination != 0 && capacity != 0) {
            call.memory.Write(destination, std::span(&nul, 1));
        }
        heap.SetErrno(error);
        return call.Return(UINT32_MAX);
    };

    if (destination == 0 || capacity == 0 || capacity > INT_MAX || formatAddress == 0 ||
        call.Argument(4) != 0) {
        return fail(InvalidArgument);
    }

    std::string text;
    if (!ReadText(call, formatAddress, 32768, text, true)) {
        return fail(InvalidArgument);
    }

    std::string output;
    uint64_t arguments = call.Argument(5);
    std::string_view format = text;
    while (!format.empty()) {
        if (format.front() == '%') {
            format.remove_prefix(1);
            if (!format.starts_with('%')) {
                const auto error = AppendConversion(call, format, arguments, capacity, output);
                if (error != 0) {
                    return fail(error);
                }
                continue;
            }
        }

        if (output.size() + 1 == capacity) {
            return fail(RangeError);
        }
        output.push_back(format.front());
        format.remove_prefix(1);
    }

    const auto bytes = std::as_bytes(std::span(output.c_str(), output.size() + 1));
    if (!call.memory.Write(destination, bytes)) {
        return fail(InvalidArgument);
    }
    return call.Return(output.size());
}


// Secure wide-character printf implementation. Guest wchar_t is UTF-16.
bool FormatWideSecure(GuestCallContext& call, GuestHeap& heap) {
    static_assert(sizeof(wchar_t) == 2);
    const uint64_t destination = call.Argument(1);
    const uint64_t capacity = call.Argument(2);
    const uint64_t formatAddress = call.Argument(3);

    const auto fail = [&](int32_t error) {
        const wchar_t nul = 0;
        if (destination && capacity)
            call.memory.Write(destination, std::as_bytes(std::span(&nul, 1)));
        heap.SetErrno(error);
        return call.Return(UINT32_MAX);
    };

    if (!destination || !capacity || capacity > 0x100000 ||
        !formatAddress || call.Argument(4) != 0)
        return fail(InvalidArgument);

    std::wstring format;
    if (!ReadText(call, formatAddress, 32768, format, true))
        return fail(InvalidArgument);

    std::wstring output;
    uint64_t arguments = call.Argument(5);

    auto append = [&](const std::wstring& spec, auto value) -> bool {
        std::vector<wchar_t> buffer(32768);
        const int count = std::swprintf(buffer.data(), buffer.size(), spec.c_str(), value);
        if (count < 0 || static_cast<size_t>(count) >= buffer.size() ||
            static_cast<size_t>(count) >= capacity - output.size())
            return false;
        output.append(buffer.data(), static_cast<size_t>(count));
        return true;
    };

    for (size_t i = 0; i < format.size();) {
        if (format[i] != L'%') {
            if (output.size() + 1 >= capacity)
                return fail(RangeError);
            output.push_back(format[i++]);
            continue;
        }

        ++i;
        if (i < format.size() && format[i] == L'%') {
            if (output.size() + 1 >= capacity)
                return fail(RangeError);
            output.push_back(L'%');
            ++i;
            continue;
        }

        std::wstring spec = L"%";
        while (i < format.size() && std::wstring_view(L"-+ #0").find(format[i]) != End) {
            if (spec.find(format[i]) == End)
                spec.push_back(format[i]);
            ++i;
        }

        int32_t width = 0;
        if (i < format.size() && format[i] == L'*') {
            uint64_t v = 0;
            if (!ReadArgument(call, arguments, v)) return fail(InvalidArgument);
            ++i;
            width = static_cast<int32_t>(v);
        } else {
            while (i < format.size() && format[i] >= L'0' && format[i] <= L'9') {
                if (width > 100000) return fail(RangeError);
                width = width * 10 + static_cast<int>(format[i++] - L'0');
            }
        }
        if (width < 0) {
            if (spec.find(L'-') == End) spec.push_back(L'-');
            width = -width;
        }
        if (width > 100000 || output.size() + static_cast<size_t>(width) >= capacity)
            return fail(RangeError);
        if (width) spec += std::to_wstring(width);

        int32_t precision = -1;
        if (i < format.size() && format[i] == L'.') {
            ++i;
            if (i < format.size() && format[i] == L'*') {
                uint64_t v = 0;
                if (!ReadArgument(call, arguments, v)) return fail(InvalidArgument);
                precision = static_cast<int32_t>(v);
                ++i;
            } else {
                precision = 0;
                while (i < format.size() && format[i] >= L'0' && format[i] <= L'9') {
                    if (precision > 100000) return fail(RangeError);
                    precision = precision * 10 + static_cast<int>(format[i++] - L'0');
                }
            }
            if (precision >= 0) {
                if (static_cast<size_t>(precision) >= capacity - output.size())
                    return fail(RangeError);
                spec += L"." + std::to_wstring(precision);
            }
        }

        std::wstring length;
        for (const wchar_t* candidate : {L"I64", L"I32", L"hh", L"ll", L"h", L"l", L"I", L"w", L"j", L"t", L"z", L"L"}) {
            const size_t n = std::wcslen(candidate);
            if (format.compare(i, n, candidate) == 0) {
                length = candidate;
                i += n;
                break;
            }
        }
        if (i >= format.size()) return fail(InvalidArgument);
        const wchar_t conversion = format[i++];

        uint64_t value = 0;
        if (!ReadArgument(call, arguments, value))
            return fail(InvalidArgument);

        if (std::wstring_view(L"diouxX").find(conversion) != End) {
            const bool wide = length == L"I64" || length == L"ll" ||
                length == L"I" || length == L"j" || length == L"z" || length == L"t";
            spec += L"ll";
            spec.push_back(conversion);
            if (conversion == L'd' || conversion == L'i') {
                long long v = static_cast<int64_t>(value);
                if (!wide) v = length == L"hh" ? static_cast<int8_t>(value) :
                    length == L"h" ? static_cast<int16_t>(value) : static_cast<int32_t>(value);
                if (!append(spec, v)) return fail(RangeError);
            } else {
                unsigned long long v = value;
                if (!wide) v = length == L"hh" ? static_cast<uint8_t>(value) :
                    length == L"h" ? static_cast<uint16_t>(value) : static_cast<uint32_t>(value);
                if (!append(spec, v)) return fail(RangeError);
            }
            continue;
        }

        if (std::wstring_view(L"aAeEfFgG").find(conversion) != End) {
            spec.push_back(conversion);
            if (!append(spec, std::bit_cast<double>(value)))
                return fail(RangeError);
            continue;
        }

        if (conversion == L'p' && length.empty()) {
            spec += L"llX";
            if (!append(spec, static_cast<unsigned long long>(value)))
                return fail(RangeError);
            continue;
        }

        if (conversion == L'c' || conversion == L'C') {
            const bool narrow = length == L"h" || (length.empty() && conversion == L'C');
            if (narrow) {
                char ch = static_cast<char>(value);
                wchar_t wc = static_cast<unsigned char>(ch);
                if (!append(spec + L"lc", static_cast<int>(wc)))
                    return fail(RangeError);
            } else {
                if (!append(spec + L"lc", static_cast<int>(value & 0xFFFF)))
                    return fail(RangeError);
            }
            continue;
        }

        if (conversion == L's' || conversion == L'S') {
            const bool narrow = length == L"h" || (length.empty() && conversion == L'S');
            std::wstring text;
            if (value == 0) {
                text = L"(null)";
            } else if (narrow) {
                std::string bytes;
                const size_t limit = precision >= 0 ? static_cast<size_t>(precision) : 32768;
                if (!ReadText(call, value, limit, bytes, precision < 0))
                    return fail(InvalidArgument);
                if (!bytes.empty()) {
                    const int needed = MultiByteToWideChar(CP_ACP, 0, bytes.data(),
                        static_cast<int>(bytes.size()), nullptr, 0);
                    if (needed <= 0) return fail(InvalidArgument);
                    text.resize(static_cast<size_t>(needed));
                    if (MultiByteToWideChar(CP_ACP, 0, bytes.data(),
                        static_cast<int>(bytes.size()), text.data(), needed) != needed)
                        return fail(InvalidArgument);
                }
            } else {
                const size_t limit = precision >= 0 ? static_cast<size_t>(precision) : 32768;
                if (!ReadText(call, value, limit, text, precision < 0))
                    return fail(InvalidArgument);
            }

            if (precision >= 0 && text.size() > static_cast<size_t>(precision))
                text.resize(static_cast<size_t>(precision));

            const std::wstring layout = spec + L"ls";
            if (!append(layout, text.c_str()))
                return fail(RangeError);
            continue;
        }

        return fail(InvalidArgument);
    }

    const wchar_t nul = 0;
    if (output.size() + 1 > capacity)
        return fail(RangeError);

    std::vector<wchar_t> result(output.begin(), output.end());
    result.push_back(nul);
    if (!call.memory.Write(destination,
            std::as_bytes(std::span(result.data(), result.size()))))
        return fail(InvalidArgument);

    return call.Return(output.size());
}

} // namespace

void RegisterGuestFormattedOutput(Emulator& emulator, GuestHeap& heap) {
    const auto registerFormatted = [&emulator, &heap](const char* library) {
        const auto handler = [&heap](GuestCallContext& call) {
            return FormatSecure(call, heap);
        };

        emulator.GetModuleManager().RegisterSystemImport(
            library, "__stdio_common_vsprintf", handler
        );

        emulator.GetModuleManager().RegisterSystemImport(
            library, "__stdio_common_vsprintf_s", handler
        );

        emulator.GetModuleManager().RegisterSystemImport(
            library, "__stdio_common_vswprintf_s",
            [&heap](GuestCallContext& call) { return FormatWideSecure(call, heap); }
        );
    };

    registerFormatted("ucrtbase.dll");
    registerFormatted("api-ms-win-crt-stdio-l1-1-0.dll");
}

} // namespace xse::runtime
