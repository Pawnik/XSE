#include "xse/guest_environment.hpp"

#include "xse/emulator.hpp"
#include "xse/module_manager.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <functional>
#include <string>
#include <unordered_set>
#include <utility>

namespace xse::kernel {
namespace {

using memory::GuestMemory;
using memory::MemoryPermission;

constexpr uint64_t TebSize = 0x2000;
constexpr uint64_t PebSize = 0x1000;
constexpr uint64_t MaxStaticTlsSize = 64 * 1024 * 1024;
constexpr uint64_t GuestProcessId = 0x1000;

struct UnicodeString {
    uint16_t length = 0;
    uint16_t capacity = 0;
    uint32_t padding = 0;
    uint64_t buffer = 0;
};

struct ProcessParameters {
    std::array<std::byte, 96> prefix{};
    UnicodeString imagePath;
    UnicodeString commandLine;
};

struct ProcessEnvironment {
    std::array<std::byte, 16> prefix{};
    uint64_t imageBase = 0;
    uint64_t loaderData = 0;
    uint64_t parameters = 0;
};

struct ThreadEnvironment {
    uint64_t exceptionList = UINT64_MAX;
    uint64_t stackTop = 0;
    uint64_t stackLimit = 0;
    uint64_t subsystemData = 0;
    uint64_t fiberData = 0;
    uint64_t arbitraryUserPointer = 0;
    uint64_t self = 0;
    uint64_t environmentPointer = 0;
    uint64_t processId = GuestProcessId;
    uint64_t threadId = 0;
    uint64_t rpcHandle = 0;
    uint64_t staticTlsArray = 0;
    uint64_t process = 0;
    uint32_t lastError = 0;
    uint32_t ownedCriticalSections = 0;
};

struct CrtStream {
    uint64_t buffer = 0;
    uint64_t cursor = 0;
    int32_t count = 0;
};

struct CrtLocaleConversion {
    std::array<uint64_t, 10> narrowStrings{};
    std::array<int8_t, 8> monetaryFields{};
    std::array<uint64_t, 8> wideStrings{};
};
static_assert(sizeof(CrtLocaleConversion) == 152);

constexpr std::array<uint16_t, 257> MakeCtypeTable() {
    constexpr uint16_t Upper = 0x01, Lower = 0x02, Digit = 0x04, Space = 0x08;
    constexpr uint16_t Punct = 0x10, Control = 0x20, Blank = 0x40, Hex = 0x80;
    std::array<uint16_t, 257> table{};
    for (int c = 0; c < 32; ++c) table[c + 1] = Control;
    for (int c = '\t'; c <= '\r'; ++c) table[c + 1] |= Space;
    table[' ' + 1] = Space | Blank;
    for (int c = '!'; c <= '~'; ++c) table[c + 1] = Punct;
    for (int c = '0'; c <= '9'; ++c) table[c + 1] = Digit | Hex;
    for (int c = 'A'; c <= 'Z'; ++c) table[c + 1] = Upper | (c <= 'F' ? Hex : 0);
    for (int c = 'a'; c <= 'z'; ++c) table[c + 1] = Lower | (c <= 'f' ? Hex : 0);
    table[127 + 1] = Control;
    return table;
}

struct NarrowCrt {
    static constexpr size_t StandardStreamCount = 3;
    static constexpr size_t LocaleCategoryCount = 6;
    uint32_t argc = 0;
    uint32_t padding = 0;
    uint64_t argv = 0;
    uint64_t environment = 0;
    std::array<uint64_t, 2> arguments{};
    uint64_t environmentTerminator = 0;
    std::array<CrtStream, StandardStreamCount> standardStreams{};
    std::array<char, 2> localeName{'C', '\0'};
    std::array<char, 2> decimalPoint{'.', '\0'};
    std::array<wchar_t, 2> wideDecimalPoint{L'.', L'\0'};
    std::array<uint64_t, LocaleCategoryCount> categoryNames{};
    std::array<uint16_t, 257> characterTypes = MakeCtypeTable();
    CrtLocaleConversion conversion;
    uint32_t appType = 0;
    uint32_t fileMode = 0x4000;
    uint32_t commitMode = 0;
};

static_assert(sizeof(wchar_t) == 2);
static_assert(offsetof(ProcessEnvironment, imageBase) == 0x10 &&
              offsetof(ProcessEnvironment, parameters) == 0x20);
static_assert(offsetof(ProcessParameters, imagePath) == 0x60 &&
              offsetof(ProcessParameters, commandLine) == 0x70);
static_assert(offsetof(ThreadEnvironment, staticTlsArray) == 0x58 &&
              offsetof(ThreadEnvironment, process) == 0x60 &&
              offsetof(ThreadEnvironment, lastError) == GuestEnvironment::LastErrorOffset);

uint64_t AlignUp(uint64_t value, uint64_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}

uint64_t Allocate(GuestMemory& memory, uint64_t size) {
    size = AlignUp(size, GuestMemory::PAGE_SIZE);
    const auto address = memory.Allocate(size);
    if (!address) {
        return 0;
    }
    if (!memory.Commit(*address, size, MemoryPermission::Read | MemoryPermission::Write)) {
        memory.Release(*address);
        return 0;
    }
    return *address;
}

template<typename T>
bool Read(const GuestMemory& memory, uint64_t address, T& value) {
    return memory.Read(address, std::as_writable_bytes(std::span(&value, 1)));
}

template<typename T>
bool Write(GuestMemory& memory, uint64_t address, const T& value) {
    return memory.Write(address, std::as_bytes(std::span(&value, 1)));
}

template<typename Char>
bool WriteText(GuestMemory& memory, uint64_t address, const std::basic_string<Char>& value) {
    return memory.Write(address, std::as_bytes(std::span(value.c_str(), value.size() + 1)));
}

UnicodeString Describe(const std::wstring& value, uint64_t address) {
    return {static_cast<uint16_t>(value.size() * 2),
            static_cast<uint16_t>((value.size() + 1) * 2), 0, address};
}

} // namespace

GuestEnvironment::GuestEnvironment(Emulator& emulator)
    : emulator_(emulator) {
    auto& modules = emulator_.GetModuleManager();
    modules.RegisterApiSet("api-ms-win-core-processenvironment-l1-1-0", "kernelbase.dll");
    for (const auto* library : {"kernel32.dll", "kernelbase.dll"}) {
        modules.RegisterSystemImport(library, "GetCommandLineA", [this](GuestCallContext& call) {
            return call.Return(commandLineA_);
        });
        modules.RegisterSystemImport(library, "GetCommandLineW", [this](GuestCallContext& call) {
            return call.Return(commandLineW_);
        });
    }
    modules.RegisterSystemImport("ucrtbase.dll", "_initialize_narrow_environment", [this](GuestCallContext& call) {
        if (narrowCrt_ == 0 || !Write(call.memory, narrowCrt_ + offsetof(NarrowCrt, environment),
                narrowCrt_ + offsetof(NarrowCrt, environmentTerminator))) {
            return call.Return(UINT32_MAX);
        }
        return call.Return(0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_configure_narrow_argv", [this](GuestCallContext& call) {
        const auto mode = static_cast<uint32_t>(call.Argument(0));
        if (mode > 2 || narrowCrt_ == 0) {
            emulator_.SetCrtErrno(EINVAL);
            return call.Return(EINVAL);
        }
        uint64_t first = 0;
        if (!Read(call.memory, narrowCrt_ + offsetof(NarrowCrt, arguments), first)) {
            return call.Return(EINVAL);
        }
        const uint32_t count = mode != 0 && first != 0 ? 1 : 0;
        const uint64_t argv = mode == 0 ? 0 : narrowCrt_ + offsetof(NarrowCrt, arguments);
        return Write(call.memory, narrowCrt_ + offsetof(NarrowCrt, argc), count) &&
            Write(call.memory, narrowCrt_ + offsetof(NarrowCrt, argv), argv) && call.Return(0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "__p___argc", [this](GuestCallContext& call) {
        return call.Return(narrowCrt_ ? narrowCrt_ + offsetof(NarrowCrt, argc) : 0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "__p___argv", [this](GuestCallContext& call) {
        return call.Return(narrowCrt_ ? narrowCrt_ + offsetof(NarrowCrt, argv) : 0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "__p__environ", [this](GuestCallContext& call) {
        return call.Return(narrowCrt_ ? narrowCrt_ + offsetof(NarrowCrt, environment) : 0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_get_narrow_winmain_command_line", [this](GuestCallContext& call) {
        return call.Return(commandLineEndA_);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "__acrt_iob_func", [this](GuestCallContext& call) {
        const auto index = static_cast<uint32_t>(call.Argument(0));
        if (narrowCrt_ == 0 || index >= NarrowCrt::StandardStreamCount) {
            return call.Return(0);
        }
        return call.Return(narrowCrt_ + offsetof(NarrowCrt, standardStreams) + index * sizeof(CrtStream));
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_get_stream_buffer_pointers", [this](GuestCallContext& call) {
        const uint64_t stream = call.Argument(0);
        const uint64_t first = narrowCrt_ + offsetof(NarrowCrt, standardStreams);
        if (narrowCrt_ == 0 || stream < first || stream - first >= sizeof(NarrowCrt::standardStreams) ||
            (stream - first) % sizeof(CrtStream) != 0) {
            emulator_.SetCrtErrno(EINVAL);
            return call.Return(EINVAL);
        }
        constexpr std::array offsets{offsetof(CrtStream, buffer), offsetof(CrtStream, cursor),
                                     offsetof(CrtStream, count)};
        for (uint32_t index = 0; index < offsets.size(); ++index) {
            const uint64_t output = call.Argument(index + 1);
            if (output != 0 && !Write(call.memory, output, stream + offsets[index])) {
                return false;
            }
        }
        return call.Return(0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "setlocale", [this](GuestCallContext& call) {
        const auto category = static_cast<uint32_t>(call.Argument(0));
        if (narrowCrt_ == 0 || category >= NarrowCrt::LocaleCategoryCount) {
            emulator_.SetCrtErrno(EINVAL);
            return call.Return(0);
        }
        const auto requested = call.Argument(1);
        if (requested != 0) {
            std::string name;
            if (!call.ReadString(requested, name, 256) || (!name.empty() && name != "C")) {
                return call.Return(0);
            }
        }
        return call.Return(narrowCrt_ + offsetof(NarrowCrt, localeName));
    });
    modules.RegisterSystemImport("ucrtbase.dll", "localeconv", [this](GuestCallContext& call) {
        return call.Return(narrowCrt_ ? narrowCrt_ + offsetof(NarrowCrt, conversion) : 0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "__pctype_func", [this](GuestCallContext& call) {
        return call.Return(narrowCrt_ ? narrowCrt_ + offsetof(NarrowCrt, characterTypes) + sizeof(uint16_t) : 0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "___lc_locale_name_func", [this](GuestCallContext& call) {
        return call.Return(narrowCrt_ ? narrowCrt_ + offsetof(NarrowCrt, categoryNames) : 0);
    });
    for (const auto* name : {"___lc_codepage_func", "___lc_collate_cp_func"}) {
        modules.RegisterSystemImport("ucrtbase.dll", name, [](GuestCallContext& call) { return call.Return(0); });
    }
    modules.RegisterSystemImport("ucrtbase.dll", "___mb_cur_max_func",
        [](GuestCallContext& call) { return call.Return(1); });
    modules.RegisterSystemImport("ucrtbase.dll", "_set_app_type", [this](GuestCallContext& call) {
        const auto type = static_cast<uint32_t>(call.Argument(0));
        return narrowCrt_ != 0 && Write(call.memory, narrowCrt_ + offsetof(NarrowCrt, appType), type) &&
            call.Return(0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_query_app_type", [this](GuestCallContext& call) {
        uint32_t type = 0;
        return narrowCrt_ != 0 && Read(call.memory, narrowCrt_ + offsetof(NarrowCrt, appType), type) &&
            call.Return(type);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_set_fmode", [this](GuestCallContext& call) {
        const auto mode = static_cast<uint32_t>(call.Argument(0));
        if (mode != 0x4000 && mode != 0x8000 && mode != 0x10000) { // _O_TEXT, _O_BINARY, _O_WTEXT
            emulator_.SetCrtErrno(EINVAL);
            return call.Return(EINVAL);
        }
        return narrowCrt_ != 0 && Write(call.memory, narrowCrt_ + offsetof(NarrowCrt, fileMode), mode) &&
            call.Return(0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "_get_fmode", [this](GuestCallContext& call) {
        const auto output = call.Argument(0);
        if (output == 0) {
            emulator_.SetCrtErrno(EINVAL);
            return call.Return(EINVAL);
        }
        uint32_t mode = 0;
        return narrowCrt_ != 0 && Read(call.memory, narrowCrt_ + offsetof(NarrowCrt, fileMode), mode) &&
            Write(call.memory, output, mode) && call.Return(0);
    });
    modules.RegisterSystemImport("ucrtbase.dll", "__p__commode", [this](GuestCallContext& call) {
        return call.Return(narrowCrt_ ? narrowCrt_ + offsetof(NarrowCrt, commitMode) : 0);
    });
}

void GuestEnvironment::SetExecutablePath(std::filesystem::path path) {
    executablePath_ = std::move(path);
}

void GuestEnvironment::SetExecutableBase(uint64_t base) noexcept {
    executableBase_ = base;
}

bool GuestEnvironment::Initialize() {
    if (processEnvironment_ != 0) {
        return true;
    }
    auto& modules = emulator_.GetModuleManager();
    auto& memory = emulator_.GetMemory();

    std::vector<const loader::LoadedModule*> orderedModules;
    std::unordered_set<uint64_t> visited;
    const std::function<void(const loader::LoadedModule&)> visit = [&](const auto& module) {
        if (!visited.insert(module.base).second) {
            return;
        }
        for (const auto& name : module.dependencies) {
            if (const auto* dependency = modules.Find(name)) {
                visit(*dependency);
            }
        }
        orderedModules.push_back(&module);
    };
    if (const auto* executable = modules.FindByBase(executableBase_)) {
        visit(*executable);
    }
    for (const auto& module : modules.GetModules()) {
        visit(module);
    }

    std::vector<TlsTemplate> tls;
    std::vector<uint64_t> indexAddresses;
    std::vector<Initializer> initializers;
    size_t executableTlsIndex = 0;
    for (const auto* module : orderedModules) {
        if (module->tls) {
            const auto& directory = *module->tls;
            if (directory.addressOfIndex == 0 ||
                directory.endAddressOfRawData < directory.startAddressOfRawData ||
                (directory.startAddressOfRawData == 0 && directory.endAddressOfRawData != 0)) {
                return false;
            }

            const uint64_t rawSize = directory.endAddressOfRawData - directory.startAddressOfRawData;
            TlsTemplate entry;
            entry.size = rawSize + directory.sizeOfZeroFill;
            if (entry.size > MaxStaticTlsSize) {
                return false;
            }
            const auto alignment = (directory.characteristics >> 20) & 15;
            entry.alignment = alignment == 0 ? 8 : 1ull << (alignment - 1);
            entry.data.resize(static_cast<size_t>(rawSize));
            if (rawSize != 0 && !memory.Read(directory.startAddressOfRawData, entry.data)) {
                return false;
            }
            if (module->base == executableBase_) {
                executableTlsIndex = tls.size();
            }
            tls.push_back(std::move(entry));
            indexAddresses.push_back(directory.addressOfIndex);

            if (directory.addressOfCallbacks != 0) {
                const uint64_t end = module->base + module->imageSize;
                auto address = directory.addressOfCallbacks;
                bool terminated = false;
                while (address < end && end - address >= sizeof(uint64_t)) {
                    uint64_t callback = 0;
                    if (!Read(memory, address, callback)) {
                        return false;
                    }
                    if (callback == 0) {
                        terminated = true;
                        break;
                    }
                    if (!memory.IsMapped(callback, 1, MemoryPermission::Execute)) {
                        return false;
                    }
                    initializers.push_back({callback, module->base, false});
                    address += sizeof(callback);
                }
                if (!terminated) {
                    return false;
                }
            }
        }

        if (module->isDll && module->entryPoint != 0) {
            initializers.push_back({module->entryPoint, module->base, true});
        }
    }

    // The main image owns slot zero. Dependency order still governs callbacks.
    if (executableTlsIndex != 0) {
        const auto mainTemplate = tls.begin() + executableTlsIndex;
        std::rotate(tls.begin(), mainTemplate, mainTemplate + 1);
        const auto mainIndex = indexAddresses.begin() + executableTlsIndex;
        std::rotate(indexAddresses.begin(), mainIndex, mainIndex + 1);
    }
    uint64_t threadSize = TebSize + tls.size() * sizeof(uint64_t);
    for (auto& entry : tls) {
        entry.offset = AlignUp(threadSize, entry.alignment);
        threadSize = entry.offset + std::max<uint64_t>(1, entry.size);
        if (threadSize > MaxStaticTlsSize) {
            return false;
        }
    }

    auto path = executablePath_;
    if (path.empty()) {
        if (const auto* image = modules.FindByBase(executableBase_)) {
            path = image->name;
        }
    }
    const auto imagePath = path.wstring();
    auto commandLine = imagePath;
    const auto argument = path.u8string();
    auto utf8 = argument;
    if (imagePath.find_first_of(L" \t") != std::wstring::npos) {
        commandLine = L'"' + commandLine + L'"';
        utf8 = u8'"' + utf8 + u8'"';
    }
    if (imagePath.size() >= UINT16_MAX / 2 || commandLine.size() >= UINT16_MAX / 2) {
        return false;
    }

    const auto parameterOffset = PebSize;
    const uint64_t imagePathOffset = parameterOffset + sizeof(ProcessParameters);
    const uint64_t commandLineOffset = imagePathOffset + (imagePath.size() + 1) * sizeof(wchar_t);
    const uint64_t commandLineAOffset = commandLineOffset + (commandLine.size() + 1) * sizeof(wchar_t);
    const uint64_t commandLineEnd = commandLineAOffset + utf8.size();
    const uint64_t crtOffset = AlignUp(commandLineEnd + 1, 8);
    const uint64_t argumentOffset = crtOffset + sizeof(NarrowCrt);
    const uint64_t base = Allocate(memory, argumentOffset + argument.size() + 1);
    if (base == 0) {
        return false;
    }
    ProcessEnvironment peb;
    peb.imageBase = executableBase_;
    peb.parameters = base + parameterOffset;
    ProcessParameters parameters;
    parameters.imagePath = Describe(imagePath, base + imagePathOffset);
    parameters.commandLine = Describe(commandLine, base + commandLineOffset);
    NarrowCrt crt;
    crt.arguments[0] = argument.empty() ? 0 : base + argumentOffset;
    const uint64_t crtAddress = base + crtOffset;
    crt.conversion.narrowStrings.fill(crtAddress + offsetof(NarrowCrt, decimalPoint) + 1);
    crt.conversion.narrowStrings.front() = crtAddress + offsetof(NarrowCrt, decimalPoint);
    crt.conversion.wideStrings.fill(crtAddress + offsetof(NarrowCrt, wideDecimalPoint) + sizeof(wchar_t));
    crt.conversion.wideStrings.front() = crtAddress + offsetof(NarrowCrt, wideDecimalPoint);
    crt.conversion.monetaryFields.fill(INT8_MAX);

    if (!Write(memory, base, peb) || !Write(memory, peb.parameters, parameters) ||
        !WriteText(memory, parameters.imagePath.buffer, imagePath) ||
        !WriteText(memory, parameters.commandLine.buffer, commandLine) ||
        !WriteText(memory, base + commandLineAOffset, utf8) ||
        !Write(memory, base + crtOffset, crt) ||
        !WriteText(memory, base + argumentOffset, argument)) {
        memory.Release(base);
        return false;
    }
    for (size_t index = 0; index < indexAddresses.size(); ++index) {
        if (!Write(memory, indexAddresses[index], static_cast<uint32_t>(index))) {
            memory.Release(base);
            return false;
        }
    }

    processEnvironment_ = base;
    commandLineW_ = parameters.commandLine.buffer;
    commandLineA_ = base + commandLineAOffset;
    commandLineEndA_ = base + commandLineEnd;
    narrowCrt_ = base + crtOffset;
    threadEnvironmentSize_ = threadSize;
    tls_ = std::move(tls);
    initializers_ = std::move(initializers);
    return true;
}

uint64_t GuestEnvironment::AttachThread(uint32_t id, uint64_t stackBase, uint64_t stackSize) {
    auto& memory = emulator_.GetMemory();
    const uint64_t teb = Allocate(memory, threadEnvironmentSize_);
    if (teb == 0) {
        return 0;
    }

    ThreadEnvironment environment;
    environment.self = teb;
    environment.stackTop = stackBase + stackSize;
    environment.stackLimit = stackBase;
    environment.threadId = id;
    environment.staticTlsArray = tls_.empty() ? 0 : teb + TebSize;
    environment.process = processEnvironment_;
    if (!Write(memory, teb, environment)) {
        memory.Release(teb);
        return 0;
    }

    for (size_t index = 0; index < tls_.size(); ++index) {
        const uint64_t address = teb + tls_[index].offset;
        if (!Write(memory, environment.staticTlsArray + index * sizeof(address), address) ||
            (!tls_[index].data.empty() && !memory.Write(address, tls_[index].data))) {
            memory.Release(teb);
            return 0;
        }
    }
    return teb;
}

std::span<const GuestEnvironment::Initializer> GuestEnvironment::Initializers() const noexcept {
    return initializers_;
}

void GuestEnvironment::Reset() {
    if (processEnvironment_ != 0) {
        emulator_.GetMemory().Release(processEnvironment_);
    }
    executablePath_.clear();
    executableBase_ = 0;
    processEnvironment_ = 0;
    commandLineA_ = 0;
    commandLineW_ = 0;
    commandLineEndA_ = 0;
    narrowCrt_ = 0;
    threadEnvironmentSize_ = 0;
    tls_.clear();
    initializers_.clear();
}

} // namespace xse::kernel
