# XSE — Xbox Series S Emulator

<p align="center">
  <img src="https://img.shields.io/badge/Development-5%25-orange?style=for-the-badge" alt="Development progress: 15%">
  <img src="https://img.shields.io/badge/Version-0.2.0-blue?style=for-the-badge" alt="Version 0.2.0">
  <img src="https://img.shields.io/badge/Language-C%2B%2B20-00599C?style=for-the-badge" alt="C++20">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D4?style=for-the-badge" alt="Windows">
</p>

> **Overall estimated progress: 15%.**
>
> XSE is an experimental Xbox Series S emulation project. Its core infrastructure is under active development, but it cannot yet be considered a playable Xbox emulator. No commercial game compatibility is currently claimed.

---

## What is XSE?

**XSE (Xbox Series Emulator)** is an independent project aiming to build an emulator for Xbox Series S.

The long-term goal is to create a system capable of loading Xbox executable files, reproducing the console's runtime environment, handling system services, managing memory and threads, and eventually translating graphics workloads to Windows.

This is a long-term research and engineering project. The current focus is on building the underlying infrastructure rather than pretending that incomplete components already provide full console compatibility.

**Repository:** [github.com/Pawnik/XSE](https://github.com/Pawnik/XSE)

## Current development status

The project has moved beyond an empty emulator skeleton. Several important subsystems have already been implemented and connected.

| Subsystem | Current state |
|---|---|
| PE executable loader | Initial implementation |
| Guest memory management | Implemented foundation |
| CPU execution | Unicorn-based interpreter integration |
| Kernel runtime | Initial implementation |
| Kernel objects and threads | Initial implementation |
| Import dispatcher | Initial implementation |
| Module manager | Initial implementation |
| Guest library runtime | Initial implementation |
| Guest heap and synchronization | Initial implementation |
| XVD container reader | Initial implementation |
| XVD cryptographic support | Initial implementation |
| MSIXVC manifest parsing | Initial implementation |
| NTFS and XVC reading | Under development |
| Direct3D 12 backend | Basic rendering foundation |
| Xbox graphics emulation | Not implemented |
| Full system compatibility | Not implemented |
| Commercial game compatibility | Not established |

*These labels describe the current codebase, not independently verified compatibility levels.*

## Architecture

XSE is written primarily in **C++20** and uses a modular architecture.

### CPU and execution

- CPU state management.
- Guest memory access.
- Instruction execution through Unicorn Engine.
- Execution hooks and context handling.
- Guest executable entry-point support.
- Import resolution and dispatch.

### Kernel and system runtime

- Kernel runtime foundation.
- Kernel object management.
- Guest thread infrastructure.
- Synchronization primitives.
- Guest environment and CRT support.
- Module loading and unloading.

### Executable and storage support

- AMD64 PE32+ executable loading foundation.
- Section mapping and relocation handling.
- Import and export processing.
- XVD container parsing.
- XVD cryptographic routines.
- MSIXVC manifest parsing.
- NTFS and XVC storage components.

### Graphics

The project currently contains an initial Direct3D 12 backend.

This is an important starting point, but it is **not yet an Xbox GPU emulator**. A complete graphics implementation will require substantially more work, including command processing, resource management, synchronization, shader translation and compatibility with the Xbox graphics environment.

## Technology

| Technology | Purpose |
|---|---|
| C++20 | Main programming language |
| CMake | Build configuration |
| Unicorn Engine | CPU execution foundation |
| Direct3D 12 | Windows graphics backend |
| Windows API | Platform integration |
| BCrypt | Cryptographic primitives |

## Building from source

### Requirements

- Windows 10 or Windows 11, x64.
- CMake 3.25 or newer.
- C++20-compatible compiler.
- Unicorn Engine development files.
- Windows SDK with Direct3D 12 headers and libraries.
- Ninja or another supported CMake generator.

### Build

Clone the repository:

```powershell
git clone https://github.com/Pawnik/XSE.git
cd XSE
```

Configure the project:

```powershell
cmake -S . -B build -G Ninja
```

Build:

```powershell
cmake --build build --config Release
```

Run tests:

```powershell
ctest --test-dir build --output-on-failure
```

### Unicorn configuration

The current CMake configuration uses these default MSYS2 UCRT64 paths:

```text
C:/msys64/ucrt64/include
C:/msys64/ucrt64/lib/libunicorn.dll.a
```

If Unicorn is installed elsewhere, configure its paths explicitly:

```powershell
cmake -S . -B build -G Ninja `
  -DUNICORN_INCLUDE_DIR="C:/path/to/unicorn/include" `
  -DUNICORN_LIBRARY="C:/path/to/unicorn/lib/libunicorn.dll.a"
```

The Unicorn runtime DLL must also be available when running the executable.

## Development roadmap

The project is being developed in stages. The following roadmap describes the intended engineering direction, not a promise of compatibility or completion dates.

- [x] Establish the C++20 and CMake project structure.
- [x] Implement the initial guest memory infrastructure.
- [x] Integrate Unicorn Engine.
- [x] Build the initial PE loading infrastructure.
- [x] Establish kernel runtime and object-management foundations.
- [x] Implement initial module and import management.
- [x] Add guest heap, library and thread infrastructure.
- [x] Add initial XVD and MSIXVC support.
- [x] Establish a basic Direct3D 12 backend.
- [ ] Improve PE loading correctness and validation.
- [ ] Expand CPU execution and exception handling.
- [ ] Implement more Xbox kernel functionality.
- [ ] Improve guest process and thread lifecycle management.
- [ ] Expand filesystem and storage compatibility.
- [ ] Develop Xbox graphics command processing.
- [ ] Implement shader translation and resource handling.
- [ ] Establish a reproducible system boot process.
- [ ] Reach the first successful Xbox game execution.
- [ ] Expand compatibility through systematic testing.

## Project philosophy

XSE is being developed as an actual emulator, not as a mock interface or a collection of disconnected demonstrations.

The priorities are:

1. **Correctness first** — implemented components must behave predictably.
2. **Modular architecture** — subsystems should be independently maintainable.
3. **Real implementations** — avoid replacing unfinished functionality with fake success states.
4. **Incremental compatibility** — build toward real executable and system support.
5. **Testing** — validate individual components before relying on them in a complete system.

## Important limitations

XSE is currently experimental.

- It does not currently promise that Xbox Series S games will boot.
- A working PE loader does not automatically mean Xbox executable compatibility.
- Unicorn integration is an execution foundation, not a complete Xbox CPU implementation.
- The current Direct3D 12 backend does not reproduce the Xbox GPU.
- XVD parsing does not imply complete support for every Xbox storage format.
- System libraries, kernel APIs and console services still require extensive implementation.

**The 5% progress figure is a rough estimate of the overall emulator project, not a measured percentage of source code completed.** Emulator compatibility depends on many interconnected systems, and progress in one subsystem does not translate directly into playable games.

## Contributing

XSE is an ongoing engineering project. Suggestions, bug reports, architectural discussions and code contributions are welcome.

When reporting a problem, include:

- The exact build configuration.
- Compiler and CMake versions.
- The complete error message or crash log.
- Steps required to reproduce the issue.

## Disclaimer

XSE is an independent research and development project. It is not affiliated with, endorsed by, or associated with Microsoft or Xbox.

This repository does not include Xbox firmware, copyrighted games, proprietary SDK files or other proprietary Microsoft assets.

All trademarks belong to their respective owners.

---

<p align="center">
  <b>XSE — Building an Xbox emulator, one subsystem at a time.</b>
</p>
