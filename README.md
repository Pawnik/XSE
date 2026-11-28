# XSE — Xbox Series X|S Emulator

**XSE** is an experimental Xbox Series X|S emulation project focused on executing Xbox game binaries in a Windows environment.

> **Overall estimated progress: 15%.**

The project is in an early development stage. Its current focus is guest CPU execution, executable loading, kernel services, memory management, and the foundations of Xbox graphics support.

> **Development status:** Experimental — not ready for general game compatibility.

## Current Development Status

| Component | Status |
|---|---|
| AMD64 PE32+ executable loading | Implemented foundation |
| Guest CPU execution | Unicorn-based interpreter |
| AVX instruction support | Partial VEX/AVX implementation |
| Guest virtual memory | Implemented |
| Memory synchronization | Incremental page tracking |
| Kernel runtime | Initial implementation |
| Kernel imports | Expanding |
| Guest threads and synchronization | Initial implementation |
| CRT environment | Initial implementation |
| XVD container parsing | Initial implementation |
| XVD AES-XTS decryption | Implemented foundation |
| MSIXVC manifest parsing | Initial implementation |
| GPU virtual address reservation | Initial implementation |
| GPU resource mapping | Not complete |
| Direct3D 12 translation | Not complete |
| Xbox GPU emulation | Not implemented |
| Commercial game compatibility | Not established |

## Implemented Features

### CPU Execution

- AMD64 guest instruction execution through Unicorn Engine.
- Guest CPU state management.
- Guest memory synchronization.
- Import dispatching and execution hooks.
- Initial VEX/AVX instruction handling, including selected move, XOR, and vector-state instructions.
- Guest execution limits and yield handling.

AVX support is partial. Full AVX, AVX2, and other required instruction sets are not yet implemented.

### Executable Loading

- AMD64 PE32+ image parsing.
- Section loading and memory layout.
- Relocation processing.
- Import and export handling.
- Runtime function metadata.
- Guest executable entry-point execution.
- Initial guest library loading and unloading.

### Memory Management

- Guest virtual memory reservations.
- Memory allocation, commitment, decommitment, and release.
- Memory protection management.
- Page-level revision tracking.
- Incremental synchronization between guest memory and the CPU execution engine.

### Kernel and Runtime

Initial implementations of:

- Kernel memory services.
- Kernel object and handle management.
- Guest thread management.
- Synchronization primitives.
- Guest process termination.
- CRT environment and error handling.
- Selected Windows-compatible imports.
- Initial registry compatibility.

Some system calls and environment values are currently simplified or implemented as compatibility placeholders.

### GPU Virtual Memory

The project now includes initial support for the graphics virtual address space.

Implemented foundations:

- `D3D12ConfigureVirtualMemoryX` import handling.
- Graphics address-space configuration.
- Separate CPU and GPU virtual address reservations.
- `XMemVirtualAlloc` handling for supported graphics allocation parameters.
- Initial memory-window management.

**Important:** Virtual address reservation does not equal GPU memory emulation. Resource mapping, GPU page management, synchronization, command processing, and Direct3D 12 translation remain unfinished.

### Xbox Storage and Packages

Initial implementations include:

- XVD container header parsing.
- XVD metadata inspection.
- AES-XTS decryption foundation.
- MSIXVC manifest parsing.

These components still require broader compatibility testing against retail game packages.

## Development Diagnostics

XSE includes a `--trace-pe` mode for inspecting executable loading and import resolution.

It is intended to help identify missing imports and determine where guest execution encounters unsupported functionality.

## Build Requirements

- Windows 10/11 x64
- C++20-compatible compiler
- CMake
- Ninja
- Unicorn Engine
- Windows SDK with Direct3D 12 headers

The current CMake configuration expects Unicorn Engine to be available through the MSYS2 UCRT64 environment.

## Building

```powershell
git clone https://github.com/Pawnik/XSE.git
cd XSE

cmake -S . -B build -G Ninja
cmake --build build --config Release

ctest --test-dir build --output-on-failure
```

If Unicorn Engine is installed in a different location, the CMake dependency configuration may need adjustment.

## Project Roadmap

### CPU and Execution
- Expand AVX and AVX2 instruction coverage.
- Improve guest exception handling.
- Improve CPU execution performance.
- Expand guest ABI compatibility.

### Kernel and System Services
- Implement additional Xbox kernel imports.
- Improve thread and synchronization behavior.
- Expand CRT and runtime compatibility.
- Improve guest process and module management.

### Graphics
- Complete GPU virtual address management.
- Implement CPU/GPU resource mapping.
- Implement GPU memory synchronization.
- Expand Direct3D 12 compatibility.
- Develop GPU command translation and execution.

### Storage
- Improve XVD and MSIXVC compatibility.
- Expand package metadata and dependency handling.
- Validate encrypted container handling against known test vectors.

### Compatibility
- Improve diagnostics and execution tracing.
- Expand automated tests.
- Validate behavior against real Xbox game binaries.
- Progress toward the first successfully rendered game.

## Current Limitations

XSE is not currently a general-purpose Xbox emulator.

In particular:

- Reaching a game's executable entry point does not mean the game is playable.
- Executing guest instructions does not establish full CPU compatibility.
- Reserving GPU virtual address ranges does not provide functional GPU execution.
- The current Direct3D 12 backend is not a complete Xbox graphics implementation.
- Retail Xbox Series X|S game compatibility has not been demonstrated.

## License

See the repository's license file for licensing terms.

XSE is an independent research and development project and is not affiliated with, endorsed by, or sponsored by Microsoft.

Xbox, Xbox Series X|S, and Direct3D are trademarks of Microsoft Corporation.
