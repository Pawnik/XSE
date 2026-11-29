# XSE — Xbox Series X|S Emulator

**XSE** is an experimental research project exploring execution of Xbox Series X|S game binaries in a Windows-hosted environment.

> **Development status: Early experimental prototype.**
>
> XSE can load an AMD64 PE32+ game executable and execute guest code, but it is not yet capable of running commercial Xbox games to a playable state.

This README describes verified development milestones and separates implemented foundations from incomplete subsystems. No overall compatibility percentage is claimed: a meaningful percentage cannot be measured until representative games and subsystem test suites are available.

## Current Status

| Area | Current status |
|---|---|
| AMD64 PE32+ loading | Implemented foundation; successfully loads the current test game executable |
| Import discovery and dispatch | Implemented foundation; current target reports 587 imports |
| Guest CPU execution | Executes substantial guest code through Unicorn |
| AVX / AVX2 | Partial support; full instruction-set compatibility is not established |
| Guest virtual memory | Implemented foundation; continued compatibility work required |
| TLS and thread environment | Initial implementation; requires broader validation |
| Kernel and Windows-compatible imports | Expanding incrementally |
| Synchronization and Interlocked APIs | Initial compatibility implementations; not yet fully validated |
| CRT and runtime environment | Initial implementation |
| XVD / MSIXVC | Initial parsing and decryption foundations |
| GPU virtual address management | Initial implementation |
| Xbox GPU execution and D3D12 translation | Not implemented to a usable level |
| Commercial game compatibility | Not demonstrated |
| Playable Xbox game | Not yet achieved |

## Verified Milestones

### Executable loading

The current development build has successfully loaded the target executable:

- Architecture: AMD64
- Image base: `0x140000000`
- Entry point: `0x1456a1ec8`
- Image size: `0x0B06D000`
- Imports reported by the loader: 587

These values describe one observed executable and are not a guarantee that arbitrary Xbox binaries will load.

### Guest code execution

A separate minimal AMD64 test executable has run under XSE. The test exercised arithmetic, memory access, arrays, conditional branches, and looping.

The current game target has also executed approximately **187 million guest instructions** before encountering an unresolved guest memory fault. This is a useful execution milestone, not evidence of game compatibility or completion of 187 million distinct game operations.

### Diagnostics

The development build includes diagnostics used to investigate guest execution failures, including:

- PE loading and import tracing.
- Guest instruction history around a fault.
- Guest register and stack snapshots.
- Unicorn memory-fault reporting.
- Targeted guest memory write history.

These tools are used to identify compatibility bugs rather than silently bypassing invalid guest memory accesses.

## Implemented Foundations

### CPU and execution

- AMD64 guest execution through Unicorn Engine.
- Guest register and execution-state management.
- Import dispatch and guest-to-host call handling.
- Initial VEX/AVX instruction support.
- Execution limits and yield handling.

Instruction coverage is incomplete. Correct execution of all instructions and CPU features required by retail Xbox games has not been established.

### PE loader and memory

- AMD64 PE32+ parsing.
- Image sections and guest image layout.
- Relocation and import processing foundations.
- Guest virtual memory allocation and protection operations.
- Incremental synchronization between guest memory and the execution engine.
- Initial TLS and per-thread environment support.

### Kernel and runtime

Work is ongoing on:

- Kernel memory and process services.
- Guest thread management.
- Synchronization primitives.
- Interlocked operations.
- CRT and runtime compatibility.
- Selected Windows-compatible imports.
- Module and handle management.

Some APIs are simplified compatibility implementations. Their behavior, ordering guarantees, concurrency semantics, and edge cases still need validation against the actual platform contracts.

### Xbox storage and graphics foundations

Initial work exists for XVD container parsing, XVD AES-XTS decryption, MSIXVC manifest parsing, and GPU virtual address reservation.

These are groundwork only. They do not provide complete package compatibility, Xbox GPU emulation, resource mapping, command processing, or Direct3D 12 translation.

## Current Investigation

The current game executable reaches guest execution but stops in a linked-list manipulation routine at:

```text
RIP:          0x144dac783
Instruction:  mov [rcx+0x10], r15
RCX:          0x0
Fault address: 0x10
Fault:        UC_ERR_WRITE_UNMAPPED
```

The trace shows that a list node's next-link field contains `0x146df5285`, an address inside the executable's `.data` section. The following iteration treats this value as a node pointer, reads a null link, and then attempts to write through a null pointer.

The root cause has not yet been established. The next debugging task is to trace the writes that initialize or modify the affected node and determine whether the issue originates in guest logic, memory handling, synchronization, or an incorrectly implemented API. Mapping address zero or suppressing the fault would only hide the problem and is not considered a fix.

## Build Requirements

- Windows 10/11 x64
- C++20-compatible compiler
- CMake
- Ninja
- Unicorn Engine
- Windows SDK with Direct3D 12 headers

The current development environment uses MSYS2 UCRT64 and GCC.

## Build

```powershell
git clone https://github.com/Pawnik/XSE.git
cd XSE

cmake -S . -B build -G Ninja
cmake --build build --config Release

ctest --test-dir build --output-on-failure
```

The CMake dependency configuration may need adjustment if Unicorn Engine or the Windows SDK is installed in a non-standard location.

## Run

The executable loader and guest execution path are under active development. A diagnostic run against the current test target can be started with:

```powershell
XSE.exe --trace-pe-int3 "path\\to\\game.exe" 300000000
```

The instruction limit is a diagnostic safeguard, not a recommended compatibility setting. The supported command-line options may change during development.

## Roadmap

### 1. Execution correctness
- Trace and fix the current linked-list corruption/fault.
- Validate guest memory reads, writes, and protection behavior.
- Expand CPU instruction and flag coverage.
- Improve exception and thread behavior.

### 2. Kernel and runtime compatibility
- Expand required Xbox and Windows-compatible imports.
- Validate Interlocked and synchronization semantics.
- Improve TLS, thread-local storage, and CRT behavior.
- Improve module loading and process services.

### 3. Storage and system integration
- Expand XVD and MSIXVC compatibility.
- Validate encrypted container handling against test vectors.
- Improve package and dependency handling.

### 4. Graphics
- Complete GPU virtual address management.
- Implement CPU/GPU resource mapping and synchronization.
- Develop GPU command processing and Direct3D 12 translation.

### 5. Compatibility validation
- Expand automated tests and reproducible test cases.
- Validate against additional Xbox binaries.
- Work toward the first game reaching a rendered, interactive state.

## Limitations

XSE is not currently a general-purpose Xbox emulator.

- Loading a PE image does not mean the complete game environment is available.
- Executing guest instructions does not establish full CPU compatibility.
- Import resolution does not guarantee correct API behavior.
- GPU virtual address reservation is not GPU emulation.
- No retail Xbox Series X|S game has been demonstrated to run to a playable state.

## License

See the repository's license file for licensing terms.

XSE is an independent research and development project and is not affiliated with, endorsed by, or sponsored by Microsoft.

Xbox, Xbox Series X|S, and Direct3D are trademarks of Microsoft Corporation.
