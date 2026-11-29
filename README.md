<div align="center">

# XSE

### Xbox Series X|S Emulator

**An experimental emulator research project focused on executing Xbox game binaries in a Windows-hosted environment.**

<br>

[![Development](https://img.shields.io/badge/status-experimental-orange?style=for-the-badge)](https://github.com/Pawnik/XSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D4?style=for-the-badge&logo=windows)](https://github.com/Pawnik/XSE)
[![Language](https://img.shields.io/badge/language-C%2B%2B20-00599C?style=for-the-badge&logo=cplusplus)](https://github.com/Pawnik/XSE)
[![GitHub stars](https://img.shields.io/github/stars/Pawnik/XSE?style=for-the-badge)](https://github.com/Pawnik/XSE/stargazers)

<br>

[Overview](#-overview) · [Progress](#-development-progress) · [Architecture](#-implemented-foundations) · [Build](#-build) · [Roadmap](#-roadmap)

</div>

---

## 🔎 Overview

XSE is an independent research and development project exploring the execution of **Xbox Series X|S game binaries** on a Windows PC.

The project is in an **early experimental stage**. It can load an AMD64 PE32+ game executable and execute guest code, but it cannot yet run a commercial Xbox game to a playable state.

> [!WARNING]
> **This is not yet a playable Xbox emulator.** CPU, kernel, storage, and graphics compatibility are incomplete. No retail Xbox Series X|S game has been demonstrated to run successfully.

There is deliberately no overall completion percentage: a meaningful compatibility figure requires broader subsystem tests and repeatable results across representative games.

## 📊 Development progress

| Subsystem | Status |
|:--|:--|
| AMD64 PE32+ loader | 🟡 Working foundation |
| Import discovery and dispatch | 🟡 Working foundation |
| Guest CPU execution (Unicorn) | 🟡 Active development |
| AVX / AVX2 | 🟠 Partial |
| Guest virtual memory | 🟡 Implemented foundation |
| TLS and thread environment | 🟠 Initial implementation |
| Kernel and Windows-compatible APIs | 🟠 Expanding |
| Synchronization / Interlocked APIs | 🟠 Initial implementation |
| CRT and runtime environment | 🟠 Initial implementation |
| XVD / MSIXVC | 🟠 Initial parsing foundations |
| GPU virtual address management | 🟠 Initial implementation |
| Xbox GPU execution / D3D12 translation | 🔴 Not ready |
| Playable retail game | 🔴 Not achieved |

**Legend:** 🟢 validated · 🟡 working foundation · 🟠 incomplete / under development · 🔴 not implemented or not achieved

## 🚀 Verified milestones

### Executable loading

The current development build successfully loads the target game executable and reports:

<div align="center">

| Property | Value |
|:--|:--|
| Architecture | `AMD64` |
| Image base | `0x140000000` |
| Entry point | `0x1456a1ec8` |
| Image size | `0x0B06D000` |
| Imports discovered | **587** |

</div>

These values describe one observed executable, not guaranteed compatibility with arbitrary Xbox binaries.

### Guest CPU execution

A separate minimal AMD64 test program has successfully run under XSE. It exercised arithmetic, memory access, arrays, conditional branches, and loops.

The current game target has also executed approximately **187 million guest instructions** before reaching an unresolved memory fault. This is a useful execution milestone, but it does not mean the game is close to playable or that 187 million distinct game operations were completed.

### Diagnostic tooling

XSE has diagnostic support for:

- PE loading and import tracing.
- Recent guest instruction history.
- Guest register and stack snapshots.
- Unicorn memory-fault reporting.
- Targeted guest memory write history.

The goal is to find and fix compatibility problems rather than hide invalid memory accesses.

## 🧩 Implemented foundations

<details open>
<summary><strong>CPU and execution engine</strong></summary>

- AMD64 guest execution through Unicorn Engine.
- Guest register and execution-state management.
- Import dispatch and guest-to-host call handling.
- Initial VEX/AVX instruction support.
- Execution limits and yield handling.

Instruction coverage is incomplete. Full compatibility with the CPU features required by retail Xbox games has not been established.
</details>

<details>
<summary><strong>PE loader and memory management</strong></summary>

- AMD64 PE32+ parsing.
- Image sections and guest image layout.
- Relocation and import processing foundations.
- Guest virtual memory allocation and protection operations.
- Incremental synchronization between guest memory and the execution engine.
- Initial TLS and per-thread environment support.
</details>

<details>
<summary><strong>Kernel and runtime</strong></summary>

Work is ongoing on:

- Kernel memory and process services.
- Guest thread management.
- Synchronization primitives and Interlocked operations.
- CRT and runtime compatibility.
- Selected Windows-compatible imports.
- Module and handle management.

Some APIs are simplified compatibility implementations. Their behavior, ordering guarantees, concurrency semantics, and edge cases still need validation against the actual platform contracts.
</details>

<details>
<summary><strong>Xbox storage and graphics foundations</strong></summary>

Initial work exists for:

- XVD container parsing.
- XVD AES-XTS decryption foundation.
- MSIXVC manifest parsing.
- GPU virtual address reservation.

These are groundwork only. They do not provide complete package compatibility, Xbox GPU emulation, resource mapping, command processing, or Direct3D 12 translation.
</details>

## 🐛 Current investigation

The current game executable reaches guest execution but stops in a linked-list manipulation routine:

```text
RIP:           0x144dac783
Instruction:   mov [rcx+0x10], r15
RCX:           0x0
Fault address: 0x10
Fault:         UC_ERR_WRITE_UNMAPPED
```

The trace shows that a list node's next-link field contains `0x146df5285`, an address inside the executable's `.data` section. The following iteration treats this value as a node pointer, reads a null link, and then attempts to write through a null pointer.

**Root cause is not yet known.** The next step is to trace writes that initialize or modify the affected node and determine whether the issue comes from guest logic, memory handling, synchronization, or an incorrectly implemented API.

Mapping address zero or suppressing the fault would only hide the problem; that is not considered a fix.

## 🛠️ Build

### Requirements

- Windows 10/11 x64
- C++20-compatible compiler
- CMake
- Ninja
- Unicorn Engine
- Windows SDK with Direct3D 12 headers

The current development environment uses MSYS2 UCRT64 and GCC.

### Compile from source

```powershell
git clone https://github.com/Pawnik/XSE.git
cd XSE

cmake -S . -B build -G Ninja
cmake --build build --config Release

ctest --test-dir build --output-on-failure
```

The CMake dependency configuration may need adjustment if Unicorn Engine or the Windows SDK is installed in a non-standard location.

### Run a diagnostic session

```powershell
XSE.exe --trace-pe-int3 "path\\to\\game.exe" 300000000
```

The instruction limit is a diagnostic safeguard, not a recommended compatibility setting. Command-line options may change during development.

## 🗺️ Roadmap

| Priority | Goal |
|:--:|:--|
| **01** | Trace and fix the current linked-list corruption / memory fault |
| **02** | Validate guest memory behavior and CPU instruction coverage |
| **03** | Expand and verify Xbox / Windows kernel APIs |
| **04** | Improve TLS, threading, synchronization, and CRT compatibility |
| **05** | Expand XVD and MSIXVC compatibility |
| **06** | Implement GPU resource mapping and synchronization |
| **07** | Develop GPU command processing and Direct3D 12 translation |
| **08** | Validate against more Xbox binaries and work toward the first rendered, interactive game |

## ⚠️ Limitations

- Loading a PE image does not mean the complete game environment is available.
- Executing guest instructions does not establish full CPU compatibility.
- Import resolution does not guarantee correct API behavior.
- GPU virtual address reservation is not GPU emulation.
- No retail Xbox Series X|S game has been demonstrated to run to a playable state.

## 📄 License and disclaimer

See the repository's license file for licensing terms.

XSE is an independent research and development project and is not affiliated with, endorsed by, or sponsored by Microsoft.

Xbox, Xbox Series X|S, and Direct3D are trademarks of Microsoft Corporation.

---

<div align="center">

**XSE — research today, compatibility one subsystem at a time.**

<sub>Built with C++ · Unicorn Engine · CMake</sub>

</div>
