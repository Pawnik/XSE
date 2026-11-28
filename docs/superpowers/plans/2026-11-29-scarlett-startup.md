# Scarlett Startup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Advance `game_scarlett_master.exe` from its current startup stop while preserving deterministic guest execution and diagnostics.

**Architecture:** Continue independent high-level emulation of imports in XSE. Drive every implementation from the next invoked import reported by `--trace-pe`, add a focused regression test first, then validate with the existing full test suite and real game executable.

**Tech Stack:** C++20, Unicorn 2.1.4, CMake, CTest, PowerShell.

**Spec:** Standing user objective in this conversation. Run the supplied Scarlett title from `C:\GTA Poddelka\game_scarlett_master.exe` without closed SDK binaries.

## Global Constraints

- Preserve all existing unstaged XSE changes.
- Do not use or distribute NDA-protected Xbox libraries.
- Test each guest ABI behaviour before adding production handling.
- Treat the game as launched only when a real run reaches a visible title frame or menu.

## Review Focus

- A failed import handler must identify its exact library and symbol during `--trace-pe`.
- Invalid virtual-memory configuration must not reserve or commit guest pages.
- CPU and GPU graphics windows must remain distinct and uncommitted after their initial reservation.
- Existing system imports must retain their strict behaviour under `--run-pe`.
- AVX emulation must stop at unsupported encodings instead of silently producing corrupted state.

### Task 1: Reproduce and identify the current startup stop

**Files:**
- Modify only if the diagnostic test proves a missing mapping.
- Test: `tests/pe_loader_tests.cpp`

**Interfaces:**
- Consumes: `ModuleManager::ImportAt(uint64_t)`.
- Produces: exact next imported symbol and caller in the real-title trace.

- [ ] Build and run `--trace-pe` against the Scarlett executable.
- [ ] Confirm the invoked stub maps to `ImportThunkInfo` and emit its library-qualified name.
- [ ] Add a focused failing test if the handler name cannot be recovered.
- [ ] Run `Build-XSE.ps1`.

### Task 2: Implement the next confirmed startup import

**Files:**
- Modify: the existing subsystem owning the confirmed import.
- Test: the closest existing CTest source.

**Interfaces:**
- Consumes: the confirmed Windows or Xbox guest ABI.
- Produces: a deterministic guest return value, output writes, and error state.

- [ ] Write a focused failing test for the observed call shape.
- [ ] Run that test and confirm the expected failure.
- [ ] Add the smallest ABI-faithful implementation.
- [ ] Run the focused test and `Build-XSE.ps1`.
- [ ] Re-run `--trace-pe` to establish the following boundary.
