# REGAME

[![CI](https://github.com/reespecialist/REGAME/actions/workflows/ci.yml/badge.svg)](https://github.com/reespecialist/REGAME/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Reverse Engineer Any Android Game and Develop a Tool** — an AI-agent-first **MCP server**, **CLI**, **Agent Skill (`SKILL.md`)**, **Android RE playbooks**, and **clean `LD_PRELOAD` + `AF_UNIX` IPC templates**.

> Built for **authorized security research, QA automation, telemetry/overlay tooling, modding, and educational binary analysis** on Android (`arm64-v8a` and `x86_64` emulators).

---

## Why REGAME?

Most reverse-engineering skills and MCP servers stop at static APK decompilation. Real Android native apps and games ship stripped C++ `.so` libraries, runtime-decrypted `.text` segments, native-bridge emulators (`x86_64` vs `arm64-v8a`), and render-thread-only engines that crash the moment a background thread dereferences game memory.

**REGAME** bridges the gap between AI coding agents (Claude Code, Cursor, Codex, Antigravity) and practical Android native tool engineering:

```
┌──────────────────────────────┐        JSON-RPC 2.0 (stdio)        ┌─────────────────────────────┐
│   AI Agent / Human CLI       │ ◄────────────────────────────────► │      regame-mcp Server      │
│ Claude · Cursor · Antigravity│                                    │  ELF · VTable · Disasm · ADB│
└──────────────┬───────────────┘                                    └──────────────┬──────────────┘
               │ reads SKILL.md + playbooks/                                       │ ADB / local ELF
               ▼                                                                   ▼
┌──────────────────────────────┐        adb forward (AF_UNIX)       ┌─────────────────────────────┐
│   Host Tool (Python Client)  │ ◄────────────────────────────────► │  Android Target (.so + IPC) │
│   TCP_NODELAY binary frames  │                                    │  LD_PRELOAD + Render Gate   │
└──────────────────────────────┘                                    └─────────────────────────────┘
```

### What's Included

| Layer | Contents | Purpose |
| :--- | :--- | :--- |
| **MCP Server + CLI** | `src/regame/` (11 tools, zero-dependency JSON-RPC 2.0 stdio, optional `capstone`) | APK engine detection, live ADB `/proc/<pid>/maps` & segment dumps, ELF64 `DT_RELA`/`DT_RELR` vtable resolution, string search & code xref lookup, ARM64/x86_64 disassembly, wildcard signature scanning & cross-version offset diffing |
| **Agent Skill & Rules** | `SKILL.md`, `AGENTS.md` | Drop-in workflow instructions that prevent agents from hallucinating offsets, burning tokens on blind disassembly, or crashing target processes |
| **Android Playbooks** | `playbooks/01..06` | End-to-end engineering guides from APK/maps recon through runtime memory dumps, `LD_PRELOAD` constructor bootstrapping, render-thread IPC, and patch-safe offset verification |
| **Clean Templates** | `templates/android_ldpreload_ipc/`, `templates/python_ipc_client/` | Game-agnostic C11 Android NDK shared library (`LD_PRELOAD` + `request_gate` + `AF_UNIX` abstract socket + code-profile verifier) and Python binary IPC client |

---

## Quick Start

### 1. Install

Requires **Python 3.10+**. Core ELF, ADB, signature scanning, and MCP server use only the Python standard library. Install the `disasm` extra (`capstone`) for ARM64 / x86_64 disassembly.

```bash
# Core only (zero third-party runtime dependencies)
pip install -e .

# Recommended: includes Capstone for ARM64 & x86_64 disassembly
pip install -e ".[disasm]"
```

### 2. Connect to Your AI Agent (MCP)

#### Claude Code / Cursor / Antigravity (`mcp.json`)

```json
{
  "mcpServers": {
    "regame": {
      "command": "python",
      "args": ["-m", "regame.mcp_server"],
      "env": {
        "PYTHONPATH": "/absolute/path/to/REGAME/src"
      }
    }
  }
}
```

If installed via `pip install -e .`, you can invoke the entry point directly:

```json
{
  "mcpServers": {
    "regame": {
      "command": "regame-mcp"
    }
  }
}
```

#### Load the Agent Skill

Copy or symlink `SKILL.md` and `playbooks/` into your agent's skill directory, or open the repository directly so your agent reads `AGENTS.md` automatically.

#### Example Agent Prompt

Once `regame-mcp` is connected and `SKILL.md` is loaded, prompt your agent like this:

```text
Follow SKILL.md on com.example.target running on my emulator:
1. Run adb_proc_maps to find libtarget.so's base address and ABI.
2. Dump its RX segment with adb_dump_region and inspect DT_RELA/DT_RELR vtables.
3. Find string xrefs for "inventory" using search_strings + find_xrefs and summarize the handler.
4. Generate profile_checks.h words and wire a read-only command into templates/android_ldpreload_ipc.
```

---

## MCP Tools Reference

| Tool | Description |
| :--- | :--- |
| `apk_inspect` | Inspects an APK archive to detect its game engine (`Unity IL2CPP/Mono`, `Unreal`, `Cocos2d`, `Flutter`, `Native C/C++`, `Java/Kotlin`), ABIs, and `.so` libraries. |
| `adb_list_devices` | Lists online Android emulators and physical devices via ADB (`serial`, `state`, `abi`). |
| `adb_proc_maps` | Reads `/proc/<pid>/maps` for a package or PID with substring/permission filtering. |
| `adb_dump_region` | Safely dumps a readable memory range (e.g., runtime-decrypted `.so` segment) to a local file for offline analysis. |
| `elf_info` | Parses ELF64 architecture (`AArch64` / `x86_64`), `PT_LOAD` segments, `PT_DYNAMIC`, and `DT_RELA`/`DT_RELR` metadata without relying on stripped section headers. |
| `elf_scan_vtables` | Resolves `DT_RELA` and `DT_RELR` relative relocations against a static ELF or runtime RAM dump to locate C++ vtables and constant-returning type/ID virtual methods. |
| `search_strings` | Searches printable ASCII strings in an ELF64 binary or runtime dump and returns their virtual addresses. |
| `find_xrefs` | Finds ARM64 (`B`/`BL`, `ADRP+ADD`/`LDR`) and x86_64 (`CALL`/`JMP`, `LEA`/`MOV [rip]`) code cross-references to any function or string VA. |
| `disasm_bytes` | Disassembles ARM64 or x86_64 code via Capstone and automatically resolves PC/RIP-relative `.rodata` ASCII string references. |
| `scan_pattern` | Scans a binary or memory dump for IDA-style wildcard byte patterns (e.g., `48 8B ?? ?? ?? 89`). |
| `diff_signatures` | Extracts anchored code signatures from an older binary at known offsets and locates their updated virtual addresses in a newer build. |

---

## CLI Examples

Every MCP tool is also exposed through the `regame` CLI:

```bash
# 0. Detect engine & native libraries inside an APK
regame apk-inspect ./target.apk

# 1. Inspect connected Android devices
regame adb-devices

# 2. Filter /proc/<pid>/maps for a native library
regame adb-maps --package com.example.app --filter libnative.so

# 3. Dump a runtime-decrypted RX segment for offline inspection
regame adb-dump --package com.example.app --start 0x7000000000 --size 0x1800000 --out ./dump.bin

# 4. Inspect ELF64 PT_LOAD and DT_RELA/DT_RELR layout
regame elf-info ./libnative.so

# 5. Scan C++ vtables whose slot +4 returns an ID in [5000, 9000]
regame elf-vtables ./libnative.so --mem ./dump.bin --id-slot 4 --exec-slot 3 --min-id 5000 --max-id 9000

# 6. Search strings and find code xrefs pointing to them
regame search-strings ./dump.bin --query "inventory"
regame find-xrefs ./dump.bin --arch arm64 --target-va 0x312400

# 7. Disassemble a function and annotate string xrefs
regame disasm ./dump.bin --arch arm64 --va 0x104000 --length 128

# 8. Scan for a wildcard signature
regame scan-pattern ./dump.bin --pattern "FD 7B ?? A9 FD 03 00 91 ?? ?? ?? 94"

# 9. Migrate offsets from an old build to a new build automatically
regame diff-sigs --old ./old.bin --new ./new.bin --offsets 0x104000,0x108240
```

---

## Playbooks Index

1. [`playbooks/01-recon-and-maps.md`](playbooks/01-recon-and-maps.md) — Target recon, APK ABIs, ADB `/proc/<pid>/maps`, emulator vs physical ARM64 differences (`ASLR`, `SELinux`).
2. [`playbooks/02-runtime-memory-and-elf.md`](playbooks/02-runtime-memory-and-elf.md) — Handling packed/encrypted `.text`, live memory dumping, and `DT_RELA`/`DT_RELR` vtable recovery on stripped ELF64 binaries.
3. [`playbooks/03-disassembly-and-structs.md`](playbooks/03-disassembly-and-structs.md) — Targeted ARM64/x86_64 disassembly, `.rodata` string xrefs, pointer-chain verification, and live struct validation.
4. [`playbooks/04-ldpreload-and-ipc-bridge.md`](playbooks/04-ldpreload-and-ipc-bridge.md) — `LD_PRELOAD` / constructor entry points, rooted `mount --bind` staging, GOT frame-callback hooks, render-thread request gating, and low-latency `AF_UNIX` abstract-socket IPC.
5. [`playbooks/05-patch-survival.md`](playbooks/05-patch-survival.md) — Cross-version signature migration and runtime code-profile verification (`profile_checks`) to prevent stale-offset crashes.
6. [`playbooks/06-agent-discipline.md`](playbooks/06-agent-discipline.md) — Operational rules for AI agents: zero guessed offsets, bounded reads, single-thread safety, and verification loops.

---

## Starter Templates

- [`templates/android_ldpreload_ipc/`](templates/android_ldpreload_ipc/) — Clean C11 Android NDK shared library skeleton demonstrating:
  - `__attribute__((constructor))` (`LD_PRELOAD`-compatible) initialization
  - Render-thread GOT frame-callback hook (`mprotect` + `attach_got_hook` / `detach_got_hook`)
  - Lock-disciplined single-request gate (`request_gate.h`) for safely handing work to a game/render thread
  - `AF_UNIX` abstract-socket server (`localabstract:regame_ipc`) with 2 ms active polling
  - Runtime code-fingerprint verification (`profile_checks.h`) so stale offsets fail closed instead of crashing
  - Reproducible NDK + CMake build script (`build_so.py`) and rooted `mount --bind` staging/unmount helper (`deploy_bind.py`)
- [`templates/python_ipc_client/`](templates/python_ipc_client/) — Pure-stdlib Python binary IPC client with `TCP_NODELAY` and `adb forward` helper.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Legal & Responsible Use

REGAME is a general-purpose Android native analysis and developer tooling framework intended strictly for **authorized security research, QA testing, accessibility/telemetry tooling, and software you own or have explicit permission to inspect**. It contains no proprietary game binaries, keys, offsets, or anti-cheat bypasses. Users are responsible for complying with applicable laws and software terms of service.

---

## Contributing

Issues, pull requests, and additional Android NDK/ELF analysis tools are welcome.
