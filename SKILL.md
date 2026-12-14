---
name: regame
description: Android native reverse-engineering and developer tool workflow for AI agents. Use when inspecting Android native .so libraries, dumping runtime-decrypted memory via ADB, recovering stripped ELF64 vtables via DT_RELA, disassembling ARM64/x86_64 functions, designing LD_PRELOAD + AF_UNIX IPC bridges, or migrating offsets across app updates.
---

# REGAME — Android Native Reverse Engineering & Tool Development Skill

Follow this disciplined workflow whenever analyzing an Android native binary (`.so`) or building an external/internal inspection or automation tool.

## Core Principles

1. **Never guess offsets or struct fields.** Every virtual address, vtable slot, and struct offset must come from an observed ELF header, disassembly listing, signature scan, or live memory check.
2. **Verify ABI and runtime decryption before static analysis.** On Android, confirm whether the running process loaded `arm64-v8a` or `x86_64` via `adb_proc_maps`. If `.text` looks like high-entropy garbage on disk, dump the live RX segment from `/proc/<pid>/mem` with `adb_dump_region`.
3. **Never touch engine state from a background socket thread.** Route all native reads/calls through a single-slot thread gate (`request_gate`) executed on the target's main/render thread.
4. **Fail closed on version mismatch.** Always verify fixed code words (`profile_checks`) against the loaded library base before dereferencing any global pointer.
5. **Stay bounded and surgical.** Disassemble only targeted functions (50–300 bytes at a time), resolve `.rodata` string xrefs first, and avoid dumping megabytes of raw assembly into context.

## Standard 5-Phase Workflow

### Phase 1 — Target Recon (`playbooks/01-recon-and-maps.md`)
- If an APK is available locally, call `apk_inspect` to detect the engine (`Unity IL2CPP/Mono`, `Unreal`, `Cocos2d`, `Native C/C++`, `Java/Kotlin`) and list all native `.so` libraries and ABIs.
- Call `adb_list_devices` to confirm the target serial and ABI.
- Call `adb_proc_maps` filtered to the target `.so` name to record:
  - exact load path (`arm64` vs `x86_64`),
  - base virtual address (`offset == 0`),
  - RX segment size and permissions.

### Phase 2 — Binary & Runtime Acquisition (`playbooks/02-runtime-memory-and-elf.md`)
- Pull the static `.so` and run `elf_info` to inspect `PT_LOAD` and `DT_RELA`.
- Check a known code address: if static bytes are encrypted/packed, call `adb_dump_region` on the live RX segment (`file_offset == 0`) to obtain a clean runtime dump.
- Use `elf_scan_vtables` (combining the static ELF's `DT_RELA` table with the runtime dump) to enumerate stripped C++ vtables without section headers.

### Phase 3 — Targeted Disassembly & Struct Verification (`playbooks/03-disassembly-and-structs.md`)
- Start by finding anchor strings via `search_strings` and locating every referencing function via `find_xrefs` (`ADRP+ADD`/`BL` on ARM64, `LEA [rip]`/`CALL` on x86_64).
- Use `disasm_bytes` with `--arch arm64` or `--arch x86_64` to resolve `.rodata` strings and call graphs.
- Verify pointer chains incrementally (base -> global -> manager -> vector/array -> item fields) against live state rather than assuming struct packing.

### Phase 4 — Clean Tool Architecture (`playbooks/04-ldpreload-and-ipc-bridge.md`)
- Start from `templates/android_ldpreload_ipc/` and `templates/python_ipc_client/`:
  - Entry via `__attribute__((constructor))` (`LD_PRELOAD` or authorized wrapper/loader).
  - Non-blocking `AF_UNIX` abstract socket (`localabstract:<name>`) forwarded via `adb forward tcp:<port> localabstract:<name>`.
  - `TCP_NODELAY` on the host socket and low active-poll timeout (`2 ms` while a request is pending, `50 ms` idle) for sub-frame roundtrip latency.

### Phase 5 — Patch Survival (`playbooks/05-patch-survival.md`)
- Generate byte-mask signatures (`diff_signatures`) from the previous build and verify unique hits (`matches == 1`) in the new build.
- Regenerate `profile_checks.h` code-word checks for every referenced function offset and run verification tests before deploying.

## Detailed Playbooks

Read the relevant playbook before executing a phase:
- `playbooks/01-recon-and-maps.md`
- `playbooks/02-runtime-memory-and-elf.md`
- `playbooks/03-disassembly-and-structs.md`
- `playbooks/04-ldpreload-and-ipc-bridge.md`
- `playbooks/05-patch-survival.md`
- `playbooks/06-agent-discipline.md`
