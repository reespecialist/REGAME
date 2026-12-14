# Playbook 02 — Runtime Memory Acquisition & Stripped ELF64 VTable Recovery

Modern Android native libraries frequently strip section headers (`e_shnum == 0`), strip symbol tables, and encrypt `.text` on disk while relying on Android's dynamic linker (`DT_RELA` / `DT_RELR`) to populate `.data.rel.ro` vtables at load time.

## 1. Never Depend on ELF Section Headers

Many Android `.so` files strip or zero out section headers (`.text`, `.rodata`, `.rela.dyn`). Always parse **Program Headers (`PT_LOAD`, `PT_DYNAMIC`)** instead:

- `PT_LOAD` (`p_type == 1`): Gives the authoritative mapping between Virtual Addresses (`p_vaddr`) and file offsets (`p_offset`).
- `PT_DYNAMIC` (`p_type == 2`): Contains `DT_RELA` (`tag == 7`), `DT_RELASZ` (`tag == 8`), `DT_RELR` (`tag == 36`), and `DT_RELRSZ` (`tag == 35`).

Run `elf_info` (or `regame elf-info libtarget.so`) to inspect segments and relocation tables even on completely stripped binaries.

## 2. Static ELF + Runtime RAM Dump Workflow

When `.text` is decrypted at startup:
1. Pull the static `.so` from the device — its `PT_LOAD` and `DT_RELA` headers remain intact on disk.
2. Dump the live RX segment (`file_offset == 0`) from `/proc/<pid>/mem` once the app finishes initializing:
   ```bash
   regame adb-dump --package com.example.app --start 0x<base> --size 0x<rx_size> --out ./runtime_rx.bin
   ```
3. Verify decryption by disassembling a known entry or checking for valid function prologues (`stp x29, x30` on ARM64; `push rbp` / `sub rsp` on x86_64) and ASCII strings in `.rodata`.

> **Tip for `dd` on Android:** Always run `chmod 644` under root (`su 0` / `su -c`) before `adb pull`, and delete the temporary `/data/local/tmp/*.bin` file immediately after pulling.

## 3. Recovering Stripped C++ VTables via `DT_RELA`

Even when RTTI and class names are stripped, C++ virtual method tables in `.data.rel.ro` still require relative relocations (`R_AARCH64_RELATIVE = 1027` or `R_X86_64_RELATIVE = 8`):

- Every `DT_RELA` entry maps `r_offset` (vtable slot VA) -> `r_addend` (virtual method VA).
- Many C++ command/message/component hierarchies expose a constant-returning virtual getter like `getType() const`:
  - **x86_64:** `mov eax, <imm32>; ret` (`B8 <u32> C3`)
  - **ARM64:** `movz w0, #<imm16>; ret` (`528xxxxx D65F03C0`)

By scanning `DT_RELA` addends that point to tiny constant-return stubs in `runtime_rx.bin`, `elf_scan_vtables` can recover **hundreds of C++ class vtables and their `execute()` / `handle()` methods in under one second**:

```bash
regame elf-vtables ./libtarget.so --mem ./runtime_rx.bin \
    --id-slot 4 --exec-slot 3 --min-id 5000 --max-id 9000
```

## 4. Mapping Function Boundaries

In stripped Clang/LLVM Android binaries:
- **x86_64:** Functions are typically padded with `0xCC` (`int3`) between boundaries.
- **ARM64:** Functions are 4-byte aligned and commonly end with `ret` (`D65F03C0`) or tail-call `b <target>`, followed by the next `sub sp` / `stp x29, x30` prologue.

Estimate function size conservatively (cap at 512–1024 bytes) before disassembling so you never flood agent context.
