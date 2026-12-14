# Playbook 05 — Patch Survival & Fail-Closed Offset Verification

Native tools break when an app ships an update. A professional Android native tool **never dereferences stale offsets** and can be updated in minutes rather than days.

## 1. Fail-Closed Code Fingerprinting (`profile_checks.h`)

Never assume that matching `versionName` alone guarantees binary compatibility (hotfix splits, regional APKs, or wrong ABI splits can differ).

Before your native `.so` hooks a render callback or reads any global pointer:
- Verify **exact machine-code words** (e.g., 16 bytes = four `uint32_t` instructions) at every critical function offset against `libtarget.so`'s base address.
- **Only compare `.text` instructions** — never compare `.data` or GOT entries, which depend on ASLR.
- If **even one check fails**, abort initialization gracefully and report a clear version-mismatch status over IPC instead of crashing the host app.

```c
typedef struct {
    uint32_t offset;
    uint32_t words[4];
} RegameCodeCheck;

static inline int regame_profile_matches(const unsigned char* base,
                                         const RegameCodeCheck* checks,
                                         size_t count) {
    if (!base) return 0;
    for (size_t i = 0; i < count; i++) {
        if (memcmp(base + checks[i].offset, checks[i].words, 16) != 0) {
            return 0;
        }
    }
    return 1;
}
```

## 2. Automating Offset Migration Across Updates

When a new app update arrives:
1. Acquire the decrypted `.text` dump of the new build (`Playbook 02`).
2. Run `diff_signatures` (or `regame diff-sigs`) with the old binary, new binary, and your list of previous offsets:
   ```bash
   regame diff-sigs --old ./v1_rx.bin --new ./v2_rx.bin --offsets 0x104000,0x108240,0x210500
   ```
3. `diff_signatures` automatically masks volatile relative branch/ADRP immediates (or extracts masked byte signatures), scans the new binary, and reports:
   - `UNIQUE`: Exactly 1 match found (high confidence).
   - `AMBIGUOUS`: Multiple matches — widen context or verify via string xref / caller graph.
   - `NOT_FOUND`: Function refactored — locate via nearest `.rodata` string xref or vtable slot (`elf_scan_vtables`).

## 3. Verifying Struct Offsets After a Patch

Function VAs shift on every build; **struct field offsets** shift less often, but still change whenever fields are added or removed.
After migrating function VAs:
1. Disassemble the getter/reader functions for each critical struct (`disasm_bytes`).
2. Confirm every `ldr` / `mov` field offset (`+0x18`, `+0x208`, etc.) matches your C definitions.
3. Regenerate `profile_checks.h` with the new 16-byte instruction fingerprints.
4. Run a read-only smoke test (`PING` -> `READ_STATE`) before enabling any mutating action.
