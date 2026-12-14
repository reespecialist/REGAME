# Playbook 03 — Targeted Disassembly, String XRefs & Struct Verification

Once you have a clean binary or runtime dump and a list of candidate function VAs, use surgical disassembly to identify semantics and prove struct layouts.

## 1. Start From Strings & Call Graphs, Not Raw Assembly

Reading 1,000 instructions blindly wastes tokens and invites hallucination. Instead:
1. Run `disasm_bytes` on a candidate function (120–300 bytes).
2. Inspect auto-resolved **`.rodata` string references**:
   - **x86_64:** `lea reg, [rip +/- disp]`
   - **ARM64:** `adrp xN, #page` followed by `add xN, xN, #imm12`
3. Log messages, format strings, CSV column names, and assertion strings almost always reveal the exact class/method purpose immediately.

## 2. Recognizing Common C++ Engine Patterns

### ARM64 Calling Convention (AAPCS64)
- `x0` = `this` pointer (or return value)
- `x1`..`x7` = arguments 1..7
- `w0`..`w7` = 32-bit int/bool variants
- `x29` = frame pointer, `x30` = link register

### x86_64 Calling Convention (System V AMD64)
- `rdi` = `this` pointer
- `rsi`, `rdx`, `rcx`, `r8`, `r9` = arguments 1..5
- `rax` / `eax` = return value

### Std::vector / Custom Dynamic Arrays
Look for three consecutive fields accessed in loops:
- `std::vector<T>`: `{ T* begin (+0x00), T* end (+0x08), T* cap (+0x10) }` -> count is `(end - begin) / sizeof(T)`.
- Custom engine array: `{ T* items (+0x00), int32_t capacity (+0x08), int32_t size (+0x0c) }` (often seen with `movsxd r12, dword ptr [rax + 0xc]`).

### Singleton / Global Manager Access
- **ARM64:** `adrp x8, #page; ldr x8, [x8, #off]; ldr x0, [x8]` (GOT or `.bss` global pointer).
- **x86_64:** `mov rax, qword ptr [rip + disp]`.

## 3. Incremental Pointer-Chain Verification

Never assume a 5-level pointer chain is right on the first try. Validate one hop at a time:
1. Confirm `base + OFF_GLOBAL` holds a sane heap pointer (non-null, aligned, within readable heap range).
2. Confirm a known invariant field (e.g., an enum state `1`/`2`, an integer level, a known array count `0 < n < 512`, or an ASCII identifier string).
3. Only after every intermediate pointer passes sanity checks (`n >= 0 && n <= MAX_SANE`) should your tool read child entries.

## 4. Separating UI Wrappers From Core Logic

A recurring pattern in mobile game engines:
- **UI handler** calls a thin **wrapper function** that executes a core command **and** triggers an immediate network/turn flush or UI refresh.
- Calling the **inner core function** directly may mutate local state immediately while leaving the outgoing network queue waiting for a periodic heartbeat timer (e.g., 5–10 seconds).
- Always inspect at least one caller of any core function (`BL` / `CALL` xref) to see what side effects (locks, dirty flags, flush triggers) the native UI expects alongside it.
