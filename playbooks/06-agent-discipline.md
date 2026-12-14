# Playbook 06 — AI Agent Discipline Rules for Reverse Engineering

AI agents fail at binary analysis for predictable reasons: hallucinated offsets, giant unguided disassembly dumps, mixing architectures, and editing code without live verification. Follow these hard rules on every task.

## Rule 1 — Zero Hallucinated Addresses
- Never invent a hex address, vtable index, or struct offset from prior knowledge or a different app version.
- Every address written into C/Python code must appear verbatim in tool output from the **current** target build.

## Rule 2 — Measure Before Disassembling
- Confirm the binary's **architecture** (`elf_info`) and **runtime decryption** (`adb_proc_maps` + sample bytes) first.
- If a 16-byte sample at a known code offset has no valid prologue or instruction sequence, stop static analysis and dump the live RX segment from `/proc/<pid>/mem`.

## Rule 3 — Bounded Disassembly Only
- Disassemble **one function at a time** (typically 64–300 bytes).
- Always resolve `.rodata` strings and immediate callers before expanding deeper into helper functions.
- Never dump thousands of lines of raw assembly into chat context.

## Rule 4 — Separate Static From Dynamic Truth
- Static disassembly tells you *what code exists*; live inspection tells you *what values exist at runtime*.
- Verify every pointer chain and array layout on a live test process before building higher-level UI or automation logic on top of it.

## Rule 5 — Guard Every Native Dereference
- Check every pointer for `NULL` and check every array count against a sane upper bound (`count >= 0 && count <= MAX_ITEMS`).
- Keep `profile_checks` enabled at startup so a patch update degrades into a clean error message rather than a crash.

## Rule 6 — Clean Workspace & Safe Logging
- Put temporary memory dumps and scratch scripts in a temp/scratch folder outside the shipped source tree.
- Never print raw session tokens, cookies, passwords, or private account identifiers into logs, commit messages, or default UI text.

## Rule 7 — Verify End-to-End After Every Change
- After modifying C code: rebuild with NDK (`build_so.py`), verify zero warnings/errors, and smoke-test the live socket handshake.
- After modifying Python code: run `python -m py_compile` and unit tests (`python -m unittest`).
