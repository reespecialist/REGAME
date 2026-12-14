# AGENTS.md — Instructions for AI Coding Agents

This repository (`REGAME`) provides an Android native reverse-engineering MCP server, CLI, engineering playbooks, and clean C/Python IPC starter templates.

## First Steps When Working in This Repo

1. Read `SKILL.md` for the 5-phase Android native RE & tool development workflow.
2. Consult the relevant file in `playbooks/` before writing analysis scripts or native hooks:
   - `playbooks/01-recon-and-maps.md`
   - `playbooks/02-runtime-memory-and-elf.md`
   - `playbooks/03-disassembly-and-structs.md`
   - `playbooks/04-ldpreload-and-ipc-bridge.md`
   - `playbooks/05-patch-survival.md`
   - `playbooks/06-agent-discipline.md`
3. Prefer the built-in MCP tools (`regame-mcp`) or CLI (`regame`) over ad-hoc one-off shell pipelines.

## Coding & Verification Standards

- **Zero external runtime dependencies in core `regame`:** Keep ELF parsing, pattern scanning, ADB orchestration, CLI, and the MCP JSON-RPC stdio server strictly Python 3.10+ stdlib. Treat `capstone` as an optional extra (`[disasm]`) with clear error messages when absent.
- **Keep templates game-agnostic:** Never commit proprietary game names, offsets, credentials, or binaries into `templates/` or `tests/`.
- **Always run tests after edits:**
  ```bash
  python -m unittest discover -s tests -v
  ```
- **Verify C template builds cleanly when modified:**
  Use `templates/android_ldpreload_ipc/build_so.py` with Android NDK + CMake + Ninja.
