"""ARM64 and x86_64 disassembly with automatic .rodata ASCII string xref resolution."""

from __future__ import annotations

import re
from pathlib import Path

from regame.elf_tools import parse_elf64

_RIP_RE = re.compile(r"rip ([+-]) 0x([0-9a-fA-F]+)")
_ADRP_RE = re.compile(r"^(x\d+),\s*#0x([0-9a-fA-F]+)$")
_ADD_IMM_RE = re.compile(r"^(x\d+),\s*(x\d+),\s*#0x([0-9a-fA-F]+)$")


def _read_cstr(data: bytes, offset: int, max_len: int = 96) -> str | None:
    if offset is None or offset < 0 or offset + 3 >= len(data):
        return None
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end <= offset + 2:
        return None
    raw = data[offset:end]
    if all(32 <= b < 127 for b in raw):
        return raw.decode("ascii")
    return None


def disassemble_region(
    binary_path: str | Path,
    va: int,
    length: int = 160,
    arch: str | None = None,
    stop_at_ret: bool = False,
) -> dict:
    """Disassemble bytes at `va` from an ELF64 file or raw runtime dump (VA == offset)."""
    try:
        from capstone import CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_64, CS_MODE_ARM, Cs
    except ImportError as exc:
        raise RuntimeError(
            "Capstone is required for disassembly. Install it with: pip install capstone"
        ) from exc

    data = Path(binary_path).read_bytes()
    is_elf = len(data) >= 64 and data[:4] == b"\x7fELF"
    elf_img = parse_elf64(data) if is_elf else None

    resolved_arch = arch
    if not resolved_arch:
        resolved_arch = elf_img.arch if elf_img is not None else "arm64"
    resolved_arch = resolved_arch.lower()

    if resolved_arch in ("arm64", "aarch64"):
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        resolved_arch = "arm64"
    elif resolved_arch in ("x86_64", "x64", "amd64"):
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        resolved_arch = "x86_64"
    else:
        raise ValueError(f"Unsupported architecture '{resolved_arch}'. Use 'arm64' or 'x86_64'.")

    def va_to_off(addr: int) -> int | None:
        if elf_img is not None:
            return elf_img.va_to_file_offset(addr)
        return addr if 0 <= addr < len(data) else None

    start_off = va_to_off(va)
    if start_off is None or start_off >= len(data):
        raise ValueError(f"Virtual address 0x{va:x} is outside the binary.")

    clamped_len = max(4, min(length, 2048, len(data) - start_off))
    chunk = data[start_off : start_off + clamped_len]

    adrp_pages: dict[str, int] = {}
    instructions: list[dict] = []
    string_xrefs: list[dict] = []

    for ins in md.disasm(chunk, va):
        note: str | None = None

        if resolved_arch == "x86_64" and "rip " in ins.op_str:
            m = _RIP_RE.search(ins.op_str)
            if m:
                delta = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                target_va = ins.address + ins.size + delta
                s = _read_cstr(data, va_to_off(target_va))
                if s:
                    note = f'"{s}"'
                    string_xrefs.append({"at": hex(ins.address), "target": hex(target_va), "value": s})

        elif resolved_arch == "arm64":
            if ins.mnemonic == "adrp":
                m = _ADRP_RE.match(ins.op_str)
                if m:
                    adrp_pages[m.group(1)] = int(m.group(2), 16)
            elif ins.mnemonic == "add":
                m = _ADD_IMM_RE.match(ins.op_str)
                if m and m.group(2) in adrp_pages:
                    target_va = adrp_pages[m.group(2)] + int(m.group(3), 16)
                    s = _read_cstr(data, va_to_off(target_va))
                    if s:
                        note = f'"{s}"'
                        string_xrefs.append({"at": hex(ins.address), "target": hex(target_va), "value": s})
            elif ins.mnemonic.startswith(("mov", "ldr", "eor", "sub")):
                # Invalidate overwritten destination register tracking
                dst = ins.op_str.split(",")[0].strip()
                adrp_pages.pop(dst, None)

        row = {
            "addr": hex(ins.address),
            "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
        }
        if note:
            row["comment"] = note
        instructions.append(row)

        if stop_at_ret and ins.mnemonic == "ret":
            break

    return {
        "path": str(binary_path),
        "arch": resolved_arch,
        "start_va": hex(va),
        "instruction_count": len(instructions),
        "string_xrefs": string_xrefs,
        "instructions": instructions,
    }
