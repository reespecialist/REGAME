"""Stripped ELF64 parser and DT_RELA C++ vtable scanner (ARM64 & x86_64).

Relies strictly on Program Headers (PT_LOAD, PT_DYNAMIC) so binaries with
stripped section headers (e_shnum == 0) parse reliably.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

PT_LOAD = 1
PT_DYNAMIC = 2

DT_NULL = 0
DT_RELA = 7
DT_RELASZ = 8
DT_RELR = 36
DT_RELRSZ = 35

EM_X86_64 = 62
EM_AARCH64 = 183

R_X86_64_RELATIVE = 8
R_AARCH64_RELATIVE = 1027

ARCH_NAMES = {
    EM_X86_64: "x86_64",
    EM_AARCH64: "arm64",
}


@dataclass(frozen=True)
class LoadSegment:
    vaddr: int
    filesz: int
    memsz: int
    offset: int
    flags: int

    @property
    def perm_str(self) -> str:
        r = "r" if (self.flags & 4) else "-"
        w = "w" if (self.flags & 2) else "-"
        x = "x" if (self.flags & 1) else "-"
        return f"{r}{w}{x}"


@dataclass(frozen=True)
class Elf64Image:
    machine: int
    arch: str
    entry: int
    loads: list[LoadSegment]
    dynamic_offset: int | None
    dynamic_size: int
    rela_va: int
    rela_size: int
    relr_va: int
    relr_size: int

    def va_to_file_offset(self, va: int) -> int | None:
        for seg in self.loads:
            if seg.vaddr <= va < seg.vaddr + seg.filesz:
                return seg.offset + (va - seg.vaddr)
        return None


def parse_elf64(data: bytes) -> Elf64Image:
    """Parse ELF64 program headers and DT_RELA/DT_RELR metadata."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Input is not a valid ELF file.")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("Only 64-bit little-endian ELF binaries (ELF64 LSB) are supported.")

    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_entry = struct.unpack_from("<Q", data, 24)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)

    loads: list[LoadSegment] = []
    dyn_off: int | None = None
    dyn_sz = 0

    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 56 > len(data):
            break
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type == PT_LOAD:
            loads.append(LoadSegment(p_vaddr, p_filesz, p_memsz, p_offset, p_flags))
        elif p_type == PT_DYNAMIC:
            dyn_off = p_offset
            dyn_sz = p_filesz

    rela_va = rela_sz = 0
    relr_va = relr_sz = 0
    if dyn_off is not None and dyn_sz >= 16:
        for pos in range(0, dyn_sz - 15, 16):
            if dyn_off + pos + 16 > len(data):
                break
            tag, val = struct.unpack_from("<qQ", data, dyn_off + pos)
            if tag == DT_NULL:
                break
            if tag == DT_RELA:
                rela_va = val
            elif tag == DT_RELASZ:
                rela_sz = val
            elif tag == DT_RELR:
                relr_va = val
            elif tag == DT_RELRSZ:
                relr_sz = val

    return Elf64Image(
        machine=e_machine,
        arch=ARCH_NAMES.get(e_machine, f"unknown({e_machine})"),
        entry=e_entry,
        loads=loads,
        dynamic_offset=dyn_off,
        dynamic_size=dyn_sz,
        rela_va=rela_va,
        rela_size=rela_sz,
        relr_va=relr_va,
        relr_size=relr_sz,
    )


def get_elf_info(elf_path: str | Path) -> dict:
    path = Path(elf_path)
    data = path.read_bytes()
    img = parse_elf64(data)
    return {
        "path": str(path),
        "file_size": len(data),
        "arch": img.arch,
        "machine": img.machine,
        "entry": hex(img.entry),
        "pt_load": [
            {
                "vaddr": hex(s.vaddr),
                "offset": hex(s.offset),
                "filesz": hex(s.filesz),
                "memsz": hex(s.memsz),
                "perms": s.perm_str,
            }
            for s in img.loads
        ],
        "dt_rela": {
            "vaddr": hex(img.rela_va),
            "size": hex(img.rela_size),
            "entries": img.rela_size // 24,
        },
        "dt_relr": {
            "vaddr": hex(img.relr_va),
            "size": hex(img.relr_size),
        },
    }


def read_relative_relocations(data: bytes, img: Elf64Image) -> dict[int, int]:
    """Return {slot_va: target_va} for R_*_RELATIVE entries in DT_RELA and DT_RELR."""
    out: dict[int, int] = {}

    if img.rela_va and img.rela_size >= 24:
        roff = img.va_to_file_offset(img.rela_va)
        if roff is not None:
            rel_type = R_AARCH64_RELATIVE if img.machine == EM_AARCH64 else R_X86_64_RELATIVE
            end = min(len(data) - 24, roff + img.rela_size - 24)
            pos = roff
            while pos <= end:
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
                if (r_info & 0xFFFFFFFF) == rel_type and r_addend > 0:
                    out[r_offset] = r_addend
                pos += 24

    if img.relr_va and img.relr_size >= 8:
        roff = img.va_to_file_offset(img.relr_va)
        if roff is not None:
            end = min(len(data) - 8, roff + img.relr_size - 8)
            where = 0
            pos = roff
            while pos <= end:
                entry = struct.unpack_from("<Q", data, pos)[0]
                pos += 8
                if (entry & 1) == 0:
                    where = entry
                    slot_off = img.va_to_file_offset(where)
                    if slot_off is not None and slot_off + 8 <= len(data):
                        val = struct.unpack_from("<Q", data, slot_off)[0]
                        if val > 0:
                            out[where] = val
                    where += 8
                else:
                    bits = entry >> 1
                    for bit in range(63):
                        if bits & (1 << bit):
                            slot_va = where + bit * 8
                            slot_off = img.va_to_file_offset(slot_va)
                            if slot_off is not None and slot_off + 8 <= len(data):
                                val = struct.unpack_from("<Q", data, slot_off)[0]
                                if val > 0:
                                    out[slot_va] = val
                    where += 63 * 8

    return out


def _match_const_return_x86_64(code: bytes, offset: int) -> int | None:
    """Match 'mov eax, imm32; ret' (B8 <u32> C3) or 'xor eax, eax; ret' (31 C0 C3)."""
    if offset < 0 or offset + 6 > len(code):
        return None
    if code[offset] == 0xB8 and code[offset + 5] == 0xC3:
        return struct.unpack_from("<I", code, offset + 1)[0]
    if code[offset : offset + 3] == b"\x31\xc0\xc3":
        return 0
    return None


def _match_const_return_arm64(code: bytes, offset: int) -> int | None:
    """Match ARM64 'movz w0, #imm16; ret' (optionally followed by 'movk w0, #imm16, lsl #16; ret')."""
    if offset < 0 or offset + 8 > len(code) or (offset & 3) != 0:
        return None
    i0, i1 = struct.unpack_from("<II", code, offset)
    # MOVZ W0, #imm16 (shift 0): 0x52800000 | (imm16 << 5)
    if (i0 & 0xFFE0001F) == 0x52800000:
        imm = (i0 >> 5) & 0xFFFF
        if i1 == 0xD65F03C0:  # RET
            return imm
        # Optional MOVK W0, #hi16, LSL #16 followed by RET
        if (i1 & 0xFFE0001F) == 0x72A00000 and offset + 12 <= len(code):
            i2 = struct.unpack_from("<I", code, offset + 8)[0]
            if i2 == 0xD65F03C0:
                hi = (i1 >> 5) & 0xFFFF
                return imm | (hi << 16)
    return None


def scan_vtables(
    elf_path: str | Path,
    mem_path: str | Path | None = None,
    id_slot: int = 4,
    exec_slot: int = 3,
    min_id: int = 0,
    max_id: int = 100000,
    limit: int = 200,
) -> dict:
    """Scan DT_RELA vtables where slot `id_slot` returns a constant integer in [min_id, max_id]."""
    elf_bytes = Path(elf_path).read_bytes()
    img = parse_elf64(elf_bytes)
    relocs = read_relative_relocations(elf_bytes, img)

    if mem_path is not None:
        code_bytes = Path(mem_path).read_bytes()
        use_va_direct = True
    else:
        code_bytes = elf_bytes
        use_va_direct = False

    matcher = _match_const_return_arm64 if img.machine == EM_AARCH64 else _match_const_return_x86_64
    results: list[dict] = []

    for slot_va, fn_va in relocs.items():
        off = fn_va if use_va_direct else img.va_to_file_offset(fn_va)
        if off is None:
            continue
        const_val = matcher(code_bytes, off)
        if const_val is None or not (min_id <= const_val <= max_id):
            continue

        vt_va = slot_va - id_slot * 8
        exec_va = relocs.get(vt_va + exec_slot * 8, 0)
        if not exec_va:
            continue

        est_size = None
        ex_off = exec_va if use_va_direct else img.va_to_file_offset(exec_va)
        if ex_off is not None and 0 <= ex_off < len(code_bytes):
            chunk = code_bytes[ex_off : ex_off + 0x600]
            if img.machine == EM_X86_64:
                pos = chunk.find(b"\xcc\xcc")
                est_size = pos if pos != -1 else len(chunk)
            else:
                # Find first ARM64 RET (D65F03C0) as conservative lower bound
                for p in range(0, len(chunk) - 3, 4):
                    if struct.unpack_from("<I", chunk, p)[0] == 0xD65F03C0:
                        est_size = p + 4
                        break

        results.append({
            "id": const_val,
            "vtable_va": hex(vt_va),
            "getter_va": hex(fn_va),
            "exec_va": hex(exec_va),
            "est_exec_size": est_size,
        })

    results.sort(key=lambda r: (r["id"], r["vtable_va"]))
    return {
        "arch": img.arch,
        "total_relocs": len(relocs),
        "matched": len(results),
        "truncated": len(results) > limit,
        "vtables": results[:limit],
    }
