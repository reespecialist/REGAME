"""ASCII string search and ARM64 / x86_64 code cross-reference (xref) finder."""

from __future__ import annotations

import re
import struct
from pathlib import Path

from regame.elf_tools import EM_AARCH64, EM_X86_64, Elf64Image, parse_elf64

_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")


def _load_image(binary_path: str | Path) -> tuple[bytes, Elf64Image | None]:
    data = Path(binary_path).read_bytes()
    if len(data) >= 64 and data[:4] == b"\x7fELF":
        return data, parse_elf64(data)
    return data, None


def _off_to_va(off: int, img: Elf64Image | None) -> int:
    if img is None:
        return off
    for seg in img.loads:
        if seg.offset <= off < seg.offset + seg.filesz:
            return seg.vaddr + (off - seg.offset)
    return off


def search_strings(
    binary_path: str | Path,
    query: str,
    case_sensitive: bool = False,
    min_len: int = 4,
    limit: int = 100,
) -> dict:
    """Search printable ASCII strings in an ELF64 binary or runtime dump and return their VAs."""
    if not query:
        raise ValueError("Search query cannot be empty.")

    data, img = _load_image(binary_path)
    flags = 0 if case_sensitive else re.IGNORECASE
    pattern = re.compile(re.escape(query.encode("ascii")), flags)

    matches: list[dict] = []
    seen_starts: set[int] = set()

    for m in pattern.finditer(data):
        hit = m.start()
        # Expand backwards & forwards to printable ASCII boundaries
        s = hit
        while s > 0 and 32 <= data[s - 1] < 127 and (hit - s) < 128:
            s -= 1
        if s in seen_starts:
            continue
        seen_starts.add(s)

        e = m.end()
        while e < len(data) and 32 <= data[e] < 127 and (e - s) < 256:
            e += 1
        if (e - s) < min_len:
            continue

        matches.append({
            "va": hex(_off_to_va(s, img)),
            "file_offset": hex(s),
            "value": data[s:e].decode("ascii", errors="replace"),
        })
        if len(matches) >= limit:
            break

    return {
        "path": str(binary_path),
        "query": query,
        "count": len(matches),
        "truncated": len(matches) >= limit,
        "matches": matches,
    }


def _scan_xrefs_x86_64(data: bytes, base_va: int, start_off: int, end_off: int, target_va: int, limit: int) -> list[dict]:
    hits: list[dict] = []
    pos = start_off
    while pos < end_off - 5 and len(hits) < limit:
        b0 = data[pos]
        # Direct relative CALL (E8) / JMP (E9)
        if b0 in (0xE8, 0xE9):
            disp = struct.unpack_from("<i", data, pos + 1)[0]
            va = base_va + (pos - start_off)
            if va + 5 + disp == target_va:
                hits.append({"va": hex(va), "kind": "call" if b0 == 0xE8 else "jmp"})
                pos += 5
                continue
        # RIP-relative LEA (8D) / MOV (8B) with REX.W/R (48/4C) and ModRM mod=0, rm=5
        if b0 in (0x48, 0x4C) and pos + 7 <= end_off and data[pos + 1] in (0x8B, 0x8D) and (data[pos + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", data, pos + 3)[0]
            va = base_va + (pos - start_off)
            if va + 7 + disp == target_va:
                hits.append({"va": hex(va), "kind": "lea_rip" if data[pos + 1] == 0x8D else "mov_rip"})
                pos += 7
                continue
        pos += 1
    return hits


def _scan_xrefs_arm64(data: bytes, base_va: int, start_off: int, end_off: int, target_va: int, limit: int) -> list[dict]:
    hits: list[dict] = []
    target_page = target_va & ~0xFFF
    target_lo12 = target_va & 0xFFF

    # Track recent ADRP base page per register (window of 8 instructions)
    adrp_page: dict[int, tuple[int, int]] = {}  # reg -> (page_va, adrp_va)

    pos = start_off & ~3
    while pos <= end_off - 4 and len(hits) < limit:
        insn = struct.unpack_from("<I", data, pos)[0]
        va = base_va + (pos - start_off)

        # B (0x14000000) / BL (0x94000000)
        if (insn & 0x7C000000) == 0x14000000:
            imm26 = insn & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            if va + (imm26 << 2) == target_va:
                hits.append({"va": hex(va), "kind": "bl" if (insn & 0x80000000) else "b"})

        # ADRP Xd, #page: (insn & 0x9F000000) == 0x90000000
        elif (insn & 0x9F000000) == 0x90000000:
            rd = insn & 0x1F
            immlo = (insn >> 29) & 0x3
            immhi = (insn >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (va & ~0xFFF) + (imm << 12)
            adrp_page[rd] = (page, va)

        # ADD Xd, Xn, #imm12 (no shift): (insn & 0xFFC00000) == 0x91000000
        elif (insn & 0xFFC00000) == 0x91000000:
            rn = (insn >> 5) & 0x1F
            imm12 = (insn >> 10) & 0xFFF
            prev = adrp_page.get(rn)
            if prev is not None and (va - prev[1]) <= 32 and prev[0] == target_page and imm12 == target_lo12:
                hits.append({"va": hex(va), "kind": "adrp+add", "adrp_va": hex(prev[1])})

        # LDR Xt/Wt, [Xn, #pimm] (64-bit: 0xF9400000, 32-bit: 0xB9400000)
        elif (insn & 0xFFC00000) in (0xF9400000, 0xB9400000):
            rn = (insn >> 5) & 0x1F
            scale = 8 if (insn & 0x40000000) else 4
            imm12 = ((insn >> 10) & 0xFFF) * scale
            prev = adrp_page.get(rn)
            if prev is not None and (va - prev[1]) <= 32 and prev[0] == target_page and imm12 == target_lo12:
                hits.append({"va": hex(va), "kind": "adrp+ldr", "adrp_va": hex(prev[1])})

        pos += 4

    return hits


def find_xrefs(
    binary_path: str | Path,
    target_va: int,
    arch: str | None = None,
    limit: int = 100,
) -> dict:
    """Find ARM64 (B/BL, ADRP+ADD/LDR) or x86_64 (CALL/JMP, LEA/MOV RIP) code xrefs to `target_va`."""
    data, img = _load_image(binary_path)

    resolved_arch = arch
    if not resolved_arch:
        if img is not None:
            resolved_arch = "arm64" if img.machine == EM_AARCH64 else "x86_64" if img.machine == EM_X86_64 else None
        if not resolved_arch:
            resolved_arch = "arm64"
    resolved_arch = resolved_arch.lower()

    if resolved_arch not in ("arm64", "x86_64"):
        raise ValueError(f"Unsupported architecture '{resolved_arch}'. Use 'arm64' or 'x86_64'.")

    # Scan executable PT_LOAD segments (or full buffer for raw dumps)
    ranges: list[tuple[int, int, int]] = []  # (base_va, start_off, end_off)
    if img is not None:
        for seg in img.loads:
            if seg.flags & 1:  # PF_X
                ranges.append((seg.vaddr, seg.offset, min(len(data), seg.offset + seg.filesz)))
    if not ranges:
        ranges.append((0, 0, len(data)))

    scanner = _scan_xrefs_arm64 if resolved_arch == "arm64" else _scan_xrefs_x86_64
    hits: list[dict] = []
    for base_va, s_off, e_off in ranges:
        if len(hits) >= limit:
            break
        hits.extend(scanner(data, base_va, s_off, e_off, target_va, limit - len(hits)))

    return {
        "path": str(binary_path),
        "arch": resolved_arch,
        "target_va": hex(target_va),
        "count": len(hits),
        "truncated": len(hits) >= limit,
        "xrefs": hits,
    }
