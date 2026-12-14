"""Wildcard byte-pattern scanner and cross-version offset signature matcher."""

from __future__ import annotations

import struct
from pathlib import Path


def parse_ida_pattern(pattern: str) -> tuple[bytes, bytes]:
    """Parse an IDA-style hex pattern like '48 8B ?? ?? 89' into (needle, mask)."""
    tokens = pattern.strip().split()
    if not tokens:
        raise ValueError("Pattern cannot be empty.")
    needle = bytearray()
    mask = bytearray()
    for tok in tokens:
        if tok in ("?", "??"):
            needle.append(0)
            mask.append(0)
        else:
            if len(tok) != 2:
                raise ValueError(f"Invalid pattern token '{tok}': expected 2 hex chars or '??'.")
            needle.append(int(tok, 16))
            mask.append(0xFF)
    return bytes(needle), bytes(mask)


def scan_bytes(data: bytes, pattern: str, max_hits: int = 50, base_va: int = 0) -> list[int]:
    """Scan `data` for IDA-style wildcard pattern and return matching offsets/VAs."""
    needle, mask = parse_ida_pattern(pattern)
    plen = len(needle)
    if plen > len(data):
        return []

    # Anchor on the first fixed byte for fast scanning in pure Python
    anchor_idx = next((i for i, m in enumerate(mask) if m == 0xFF), None)
    hits: list[int] = []

    if anchor_idx is None:
        return [base_va + i for i in range(min(max_hits, len(data) - plen + 1))]

    anchor_byte = needle[anchor_idx]
    fixed_pairs = [(i, needle[i]) for i in range(plen) if mask[i] == 0xFF and i != anchor_idx]

    start = anchor_idx
    limit = len(data) - plen + anchor_idx + 1
    while start < limit:
        pos = data.find(anchor_byte, start, limit)
        if pos == -1:
            break
        cand = pos - anchor_idx
        matched = True
        for i, val in fixed_pairs:
            if data[cand + i] != val:
                matched = False
                break
        if matched:
            hits.append(base_va + cand)
            if len(hits) >= max_hits:
                break
        start = pos + 1

    return hits


def scan_file_pattern(
    binary_path: str | Path,
    pattern: str,
    max_hits: int = 50,
    base_va: int = 0,
) -> dict:
    data = Path(binary_path).read_bytes()
    hits = scan_bytes(data, pattern, max_hits=max_hits, base_va=base_va)
    return {
        "path": str(binary_path),
        "pattern": pattern.strip(),
        "count": len(hits),
        "matches": [hex(h) for h in hits],
    }


def make_signature(data: bytes, offset: int, length: int = 24, arch: str = "arm64") -> str:
    """Build a patch-resilient wildcard signature starting at `offset`."""
    if offset < 0 or offset + length > len(data):
        raise ValueError(f"Offset 0x{offset:x} (+{length}) is out of bounds for binary size {len(data)}.")

    raw = data[offset : offset + length]
    tokens: list[str] = []

    if arch == "arm64" and (length % 4 == 0):
        for i in range(0, length, 4):
            word = struct.unpack_from("<I", raw, i)[0]
            op_hi = word >> 24
            # Mask PC-relative branch (B/BL), ADRP, CBZ/CBNZ/B.cond, LDR literal
            is_bl_b = (word & 0x7C000000) == 0x14000000
            is_adrp = (word & 0x9F000000) == 0x90000000
            is_cbz = (word & 0x7E000000) == 0x34000000
            is_bcond = (word & 0xFF000010) == 0x54000000
            if is_bl_b:
                # Keep top opcode byte, wildcard 24-bit displacement
                b = raw[i : i + 4]
                tokens.extend(["??", "??", "??", f"{b[3]:02X}"])
            elif is_adrp or is_cbz or is_bcond:
                tokens.extend(["??", "??", "??", "??"])
            else:
                _ = op_hi
                tokens.extend(f"{b:02X}" for b in raw[i : i + 4])
    else:
        i = 0
        while i < length:
            b = raw[i]
            # x86_64 relative CALL (E8) / JMP (E9): keep opcode, mask 4-byte disp
            if b in (0xE8, 0xE9) and i + 5 <= length:
                tokens.append(f"{b:02X}")
                tokens.extend(["??", "??", "??", "??"])
                i += 5
                continue
            # x86_64 RIP-relative MOV/LEA: 48/4C (8B|8D) ModRM(mod=0,rm=5) disp32
            if b in (0x48, 0x4C) and i + 7 <= length and raw[i + 1] in (0x8B, 0x8D) and (raw[i + 2] & 0xC7) == 0x05:
                tokens.extend([f"{raw[i]:02X}", f"{raw[i+1]:02X}", f"{raw[i+2]:02X}", "??", "??", "??", "??"])
                i += 7
                continue
            tokens.append(f"{b:02X}")
            i += 1

    return " ".join(tokens)


def diff_signatures(
    old_path: str | Path,
    new_path: str | Path,
    offsets: list[int],
    arch: str = "arm64",
    sig_length: int = 24,
) -> dict:
    """Extract signatures from `old_path` at `offsets` and locate them in `new_path`."""
    old_data = Path(old_path).read_bytes()
    new_data = Path(new_path).read_bytes()

    results = []
    for off in offsets:
        sig = make_signature(old_data, off, length=sig_length, arch=arch)
        hits = scan_bytes(new_data, sig, max_hits=10)
        if len(hits) == 1:
            status = "UNIQUE"
        elif len(hits) > 1:
            status = "AMBIGUOUS"
        else:
            status = "NOT_FOUND"
        results.append({
            "old_offset": hex(off),
            "status": status,
            "new_offsets": [hex(h) for h in hits],
            "delta": hex(hits[0] - off) if len(hits) == 1 else None,
            "signature": sig,
        })

    return {
        "old_path": str(old_path),
        "new_path": str(new_path),
        "arch": arch,
        "results": results,
    }
