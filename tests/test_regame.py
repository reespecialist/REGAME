"""Unit tests for REGAME ELF64, vtable scanning, signature diffing, disassembly, and MCP server."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from regame import apk_tools, cli, disasm_tools, elf_tools, mcp_server, pattern_tools, xref_tools


def _build_synthetic_elf64(machine: int, getter_stub: bytes, exec_stub: bytes) -> bytes:
    """Build a minimal stripped ELF64 (e_shnum=0) with PT_LOAD, PT_DYNAMIC, and DT_RELA."""
    # Layout:
    # 0x000..0x040: ELF64 header
    # 0x040..0x0B0: 2 program headers (PT_LOAD, PT_DYNAMIC)
    # 0x200..0x240: DT_DYNAMIC entries (DT_RELA, DT_RELASZ, DT_NULL)
    # 0x300..0x330: DT_RELA entries (2 entries: vtable slot 3 -> exec, slot 4 -> getter)
    # 0x400..0x480: code (exec @ 0x400, getter @ 0x440)
    # 0x500..0x540: .data.rel.ro vtable base
    buf = bytearray(0x600)

    # ELF64 header
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", buf, 16, 3, machine, 1)  # ET_DYN, machine, version
    struct.pack_into("<QQQ", buf, 24, 0x400, 0x40, 0)  # entry, phoff, shoff=0
    struct.pack_into("<IHHHHHH", buf, 48, 0, 64, 56, 2, 0, 0, 0)  # e_shnum=0

    # PHDR 0: PT_LOAD covering entire file [0x0..0x600]
    struct.pack_into("<IIQQQQQQ", buf, 0x40, 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)
    # PHDR 1: PT_DYNAMIC at 0x200 (size 0x30)
    struct.pack_into("<IIQQQQQQ", buf, 0x40 + 56, 2, 6, 0x200, 0x200, 0x200, 0x30, 0x30, 8)

    # DT_DYNAMIC at 0x200
    struct.pack_into("<qQ", buf, 0x200, 7, 0x300)  # DT_RELA = 0x300
    struct.pack_into("<qQ", buf, 0x210, 8, 48)     # DT_RELASZ = 48 (2 * 24)
    struct.pack_into("<qQ", buf, 0x220, 0, 0)      # DT_NULL

    # DT_RELA at 0x300: vtable base = 0x500 -> slot 3 = 0x518, slot 4 = 0x520
    rel_type = elf_tools.R_AARCH64_RELATIVE if machine == elf_tools.EM_AARCH64 else elf_tools.R_X86_64_RELATIVE
    struct.pack_into("<QQq", buf, 0x300, 0x518, rel_type, 0x400)
    struct.pack_into("<QQq", buf, 0x318, 0x520, rel_type, 0x440)

    # Code stubs
    buf[0x400 : 0x400 + len(exec_stub)] = exec_stub
    buf[0x440 : 0x440 + len(getter_stub)] = getter_stub
    return bytes(buf)


class TestElfAndVtables(unittest.TestCase):
    def test_x86_64_stripped_elf_vtable_scan(self) -> None:
        # getter: mov eax, 5459; ret
        getter = b"\xb8" + struct.pack("<I", 5459) + b"\xc3"
        # exec: xor eax, eax; ret; int3; int3
        exec_fn = b"\x31\xc0\xc3\xcc\xcc"
        elf_bytes = _build_synthetic_elf64(elf_tools.EM_X86_64, getter, exec_fn)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test_x64.so"
            p.write_bytes(elf_bytes)

            info = elf_tools.get_elf_info(p)
            self.assertEqual(info["arch"], "x86_64")
            self.assertEqual(info["dt_rela"]["entries"], 2)

            vt = elf_tools.scan_vtables(p, id_slot=4, exec_slot=3, min_id=5000, max_id=6000)
            self.assertEqual(vt["matched"], 1)
            self.assertEqual(vt["vtables"][0]["id"], 5459)
            self.assertEqual(vt["vtables"][0]["vtable_va"], "0x500")
            self.assertEqual(vt["vtables"][0]["exec_va"], "0x400")
            self.assertEqual(vt["vtables"][0]["est_exec_size"], 3)

    def test_arm64_stripped_elf_vtable_scan(self) -> None:
        # ARM64: movz w0, #5459 (0x1553); ret
        movz = 0x52800000 | (5459 << 5)
        ret = 0xD65F03C0
        getter = struct.pack("<II", movz, ret)
        exec_fn = struct.pack("<II", 0x52800020, ret)  # mov w0, #1; ret
        elf_bytes = _build_synthetic_elf64(elf_tools.EM_AARCH64, getter, exec_fn)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test_arm64.so"
            p.write_bytes(elf_bytes)

            info = elf_tools.get_elf_info(p)
            self.assertEqual(info["arch"], "arm64")

            vt = elf_tools.scan_vtables(p, id_slot=4, exec_slot=3, min_id=5000, max_id=6000)
            self.assertEqual(vt["matched"], 1)
            self.assertEqual(vt["vtables"][0]["id"], 5459)
            self.assertEqual(vt["vtables"][0]["exec_va"], "0x400")
            self.assertEqual(vt["vtables"][0]["est_exec_size"], 8)

    def test_arm64_dt_relr_vtable_scan(self) -> None:
        # Build stripped ARM64 ELF64 using DT_RELR (compressed relative relocations) instead of DT_RELA
        buf = bytearray(0x600)
        buf[0:4] = b"\x7fELF"
        buf[4] = 2
        buf[5] = 1
        buf[6] = 1
        struct.pack_into("<HHI", buf, 16, 3, elf_tools.EM_AARCH64, 1)
        struct.pack_into("<QQQ", buf, 24, 0x400, 0x40, 0)
        struct.pack_into("<IHHHHHH", buf, 48, 0, 64, 56, 2, 0, 0, 0)

        struct.pack_into("<IIQQQQQQ", buf, 0x40, 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)
        struct.pack_into("<IIQQQQQQ", buf, 0x40 + 56, 2, 6, 0x200, 0x200, 0x200, 0x30, 0x30, 8)

        # DT_RELR=36, DT_RELRSZ=35
        struct.pack_into("<qQ", buf, 0x200, 36, 0x300)
        struct.pack_into("<qQ", buf, 0x210, 35, 16)  # 2 entries: base 0x518 + bitmap bit 0 (0x520)
        struct.pack_into("<qQ", buf, 0x220, 0, 0)

        # RELR entries: 0x518 (even -> relocate 0x518, where becomes 0x520), then bitmap 0b11 (odd -> bit 0 => 0x520)
        struct.pack_into("<QQ", buf, 0x300, 0x518, 0x3)

        # In-place addends at 0x518 (exec=0x400) and 0x520 (getter=0x440)
        struct.pack_into("<QQ", buf, 0x518, 0x400, 0x440)

        # Code stubs at 0x400 and 0x440
        ret = 0xD65F03C0
        struct.pack_into("<II", buf, 0x400, 0x52800020, ret)
        struct.pack_into("<II", buf, 0x440, 0x52800000 | (6123 << 5), ret)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test_relr.so"
            p.write_bytes(buf)
            vt = elf_tools.scan_vtables(p, id_slot=4, exec_slot=3, min_id=6000, max_id=7000)
            self.assertEqual(vt["matched"], 1)
            self.assertEqual(vt["vtables"][0]["id"], 6123)
            self.assertEqual(vt["vtables"][0]["exec_va"], "0x400")


class TestApkAndXrefs(unittest.TestCase):
    def test_apk_inspect_unity_il2cpp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            apk = Path(td) / "sample.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("classes.dex", b"dex")
                zf.writestr("lib/arm64-v8a/libil2cpp.so", b"\x7fELF" + b"\x00" * 100)
                zf.writestr("assets/bin/Data/Managed/Metadata/global-metadata.dat", b"meta")

            info = apk_tools.inspect_apk(apk)
            self.assertIn("Unity (IL2CPP)", info["detected_engines"])
            self.assertTrue(info["has_global_metadata"])
            self.assertEqual(info["abis"], ["arm64-v8a"])
            self.assertEqual(info["dex_count"], 1)

    def test_search_strings_and_xrefs_x86_64(self) -> None:
        buf = bytearray(0x80)
        # At 0x10: lea rax, [rip + 0x20] -> next IP 0x17 + 0x20 = 0x37
        buf[0x10:0x17] = b"\x48\x8d\x05\x20\x00\x00\x00"
        # At 0x18: call 0x50 (rel32 = 0x50 - 0x1d = 0x33)
        buf[0x18:0x1d] = b"\xe8\x33\x00\x00\x00"
        buf[0x37:0x49] = b"player_inventory_v"

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x64.bin"
            p.write_bytes(buf)

            hits = xref_tools.search_strings(p, "inventory")
            self.assertEqual(hits["count"], 1)
            str_va = int(hits["matches"][0]["va"], 16)
            self.assertEqual(str_va, 0x37)

            xr_str = xref_tools.find_xrefs(p, target_va=str_va, arch="x86_64")
            self.assertEqual(xr_str["count"], 1)
            self.assertEqual(xr_str["xrefs"][0]["va"], "0x10")
            self.assertEqual(xr_str["xrefs"][0]["kind"], "lea_rip")

            xr_call = xref_tools.find_xrefs(p, target_va=0x50, arch="x86_64")
            self.assertEqual(xr_call["count"], 1)
            self.assertEqual(xr_call["xrefs"][0]["kind"], "call")

    def test_find_xrefs_arm64_bl_and_adrp_add(self) -> None:
        buf = bytearray(0x2000)
        # At 0x100: BL 0x200 -> diff = 0x100 -> imm26 = 0x40 -> 0x94000040
        struct.pack_into("<I", buf, 0x100, 0x94000040)
        # At 0x104: ADRP x1, #0x1000 (page diff = +1 -> immlo=1, immhi=0 -> 0xB0000001)
        # At 0x108: ADD x1, x1, #0x120 (0x91000000 | (0x120 << 10) | (1 << 5) | 1)
        struct.pack_into("<I", buf, 0x104, 0xB0000001)
        struct.pack_into("<I", buf, 0x108, 0x91000000 | (0x120 << 10) | (1 << 5) | 1)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "arm64.bin"
            p.write_bytes(buf)

            xr_bl = xref_tools.find_xrefs(p, target_va=0x200, arch="arm64")
            self.assertEqual(xr_bl["count"], 1)
            self.assertEqual(xr_bl["xrefs"][0]["va"], "0x100")
            self.assertEqual(xr_bl["xrefs"][0]["kind"], "bl")

            xr_str = xref_tools.find_xrefs(p, target_va=0x1120, arch="arm64")
            self.assertEqual(xr_str["count"], 1)
            self.assertEqual(xr_str["xrefs"][0]["va"], "0x108")
            self.assertEqual(xr_str["xrefs"][0]["kind"], "adrp+add")


class TestPatternsAndDiff(unittest.TestCase):
    def test_scan_pattern_and_diff_arm64(self) -> None:
        # Build v1 and v2 binaries where an ARM64 function shifts by +0x40 and its BL target changes
        prologue = struct.pack("<IIII", 0xA9BE7BFD, 0x910003FD, 0x94000100, 0xD65F03C0)
        shifted = struct.pack("<IIII", 0xA9BE7BFD, 0x910003FD, 0x94000999, 0xD65F03C0)

        v1 = bytearray(0x200)
        v2 = bytearray(0x200)
        v1[0x40:0x50] = prologue
        v2[0x80:0x90] = shifted

        with tempfile.TemporaryDirectory() as td:
            p1, p2 = Path(td) / "v1.bin", Path(td) / "v2.bin"
            p1.write_bytes(v1)
            p2.write_bytes(v2)

            diff = pattern_tools.diff_signatures(p1, p2, offsets=[0x40], arch="arm64", sig_length=16)
            res = diff["results"][0]
            self.assertEqual(res["status"], "UNIQUE")
            self.assertEqual(res["new_offsets"], ["0x80"])
            self.assertEqual(res["delta"], "0x40")

    def test_scan_pattern_wildcards(self) -> None:
        blob = b"\x00\x00\x48\x8b\x05\x11\x22\x33\x44\xc3\x00"
        hits = pattern_tools.scan_bytes(blob, "48 8B 05 ?? ?? ?? ?? C3")
        self.assertEqual(hits, [2])


class TestDisasmAndMcp(unittest.TestCase):
    def test_disasm_x86_64_string_xref(self) -> None:
        # At 0x10: lea rax, [rip + 0x10] (7 bytes -> next IP = 0x17, target = 0x27); ret
        buf = bytearray(0x60)
        buf[0x10:0x18] = b"\x48\x8d\x05\x10\x00\x00\x00\xc3"
        buf[0x27:0x33] = b"hello_regame"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "raw.bin"
            p.write_bytes(buf)
            out = disasm_tools.disassemble_region(p, va=0x10, length=16, arch="x86_64", stop_at_ret=True)
            self.assertEqual(out["instruction_count"], 2)
            self.assertEqual(len(out["string_xrefs"]), 1)
            self.assertEqual(out["string_xrefs"][0]["value"], "hello_regame")

    def test_mcp_protocol_roundtrip(self) -> None:
        init_resp = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "regame-mcp")

        list_resp = mcp_server.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_resp is not None
        names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(
            names,
            {
                "apk_inspect",
                "adb_list_devices",
                "adb_proc_maps",
                "adb_dump_region",
                "elf_info",
                "elf_scan_vtables",
                "search_strings",
                "find_xrefs",
                "disasm_bytes",
                "scan_pattern",
                "diff_signatures",
            },
        )

        # Tool call error handling
        err_resp = mcp_server.handle_jsonrpc_message({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "unknown_tool", "arguments": {}},
        })
        assert err_resp is not None
        self.assertTrue(err_resp["result"]["isError"])

    def test_cli_scan_pattern(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.bin"
            p.write_bytes(b"\x90\x90\xde\xad\xbe\xef\x90")
            rc = cli.main(["scan-pattern", str(p), "--pattern", "DE ?? BE EF"])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
