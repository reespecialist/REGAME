"""Command-line interface for REGAME Android native analysis tools."""

from __future__ import annotations

import argparse
import json
import sys

from regame import adb_tools, apk_tools, disasm_tools, elf_tools, pattern_tools, xref_tools


def _int_auto(text: str) -> int:
    return int(text.strip(), 0)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="regame",
        description="REGAME — Android native reverse-engineering & tool development CLI",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("apk-inspect", help="Detect game engine, ABIs, and native .so libraries in an APK")
    s.add_argument("apk_path")

    s = sub.add_parser("adb-devices", help="List connected Android devices and their CPU ABI")
    s.add_argument("--adb", default=None, help="Optional explicit path to adb")

    s = sub.add_parser("adb-maps", help="Read and filter /proc/<pid>/maps from an Android device")
    s.add_argument("--serial", default=None)
    s.add_argument("--package", default=None)
    s.add_argument("--pid", type=int, default=None)
    s.add_argument("--filter", default="")
    s.add_argument("--limit", type=int, default=120)

    s = sub.add_parser("adb-dump", help="Dump a memory range from /proc/<pid>/mem to a local file")
    s.add_argument("--serial", default=None)
    s.add_argument("--package", default=None)
    s.add_argument("--pid", type=int, default=None)
    s.add_argument("--start", type=_int_auto, required=True)
    s.add_argument("--size", type=_int_auto, required=True)
    s.add_argument("--out", required=True)

    s = sub.add_parser("elf-info", help="Inspect ELF64 headers, PT_LOAD segments, and DT_RELA")
    s.add_argument("elf_path")

    s = sub.add_parser("elf-vtables", help="Scan stripped ELF64 DT_RELA vtables by constant getter ID")
    s.add_argument("elf_path")
    s.add_argument("--mem", default=None, help="Optional runtime RX memory dump")
    s.add_argument("--id-slot", type=int, default=4)
    s.add_argument("--exec-slot", type=int, default=3)
    s.add_argument("--min-id", type=int, default=0)
    s.add_argument("--max-id", type=int, default=100000)
    s.add_argument("--limit", type=int, default=200)

    s = sub.add_parser("search-strings", help="Search printable ASCII strings and return their VAs")
    s.add_argument("binary_path")
    s.add_argument("--query", required=True)
    s.add_argument("--case-sensitive", action="store_true")
    s.add_argument("--min-len", type=int, default=4)
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("find-xrefs", help="Find ARM64/x86_64 code cross-references to a VA")
    s.add_argument("binary_path")
    s.add_argument("--target-va", type=_int_auto, required=True)
    s.add_argument("--arch", choices=["arm64", "x86_64"], default=None)
    s.add_argument("--limit", type=int, default=100)

    s = sub.add_parser("disasm", help="Disassemble ARM64 or x86_64 instructions with string xrefs")
    s.add_argument("binary_path")
    s.add_argument("--va", type=_int_auto, required=True)
    s.add_argument("--length", type=int, default=160)
    s.add_argument("--arch", choices=["arm64", "x86_64"], default=None)
    s.add_argument("--stop-at-ret", action="store_true")

    s = sub.add_parser("scan-pattern", help="Scan binary for IDA-style wildcard byte pattern")
    s.add_argument("binary_path")
    s.add_argument("--pattern", required=True)
    s.add_argument("--max-hits", type=int, default=50)
    s.add_argument("--base-va", type=_int_auto, default=0)

    s = sub.add_parser("diff-sigs", help="Migrate known offsets from an old binary to a new binary")
    s.add_argument("--old", required=True)
    s.add_argument("--new", required=True)
    s.add_argument("--offsets", required=True, help="Comma-separated offsets (e.g. 0x1000,0x2400)")
    s.add_argument("--arch", choices=["arm64", "x86_64"], default="arm64")
    s.add_argument("--sig-length", type=int, default=24)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "apk-inspect":
            res = apk_tools.inspect_apk(args.apk_path)
        elif args.cmd == "adb-devices":
            res = adb_tools.list_devices(adb_path=args.adb)
        elif args.cmd == "adb-maps":
            res = adb_tools.read_proc_maps(
                serial=args.serial,
                package=args.package,
                pid=args.pid,
                filter_str=args.filter,
                limit=args.limit,
            )
        elif args.cmd == "adb-dump":
            res = adb_tools.dump_memory_region(
                out_path=args.out,
                start=args.start,
                size=args.size,
                serial=args.serial,
                package=args.package,
                pid=args.pid,
            )
        elif args.cmd == "elf-info":
            res = elf_tools.get_elf_info(args.elf_path)
        elif args.cmd == "elf-vtables":
            res = elf_tools.scan_vtables(
                elf_path=args.elf_path,
                mem_path=args.mem,
                id_slot=args.id_slot,
                exec_slot=args.exec_slot,
                min_id=args.min_id,
                max_id=args.max_id,
                limit=args.limit,
            )
        elif args.cmd == "search-strings":
            res = xref_tools.search_strings(
                binary_path=args.binary_path,
                query=args.query,
                case_sensitive=args.case_sensitive,
                min_len=args.min_len,
                limit=args.limit,
            )
        elif args.cmd == "find-xrefs":
            res = xref_tools.find_xrefs(
                binary_path=args.binary_path,
                target_va=args.target_va,
                arch=args.arch,
                limit=args.limit,
            )
        elif args.cmd == "disasm":
            res = disasm_tools.disassemble_region(
                binary_path=args.binary_path,
                va=args.va,
                length=args.length,
                arch=args.arch,
                stop_at_ret=args.stop_at_ret,
            )
        elif args.cmd == "scan-pattern":
            res = pattern_tools.scan_file_pattern(
                binary_path=args.binary_path,
                pattern=args.pattern,
                max_hits=args.max_hits,
                base_va=args.base_va,
            )
        elif args.cmd == "diff-sigs":
            offsets = [_int_auto(x) for x in args.offsets.split(",") if x.strip()]
            res = pattern_tools.diff_signatures(
                old_path=args.old,
                new_path=args.new,
                offsets=offsets,
                arch=args.arch,
                sig_length=args.sig_length,
            )
        else:
            raise ValueError(f"Unknown command: {args.cmd}")

        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
