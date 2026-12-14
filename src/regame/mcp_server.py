"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio."""

from __future__ import annotations

import json
import sys
from typing import Any

from regame import __version__, adb_tools, apk_tools, disasm_tools, elf_tools, pattern_tools, xref_tools

PROTOCOL_VERSION = "2024-11-05"


def _parse_int(val: Any) -> int:
    if isinstance(val, bool):
        raise ValueError("Expected integer or hex string, got boolean.")
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        return int(val.strip(), 0)
    raise ValueError(f"Expected integer or hex string, got {type(val).__name__}.")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "apk_inspect",
        "description": "Inspect an Android APK archive to detect its game engine (Unity IL2CPP/Mono, Unreal, Cocos2d, Flutter, Native C/C++, Java-DEX), ABIs, and .so libraries.",
        "inputSchema": {
            "type": "object",
            "required": ["apk_path"],
            "properties": {
                "apk_path": {"type": "string", "description": "Path to .apk file."},
            },
        },
    },
    {
        "name": "adb_list_devices",
        "description": "List connected Android emulators and devices via ADB along with their CPU ABI.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "adb_path": {"type": "string", "description": "Optional explicit path to adb binary."}
            },
        },
    },
    {
        "name": "adb_proc_maps",
        "description": "Read and filter /proc/<pid>/maps for a running Android process (requires root).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "ADB device serial (defaults to first online device)."},
                "package": {"type": "string", "description": "Android package name (resolved via pidof)."},
                "pid": {"type": "integer", "description": "Explicit process ID if package is omitted."},
                "filter": {"type": "string", "description": "Case-insensitive substring filter on path or permissions."},
                "limit": {"type": "integer", "description": "Maximum number of map rows to return (default 120)."},
            },
        },
    },
    {
        "name": "adb_dump_region",
        "description": "Dump a readable memory range from /proc/<pid>/mem to a local file for offline analysis.",
        "inputSchema": {
            "type": "object",
            "required": ["start", "size", "out_path"],
            "properties": {
                "serial": {"type": "string", "description": "ADB device serial."},
                "package": {"type": "string", "description": "Android package name."},
                "pid": {"type": "integer", "description": "Explicit process ID."},
                "start": {"type": ["integer", "string"], "description": "Start virtual address (int or hex string like '0x70000000')."},
                "size": {"type": ["integer", "string"], "description": "Byte length to dump (int or hex string, max 128 MiB)."},
                "out_path": {"type": "string", "description": "Destination local file path."},
            },
        },
    },
    {
        "name": "elf_info",
        "description": "Inspect ELF64 architecture, PT_LOAD segments, and DT_RELA/DT_RELR metadata (works on stripped binaries).",
        "inputSchema": {
            "type": "object",
            "required": ["elf_path"],
            "properties": {
                "elf_path": {"type": "string", "description": "Path to ELF64 .so file."},
            },
        },
    },
    {
        "name": "elf_scan_vtables",
        "description": "Recover stripped C++ vtables by matching DT_RELA and DT_RELR relocations against constant-returning getter stubs.",
        "inputSchema": {
            "type": "object",
            "required": ["elf_path"],
            "properties": {
                "elf_path": {"type": "string", "description": "Path to static ELF64 .so file containing DT_RELA."},
                "mem_path": {"type": "string", "description": "Optional path to runtime-decrypted RX memory dump."},
                "id_slot": {"type": "integer", "description": "VTable slot index of the constant-returning type getter (default 4)."},
                "exec_slot": {"type": "integer", "description": "VTable slot index of the target handler method (default 3)."},
                "min_id": {"type": "integer", "description": "Minimum constant ID to include (default 0)."},
                "max_id": {"type": "integer", "description": "Maximum constant ID to include (default 100000)."},
                "limit": {"type": "integer", "description": "Maximum entries to return (default 200)."},
            },
        },
    },
    {
        "name": "search_strings",
        "description": "Search printable ASCII strings in an ELF64 binary or runtime dump and return their virtual addresses.",
        "inputSchema": {
            "type": "object",
            "required": ["binary_path", "query"],
            "properties": {
                "binary_path": {"type": "string", "description": "Path to ELF64 .so or runtime memory dump."},
                "query": {"type": "string", "description": "Substring to search for."},
                "case_sensitive": {"type": "boolean", "description": "Case-sensitive search (default false)."},
                "min_len": {"type": "integer", "description": "Minimum string length (default 4)."},
                "limit": {"type": "integer", "description": "Maximum matches to return (default 100)."},
            },
        },
    },
    {
        "name": "find_xrefs",
        "description": "Find ARM64 (B/BL, ADRP+ADD/LDR) or x86_64 (CALL/JMP, LEA/MOV RIP) code cross-references to a target virtual address.",
        "inputSchema": {
            "type": "object",
            "required": ["binary_path", "target_va"],
            "properties": {
                "binary_path": {"type": "string", "description": "Path to ELF64 .so or runtime memory dump."},
                "target_va": {"type": ["integer", "string"], "description": "Target virtual address (function or string VA)."},
                "arch": {"type": "string", "enum": ["arm64", "x86_64"], "description": "Override architecture for raw dumps."},
                "limit": {"type": "integer", "description": "Maximum cross-references to return (default 100)."},
            },
        },
    },
    {
        "name": "disasm_bytes",
        "description": "Disassemble ARM64 or x86_64 instructions at a VA using Capstone and annotate .rodata ASCII string xrefs.",
        "inputSchema": {
            "type": "object",
            "required": ["binary_path", "va"],
            "properties": {
                "binary_path": {"type": "string", "description": "Path to ELF64 .so or raw runtime memory dump."},
                "va": {"type": ["integer", "string"], "description": "Start virtual address (int or hex string)."},
                "length": {"type": "integer", "description": "Number of bytes to disassemble (default 160, max 2048)."},
                "arch": {"type": "string", "enum": ["arm64", "x86_64"], "description": "Override architecture for raw dumps."},
                "stop_at_ret": {"type": "boolean", "description": "Stop disassembling at the first 'ret' instruction."},
            },
        },
    },
    {
        "name": "scan_pattern",
        "description": "Scan a binary or memory dump for an IDA-style wildcard byte pattern (e.g. 'FD 7B ?? A9').",
        "inputSchema": {
            "type": "object",
            "required": ["binary_path", "pattern"],
            "properties": {
                "binary_path": {"type": "string", "description": "Path to binary or dump file."},
                "pattern": {"type": "string", "description": "Space-separated hex bytes with '?' or '??' wildcards."},
                "max_hits": {"type": "integer", "description": "Maximum matches to return (default 50)."},
                "base_va": {"type": ["integer", "string"], "description": "Optional base VA added to returned offsets."},
            },
        },
    },
    {
        "name": "diff_signatures",
        "description": "Extract patch-resilient wildcard signatures at known offsets in an old binary and locate them in a new binary.",
        "inputSchema": {
            "type": "object",
            "required": ["old_path", "new_path", "offsets"],
            "properties": {
                "old_path": {"type": "string", "description": "Path to older binary or runtime dump."},
                "new_path": {"type": "string", "description": "Path to newer binary or runtime dump."},
                "offsets": {
                    "type": "array",
                    "items": {"type": ["integer", "string"]},
                    "description": "List of offsets (ints or hex strings) from the older binary.",
                },
                "arch": {"type": "string", "enum": ["arm64", "x86_64"], "description": "Instruction set (default arm64)."},
                "sig_length": {"type": "integer", "description": "Signature byte length (default 24)."},
            },
        },
    },
]


def dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "apk_inspect":
        return apk_tools.inspect_apk(args["apk_path"])
    if name == "adb_list_devices":
        return adb_tools.list_devices(adb_path=args.get("adb_path"))
    if name == "adb_proc_maps":
        return adb_tools.read_proc_maps(
            serial=args.get("serial"),
            package=args.get("package"),
            pid=_parse_int(args["pid"]) if args.get("pid") is not None else None,
            filter_str=args.get("filter", ""),
            limit=int(args.get("limit", 120)),
        )
    if name == "adb_dump_region":
        return adb_tools.dump_memory_region(
            out_path=args["out_path"],
            start=_parse_int(args["start"]),
            size=_parse_int(args["size"]),
            serial=args.get("serial"),
            package=args.get("package"),
            pid=_parse_int(args["pid"]) if args.get("pid") is not None else None,
        )
    if name == "elf_info":
        return elf_tools.get_elf_info(args["elf_path"])
    if name == "elf_scan_vtables":
        return elf_tools.scan_vtables(
            elf_path=args["elf_path"],
            mem_path=args.get("mem_path"),
            id_slot=int(args.get("id_slot", 4)),
            exec_slot=int(args.get("exec_slot", 3)),
            min_id=int(args.get("min_id", 0)),
            max_id=int(args.get("max_id", 100000)),
            limit=int(args.get("limit", 200)),
        )
    if name == "search_strings":
        return xref_tools.search_strings(
            binary_path=args["binary_path"],
            query=args["query"],
            case_sensitive=bool(args.get("case_sensitive", False)),
            min_len=int(args.get("min_len", 4)),
            limit=int(args.get("limit", 100)),
        )
    if name == "find_xrefs":
        return xref_tools.find_xrefs(
            binary_path=args["binary_path"],
            target_va=_parse_int(args["target_va"]),
            arch=args.get("arch"),
            limit=int(args.get("limit", 100)),
        )
    if name == "disasm_bytes":
        return disasm_tools.disassemble_region(
            binary_path=args["binary_path"],
            va=_parse_int(args["va"]),
            length=int(args.get("length", 160)),
            arch=args.get("arch"),
            stop_at_ret=bool(args.get("stop_at_ret", False)),
        )
    if name == "scan_pattern":
        return pattern_tools.scan_file_pattern(
            binary_path=args["binary_path"],
            pattern=args["pattern"],
            max_hits=int(args.get("max_hits", 50)),
            base_va=_parse_int(args.get("base_va", 0)),
        )
    if name == "diff_signatures":
        offsets = [_parse_int(o) for o in args["offsets"]]
        return pattern_tools.diff_signatures(
            old_path=args["old_path"],
            new_path=args["new_path"],
            offsets=offsets,
            arch=args.get("arch", "arm64"),
            sig_length=int(args.get("sig_length", 24)),
        )
    raise ValueError(f"Unknown tool: {name}")


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "regame-mcp", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        try:
            payload = dispatch_tool(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    if msg_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
