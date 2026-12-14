"""Portable ADB helpers for Android process maps and memory region acquisition."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import time

_MAPS_LINE_RE = re.compile(
    r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([rwxps-]{4})\s+([0-9a-fA-F]+)\s+\S+\s+\d+\s*(.*)$"
)


def _no_window_kwargs() -> dict:
    if os.name == "nt":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        return {"startupinfo": si, "creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def find_adb(explicit: str | None = None) -> str:
    """Locate adb executable via explicit path, REGAME_ADB, PATH, or common SDK/emulator locations."""
    for candidate in (explicit, os.environ.get("REGAME_ADB")):
        if candidate and pathlib.Path(candidate).is_file():
            return str(pathlib.Path(candidate))

    found = shutil.which("adb")
    if found:
        return found

    home = pathlib.Path.home()
    candidates = [
        home / "AppData/Local/Android/Sdk/platform-tools/adb.exe",
        home / "Android/Sdk/platform-tools/adb",
        home / "Library/Android/sdk/platform-tools/adb",
    ]
    if os.name == "nt":
        for drive in ("C", "D", "E"):
            candidates.extend([
                pathlib.Path(f"{drive}:/LDPlayer/LDPlayer9/adb.exe"),
                pathlib.Path(f"{drive}:/Program Files/LDPlayer/LDPlayer9/adb.exe"),
                pathlib.Path(f"{drive}:/adb/adb.exe"),
            ])

    for p in candidates:
        if p.is_file():
            return str(p)

    raise RuntimeError("adb not found. Add adb to PATH or set the REGAME_ADB environment variable.")


def run_adb(adb: str, args: list[str], timeout: float = 15.0, check: bool = True) -> str:
    proc = subprocess.run(
        [adb, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        **_no_window_kwargs(),
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    if check and proc.returncode != 0:
        raise RuntimeError(f"ADB command failed ({' '.join(args)}): {out.strip()}")
    return out


def detect_su_prefix(adb: str, serial: str) -> str:
    for prefix in ("su 0", "su -c"):
        if prefix == "su 0":
            res = run_adb(adb, ["-s", serial, "shell", "su 0 id"], timeout=5.0, check=False)
        else:
            res = run_adb(adb, ["-s", serial, "shell", "su -c 'id'"], timeout=5.0, check=False)
        if "uid=0" in res:
            return prefix
    raise RuntimeError("Root access is unavailable on this Android device (checked 'su 0' and 'su -c').")


def run_root(adb: str, serial: str, su_prefix: str, cmd: str, timeout: float = 20.0, check: bool = True) -> str:
    if su_prefix == "su 0":
        return run_adb(adb, ["-s", serial, "shell", f"su 0 {cmd}"], timeout=timeout, check=check)
    safe = cmd.replace("'", "'\"'\"'")
    return run_adb(adb, ["-s", serial, "shell", f"su -c '{safe}'"], timeout=timeout, check=check)


def list_devices(adb_path: str | None = None) -> dict:
    adb = find_adb(adb_path)
    out = run_adb(adb, ["devices"], timeout=8.0, check=False)
    devices: list[dict] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        abi = ""
        if state == "device":
            abi = run_adb(adb, ["-s", serial, "shell", "getprop ro.product.cpu.abi"], timeout=5.0, check=False).strip()
        devices.append({"serial": serial, "state": state, "abi": abi})
    return {"adb": adb, "devices": devices}


def _resolve_serial(adb: str, serial: str | None) -> str:
    if serial:
        return serial
    info = list_devices(adb)
    online = [d["serial"] for d in info["devices"] if d["state"] == "device"]
    if not online:
        raise RuntimeError("No online Android device found via ADB.")
    return online[0]


def _resolve_pid(adb: str, serial: str, package: str | None, pid: int | None) -> int:
    if pid is not None and pid > 0:
        return int(pid)
    if not package:
        raise ValueError("Provide either 'package' or 'pid'.")
    out = run_adb(adb, ["-s", serial, "shell", f"pidof {package} || true"], timeout=6.0, check=False).strip()
    if not out:
        raise RuntimeError(f"Process for package '{package}' is not running on {serial}.")
    return int(out.split()[0])


def read_proc_maps(
    serial: str | None = None,
    package: str | None = None,
    pid: int | None = None,
    filter_str: str = "",
    limit: int = 120,
    adb_path: str | None = None,
) -> dict:
    """Read and parse /proc/<pid>/maps from an Android device."""
    adb = find_adb(adb_path)
    dev = _resolve_serial(adb, serial)
    target_pid = _resolve_pid(adb, dev, package, pid)
    su_prefix = detect_su_prefix(adb, dev)

    raw = run_root(adb, dev, su_prefix, f"cat /proc/{target_pid}/maps", timeout=15.0)
    entries: list[dict] = []
    needle = filter_str.lower()
    for line in raw.splitlines():
        m = _MAPS_LINE_RE.match(line.strip())
        if not m:
            continue
        start = int(m.group(1), 16)
        end = int(m.group(2), 16)
        perms = m.group(3)
        file_off = int(m.group(4), 16)
        path = m.group(5).strip()
        if needle and needle not in path.lower() and needle not in perms.lower():
            continue
        entries.append({
            "start": hex(start),
            "end": hex(end),
            "size": hex(end - start),
            "perms": perms,
            "offset": hex(file_off),
            "path": path,
        })

    return {
        "serial": dev,
        "pid": target_pid,
        "filter": filter_str,
        "total_matched": len(entries),
        "truncated": len(entries) > limit,
        "entries": entries[:limit],
    }


def dump_memory_region(
    out_path: str | pathlib.Path,
    start: int,
    size: int,
    serial: str | None = None,
    package: str | None = None,
    pid: int | None = None,
    adb_path: str | None = None,
) -> dict:
    """Dump [start, start+size) from /proc/<pid>/mem to a local file via root dd + adb pull."""
    if start < 0 or size <= 0:
        raise ValueError("start must be >= 0 and size must be > 0.")
    if size > 128 * 1024 * 1024:
        raise ValueError("Refusing to dump more than 128 MiB in a single call.")

    adb = find_adb(adb_path)
    dev = _resolve_serial(adb, serial)
    target_pid = _resolve_pid(adb, dev, package, pid)
    su_prefix = detect_su_prefix(adb, dev)

    page = 4096
    aligned_start = (start // page) * page
    lead = start - aligned_start
    total_aligned = ((lead + size + page - 1) // page) * page
    skip_pages = aligned_start // page
    count_pages = total_aligned // page

    remote = f"/data/local/tmp/regame_dump_{int(time.time() * 1000)}.bin"
    dest = pathlib.Path(out_path).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)

    try:
        run_root(
            adb,
            dev,
            su_prefix,
            f"dd if=/proc/{target_pid}/mem bs={page} skip={skip_pages} count={count_pages} of={remote} 2>&1",
            timeout=60.0,
        )
        run_root(adb, dev, su_prefix, f"chmod 644 {remote}", timeout=8.0)
        run_adb(adb, ["-s", dev, "pull", remote, str(dest)], timeout=60.0)
    finally:
        run_root(adb, dev, su_prefix, f"rm -f {remote}", timeout=8.0, check=False)

    raw = dest.read_bytes()
    if lead or len(raw) != size:
        trimmed = raw[lead : lead + size]
        dest.write_bytes(trimmed)
        actual = len(trimmed)
    else:
        actual = len(raw)

    return {
        "serial": dev,
        "pid": target_pid,
        "start": hex(start),
        "requested_size": size,
        "bytes_written": actual,
        "out_path": str(dest),
    }
