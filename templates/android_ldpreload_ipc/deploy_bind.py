"""Generic rooted Android mount --bind staging and teardown helper for authorized testing."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from regame import adb_tools


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def mount_bind_library(
    local_so: Path,
    target_path: str,
    package: str | None = None,
    serial: str | None = None,
    selinux_context: str = "u:object_r:system_lib_file:s0",
) -> None:
    if not local_so.is_file():
        raise FileNotFoundError(f"Local library not found: {local_so}")

    adb = adb_tools.find_adb()
    devs = adb_tools.list_devices(adb)["devices"]
    online = [d["serial"] for d in devs if d["state"] == "device"]
    if not online:
        raise RuntimeError("No online Android device found.")
    dev = serial or online[0]
    su = adb_tools.detect_su_prefix(adb, dev)

    digest = sha256_file(local_so)
    stage_dir = f"/data/local/tmp/regame-{digest[:10]}"
    staged_so = f"{stage_dir}/{local_so.name}"

    if package:
        adb_tools.run_adb(adb, ["-s", dev, "shell", f"am force-stop {package}"], check=False)

    adb_tools.run_adb(adb, ["-s", dev, "shell", f"mkdir -p {stage_dir}"])
    adb_tools.run_adb(adb, ["-s", dev, "push", str(local_so), staged_so], timeout=30.0)
    adb_tools.run_root(adb, dev, su, f"chmod 755 {staged_so}")
    if selinux_context:
        adb_tools.run_root(adb, dev, su, f"chcon {selinux_context} {staged_so} 2>/dev/null || true", check=False)

    got_stage = adb_tools.run_adb(adb, ["-s", dev, "shell", f"sha256sum {staged_so}"]).strip()
    if not got_stage.startswith(digest):
        raise RuntimeError("SHA-256 verification failed after pushing staged library.")

    adb_tools.run_root(adb, dev, su, f"umount -l {target_path} 2>/dev/null || true", check=False)
    adb_tools.run_root(adb, dev, su, f"mount --bind {staged_so} {target_path}")

    got_mount = adb_tools.run_root(adb, dev, su, f"sha256sum {target_path}").strip()
    if not got_mount.startswith(digest):
        adb_tools.run_root(adb, dev, su, f"umount -l {target_path} 2>/dev/null || true", check=False)
        raise RuntimeError("Bind mount verification failed; unmounted cleanly.")

    print(f"Mounted {staged_so} -> {target_path} (sha256={digest[:12]}...)")


def unmount_library(target_path: str, package: str | None = None, serial: str | None = None) -> None:
    adb = adb_tools.find_adb()
    devs = adb_tools.list_devices(adb)["devices"]
    online = [d["serial"] for d in devs if d["state"] == "device"]
    if not online:
        raise RuntimeError("No online Android device found.")
    dev = serial or online[0]
    su = adb_tools.detect_su_prefix(adb, dev)

    if package:
        adb_tools.run_adb(adb, ["-s", dev, "shell", f"am force-stop {package}"], check=False)
    adb_tools.run_root(adb, dev, su, f"umount -l {target_path}", check=False)
    print(f"Unmounted {target_path}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--target", required=True, help="Target library path on Android device")
    p.add_argument("--local", type=Path, help="Local compiled .so file to bind-mount")
    p.add_argument("--package", default=None, help="Optional package name to force-stop before mounting")
    p.add_argument("--serial", default=None, help="ADB device serial")
    p.add_argument("--unmount", action="store_true", help="Unmount target library instead of mounting")
    args = p.parse_args()

    if args.unmount:
        unmount_library(args.target, package=args.package, serial=args.serial)
        return
    if not args.local:
        p.error("--local is required unless --unmount is passed.")
    mount_bind_library(args.local, args.target, package=args.package, serial=args.serial)


if __name__ == "__main__":
    main()
