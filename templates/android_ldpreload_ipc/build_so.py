"""Build the Android LD_PRELOAD + AF_UNIX IPC bridge template using Android NDK + CMake."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def find_cmake() -> str:
    found = shutil.which("cmake")
    if found:
        return found
    vswhere = (
        Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)"))
        / "Microsoft Visual Studio/Installer/vswhere.exe"
    )
    if vswhere.is_file():
        base = subprocess.check_output(
            [str(vswhere), "-latest", "-products", "*", "-property", "installationPath"],
            text=True,
        ).strip()
        candidate = Path(base) / "Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe"
        if candidate.is_file():
            return str(candidate)
    raise SystemExit("CMake not found. Install CMake and add it to PATH.")


def find_ndk(explicit: str | None = None) -> Path:
    candidates = [explicit, os.environ.get("ANDROID_NDK_HOME"), os.environ.get("ANDROID_NDK_ROOT")]
    candidates += [str(p) for p in sorted((Path.home() / "android-ndk").glob("android-ndk-*"), reverse=True)]
    candidates += [str(p) for p in sorted((Path.home() / "AppData/Local/Android/Sdk/ndk").glob("*"), reverse=True)]
    candidates += [str(p) for p in sorted((Path.home() / "Android/Sdk/ndk").glob("*"), reverse=True)]
    for val in candidates:
        if val and (Path(val) / "build/cmake/android.toolchain.cmake").is_file():
            return Path(val).resolve()
    raise SystemExit("Android NDK not found. Pass --ndk or set ANDROID_NDK_HOME.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ndk", default=None, help="Path to Android NDK root")
    p.add_argument("--abi", default="arm64-v8a", choices=["arm64-v8a", "x86_64"], help="Target Android ABI")
    p.add_argument("--api", default="android-24", help="Target Android API level")
    p.add_argument("--build-dir", type=Path, default=ROOT / "build")
    args = p.parse_args()

    ndk = find_ndk(args.ndk)
    cmake = find_cmake()
    ninja = shutil.which("ninja") or str(Path(cmake).parents[2] / "Ninja/ninja.exe")
    if not Path(ninja).is_file():
        raise SystemExit("Ninja not found. Install Ninja and add it to PATH.")

    subprocess.run(
        [
            cmake,
            "-S", str(ROOT),
            "-B", str(args.build_dir),
            "-G", "Ninja",
            f"-DCMAKE_MAKE_PROGRAM={ninja}",
            f"-DCMAKE_TOOLCHAIN_FILE={ndk}/build/cmake/android.toolchain.cmake",
            f"-DANDROID_ABI={args.abi}",
            f"-DANDROID_PLATFORM={args.api}",
            "-DCMAKE_BUILD_TYPE=Release",
        ],
        check=True,
    )
    subprocess.run([cmake, "--build", str(args.build_dir)], check=True)
    print(f"Built: {args.build_dir / 'libregame_bridge.so'}")


if __name__ == "__main__":
    main()
