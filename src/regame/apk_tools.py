"""Zero-dependency Android APK engine, ABI, and native library inspector."""

from __future__ import annotations

import zipfile
from pathlib import Path


def inspect_apk(apk_path: str | Path) -> dict:
    """Inspect an Android APK/APKS zip archive to detect its engine, ABIs, and .so libraries."""
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path}")

    abis: dict[str, list[dict]] = {}
    dex_files: list[str] = []
    has_il2cpp = False
    has_mono = False
    has_global_metadata = False
    has_unreal = False
    has_cocos = False
    has_godot = False
    has_flutter = False
    has_react_native = False
    has_manifest = False

    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            name = info.filename
            lower = name.lower()

            if name == "AndroidManifest.xml":
                has_manifest = True
            elif name.startswith("classes") and lower.endswith(".dex"):
                dex_files.append(name)
            elif lower.endswith("global-metadata.dat"):
                has_global_metadata = True

            if name.startswith("lib/") and lower.endswith(".so"):
                parts = name.split("/")
                if len(parts) >= 3:
                    abi = parts[1]
                    so_name = parts[-1]
                    so_lower = so_name.lower()
                    abis.setdefault(abi, []).append({
                        "name": so_name,
                        "size": info.file_size,
                        "compressed_size": info.compress_size,
                    })
                    if so_lower == "libil2cpp.so":
                        has_il2cpp = True
                    elif "libmono" in so_lower:
                        has_mono = True
                    elif so_lower in ("libue4.so", "libunreal.so"):
                        has_unreal = True
                    elif "cocos" in so_lower:
                        has_cocos = True
                    elif "godot" in so_lower:
                        has_godot = True
                    elif so_lower == "libapp.so":
                        has_flutter = True
                    elif so_lower in ("libhermes.so", "libreactnativejni.so"):
                        has_react_native = True

    engines: list[str] = []
    if has_il2cpp:
        engines.append("Unity (IL2CPP)")
    elif has_mono:
        engines.append("Unity (Mono)")
    if has_unreal:
        engines.append("Unreal Engine")
    if has_cocos:
        engines.append("Cocos2d")
    if has_godot:
        engines.append("Godot")
    if has_flutter:
        engines.append("Flutter")
    if has_react_native:
        engines.append("React Native")

    if not engines:
        engines.append("Native C/C++" if abis else "Java/Kotlin (DEX only)")

    for abi in abis:
        abis[abi].sort(key=lambda item: -item["size"])

    return {
        "path": str(path),
        "file_size": path.stat().st_size,
        "has_manifest": has_manifest,
        "detected_engines": engines,
        "has_global_metadata": has_global_metadata,
        "dex_count": len(dex_files),
        "abis": sorted(abis.keys()),
        "native_libs": abis,
    }
