# Playbook 01 — Android Recon & Process Memory Maps

Before disassembling a single byte or writing native code, establish ground truth on **ABI**, **package version**, **memory layout**, and **environment differences** between emulators and physical ARM64 devices.

## 1. Confirm Device, Root & Package Metadata

```bash
regame adb-devices
adb -s <serial> shell "dumpsys package <package> | grep -E 'versionName|versionCode|codePath|primaryCpuAbi'"
```

Record four facts immediately:
1. `versionName` and `versionCode` — pin every offset table to this exact pair.
2. `primaryCpuAbi` — `arm64-v8a` vs `x86_64` vs `armeabi-v7a`. Never mix offsets across ABIs.
3. `codePath` — where the APK and extracted `lib/<abi>/` live.
4. Root method (`su 0` vs `su -c`) and SELinux mode (`getenforce`).

## 2. Inspect `/proc/<pid>/maps`

Use the MCP tool `adb_proc_maps` (or `regame adb-maps --package <pkg> --filter <lib.so>`):

```text
76386b41a000-76386cd41000 rwxp 00000000 08:12 262373 /data/app/.../lib/x86_64/libtarget.so
76386cd44000-76386ce15000 r--p 01926000 08:12 262373 /data/app/.../lib/x86_64/libtarget.so
76386ce18000-76386cec4000 rw-p 019f6000 08:12 262373 /data/app/.../lib/x86_64/libtarget.so
```

What to look for:
- **True library base:** The **first mapping with `file_offset == 00000000`** (`0x76386b41a000` above). Every static ELF virtual address (`va`) corresponds to `base + va` (assuming `p_vaddr` of the first `PT_LOAD` is `0`).
- **`rwxp` on the code segment:** A strong indicator that the binary unpacks or decrypts its `.text` segment at startup in RAM. Static file bytes on disk will not match runtime instructions.
- **Multiple mappings with the same filename:** Always check `file_offset` and permissions (`r-xp` / `rwxp` vs `r--p` vs `rw-p`).

## 3. Emulator vs Physical ARM64 Device Pitfalls

| Aspect | x86_64 Emulator + Native Bridge (ARM64 translation) | Physical Rooted ARM64 Phone |
| :--- | :--- | :--- |
| **Address Range** | Some native-bridge layers map translated ARM64 code into a low address range (e.g., `< 0x70000000`). | Standard Linux/Android 64-bit ASLR maps `.so` libraries high (e.g., `0x7000000000+`). **Never hardcode a `< 0x70000000` filter if targeting physical ARM64 devices.** |
| **SELinux** | Often `Permissive` on emulators. | Usually `Enforcing`. Any `.so` loaded into an app context needs appropriate SELinux labels (e.g., `u:object_r:system_lib_file:s0`) or an authorized Magisk/Zygisk overlay. |
| **Root Syntax** | `su 0 <cmd>` commonly works. | Magisk / KernelSU typically require `su -c '<cmd>'`. Always probe both. |
| **APK ABI** | Emulator may install `x86_64` or `arm64-v8a` depending on the APK bundle. | Physical phones run `arm64-v8a` natively (or `armeabi-v7a` on legacy 32-bit APKs). |

## 4. Checklist Before Moving to Phase 2

- [ ] Exact `versionName` + `versionCode` logged.
- [ ] Running process ABI confirmed from `/proc/<pid>/maps`.
- [ ] Base address (`file_offset == 0`) and RX segment size recorded.
- [ ] Checked whether `.text` is readable directly from APK or decrypted at runtime.
