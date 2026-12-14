# Playbook 04 — `LD_PRELOAD` Loading, Render-Thread Safety & `AF_UNIX` IPC

Once you understand the target's native structures, the cleanest way to build an external telemetry viewer, QA automation controller, or inspector is an **in-process thin bridge + out-of-process host GUI/CLI**.

## 1. Entry Points: `LD_PRELOAD` & `__attribute__((constructor))`

On Android (debuggable apps via `wrap.sh`, rooted test environments, or authorized instrumentation):
- Export an initialization entry marked `__attribute__((constructor))` so the library starts cleanly as soon as the dynamic linker loads it.
- Guard initialization with an atomic one-shot flag (`__atomic_exchange_n(&g_once, 1, __ATOMIC_SEQ_CST)`).
- **Never block the constructor.** Spawn a lightweight background worker thread (`pthread_create`) immediately and return `0` so app startup never deadlocks.
- Verify `/proc/self/cmdline` matches the intended target package before touching any library symbols (shared preload environments may load your `.so` into helper processes).

```c
static int is_target_process(const char* pkg) {
    char cmd[256] = {0};
    FILE* f = fopen("/proc/self/cmdline", "r");
    if (!f) return 0;
    size_t n = fread(cmd, 1, sizeof(cmd) - 1, f);
    fclose(f);
    if (n == 0) return 0;
    return strcmp(cmd, pkg) == 0;
}
```

## 1B. Root `mount --bind` Library Staging & Clean Teardown

When testing on a rooted emulator or lab Android device where `LD_PRELOAD` / `wrap.sh` is unavailable, a common non-destructive way to overlay a system or native-bridge library is an ephemeral **bind mount** (changes vanish automatically on reboot or `umount`):

1. **Force-stop the target app first** (`am force-stop <package>`) so no active process holds the old mapping.
2. **Stage into `/data/local/tmp/`** under a content-addressed directory (e.g., `/data/local/tmp/regame-<sha256[:10]>/`), `chmod 755`, and verify `sha256sum` matches the local `.so`.
3. **SELinux context (physical ARM64 devices):** On `Enforcing` devices, label the staged `.so` before mounting so app processes can `dlopen` it:
   ```sh
   chcon u:object_r:system_lib_file:s0 /data/local/tmp/regame-<hash>/libregame_bridge.so
   ```
4. **Mount & verify:**
   ```sh
   umount -l /target/path/libexample.so 2>/dev/null || true
   mount --bind /data/local/tmp/regame-<hash>/libregame_bridge.so /target/path/libexample.so
   sha256sum /target/path/libexample.so
   ```
5. **Teardown:** Always provide an unmount path (`umount -l /target/path/libexample.so`) and clean up the staging folder. See `templates/android_ldpreload_ipc/deploy_bind.py` for a reusable implementation.

## 2. The Golden Rule: Never Touch Engine Memory Off the Main/Render Thread

Most mobile game engines are **single-threaded for gameplay logic and scene graphs**. Reading or mutating live vectors from an IPC socket thread causes race conditions, torn pointers, and random SIGSEGVs.

Use the **Single-Slot Request Gate** pattern (`templates/android_ldpreload_ipc/include/request_gate.h`):

1. **IPC Thread** receives a binary request from the host over `AF_UNIX`, submits it into `g_gate` (`GATE_IDLE -> GATE_PENDING`), and sends an immediate `ACK`.
2. **Render / Main Thread Callback** (e.g., frame boundary hook such as `eglSwapBuffers` or engine tick hook) checks `hdb_gate_take()` once per frame:
   - Executes the read/action synchronously on the engine's own thread.
   - Copies the bounded result into `g_outcome` and transitions `GATE_RUNNING -> GATE_DONE`.
3. **IPC Thread** polls `g_gate`, serializes the binary response, resets `GATE_IDLE`, and sends it to the host.
4. **Timeout & Cancel:** Every pending request carries a monotonic deadline (`clock_gettime(CLOCK_MONOTONIC)`). If the render thread stops ticking (loading screen, backgrounded app), the gate expires cleanly instead of hanging forever.

### 2B. Connecting via a GOT Frame-Callback Hook (`mprotect` + `eglSwapBuffers`)

To invoke `regame_on_frame_tick()` safely on the engine's render thread without fragile inline code patching:
1. Locate the target library's GOT slot for `eglSwapBuffers` (via `elf_info` / disassembly of the PLT stub).
2. Wait until **both** the library base is resolved **and** `regame_profile_matches(...)` succeeds.
3. Unprotect the single memory page containing `lib_base + TARGET_GOT_SWAP_OFF` with `mprotect(..., PROT_READ | PROT_WRITE)`, save the original function pointer (`g_orig_swap`), and write `swap_callback`.
4. Inside `swap_callback(dpy, surf)`, execute `regame_on_frame_tick()` and immediately tail-call `g_orig_swap(dpy, surf)`.
5. In `__attribute__((destructor))`, restore `*(SwapFn*)slot = g_orig_swap` cleanly before exiting.

See `attach_got_hook()` / `detach_got_hook()` in `templates/android_ldpreload_ipc/src/main.c`.

## 3. Low-Latency `AF_UNIX` Abstract Socket + `adb forward`

Avoid plain TCP listeners on Android (they expose ports on the network interface and trip firewall/SELinux rules). Use a Linux **abstract namespace UNIX socket**:

- Guest binds `AF_UNIX` with `sun_path[0] = '\0'` followed by a short ASCII name (e.g., `regame_ipc`).
- Host forwards a random ephemeral localhost port via ADB:
  ```bash
  adb -s <serial> forward tcp:<free_port> localabstract:regame_ipc
  ```
- **Latency killers to eliminate:**
  1. Set `TCP_NODELAY = 1` on the host Python socket (`setsockopt(IPPROTO_TCP, TCP_NODELAY, 1)`). Without it, Windows/ADB loopback can stall small binary frames by 40–200 ms due to Nagle + Delayed ACK.
  2. In the guest `poll()` loop, use a short timeout while a request is in flight (`pending ? 2 : 50` ms) — zero idle CPU burn, sub-2 ms response wakeup.
  3. Avoid unnecessary `sleep()` delays on the host after synchronous commands; because the command finished inside the render callback before sending `RESULT`, memory state is already up to date.

## 4. Keep Your Protocol Binary, Versioned & Idempotent

- Prefix every frame with a fixed header: `{ uint32_t magic; uint8_t version; uint8_t type; uint16_t length; }`.
- Reject mismatched magic/version/length immediately.
- Include a monotonically increasing `request_id` and `session_id` per connection so duplicate retries never execute an action twice.
- Never log raw user credentials, tokens, or private account data to `logcat` or host UI logs.
