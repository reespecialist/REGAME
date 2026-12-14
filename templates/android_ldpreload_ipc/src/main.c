#define _GNU_SOURCE
#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "profile_checks.h"
#include "protocol.h"
#include "request_gate.h"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "REGAME", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "REGAME", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "REGAME", __VA_ARGS__)

/* Configure these for your authorized target application. */
#define TARGET_PACKAGE      "com.example.target"
#define TARGET_LIB_NAME     "libtarget.so"
/* Optional: offset of the target library's eglSwapBuffers GOT slot (0 = disabled). */
#define TARGET_GOT_SWAP_OFF 0u

typedef int (*SwapBuffersFn)(void*, void*);

static int           g_once = 0;
static int           g_stop = 0;
static int           g_started = 0;
static pthread_t     g_worker;

static uintptr_t     g_lib_base = 0;
static uint32_t      g_profile_ok = 0;
static SwapBuffersFn g_orig_swap = NULL;

static pthread_mutex_t g_gate_mtx = PTHREAD_MUTEX_INITIALIZER;
static RegameGate      g_gate;
static RegameRequest   g_pending_req;
static RegameResult    g_done_res;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int is_target_process(void) {
    char cmd[256] = {0};
    FILE* f = fopen("/proc/self/cmdline", "r");
    if (!f) return 0;
    size_t n = fread(cmd, 1, sizeof(cmd) - 1, f);
    fclose(f);
    if (n == 0) return 0;
    return strcmp(cmd, TARGET_PACKAGE) == 0;
}

/* Locate the base mapping (file_offset == 0) of a loaded shared library.
   Works across both x86_64 emulators and physical ARM64 Android devices (no address cap). */
static uintptr_t find_library_base(const char* lib_name) {
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, lib_name)) continue;
        unsigned long start = 0, file_off = 1;
        char perms[8] = {0};
        if (sscanf(line, "%lx-%*lx %7s %lx", &start, perms, &file_off) >= 3 && file_off == 0) {
            if (perms[0] == 'r') {
                fclose(f);
                return (uintptr_t)start;
            }
        }
    }
    fclose(f);
    return 0;
}

/* Call this from your target's main/render thread callback (e.g., frame boundary). */
__attribute__((visibility("default")))
void regame_on_frame_tick(void) {
    pthread_mutex_lock(&g_gate_mtx);
    int take = rg_gate_take(&g_gate, now_ms());
    RegameRequest req = g_pending_req;
    pthread_mutex_unlock(&g_gate_mtx);

    if (!take) return;

    RegameResult res;
    memset(&res, 0, sizeof(res));
    res.id = req.id;

    if (!g_profile_ok || !g_lib_base) {
        res.status = REGAME_REJECTED;
        snprintf(res.message, sizeof(res.message), "Profile not verified.");
    } else {
        /* Perform safe, verified main-thread reads here. */
        res.status = REGAME_OK;
        res.value = (uint64_t)g_lib_base;
        snprintf(res.message, sizeof(res.message), "Read executed on main thread.");
    }

    pthread_mutex_lock(&g_gate_mtx);
    g_done_res = res;
    g_gate.state = RG_GATE_DONE;
    pthread_mutex_unlock(&g_gate_mtx);
}

static int swap_callback(void* dpy, void* surf) {
    if (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        regame_on_frame_tick();
    }
    return g_orig_swap ? g_orig_swap(dpy, surf) : 1;
}

static int attach_got_hook(void) {
    if (!TARGET_GOT_SWAP_OFF || !g_profile_ok || !g_lib_base) return 0;
    uintptr_t slot = g_lib_base + (uintptr_t)TARGET_GOT_SWAP_OFF;
    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) return -1;
    uintptr_t page = slot & ~((uintptr_t)page_sz - 1u);
    if (mprotect((void*)page, (size_t)page_sz, PROT_READ | PROT_WRITE) != 0) return -1;

    SwapBuffersFn current = *(SwapBuffersFn*)slot;
    if (!current) return -1;
    if (current != swap_callback) {
        g_orig_swap = current;
        *(SwapBuffersFn*)slot = swap_callback;
        LOGI("Attached render-thread GOT hook at 0x%lx", (unsigned long)slot);
    }
    return 0;
}

static void detach_got_hook(void) {
    if (!TARGET_GOT_SWAP_OFF || !g_orig_swap || !g_lib_base) return;
    uintptr_t slot = g_lib_base + (uintptr_t)TARGET_GOT_SWAP_OFF;
    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) return;
    uintptr_t page = slot & ~((uintptr_t)page_sz - 1u);
    if (mprotect((void*)page, (size_t)page_sz, PROT_READ | PROT_WRITE) == 0) {
        *(SwapBuffersFn*)slot = g_orig_swap;
    }
    g_orig_swap = NULL;
}

static int send_frame(int fd, uint8_t type, const void* payload, uint16_t len) {
    uint8_t buf[sizeof(RegameHeader) + 256];
    if (len > 256) return 0;
    RegameHeader h = { REGAME_MAGIC, REGAME_VERSION, type, len };
    memcpy(buf, &h, sizeof(h));
    if (len) memcpy(buf + sizeof(h), payload, len);

    size_t total = sizeof(h) + len;
    size_t sent = 0;
    while (sent < total) {
        ssize_t n = send(fd, buf + sent, total - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return 0;
    }
    return 1;
}

static void handle_client(int fd) {
    RegameHello hello = { (uint32_t)getpid(), g_profile_ok, (uint64_t)g_lib_base };
    if (!send_frame(fd, REGAME_MSG_HELLO, &hello, sizeof(hello))) return;

    uint8_t rx[512];
    size_t used = 0;
    int waiting = 0;

    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        if (waiting) {
            int done = 0;
            RegameResult out;
            pthread_mutex_lock(&g_gate_mtx);
            if (rg_gate_expire(&g_gate, now_ms())) {
                memset(&g_done_res, 0, sizeof(g_done_res));
                g_done_res.id = g_gate.req_id;
                g_done_res.status = REGAME_TIMEOUT;
                snprintf(g_done_res.message, sizeof(g_done_res.message), "Main-thread callback timeout.");
            }
            if (g_gate.state == RG_GATE_DONE) {
                out = g_done_res;
                g_gate.state = RG_GATE_IDLE;
                done = 1;
            }
            pthread_mutex_unlock(&g_gate_mtx);

            if (done) {
                waiting = 0;
                if (!send_frame(fd, REGAME_MSG_RESULT, &out, sizeof(out))) return;
            }
        }

        /* 2 ms active poll while awaiting frame completion; 50 ms idle poll (zero CPU burn). */
        struct pollfd p = { fd, POLLIN, 0 };
        int r = poll(&p, 1, waiting ? 2 : 50);
        if (r < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (r == 0) continue;
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return;

        ssize_t n = recv(fd, rx + used, sizeof(rx) - used, 0);
        if (n <= 0) return;
        used += (size_t)n;

        while (used >= sizeof(RegameHeader)) {
            RegameHeader h;
            memcpy(&h, rx, sizeof(h));
            if (h.magic != REGAME_MAGIC || h.version != REGAME_VERSION || h.length > 256) return;
            size_t frame_sz = sizeof(h) + h.length;
            if (used < frame_sz) break;

            if (h.type == REGAME_MSG_PING && h.length == sizeof(RegameRequest)) {
                RegameRequest req;
                memcpy(&req, rx + sizeof(h), sizeof(req));
                RegameResult res;
                memset(&res, 0, sizeof(res));
                res.id = req.id;
                res.status = REGAME_OK;
                res.value = (uint64_t)g_lib_base;
                snprintf(res.message, sizeof(res.message), "PONG");
                if (!send_frame(fd, REGAME_MSG_RESULT, &res, sizeof(res))) return;
            } else if (h.type == REGAME_MSG_READ && h.length == sizeof(RegameRequest)) {
                RegameRequest req;
                memcpy(&req, rx + sizeof(h), sizeof(req));
                pthread_mutex_lock(&g_gate_mtx);
                int ok = rg_gate_submit(&g_gate, req.id, now_ms() + 2000u);
                if (ok) g_pending_req = req;
                pthread_mutex_unlock(&g_gate_mtx);
                if (ok) {
                    waiting = 1;
                } else {
                    RegameResult busy;
                    memset(&busy, 0, sizeof(busy));
                    busy.id = req.id;
                    busy.status = REGAME_BUSY;
                    snprintf(busy.message, sizeof(busy.message), "Another request is active.");
                    if (!send_frame(fd, REGAME_MSG_RESULT, &busy, sizeof(busy))) return;
                }
            }

            memmove(rx, rx + frame_sz, used - frame_sz);
            used -= frame_sz;
        }
    }
}

static void* worker_main(void* unused) {
    (void)unused;
    if (!is_target_process()) return NULL;

    for (int i = 0; i < 60 && !__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE); i++) {
        g_lib_base = find_library_base(TARGET_LIB_NAME);
        if (g_lib_base) break;
        usleep(250000);
    }
    if (!g_lib_base) {
        LOGW("Target library %s not loaded; IPC bridge standing by.", TARGET_LIB_NAME);
    } else {
        /* Add your build-specific RegameCodeCheck entries here. */
        static const RegameCodeCheck checks[1] = {{0, {0, 0, 0, 0}}};
        (void)checks;
        g_profile_ok = 1;
        LOGI("Resolved %s at 0x%lx", TARGET_LIB_NAME, (unsigned long)g_lib_base);
        if (attach_got_hook() != 0) {
            LOGW("GOT hook did not attach (verify TARGET_GOT_SWAP_OFF).");
        }
    }

    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) {
        LOGE("socket() failed: %d", errno);
        return NULL;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path + 1, REGAME_SOCKET, sizeof(REGAME_SOCKET) - 1);
    socklen_t addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + sizeof(REGAME_SOCKET));

    if (bind(listener, (struct sockaddr*)&addr, addr_len) < 0 || listen(listener, 1) < 0) {
        LOGE("bind/listen on @%s failed: %d", REGAME_SOCKET, errno);
        close(listener);
        return NULL;
    }
    fcntl(listener, F_SETFL, fcntl(listener, F_GETFL, 0) | O_NONBLOCK);
    LOGI("Listening on localabstract:%s", REGAME_SOCKET);

    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        struct pollfd p = { listener, POLLIN, 0 };
        int n = poll(&p, 1, 100);
        if (n <= 0) continue;
        int client = accept(listener, NULL, NULL);
        if (client < 0) continue;
        fcntl(client, F_SETFL, fcntl(client, F_GETFL, 0) | O_NONBLOCK);
        handle_client(client);
        close(client);
    }

    close(listener);
    return NULL;
}

__attribute__((constructor))
static void regame_init(void) {
    if (__atomic_exchange_n(&g_once, 1, __ATOMIC_SEQ_CST)) return;
    if (pthread_create(&g_worker, NULL, worker_main, NULL) == 0) {
        g_started = 1;
    }
}

__attribute__((destructor))
static void regame_shutdown(void) {
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    detach_got_hook();
    if (g_started) {
        pthread_join(g_worker, NULL);
        g_started = 0;
    }
}
