#ifndef REGAME_REQUEST_GATE_H
#define REGAME_REQUEST_GATE_H

#include <stdint.h>

/* Single-slot handoff between the IPC socket thread and the target's main/render thread.
   Caller must hold the enclosing mutex around every gate call. */
enum RegameGateState {
    RG_GATE_IDLE    = 0,
    RG_GATE_PENDING = 1,
    RG_GATE_RUNNING = 2,
    RG_GATE_DONE    = 3
};

typedef struct {
    int      state;
    uint32_t req_id;
    uint64_t deadline_ms;
} RegameGate;

static inline int rg_gate_submit(RegameGate* g, uint32_t req_id, uint64_t deadline_ms) {
    if (g->state != RG_GATE_IDLE) return 0;
    g->state = RG_GATE_PENDING;
    g->req_id = req_id;
    g->deadline_ms = deadline_ms;
    return 1;
}

static inline int rg_gate_take(RegameGate* g, uint64_t now_ms) {
    if (g->state != RG_GATE_PENDING) return 0;
    if (now_ms > g->deadline_ms) {
        g->state = RG_GATE_IDLE;
        return 0;
    }
    g->state = RG_GATE_RUNNING;
    return 1;
}

static inline int rg_gate_expire(RegameGate* g, uint64_t now_ms) {
    if (g->state == RG_GATE_PENDING && now_ms > g->deadline_ms) {
        g->state = RG_GATE_DONE;
        return 1;
    }
    return 0;
}

#endif /* REGAME_REQUEST_GATE_H */
