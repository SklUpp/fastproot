/* Cross-file declarations shared by the preload shared library TUs:
 * preload.c and preload_shm.c.  Behavior-preserving split: only linkage
 * changed, no semantics. */
#ifndef FP_PRELOAD_INTERNAL_H
#define FP_PRELOAD_INTERNAL_H

#include "fp_config.h"

extern int *__errno_location(void) __attribute__((weak));
extern void *malloc(size_t) __attribute__((weak));
extern void __chk_fail(void) __attribute__((weak));

typedef long (*fp_dispatch_fn)(long a0, long a1, long a2, long a3, long a4, long a5, long nr);

static inline long fp_call(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    fp_dispatch_fn fn = (fp_dispatch_fn)(uintptr_t)(FP_GATE_ADDR + FP_GATE_DISPATCH_OFF);
    return fn(a0, a1, a2, a3, a4, a5, nr);
}

/* Tier-0 syscalls never need path/credential translation: enter the raw
 * gate stub directly (mov x8,x6; svc #0) and skip dispatch_syscall. */
static inline long raw_sc(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    fp_dispatch_fn raw = (fp_dispatch_fn)(uintptr_t)FP_GATE_ADDR;
    return raw(a0, a1, a2, a3, a4, a5, nr);
}

static inline int ret_int(long r) {
    if (r < 0 && r >= -4095L) {
        if (__errno_location) {
            int *ep = __errno_location();
            if (ep) *ep = (int)(-r);
        }
        return -1;
    }
    return (int)r;
}

static inline long ret_long(long r) {
    if (r < 0 && r >= -4095L) {
        if (__errno_location) {
            int *ep = __errno_location();
            if (ep) *ep = (int)(-r);
        }
        return -1;
    }
    return r;
}

static inline int set_err_int(int e) {
    if (__errno_location) {
        int *ep = __errno_location();
        if (ep) *ep = e;
    }
    return -1;
}

#endif /* FP_PRELOAD_INTERNAL_H */
