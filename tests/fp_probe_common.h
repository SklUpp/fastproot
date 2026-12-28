/* Shared freestanding-probe boilerplate for tests/fuzz/probe.c,
 * tests/fuzz/args_probe.c and tests/syscall_bench.c.  Constants come
 * from include/fp_sys.h so an arm64 value mistyped in one probe fails
 * to match the pinned asserts in tests/unit/test_abi.c instead of
 * silently testing the wrong flag.
 *
 * sc6 here is a raw svc #0, NOT fp_sc6 from fp_sys.h: the fp_sc*
 * helpers dispatch through g_fp_gate (the loader's seccomp gate
 * trampoline), which guest probes neither link nor want -- a guest
 * svc #0 is exactly what the fuzzer exercises. */
#ifndef FP_PROBE_COMMON_H
#define FP_PROBE_COMMON_H

#include "../include/fp_sys.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define AT_FDCWD FP_AT_FDCWD
#define O_RDONLY 0
#define O_DIRECTORY FP_O_DIRECTORY
#define O_NOFOLLOW FP_O_NOFOLLOW
#define O_PATH FP_O_PATH

#define S_IFMT FP_S_IFMT
#define S_IFLNK FP_S_IFLNK
#define S_IFREG FP_S_IFREG

#define EINVAL FP_EINVAL
#define ENOTDIR FP_ENOTDIR

/* Raw svc #0 with six arguments. */
static inline long sc6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

/* Exit the whole process (exit_group). */
static inline void ex(long code) {
    sc6(FP_NR_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

#endif /* FP_PROBE_COMMON_H */
