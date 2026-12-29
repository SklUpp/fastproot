/* ARM64 instruction-cache maintenance shared by the loader.  Freestanding:
 * no libc, no FP/NEON registers.  Step is capped at 32 bytes because
 * pre-4.6 kernels do not emulate CTR_EL0 across big.LITTLE cores; a
 * 64-byte report from one core could skip lines on a 32-byte core. */
#ifndef FP_ICACHE_H
#define FP_ICACHE_H

#include <stdint.h>

static inline uintptr_t fp_icache_ctr_line(unsigned shift) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uintptr_t line = 4ULL << ((ctr >> shift) & 0xfULL);
    if (!line || (line & (line - 1)) != 0 || line > 32)
        line = 32;
    return line;
}

/* CTR_EL0: IminLine is bits [3:0], DminLine is bits [19:16] (in words).
 * They differ on some cores; stepping IC IVAU by DminLine would skip
 * I-cache lines when IminLine < DminLine. */
static inline void fp_icache_flush(void *start, void *end) {
    uintptr_t dline = fp_icache_ctr_line(16);
    uintptr_t iline = fp_icache_ctr_line(0);
    uintptr_t s = (uintptr_t)start & ~(dline - 1) & ~(iline - 1);
    uintptr_t e = (uintptr_t)end;
    for (uintptr_t p = s; p < e; p += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (uintptr_t p = s; p < e; p += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

#endif /* FP_ICACHE_H */
