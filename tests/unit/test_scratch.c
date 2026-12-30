/* Logic-level tests for src/scratch.c (#included for statics; host
 * mmap/mprotect/munmap so the real guard-page layout is exercised). */
#include "unit.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "../../src/scratch.c"

static FpScratch *bound_scratch;

FpScratch *fp_overlay_bound_scratch(void) { return bound_scratch; }
void fp_overlay_bind_scratch(FpScratch *s) { bound_scratch = s; }

static int scratch_mmap_calls;
static int scratch_mmap_fail_n;
static long scratch_mmap_fail_ret = -FP_ENOMEM;
static long scratch_getrlimit_ret = -FP_ENOSYS;
static unsigned long scratch_as_cur;

static long scratch_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                         long nr)
{
    switch (nr) {
    case FP_NR_mmap: {
        scratch_mmap_calls++;
        if (scratch_mmap_fail_n > 0) {
            scratch_mmap_fail_n--;
            return scratch_mmap_fail_ret;
        }
        void *p = mmap((void *)a0, (size_t)a1, (int)a2, (int)a3, (int)a4,
                       (off_t)a5);
        return p == MAP_FAILED ? -errno : (long)p;
    }
    case FP_NR_mprotect:
        return mprotect((void *)a0, (size_t)a1, (int)a2) == 0 ? 0 : -errno;
    case FP_NR_munmap:
        return munmap((void *)a0, (size_t)a1) == 0 ? 0 : -errno;
    case FP_NR_getpid:
        return 4242;
    case FP_NR_getrlimit:
        if (scratch_getrlimit_ret != 0)
            return scratch_getrlimit_ret;
        if (a0 != 9 || !a1)
            return -FP_EINVAL;
        ((unsigned long *)a1)[0] = scratch_as_cur;
        ((unsigned long *)a1)[1] = scratch_as_cur;
        return 0;
    default:
        return -FP_ENOSYS;
    }
}

fp_gate_t g_fp_gate = scratch_gate;
uint64_t g_page_size = 4096;

static void scratch_drop_pool(void)
{
    if (g_scratch_lo && g_scratch_hi > g_scratch_lo)
        munmap((void *)g_scratch_lo, (size_t)(g_scratch_hi - g_scratch_lo));
    g_scratch_lo = g_scratch_hi = 0;
    g_scratch_pool = NULL;
    g_scratch_guarded = 0;
    g_scratch_slotbytes = 0;
    g_scratch_stride = sizeof(FpScratch);
    g_scratch_max_slots = FP_SCRATCH_SLOTS;
    memset(g_scratch_state, 0, sizeof(g_scratch_state));
    bound_scratch = NULL;
    scratch_getrlimit_ret = -FP_ENOSYS;
    scratch_as_cur = 0;
}

int main(void)
{
    CASE("init-acquire");
    EXPECT(fp_scratch_acquire() == NULL);
    EXPECT(fp_scratch_from_sp() == NULL);
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_lo != 0);
    EXPECT(g_scratch_hi > g_scratch_lo);
    EXPECT((g_scratch_lo & 4095U) == 0);
    ENDCASE();

    CASE("acquire-binds-distinct-slots");
    FpScratch *s1 = fp_scratch_acquire();
    EXPECT(s1 != NULL);
    EXPECT(fp_overlay_bound_scratch() == s1);
    if (s1)
        s1->scratch[0] = 'A';
    FpScratch *s2 = fp_scratch_acquire();
    EXPECT(s2 != NULL);
    EXPECT(s2 != s1);
    EXPECT(fp_overlay_bound_scratch() == s2);
    ENDCASE();

    CASE("release-reuses-slot");
    fp_scratch_release(s2);
    EXPECT(fp_overlay_bound_scratch() == NULL);
    FpScratch *s3 = fp_scratch_acquire();
    EXPECT(s3 == s2);
    fp_scratch_release(s3);
    fp_scratch_release(s1);
    FpScratch *s4 = fp_scratch_acquire();
    EXPECT(s4 == s1);
    ENDCASE();

    CASE("nested-acquire-restores-binding");
    FpScratch *prev = (FpScratch *)1;
    FpScratch *nested = fp_scratch_acquire_save(&prev);
    EXPECT(prev == s4);
    EXPECT(nested != NULL);
    EXPECT(nested != s4);
    EXPECT(fp_overlay_bound_scratch() == nested);
    fp_scratch_release_restore(nested, prev);
    EXPECT(fp_overlay_bound_scratch() == prev);
    fp_scratch_release(s4);
    EXPECT(fp_overlay_bound_scratch() == NULL);
    ENDCASE();

    CASE("pool-exhaustion");
    FpScratch *held[FP_SCRATCH_SLOTS];
    int got = 0;
    for (int i = 0; i < FP_SCRATCH_SLOTS; i++) {
        held[i] = fp_scratch_acquire();
        if (!held[i])
            break;
        got++;
    }
    EXPECT(got == FP_SCRATCH_SLOTS);
    EXPECT(fp_scratch_acquire() == NULL);
    if (got > 0) {
        FpScratch *last = held[got - 1];
        fp_scratch_release(last);
        FpScratch *again = fp_scratch_acquire();
        EXPECT(again == last);
        fp_scratch_release(again);
        for (int i = 0; i < got - 1; i++)
            fp_scratch_release(held[i]);
    }
    EXPECT(fp_overlay_bound_scratch() == NULL);
    ENDCASE();

    CASE("vfork-child-token");
    g_vfork_active = 0;
    EXPECT(fp_in_vfork_child() == 0);
    g_vfork_active = 1;
    g_proc_pid = 4242;
    EXPECT(fp_in_vfork_child() == 0);
    g_proc_pid = 1;
    EXPECT(fp_in_vfork_child() == 1);
    g_vfork_active = 0;
    ENDCASE();

    CASE("tid-lock");
    uint64_t word = 0;
    EXPECT(tid_lock_acquire(&word, 7) == 1);
    EXPECT(tid_lock_acquire(&word, 8) == 0);
    tid_lock_release(&word);
    EXPECT((word & 1U) == 0);
    EXPECT(tid_lock_acquire(&word, 9) == 1);
    tid_lock_release(&word);
    EXPECT((word & 1U) == 0);
    ENDCASE();

    CASE("unbusy-null");
    fp_scratch_unbusy(NULL);
    ENDCASE();

    CASE("degrade-1024-enomem-to-256");
    scratch_drop_pool();
    scratch_mmap_fail_n = 1;
    scratch_mmap_fail_ret = -FP_ENOMEM;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == 256);
    EXPECT(scratch_mmap_calls == 2);
    EXPECT(g_scratch_lo != 0 && (g_scratch_lo & 4095U) == 0);
    EXPECT(g_scratch_hi - g_scratch_lo == 256U * g_scratch_stride);
    {
        FpScratch *held[256];
        int got = 0;
        for (int i = 0; i < 256; i++) {
            held[i] = fp_scratch_acquire();
            if (!held[i])
                break;
            got++;
        }
        EXPECT(got == 256);
        EXPECT(fp_scratch_acquire() == NULL);
        fp_scratch_reset_all();
        FpScratch *again = fp_scratch_acquire();
        EXPECT(again != NULL);
        fp_scratch_release(again);
        for (int i = 0; i < got; i++)
            fp_scratch_release(held[i]);
    }
    ENDCASE();

    CASE("degrade-256-enomem-to-64");
    scratch_drop_pool();
    scratch_mmap_fail_n = 2;
    scratch_mmap_fail_ret = -FP_ENOMEM;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == 64);
    EXPECT(scratch_mmap_calls == 3);
    EXPECT(g_scratch_hi - g_scratch_lo == 64U * g_scratch_stride);
    {
        FpScratch *held[64];
        int got = 0;
        for (int i = 0; i < 64; i++) {
            held[i] = fp_scratch_acquire();
            if (!held[i])
                break;
            got++;
        }
        EXPECT(got == 64);
        EXPECT(fp_scratch_acquire() == NULL);
        for (int i = 0; i < got; i++)
            fp_scratch_release(held[i]);
    }
    ENDCASE();

    CASE("degrade-non-enomem-fails-fast");
    scratch_drop_pool();
    scratch_mmap_fail_n = 10;
    scratch_mmap_fail_ret = -FP_EACCES;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == -FP_EACCES);
    EXPECT(scratch_mmap_calls == 1);
    EXPECT(g_scratch_pool == NULL);
    EXPECT(g_scratch_max_slots == FP_SCRATCH_SLOTS);
    ENDCASE();

    CASE("degrade-all-enomem-fails");
    scratch_drop_pool();
    scratch_mmap_fail_n = 3;
    scratch_mmap_fail_ret = -FP_ENOMEM;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == -FP_ENOMEM);
    EXPECT(scratch_mmap_calls == 3);
    EXPECT(g_scratch_pool == NULL);
    scratch_mmap_fail_n = 0;
    ENDCASE();

    CASE("rlimit-as-bounded-selects-64");
    scratch_drop_pool();
    scratch_getrlimit_ret = 0;
    scratch_as_cur = 128UL * 1024UL * 1024UL;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == 64);
    EXPECT(scratch_mmap_calls == 1);
    EXPECT(g_scratch_lo != 0 && (g_scratch_lo & 4095U) == 0);
    EXPECT(g_scratch_hi - g_scratch_lo == 64U * g_scratch_stride);
    scratch_drop_pool();
    ENDCASE();

    CASE("rlimit-as-bounded-degrade-to-16");
    scratch_drop_pool();
    scratch_getrlimit_ret = 0;
    scratch_as_cur = 128UL * 1024UL * 1024UL;
    scratch_mmap_fail_n = 1;
    scratch_mmap_fail_ret = -FP_ENOMEM;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == 16);
    EXPECT(scratch_mmap_calls == 2);
    EXPECT(g_scratch_hi - g_scratch_lo == 16U * g_scratch_stride);
    scratch_mmap_fail_n = 0;
    scratch_drop_pool();
    ENDCASE();

    CASE("rlimit-as-tiny-selects-16");
    scratch_drop_pool();
    scratch_getrlimit_ret = 0;
    scratch_as_cur = 16UL * 1024UL * 1024UL;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == 16);
    EXPECT(scratch_mmap_calls == 1);
    EXPECT(g_scratch_hi - g_scratch_lo == 16U * g_scratch_stride);
    scratch_drop_pool();
    ENDCASE();

    CASE("rlimit-as-forced-min-slots");
    scratch_drop_pool();
    scratch_getrlimit_ret = 0;
    /* budget = 2MiB; budget/stride ~= 10 < 16: filter selects nothing. */
    scratch_as_cur = 8UL * 1024UL * 1024UL;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == 16);
    EXPECT(scratch_mmap_calls == 1);
    EXPECT(g_scratch_hi - g_scratch_lo == 16U * g_scratch_stride);
    scratch_drop_pool();
    ENDCASE();

    CASE("rlimit-as-infinite-keeps-legacy");
    scratch_drop_pool();
    scratch_getrlimit_ret = 0;
    scratch_as_cur = ~0UL;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == FP_SCRATCH_SLOTS);
    EXPECT(scratch_mmap_calls == 1);
    scratch_drop_pool();
    ENDCASE();

    CASE("rlimit-as-enosys-keeps-legacy");
    scratch_drop_pool();
    scratch_getrlimit_ret = -FP_ENOSYS;
    scratch_mmap_calls = 0;
    EXPECT(fp_scratch_init() == 0);
    EXPECT(g_scratch_max_slots == FP_SCRATCH_SLOTS);
    EXPECT(scratch_mmap_calls == 1);
    scratch_drop_pool();
    ENDCASE();

    SUMMARY("scratch");
}
