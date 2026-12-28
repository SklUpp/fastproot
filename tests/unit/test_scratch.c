/* Logic-level unit tests for src/scratch.c.
 *
 * src/scratch.c is #included so the guarded scratch slot pool, acquire /
 * release / nested-acquire binding, vfork-child token and owner-tagged lock
 * are driven directly.  The gate calls the host mmap/mprotect/munmap so the
 * real guard-page layout is exercised; tests/unit/stubs.c is not linked.
 */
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

static long scratch_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                         long nr)
{
    switch (nr) {
    case FP_NR_mmap: {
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
    default:
        return -FP_ENOSYS;
    }
}

fp_gate_t g_fp_gate = scratch_gate;
uint64_t g_page_size = 4096;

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

    SUMMARY("scratch");
}
