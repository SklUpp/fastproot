/* scratch -- split from trap.c (Wave 4, behavior-preserving).
 * Scratch slot pool: bound-or-acquire slots on guard-paged altstacks.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* Scratch slot pool (mmap'd once, async-signal-safe).  Layout per slot:
 * [guard page PROT_NONE][FpScratch padded to a page].  stack_pad is the
 * first struct member, so downward altstack growth past its base faults
 * on the guard instead of silently corrupting neighbouring fields.  If a
 * guard cannot be installed (page-size mismatch), fall back to an
 * unguarded packed pool. */
static FpScratch *g_scratch_pool = NULL;
static size_t g_scratch_stride = sizeof(FpScratch);
/* Reservation bounds [lo, hi): loader-internal VMAs inside the scratch
 * pool are filtered out of the synthesized guest /proc/self/maps (the
 * guarded layout would otherwise emit ~2 lines per slot and swamp
 * guests that read maps with a small buffer). */
uintptr_t g_scratch_lo, g_scratch_hi;

static FpScratch *scratch_slot(int i) {
    return (FpScratch *)((char *)g_scratch_pool + (size_t)i * g_scratch_stride);
}

/* Kernel requires ss_sp aligned; keep it in the loader's BSS so it stays
 * mapped for the lifetime of the guest image and every exec installs a fresh
 * one (the old image's address is not valid after exec). */
struct fp_runtime_altstack {
    void *ss_sp;
    int ss_flags;
    size_t ss_size;
};
unsigned char g_runtime_altstack[FP_RUNTIME_ALTSTACK_SIZE]
    __attribute__((aligned(16)));

void runtime_altstack_install(void *sp, size_t size) {
    struct fp_runtime_altstack alt;
    alt.ss_sp = sp;
    alt.ss_flags = 0;
    alt.ss_size = size;
    fp_sc2(FP_NR_sigaltstack, (long)&alt, 0);
}

/* Per-slot state lives in BSS, not in the slot structs: guarded slots are
 * PROT_NONE until first acquire (lazy mprotect below), so the acquire scan
 * must never dereference them.  `mapped` tracks which slots have been
 * mprotect'd RW; it survives fork (protections are inherited). */
static struct {
    uint32_t in_use;
    uint32_t mapped;
    uint32_t data_busy; /* slot data borrowed by dispatch_syscall_inner */
} g_scratch_state[FP_SCRATCH_SLOTS];
static size_t g_scratch_slotbytes;
static int g_scratch_guarded;
/* Runtime slot count, <= FP_SCRATCH_SLOTS: degrades 1024 -> 256 -> 64 when
 * the full reservation is refused with ENOMEM (tight RLIMIT_AS), like
 * emulate_brk.  Always one of the candidate powers of two. */
static size_t g_scratch_max_slots = FP_SCRATCH_SLOTS;
_Static_assert(FP_SCRATCH_SLOTS >= 256,
               "scratch degrade candidates must fit the state array");

int fp_scratch_init(void) {
    size_t page = g_page_size ? (size_t)g_page_size : 4096U;
    size_t slot = (sizeof(FpScratch) + page - 1) & ~(page - 1);
    size_t stride = slot + page;   /* trailing guard for the NEXT slot */
    static const size_t counts[3] = { FP_SCRATCH_SLOTS, 256, 64 };
    long p = -FP_ENOMEM;
    size_t slots = 0, sz = 0;
    for (int i = 0; i < 3; i++) {
        slots = counts[i];
        sz = slots * stride;
        p = fp_sc6(FP_NR_mmap, 0, (long)sz, FP_PROT_NONE,
                   FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        if (p >= 0) break;
        if (p != -FP_ENOMEM) return (int)p;
    }
    if (p < 0) return (int)p;
    g_scratch_lo = (uintptr_t)p;
    g_scratch_hi = (uintptr_t)p + sz;
    /* Canary only: slot 0's RW span.  Remaining slots stay PROT_NONE (one
     * merged VMA) and are mprotect'd lazily on first acquire, so startup
     * costs one mprotect and idle pools cost one VMA, not 128+256. */
    if (fp_sc3(FP_NR_mprotect, (long)((char *)p + page), (long)slot,
               FP_PROT_READ | FP_PROT_WRITE) == 0) {
        g_scratch_guarded = 1;
        g_scratch_slotbytes = slot;
        g_scratch_stride = stride;
        g_scratch_pool = (FpScratch *)((char *)p + page);
        g_scratch_max_slots = slots;
        g_scratch_state[0].mapped = 1;
        return 0;
    }
    /* Page-size mismatch: make the whole reservation usable, unpacked
     * layout.  Slots still fit `slots` times (sz is larger).
     * A failed mprotect leaves the pool PROT_NONE -- every later slot
     * touch would fault -- so fail init instead of ignoring it. */
    long mr = fp_sc3(FP_NR_mprotect, p, (long)sz, FP_PROT_READ | FP_PROT_WRITE);
    if (mr < 0) {
        fp_sc2(FP_NR_munmap, p, (long)sz);
        return (int)mr;
    }
    g_scratch_max_slots = slots;
    g_scratch_stride = sizeof(FpScratch);
    g_scratch_pool = (FpScratch *)p;
    return 0;
}

FpScratch *fp_scratch_from_sp(void) {
    if (!g_scratch_pool) return NULL;
    uintptr_t sp;
    __asm__ __volatile__("mov %0, sp" : "=r"(sp));
    size_t pad = sizeof(((FpScratch *)0)->stack_pad);
    /* O(1): slots are stride-spaced from g_scratch_pool in both layouts
     * (guarded stride, or sizeof(FpScratch) in the unpacked fallback), and
     * stack_pad < stride always, so one division names the only possible
     * candidate slot.  Touch no slot memory: lazy-guarded slots may still
     * be PROT_NONE for other threads, only arithmetic matters. */
    uintptr_t base = (uintptr_t)g_scratch_pool;
    if (sp <= base || !g_scratch_stride) return NULL;
    size_t idx = (size_t)(sp - base) / g_scratch_stride;
    if (idx >= g_scratch_max_slots) return NULL;
    uintptr_t lo = base + idx * g_scratch_stride;
    if (sp > lo && sp <= lo + pad) {
        /* The svc dispatcher owns this slot's stack, but its string/
         * path fields are live only while data_busy is held.  A signal
         * handler running on the same stack_pad (no SA_ONSTACK) must
         * not reuse them: lose the CAS and let the caller acquire a
         * fresh slot. */
        uint32_t busy = 0;
        if (__atomic_compare_exchange_n(&g_scratch_state[idx].data_busy,
                                        &busy, 1U, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return scratch_slot((int)idx);
        return NULL;
    }
    return NULL;
}

void fp_scratch_unbusy(FpScratch *s) {
    if (!s || !g_scratch_pool) return;
    long idx = (long)(((char *)s - (char *)g_scratch_pool) /
                      (long)g_scratch_stride);
    if (idx >= 0 && (size_t)idx < g_scratch_max_slots)
        __atomic_store_n(&g_scratch_state[idx].data_busy, 0U, __ATOMIC_RELEASE);
}

_Static_assert((FP_SCRATCH_SLOTS & (FP_SCRATCH_SLOTS - 1)) == 0,
               "scratch slot count must be a power of two");

FpScratch *fp_scratch_acquire(void) {
    if (!g_scratch_pool) return NULL;
    /* Start each thread at its own slot so concurrent dispatches do not all
     * hammer slot 0's cache line, and test before exchanging (TTAS) so
     * spinners do not dirty shared state while a slot is busy.  TLS blocks
     * can be page-aligned (identical low byte), so fold all token bytes.
     * Bounded retry: under heavy thread counts (160-300) with slow
     * fallbacks (no process_vm/memfd) every slot can be momentarily
     * held; a brief bounded wait beats a spurious ENOMEM to the guest. */
    uint32_t nslots = (uint32_t)g_scratch_max_slots;
    uint32_t tok = fp_thread_token();
    uint32_t start =
        (tok ^ (tok >> 8) ^ (tok >> 16) ^ (tok >> 24)) & (nslots - 1);
    for (int pass = 0; pass < 256; pass++) {
        if (pass) (void)fp_sc1(FP_NR_sched_yield, 0);
        for (uint32_t k = 0; k < nslots; k++) {
            uint32_t i = (start + k) & (nslots - 1);
            if (__atomic_load_n(&g_scratch_state[i].in_use, __ATOMIC_RELAXED)) continue;
            if (__atomic_exchange_n(&g_scratch_state[i].in_use, 1U, __ATOMIC_ACQUIRE) !=
                0)
                continue;
            {
                /* Slot is exclusively ours (in_use just flipped), so no
             * exchange on mapped is needed: load it, mprotect, and only
             * then publish mapped=1.  Publishing first would strand
             * mapped=1 on a PROT_NONE slot if mprotect failed, or if a
             * concurrent fork copied the flag into a child whose page
             * was not yet mprotect'd. */
                if (g_scratch_guarded &&
                    !__atomic_load_n(&g_scratch_state[i].mapped, __ATOMIC_RELAXED)) {
                    FpScratch *slot = scratch_slot(i);
                    if (fp_sc3(FP_NR_mprotect, (long)slot, (long)g_scratch_slotbytes,
                               FP_PROT_READ | FP_PROT_WRITE) < 0) {
                        __atomic_store_n(&g_scratch_state[i].in_use, 0U,
                                         __ATOMIC_RELEASE);
                        continue;
                    }
                    __atomic_store_n(&g_scratch_state[i].mapped, 1U, __ATOMIC_RELEASE);
                }
                FpScratch *slot = scratch_slot(i);
                /* Default owner holds the slot's data: only fp_svc_dispatch
             * explicitly marks its stack slot unbusy so the svc dispatcher
             * can reuse it via fp_scratch_from_sp().  Any other acquired
             * slot (vfork snapshot vs, nested signal handler slot, ...) can
             * never be claimed by a same-stack re-entry. */
                __atomic_store_n(&g_scratch_state[i].data_busy, 1U, __ATOMIC_RELEASE);
                fp_overlay_bind_scratch(slot);
                return slot;
            }
        }
    }
    return NULL;
}

void fp_scratch_release(FpScratch *s) {
    if (s) {
        if (fp_overlay_bound_scratch() == s)
            fp_overlay_bind_scratch(NULL);
        long idx = (long)(((char *)s - (char *)g_scratch_pool) /
                          (long)g_scratch_stride);
        if (idx >= 0 && (size_t)idx < g_scratch_max_slots) {
            __atomic_store_n(&g_scratch_state[idx].data_busy, 0U,
                             __ATOMIC_RELEASE);
            __atomic_store_n(&g_scratch_state[idx].in_use, 0U,
                             __ATOMIC_RELEASE);
        }
    }
}

/* Nested acquire: save the caller's binding so release can restore it.
 * Plain acquire() rebinds the thread slot unconditionally; a nested
 * acquire inside dispatch therefore strands the dispatcher's slot when
 * the inner one is released (bound becomes NULL, later map_guest calls
 * take a different slot and its buffers alias). */
FpScratch *fp_scratch_acquire_save(FpScratch **prev_out) {
    FpScratch *prev = fp_overlay_bound_scratch();
    if (prev_out) *prev_out = prev;
    return fp_scratch_acquire();
}

void fp_scratch_release_restore(FpScratch *s, FpScratch *prev) {
    /* Rebind first: a signal in the window must never observe the
     * still-bound slot after in_use was cleared for reuse. */
    fp_overlay_bind_scratch(prev);
    if (s) {
        long idx = (long)(((char *)s - (char *)g_scratch_pool) /
                          (long)g_scratch_stride);
        if (idx >= 0 && (size_t)idx < g_scratch_max_slots) {
            __atomic_store_n(&g_scratch_state[idx].data_busy, 0U,
                             __ATOMIC_RELEASE);
            __atomic_store_n(&g_scratch_state[idx].in_use, 0U,
                             __ATOMIC_RELEASE);
        }
    }
}
int g_proc_pid;
volatile uint32_t g_vfork_active;

int fp_in_vfork_child(void) {
    if (__atomic_load_n(&g_vfork_active, __ATOMIC_ACQUIRE) == 0)
        return 0;
    return (int)fp_sc0(FP_NR_getpid) != g_proc_pid;
}

/* Bound-or-acquire scratch for trap helpers that historically used 4 KiB
 * stack buffers (loader builds with -Wframe-larger-than=2048).  Mirrors
 * the overlay guard in src/overlay.c. */
FpScratch *trap_scratch_get(FpScratch **prev_out, int *owned_out) {
    *prev_out = NULL;
    *owned_out = 0;
    FpScratch *s = fp_overlay_bound_scratch();
    if (s) return s;
    s = fp_scratch_acquire_save(prev_out);
    if (s) *owned_out = 1;
    return s;
}
void trap_scratch_put(FpScratch *s, FpScratch *prev, int owned) {
    if (owned) fp_scratch_release_restore(s, prev);
}

/* Thread-token lock primitives (moved from trap.c; shared by
 * vdir/ro_bind/trap brk lock). One CAS publishes owner+held bit. */
uint32_t fp_thread_token(void) {
    uint64_t tp = 0;
    __asm__ __volatile__("mrs %0, tpidr_el0" : "=r"(tp));
    if (tp == 0) {
        /* tpidr_el0 can be 0 after raw clone without CLONE_SETTLS; a
         * constant token would make every thread look like the lock owner. */
        long tid = fp_sc0(FP_NR_gettid);
        if (tid > 0) tp = (uint64_t)tid;
    }
    uint32_t v = (uint32_t)(tp ^ (tp >> 32));
    return v ? v : 1U;
}

int tid_lock_acquire(volatile uint64_t *word, uint32_t tid) {
    /* The critical sections can be interrupted by a guest handler that calls
     * the same syscall again.  Never spin forever on our own lock: self
     * re-entry (or a dead peer past the bound) fails without touching shared
     * state.  One CAS publishes the owner and the held bit together, closing
     * the exchange-then-owner-store self-detection window. */
    for (long spins = 0;; spins++) {
        uint64_t s = __atomic_load_n(word, __ATOMIC_RELAXED);
        if (!(s & 1U)) {
            uint64_t want = ((uint64_t)tid << 32) |
                            (uint64_t)((uint32_t)s + 1U);
            if (__atomic_compare_exchange_n(word, &s, want, 0,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return 1;
            continue;
        }
        if ((uint32_t)(s >> 32) == tid || spins > (1L << 22))
            return 0;
        __asm__ __volatile__("yield" ::: "memory");
    }
}

void tid_lock_release(volatile uint64_t *word) {
    uint64_t s = __atomic_load_n(word, __ATOMIC_RELAXED);
    __atomic_store_n(word, (uint64_t)(((uint32_t)s + 1U) & ~1U),
                     __ATOMIC_RELEASE);
}

void fp_scratch_reset_all(void) {
    if (!g_scratch_pool) return;
    for (size_t i = 0; i < g_scratch_max_slots; i++) {
        __atomic_store_n(&g_scratch_state[i].data_busy, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&g_scratch_state[i].in_use, 0U, __ATOMIC_RELEASE);
    }
}
