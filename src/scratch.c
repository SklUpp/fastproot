/* scratch -- bound-or-acquire scratch slot pool on guard-paged altstacks. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* Scratch pool (mmap'd once, async-signal-safe). Per slot: [guard PROT_NONE]
 * [FpScratch padded]; stack_pad first so downward growth faults on the guard.
 * Page-size mismatch falls back to an unguarded packed pool. */
static FpScratch *g_scratch_pool = NULL;
static size_t g_scratch_stride = sizeof(FpScratch);
/* [lo, hi): scratch-pool VMAs filtered out of synthesized guest maps
 * (the guarded layout would emit ~2 lines per slot). */
uintptr_t g_scratch_lo, g_scratch_hi;

static FpScratch *scratch_slot(int i) {
    return (FpScratch *)((char *)g_scratch_pool + (size_t)i * g_scratch_stride);
}

/* ss_sp must be aligned; keep this in loader BSS so it stays mapped for the
 * guest image lifetime and every exec installs a fresh one. */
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

/* Per-slot state lives in BSS: guarded slots are PROT_NONE until acquire,
 * so the scan must not dereference them. `mapped` survives fork. */
static struct {
    uint32_t in_use;
    uint32_t mapped;
    uint32_t data_busy; /* slot data borrowed by dispatch_syscall_inner */
} g_scratch_state[FP_SCRATCH_SLOTS];
/* Slotless overlay-thread bindings (key 0 = unbound); newest seq wins while a
 * nested acquire briefly leaves its predecessor bound. */
static uint64_t g_scratch_bind_key[FP_SCRATCH_SLOTS];
static uint64_t g_scratch_bind_seq[FP_SCRATCH_SLOTS];
static uint64_t g_scratch_bind_ctr;
static size_t g_scratch_slotbytes;
static int g_scratch_guarded;
/* Runtime slot count degrades 1024 -> 256 -> 64 on ENOMEM (tight RLIMIT_AS),
 * or starts from the largest of {1024, 256, 64, 16} whose reservation fits in
 * a quarter of a finite RLIMIT_AS at init; always a power of two. */
static size_t g_scratch_max_slots = FP_SCRATCH_SLOTS;
_Static_assert(FP_SCRATCH_SLOTS >= 256,
               "scratch degrade candidates must fit the state array");

int fp_scratch_init(void) {
    size_t page = g_page_size ? (size_t)g_page_size : 4096U;
    size_t slot = (sizeof(FpScratch) + page - 1) & ~(page - 1);
    size_t stride = slot + page;   /* trailing guard for the NEXT slot */
    static const size_t all[4] = { FP_SCRATCH_SLOTS, 256, 64, 16 };
    size_t counts[4];
    int ncounts = 0;
    unsigned long as_rlim[2] = { 0, 0 };
    int have_as = (fp_sc2(FP_NR_getrlimit, 9 /* RLIMIT_AS */,
                          (long)as_rlim) == 0 &&
                   as_rlim[0] != ~0UL);
    if (have_as) {
        /* Keep the pool well under the cap so loader/guest mappings fit. */
        unsigned long budget = as_rlim[0] / 4U;
        for (int i = 0; i < 4; i++) {
            if (all[i] <= budget / stride)
                counts[ncounts++] = all[i];
        }
        /* Tiny RLIMIT_AS: still try the smallest pool so init fails only on a
         * real mmap ENOMEM, not on an empty candidate list. */
        if (ncounts == 0)
            counts[ncounts++] = 16;
    } else {
        /* getrlimit unavailable (e.g. -ENOSYS) or RLIMIT_AS infinite: legacy
         * ladder unchanged (1024 -> 256 -> 64). */
        for (int i = 0; i < 3; i++)
            counts[ncounts++] = all[i];
    }
    long p = -FP_ENOMEM;
    size_t slots = 0, sz = 0;
    for (int i = 0; i < ncounts; i++) {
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
    /* Canary only: slot 0 RW; others stay PROT_NONE, lazily mprotect'd. */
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
    /* Page-size mismatch: whole reservation usable, unpacked. A failed
     * mprotect leaves the pool PROT_NONE, so fail init. */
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
    /* O(1): stride-spaced slots, stack_pad < stride; touch no slot memory. */
    uintptr_t base = (uintptr_t)g_scratch_pool;
    if (sp <= base || !g_scratch_stride) return NULL;
    size_t idx = (size_t)(sp - base) / g_scratch_stride;
    if (idx >= g_scratch_max_slots) return NULL;
    uintptr_t lo = base + idx * g_scratch_stride;
    if (sp > lo && sp <= lo + pad) {
        /* Slot stack is ours, but string/path fields live only while data_busy is
         * held; lose the CAS so a signal handler here gets a fresh slot. */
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

static long scratch_index(const FpScratch *s) {
    if (!s || !g_scratch_pool) return -1;
    long idx = (long)(((const char *)s - (const char *)g_scratch_pool) /
                      (long)g_scratch_stride);
    return idx >= 0 && (size_t)idx < g_scratch_max_slots ? idx : -1;
}

static int scratch_slot_mapped(size_t i) {
    return !g_scratch_guarded ||
           __atomic_load_n(&g_scratch_state[i].mapped, __ATOMIC_ACQUIRE);
}

void fp_scratch_bind_key(FpScratch *s, uint64_t key) {
    long idx = scratch_index(s);
    if (idx < 0) return;
    __atomic_store_n(&g_scratch_bind_key[idx], key, __ATOMIC_RELEASE);
    __atomic_store_n(&g_scratch_bind_seq[idx],
                     __atomic_add_fetch(&g_scratch_bind_ctr, 1ULL,
                                        __ATOMIC_RELAXED),
                     __ATOMIC_RELAXED);
}

void fp_scratch_unbind_key(uint64_t key) {
    for (size_t i = 0; i < g_scratch_max_slots; i++) {
        if (!__atomic_load_n(&g_scratch_state[i].in_use, __ATOMIC_ACQUIRE) ||
            !scratch_slot_mapped(i))
            continue;
        if (__atomic_load_n(&g_scratch_bind_key[i], __ATOMIC_ACQUIRE) == key)
            __atomic_store_n(&g_scratch_bind_key[i], 0, __ATOMIC_RELEASE);
    }
}

FpScratch *fp_scratch_find_bound(uint64_t key) {
    if (!key || !g_scratch_pool) return NULL;
    size_t best = (size_t)-1;
    uint64_t best_seq = 0;
    for (size_t i = 0; i < g_scratch_max_slots; i++) {
        if (!__atomic_load_n(&g_scratch_state[i].in_use, __ATOMIC_ACQUIRE) ||
            !scratch_slot_mapped(i))
            continue;
        if (__atomic_load_n(&g_scratch_bind_key[i], __ATOMIC_ACQUIRE) != key)
            continue;
        uint64_t seq = __atomic_load_n(&g_scratch_bind_seq[i], __ATOMIC_RELAXED);
        if (best == (size_t)-1 || seq > best_seq) {
            best = i;
            best_seq = seq;
        }
    }
    return best == (size_t)-1 ? NULL : scratch_slot((int)best);
}

FpScratch *fp_scratch_acquire(void) {
    if (!g_scratch_pool) return NULL;
    /* Start each thread at its own slot (TTAS), folding all token bytes since TLS
     * blocks can be page-aligned. Bounded retry: every slot can be held under
     * heavy threads; a wait beats a spurious ENOMEM. */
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
                /* Slot is exclusively ours: load mapped, mprotect, then publish
             * mapped=1 so a failed mprotect or fork never strands it PROT_NONE. */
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
                slot->ov_mode = 0;
                __atomic_store_n(&slot->fd_dev, 0UL, __ATOMIC_RELAXED);
                __atomic_store_n(&slot->fd_ino, 0UL, __ATOMIC_RELAXED);
                __atomic_store_n(&slot->fd_id_valid, 0, __ATOMIC_RELAXED);
                __atomic_store_n(&g_scratch_bind_key[i], 0, __ATOMIC_RELEASE);
                __atomic_store_n(&g_scratch_bind_seq[i], 0, __ATOMIC_RELAXED);
                /* Default owner holds the data; only fp_svc_dispatch marks
             * its stack slot unbusy so fp_scratch_from_sp() can reuse it. */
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
            __atomic_store_n(&g_scratch_bind_key[idx], 0, __ATOMIC_RELEASE);
            __atomic_store_n(&g_scratch_state[idx].data_busy, 0U,
                             __ATOMIC_RELEASE);
            __atomic_store_n(&g_scratch_state[idx].in_use, 0U,
                             __ATOMIC_RELEASE);
        }
    }
}

/* Save caller's binding; plain acquire would strand the dispatcher's slot. */
FpScratch *fp_scratch_acquire_save(FpScratch **prev_out) {
    FpScratch *prev = fp_overlay_bound_scratch();
    if (prev_out) *prev_out = prev;
    return fp_scratch_acquire();
}

void fp_scratch_release_restore(FpScratch *s, FpScratch *prev) {
    /* Retire the release slot's binding before restoring its predecessor. */
    if (s) {
        long idx = (long)(((char *)s - (char *)g_scratch_pool) /
                          (long)g_scratch_stride);
        if (idx >= 0 && (size_t)idx < g_scratch_max_slots)
            __atomic_store_n(&g_scratch_bind_key[idx], 0, __ATOMIC_RELEASE);
    }
    /* Rebind first: a signal must not see the still-bound slot after release. */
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

/* Bound-or-acquire scratch (loader -Wframe-larger-than=2048); mirrors overlay.c. */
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

/* Thread-token lock primitives; one CAS publishes owner+held bit. */
uint32_t fp_thread_token(void) {
    uint64_t tp = 0;
    __asm__ __volatile__("mrs %0, tpidr_el0" : "=r"(tp));
    if (tp == 0) {
        /* tpidr_el0 can be 0 after raw clone without CLONE_SETTLS. */
        long tid = fp_sc0(FP_NR_gettid);
        if (tid > 0) tp = (uint64_t)tid;
    }
    uint32_t v = (uint32_t)(tp ^ (tp >> 32));
    return v ? v : 1U;
}

int tid_lock_acquire(volatile uint64_t *word, uint32_t tid) {
    /* A guest handler may re-enter the same syscall: never spin forever on
     * self (or a dead peer past the bound). One CAS publishes owner+held together. */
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
        __atomic_store_n(&g_scratch_bind_key[i], 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_scratch_bind_seq[i], 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_scratch_state[i].data_busy, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&g_scratch_state[i].in_use, 0U, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_scratch_bind_ctr, 0, __ATOMIC_RELAXED);
}
