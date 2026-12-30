/* Userspace lazy overlay support for --overlay=DIR. */
#include "fp_runtime.h"
#include "fp_overlay_enc.h"
#include "fp_sys.h"

/* Lazy overlay: upper starts empty, reads fall back to lower, first write/open
 * copies up; deletions leave whiteouts under upper/.fp-wh.
 * Write mode is per-thread state in an open-addressed table keyed by
 * TPIDR_EL0 (no TLS in freestanding loader); callers save/restore. */
#define FP_OV_THREAD_SLOTS 512
#define FP_OV_OWNER_INIT (1ULL << 63)
#define FP_OV_OWNER_UNKNOWN (1ULL << 62)
#define FP_OV_OWNER_TOMB (FP_OV_OWNER_INIT | FP_OV_OWNER_UNKNOWN)
struct fp_ov_thread_slot {
    volatile uint64_t key;
    volatile uint64_t stamp;
    /* Owner identity published atomically before field/key updates:
     * (tgid<<32)|tid, bit 62 = unavailable token, bit 63 = initializing. */
    volatile uint64_t owner;
    volatile uint64_t tid;
    volatile uint64_t tgid;
    volatile int mode;
    FpScratch *scratch;   /* slot bound by fp_scratch_acquire (trap.c) */
    /* Mode-12 fd identity from fd_overlay_upper_path() and detached temp fd. */
    volatile int fd_id_valid;
    volatile unsigned long fd_dev;
    volatile unsigned long fd_ino;
    volatile uint32_t tmp_id;
    volatile int tmp_fd; /* high fd when rlimit allows, stored as fd + 1 */
    volatile int tmp_detached; /* latest mode-12 map returned tmp_fd */
};
static struct fp_ov_thread_slot g_ov_threads[FP_OV_THREAD_SLOTS];
/* Single-CAS slot claim on the owner word (carries live identity, so dead
 * threads are reclaimable by liveness).  Fork child memsets the table; live
 * owners are never evicted.  Slotless threads carry mode in their bound
 * FpScratch (never a shared word). */
static volatile uint64_t g_ov_seq;
/* Failed full-table reclaim sweeps back off so slotless threads do not issue
 * hundreds of tgkill calls per trap while thread churn outpaces the table. */
#define FP_OV_SWEEP_COOLDOWN_MS 50
static volatile uint64_t g_ov_sweep_retry_at;

#ifdef FP_OVERLAY_TEST_CLOCK
uint64_t fp_ov_now_ticks(void);
#else
/* Monotonic ticks for the sweep cooldown; weak so unit builds override it. */
__attribute__((weak)) uint64_t fp_ov_now_ticks(void) {
    uint64_t v;
    __asm__ __volatile__("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}
#endif
static uint64_t ov_tick_freq(void) {
    uint64_t f;
    __asm__ __volatile__("mrs %0, cntfrq_el0" : "=r"(f));
    return f ? f : 19200000ULL;
}

/* TPIDR_EL0 == 0 (unset TLS) must use kernel tid, not a shared key. */
static uint64_t ov_key_from_tp(uint64_t tp) {
    if (tp == 0) {
        long tid = fp_sc0(FP_NR_gettid);
        tp = tid > 0 ? (uint64_t)tid * 0x9E3779B97F4A7C15ULL : 1ULL;
    }
    uint64_t key = tp ^ (tp >> 32);
    return key ? key : 1ULL;
}

static uint64_t ov_thread_key(void) {
    uint64_t tp = 0;
    __asm__ __volatile__("mrs %0, tpidr_el0" : "=r"(tp));
    return ov_key_from_tp(tp);
}

static uint64_t ov_owner_pack(long tgid, long tid, uint64_t key) {
    if (tgid <= 0 || tid <= 0 || tgid >= (1L << 30) || tid > 0xffffffffL) {
        uint64_t tok = FP_OV_OWNER_UNKNOWN | (key & ((1ULL << 62) - 1));
        return tok ? tok : FP_OV_OWNER_UNKNOWN;
    }
    return ((uint64_t)(uint32_t)tgid << 32) | (uint32_t)tid;
}

static int ov_owner_dead(uint64_t owner, long my_tgid) {
    uint64_t base = owner & ~FP_OV_OWNER_INIT;
    if (!base || (base & FP_OV_OWNER_UNKNOWN))
        return 0;
    uint64_t tg = base >> 32;
    uint64_t tid = base & 0xffffffffULL;
    if (!tg || !tid)
        return 0;
    long r = fp_sc3(FP_NR_tgkill, (long)tg, (long)tid, 0);
    return r == -FP_ESRCH || (r == -FP_EPERM && (long)tg != my_tgid);
}

static volatile int *ov_claim_slot(size_t idx, uint64_t key,
                                   uint64_t owner, uint64_t old_owner,
                                   uint64_t tid, uint64_t tgid) {
    (void)old_owner; /* the owner CAS already reserved this slot */
    /* Unpublish stale key first so a reusing thread cannot fast-path into this initializing slot. */
    __atomic_store_n(&g_ov_threads[idx].key, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ov_threads[idx].tid, tid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tgid, tgid, __ATOMIC_RELAXED);
    FpScratch *bound = fp_scratch_find_bound(key);
    __atomic_store_n(&g_ov_threads[idx].mode,
                     bound ? bound->ov_mode : 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].scratch, bound, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].fd_dev,
                     bound ? __atomic_load_n(&bound->fd_dev, __ATOMIC_RELAXED)
                           : 0UL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].fd_ino,
                     bound ? __atomic_load_n(&bound->fd_ino, __ATOMIC_RELAXED)
                           : 0UL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].fd_id_valid,
                     bound ? __atomic_load_n(&bound->fd_id_valid,
                                             __ATOMIC_ACQUIRE)
                           : 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tmp_id, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tmp_fd, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tmp_detached, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].stamp,
                     __atomic_add_fetch(&g_ov_seq, 1ULL, __ATOMIC_RELAXED),
                     __ATOMIC_RELAXED);
    /* Publish key with release after fields; clear INIT after the key is visible. */
    __atomic_store_n(&g_ov_threads[idx].key, key, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ov_threads[idx].owner, owner, __ATOMIC_RELEASE);
    return &g_ov_threads[idx].mode;
}

/* CLONE_SETTLS child with a key still naming a dead owner's slot drops the
 * mapping so it claims a fresh slot instead of sharing a reclaimable word. */
void fp_overlay_invalidate_tls_key(uint64_t tp) {
    if (!g_cfg || !g_cfg->overlay_lower[0]) return;
    __atomic_store_n(&g_ov_sweep_retry_at, 0ULL, __ATOMIC_RELAXED);
    uint64_t key = ov_key_from_tp(tp);
    /* Scan before calibration syscalls so the common no-hit case stays syscall-free. */
    size_t first = FP_OV_THREAD_SLOTS;
    for (size_t i = 0; i < FP_OV_THREAD_SLOTS; i++) {
        if (__atomic_load_n(&g_ov_threads[i].key, __ATOMIC_ACQUIRE) == key) {
            first = i;
            break;
        }
    }
    if (first == FP_OV_THREAD_SLOTS) return;
    long my_tgid = fp_sc0(FP_NR_getpid);
    long my_tid = fp_sc0(FP_NR_gettid);
    /* Calibrate tgkill first: a fake ESRCH filter would make live owners look dead. */
    if (fp_sc3(FP_NR_tgkill, my_tgid, my_tid, 0) != 0) return;
    /* Start at hit; continue for a stale duplicate key (loop unlinks only one). */
    for (size_t i = first; i < FP_OV_THREAD_SLOTS; i++) {
        if (__atomic_load_n(&g_ov_threads[i].key, __ATOMIC_ACQUIRE) != key)
            continue;
        uint64_t own = __atomic_load_n(&g_ov_threads[i].owner, __ATOMIC_ACQUIRE);
        if (!own || !ov_owner_dead(own, my_tgid)) return;
        /* Claim with owner=INIT before touching fields (prevents a claimant
         * publishing then being zeroed).  Unpublish key first and keep owner
         * nonzero so probe chains never see a hole; final INIT|UNKNOWN
         * tombstone is the only state slow-path reclaim may take over. */
        uint64_t exp = own;
        if (__atomic_compare_exchange_n(&g_ov_threads[i].owner, &exp,
                                        FP_OV_OWNER_INIT, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            __atomic_store_n(&g_ov_threads[i].key, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&g_ov_threads[i].tid, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].tgid, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].mode, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].scratch, NULL, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].fd_id_valid, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].fd_dev, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].fd_ino, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].tmp_id, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].tmp_fd, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_ov_threads[i].tmp_detached, 0, __ATOMIC_RELAXED);
            uint64_t exp2 = FP_OV_OWNER_INIT;
            __atomic_compare_exchange_n(&g_ov_threads[i].owner, &exp2,
                                        FP_OV_OWNER_TOMB, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        }
        return;
    }
}

static volatile int *ov_mode_slot(void) {
    uint64_t key = ov_thread_key();
    uint64_t h = key ^ (key >> 32) ^ (key >> 16);
    /* Hot path: own slot published with key, one probe-chain scan, no syscall. */
    for (size_t i = 0; i < FP_OV_THREAD_SLOTS; i++) {
        size_t idx = (size_t)((h + i) & (FP_OV_THREAD_SLOTS - 1));
        uint64_t cur = __atomic_load_n(&g_ov_threads[idx].key, __ATOMIC_ACQUIRE);
        if (cur == key) {
            __atomic_store_n(&g_ov_threads[idx].stamp,
                             __atomic_add_fetch(&g_ov_seq, 1ULL, __ATOMIC_RELAXED),
                             __ATOMIC_RELAXED);
            return &g_ov_threads[idx].mode;
        }
        if (!cur &&
            !__atomic_load_n(&g_ov_threads[idx].owner, __ATOMIC_RELAXED))
            break; /* free slot: take the allocator slow path */
    }
    long my_tid = fp_sc0(FP_NR_gettid);
    long my_tgid = fp_sc0(FP_NR_getpid);
    uint64_t my_owner = ov_owner_pack(my_tgid, my_tid, key);
    uint64_t my_init = my_owner | FP_OV_OWNER_INIT;
    for (int attempt = 0; attempt < 4; attempt++) {
        size_t empty_idx = (size_t)-1;
        size_t tomb_idx = (size_t)-1;
        int own_claiming = 0;
        for (size_t i = 0; i < FP_OV_THREAD_SLOTS; i++) {
            size_t idx = (size_t)((h + i) & (FP_OV_THREAD_SLOTS - 1));
            uint64_t cur = __atomic_load_n(&g_ov_threads[idx].key, __ATOMIC_ACQUIRE);
            uint64_t own = __atomic_load_n(&g_ov_threads[idx].owner, __ATOMIC_RELAXED);
            if (cur == key) {
                __atomic_store_n(&g_ov_threads[idx].stamp,
                                 __atomic_add_fetch(&g_ov_seq, 1ULL, __ATOMIC_RELAXED),
                                 __ATOMIC_RELAXED);
                return &g_ov_threads[idx].mode;
            }
            if (own && (own & ~FP_OV_OWNER_INIT) == my_owner) {
                own_claiming = 1; /* nested signal during our claim */
                break;
            }
            if (!own) {
                if (empty_idx == (size_t)-1) empty_idx = idx;
                continue;
            }
            if (own == FP_OV_OWNER_TOMB) {
                if (tomb_idx == (size_t)-1) tomb_idx = idx;
                continue;
            }
            /* Initializing live owners are never evicted. */
        }
        if (own_claiming)
            return NULL;
        if (empty_idx != (size_t)-1) {
            uint64_t exp = 0;
            if (__atomic_compare_exchange_n(&g_ov_threads[empty_idx].owner, &exp,
                                            my_init, 0, __ATOMIC_ACQ_REL,
                                            __ATOMIC_RELAXED))
                return ov_claim_slot(empty_idx, key, my_owner, 0,
                                     (uint64_t)my_tid, (uint64_t)my_tgid);
            continue; /* another thread took it; retry */
        }
        if (tomb_idx != (size_t)-1) {
            /* Invalidated dead-owner slot: tombstone keeps probe chains intact until CAS. */
            uint64_t exp = FP_OV_OWNER_TOMB;
            if (__atomic_compare_exchange_n(&g_ov_threads[tomb_idx].owner, &exp,
                                            my_init, 0, __ATOMIC_ACQ_REL,
                                            __ATOMIC_RELAXED))
                return ov_claim_slot(tomb_idx, key, my_owner, FP_OV_OWNER_TOMB,
                                     (uint64_t)my_tid, (uint64_t)my_tgid);
            continue; /* another thread took it; retry */
        }
        /* All slots occupied: reclaim only dead owners (never live), after
         * calibrating tgkill (a fake ESRCH filter must disable reclaim).
         * Cooldown bounds repeated failed sweeps from slotless threads. */
        uint64_t now = fp_ov_now_ticks();
        uint64_t retry_at =
            __atomic_load_n(&g_ov_sweep_retry_at, __ATOMIC_RELAXED);
        if (retry_at && (int64_t)(retry_at - now) > 0)
            return NULL;
        if (fp_sc3(FP_NR_tgkill, my_tgid, my_tid, 0) != 0) {
            __atomic_store_n(&g_ov_sweep_retry_at,
                             now + ov_tick_freq() * FP_OV_SWEEP_COOLDOWN_MS /
                                       1000ULL,
                             __ATOMIC_RELAXED);
            return NULL;
        }
        for (size_t i = 0; i < FP_OV_THREAD_SLOTS; i++) {
            size_t idx = (size_t)((h + i) & (FP_OV_THREAD_SLOTS - 1));
            uint64_t own = __atomic_load_n(&g_ov_threads[idx].owner, __ATOMIC_RELAXED);
            if (!own) continue;
            if ((own & ~FP_OV_OWNER_INIT) == my_owner)
                return NULL;
            if (ov_owner_dead(own, my_tgid)) {
                uint64_t exp = own;
                if (__atomic_compare_exchange_n(&g_ov_threads[idx].owner, &exp,
                                                my_init, 0, __ATOMIC_ACQ_REL,
                                                __ATOMIC_RELAXED))
                    return ov_claim_slot(idx, key, my_owner, own,
                                         (uint64_t)my_tid, (uint64_t)my_tgid);
            }
        }
        __atomic_store_n(&g_ov_sweep_retry_at,
                         fp_ov_now_ticks() +
                             ov_tick_freq() * FP_OV_SWEEP_COOLDOWN_MS / 1000ULL,
                         __ATOMIC_RELAXED);
        return NULL;
    }
    return NULL;
}

/* Without --overlay, skip the slot table scan on every dispatch; g_cfg is set before first dispatch. */
static int ov_active(void) {
    return g_cfg && g_cfg->overlay_lower[0];
}

void fp_overlay_set_write(int mode) {
    if (!ov_active()) return;
    volatile int *mp = ov_mode_slot();
    if (mp) {
        *mp = mode;
        return;
    }
    FpScratch *s = fp_scratch_find_bound(ov_thread_key());
    if (s) s->ov_mode = mode;
}

int fp_overlay_mode(void) {
    if (!ov_active()) return 0;
    volatile int *mp = ov_mode_slot();
    if (mp) return *mp;
    FpScratch *s = fp_scratch_find_bound(ov_thread_key());
    return s ? s->ov_mode : FP_OV_MODE_READ;
}

static struct fp_ov_thread_slot *ov_find_my_slot(void) {
    uint64_t key = ov_thread_key();
    uint64_t h = key ^ (key >> 32) ^ (key >> 16);
    /* Same hash probe order ov_mode_slot claims in: typically 1 probe. */
    for (size_t i = 0; i < FP_OV_THREAD_SLOTS; i++) {
        size_t idx = (size_t)((h + i) & (FP_OV_THREAD_SLOTS - 1));
        if (__atomic_load_n(&g_ov_threads[idx].key, __ATOMIC_ACQUIRE) == key)
            return &g_ov_threads[idx];
    }
    return NULL;
}

/* Mode-12 identity check input (ro_bind.c fd_overlay_upper_path). */
void fp_overlay_set_fd_identity(int valid, unsigned long dev,
                                unsigned long ino) {
    if (!ov_active()) return;
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (!sl) {
        FpScratch *s = fp_scratch_find_bound(ov_thread_key());
        if (s) {
            __atomic_store_n(&s->fd_dev, dev, __ATOMIC_RELAXED);
            __atomic_store_n(&s->fd_ino, ino, __ATOMIC_RELAXED);
            __atomic_store_n(&s->fd_id_valid, valid ? 1 : 0, __ATOMIC_RELEASE);
            return;
        }
        (void)ov_mode_slot();
        sl = ov_find_my_slot();
    }
    if (!sl) return;
    __atomic_store_n(&sl->fd_dev, dev, __ATOMIC_RELAXED);
    __atomic_store_n(&sl->fd_ino, ino, __ATOMIC_RELAXED);
    __atomic_store_n(&sl->fd_id_valid, valid ? 1 : 0, __ATOMIC_RELEASE);
}

/* Thread's bound dispatch scratch slot: borrow ov_* buffers without a second acquire. */
FpScratch *fp_overlay_bound_scratch(void) {
    if (!ov_active()) return NULL;
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (sl) return __atomic_load_n(&sl->scratch, __ATOMIC_ACQUIRE);
    return fp_scratch_find_bound(ov_thread_key());
}

void fp_overlay_bind_scratch(FpScratch *s) {
    if (!ov_active()) return;
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (sl) {
        __atomic_store_n(&sl->scratch, s, __ATOMIC_RELEASE);
        return;
    }
    uint64_t key = ov_thread_key();
    if (!s) {
        /* Slotless unbind must not pay for (or sweep) a fresh claim. */
        fp_scratch_unbind_key(key);
        return;
    }
    (void)ov_mode_slot();   /* materialize this thread's slot */
    sl = ov_find_my_slot();
    if (sl) {
        __atomic_store_n(&sl->scratch, s, __ATOMIC_RELEASE);
        return;
    }
    fp_scratch_bind_key(s, key);
}

static size_t ov_join(char *out, size_t cap, const char *a, const char *b) {
    size_t al = fp_strlen(a), bl = fp_strlen(b);
    if (al + bl + 1 > cap) return 0;
    fp_memcpy(out, a, al);
    fp_memcpy(out + al, b, bl + 1);
    return al + bl;
}

static size_t ov_join_n(char *out, size_t cap, const char *a, const char *b,
                        size_t bl) {
    size_t al = fp_strlen(a);
    if (al + bl + 1 > cap) return 0;
    fp_memcpy(out, a, al);
    fp_memcpy(out + al, b, bl);
    out[al + bl] = '\0';
    return al + bl;
}

static int ov_stat(const char *p, struct fp_stat *st, int follow) {
    return fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)p, (long)st,
                  follow ? 0 : FP_AT_SYMLINK_NOFOLLOW) == 0;
}

/* Visibility markers: upper/.fp-wh/<enc>.wh; copy-up provenance:
 * upper/.fp-cu/<enc>.cu (both hidden from guest listings).  Encoding is
 * fp_overlay_enc.h (shared with --diff); >240-byte components use H.<FNV1a64>. */
#define OV_WH_SUBDIR "/.fp-wh"
#define OV_CU_SUBDIR "/.fp-cu"


static int ov_dir_path_n(const char *guest, size_t glen, char *out,
                         size_t cap, const char *suffix, const char *subdir) {
    if (!guest || guest[0] != '/' || glen <= 1) return 0;
    const char *end = guest + glen;
    size_t ul = fp_strlen(g_cfg->rootfs);
    size_t dl = fp_strlen(subdir);
    if (ul + dl + 1 > cap) return 0;
    fp_memcpy(out, g_cfg->rootfs, ul);
    fp_memcpy(out + ul, subdir, dl);
    size_t len = ul + dl;
    const char *p = guest + 1;
    while (p < end) {
        while (p < end && *p == '/') p++;
        if (p >= end) break;
        const char *e = p;
        while (e < end && *e != '/') e++;
        size_t n = (size_t)(e - p);
        const char *q = e;
        while (q < end && *q == '/') q++;
        int last = (q >= end);
        if (len + 1 >= cap) return 0;
        out[len++] = '/';
        if (!fp_ov_enc_component(out, cap, &len, p, n)) return 0;
        if (last) {
            size_t sl = fp_strlen(suffix);
            if (len + sl >= cap) return 0;
            fp_memcpy(out + len, suffix, sl);
            len += sl;
        }
        p = e;
    }
    out[len] = '\0';
    return len > ul + dl;
}

static int ov_marker_path_n(const char *guest, size_t glen, char *out,
                            size_t cap, const char *suffix) {
    return ov_dir_path_n(guest, glen, out, cap, suffix, OV_WH_SUBDIR);
}

static int ov_cu_path_n(const char *guest, size_t glen, char *out,
                        size_t cap, const char *suffix) {
    return ov_dir_path_n(guest, glen, out, cap, suffix, OV_CU_SUBDIR);
}

static int ov_marker_path(const char *guest, char *out, size_t cap,
                          const char *suffix) {
    if (!guest) return 0;
    return ov_marker_path_n(guest, fp_strlen(guest), out, cap, suffix);
}

/* Scratch guard: reuse the dispatcher's bound slot, else acquire a nested one
 * (-Wframe-larger-than=2048 forbids stack path buffers).  Field discipline:
 * ov_tmp1 marker/join, ov_tmp2 second path, ov_data/ov_guest cursors that
 * survive helpers; prefixes are (guest,len) slices so any input field is safe.
 * On pool exhaustion, marker queries fall back to the hiding side. */
typedef struct { FpScratch *prev; int owned; } OvScratchGuard;
static FpScratch *ov_guard_acquire(OvScratchGuard *g) {
    g->prev = NULL;
    g->owned = 0;
    FpScratch *s = fp_overlay_bound_scratch();
    if (s) return s;
    s = fp_scratch_acquire_save(&g->prev);
    if (s) g->owned = 1;
    return s;
}
static void ov_guard_release(OvScratchGuard *g, FpScratch *s) {
    if (g->owned) fp_scratch_release_restore(s, g->prev);
}

static int ov_marker_is_file_s_n(const char *guest, size_t glen,
                                 const char *suffix, FpScratch *s) {
    char *p = s->ov_tmp1;
    struct fp_stat st;
    if (!ov_marker_path_n(guest, glen, p, FP_PATH_MAX, suffix)) return 0;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)p, (long)&st,
               FP_AT_SYMLINK_NOFOLLOW) != 0)
        return 0;
    return (st.st_mode & 0170000U) == 0100000U;
}

static int ov_marker_is_file_s(const char *guest, const char *suffix, FpScratch *s) {
    if (!guest) return 0;
    return ov_marker_is_file_s_n(guest, fp_strlen(guest), suffix, s);
}

/* Mirror-tree invariant: markers only live below upper/.fp-wh/<prefix>/, so a
 * missing marker dir proves no deeper prefix has a .wh/.opaque marker.
 * Follow the final component (marker namespace is guest-visible; symlinked
 * dirs allowed, file/dangling links fail S_ISDIR). */
static int ov_marker_dir_exists_s_n(const char *guest, size_t glen, FpScratch *s) {
    char *p = s->ov_tmp1;
    struct fp_stat st;
    if (!ov_marker_path_n(guest, glen, p, FP_PATH_MAX, "")) return 0;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)p, (long)&st, 0) != 0)
        return 0;
    return (st.st_mode & 0170000U) == 0040000U;
}

static int ov_marker_is_file(const char *guest, const char *suffix) {
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return 1;
    int r = ov_marker_is_file_s(guest, suffix, s);
    ov_guard_release(&g, s);
    return r;
}

static int ov_marker_exists(const char *guest) {
    return ov_marker_is_file(guest, ".wh");
}

/* Opaque marker: removed then recreated dir; lower children stay deleted. */
static int ov_is_opaque(const char *guest) {
    return ov_marker_is_file(guest, ".opaque");
}
static int ov_marker_shadowed(const char *prefix);
static int ov_upper_exists_guest(const char *guest_prefix);
static int ov_upper_exists_guest_n(const char *guest_prefix,
                                       size_t len);


enum { ANC_NONE = 0, ANC_WHITEOUT, ANC_OPAQUE, ANC_SHADOWED };
/* Epoch-keyed 2-way set-associative negative cache for the ancestor
 * classifier (128x2 entries).  Entries record "no marker on ancestor prefix K
 * and above at epoch"; only ANC_NONE is stored.  Invalidated solely by the
 * shared dir_epoch (marker creation bumps it afterward); disabled when the
 * cross-process word is unavailable.  Keys > OV_ANC_KEY_MAX-1 bypass. */
#define OV_ANC_KEY_MAX 512
#define OV_ANC_WAYS 2
#define OV_ANC_SETS 128
typedef struct {
    volatile uint32_t seq;
    uint32_t epoch;
    uint32_t hash;
    uint32_t klen;
    char key[OV_ANC_KEY_MAX];
} OvAncCacheEntry;
static OvAncCacheEntry g_ov_anc_cache[OV_ANC_SETS * OV_ANC_WAYS];
static uint32_t g_ov_anc_rr[OV_ANC_SETS];

void fp_overlay_after_fork(void) {
    fp_memset((void *)g_ov_threads, 0, sizeof(g_ov_threads));
    __atomic_store_n(&g_ov_sweep_retry_at, 0ULL, __ATOMIC_RELAXED);
    /* Reset a torn (odd-seq) entry left by a dying parent; child is single-threaded. */
    for (int i = 0; i < OV_ANC_SETS * OV_ANC_WAYS; i++) {
        OvAncCacheEntry *e = &g_ov_anc_cache[i];
        uint32_t s = __atomic_load_n(&e->seq, __ATOMIC_RELAXED);
        if (s & 1U) {
            e->epoch = 0;
            __atomic_store_n(&e->seq, s + 1U, __ATOMIC_RELEASE);
        }
    }
}

static uint32_t ov_anc_hash(const char *s, size_t n) {
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619U;
    }
    return h;
}

/* Length of guest's parent prefix (trailing slashes ignored), or 0 if none. */
static size_t ov_anc_prefix_len(const char *guest) {
    if (!guest || guest[0] != '/') return 0;
    const char *p = guest;
    while (*p == '/') p++;
    size_t keylen = 0;
    while (*p) {
        const char *e = p;
        while (*e && *e != '/') e++;
        const char *q = e;
        while (*q == '/') q++;
        if (*q == '\0') break;
        keylen = (size_t)(e - guest);
        p = q;
    }
    return keylen;
}

static int ov_anc_cache_hit(const char *guest, size_t klen, uint32_t epoch) {
    if (klen == 0 || klen >= OV_ANC_KEY_MAX) return 0;
    uint32_t h = ov_anc_hash(guest, klen);
    OvAncCacheEntry *ways =
        &g_ov_anc_cache[(h & (OV_ANC_SETS - 1)) * OV_ANC_WAYS];
    for (int i = 0; i < OV_ANC_WAYS; i++) {
        OvAncCacheEntry *e = &ways[i];
        uint32_t s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if ((s1 & 1U) || s1 == 0) continue;
        if (e->epoch != epoch || e->hash != h || e->klen != (uint32_t)klen)
            continue;
        if (fp_memcmp(e->key, guest, klen) != 0) continue;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) != s1)
            continue;
        return 1;
    }
    return 0;
}

static void ov_anc_cache_store(const char *guest, size_t klen, uint32_t epoch) {
    if (klen == 0 || klen >= OV_ANC_KEY_MAX) return;
    uint32_t h = ov_anc_hash(guest, klen);
    uint32_t set = h & (OV_ANC_SETS - 1);
    OvAncCacheEntry *ways = &g_ov_anc_cache[set * OV_ANC_WAYS];
    /* Prefer a never-written way, else alternate victims within the set. */
    uint32_t victim;
    if (__atomic_load_n(&ways[0].seq, __ATOMIC_RELAXED) == 0)
        victim = 0;
    else if (__atomic_load_n(&ways[1].seq, __ATOMIC_RELAXED) == 0)
        victim = 1;
    else
        victim = __atomic_fetch_add(&g_ov_anc_rr[set], 1U, __ATOMIC_RELAXED) & 1U;
    OvAncCacheEntry *e = &ways[victim];
    uint32_t s0 = __atomic_load_n(&e->seq, __ATOMIC_RELAXED) & ~1U;
    if (!__atomic_compare_exchange_n(&e->seq, &s0, s0 + 1U, 0,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    e->epoch = epoch;
    e->hash = h;
    e->klen = (uint32_t)klen;
    fp_memcpy(e->key, guest, klen);
    __atomic_store_n(&e->seq, s0 + 2U, __ATOMIC_RELEASE);
}

/* Single-pass ancestor classifier over non-final prefixes: a .wh with an
 * existing upper prefix is shadowed (hides lower children like opaque);
 * shallowest strong marker wins. */
static int ov_ancestor_state_s(const char *guest, FpScratch *s) {
    /* Fast path: absent upper/.fp-wh means no ancestor marker exists (one stat
     * replaces 2*depth); .fp-cu provenance never affects visibility.  Cached per
     * parent prefix + dir_epoch, matching the dircache visibility window. */
    if (!g_cfg->overlay_lower[0]) return ANC_NONE;
    size_t klen = ov_anc_prefix_len(guest);
    if (klen == 0) return ANC_NONE;
    int shared = 0;
    uint32_t epoch = fp_dir_epoch_snapshot(&shared);
    if (shared && ov_anc_cache_hit(guest, klen, epoch))
        return ANC_NONE;
    {
        char *whdir = s->ov_tmp1;
        struct fp_stat wst;
        if (ov_join(whdir, FP_PATH_MAX, g_cfg->rootfs, "/.fp-wh") &&
            fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)whdir, (long)&wst,
                   FP_AT_SYMLINK_NOFOLLOW) != 0) {
            if (shared) ov_anc_cache_store(guest, klen, epoch);
            return ANC_NONE;
        }
    }
    /* Prefixes are (guest, pl) slices, never copied: the input may live in any
     * caller scratch field and must survive the walk. */
    const char *p = guest;
    while (*p == '/') p++;
    int shadowed = 0;
    while (*p) {
        const char *e = p;
        while (*e && *e != '/') e++;
        size_t pl = (size_t)(e - guest);
        const char *q = e;
        while (*q == '/') q++;
        int last = (*q == '\0');
        if (!last && pl < FP_PATH_MAX) {
            if (ov_marker_is_file_s_n(guest, pl, ".opaque", s))
                return ANC_OPAQUE;
            if (ov_marker_is_file_s_n(guest, pl, ".wh", s)) {
                if (ov_upper_exists_guest_n(guest, pl))
                    shadowed = 1;
                else
                    return ANC_WHITEOUT;
            } else if (!ov_marker_dir_exists_s_n(guest, pl, s)) {
                /* No deeper marker can live under an absent prefix dir. */
                break;
            }
        }
        p = q;
    }
    if (shadowed) return ANC_SHADOWED;
    if (shared) ov_anc_cache_store(guest, klen, epoch);
    return ANC_NONE;
}

static int ov_ancestor_state(const char *guest) {
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return ANC_SHADOWED;
    int r = ov_ancestor_state_s(guest, s);
    ov_guard_release(&g, s);
    return r;
}

/* A .wh is shadowed when upper/<prefix> exists: it hides only lower children, never upper objects. */
static int ov_upper_exists_guest_n(const char *guest_prefix, size_t len) {
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return 0;
    char *up = s->ov_tmp1;
    struct fp_stat st;
    int r = ov_join_n(up, FP_PATH_MAX, g_cfg->rootfs, guest_prefix, len) &&
            fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)up, (long)&st,
                   FP_AT_SYMLINK_NOFOLLOW) == 0;
    ov_guard_release(&g, s);
    return r;
}

static int ov_upper_exists_guest(const char *guest_prefix) {
    if (!guest_prefix) return 0;
    return ov_upper_exists_guest_n(guest_prefix, fp_strlen(guest_prefix));
}

static int ov_marker_shadowed(const char *prefix) {
    return ov_marker_exists(prefix) && ov_upper_exists_guest(prefix);
}

static int ov_lower_hidden_ancestor(const char *guest) {
    return ov_ancestor_state(guest) != ANC_NONE;
}

static int ov_is_whiteout(const char *guest) {
    /* Upper existence wins over every marker (shadowed .wh hides only lower children). */
    if (ov_upper_exists_guest(guest)) return 0;
    return ov_marker_exists(guest) || ov_lower_hidden_ancestor(guest);
}


int fp_overlay_hidden(const char *dir_guest, const char *name) {
    if (!g_cfg->overlay_lower[0] || !dir_guest || !name) return 0;
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return 1;
    /* ov_tmp2 safe: whiteout chain writes only ov_tmp1 (ancestor state uses slices). */
    char *full = s->ov_tmp2;
    size_t dl = fp_strlen(dir_guest), nl = fp_strlen(name);
    int r = 0;
    if (dl + nl + 2 < FP_PATH_MAX) {
        if (dl == 1 && dir_guest[0] == '/') {
            full[0] = '/';
            fp_memcpy(full + 1, name, nl + 1);
        } else {
            fp_memcpy(full, dir_guest, dl);
            full[dl] = '/';
            fp_memcpy(full + dl + 1, name, nl + 1);
        }
        r = ov_is_whiteout(full);
    }
    ov_guard_release(&g, s);
    return r;
}

int fp_overlay_is_opaque(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest) return 0;
    if (ov_is_opaque(guest) || ov_marker_shadowed(guest)) return 1;
    int anc = ov_ancestor_state(guest);
    return anc == ANC_OPAQUE || anc == ANC_SHADOWED;
}
/* Precheck for overlay_merge_dirents(): dir_guest ancestor/own markers once,
 * plus whether upper/.fp-wh/<dir_guest> exists (absent -> no child marker).
 * Returns 1 when every lower child is hidden. */
int fp_overlay_merge_precheck(const char *dir_guest, FpScratch *s,
                              int *wh_dir_exists) {
    if (wh_dir_exists) *wh_dir_exists = 0;
    if (!g_cfg || !g_cfg->overlay_lower[0] || !dir_guest ||
        dir_guest[0] != '/' || !s)
        return 0;
    int hidden = ov_ancestor_state_s(dir_guest, s) != ANC_NONE;
    if (!hidden && (ov_marker_is_file_s(dir_guest, ".wh", s) ||
                    ov_marker_is_file_s(dir_guest, ".opaque", s)))
        hidden = 1;
    char *wh = s->ov_tmp1;
    struct fp_stat st;
    int wd = 0;
    /* Follow the final component like ov_marker_dir_exists_s_n(): per-entry
     * ov_marker_exists follows a symlinked marker dir, so NOFOLLOW here
     * would misreport wd=0 and leak whiteouted lower names. */
    if (dir_guest[1] == '\0') {
        if (ov_join(wh, FP_PATH_MAX, g_cfg->rootfs, "/.fp-wh") &&
            fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)wh, (long)&st, 0) == 0)
            wd = (st.st_mode & 0170000U) == 0040000U;
    } else if (ov_marker_path_n(dir_guest, fp_strlen(dir_guest), wh,
                                FP_PATH_MAX, "") &&
               fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)wh, (long)&st, 0) == 0) {
        wd = (st.st_mode & 0170000U) == 0040000U;
    }
    if (wh_dir_exists) *wh_dir_exists = wd;
    return hidden;
}

static int fp_overlay_whiteout_s(const char *guest, FpScratch *s) {
    /* Only mark when the lower tree has the object (no stale whiteouts for upper-only deletes). */
    char *lo = s->ov_tmp2;
    struct fp_stat lst;
    if (!ov_join(lo, FP_PATH_MAX, g_cfg->overlay_lower, guest))
        return -FP_ENAMETOOLONG;
    if (!ov_stat(lo, &lst, 0)) return 0;
    char *p = s->ov_tmp1;
    if (!ov_marker_path(guest, p, FP_PATH_MAX, ".wh")) return -FP_ENAMETOOLONG;
    char *whroot = s->ov_tmp2;  /* lo is dead past the stat above */
    size_t ul = fp_strlen(g_cfg->rootfs);
    if (ul + 8 >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
    fp_memcpy(whroot, g_cfg->rootfs, ul);
    fp_strcpy(whroot + ul, "/.fp-wh");
    long r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)whroot, 0700);
    if (r < 0 && r != -FP_EEXIST) return (int)r;
    size_t base = ul + 7;  /* end of "/.fp-wh" */
    for (size_t i = base; p[i]; i++) {
        if (p[i] == '/' && i > base) {
            p[i] = '\0';
            r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)p, 0700);
            p[i] = '/';
            if (r < 0 && r != -FP_EEXIST) return (int)r;
        }
    }
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)p,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (fd >= 0) { fp_sc1(FP_NR_close, fd); return 0; }
    return fd == -FP_EEXIST ? 0 : (int)fd;
}

int fp_overlay_whiteout(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/' ||
        fp_strcmp(guest, "/") == 0)
        return 0;
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return -FP_ENOMEM;
    int r = fp_overlay_whiteout_s(guest, s);
    ov_guard_release(&g, s);
    return r;
}

static int ov_remove_whiteout(const char *guest) {
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return -FP_ENOMEM;
    char *p = s->ov_tmp1;
    int r = 0;
    if (ov_marker_path(guest, p, FP_PATH_MAX, ".wh")) {
        long wr = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)p, 0);
        r = (wr == 0 || wr == -FP_ENOENT) ? 0 : (int)wr;
    }
    ov_guard_release(&g, s);
    return r;
}

int fp_overlay_clear_whiteout(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/') return 0;
    return ov_remove_whiteout(guest);
}

static int fp_overlay_mark_opaque_s(const char *guest, FpScratch *s) {
    char *p = s->ov_tmp1;
    if (!ov_marker_path(guest, p, FP_PATH_MAX, ".opaque"))
        return -FP_ENAMETOOLONG;
    char *whroot = s->ov_tmp2;
    size_t ul = fp_strlen(g_cfg->rootfs);
    if (ul + 8 >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
    fp_memcpy(whroot, g_cfg->rootfs, ul);
    fp_strcpy(whroot + ul, "/.fp-wh");
    long r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)whroot, 0700);
    if (r < 0 && r != -FP_EEXIST) return (int)r;
    size_t base = ul + 7;  /* end of "/.fp-wh" */
    for (size_t i = base; p[i]; i++) {
        if (p[i] == '/' && i > base) {
            p[i] = '\0';
            r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)p, 0700);
            p[i] = '/';
            if (r < 0 && r != -FP_EEXIST) return (int)r;
        }
    }
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)p,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (fd >= 0) { fp_sc1(FP_NR_close, fd); return 0; }
    return fd == -FP_EEXIST ? 0 : (int)fd;
}

int fp_overlay_mark_opaque(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/' ||
        fp_strcmp(guest, "/") == 0)
        return 0;
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return -FP_ENOMEM;
    int r = fp_overlay_mark_opaque_s(guest, s);
    ov_guard_release(&g, s);
    return r;
}

int fp_overlay_clear_opaque(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/') return 0;
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return -FP_ENOMEM;
    char *p = s->ov_tmp1;
    int r = 0;
    if (ov_marker_path(guest, p, FP_PATH_MAX, ".opaque")) {
        long wr = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)p, 0);
        r = (wr == 0 || wr == -FP_ENOENT) ? 0 : (int)wr;
    }
    ov_guard_release(&g, s);
    return r;
}

/* Invariant: existing upper object wins; markers hide lower objects only.
 * Test upper existence before consulting markers. */
int fp_overlay_gone(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/') return 0;
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return 1;
    char *up = s->ov_tmp1;
    int r;
    if (!ov_join(up, FP_PATH_MAX, g_cfg->rootfs, guest)) {
        r = 1;
    } else {
        struct fp_stat st;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)up, (long)&st,
                   FP_AT_SYMLINK_NOFOLLOW) == 0) {
            r = 0;
        } else {
            int anc = ov_ancestor_state(guest);
            if (anc == ANC_OPAQUE || anc == ANC_SHADOWED)
                r = 1;
            else if (!ov_marker_exists(guest))
                r = anc == ANC_WHITEOUT ? 1 : 0;
            else
                r = 1;
        }
    }
    ov_guard_release(&g, s);
    return r;
}

/* Publish tmp at dst without clobbering a winner: RENAME_NOREPLACE, else
 * linkat+unlinkat, else plain rename where both are unavailable (Android).
 * Returns 0 when dst exists (ours or competitor's), else negative errno. */
static int ov_publish_noreplace(int dfd1, const char *tmp, int dfd2,
                                const char *dst) {
    long r = fp_sc5(FP_NR_renameat2, dfd1, (long)tmp, dfd2, (long)dst, 1);
    if (r == 0) return 0;
    if (r == -FP_EEXIST) {
        fp_sc3(FP_NR_unlinkat, dfd1, (long)tmp, 0);
        return 0;
    }
    if (r != -FP_ENOSYS && r != -FP_EINVAL && r != -FP_EOPNOTSUPP)
        return (int)r;
    /* No RENAME_NOREPLACE (FUSE): linkat. */
    r = fp_sc5(FP_NR_linkat, dfd1, (long)tmp, dfd2, (long)dst, 0);
    if (r == 0 || r == -FP_EEXIST) {
        fp_sc3(FP_NR_unlinkat, dfd1, (long)tmp, 0);
        return 0;
    }
    if (r != -FP_EACCES && r != -FP_EPERM && r != -FP_EXDEV &&
        r != -FP_EINVAL && r != -FP_EOPNOTSUPP && r != -FP_ENOSYS)
        return (int)r;
    /* No hardlinks either (Android storage): plain rename, accepting replacement. */
    r = fp_sc4(FP_NR_renameat, dfd1, (long)tmp, dfd2, (long)dst);
    if (r == 0) return 0;
    return (int)r;
}

/* Strict no-replace publish: existing dst must surface -EEXIST.  tmp consumed on success. */
static int ov_publish_link_strict(const char *tmp, const char *dst) {
    long r = fp_sc5(FP_NR_renameat2, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)dst, 1);
    if (r == 0) return 0;
    if (r == -FP_EEXIST) return -FP_EEXIST;
    if (r != -FP_ENOSYS && r != -FP_EINVAL && r != -FP_EOPNOTSUPP) return (int)r;
    r = fp_sc5(FP_NR_linkat, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)dst, 0);
    if (r == 0) {
        (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
        return 0;
    }
    if (r == -FP_EEXIST) return -FP_EEXIST;
    if (r != -FP_EACCES && r != -FP_EPERM && r != -FP_EXDEV && r != -FP_EINVAL &&
        r != -FP_EOPNOTSUPP && r != -FP_ENOSYS)
        return (int)r;
    /* No hardlinks/RENAME_NOREPLACE (Android): refuse existing dst, else plain rename. */
    struct fp_stat st;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)dst, (long)&st,
               FP_AT_SYMLINK_NOFOLLOW) == 0)
        return -FP_EEXIST;
    r = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)dst);
    return (int)r;
}

static void ov_apply_times(int fd, const struct fp_stat *st) {
    struct fp_timespec ts[2];
    ts[0].tv_sec = st->fp_st_atime;
    ts[0].tv_nsec = (long)st->fp_st_atime_nsec;
    ts[1].tv_sec = st->fp_st_mtime;
    ts[1].tv_nsec = (long)st->fp_st_mtime_nsec;
    /* NULL pathname + flags 0 (futimens form): "" + AT_EMPTY_PATH is EINVAL. */
    (void)fp_sc4(FP_NR_utimensat, fd, 0, (long)ts, 0);
}

/* Copy regular file data: reflink clone, then copy_file_range, then read/write.
 * Fallbacks before first byte keep dest empty; sparse/odd files copy identically. */
static int ov_copy_fd_data(long in, long out, FpScratch *s) {
    long r = fp_sc3(FP_NR_ioctl, out, 0x40049409L /* FICLONE */, in);
    if (r == 0) return 0;
    (void)fp_sc2(FP_NR_ftruncate, out, 0);
    int64_t ioff = 0, ooff = 0;
    for (;;) {
        /* copy_file_range advances its in/out offsets itself; never add r. */
        r = fp_sc6(FP_NR_copy_file_range, in, (long)&ioff, out, (long)&ooff,
                   0x1000000L, 0);
        if (r == 0) return 0;
        if (r == -FP_EINTR) continue;
        if (r < 0) {
            if (ooff == 0 && (r == -FP_ENOSYS || r == -FP_EPERM ||
                              r == -FP_EINVAL || r == -FP_EXDEV ||
                              r == -FP_EOPNOTSUPP))
                break; /* unsupported: read/write fallback below */
            return (int)r;
        }
    }
    char *buf = s->ov_data;
    long cap = FP_PATH_MAX;
    long map = 0;
    struct fp_stat fst;
    if (fp_sc2(FP_NR_fstat, in, (long)&fst) == 0 &&
        (fst.st_mode & 0170000U) == 0100000U &&
        fst.st_size >= 65536) {
        /* 4.4-style read/write fallback stages through 64 KiB mmap (no stack buffer). */
        for (;;) {
            map = fp_sc6(FP_NR_mmap, 0, 65536,
                         FP_PROT_READ | FP_PROT_WRITE,
                         FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
            if (map != -FP_EINTR) break;
        }
        if (map > 0) { buf = (char *)map; cap = 65536; }
    }
    int err = 0;
    for (;;) {
        r = fp_sc3(FP_NR_read, in, (long)buf, cap);
        if (r == 0) break;
        if (r < 0) { if (r == -FP_EINTR) continue; err = (int)r; break; }
        long off = 0;
        while (off < r) {
            long w = fp_sc3(FP_NR_write, out, (long)(buf + off), r - off);
            if (w < 0) { if (w == -FP_EINTR) continue; err = (int)w; break; }
            if (w == 0) { err = -FP_EIO; break; }
            off += w;
        }
        if (err) break;
    }
    if (map > 0) (void)fp_sc2(FP_NR_munmap, map, 65536);
    return err;
}

/* Best-effort xattr carry-over after ov_copy_fd_data (ov_data free; never
 * touches live path buffers).  Values up to 4 KiB fit; name list shares
 * ov_data and is re-fetched before each name after fgetxattr overwrites it. */
static void ov_copy_xattrs(long in_fd, long out_fd, FpScratch *s) {
    char *list = s->ov_data;
    long ln = fp_sc3(FP_NR_flistxattr, in_fd, (long)list, FP_PATH_MAX);
    if (ln <= 0 || ln > FP_PATH_MAX) return;
    char name[256];  /* XATTR_NAME_MAX + NUL */
    size_t off = 0;
    int refetch = 0;
    while (off < (size_t)ln) {
        if (refetch) {
            ln = fp_sc3(FP_NR_flistxattr, in_fd, (long)list, FP_PATH_MAX);
            if (ln <= 0 || ln > FP_PATH_MAX || off >= (size_t)ln) break;
        }
        refetch = 1;
        const char *nm = list + off;
        size_t nlen = fp_strlen(nm) + 1;
        if (off + nlen > (size_t)ln) break;
        if (nlen > sizeof(name)) { off += nlen; continue; }
        fp_memcpy(name, nm, nlen);
        long vs = fp_sc4(FP_NR_fgetxattr, in_fd, (long)name, (long)list,
                         FP_PATH_MAX);
        if (vs >= 0 && vs <= FP_PATH_MAX)
            (void)fp_sc5(FP_NR_fsetxattr, out_fd, (long)name, (long)list,
                         (unsigned long)vs, 0);
        off += nlen;
    }
}

static uint32_t ov_temp_seq(void) {
    static uint32_t seq;
    return __atomic_add_fetch(&seq, 1U, __ATOMIC_RELAXED);
}

/* Temp name in target's parent (247-byte basename + suffix would overflow NAME_MAX). */
static int ov_sibling_tmp(char *out, size_t cap, const char *target) {
    long pid = fp_sc0(FP_NR_getpid);
    uint32_t n = ov_temp_seq();
    const char *slash = fp_strrchr(target, '/');
    if (!slash) {
        int r = fp_snprintf(out, cap, ".fp-cu.%ld.%u", pid, n);
        return (r < 0 || (size_t)r >= cap) ? -FP_ENAMETOOLONG : 0;
    }
    size_t plen = (size_t)(slash - target);
    if (plen >= cap) return -FP_ENAMETOOLONG;
    if (plen) fp_memcpy(out, target, plen);
    int r = fp_snprintf(out + plen, cap - plen, "/.fp-cu.%ld.%u", pid, n);
    if (r < 0 || (size_t)r >= cap - plen) return -FP_ENAMETOOLONG;
    return 0;
}

/* Copy-up provenance: upper/.fp-cu/<enc>.cu records lower/upper (dev,ino);
 * mode 12 distinguishes a genuine copy-up from unlinked+recreated names.
 * Reads fall back to legacy .fp-wh/<enc>.cu; writes only use .fp-cu. */
#define OV_CU_MAGIC 0x4f5643554f524947ULL
struct ov_cu_origin {
    uint64_t magic;
    uint64_t ldev, lino;
    uint64_t udev, uino;
};

static int ov_guest_from_lower(const char *lower, const char **guest, size_t *glen) {
    size_t ll = fp_strlen(g_cfg->overlay_lower);
    if (ll == 0) return 0;
    if (ll == 1 && g_cfg->overlay_lower[0] == '/') {
        if (lower[0] != '/' || lower[1] == '\0') return 0;
        *guest = lower;
        *glen = fp_strlen(lower);
        return 1;
    }
    if (fp_strncmp(lower, g_cfg->overlay_lower, ll) != 0) return 0;
    if (lower[ll] != '/' || lower[ll + 1] == '\0') return 0;
    *guest = lower + ll;
    *glen = fp_strlen(*guest);
    return 1;
}

static void ov_record_copyup_origin(const char *lower, const char *upper,
                                    const struct fp_stat *st, FpScratch *s) {
    const char *guest;
    size_t glen;
    if (!ov_guest_from_lower(lower, &guest, &glen)) return;
    struct fp_stat ust;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)upper, (long)&ust,
               FP_AT_SYMLINK_NOFOLLOW) != 0)
        return;
    char *p = s->ov_data;
    if (!ov_cu_path_n(guest, glen, p, FP_PATH_MAX, ".cu")) return;
    size_t base = fp_strlen(g_cfg->rootfs) + 7; /* rootfs/.fp-cu */
    if (base >= FP_PATH_MAX) return;
    char save = p[base];
    p[base] = '\0';
    long mr = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)p, 0700);
    p[base] = save;
    if (mr < 0 && mr != -FP_EEXIST) return;
    for (size_t i = base; p[i]; i++) {
        if (p[i] == '/' && i > base) {
            p[i] = '\0';
            mr = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)p, 0700);
            p[i] = '/';
            if (mr < 0 && mr != -FP_EEXIST) return;
        }
    }
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)p,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_TRUNC | FP_O_CLOEXEC, 0600);
    if (fd < 0) return;
    struct ov_cu_origin id;
    id.magic = OV_CU_MAGIC;
    id.ldev = (uint64_t)st->st_dev;
    id.lino = (uint64_t)st->st_ino;
    id.udev = (uint64_t)ust.st_dev;
    id.uino = (uint64_t)ust.st_ino;
    (void)fp_sc3(FP_NR_write, fd, (long)&id, (long)sizeof(id));
    fp_sc1(FP_NR_close, fd);
}

static int ov_read_cu_origin(const char *guest, const char *subdir,
                             struct ov_cu_origin *id, FpScratch *s) {
    char *p = s->ov_data;
    if (!ov_dir_path_n(guest, fp_strlen(guest), p, FP_PATH_MAX, ".cu", subdir))
        return 0;
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)p,
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (fd < 0) return 0;
    long n = fp_sc3(FP_NR_read, fd, (long)id, (long)sizeof(*id));
    fp_sc1(FP_NR_close, fd);
    return n == (long)sizeof(*id) && id->magic == OV_CU_MAGIC;
}

static int ov_copyup_origin_matches(const char *guest, const struct fp_stat *su,
                                    uint64_t ldev, uint64_t lino, FpScratch *s) {
    if (!guest) return 0;
    struct ov_cu_origin id;
    if (!ov_read_cu_origin(guest, OV_CU_SUBDIR, &id, s) &&
        !ov_read_cu_origin(guest, OV_WH_SUBDIR, &id, s))
        return 0;
    return id.ldev == ldev && id.lino == lino &&
           id.udev == (uint64_t)su->st_dev && id.uino == (uint64_t)su->st_ino;
}

static int ov_copy_up_file(const char *lower, const char *upper, const struct fp_stat *st,
                           FpScratch *s, int meta_only) {
    char *tmp = s->ov_tmp2;
    int tn = ov_sibling_tmp(tmp, FP_PATH_MAX, upper);
    if (tn < 0) return tn;
    long in = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)lower,
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (in < 0) return (int)in;
    long out = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                      FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (out < 0) { fp_sc1(FP_NR_close, in); return (int)out; }
    /* meta_only (O_TRUNC write-open): empty upper + lower metadata/xattrs (body truncated anyway). */
    int err = meta_only ? 0 : ov_copy_fd_data(in, out, s);
    if (!err) ov_copy_xattrs(in, out, s);
    fp_sc1(FP_NR_close, in);
    if (!err) {
        long rc = fp_sc2(FP_NR_fchmod, out, (long)(st->st_mode & 07777));
        if (rc != 0) err = (int)rc;
    }
    if (!err) ov_apply_times((int)out, st);
    fp_sc1(FP_NR_close, out);
    if (!err)
        err = ov_publish_noreplace(FP_AT_FDCWD, tmp, FP_AT_FDCWD, upper);
    if (err) fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
    return err;
}

/* Materialize directory chain path[0..total) (rootfs prefix len base): create
 * missing dirs 0700, temporarily widen existing ones lacking 0700.  Record in
 * rec[] (root->deep); caller MUST call ov_chain_restore() unconditionally. */
#define OV_CHAIN_MAX 64
#define OV_CHAIN_CREATED 0x80000000U
struct ov_chain_rec {
    uint32_t pos;
    uint32_t mode;
};

static int ov_chain_make(char *path, size_t total, size_t base,
                         struct ov_chain_rec *rec, int *nrec) {
    *nrec = 0;
    for (size_t i = base + 1; i <= total; i++) {
        if (i < total && path[i] != '/') continue;
        char save = path[i];
        path[i] = '\0';
        struct fp_stat st;
        long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)path,
                         (long)&st, FP_AT_SYMLINK_NOFOLLOW);
        if (sr == 0) {
            if ((st.st_mode & 0170000U) != 0040000U) {
                path[i] = save;
                return -FP_ENOTDIR;
            }
        } else if (sr == -FP_ENOENT) {
            long mr = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)path, 0700);
            if (mr == 0) {
                if (*nrec >= OV_CHAIN_MAX) {
                    path[i] = save;
                    return -FP_ENAMETOOLONG;
                }
                rec[(*nrec)++] = (struct ov_chain_rec){
                    (uint32_t)i, OV_CHAIN_CREATED };
                path[i] = save;
                continue;
            }
            if (mr != -FP_EEXIST) {
                path[i] = save;
                return (int)mr;
            }
            sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)path,
                        (long)&st, FP_AT_SYMLINK_NOFOLLOW);
            if (sr != 0 || (st.st_mode & 0170000U) != 0040000U) {
                path[i] = save;
                return sr == 0 ? -FP_ENOTDIR : (int)sr;
            }
        } else {
            path[i] = save;
            return (int)sr;
        }
        uint32_t mode = st.st_mode & 07777;
        if ((mode & 0700) != 0700) {
            if (*nrec >= OV_CHAIN_MAX) {
                path[i] = save;
                return -FP_ENAMETOOLONG;
            }
            long cr = fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)path,
                             (long)(mode | 0700), 0);
            if (cr != 0) {
                path[i] = save;
                return (int)cr;
            }
            rec[(*nrec)++] = (struct ov_chain_rec){ (uint32_t)i, mode };
        }
        path[i] = save;
    }
    return 0;
}

static void ov_chain_restore(char *path, const struct ov_chain_rec *rec,
                             int nrec, size_t base, char *lowbuf) {
    for (int k = nrec - 1; k >= 0; k--) {
        size_t i = rec[k].pos;
        char save = path[i];
        path[i] = '\0';
        uint32_t m = rec[k].mode;
        if (m & OV_CHAIN_CREATED) {
            m &= ~OV_CHAIN_CREATED;
            int have = 0;
            if (g_cfg->overlay_lower[0] && i > base && path[base] == '/') {
                int ln = fp_snprintf(lowbuf, FP_PATH_MAX, "%s%s",
                                     g_cfg->overlay_lower, path + base);
                struct fp_stat lst;
                if (ln > 0 && ln < FP_PATH_MAX &&
                    fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)lowbuf,
                           (long)&lst, FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                    (lst.st_mode & 0170000U) == 0040000U) {
                    m = lst.st_mode & 07777;
                    have = 1;
                }
            }
            if (have)
                (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)path,
                             (long)m, 0);
        } else {
            (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)path,
                         (long)(m & 07777), 0);
        }
        path[i] = save;
    }
}

/* Data-safety gate: metadata-only O_TRUNC copy-up only when the open can
 * succeed; otherwise EACCES after truncation would destroy guest data.
 * fake_id0 root is widened by DAC override at open time. */
static int ov_can_trunc(const char *lo) {
    if (g_cfg->fake_id0 && g_state.euid == 0 && g_state.fsuid == 0)
        return 1;
    return fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)lo, 2 /* W_OK */) == 0;
}

static int ov_copy_up(const char *lower, const char *upper,
                      const struct fp_stat *st, FpScratch *s, int meta_only) {
    char *up = s->ov_tmp1;
    size_t ul = fp_strlen(upper);
    if (ul + 1 >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
    const char *slash = fp_strrchr(upper, '/');
    size_t plen = slash ? (size_t)(slash - upper) : 0;
    size_t base = fp_strlen(g_cfg->rootfs);
    struct ov_chain_rec rec[OV_CHAIN_MAX];
    int nrec = 0;
    int rc = 0;
    if (plen > 0) {
        if (plen >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
        fp_memcpy(up, upper, plen);
        up[plen] = '\0';
        if (plen > base && fp_strcmp(up, g_cfg->rootfs) != 0)
            rc = ov_chain_make(up, plen, base, rec, &nrec);
    }
    if (rc == 0) {
        if ((st->st_mode & 0170000U) == 0040000U) {
            long r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)upper, 0700);
            if (r == 0) {
                /* Exact lower mode (OR-ing 0700 would make 0555 permanently 0755). */
                (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)upper,
                             (long)(st->st_mode & 07777), 0);
                rc = 0;
            }
            /* EEXIST: a pre-existing upper dir keeps its own mode. */
            else rc = r == -FP_EEXIST ? 0 : (int)r;
        } else if ((st->st_mode & 0170000U) == 0100000U) {
            rc = ov_copy_up_file(lower, upper, st, s, meta_only);
        } else if ((st->st_mode & 0170000U) == 0120000U) {
            char *tgt = s->ov_tmp2;
            long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)lower,
                            (long)tgt, FP_PATH_MAX - 1);
            if (n <= 0) rc = -FP_EIO;
            else {
                tgt[n] = '\0';
                long r = fp_sc3(FP_NR_symlinkat, (long)tgt, FP_AT_FDCWD, (long)upper);
                rc = r == 0 || r == -FP_EEXIST ? 0 : (int)r;
            }
        } else if ((st->st_mode & 0170000U) == 0010000U) {
            long r = fp_sc4(FP_NR_mknodat, FP_AT_FDCWD, (long)upper,
                            (long)(st->st_mode & 0177777U), (long)st->st_rdev);
            rc = r == 0 || r == -FP_EEXIST ? 0 : (int)r;
        }
    }
    /* Unconditional epilogue: restore widened/created ancestors on success or error. */
    if (nrec > 0)
        ov_chain_restore(up, rec, nrec, base, s->ov_data);
    if (rc == 0)
        ov_record_copyup_origin(lower, upper, st, s);
    return rc;
}

static __attribute__((noinline)) int ov_copy_symlink_at(int lfd, int ufd,
                                                        const char *name, FpScratch *s) {
    char *tgt = s->ov_tmp2;
    long n = fp_sc4(FP_NR_readlinkat, lfd, (long)name, (long)tgt,
                    FP_PATH_MAX - 1);
    if (n < 0) return (int)n;
    tgt[n] = '\0';
    long r = fp_sc3(FP_NR_symlinkat, (long)tgt, ufd, (long)name);
    return r == 0 || r == -FP_EEXIST ? 0 : (int)r;
}

static __attribute__((noinline)) int ov_copy_file_at(int lfd, int ufd,
                                                     const char *name,
                                                     const struct fp_stat *st, FpScratch *s) {
    static uint32_t seq;
    uint32_t n = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
    long pid = fp_sc0(FP_NR_getpid);
    char tmp[64];
    if (fp_snprintf(tmp, sizeof(tmp), ".fp-cu.%ld.%u", pid, n) >= (int)sizeof(tmp))
        return -FP_ENAMETOOLONG;
    long in = fp_sc4(FP_NR_openat, lfd, (long)name,
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (in < 0) return (int)in;
    long out = fp_sc4(FP_NR_openat, ufd, (long)tmp,
                      FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (out < 0) { fp_sc1(FP_NR_close, in); return (int)out; }
    int err = ov_copy_fd_data(in, out, s);
    if (!err) ov_copy_xattrs(in, out, s);
    fp_sc1(FP_NR_close, in);
    if (!err) {
        long rc = fp_sc2(FP_NR_fchmod, out, (long)(st->st_mode & 07777));
        if (rc != 0) err = (int)rc;
    }
    if (!err) ov_apply_times((int)out, st);
    fp_sc1(FP_NR_close, out);
    if (!err)
        err = ov_publish_noreplace(ufd, tmp, ufd, name);
    if (err) fp_sc3(FP_NR_unlinkat, ufd, (long)tmp, 0);
    return err;
}

/* guest/glen track the directory's guest path so whiteouted children are
 * skipped (copying them would resurrect deleted files); glen==0 disables. */
static __attribute__((noinline)) int ov_copy_tree_at(int lfd, int ufd, int depth,
                                                     char *guest, size_t glen, FpScratch *s) {
    if (depth > 64) return -FP_ELOOP;
    /* 512 B: a 255-byte name needs a 280-byte dirent64 record. */
    char buf[512];
    for (;;) {
        long dn = fp_sc3(FP_NR_getdents64, lfd, (long)buf, sizeof(buf));
        if (dn == 0) return 0;
        if (dn < 0) return (int)dn;
        size_t off = 0;
        while (off + 20 <= (size_t)dn) {
            struct fp_linux_dirent64 *d =
                (struct fp_linux_dirent64 *)(buf + off);
            size_t rl = d->d_reclen;
            if (rl < 20 || off + rl > (size_t)dn) return -FP_EIO;
            off += rl;
            const char *nm = d->d_name;
            if (fp_strcmp(nm, ".") == 0 || fp_strcmp(nm, "..") == 0)
                continue;
            size_t save_len = glen;
            if (glen > 0) {
                size_t nlen = fp_strlen(nm);
                if (glen + 1 + nlen >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
                guest[glen] = '/';
                fp_memcpy(guest + glen + 1, nm, nlen + 1);
                glen = glen + 1 + nlen;
                if (ov_marker_exists(guest) && !ov_marker_shadowed(guest)) {
                    guest[save_len] = '\0';
                    glen = save_len;
                    continue;
                }
            }
            struct fp_stat cst;
            long sr = fp_sc4(FP_NR_newfstatat, lfd, (long)nm, (long)&cst,
                             FP_AT_SYMLINK_NOFOLLOW);
            if (sr < 0) return (int)sr;
            unsigned type = cst.st_mode & 0170000U;
            /* Mixed dir: existing upper child wins (not overwritten); upper dir recurses. */
            struct fp_stat ust;
            int uex = fp_sc4(FP_NR_newfstatat, ufd, (long)nm, (long)&ust,
                             FP_AT_SYMLINK_NOFOLLOW) == 0;
            if (uex && ((ust.st_mode & 0170000U) != 0040000U ||
                        type != 0040000U)) {
                if (save_len > 0) { guest[save_len] = '\0'; glen = save_len; }
                continue;
            }
            int r;
            if (type == 0040000U) {
                r = (int)fp_sc3(FP_NR_mkdirat, ufd, (long)nm, 0700);
                if (r < 0 && r != -FP_EEXIST) return r;
                /* Existing upper dir keeps guest mode: widen to 0700 before
                 * openat(cu), restore after (or on error).  Fresh dir gets lower
                 * mode after recursion; opaque dir skips recursion. */
                uint32_t save_mode = 0;
                int restore_mode = 0;
                if (uex) {
                    save_mode = ust.st_mode & 07777;
                    if ((save_mode & 0700) != 0700) {
                        (void)fp_sc4(FP_NR_fchmodat, ufd, (long)nm,
                                     (long)(save_mode | 0700), 0);
                        restore_mode = 1;
                    }
                }
                long cl = fp_sc4(FP_NR_openat, lfd, (long)nm,
                                 FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
                if (cl < 0) {
                    if (restore_mode)
                        (void)fp_sc4(FP_NR_fchmodat, ufd, (long)nm,
                                     (long)save_mode, 0);
                    return (int)cl;
                }
                long cu = fp_sc4(FP_NR_openat, ufd, (long)nm,
                                 FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
                if (cu < 0) {
                    if (restore_mode)
                        (void)fp_sc4(FP_NR_fchmodat, ufd, (long)nm,
                                     (long)save_mode, 0);
                    fp_sc1(FP_NR_close, cl);
                    return (int)cu;
                }
                if (uex && (ov_is_opaque(guest) || ov_marker_shadowed(guest))) {
                    if (restore_mode)
                        (void)fp_sc2(FP_NR_fchmod, cu, (long)save_mode);
                    fp_sc1(FP_NR_close, cu);
                    fp_sc1(FP_NR_close, cl);
                    r = 0;
                } else {
                    r = ov_copy_tree_at((int)cl, (int)cu, depth + 1,
                                        guest, glen, s);
                    if (restore_mode)
                        (void)fp_sc2(FP_NR_fchmod, cu, (long)save_mode);
                    else if (!uex) {
                        /* Fresh nested dir: set lower mode even on failure. */
                        (void)fp_sc2(FP_NR_fchmod, cu,
                                     (long)(cst.st_mode & 07777));
                        if (r == 0)
                            (void)fp_overlay_clear_opaque(guest);
                    }
                    fp_sc1(FP_NR_close, cu);
                    fp_sc1(FP_NR_close, cl);
                }
                if (r < 0) return r;
            } else if (type == 0100000U) {
                r = ov_copy_file_at(lfd, ufd, nm, &cst, s);
                if (r < 0) return r;
            } else if (type == 0120000U) {
                r = ov_copy_symlink_at(lfd, ufd, nm, s);
                if (r < 0) return r;
            } else if (type == 0010000U) {
                /* FIFOs are recreatable; sockets/devices must not be copied up. */
                r = (int)fp_sc4(FP_NR_mknodat, ufd, (long)nm,
                                (long)cst.st_mode, (long)cst.st_rdev);
                if (r < 0 && r != -FP_EEXIST) return r;
            } else if (type == 0140000U || type == 0020000U ||
                       type == 0060000U) {
                /* sockets/devices: intentionally not copied up */
            } else {
                r = (int)fp_sc4(FP_NR_mknodat, ufd, (long)nm,
                                (long)cst.st_mode, (long)cst.st_rdev);
                if (r < 0 && r != -FP_EEXIST) return r;
            }
            if (save_len > 0) { guest[save_len] = '\0'; glen = save_len; }
        }
    }
}

static int ov_copy_up_dir_tree(const char *lower, const char *upper,
                               const struct fp_stat *st, FpScratch *s) {
    struct fp_stat pre;
    int existed = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)upper,
                         (long)&pre, FP_AT_SYMLINK_NOFOLLOW) == 0;
    int r = ov_copy_up(lower, upper, st, s, 0);
    if (r < 0) return r;
    /* Capture root's target mode (guest-set if existing, lower if fresh); widen
     * to 0700 before openat(ufd), restore unconditionally after recursion. */
    uint32_t final_mode = 0;
    int have_mode = 0;
    {
        struct fp_stat cur;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)upper, (long)&cur,
                   FP_AT_SYMLINK_NOFOLLOW) == 0 &&
            (cur.st_mode & 0170000U) == 0040000U) {
            final_mode = cur.st_mode & 07777;
            have_mode = 1;
            if ((final_mode & 0700) != 0700)
                (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)upper,
                             (long)(final_mode | 0700), 0);
        }
    }
    long lfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)lower,
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (lfd < 0) {
        if (have_mode)
            (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)upper,
                         (long)final_mode, 0);
        return (int)lfd;
    }
    long ufd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)upper,
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (ufd < 0) {
        fp_sc1(FP_NR_close, lfd);
        if (have_mode)
            (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)upper,
                         (long)final_mode, 0);
        return (int)ufd;
    }
    /* Guest path = lower path minus overlay_lower prefix (scratch, no 4 KiB stack). */
    char *guest = s->ov_guest;
    size_t glen = 0;
    guest[0] = '\0';
    size_t ll = fp_strlen(g_cfg->overlay_lower);
    if (fp_memcmp(lower, g_cfg->overlay_lower, ll) == 0 && lower[ll] == '/') {
        fp_strcpy(guest, lower + ll);
        glen = fp_strlen(guest);
    }
    if (guest[0]) {
        if (existed && (ov_is_opaque(guest) || ov_marker_shadowed(guest) ||
                        ov_lower_hidden_ancestor(guest))) {
            /* Opaque dir: lower children stay deleted, nothing to copy up. */
            if (have_mode)
                (void)fp_sc2(FP_NR_fchmod, ufd, (long)final_mode);
            fp_sc1(FP_NR_close, ufd);
            fp_sc1(FP_NR_close, lfd);
            return 0;
        }
        if (!existed)
            (void)fp_overlay_clear_opaque(guest);
    }
    r = ov_copy_tree_at((int)lfd, (int)ufd, 0, guest, glen, s);
    if (have_mode)
        (void)fp_sc2(FP_NR_fchmod, ufd, (long)final_mode);
    else if (!existed)
        (void)fp_sc2(FP_NR_fchmod, ufd, (long)(st->st_mode & 07777));
    if (r == 0 && !existed)
        (void)fp_overlay_clear_opaque(guest);
    fp_sc1(FP_NR_close, ufd);
    fp_sc1(FP_NR_close, lfd);
    return r;
}

/* 1 if lower dir has a whiteout-visible child, 0 if empty/hidden, else negative errno. */
static int ov_lower_dir_visible_s(const char *dir_guest, const char *lower_dir,
                                  FpScratch *s) {
    /* An opaque dir hides every lower child: none are guest-visible. */
    if (ov_is_opaque(dir_guest) || ov_marker_shadowed(dir_guest) ||
        ov_lower_hidden_ancestor(dir_guest)) return 0;
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)lower_dir,
                     FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (fd < 0) return (int)fd;
    char buf[512];
    int result = 0;
    for (;;) {
        long n = fp_sc3(FP_NR_getdents64, fd, (long)buf, sizeof(buf));
        if (n < 0) { result = (int)n; break; }
        if (n == 0) break;
        size_t off = 0;
        while (off + 20 <= (size_t)n) {
            struct fp_linux_dirent64 *d =
                (struct fp_linux_dirent64 *)(buf + off);
            size_t rl = d->d_reclen;
            if (rl < 20 || off + rl > (size_t)n) {
                result = -FP_EIO;
                break;
            }
            off += rl;
            const char *nm = d->d_name;
            if (fp_strcmp(nm, ".") == 0 || fp_strcmp(nm, "..") == 0)
                continue;
            char *child = s->ov_tmp2;
            int cn;
            if (dir_guest[0] == '/' && dir_guest[1] == '\0')
                cn = fp_snprintf(child, FP_PATH_MAX, "/%s", nm);
            else
                cn = fp_snprintf(child, FP_PATH_MAX, "%s/%s",
                                 dir_guest, nm);
            if (cn >= FP_PATH_MAX || !ov_marker_exists(child) ||
                ov_marker_shadowed(child)) {
                result = 1;
                break;
            }
        }
        if (result != 0) break;
    }
    fp_sc1(FP_NR_close, fd);
    return result;
}

static int ov_lower_dir_has_visible_entries(const char *dir_guest,
                                            const char *lower_dir) {
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return 1;  /* assume visible: rmdir fails ENOTEMPTY */
    int r = ov_lower_dir_visible_s(dir_guest, lower_dir, s);
    ov_guard_release(&g, s);
    return r;
}

/* Merged-view emptiness: visible child in upper (excluding .fp-wh/.fp-cu) or
 * lower (not hidden); errors answer 0 so the host kernel decides. */
int fp_overlay_dir_has_visible_children(const char *guest, FpScratch *s) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/' || !s) return 0;
    char *up = s->ov_tmp1;
    char *dbuf = s->ov_data;
    if (ov_join(up, FP_PATH_MAX, g_cfg->rootfs, guest)) {
        long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)up,
                          FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
        if (dfd >= 0) {
            int found = 0;
            long rn;
            while (!found &&
                   (rn = fp_sc3(FP_NR_getdents64, dfd, (long)dbuf,
                                (long)FP_PATH_MAX)) > 0) {
                for (long off = 0;
                     off + (long)sizeof(struct fp_linux_dirent64) <= rn;) {
                    struct fp_linux_dirent64 *de =
                        (struct fp_linux_dirent64 *)(dbuf + off);
                    if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                        off + (long)de->d_reclen > rn)
                        break;
                    if (fp_strcmp(de->d_name, ".") != 0 &&
                        fp_strcmp(de->d_name, "..") != 0 &&
                        fp_strcmp(de->d_name, ".fp-wh") != 0 &&
                        fp_strcmp(de->d_name, ".fp-cu") != 0)
                        found = 1;
                    off += (long)de->d_reclen;
                }
            }
            fp_sc1(FP_NR_close, dfd);
            if (found) return 1;
        }
    }
    /* ov_lo, not ov_tmp1: _s preamble marker checks borrow ov_tmp1.  Direct
     * _s variant avoids the wrapper's assume-visible slot fallback. */
    char *lo = s->ov_lo;
    if (!ov_join(lo, FP_PATH_MAX, g_cfg->overlay_lower, guest)) return 0;
    return ov_lower_dir_visible_s(guest, lo, s) > 0 ? 1 : 0;
}
/* Delete lower-only object via whiteout (no copy-up); 0 lets host syscall proceed. */
int fp_overlay_delete_lower(const char *guest, int flags) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/' ||
        fp_strcmp(guest, "/") == 0)
        return 0;
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return 0;
    char *up = s->ov_tmp1, *lo = s->ov_data;
    if (!ov_join(up, FP_PATH_MAX, g_cfg->rootfs, guest) ||
        !ov_join(lo, FP_PATH_MAX, g_cfg->overlay_lower, guest)) {
        ov_guard_release(&g, s);
        return -FP_ENAMETOOLONG;
    }
    struct fp_stat su, sl;
    if (ov_stat(up, &su, 0)) {
        ov_guard_release(&g, s);
        return 0;
    }
    if (ov_lower_hidden_ancestor(guest) || ov_marker_exists(guest)) {
        ov_guard_release(&g, s);
        return -FP_ENOENT;
    }
    if (!ov_stat(lo, &sl, 0)) {
        ov_guard_release(&g, s);
        return 0;
    }
    int isdir = (sl.st_mode & 0170000U) == 0040000U;
    int handled = 0;
    if (flags & FP_AT_REMOVEDIR) {
        if (!isdir) {
            ov_guard_release(&g, s);
            return -FP_ENOTDIR;
        }
        int vis = ov_lower_dir_has_visible_entries(guest, lo);
        if (vis < 0) {
            ov_guard_release(&g, s);
            return vis;
        }
        if (vis) {
            ov_guard_release(&g, s);
            return -FP_ENOTEMPTY;
        }
        handled = 1;
    } else if (isdir) {
        ov_guard_release(&g, s);
        return -FP_EISDIR;
    } else {
        handled = 1;
    }
    (void)handled;
    int wr = fp_overlay_whiteout(guest);
    ov_guard_release(&g, s);
    return wr < 0 ? wr : 1;
}

/* Ensure guest-visible parent exists and its upper chain is materialized
 * (lower-only parents copied up); missing parent stays ENOENT. */
static int ov_ensure_upper_parents(const char *guest, const char *up) {
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return -FP_ENOMEM;
    const char *slash = fp_strrchr(guest, '/');
    int r;
    if (!slash) {
        ov_guard_release(&g, s);
        return -FP_EINVAL;
    }
    size_t plen = (size_t)(slash - guest);
    size_t base = fp_strlen(g_cfg->rootfs);
    long mr = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)g_cfg->rootfs, 0700);
    if (mr < 0 && mr != -FP_EEXIST) {
        ov_guard_release(&g, s);
        return (int)mr;
    }
    if (plen == 0) {
        ov_guard_release(&g, s);
        return 0;
    }
    char *par = s->ov_guest;
    if (plen >= FP_PATH_MAX) {
        ov_guard_release(&g, s);
        return -FP_ENAMETOOLONG;
    }
    fp_memcpy(par, guest, plen);
    par[plen] = '\0';
    char *upar = s->ov_tmp1, *lpar = s->ov_data;
    struct fp_stat st;
    if (!ov_join(upar, FP_PATH_MAX, g_cfg->rootfs, par) ||
        !ov_join(lpar, FP_PATH_MAX, g_cfg->overlay_lower, par)) {
        ov_guard_release(&g, s);
        return -FP_ENAMETOOLONG;
    }
    r = 0;
    if (ov_stat(upar, &st, 0)) {
        if ((st.st_mode & 0170000U) != 0040000U) r = -FP_ENOTDIR;
    } else if (ov_is_whiteout(par)) {
        /* Marker-hidden lower parent must not be resurrected. */
        r = -FP_ENOENT;
    } else if (!ov_stat(lpar, &st, 1)) {
        r = -FP_ENOENT;
    } else if ((st.st_mode & 0170000U) != 0040000U) {
        r = -FP_ENOTDIR;
    } else {
        size_t total = base + plen;
        if (total >= FP_PATH_MAX) {
            r = -FP_ENAMETOOLONG;
        } else {
            char *tmp = s->ov_tmp2;
            fp_memcpy(tmp, up, total);
            tmp[total] = '\0';
            struct ov_chain_rec rec[OV_CHAIN_MAX];
            int nrec = 0;
            r = ov_chain_make(tmp, total, base, rec, &nrec);
            /* Restore widened/created ancestors regardless of r (deepest first). */
            if (nrec > 0)
                ov_chain_restore(tmp, rec, nrec, base, upar);
        }
    }
    ov_guard_release(&g, s);
    return r;
}

/* Preferred detached-temp fd floor: clear of guest fds unless RLIMIT_NOFILE is small. */
static int ov_tmp_fd_min(void) {
    uint32_t lim = g_cfg ? g_cfg->rlim_nofile : 0;
    if (lim == 0 || lim > (uint32_t)FP_FD_CACHE_MIN)
        return FP_FD_CACHE_MIN;
    if (lim > (uint32_t)(FP_FD_CACHE_SZ + 8))
        return (int)(lim - FP_FD_CACHE_SZ);
    if (lim > 8)
        return (int)(lim - 8);
    return 0;
}

/* Per-thread detached regular file target for fd-based metadata ops when the
 * named path must not be resurrected/mutated: created under upper/.fp-cu,
 * unlinked immediately, kept CLOEXEC at a high fd.  Revalidated by unique
 * deleted-name tag before reuse (guest close_range may close it). */
static int ov_tmp_fd_get(FpScratch *s) {
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (!sl) {
        (void)ov_mode_slot();
        sl = ov_find_my_slot();
    }
    if (!sl) return -FP_EMFILE;
    long pid = fp_sc0(FP_NR_getpid);
    int fd1 = __atomic_load_n(&sl->tmp_fd, __ATOMIC_ACQUIRE);
    if (fd1 > 0) {
        int fd = fd1 - 1;
        uint32_t id = __atomic_load_n(&sl->tmp_id, __ATOMIC_RELAXED);
        char tag[64];
        fp_snprintf(tag, sizeof(tag), ".fp-cu-tmp.%ld.%u", pid, id);
        char *link = s->ov_tmp1;
        fp_snprintf(link, FP_PATH_MAX, "/proc/self/fd/%d", fd);
        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)link,
                        (long)s->ov_data, FP_PATH_MAX - 1);
        if (fd >= 0 && n > 0 && n < FP_PATH_MAX) {
            s->ov_data[n] = '\0';
            if (fp_strstr(s->ov_data, tag) != NULL)
                return fd;
        }
        /* Stale (closed/reused) or inherited across fork: drop reference, do not close. */
        __atomic_store_n(&sl->tmp_fd, 0, __ATOMIC_RELEASE);
    }
    size_t ul = fp_strlen(g_cfg->rootfs);
    if (ul + 8 >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
    char *whdir = s->ov_tmp1;
    fp_memcpy(whdir, g_cfg->rootfs, ul);
    fp_strcpy(whdir + ul, OV_CU_SUBDIR);
    long mr = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)whdir, 0700);
    if (mr < 0 && mr != -FP_EEXIST) return (int)mr;
    uint32_t id = ov_temp_seq();
    char *tmp = s->ov_tmp2;
    int tn = fp_snprintf(tmp, FP_PATH_MAX, "%s/.fp-cu-tmp.%ld.%u",
                         whdir, pid, id);
    if (tn < 0 || tn >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
    long raw = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                      FP_O_RDWR | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (raw < 0) return (int)raw;
    (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
    int min = ov_tmp_fd_min();
    long fd = fp_sc3(FP_NR_fcntl, raw, FP_F_DUPFD_CLOEXEC, min);
    if (fd == -FP_EINVAL && min != 0)
        fd = fp_sc3(FP_NR_fcntl, raw, FP_F_DUPFD_CLOEXEC, 0);
    if (fd < 0) {
        /* No spare fd under the limit: keep the CLOEXEC temp fd itself. */
        fd = raw;
        raw = -1;
    }
    if (raw >= 0) fp_sc1(FP_NR_close, raw);
    __atomic_store_n(&sl->tmp_id, id, __ATOMIC_RELAXED);
    __atomic_store_n(&sl->tmp_fd, (int)fd + 1, __ATOMIC_RELEASE);
    return (int)fd;
}

/* Record whether the latest mode-12 mapping used the detached temp. */
static void ov_set_tmp_detached(int on) {
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (sl)
        __atomic_store_n(&sl->tmp_detached, on, __ATOMIC_RELEASE);
}

/* Invalidate detached-temp result when mapping resolves to a normal upper path. */
void fp_overlay_tmp_detached_clear(void) {
    ov_set_tmp_detached(0);
}

/* Latest mode-12 detached temp fd on this thread (host_out empty), or -1 for
 * a normal upper path.  Owned by overlay.c: callers must not close it and
 * must use it before the next fd mapping on this thread. */
int fp_overlay_tmp_fd(void) {
    if (!ov_active()) return -1;
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (!sl || !__atomic_load_n(&sl->tmp_detached, __ATOMIC_ACQUIRE))
        return -1;
    int fd1 = __atomic_load_n(&sl->tmp_fd, __ATOMIC_ACQUIRE);
    if (fd1 <= 0) return -1;
    int fd = fd1 - 1;
    return fd >= 0 ? fd : -1;
}

/* Mode 12 fallback: copy lower object into detached temp (no upper entry; removed
 * names stay ENOENT, replacements untouched). */
static int ov_mode12_temp(const char *lower, const struct fp_stat *st,
                          int have_lower, char *host_out, FpScratch *s) {
    /* Only regular files copy into detached temp; others stay ENOENT. */
    if (have_lower && st && (st->st_mode & 0170000U) != 0100000U)
        return -FP_ENOENT;
    int fd = ov_tmp_fd_get(s);
    if (fd < 0) return fd;
    if (have_lower && st && (st->st_mode & 0170000U) == 0100000U) {
        long in = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)lower,
                         FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (in < 0) return (int)in;
        /* ftruncate(0) keeps offset; reset so reused temp copies from 0. */
        long tr = fp_sc2(FP_NR_ftruncate, fd, 0);
        long ls = tr == 0 ? fp_sc3(FP_NR_lseek, fd, 0, FP_SEEK_SET) : 0;
        if (tr != 0 || ls < 0) {
            fp_sc1(FP_NR_close, in);
            return tr != 0 ? (int)tr : (int)ls;
        }
        int err = ov_copy_fd_data(in, fd, s);
        if (!err) ov_copy_xattrs(in, fd, s);
        fp_sc1(FP_NR_close, in);
        if (err) return err;
        long rc = fp_sc2(FP_NR_fchmod, fd, (long)(st->st_mode & 07777));
        if (rc != 0) return (int)rc;
        ov_apply_times(fd, st);
    }
    host_out[0] = '\0';
    ov_set_tmp_detached(1);
    return 1;
}

/* Link anonymous regular fd at upper dst: copy into sibling temp (s->ov_tmp1)
 * and strict-no-replace publish (linkat AT_EMPTY_PATH ENOENT on <6.9 without
 * CAP_DAC_READ_SEARCH).  s->ov_data is copy buffer; returns 0/-FP_EEXIST/-errno. */
int fp_overlay_link_fd(int fd, const char *dst, FpScratch *s) {
    if (fd < 0 || !dst || !dst[0] || !s) return -FP_EINVAL;
    struct fp_stat st;
    long fr = fp_sc2(FP_NR_fstat, fd, (long)&st);
    if (fr != 0) return (int)fr;
    if (!FP_S_ISREG(st.st_mode)) return -FP_EINVAL;
    const char *slash = fp_strrchr(dst, '/');
    if (!slash) return -FP_EINVAL;
    size_t plen = (size_t)(slash - dst);
    if (plen >= FP_PATH_MAX - 32) return -FP_ENAMETOOLONG;
    char *tmp = s->ov_tmp1;
    if (plen > 0) fp_memcpy(tmp, dst, plen);
    int tn;
    if (plen == 0)
        tn = fp_snprintf(tmp, FP_PATH_MAX, "/.fp-cu.%ld.%u", fp_sc0(FP_NR_getpid),
                         ov_temp_seq());
    else
        tn = fp_snprintf(tmp + plen, FP_PATH_MAX - plen, "/.fp-cu.%ld.%u",
                         fp_sc0(FP_NR_getpid), ov_temp_seq());
    if (tn < 0 || (size_t)tn >= FP_PATH_MAX - plen) return -FP_ENAMETOOLONG;
    struct fp_stat dstst;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)dst, (long)&dstst,
               FP_AT_SYMLINK_NOFOLLOW) == 0)
        return -FP_EEXIST;
    long out = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                      FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (out < 0) return (int)out;
    long src = fd;
    int opened_src = 0;
    long fl = fp_sc3(FP_NR_fcntl, fd, FP_F_GETFL, 0);
    if (fl >= 0 && (fl & FP_O_ACCMODE) == FP_O_WRONLY) {
        int sn = fp_snprintf(s->ov_tmp2, FP_PATH_MAX, "/proc/self/fd/%ld", src);
        long rsrc = -FP_ENAMETOOLONG;
        if (sn >= 0 && sn < FP_PATH_MAX)
            rsrc = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->ov_tmp2,
                          FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (rsrc < 0) {
            fp_sc1(FP_NR_close, out);
            (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
            return (int)rsrc;
        }
        src = rsrc;
        opened_src = 1;
    }
    int err = 0;
    long off = 0;
    char *buf = s->ov_data;
    for (;;) {
        long r = fp_sc4(FP_NR_pread64, src, (long)buf, FP_PATH_MAX, off);
        if (r == 0) break;
        if (r < 0) {
            if (r == -FP_EINTR) continue;
            err = (int)r;
            break;
        }
        long w = 0;
        while (w < r) {
            long n = fp_sc3(FP_NR_write, out, (long)(buf + w), r - w);
            if (n < 0) {
                if (n == -FP_EINTR) continue;
                err = (int)n;
                break;
            }
            w += n;
        }
        if (err) break;
        off += r;
    }
    if (!err) {
        long rc = fp_sc2(FP_NR_fchmod, out, (long)(st.st_mode & 07777));
        if (rc != 0) err = (int)rc;
    }
    if (!err) ov_apply_times((int)out, &st);
    if (!err) ov_copy_xattrs(src, out, s);
    fp_sc1(FP_NR_close, out);
    if (opened_src) fp_sc1(FP_NR_close, src);
    if (!err) err = ov_publish_link_strict(tmp, dst);
    if (err) (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
    return err;
}

/* Returns 1 when it replaced *host_out, 0 for default, negative errno. */
int fp_overlay_map_guest(const char *guest, char *host_out, FpScratch *s) {
    if (!g_cfg->overlay_lower[0] || guest[0] != '/') return 0;
    if (fp_strcmp(guest, "/") == 0) {
    /* Keep "/" on the same upper inode as other merged paths; launcher seeds
     * upper root metadata from lower so stat("/") matches until a root mutation. */
        fp_strcpy(host_out, g_cfg->rootfs);
        return 1;
    }
    struct fp_ov_thread_slot *msl = ov_find_my_slot();
    int mode = msl ? __atomic_load_n(&msl->mode, __ATOMIC_RELAXED)
                   : (s ? s->ov_mode : FP_OV_MODE_READ);
    char *up = s->ov_up, *lo = s->ov_lo;
    if (!ov_join(up, FP_PATH_MAX, g_cfg->rootfs, guest) ||
        !ov_join(lo, FP_PATH_MAX, g_cfg->overlay_lower, guest))
        return -FP_ENAMETOOLONG;
    struct fp_stat su, sl;
    int ue = ov_stat(up, &su, 0);
    if (mode == FP_OV_MODE_LOOKUP) {  /* lookup: ignore whiteouts, read-only */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (ov_stat(lo, &sl, 0)) { fp_strcpy(host_out, lo); return 1; }
        fp_strcpy(host_out, up);
        return 1;
    }
    /* Existing upper object wins over a stale whiteout marker (markers hide lower-only objects). */
    int anc = ov_ancestor_state(guest);
    /* Mode 12 acts on the open inode even when the name is hidden/replaced:
     * read the real lower object, never ENOENT or an empty temp. */
    if (mode != FP_OV_MODE_FD_MUTATE && !ue && anc == ANC_WHITEOUT)
        return -FP_ENOENT;
    int le = ov_stat(lo, &sl, 0);
    /* Opaque/shadowed ancestor hides lower subtree, but creations proceed in upper. */
    if (mode != FP_OV_MODE_FD_MUTATE &&
        (anc == ANC_OPAQUE || anc == ANC_SHADOWED))
        le = 0;
    int had_wh = 0;
    if (!ue && ov_marker_exists(guest)) {
        /* Never drop whiteout during translation (a failing syscall would resurrect);
         * creation handlers clear it after success. */
        if (mode == FP_OV_MODE_READ || mode == FP_OV_MODE_OPEN_READ ||
            mode == FP_OV_MODE_OPEN_WRITE || mode == FP_OV_MODE_RMDIR ||
            mode == FP_OV_MODE_MUTATE || mode == FP_OV_MODE_UNLINK ||
            mode == FP_OV_MODE_OPEN_WRITE_TRUNC)
            return -FP_ENOENT;
        had_wh = 1;
    }
    int r;
    if (mode == FP_OV_MODE_FD_MUTATE) {
        /* Fd-based mutation acts on the open inode even when pathname is whiteouted. */
        struct fp_ov_thread_slot *tsl = ov_find_my_slot();
        if (!tsl) {
            (void)ov_mode_slot();
            tsl = ov_find_my_slot();
        }
        if (tsl)
            __atomic_store_n(&tsl->tmp_detached, 0, __ATOMIC_RELEASE);
        int fvalid = 0;
        uint64_t fdev = 0, fino = 0;
        if (tsl) {
            fvalid = __atomic_load_n(&tsl->fd_id_valid, __ATOMIC_ACQUIRE);
            fdev = __atomic_load_n(&tsl->fd_dev, __ATOMIC_RELAXED);
            fino = __atomic_load_n(&tsl->fd_ino, __ATOMIC_RELAXED);
        } else {
            FpScratch *fs = fp_scratch_find_bound(ov_thread_key());
            if (fs) {
                fvalid = __atomic_load_n(&fs->fd_id_valid, __ATOMIC_ACQUIRE);
                fdev = __atomic_load_n(&fs->fd_dev, __ATOMIC_RELAXED);
                fino = __atomic_load_n(&fs->fd_ino, __ATOMIC_RELAXED);
            }
        }
        if (ue) {
            /* Existing upper wins only if it is the copy-up of the open inode;
             * unlinked+recreated (new dev/ino) uses a detached temp. */
            if (fvalid &&
                ov_copyup_origin_matches(guest, &su, fdev, fino, s)) {
                fp_strcpy(host_out, up);
                return 1;
            }
            return ov_mode12_temp(lo, &sl, le, host_out, s);
        }
        if (fp_overlay_gone(guest)) {
            /* Deleted/whiteouted name: copy into an immediately-unlinked temp. */
            return ov_mode12_temp(lo, &sl, le, host_out, s);
        }
        if (le) {
            r = ov_copy_up(lo, up, &sl, s, 0);
            if (r < 0) return r;
        }
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_RMDIR) {  /* rmdir: lower children in merged view */
        if (le && !((sl.st_mode & 0170000U) == 0040000U)) {
            if (!ue) return -FP_ENOTDIR;
        } else if (le) {
            int vis = ov_lower_dir_has_visible_entries(guest, lo);
            if (vis < 0) return vis;
            if (vis) return -FP_ENOTEMPTY;
        }
        /* No copy-up: whiteout lower-only dir directly (avoids empty upper dir). */
        /* !ue && !le: let kernel report ENOENT/ENOTDIR. */
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_READ || mode == FP_OV_MODE_OPEN_READ) {
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (le) { fp_strcpy(host_out, lo); return 1; }
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_OPEN_WRITE || mode == FP_OV_MODE_OPEN_WRITE_TRUNC) {  /* write open without O_CREAT; 14 = O_TRUNC */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (le) {
            if (((sl.st_mode & 0170000U) == 0040000U)) {
                /* Directory: hand kernel the lower path (EISDIR) without copy-up. */
                fp_strcpy(host_out, lo);
                return 1;
            }
            /* O_TRUNC discards body: copy metadata only if open can write. */
            int meta = (mode == FP_OV_MODE_OPEN_WRITE_TRUNC) &&
                       ((sl.st_mode & 0170000U) == 0100000U) &&
                       ov_can_trunc(lo);
            r = ov_copy_up(lo, up, &sl, s, meta);
            if (r < 0) return r;
        }
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_OPEN_CREAT_EXCL) {  /* O_CREAT|O_EXCL */
        if (had_wh) {
            r = ov_ensure_upper_parents(guest, up);
            if (r < 0) return r;
            fp_strcpy(host_out, up);
            return 1;
        }
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (le) return -FP_EEXIST;
        r = ov_ensure_upper_parents(guest, up);
        if (r < 0) return r;
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_OPEN_CREAT || mode == FP_OV_MODE_OPEN_CREAT_TRUNC) {  /* O_CREAT without O_EXCL; 13 = O_TRUNC */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (le && !had_wh) {
            if (((sl.st_mode & 0170000U) == 0040000U)) {
                /* Existing dir: O_CREAT is a no-op (EISDIR for write); avoid copy-up. */
                fp_strcpy(host_out, lo);
                return 1;
            }
            int meta = (mode == FP_OV_MODE_OPEN_CREAT_TRUNC) &&
                       ((sl.st_mode & 0170000U) == 0100000U) &&
                       ov_can_trunc(lo);
            r = ov_copy_up(lo, up, &sl, s, meta);
            if (r < 0) return r;
            fp_strcpy(host_out, up);
            return 1;
        }
        r = ov_ensure_upper_parents(guest, up);
        if (r < 0) return r;
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_CREATE_DST) {  /* mkdir/symlink/mknod/link destination: no copy-up */
        if (!had_wh && ue) { fp_strcpy(host_out, up); return 1; }
        if (!had_wh && le) return -FP_EEXIST;
        if (had_wh && ue) { fp_strcpy(host_out, up); return 1; }
        r = ov_ensure_upper_parents(guest, up);
        if (r < 0) return r;
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_UNLINK) {  /* unlink: lower-only deletion emulated by caller */
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_RENAME_DST) {  /* rename dest: never copy victim up */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        r = ov_ensure_upper_parents(guest, up);
        if (r < 0) return r;
        fp_strcpy(host_out, up);
        return 1;
    }
    /* mode 1: other mutations; mode 8: rename source/dest */
    if (!ue && le && !had_wh) {
        if (mode == FP_OV_MODE_RENAME && ((sl.st_mode & 0170000U) == 0040000U))
            r = ov_copy_up_dir_tree(lo, up, &sl, s);
        else
            r = ov_copy_up(lo, up, &sl, s, 0);
        if (r < 0) return r;
    } else if (!ue && !le && mode == FP_OV_MODE_RENAME) {
        r = ov_ensure_upper_parents(guest, up);
        if (r < 0) return r;
    } else if (ue && le && !had_wh && mode == FP_OV_MODE_RENAME &&
               ((sl.st_mode & 0170000U) == 0040000U) &&
               ((su.st_mode & 0170000U) == 0040000U)) {
        /* Mixed dir rename: host rename would move only upper and lose lower-only
         * children; merge-copy first (existing upper children win). */
        r = ov_copy_up_dir_tree(lo, up, &sl, s);
        if (r < 0) return r;
    }
    fp_strcpy(host_out, up);
    return 1;
}
