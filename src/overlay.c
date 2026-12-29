/* Userspace lazy overlay support for --overlay=DIR. */
#include "fp_runtime.h"
#include "fp_overlay_enc.h"
#include "fp_sys.h"

/* Lazy --overlay: the upper tree starts empty.  Reads fall back to the lower
 * rootfs; the first write (or open, so fd-based metadata syscalls are safe)
 * copies the object into the upper tree.  Deletions create whiteout markers
 * under upper/.fp-wh so the lower entry stays hidden. */
/* Write mode is dispatch state: multithreaded guests must not overwrite each
 * other's copy-up decision.  TLS is unavailable in the freestanding loader, so
 * keep a small open-addressed table keyed by TPIDR_EL0 (the same thread token
 * trap.c uses for its locks).  Callers save/restore around nested dispatch. */
#define FP_OV_THREAD_SLOTS 512
#define FP_OV_OWNER_INIT (1ULL << 63)
#define FP_OV_OWNER_UNKNOWN (1ULL << 62)
#define FP_OV_OWNER_TOMB (FP_OV_OWNER_INIT | FP_OV_OWNER_UNKNOWN)
struct fp_ov_thread_slot {
    volatile uint64_t key;
    volatile uint64_t stamp;
    /* Owner identity is published atomically before any field/key update:
     * (tgid << 32) | tid (tgid < 2^30), bit 62 = getpid/gettid unavailable
     * token, bit 63 = initializing (fields/key not published yet). */
    volatile uint64_t owner;
    volatile uint64_t tid;
    volatile uint64_t tgid;
    volatile int mode;
    FpScratch *scratch;   /* slot bound by fp_scratch_acquire (trap.c) */
    /* Mode-12 fd identity supplied by fd_overlay_upper_path() and the
     * detached temp descriptor used when the path was removed/replaced. */
    volatile int fd_id_valid;
    volatile unsigned long fd_dev;
    volatile unsigned long fd_ino;
    volatile uint32_t tmp_id;
    volatile int tmp_fd; /* high fd when rlimit allows, stored as fd + 1 */
    volatile int tmp_detached; /* latest mode-12 map returned tmp_fd */
};
static struct fp_ov_thread_slot g_ov_threads[FP_OV_THREAD_SLOTS];
static volatile int g_ov_mode_fallback;
/* Slots are claimed/reclaimed by a single CAS on the owner word; the owner word
 * itself carries the claimant's live identity, so a thread that dies at any
 * point during initialization leaves a slot reclaimable by liveness rather
 * than an age-only lock.  After fork the child is single-threaded and memsets
 * the whole table, so inherited owners/keys never leak.  Live owners are never
 * evicted; when all slots are occupied only dead owners are reclaimed, else
 * the shared fallback mode is used. */
static volatile uint64_t g_ov_seq;

/* A guest clone(CLONE_SETTLS) can install TPIDR_EL0 == 0 (or a thread
 * simply starts with an unset TLS pointer).  Folding that to key 1 made
 * every such thread share one mode word; fall back to the kernel tid. */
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
    /* Unpublish any stale key first (release): a new thread reusing a
     * dead thread's TPIDR must not fast-path into this initializing
     * slot and race the field reset below. */
    __atomic_store_n(&g_ov_threads[idx].key, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ov_threads[idx].tid, tid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tgid, tgid, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].mode, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].scratch, NULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].fd_id_valid, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].fd_dev, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].fd_ino, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tmp_id, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tmp_fd, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].tmp_detached, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ov_threads[idx].stamp,
                     __atomic_add_fetch(&g_ov_seq, 1ULL, __ATOMIC_RELAXED),
                     __ATOMIC_RELAXED);
    /* Publish the key with release after all fields; while owner still has
     * INIT set no idle/LRU scanner can reclaim this slot.  Clear INIT after
     * the key is visible. */
    __atomic_store_n(&g_ov_threads[idx].key, key, __ATOMIC_RELEASE);
    __atomic_store_n(&g_ov_threads[idx].owner, owner, __ATOMIC_RELEASE);
    return &g_ov_threads[idx].mode;
}

/* A clone(CLONE_SETTLS) child starts with the supplied TPIDR_EL0.  When
 * that key still names a dead owner's slot, drop the stale mapping
 * before the child runs, so the child claims a fresh slot instead of
 * sharing the dead owner's mode word (which a later dead-owner reclaim
 * could then steal from under it). */
void fp_overlay_invalidate_tls_key(uint64_t tp) {
    if (!g_cfg || !g_cfg->overlay_lower[0]) return;
    uint64_t key = ov_key_from_tp(tp);
    /* Most clone(CLONE_SETTLS) children carry a fresh TPIDR_EL0 that has
     * no slot yet: scan before any calibration syscall so the common
     * no-hit case costs no getpid/gettid/tgkill calls. */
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
    /* Calibrate tgkill first: under a guest seccomp filter that fakes
     * ESRCH, ov_owner_dead would call live owners dead and stealing
     * their slot here would corrupt a running thread's mode word. */
    if (fp_sc3(FP_NR_tgkill, my_tgid, my_tid, 0) != 0) return;
    /* Start at the hit found above; continue through the table in case a
     * stale duplicate key exists (the loop below unlinks only one). */
    for (size_t i = first; i < FP_OV_THREAD_SLOTS; i++) {
        if (__atomic_load_n(&g_ov_threads[i].key, __ATOMIC_ACQUIRE) != key)
            continue;
        uint64_t own = __atomic_load_n(&g_ov_threads[i].owner, __ATOMIC_ACQUIRE);
        if (!own || !ov_owner_dead(own, my_tgid)) return;
        /* Claim the slot with owner=INIT before touching any field:
         * freeing owner first let a claimant publish its fields and
         * then have this loop zero them.  While INIT is held no other
         * path can claim or reclaim the slot (0/tombstone CASes do not
         * match, ov_owner_dead sees a zero base).  Key is unpublished
         * first, mirroring ov_claim_slot; owner stays nonzero
         * throughout, so probe chains never see a hole.  The final
         * INIT|UNKNOWN tombstone value is the only state slow-path
         * reclaim may take over. */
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
    /* Hot path: own slot was published with the key, so one probe-chain
     * scan and no syscall. */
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
            /* Initializing live owners are never candidates for eviction. */
        }
        if (own_claiming)
            return &g_ov_mode_fallback;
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
            /* Invalidated dead-owner slot: fields are already cleared
             * and the tombstone owner keeps probe chains intact until
             * this CAS reclaims the slot. */
            uint64_t exp = FP_OV_OWNER_TOMB;
            if (__atomic_compare_exchange_n(&g_ov_threads[tomb_idx].owner, &exp,
                                            my_init, 0, __ATOMIC_ACQ_REL,
                                            __ATOMIC_RELAXED))
                return ov_claim_slot(tomb_idx, key, my_owner, FP_OV_OWNER_TOMB,
                                     (uint64_t)my_tid, (uint64_t)my_tgid);
            continue; /* another thread took it; retry */
        }
        /* Every slot is occupied.  Reclaim only dead owners (including a
         * dead thread whose claim was left initializing); never evict a live
         * owner's slot, so its published key/mode pointer cannot be stolen.
         * Calibrate tgkill first: a guest seccomp filter faking ESRCH must
         * disable dead-owner reclaim instead of making live threads look
         * dead. */
        if (fp_sc3(FP_NR_tgkill, my_tgid, my_tid, 0) != 0)
            return &g_ov_mode_fallback;
        for (size_t i = 0; i < FP_OV_THREAD_SLOTS; i++) {
            size_t idx = (size_t)((h + i) & (FP_OV_THREAD_SLOTS - 1));
            uint64_t own = __atomic_load_n(&g_ov_threads[idx].owner, __ATOMIC_RELAXED);
            if (!own) continue;
            if ((own & ~FP_OV_OWNER_INIT) == my_owner)
                return &g_ov_mode_fallback;
            if (ov_owner_dead(own, my_tgid)) {
                uint64_t exp = own;
                if (__atomic_compare_exchange_n(&g_ov_threads[idx].owner, &exp,
                                                my_init, 0, __ATOMIC_ACQ_REL,
                                                __ATOMIC_RELAXED))
                    return ov_claim_slot(idx, key, my_owner, own,
                                         (uint64_t)my_tid, (uint64_t)my_tgid);
            }
        }
        return &g_ov_mode_fallback;
    }
    return &g_ov_mode_fallback;
}

/* Without --overlay the thread-slot table is pure overhead on every
 * dispatch (acquire/release bind+bound probes): short-circuit before any
 * table scan.  g_cfg is set before the loader ever dispatches. */
static int ov_active(void) {
    return g_cfg && g_cfg->overlay_lower[0];
}

void fp_overlay_set_write(int mode) {
    if (!ov_active()) return;
    *ov_mode_slot() = mode;
}

int fp_overlay_mode(void) {
    if (!ov_active()) return 0;
    return *ov_mode_slot();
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
        (void)ov_mode_slot();
        sl = ov_find_my_slot();
    }
    if (!sl) return;
    __atomic_store_n(&sl->fd_dev, dev, __ATOMIC_RELAXED);
    __atomic_store_n(&sl->fd_ino, ino, __ATOMIC_RELAXED);
    __atomic_store_n(&sl->fd_id_valid, valid ? 1 : 0, __ATOMIC_RELEASE);
}

/* The dispatch scratch slot already bound to this thread, so overlay path
 * mapping can borrow its ov_* buffers without a second pool acquire. */
FpScratch *fp_overlay_bound_scratch(void) {
    if (!ov_active()) return NULL;
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    return sl ? __atomic_load_n(&sl->scratch, __ATOMIC_ACQUIRE) : NULL;
}

void fp_overlay_bind_scratch(FpScratch *s) {
    if (!ov_active()) return;
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (!sl) {
        (void)ov_mode_slot();   /* materialize this thread's slot */
        sl = ov_find_my_slot();
    }
    if (sl) __atomic_store_n(&sl->scratch, s, __ATOMIC_RELEASE);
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

/* Visibility markers live in upper/.fp-wh/<encoded guest path>.wh; copy-up
 * provenance markers live in upper/.fp-cu/<encoded guest path>.cu (hidden
 * alongside .fp-wh, so they never leak into guest listings).  Guest path
 * components encode every non-alphanumeric ASCII byte (including '.'), while
 * UTF-8 bytes >= 0x80 stay raw so a normal long name still fits NAME_MAX, and
 * a guest name that looks like a marker is encoded differently.  Components
 * whose encoded form exceeds 240 bytes are replaced by H.<FNV1a64 of the raw
 * component> (16 lowercase hex digits) to keep the marker path within
 * NAME_MAX with room for the .wh/.opaque suffix.  The encoder is
 * fp_overlay_enc.h, shared with fastproot.c --diff. */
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

/* Scratch guard for overlay entry points that historically used 4 KiB
 * stack path buffers (the loader builds with
 * -Wframe-larger-than=2048): reuse the dispatcher's bound slot when
 * present, else acquire a nested one for the call duration.  Field
 * discipline: ov_tmp1 = marker/join path, ov_tmp2 = second path
 * (fp_overlay_hidden's full), ov_data/ov_guest = cursors that must
 * survive helper calls.  The ancestor classifier references prefixes
 * as (guest,len) and never copies them, so an input buffer in ANY
 * field is safe from it.  Pool exhaustion (FP_SCRATCH_SLOTS slots,
 * dispatch depth a handful) falls back to the hiding side for
 * marker queries. */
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

/* Mirror-tree invariant: markers live under upper/.fp-wh/<encoded prefix>/,
 * and every marker creation (fp_overlay_whiteout_s, fp_overlay_mark_opaque_s,
 * and any guest open inside the directory) can only add files below an
 * existing directory.  So a missing upper/.fp-wh/<prefix> directory proves
 * no deeper ancestor prefix can carry a .wh/.opaque marker.  The final
 * component is followed (flags=0): the marker namespace is guest-visible, so
 * .fp-wh/<prefix> can be a symlink to a real directory holding deeper
 * markers; a symlink to a file or dangling link still fails S_ISDIR. */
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

/* Opaque marker: guest dir was removed, then recreated.  Its lower
 * children must stay deleted (overlayfs opaque-dir semantics), unlike
 * a plain recreated dir where the whiteout was simply cleared. */
static int ov_is_opaque(const char *guest) {
    return ov_marker_is_file(guest, ".opaque");
}
static int ov_marker_shadowed(const char *prefix);
static int ov_upper_exists_guest(const char *guest_prefix);
static int ov_upper_exists_guest_n(const char *guest_prefix,
                                       size_t len);


enum { ANC_NONE = 0, ANC_WHITEOUT, ANC_OPAQUE, ANC_SHADOWED };
/* Epoch-keyed 2-way set-associative negative cache for the ancestor
 * classifier (128 sets x 2 ways = 256 entries, 528 bytes each, ~132 KiB BSS
 * -- the same budget as the old 32 x 4 KiB array).  An entry records that
 * the ancestor prefix K (the parent directory of the queried guest) and
 * every prefix above it carried no .wh/.opaque marker at `epoch`.  Only
 * ANC_NONE results are stored, so marker removals or shadow-status changes
 * never stale-fill it.  Invalidation is the shared dir_epoch alone (no TTL):
 * every mutation that can create a visibility marker bumps the epoch after
 * the marker exists (trap.c), and the cache is disabled when the shared
 * cross-process word is unavailable (process-local fallback epoch cannot
 * observe sibling mutations).  Keys are stored verbatim up to
 * OV_ANC_KEY_MAX-1 bytes; longer ancestor prefixes bypass the cache instead
 * of aliasing a truncated key. */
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
    /* An ancestor-cache writer that was mid-copy dies with the parent and
     * leaves seq odd; the child is single-threaded after fork, so reset the
     * torn entry to empty (epoch 0) and publish an even sequence. */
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

/* Length of the deepest ancestor prefix the classifier checks: the parent
 * directory of `guest` (trailing slashes ignored), or 0 when guest has no
 * non-final component. */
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

/* Single-pass ancestor classifier: one walk over the non-final prefixes
 * returns the strongest marker state.  A .wh whose prefix exists in upper
 * is shadowed (ANC_SHADOWED): it hides lower children exactly like an
 * opaque ancestor, never the upper object itself.  Unshadowed .wh and
 * .opaque are mutually exclusive in practice (an opaque marker implies
 * the upper prefix exists), so the shallowest strong marker wins. */
static int ov_ancestor_state_s(const char *guest, FpScratch *s) {
    /* Fast path: every visibility marker lives under upper/.fp-wh/, so
     * when that directory is absent no ancestor can carry a marker -- one
     * stat replaces the 2*depth marker stats of the walk below (and makes
     * the per-component walker checks O(1) each).  Copy-up provenance
     * markers live under upper/.fp-cu/ and never affect visibility, so
     * pure copy-ups without deletions keep this ANC_NONE fast path.
     * The result is cached per parent prefix + dir_epoch: marker creation
     * publishes a new epoch after the marker exists, so an epoch match has
     * the same visibility window as the dircache across processes (a
     * creator racing the reader's snapshot still races as usual). */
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
    /* Prefixes are referenced as (guest, pl) slices, never copied:
     * the input buffer may live in any scratch field of a caller
     * (ov_tmp2 in fp_overlay_hidden, ov_guest as getdents dir_guest,
     * ov_data as merge dent buffer) and must survive the walk. */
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

/* A .wh on prefix is shadowed when upper/<prefix> exists: the marker
 * hides only lower children of that prefix, never the upper object
 * itself or paths beneath it. */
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
    /* Upper existence wins over every marker, including a .wh on guest
     * itself (shadowed marker hides lower children only). */
    if (ov_upper_exists_guest(guest)) return 0;
    return ov_marker_exists(guest) || ov_lower_hidden_ancestor(guest);
}


int fp_overlay_hidden(const char *dir_guest, const char *name) {
    if (!g_cfg->overlay_lower[0] || !dir_guest || !name) return 0;
    OvScratchGuard g;
    FpScratch *s = ov_guard_acquire(&g);
    if (!s) return 1;
    /* ov_tmp2 is safe here: the whiteout chain writes only ov_tmp1
     * (ov_ancestor_state_s references (guest,len) slices without
     * copying), while ov_guest holds the caller's dir_guest and
     * ov_data the merge dent buffer of this same slot. */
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
/* One-shot precheck for overlay_merge_dirents(): checks dir_guest's
 * ancestors and its own .wh/.opaque markers once before the per-entry
 * listing loop, and reports whether the encoded marker directory
 * upper/.fp-wh/<dir_guest> exists (when absent no child marker can exist,
 * so per-entry fp_overlay_hidden() calls cannot hide anything).
 * Returns 1 when every lower child is hidden (upper entries still win
 * through the caller's own-tree stat), 0 otherwise. */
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
    if (dir_guest[1] == '\0') {
        if (ov_join(wh, FP_PATH_MAX, g_cfg->rootfs, "/.fp-wh") &&
            fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)wh, (long)&st,
                   FP_AT_SYMLINK_NOFOLLOW) == 0)
            wd = (st.st_mode & 0170000U) == 0040000U;
    } else if (ov_marker_path_n(dir_guest, fp_strlen(dir_guest), wh,
                                FP_PATH_MAX, "") &&
               fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)wh, (long)&st,
                      FP_AT_SYMLINK_NOFOLLOW) == 0) {
        wd = (st.st_mode & 0170000U) == 0040000U;
    }
    if (wh_dir_exists) *wh_dir_exists = wd;
    return hidden;
}

static int fp_overlay_whiteout_s(const char *guest, FpScratch *s) {
    /* A marker is only needed when the lower tree actually has the object.
     * Deleting an upper-only file (git lock files, temp files) must not leave
     * stale whiteouts or parent directories behind. */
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

/* Overlay invariant: an existing upper object always wins over markers and
 * lower; .wh/.opaque markers hide lower objects only.  Every consumer must
 * test upper existence before consulting markers. */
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

/* Publish a fully written tmp file at dst without clobbering a concurrent
 * winner: renameat2(RENAME_NOREPLACE), linkat+unlinkat where that is
 * unsupported (old kernels, FUSE), and plain renameat only where neither
 * NOREPLACE nor hardlinks exist (Android storage).  Returns 0 when dst
 * now exists (ours or a competitor's; tmp consumed), or the real
 * negative errno (tmp left for the caller). */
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
    /* Filesystems without RENAME_NOREPLACE (Android FUSE): linkat. */
    r = fp_sc5(FP_NR_linkat, dfd1, (long)tmp, dfd2, (long)dst, 0);
    if (r == 0 || r == -FP_EEXIST) {
        fp_sc3(FP_NR_unlinkat, dfd1, (long)tmp, 0);
        return 0;
    }
    if (r != -FP_EACCES && r != -FP_EPERM && r != -FP_EXDEV &&
        r != -FP_EINVAL && r != -FP_EOPNOTSUPP && r != -FP_ENOSYS)
        return (int)r;
    /* No hardlinks either (Android storage): plain rename, accepting
     * dst replacement where NOREPLACE cannot be honoured at all. */
    r = fp_sc4(FP_NR_renameat, dfd1, (long)tmp, dfd2, (long)dst);
    if (r == 0) return 0;
    return (int)r;
}

/* Strict no-replace publish for linkat materialization: unlike
 * ov_publish_noreplace(), an existing destination must surface as -EEXIST
 * instead of being consumed as a lost race.  tmp is consumed on success and
 * left for the caller to unlink on error. */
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
    /* No hardlinks and/or no RENAME_NOREPLACE (Android app storage): refuse
     * an existing destination, then fall back to a plain rename. */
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
    /* NULL pathname + flags 0 (futimens form): the empty-string +
     * AT_EMPTY_PATH form is rejected with EINVAL by the kernel. */
    (void)fp_sc4(FP_NR_utimensat, fd, 0, (long)ts, 0);
}

/* Copy a regular file's data between two fresh fds: reflink clone,
 * then copy_file_range, then the portable read/write loop.  Both fast
 * paths fall back on any unsupported error before the first byte is
 * copied (clone failure truncates the fresh dest back to empty), so
 * sparse/odd files still copy byte-identically (ov fuzz checks). */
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
        /* Large file on the 4.4-style read/write fallback: stage through a
         * 64 KiB anonymous mmap instead of 4 KiB reads (never a stack
         * buffer).  Any mmap failure falls back to ov_data. */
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

/* Best-effort xattr carry-over for copy-up.  Runs after ov_copy_fd_data,
 * when ov_data is free; never touches caller path buffers (ov_up, ov_lo,
 * ov_tmp1, ov_tmp2, ov_guest all carry live paths during copy-up).  Values
 * up to the full 4 KiB ov_data buffer are carried (the old 512 B stack
 * buffer silently dropped larger xattrs); the name list shares ov_data so
 * it is re-fetched before each name after an fgetxattr overwrote it. */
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

/* Temp name in the target's parent directory, not target + suffix: a
 * 236..255-byte basename would overflow NAME_MAX when the ".fp-cu..." tail
 * is appended directly.  Returns 0 or -ENAMETOOLONG. */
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

/* Copy-up provenance: hidden marker upper/.fp-cu/<enc>.cu records the
 * lower and upper (dev,ino) pair for a copied-up object.  Mode 12 uses it
 * to distinguish a genuine copy-up of the open fd's inode from a name that
 * was unlinked and recreated with a different inode (which must not be
 * mutated through the stale lower descriptor).  Reads fall back to the
 * legacy upper/.fp-wh/<enc>.cu location for existing overlay trees; new
 * writes only use .fp-cu. */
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
    /* meta_only (B3, O_TRUNC write-open): publish an empty upper file
     * with the lower metadata/xattrs; the body is deliberately not
     * copied because the guest open truncates to 0 anyway. */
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

/* Directory-chain materialization shared by copy-up and upper-parent
 * creation.  Walk path[0..total) (a full upper path with rootfs prefix of
 * length base) component by component: create missing directories 0700 and
 * temporarily widen existing directories that lack 0700 (0555/0500/0000/0111)
 * so deeper components and the final object can be created.  Every change is
 * recorded in rec[] (root -> deep).  The caller MUST call ov_chain_restore()
 * unconditionally afterwards, even on error: it restores the saved modes and
 * lower-derived modes deepest-first while ancestors are still widened. */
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

/* B3 data-safety gate: metadata-only copy-up for an O_TRUNC write-open
 * is only allowed when the subsequent kernel open on the new upper
 * file can succeed.  Without write permission the open would fail
 * with EACCES after we already truncated -- destroying guest data.
 * fake_id0 root is widened by the DAC override at open time, which
 * applies to the fresh upper file exactly as to a full copy-up. */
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
                /* Exact lower mode (overlayfs parity): OR-ing in 0700 made
                 * a 0555 lower dir permanently 0755 in upper and added a
                 * spurious M line to --diff. */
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
    /* Unconditional epilogue: restore widened/created ancestors whether the
     * copy-up succeeded or failed (a 0555/0500 lower parent must never stay
     * owner-writable or created ancestors stay 0700). */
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

/* guest/glen track the guest path of the directory being copied (one shared
 * cursor buffer, append/truncate per entry) so whiteouted children can be
 * skipped: copying every lower entry would resurrect guest-deleted files
 * in the upper tree.  glen==0 disables the check (guest path unknown). */
static __attribute__((noinline)) int ov_copy_tree_at(int lfd, int ufd, int depth,
                                                     char *guest, size_t glen, FpScratch *s) {
    if (depth > 64) return -FP_ELOOP;
    /* 512 B: a 255-byte name needs a 280-byte dirent64 record, which a
     * 256-byte buffer cannot hold (getdents64 would fail EINVAL). */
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
            /* Merge copy-up (mixed upper/lower directory): a child that
             * already exists in the upper tree wins and is not overwritten
             * with lower content; an upper directory recurses below. */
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
                /* A pre-existing upper dir keeps its guest-set mode.  Widen
                 * it to 0700 by path *before* openat(cu) so a restrictive
                 * 0555/0500/0000/0111 dir is readable and writable for the
                 * recursion; the exact mode is restored below (or on any
                 * error return).  A freshly created dir receives the lower
                 * mode after the recursion.  An opaque pre-existing dir
                 * keeps its lower children deleted: skip the recursion. */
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
                        /* Fresh nested dir: set the lower mode even when
                         * the recursion failed (no stuck 0700 dirs). */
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
                /* FIFOs are recreatable; sockets and device nodes are
                 * node-local/privileged and must not be copied up. */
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
    /* Capture the mode the upper tree root must end up with: the guest-set
     * mode for a pre-existing dir, the exact lower mode for a fresh one
     * (ov_copy_up just applied it).  Widen to 0700 before openat(ufd) so a
     * restrictive 0555/0500/0000/0111 dir can still be read and populated;
     * restore unconditionally after the recursion (or on any error return). */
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
    /* Guest path = lower path minus the overlay_lower prefix (scratch
     * buffer: a 4 KiB stack array here sat on the 32 KiB altstack above
     * up to 64 recursion levels of ov_copy_tree_at). */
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
            /* Recreated opaque dir: lower children stay deleted in the
             * merged view, so there is nothing to copy up. */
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

/* Returns 1 if the lower directory still has a guest-visible child (one not
 * hidden by a whiteout), 0 if empty/hidden, or negative errno. */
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
    if (!s) return 1;  /* assume visible: rmdir fails ENOTEMPTY, safe side */
    int r = ov_lower_dir_visible_s(dir_guest, lower_dir, s);
    ov_guard_release(&g, s);
    return r;
}

/* Merged-view emptiness for rename conflict pre-checks: any visible
 * child in upper (besides ./../.fp-wh and .fp-cu) or in lower (not hidden
 * by a whiteout).  Errors answer 0 so the host kernel decides. */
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
    /* ov_lo, not ov_tmp1: the _s preamble's marker checks borrow ov_tmp1
     * as their path buffer and would clobber the lower path before the
     * openat (caller path buffers ov_up/ov_lo are documented untouched).
     * The direct _s variant also avoids the guard wrapper's
     * assume-visible answer when it cannot acquire a slot. */
    char *lo = s->ov_lo;
    if (!ov_join(lo, FP_PATH_MAX, g_cfg->overlay_lower, guest)) return 0;
    return ov_lower_dir_visible_s(guest, lo, s) > 0 ? 1 : 0;
}
/* Delete a lower-only object without copying it up first: the whiteout is
 * the deletion.  Returns 1 when handled, 0 to let the host syscall on the
 * upper path proceed (upper exists or object is simply missing). */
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

/* Ensure the guest-visible parent directory exists and that the upper
 * parent chain exists so creations land in the upper tree.  A guest-visible
 * parent may live only in lower, in which case we materialize its directory
 * chain in upper; a missing parent stays ENOENT (never conjure directories). */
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
        /* Upper parent is missing: a marker-hidden lower parent must not be
         * resurrected by materializing the chain from lower. */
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
            /* Restore widened existing parents and lower-derived modes of
             * freshly created ancestors regardless of r (deepest first).
             * upar (ov_tmp1) is free after the checks above. */
            if (nrec > 0)
                ov_chain_restore(tmp, rec, nrec, base, upar);
        }
    }
    ov_guard_release(&g, s);
    return r;
}

/* Preferred duplication floor for the detached temp fd.  FP_FD_CACHE_MIN
 * keeps it clear of guest-allocated descriptors, but a small RLIMIT_NOFILE
 * (or a kernel rejecting that base with -EINVAL) needs a base below the
 * limit.  rlim_nofile == 0 means the launcher did not record a limit. */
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

/* Return a per-thread detached regular file used as the target of fd-based
 * metadata syscalls when the named path must not be resurrected/mutated.
 * The temp is created under upper/.fp-cu (hidden alongside .fp-wh in guest
 * listings), unlinked immediately, and kept open at a high fd (FD_CLOEXEC;
 * >= FP_FD_CACHE_MIN when RLIMIT_NOFILE allows, else below the limit) so
 * callers can perform fd-direct metadata operations
 * (fchmod/ftruncate/utimensat(fd,NULL,...)/fsetxattr) without passing a
 * "/proc/self/fd/N" magic path through translation.  A guest close_range()
 * can close it; the next call revalidates the descriptor target by its
 * unique deleted-name tag before reuse. */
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
        /* stale (closed/reused by guest) or inherited across fork:
         * drop the slot reference without closing a possibly reused fd. */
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
        /* No spare descriptor under the limit: keep the CLOEXEC temp fd
         * itself instead of failing the pending mutation. */
        fd = raw;
        raw = -1;
    }
    if (raw >= 0) fp_sc1(FP_NR_close, raw);
    __atomic_store_n(&sl->tmp_id, id, __ATOMIC_RELAXED);
    __atomic_store_n(&sl->tmp_fd, (int)fd + 1, __ATOMIC_RELEASE);
    return (int)fd;
}

/* Record whether the latest mode-12 mapping on this thread used the detached
 * temp (consumed by fp_overlay_tmp_fd()). */
static void ov_set_tmp_detached(int on) {
    struct fp_ov_thread_slot *sl = ov_find_my_slot();
    if (sl)
        __atomic_store_n(&sl->tmp_detached, on, __ATOMIC_RELEASE);
}

/* Invalidate the detached-temp result: fd-based mappings that resolve to
 * a normal upper path (ro_bind.c root shortcut) must not leave a stale
 * temp descriptor for ov>=1 consumers to operate on. */
void fp_overlay_tmp_detached_clear(void) {
    ov_set_tmp_detached(0);
}

/* Detached temp fd produced by the latest fp_overlay_map_guest() mode-12
 * call on this thread, or -1 when that mapping resolved to a normal upper
 * path (host_out holds that path).  For a detached temp host_out is left
 * empty and this accessor returns the fd (high when RLIMIT_NOFILE allows,
 * else below the limit), owned by
 * overlay.c per-thread cache: callers must not close it and must perform
 * fd-direct operations (fchmod/ftruncate/utimensat(fd,NULL,...)/fsetxattr/
 * fremovexattr) on it before the next fd mapping on this thread. */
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

/* Mode 12 fallback: copy the lower object into the detached temp and mark it
 * as the result of this mapping (host_out stays empty; callers obtain the
 * descriptor through fp_overlay_tmp_fd()).  No directory entry appears in
 * upper, so a removed name stays ENOENT and a replacement object is never
 * modified. */
static int ov_mode12_temp(const char *lower, const struct fp_stat *st,
                          int have_lower, char *host_out, FpScratch *s) {
    /* Detached temps only copy regular files; a non-regular lower object
     * must not materialize as an empty regular temp (pre-P1-3 behaviour
     * for whiteout-hidden paths was -ENOENT). */
    if (have_lower && st && (st->st_mode & 0170000U) != 0100000U)
        return -FP_ENOENT;
    int fd = ov_tmp_fd_get(s);
    if (fd < 0) return fd;
    if (have_lower && st && (st->st_mode & 0170000U) == 0100000U) {
        long in = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)lower,
                         FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (in < 0) return (int)in;
        /* ftruncate(0) keeps the file offset: a reused cached temp would
         * otherwise write the next copy at the previous copy's end. */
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

/* Materialize a link to the anonymous regular file `fd` at host upper path
 * `dst` (already translated by the caller).  A detached temp or O_TMPFILE
 * descriptor has no name to hardlink, and linkat(fd, "", ...,
 * AT_EMPTY_PATH) is denied with ENOENT on kernels < 6.9 without
 * CAP_DAC_READ_SEARCH; copy the content into a sibling temp (s->ov_tmp1)
 * and publish it with strict no-replace semantics.  s->ov_data is the copy
 * buffer (s->ov_tmp2 is only used if a write-only fd must be reopened
 * read-only); s->host2/s->guest2 are left untouched.  Returns 0,
 * -FP_EEXIST, or another negative errno. */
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
        /* Keep "/" (reads, O_CREAT opens, chmod/chown/utimensat, getdents)
         * on the same upper inode as every other merged path.  A fresh
         * upper root's metadata is seeded from the lower root by the
         * launcher, so stat("/") matches until a root mutation occurs. */
        fp_strcpy(host_out, g_cfg->rootfs);
        return 1;
    }
    int mode = fp_overlay_mode();
    char *up = s->ov_up, *lo = s->ov_lo;
    if (!ov_join(up, FP_PATH_MAX, g_cfg->rootfs, guest) ||
        !ov_join(lo, FP_PATH_MAX, g_cfg->overlay_lower, guest))
        return -FP_ENAMETOOLONG;
    struct fp_stat su, sl;
    int ue = ov_stat(up, &su, 0);
    if (mode == FP_OV_MODE_LOOKUP) {  /* path-walk lookup: ignore whiteouts, read-only */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (ov_stat(lo, &sl, 0)) { fp_strcpy(host_out, lo); return 1; }
        fp_strcpy(host_out, up);
        return 1;
    }
    /* An existing upper object wins over a stale whiteout marker (e.g.
     * /a renamed over /b leaves .fp-wh/b/f.wh behind while upper/b/f
     * is the moved file): markers only hide lower-only objects. */
    int anc = ov_ancestor_state(guest);
    /* fd-based mutations (mode 12) act on the open descriptor's inode even
     * when the pathname is hidden or replaced: the detached copy-up must
     * still read the real lower object (le), never ENOENT or an empty temp. */
    if (mode != FP_OV_MODE_FD_MUTATE && !ue && anc == ANC_WHITEOUT)
        return -FP_ENOENT;
    int le = ov_stat(lo, &sl, 0);
    /* An opaque or whiteout-shadowed ancestor hides the whole lower
     * subtree, but the upper parent may exist (recreated/moved dir):
     * creations proceed in upper. */
    if (mode != FP_OV_MODE_FD_MUTATE &&
        (anc == ANC_OPAQUE || anc == ANC_SHADOWED))
        le = 0;
    int had_wh = 0;
    if (!ue && ov_marker_exists(guest)) {
        /* Never drop a whiteout during translation: a later failing syscall
         * would resurrect the lower object.  Creation modes keep the marker
         * until the creating syscall succeeds (handlers clear it then). */
        if (mode == FP_OV_MODE_READ || mode == FP_OV_MODE_OPEN_READ ||
            mode == FP_OV_MODE_OPEN_WRITE || mode == FP_OV_MODE_RMDIR ||
            mode == FP_OV_MODE_MUTATE || mode == FP_OV_MODE_UNLINK ||
            mode == FP_OV_MODE_OPEN_WRITE_TRUNC)
            return -FP_ENOENT;
        had_wh = 1;
    }
    int r;
    if (mode == FP_OV_MODE_FD_MUTATE) {
        /* fd-based mutation (fchmod/utimensat/linkat on an open
         * descriptor): the object exists through the fd even when
         * whiteouted for pathname lookup. */
        struct fp_ov_thread_slot *tsl = ov_find_my_slot();
        if (!tsl) {
            (void)ov_mode_slot();
            tsl = ov_find_my_slot();
        }
        if (tsl)
            __atomic_store_n(&tsl->tmp_detached, 0, __ATOMIC_RELEASE);
        int fvalid = tsl &&
            __atomic_load_n(&tsl->fd_id_valid, __ATOMIC_ACQUIRE);
        uint64_t fdev = tsl ?
            __atomic_load_n(&tsl->fd_dev, __ATOMIC_RELAXED) : 0;
        uint64_t fino = tsl ?
            __atomic_load_n(&tsl->fd_ino, __ATOMIC_RELAXED) : 0;
        if (ue) {
            /* Existing upper/<guest> wins only when it is the copy-up of
             * the open fd's inode.  After unlink+recreate it is a new
             * object with a different (dev,ino): never mutate it through
             * the stale lower descriptor; use a detached temp instead. */
            if (fvalid &&
                ov_copyup_origin_matches(guest, &su, fdev, fino, s)) {
                fp_strcpy(host_out, up);
                return 1;
            }
            return ov_mode12_temp(lo, &sl, le, host_out, s);
        }
        if (fp_overlay_gone(guest)) {
            /* The name was deleted/whiteouted: copy into a detached temp
             * that is unlinked immediately, so the operation succeeds on
             * the live fd without resurrecting upper/<guest>. */
            return ov_mode12_temp(lo, &sl, le, host_out, s);
        }
        if (le) {
            r = ov_copy_up(lo, up, &sl, s, 0);
            if (r < 0) return r;
        }
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_RMDIR) {  /* rmdir: lower children are part of the merged view */
        if (le && !((sl.st_mode & 0170000U) == 0040000U)) {
            if (!ue) return -FP_ENOTDIR;
        } else if (le) {
            int vis = ov_lower_dir_has_visible_entries(guest, lo);
            if (vis < 0) return vis;
            if (vis) return -FP_ENOTEMPTY;
        }
        /* No copy-up: fp_overlay_delete_lower whiteouts a lower-only
         * directory directly.  Copying it up first left an empty upper
         * directory behind on every successful lower rmdir. */
        /* !ue && !le: let the kernel report ENOENT (or ENOTDIR). */
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_READ || mode == FP_OV_MODE_OPEN_READ) {
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (le) { fp_strcpy(host_out, lo); return 1; }
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_OPEN_WRITE || mode == FP_OV_MODE_OPEN_WRITE_TRUNC) {  /* open for write without O_CREAT;
                                      14 = O_TRUNC variant (B3) */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (le) {
            if (((sl.st_mode & 0170000U) == 0040000U)) {
                /* Directory: hand the kernel the lower path and let it
                 * answer EISDIR itself -- no copy-up mutation for a
                 * failing (or read-only) open. */
                fp_strcpy(host_out, lo);
                return 1;
            }
            /* B3: O_TRUNC discards the body anyway -- copy metadata
             * only, but only when the open can actually write. */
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
    if (mode == FP_OV_MODE_OPEN_CREAT || mode == FP_OV_MODE_OPEN_CREAT_TRUNC) {  /* O_CREAT without O_EXCL;
                                       13 = O_TRUNC variant (B3) */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        if (le && !had_wh) {
            if (((sl.st_mode & 0170000U) == 0040000U)) {
                /* Existing directory: O_CREAT is a no-op for the kernel
                 * on the lower path (EISDIR for write opens); avoid the
                 * copy-up side effect. */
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
    if (mode == FP_OV_MODE_UNLINK) {  /* unlink: lower-only deletion is emulated by caller */
        fp_strcpy(host_out, up);
        return 1;
    }
    if (mode == FP_OV_MODE_RENAME_DST) {  /* rename destination: never copy the victim up */
        if (ue) { fp_strcpy(host_out, up); return 1; }
        r = ov_ensure_upper_parents(guest, up);
        if (r < 0) return r;
        fp_strcpy(host_out, up);
        return 1;
    }
    /* mode 1: other mutating syscalls; mode 8: rename source/dest */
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
        /* Mixed directory rename: the upper dir exists but lower-only
         * children do not.  A host rename would move only the upper
         * tree and silently lose them, so merge-copy first (existing
         * upper children win inside ov_copy_tree_at). */
        r = ov_copy_up_dir_tree(lo, up, &sl, s);
        if (r < 0) return r;
    }
    fp_strcpy(host_out, up);
    return 1;
}
