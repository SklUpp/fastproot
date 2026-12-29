#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_trap_internal.h"

#define FP_DC_BUCKETS (FP_DIR_CACHE_SZ / 2)

typedef struct {
    volatile uint32_t seq;
    uint32_t epoch;
    uint32_t hash;
    uint64_t ts_ticks;
    char guest[FP_PATH_MAX];
    char host[FP_PATH_MAX];
} FpDirEntry;

typedef struct {
    volatile uint32_t lock;
    volatile int32_t refs;
    uint32_t epoch;
    uint32_t hash;
    int dirfd;
    uint8_t poisoned;   /* give-up marker: never close or reuse this pin */
    char guest[FP_PATH_MAX];
} FpFdEntry;

static FpDirEntry g_dircache[FP_DIR_CACHE_SZ];
static FpFdEntry g_fdcache[FP_FD_CACHE_SZ];
/* Directory invalidation epoch.  A MAP_SHARED page in rt_dir lets a forked
 * or exec'd sibling invalidate this process's dircache/fdcache_pin view; the
 * local word is the fallback when the runtime page cannot be mapped. */
#define FP_DIR_EPOCH_FILE ".fp-dir-epoch"
static volatile uint32_t g_dir_epoch = 1;         /* local fallback */
static volatile uint32_t *g_dir_epoch_shm = NULL; /* shared page word */
/* 0 = uninitialised, 1 = initialising, 2 = shared mapped, 3 = local only */
static volatile uint32_t g_dir_epoch_state = 0;
static uint64_t g_cntfrq = 0;
/* Low 32 bits are the seqlock sequence; high 32 bits hold the writer's tid
 * while odd.  One aligned 64-bit atomic acquisition makes ownership and the
 * odd sequence visible together, so a signal handler interrupting its own
 * thread can recognise self re-entry instead of spinning forever. */
static volatile uint64_t g_cwd_word = 0;
static inline uint32_t cwd_word_seq(uint64_t w) { return (uint32_t)w; }
/* A signal handler on the lock owner cannot wait for the interrupted outer
 * chdir writer, and must not overwrite its partially copied buffer.  Nested
 * updates are published here and drained by the outer writer before it
 * releases the seqlock.  Only the owner thread writes these slots. */
#define FP_CWD_PENDING_SLOTS 8
typedef struct {
    volatile uint64_t seq;
    uint32_t tid;
    char cwd[FP_PATH_MAX];
} FpCwdPending;
static FpCwdPending g_cwd_pending[FP_CWD_PENDING_SLOTS];
static volatile uint64_t g_cwd_pending_seq = 0;

static int cwd_has_pending(uint32_t tid, uint64_t seen) {
    for (int i = 0; i < FP_CWD_PENDING_SLOTS; i++) {
        FpCwdPending *p = &g_cwd_pending[i];
        uint64_t q = __atomic_load_n(&p->seq, __ATOMIC_ACQUIRE);
        if (q > seen && __atomic_load_n(&p->tid, __ATOMIC_RELAXED) == tid)
            return 1;
    }
    return 0;
}

static void cwd_enqueue_pending(const char *cwd, uint32_t tid) {
    uint64_t n = __atomic_add_fetch(&g_cwd_pending_seq, 1ULL, __ATOMIC_ACQ_REL);
    FpCwdPending *p = &g_cwd_pending[n % FP_CWD_PENDING_SLOTS];
    __atomic_store_n(&p->seq, 0ULL, __ATOMIC_RELAXED);
    p->tid = tid;
    fp_strcpy(p->cwd, cwd);
    __atomic_store_n(&p->seq, n, __ATOMIC_RELEASE);
}

static void cwd_drain_pending(uint32_t tid, uint64_t *seen) {
    for (;;) {
        uint64_t best = 0;
        int bi = -1;
        for (int i = 0; i < FP_CWD_PENDING_SLOTS; i++) {
            FpCwdPending *p = &g_cwd_pending[i];
            uint64_t q = __atomic_load_n(&p->seq, __ATOMIC_ACQUIRE);
            if (q > *seen && q > best &&
                __atomic_load_n(&p->tid, __ATOMIC_RELAXED) == tid) {
                best = q;
                bi = i;
            }
        }
        if (bi < 0) return;
        FpCwdPending *p = &g_cwd_pending[bi];
        fp_strcpy(g_state.guest_cwd[(__atomic_load_n(&g_state.guest_cwd_cur, __ATOMIC_RELAXED) & 1U) ^ 1U], p->cwd);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&p->seq, __ATOMIC_ACQUIRE) != best)
            continue;
        *seen = best;
    }
}
/* Double-buffered virtual root: the writer publishes a slot only after it is
 * fully copied, so a reader (or a forked child) always sees one coherent value
 * and never needs the seqlock retry that used to lose the chroot prefix. */
static char g_vroot_slot[2][FP_PATH_MAX] = { "/", "/" };
static volatile uint32_t g_vroot_cur = 0;
/* Generous: a live holder's critical section is one fp_strcpy, so reaching
 * this bound means the owner thread is not running anymore. */
#define FP_VROOT_LOCK_MAX (1L << 22)
static inline void fp_cpu_relax(void) { __asm__ __volatile__("yield" ::: "memory"); }
/* Lock parity and owner tid+1 share one atomic word. */
static volatile uint64_t g_vroot_word = 0;

static inline uint32_t fnv1a(const char *s, size_t n) {
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619U;
    }
    return h;
}

static inline uint64_t read_ticks(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static inline uint64_t ttl_ticks(void) {
    uint64_t f = __atomic_load_n(&g_cntfrq, __ATOMIC_RELAXED);
    if (!f) {
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
        if (!f) f = 19200000ULL;
        __atomic_store_n(&g_cntfrq, f, __ATOMIC_RELAXED);
    }
    return f * 2ULL;
}

/* Map the shared epoch word once per process image.  After fork the
 * MAP_SHARED mapping is inherited directly; after exec the loader reopens
 * the same rt_dir file by path.  Uses raw syscalls only so a signal handler
 * on the first resolution cannot recurse into libc.  On any failure the
 * local g_dir_epoch word keeps working for this process. */
static void dir_epoch_map_init(void) {
    if (!g_cfg || !g_cfg->rt_dir[0]) {
        __atomic_store_n(&g_dir_epoch_state, 3U, __ATOMIC_RELEASE);
        return;
    }
    long rtfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_cfg->rt_dir,
                       FP_O_PATH | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (rtfd < 0) {
        __atomic_store_n(&g_dir_epoch_state, 3U, __ATOMIC_RELEASE);
        return;
    }
    long fd = fp_sc4(FP_NR_openat, rtfd, (long)FP_DIR_EPOCH_FILE,
                     FP_O_RDWR | FP_O_CREAT | FP_O_CLOEXEC | FP_O_NOFOLLOW, 0600);
    fp_sc1(FP_NR_close, rtfd);
    if (fd < 0) {
        __atomic_store_n(&g_dir_epoch_state, 3U, __ATOMIC_RELEASE);
        return;
    }
    long pg = g_page_size ? (long)g_page_size : 4096L;
    /* Size a fresh/short file to at least one map page before mmap.  Only
     * extension happens and every process grows to the same page-sized
     * minimum, so no live MAP_SHARED mapping is ever truncated (which would
     * SIGBUS its owner).  Re-stat to prove the size before mapping. */
    struct fp_stat est;
    if (fp_sc2(FP_NR_fstat, fd, (long)&est) != 0) {
        fp_sc1(FP_NR_close, fd);
        __atomic_store_n(&g_dir_epoch_state, 3U, __ATOMIC_RELEASE);
        return;
    }
    if (est.st_size < pg) {
        if (fp_sc2(FP_NR_ftruncate, fd, pg) != 0 ||
            fp_sc2(FP_NR_fstat, fd, (long)&est) != 0 ||
            est.st_size < pg) {
            fp_sc1(FP_NR_close, fd);
            __atomic_store_n(&g_dir_epoch_state, 3U, __ATOMIC_RELEASE);
            return;
        }
    }
    long p =
        fp_sc6(FP_NR_mmap, 0, pg, FP_PROT_READ | FP_PROT_WRITE, FP_MAP_SHARED, fd, 0);
    fp_sc1(FP_NR_close, fd);
    if (p < 0) {
        __atomic_store_n(&g_dir_epoch_state, 3U, __ATOMIC_RELEASE);
        return;
    }
    /* A fresh page word is zero, which also means "no epoch" in cache
     * entries: publish 1 before exposing the shared mapping. */
    volatile uint32_t *word = (volatile uint32_t *)p;
    uint32_t expect = 0;
    (void)__atomic_compare_exchange_n(word, &expect, 1U, 0, __ATOMIC_ACQ_REL,
                                      __ATOMIC_ACQUIRE);
    g_dir_epoch_shm = word;
    __atomic_store_n(&g_dir_epoch_state, 2U, __ATOMIC_RELEASE);
}

static inline volatile uint32_t *dir_epoch_word(void) {
    uint32_t st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
    /* Steady state (shared word mapped): skip the init/wait branches.  The
     * release store that published state 2 also published g_dir_epoch_shm. */
    if (st == 2U)
        return g_dir_epoch_shm;
    if (st == 0) {
        uint32_t expect = 0;
        if (__atomic_compare_exchange_n(&g_dir_epoch_state, &expect, 1U, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            dir_epoch_map_init();
        st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
    }
    /* Another thread is publishing the shared word: falling back to the
     * process-private word here would stamp/invalidate a word no peer
     * reads, silently dropping invalidations during the init window.
     * Bounded wait, then the same fallback (never spin forever). */
    for (int i = 0; st == 1 && i < 4096; i++) {
        fp_cpu_relax();
        st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
    }
    if (st == 2 && g_dir_epoch_shm) return g_dir_epoch_shm;
    return &g_dir_epoch;
}

/* Cached directory entries and pinned dirfds rely on cross-process epoch
 * invalidation; in the local fallback mode (!shared) those caches cannot see
 * sibling mutations, so callers must disable them. */
static inline int dir_epoch_is_shared(uint32_t *epoch_out) {
    int shared = 0;
    uint32_t epoch = fp_dir_epoch_snapshot(&shared);
    if (epoch_out) *epoch_out = epoch;
    return shared;
}

uint32_t fp_dir_epoch_snapshot(int *shared) {
    volatile uint32_t *w = dir_epoch_word();
    uint32_t epoch = __atomic_load_n(w, __ATOMIC_ACQUIRE);
    if (shared) {
        /* Acquire on the state load pairs with the release store that
         * published state 2 and g_dir_epoch_shm together; re-reading the
         * pointer after that check and comparing it to the returned word
         * keeps the flag coherent with this snapshot. */
        uint32_t st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
        *shared = (st == 2U && g_dir_epoch_shm == w);
    }
    return epoch;
}

void fp_dircache_invalidate(void) {
    /* Zero is the cache-entry "no epoch" sentinel: the CAS loop makes
     * MAX -> 1 a single atomic transition (never exposes 0). */
    volatile uint32_t *word = dir_epoch_word();
    uint32_t cur = __atomic_load_n(word, __ATOMIC_ACQUIRE);
    for (;;) {
        uint32_t next = cur == 0xffffffffU ? 1U : cur + 1U;
        if (__atomic_compare_exchange_n(word, &cur, next, 1, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE))
            break;
    }
}

void fp_locks_reset_after_fork(void) {
    /* A fork during epoch-map init strands the child on state==1 forever
     * (the initializing thread does not exist here): reset to uninitialized
     * so the child re-maps.  A completed shared mapping (state==2) is
     * inherited across fork and stays. */
    if (__atomic_load_n(&g_dir_epoch_state, __ATOMIC_RELAXED) == 1U) {
        g_dir_epoch_shm = NULL;
        __atomic_store_n(&g_dir_epoch_state, 0U, __ATOMIC_RELAXED);
    }
    for (int i = 0; i < FP_FD_CACHE_SZ; i++) {
        /* Pins held by other threads die with the parent: a stale refs > 0 would
         * make the slot permanently un-evictable in the child. */
        __atomic_store_n(&g_fdcache[i].refs, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fdcache[i].lock, 0U, __ATOMIC_RELEASE);
    }
    uint64_t cw = __atomic_load_n(&g_cwd_word, __ATOMIC_RELAXED);
    uint32_t cs = cwd_word_seq(cw);
    if (cs & 1U) {
        /* A writer was mid-copy and its thread does not exist in the child: the
         * lock can never be released here, so repair the buffer directly (a CAS
         * would spin forever) and publish it with an even sequence. */
        /* The child is single-threaded after fork, so shared COW buffers are
         * safe here and keep 2*FP_PATH_MAX off the child's stack. */
        static char host[FP_PATH_MAX];
        static char guest[FP_PATH_MAX];
        long n = fp_sc3(FP_NR_getcwd, (long)host, sizeof(host), 0);
        /* fork() does not change the host cwd, so it is a valid source. */
        uint32_t cidx = __atomic_load_n(&g_state.guest_cwd_cur, __ATOMIC_RELAXED) & 1U;
        if (n > 0 && fp_detranslate_path(host, guest) == 0) {
            fp_strcpy(g_state.guest_cwd[cidx], guest);
        } else if (n > 0 && fp_compat_guest_for_host(host, guest, sizeof(guest))) {
            /* Compat spelling (/dev/shm alias, identity roots): still a
             * real translation of the host cwd. */
            fp_strcpy(g_state.guest_cwd[cidx], guest);
        }
        /* else: leave the active buffer untouched.  The interrupted
         * writer was copying into the inactive slot; the active slot
         * still holds the last committed cwd, and guessing "/" would
         * silently re-root the child. */
        __atomic_store_n(&g_cwd_word, (uint64_t)((cs & ~1U) + 2U),
                         __ATOMIC_RELEASE);
    }
    /* Pending nested chdir slots belonged to threads that do not exist in the
     * child; clear them so stale sequence numbers cannot be drained later. */
    for (int i = 0; i < FP_CWD_PENDING_SLOTS; i++)
        __atomic_store_n(&g_cwd_pending[i].seq, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_cwd_pending_seq, 0ULL, __ATOMIC_RELEASE);
    /* The virtual root needs no data repair: a half-copied slot is never
     * published, so the child inherits the last committed prefix.  Only the
     * writer lock must be released, otherwise the child's next chroot() spins
     * on a lock whose owner thread does not exist. */
    uint64_t vw = __atomic_load_n(&g_vroot_word, __ATOMIC_RELAXED);
    if (vw & 1U) {
        uint64_t rel = (uint64_t)(((uint32_t)vw & ~1U) + 2U);
        __atomic_store_n(&g_vroot_word, rel, __ATOMIC_RELEASE);
    }
    for (int i = 0; i < FP_DIR_CACHE_SZ; i++) {
        uint32_t ds = __atomic_load_n(&g_dircache[i].seq, __ATOMIC_RELAXED);
        if (ds & 1U) {
            g_dircache[i].epoch = 0;
            __atomic_store_n(&g_dircache[i].seq, ds + 1U, __ATOMIC_RELEASE);
        }
    }
}

/* Readers spin briefly on an odd sequence (writer inside its critical section).
 * A guest signal handler that interrupts its own thread inside fp_cwd_set would
 * never see it turn even, so after a bounded spin the (possibly torn) buffer is
 * copied instead of hanging the guest. */
#define FP_SEQ_SPIN 4096

__attribute__((noinline))
static int vfork_cwd_get(char *out, size_t out_sz) {
    FpScratch *prev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&prev);
    if (!s) return 0;
    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)"/proc/self/cwd",
                    (long)s->host1, FP_PATH_MAX - 1);
    int ok = 0;
    if (n > 0) {
        s->host1[n] = '\0';
        if (fp_detranslate_path(s->host1, s->guest1) == 0) {
            size_t len = fp_strnlen(s->guest1, out_sz - 1);
            fp_memcpy(out, s->guest1, len);
            out[len] = '\0';
            ok = 1;
        }
    }
    fp_scratch_release_restore(s, prev);
    return ok;
}

void fp_cwd_get(char *out, size_t out_sz) {
    if (fp_in_vfork_child() && vfork_cwd_get(out, out_sz))
        return;
    /* Double-buffered slot (mirrors g_vroot_slot): writers fill the
     * inactive slot under the cwd word lock and flip the index with a
     * release store, so a reader never spins on a writer interrupted by
     * its own signal and never falls back to a torn copy. */
    uint32_t idx = __atomic_load_n(&g_state.guest_cwd_cur, __ATOMIC_ACQUIRE) & 1U;
    size_t len = fp_strnlen(g_state.guest_cwd[idx], out_sz - 1);
    fp_memcpy(out, g_state.guest_cwd[idx], len);
    out[len] = '\0';
}

void fp_cwd_set(const char *cwd) {
    const uint32_t my_tid = (uint32_t)fp_sc0(FP_NR_gettid);
    const uint64_t owner = (uint64_t)my_tid << 32;
    /* Stealing a dead owner's lock is only sound if tgkill itself
     * works here: calibrate with a self-probe first (as in overlay.c
     * and trap.c), otherwise a seccomp-denied tgkill could be
     * misread as "owner dead".  Done lazily in the contended path so
     * the common uncontended chdir pays no getpid/tgkill. */
    long my_tgid = 0;
    int kill_ok = 0;
    uint64_t seen = __atomic_load_n(&g_cwd_pending_seq, __ATOMIC_ACQUIRE);
    int copied = 0;
    int cwd_spin = 0;
    for (;;) {
        for (;;) {
            uint64_t s = __atomic_load_n(&g_cwd_word, __ATOMIC_RELAXED);
            if (!(cwd_word_seq(s) & 1U)) {
                uint64_t want = owner | (uint64_t)(cwd_word_seq(s) + 1U);
                if (__atomic_compare_exchange_n(&g_cwd_word, &s, want, 0,
                                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                    break;
                continue;
            }
            if ((uint32_t)(s >> 32) == my_tid) {
                /* Self re-entry on the lock owner: buffer the update for
                 * the interrupted writer instead of touching its partial
                 * copy or clearing its odd sequence. */
                cwd_enqueue_pending(cwd, my_tid);
                return;
            }
            /* A live foreign owner always releases; wait rather than
             * overwriting its in-progress copy.  The wait is bounded:
             * after FP_SEQ_SPIN rounds, steal only from a provably dead
             * owner (tgkill ESRCH) via CAS on the exact observed word --
             * a thread killed mid-copy must not wedge every later chdir
             * in the process forever. */
            if (++cwd_spin >= FP_SEQ_SPIN) {
                cwd_spin = 0;
                if (!my_tgid) {
                    my_tgid = fp_sc0(FP_NR_getpid);
                    kill_ok = fp_sc3(FP_NR_tgkill, my_tgid, (long)my_tid, 0) == 0;
                }
                long otid = (long)(uint32_t)(s >> 32);
                if (kill_ok && otid > 0 &&
                    fp_sc3(FP_NR_tgkill, my_tgid, otid, 0) == -FP_ESRCH) {
                    uint64_t exp = s;
                    __atomic_compare_exchange_n(&g_cwd_word, &exp,
                                                (uint64_t)((cwd_word_seq(s) + 1U) & ~1U), 0,
                                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                }
            }
            fp_cpu_relax();
        }
        int wrote = 0;
        if (!copied) {
            uint32_t inact = (__atomic_load_n(&g_state.guest_cwd_cur,
                                              __ATOMIC_RELAXED) & 1U) ^ 1U;
            fp_strcpy(g_state.guest_cwd[inact], cwd);
            copied = 1;
            wrote = 1;
        }
        /* Apply any nested chdir calls that interrupted our copy or an earlier
         * drain (into the same inactive slot).  A signal arriving after this
         * scan is caught after release. */
        {
            uint64_t seen0 = seen;
            cwd_drain_pending(my_tid, &seen);
            if (seen != seen0) wrote = 1;
        }
        if (wrote) {
            uint32_t cidx = __atomic_load_n(&g_state.guest_cwd_cur, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            __atomic_store_n(&g_state.guest_cwd_cur, (cidx & 1U) ^ 1U,
                             __ATOMIC_RELEASE);
        }
        uint64_t cur = __atomic_load_n(&g_cwd_word, __ATOMIC_RELAXED);
        __atomic_store_n(&g_cwd_word,
                         (uint64_t)(((uint32_t)cur + 1U) & ~1U),
                         __ATOMIC_RELEASE);
        if (!cwd_has_pending(my_tid, seen))
            return;
    }
}

static int fp_vroot_is_root(void) {
    uint32_t idx = __atomic_load_n(&g_vroot_cur, __ATOMIC_ACQUIRE) & 1U;
    return g_vroot_slot[idx][1] == '\0';
}

void fp_virtual_root_get(char *out, size_t out_sz) {
    uint32_t idx = __atomic_load_n(&g_vroot_cur, __ATOMIC_ACQUIRE) & 1U;
    size_t len = fp_strnlen(g_vroot_slot[idx], out_sz - 1);
    fp_memcpy(out, g_vroot_slot[idx], len);
    out[len] = '\0';
}

void fp_virtual_root_set(const char *root) {
    const char *src = (root && root[0]) ? root : "/";
    size_t nl = fp_strlen(src);
    while (nl > 1 && src[nl - 1] == '/') nl--;
    if (nl >= FP_PATH_MAX) nl = FP_PATH_MAX - 1;
    /* Serialise writers: two chroots must not fill the same inactive slot or
     * publish a value interleaved with the other's copy.  Only provable
     * self-re-entry (a guest signal handler that interrupted this thread's own
     * set) may publish without the lock; a foreign holder always releases, so
     * waiting for it cannot deadlock and must not be turned into a bypass. */
    const int32_t my_tid = (int32_t)fp_sc0(FP_NR_gettid);
    const uint64_t owner_bits = ((uint64_t)(uint32_t)(my_tid + 1)) << 32;
    uint64_t s = 0;
    int locked = 0;
    for (long spins = 0;; spins++) {
        s = __atomic_load_n(&g_vroot_word, __ATOMIC_RELAXED);
        if (!(s & 1U)) {
            uint64_t want = ((s & 0xffffffffULL) + 1ULL) | owner_bits;
            if (__atomic_compare_exchange_n(&g_vroot_word, &s, want, 0,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                locked = 1;
                break;
            }
            continue;
        }
        if ((uint32_t)(s >> 32) == (uint32_t)(my_tid + 1))
            return;
        if (spins > FP_VROOT_LOCK_MAX)
            return;
        fp_cpu_relax();
    }
    if (!locked)
        return;
    fp_dircache_invalidate();
    uint32_t cur = __atomic_load_n(&g_vroot_cur, __ATOMIC_ACQUIRE) & 1U;
    fp_memcpy(g_vroot_slot[cur ^ 1U], src, nl);
    g_vroot_slot[cur ^ 1U][nl] = '\0';
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_vroot_cur, cur ^ 1U, __ATOMIC_RELEASE);
    {
        uint64_t curw = __atomic_load_n(&g_vroot_word, __ATOMIC_RELAXED);
        uint64_t rel = (uint64_t)(uint32_t)(((curw & 0xffffffffULL) & ~1ULL) + 2ULL);
        __atomic_store_n(&g_vroot_word, rel, __ATOMIC_RELEASE);
    }
    fp_dircache_invalidate();
}
static int path_is_prefix(const char *prefix, size_t plen, const char *path, size_t pathlen) {
    if (plen == 1 && prefix[0] == '/')
        return path[0] == '/';
    if (pathlen < plen)
        return 0;
    if (fp_memcmp(prefix, path, plen) != 0)
        return 0;
    return path[plen] == '\0' || path[plen] == '/';
}

int fp_is_mountpoint(const char *guest_path) {
    if (fp_strcmp(guest_path, "/") == 0)
        return 1;
    size_t glen = fp_strlen(guest_path);
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        if (g_cfg->binds[i].glen == glen && fp_strcmp(g_cfg->binds[i].guest, guest_path) == 0)
            return 1;
    }
    return 0;
}

/* Virtual mount identity for RESOLVE_NO_XDEV.  The host st_dev check cannot
 * see a bind mount whose source lives on the same filesystem as the rootfs or
 * another bind; the most-specific configured bind is the guest mount domain,
 * and crossing from it to the rootfs or a different bind is a mount crossing. */
static int guest_mount_domain(const char *guest_path) {
    size_t glen = fp_strlen(guest_path);
    int best = -1;
    uint32_t best_len = 0;
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (b->glen > best_len && path_is_prefix(b->guest, b->glen, guest_path, glen)) {
            best = (int)i;
            best_len = b->glen;
        }
    }
    return best;
}

/* Conservative check for descriptor paths: an fd opened through a read-only
 * bind must stay read-only even when the same host path is also reachable via
 * the writable rootfs and detranslation picks that spelling. */
int fp_host_is_ro_prefix(const char *host_path) {
    size_t hlen = fp_strlen(host_path);
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (b->ro && path_is_prefix(b->host, b->hlen, host_path, hlen))
            return 1;
    }
    return 0;
}

int fp_guest_is_ro_bind(const char *guest_path) {
    size_t glen = fp_strlen(guest_path);
    int best = -1;
    uint32_t best_len = 0;
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (b->glen > best_len && path_is_prefix(b->guest, b->glen, guest_path, glen)) {
            best = (int)i;
            best_len = b->glen;
        }
    }
    return best >= 0 && g_cfg->binds[best].ro;
}

/* A dirfd whose target does not detranslate may still be a compat namespace we
 * expose with identical guest and host spelling (or /dev/shm).  Returns the
 * guest path for it and NULL otherwise; never returns a host-only path, so the
 * caller can keep walking components (which clamps ".." and keeps the
 * /proc/<pid>/root guard). */
const char *fp_compat_guest_for_host(const char *h, char *out, size_t out_sz) {
    static const char *const idents[] = { "/proc", "/dev", "/sys", "/apex", "/linkerconfig" };
    size_t hl = fp_strlen(h);
    for (size_t i = 0; i < sizeof(idents) / sizeof(idents[0]); i++) {
        size_t n = fp_strlen(idents[i]);
        if (path_is_prefix(idents[i], n, h, hl)) {
            if (hl >= out_sz) return NULL;
            fp_strcpy(out, h);
            return out;
        }
    }
    size_t sl = fp_strlen(g_cfg->shm_dir);
    if (sl && path_is_prefix(g_cfg->shm_dir, sl, h, hl)) {
        size_t tail = hl - sl;
        if (8 + tail >= out_sz) return NULL;
        fp_strcpy(out, "/dev/shm");
        if (tail) fp_strcpy(out + 8, h + sl);
        return out;
    }
    return NULL;
}

/* Parse /proc/<id>[/task/<tid>]/<what> into its parts.  Returns 1 only when
 * the path has at least an id and a following component. */
static int proc_path_parts(const char *path, const char **id, size_t *id_len,
                           const char **what) {
    if (!path || fp_strncmp(path, "/proc/", 6) != 0) return 0;
    const char *p = path + 6;
    const char *sl = fp_strchr(p, '/');
    if (!sl) return 0;
    *id = p;
    *id_len = (size_t)(sl - p);
    if (*id_len == 0) return 0;
    p = sl + 1;
    if (fp_strncmp(p, "task/", 5) == 0) {
        const char *q = p + 5;
        if (*q < '0' || *q > '9') return 0;
        while (*q >= '0' && *q <= '9') q++;
        if (*q != '/') return 0;
        p = q + 1;
    }
    *what = p;
    return 1;
}

static int proc_id_is_self(const char *id, size_t len, long my_pid) {
    if ((len == 4 && fp_strncmp(id, "self", 4) == 0) ||
        (len == 11 && fp_strncmp(id, "thread-self", 11) == 0))
        return 1;
    if (len == 0 || len > 18) return 0;
    long v = 0;
    for (size_t i = 0; i < len; i++) {
        if (id[i] < '0' || id[i] > '9') return 0;
        v = v * 10 + (id[i] - '0');
    }
    return v == my_pid;
}

int fp_path_has_magiclink(const char *path) {
    if (!path) return 0;
    if (fp_strstr(path, "/dev/fd/") != NULL) return 1;
    const char *p = path;
    while ((p = fp_strstr(p, "/proc/")) != NULL) {
        const char *q = p + 6;
        const char *seg = q;
        while (*q && *q != '/') q++;
        size_t idlen = (size_t)(q - seg);
        int id_numeric = idlen > 0 && idlen <= 18;
        if (id_numeric) {
            for (size_t i = 0; i < idlen; i++)
                if (seg[i] < '0' || seg[i] > '9') { id_numeric = 0; break; }
        }
        int id_self = (idlen == 4 && fp_strncmp(seg, "self", 4) == 0) ||
                      (idlen == 11 && fp_strncmp(seg, "thread-self", 11) == 0);
        /* /proc/self and /proc/thread-self are themselves magic symlinks, so
         * every descendant path traverses one. */
        if (id_self) return 1;
        if (id_numeric && *q == '/') {
            const char *r = q + 1;
            if (fp_strncmp(r, "task/", 5) == 0) {
                const char *d = r + 5;
                if (*d >= '0' && *d <= '9') {
                    while (*d >= '0' && *d <= '9') d++;
                    if (*d == '/') r = d + 1;
                    else r = NULL;
                } else {
                    r = NULL;
                }
            }
            if (r) {
                const char *end = fp_strchr(r, '/');
                size_t nlen = end ? (size_t)(end - r) : fp_strlen(r);
                if (nlen == 2 && fp_strncmp(r, "fd", 2) == 0) {
                    if (r[2] == '/' && r[3] >= '0' && r[3] <= '9')
                        return 1;
                } else if ((nlen == 4 && fp_strncmp(r, "root", 4) == 0) ||
                           (nlen == 3 && fp_strncmp(r, "cwd", 3) == 0) ||
                           (nlen == 3 && fp_strncmp(r, "exe", 3) == 0) ||
                           (nlen == 3 && fp_strncmp(r, "mem", 3) == 0) ||
                           (nlen == 9 && fp_strncmp(r, "map_files", 9) == 0)) {
                    return 1;
                }
            }
        }
        p += 6;
    }
    return 0;
}

/* /proc/<self|thread-self|tid>[/task/<tid>]/{root,cwd,exe,fd/N,mem,map_files}
 * are magic links to host kernel objects; none may fall back to the host
 * /proc via android_compat. */
int fp_proc_escape_subpath(const char *p) {
    const char *id, *what;
    size_t id_len;
    if (!proc_path_parts(p, &id, &id_len, &what)) return 0;
    int valid_id = (id_len == 4 && fp_strncmp(id, "self", 4) == 0) ||
                   (id_len == 11 && fp_strncmp(id, "thread-self", 11) == 0);
    if (!valid_id && id_len > 0 && id_len <= 18) {
        valid_id = 1;
        for (size_t i = 0; i < id_len; i++)
            if (id[i] < '0' || id[i] > '9') { valid_id = 0; break; }
    }
    if (!valid_id) return 0;
    if (fp_strcmp(what, "root") == 0 || fp_strncmp(what, "root/", 5) == 0 ||
        fp_strcmp(what, "cwd") == 0 || fp_strncmp(what, "cwd/", 4) == 0 ||
        fp_strcmp(what, "exe") == 0 || fp_strncmp(what, "exe/", 4) == 0 ||
        fp_strncmp(what, "fd/", 3) == 0 ||
        fp_strcmp(what, "mem") == 0 || fp_strncmp(what, "mem/", 4) == 0 ||
        fp_strcmp(what, "map_files") == 0 || fp_strncmp(what, "map_files/", 10) == 0)
        return 1;
    return 0;
}

int fp_is_virtual_bind_parent(const char *guest_path) {
    size_t glen = fp_strlen(guest_path);
    if (glen <= 1) return 0;
    if (g_cfg->android_compat && fp_strcmp(guest_path, "/linkerconfig") == 0)
        return 1;
    if (g_cfg->android_compat && fp_strcmp(guest_path, "/dev") == 0) {
        /* An explicit -b SRC:/dev is authoritative (compat with PRoot); without
         * it the rootfs /dev is the directory that lists the device whitelist. */
        for (uint32_t i = 0; i < g_cfg->nbinds; i++)
            if (g_cfg->binds[i].glen == 4 &&
                fp_strcmp(g_cfg->binds[i].guest, "/dev") == 0)
                return 0;
        return 1;
    }
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (b->glen > glen &&
            fp_memcmp(b->guest, guest_path, glen) == 0 &&
            b->guest[glen] == '/')
            return 1;
    }
    return 0;
}

/* 1 when an explicit bind covers guest_path.  Used to keep compat device/shm
 * fallbacks from overriding an authoritative -b SRC:/dev (or file bind) after
 * the bind's own path returns ENOENT. */
int fp_guest_has_covering_bind(const char *guest_path) {
    size_t glen = fp_strlen(guest_path);
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (path_is_prefix(b->guest, b->glen, guest_path, glen))
            return 1;
    }
    return 0;
}

/* "/dev/shm" itself or a descendant: a compat virtual directory in tmp_dir. */
static int is_guest_dev_shm(const char *p) {
    return fp_strncmp(p, "/dev/shm", 8) == 0 && (p[8] == '\0' || p[8] == '/');
}

/* Android compat whitelist: without an explicit bind covering the path, guest
 * /dev leaves such as null/zero/console must resolve to the host device rather
 * than a rootfs-created regular file (O_CREAT redirections like 2>/dev/null
 * otherwise poison the rootfs /dev directory).  /dev itself stays rootfs-backed
 * so directory listings can be synthesized; unlisted names keep normal rootfs
 * translation and never expose arbitrary host device nodes.  Returns 1 when
 * mapped, 0 when not handled, or a negative errno when the translated host path
 * would exceed FP_PATH_MAX. */
static int guest_dev_whitelist_host(const char *guest_path, char *host_out) {
    if (!g_cfg->android_compat) return 0;
    if (fp_strncmp(guest_path, "/dev/", 5) != 0) return 0;
    const char *leaf = guest_path + 5;
    if (leaf[0] == '\0') return 0;
    if (fp_strcmp(leaf, "console") == 0) {
        fp_strcpy(host_out, "/dev/tty");
        return 1;
    }
    if (fp_strcmp(leaf, "null") == 0 ||
        fp_strcmp(leaf, "zero") == 0 ||
        fp_strcmp(leaf, "full") == 0 ||
        fp_strcmp(leaf, "random") == 0 ||
        fp_strcmp(leaf, "urandom") == 0 ||
        fp_strcmp(leaf, "tty") == 0 ||
        fp_strcmp(leaf, "ptmx") == 0 ||
        fp_strcmp(leaf, "pts") == 0 ||
        fp_strncmp(leaf, "pts/", 4) == 0) {
        fp_strcpy(host_out, guest_path);
        return 1;
    }
    if (fp_strcmp(leaf, "stdin") == 0) { fp_strcpy(host_out, "/proc/self/fd/0"); return 1; }
    if (fp_strcmp(leaf, "stdout") == 0) { fp_strcpy(host_out, "/proc/self/fd/1"); return 1; }
    if (fp_strcmp(leaf, "stderr") == 0) { fp_strcpy(host_out, "/proc/self/fd/2"); return 1; }
    if (fp_strcmp(leaf, "fd") == 0) { fp_strcpy(host_out, "/proc/self/fd"); return 1; }
    if (fp_strncmp(leaf, "fd/", 3) == 0) {
        /* host = "/proc/self/fd" (13 bytes) + leaf+2 ("/<n>"); the result is
         * 6 bytes longer than "/dev/<leaf>", so bound the actual destination. */
        size_t llen = fp_strlen(leaf);
        if (11 + llen >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
        fp_strcpy(host_out, "/proc/self/fd");
        fp_strcpy(host_out + 13, leaf + 2);
        return 1;
    }
    return 0;
}

static int guest_to_host_len(const char *guest_path, size_t glen, char *host_out) {
    uint32_t matched_glen = 0;
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (path_is_prefix(b->guest, b->glen, guest_path, glen)) {
            matched_glen = b->glen;
            const char *rest = (b->glen == 1) ? guest_path : guest_path + b->glen;
            size_t restlen = (b->glen == 1) ? glen : glen - b->glen;
            if (b->hlen == 1 && b->host[0] == '/') {
                if (restlen) fp_memcpy(host_out, rest, restlen + 1);
                else fp_strcpy(host_out, "/");
            } else if (restlen == 0) {
                fp_strcpy(host_out, b->host);
            } else {
                if (b->hlen + restlen >= FP_PATH_MAX)
                    return -FP_ENAMETOOLONG;
                fp_memcpy(host_out, b->host, b->hlen);
                fp_memcpy(host_out + b->hlen, rest, restlen + 1);
            }
            break;
        }
    }
    if (matched_glen == 0) {
        if (g_cfg->android_compat && g_cfg->shm_dir[0] &&
            is_guest_dev_shm(guest_path)) {
            const char *rest = guest_path + 8;
            size_t restlen = glen - 8;
            size_t sl = fp_strlen(g_cfg->shm_dir);
            if (sl + restlen >= FP_PATH_MAX)
                return -FP_ENAMETOOLONG;
            fp_memcpy(host_out, g_cfg->shm_dir, sl);
            fp_memcpy(host_out + sl, rest, restlen + 1);
        } else {
            int dr = guest_dev_whitelist_host(guest_path, host_out);
            if (dr < 0) return dr;
            if (!dr) {
                if (g_cfg->rootfs_len == 1 && g_cfg->rootfs[0] == '/') {
                    fp_memcpy(host_out, guest_path, glen + 1);
                } else if (glen == 1 && guest_path[0] == '/') {
                    fp_strcpy(host_out, g_cfg->rootfs);
                } else {
                    if (g_cfg->rootfs_len + glen >= FP_PATH_MAX)
                        return -FP_ENAMETOOLONG;
                    fp_memcpy(host_out, g_cfg->rootfs, g_cfg->rootfs_len);
                    fp_memcpy(host_out + g_cfg->rootfs_len, guest_path, glen + 1);
                }
                if (g_cfg->overlay_lower[0]) {
                    FpScratch *ovs = fp_overlay_bound_scratch();
                    int acquired = 0;
                    if (!ovs) { ovs = fp_scratch_acquire(); acquired = ovs != NULL; }
                    if (!ovs) return -FP_ENOMEM;
                    int ov = fp_overlay_map_guest(guest_path, host_out, ovs);
                    if (acquired) fp_scratch_release(ovs);
                    if (ov < 0) return ov;
                }
            }
        }
    }
    return 0;
}

int fp_guest_to_host(const char *guest_path, char *host_out) {
    return guest_to_host_len(guest_path, fp_strlen(guest_path), host_out);
}

/* Component-walk lookup: resolve an existing upper/lower object without
 * applying write/create semantics (no copy-up, no EEXIST, no whiteout
 * errors).  The final path still uses fp_guest_to_host in the active mode. */
static int fp_guest_to_host_lookup(const char *guest_path, char *host_out) {
    if (!g_cfg->overlay_lower[0])
        return fp_guest_to_host(guest_path, host_out);
    int saved = fp_overlay_mode();
    fp_overlay_set_write(FP_OV_MODE_LOOKUP);
    int r = fp_guest_to_host(guest_path, host_out);
    fp_overlay_set_write(saved);
    return r;
}

int fp_detranslate_path(const char *host_path, char *guest_out) {
    size_t hlen = fp_strlen(host_path);
    int best_idx = -1;
    uint32_t best_hlen = 0;

    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (path_is_prefix(b->host, b->hlen, host_path, hlen)) {
            /* If host bind is "/" and we have rootfs, skip unless rootfs doesn't match */
            if (b->hlen > best_hlen) {
                best_hlen = b->hlen;
                best_idx = (int)i;
            }
        }
    }
    /* Rootfs (upper) and overlay lower root are both host prefixes for the
     * same guest namespace; choose the longest matching virtual prefix so a
     * lower-backed cwd/fd/maps path detranslates instead of leaking the host
     * path or failing ENOENT. */
    {
        const char *virt = NULL;
        uint32_t virt_len = 0;
        if (path_is_prefix(g_cfg->rootfs, g_cfg->rootfs_len, host_path, hlen)) {
            virt = g_cfg->rootfs;
            virt_len = g_cfg->rootfs_len;
        }
        if (g_cfg->overlay_lower[0]) {
            size_t llen = fp_strlen(g_cfg->overlay_lower);
            if (llen < FP_PATH_MAX &&
                path_is_prefix(g_cfg->overlay_lower, (uint32_t)llen, host_path, hlen) &&
                llen > virt_len) {
                virt = g_cfg->overlay_lower;
                virt_len = (uint32_t)llen;
            }
        }
        if (virt && virt_len >= best_hlen) {
            const char *rest = (virt_len == 1) ? host_path : host_path + virt_len;
            if (rest[0] == '\0') {
                fp_strcpy(guest_out, "/");
                return 0;
            }
            if (fp_strlen(rest) >= FP_PATH_MAX)
                return -FP_ENAMETOOLONG;
            fp_strcpy(guest_out, rest);
            return 0;
        }
    }
    if (best_idx >= 0) {
        const FpBind *b = &g_cfg->binds[best_idx];
        const char *rest = (b->hlen == 1) ? host_path : host_path + b->hlen;
        if (rest[0] == '\0') {
            fp_strcpy(guest_out, b->guest);
            return 0;
        }
        if (b->glen == 1 && b->guest[0] == '/') {
            fp_strcpy(guest_out, rest);
            return 0;
        }
        if (b->glen + fp_strlen(rest) >= FP_PATH_MAX)
            return -FP_ENAMETOOLONG;
        fp_memcpy(guest_out, b->guest, b->glen);
        fp_strcpy(guest_out + b->glen, rest);
        return 0;
    }
    return -FP_ENOENT;
}

static int ent_str_eq(const char *a, const char *b, size_t max) {
    for (size_t i = 0; i < max; i++) {
        if (a[i] != b[i]) return 0;
        if (a[i] == '\0') return 1;
    }
    return 0;
}

static void ent_str_copy(char *out, const char *in, size_t max) {
    size_t i = 0;
    if (!max) return;
    for (; i + 1 < max && in[i]; i++) out[i] = in[i];
    out[i] = '\0';
}

static int dircache_lookup(const char *guest_dir, size_t n, char *host_out) {
    uint32_t epoch;
    if (!dir_epoch_is_shared(&epoch)) return 0;
    uint32_t h = fnv1a(guest_dir, n);
    uint32_t base = (h & (FP_DC_BUCKETS - 1)) * 2U;

    for (uint32_t w = 0; w < 2; w++) {
        FpDirEntry *e = &g_dircache[base + w];
        uint32_t s1 = __atomic_load_n(&e->seq, __ATOMIC_ACQUIRE);
        if (s1 & 1U) continue;
        if (e->epoch != epoch || e->hash != h) continue;
        if (!ent_str_eq(e->guest, guest_dir, FP_PATH_MAX)) continue;
        uint64_t now = read_ticks();
        uint64_t ttl = ttl_ticks();
        if ((now - e->ts_ticks) >= ttl) continue;
        ent_str_copy(host_out, e->host, FP_PATH_MAX);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&e->seq, __ATOMIC_ACQUIRE) == s1)
            return 1;
    }
    return 0;
}

static void dircache_store(const char *guest_dir, size_t n, const char *host_dir) {
    if (fp_in_vfork_child()) return;
    uint32_t epoch;
    if (!dir_epoch_is_shared(&epoch)) return;
    if (n >= FP_PATH_MAX || fp_strlen(host_dir) >= FP_PATH_MAX)
        return;
    uint32_t h = fnv1a(guest_dir, n);
    uint32_t base = (h & (FP_DC_BUCKETS - 1)) * 2U;
    uint64_t now = read_ticks();

    uint32_t pick = base;
    uint64_t best_ts = UINT64_MAX;
    for (uint32_t w = 0; w < 2; w++) {
        FpDirEntry *e = &g_dircache[base + w];
        if (e->epoch != epoch || ent_str_eq(e->guest, guest_dir, FP_PATH_MAX)) {
            pick = base + w;
            break;
        }
        if (e->ts_ticks < best_ts) {
            best_ts = e->ts_ticks;
            pick = base + w;
        }
    }

    FpDirEntry *e = &g_dircache[pick];
    uint32_t s0 = __atomic_load_n(&e->seq, __ATOMIC_RELAXED) & ~1U;
    if (!__atomic_compare_exchange_n(&e->seq, &s0, s0 + 1U, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
        return;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    e->epoch = epoch;
    e->hash = h;
    e->ts_ticks = now;
    fp_strcpy(e->guest, guest_dir);
    fp_strcpy(e->host, host_dir);
    __atomic_store_n(&e->seq, s0 + 2U, __ATOMIC_RELEASE);
}

/* Reclaim a poisoned pin; must hold e->lock.  The cached descriptor may now be
 * the guest's own fd, so it is orphaned, never closed. */
static void fdcache_reclaim_poisoned(FpFdEntry *e) {
    if (!__atomic_load_n(&e->poisoned, __ATOMIC_RELAXED)) return;
    e->dirfd = -1;
    e->epoch = 0;
    e->hash = 0;
    /* An in-flight pin may still hold refs and will release it later; never
     * zero the count under it (a later release would underflow and kill the
     * slot for the rest of the process). */
    if (__atomic_load_n(&e->refs, __ATOMIC_RELAXED) == 0)
        __atomic_store_n(&e->poisoned, 0U, __ATOMIC_RELEASE);
}

/* Open host_dir component by component with O_PATH|O_NOFOLLOW, rejecting
 * any symlink component (final or intermediate) and proving every step is a
 * real directory.  A directory swapped for a symlink to a host path outside
 * the rootfs answers -FP_ELOOP instead of being pinned, without needing a
 * FP_PATH_MAX scratch buffer. */
static long verified_dir_open(const char *host_dir) {
    if (!host_dir || host_dir[0] != '/') return -FP_EINVAL;
    size_t hlen = fp_strlen(host_dir);
    /* Anchor at the longest configured host base that is a component prefix
     * of host_dir: rootfs (the overlay upper when overlay_lower is set), the
     * overlay lower, and each bind host (a file bind fails O_DIRECTORY below
     * and the next candidate is tried).  Opening the trusted base in one
     * openat may follow symlinks inside the configured base itself (e.g.
     * /data/data on Android); the guest-derived tail is still walked with
     * O_NOFOLLOW plus a per-component S_ISDIR check. */
    uint64_t tried[3] = { 0, 0, 0 };
    uint32_t nbinds = 0;
    if (g_cfg) {
        nbinds = g_cfg->nbinds;
        if (nbinds > FP_MAX_BINDS) nbinds = FP_MAX_BINDS;
    }
    uint32_t total = g_cfg ? 2U + nbinds : 0U;
    long cur = -1;
    const char *tail = host_dir;
    for (uint32_t attempt = 0; attempt < total; attempt++) {
        const char *best = NULL;
        uint32_t best_len = 0;
        uint32_t best_idx = 0;
        for (uint32_t i = 0; i < total; i++) {
            if (tried[i >> 6] & (1ULL << (i & 63))) continue;
            const char *cand;
            if (i == 0) {
                cand = g_cfg->rootfs;
            } else if (i == 1) {
                cand = g_cfg->overlay_lower;
            } else {
                cand = g_cfg->binds[i - 2].host;
            }
            if (!cand[0]) continue;
            size_t clen = fp_strlen(cand);
            if (clen > hlen) continue;
            if (!path_is_prefix(cand, clen, host_dir, hlen)) continue;
            if (clen > best_len) {
                best_len = (uint32_t)clen;
                best = cand;
                best_idx = i;
            }
        }
        if (!best) break;
        tried[best_idx >> 6] |= 1ULL << (best_idx & 63);
        long bfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)best,
                          FP_O_PATH | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
        if (bfd >= 0) {
            cur = bfd;
            tail = host_dir + best_len;
            break;
        }
    }
    if (cur < 0) {
        /* No candidate matched, or every matching candidate failed its
         * O_DIRECTORY open: preserve the old walk from "/". */
        cur = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/",
                     FP_O_PATH | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
        if (cur < 0) return cur;
        tail = host_dir;
    }
    const char *p = tail;
    while (*p == '/') p++;
    while (*p) {
        const char *q = p;
        while (*q && *q != '/') q++;
        size_t clen = (size_t)(q - p);
        if (clen >= 256) {
            fp_sc1(FP_NR_close, cur);
            return -FP_ENAMETOOLONG;
        }
        /* Normalized host paths never carry these; reject defensively so a
         * tail can never walk out of the anchored base. */
        if ((clen == 1 && p[0] == '.') ||
            (clen == 2 && p[0] == '.' && p[1] == '.')) {
            fp_sc1(FP_NR_close, cur);
            return -FP_EINVAL;
        }
        char comp[256];
        fp_memcpy(comp, p, clen);
        comp[clen] = '\0';
        long nfd = fp_sc4(FP_NR_openat, cur, (long)comp,
                          FP_O_PATH | FP_O_NOFOLLOW | FP_O_DIRECTORY |
                          FP_O_CLOEXEC, 0);
        if (nfd < 0) {
            fp_sc1(FP_NR_close, cur);
            return nfd;
        }
        struct fp_stat st;
        if (fp_sc2(FP_NR_fstat, nfd, (long)&st) != 0) {
            fp_sc1(FP_NR_close, nfd);
            fp_sc1(FP_NR_close, cur);
            return -FP_ENOENT;
        }
        if (!FP_S_ISDIR(st.st_mode)) {
            fp_sc1(FP_NR_close, nfd);
            fp_sc1(FP_NR_close, cur);
            return -FP_ELOOP;
        }
        fp_sc1(FP_NR_close, cur);
        cur = nfd;
        while (*q == '/') q++;
        p = q;
    }
    return cur;
}

/* verified_fd, when >= 0, is an already verified directory descriptor for
 * host_dir owned by the caller (borrowed here, then duplicated above
 * FP_FD_CACHE_MIN).  Otherwise the host path is opened component-wise with
 * O_NOFOLLOW, never blindly. */
static int fdcache_pin(const char *guest_dir, size_t n, const char *host_dir,
                       int verified_fd, int *slot_out) {
    if (slot_out) *slot_out = -1;
    /* Pinned host fds live at >= FP_FD_CACHE_MIN and there are up to
     * FP_FD_CACHE_SZ of them: equality with FP_FD_CACHE_MIN would make the
     * very first F_DUPFD_CLOEXEC fail with EMFILE. */
    if (!g_cfg || g_cfg->rlim_nofile < FP_FD_CACHE_MIN + FP_FD_CACHE_SZ || fp_in_vfork_child()) return -1;
    uint32_t epoch;
    if (!dir_epoch_is_shared(&epoch)) return -1;
    if (n == 0 || n >= FP_PATH_MAX) return -1;
    uint32_t h = fnv1a(guest_dir, n);
    uint32_t idx = h & (FP_FD_CACHE_SZ - 1);
    FpFdEntry *e = &g_fdcache[idx];

    if (__atomic_exchange_n(&e->lock, 1U, __ATOMIC_ACQUIRE) != 0)
        return -1;

    fdcache_reclaim_poisoned(e);
    if (e->dirfd > 0 && e->epoch == epoch && e->hash == h && fp_strcmp(e->guest, guest_dir) == 0) {
        __atomic_add_fetch(&e->refs, 1, __ATOMIC_RELAXED);
        int fd = e->dirfd;
        __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
        if (slot_out) *slot_out = (int)idx;
        return fd;
    }

    if (__atomic_load_n(&e->refs, __ATOMIC_RELAXED) != 0) {
        __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
        return -1;
    }

    if (e->dirfd > 0) {
        fp_sc1(FP_NR_close, e->dirfd);
        e->dirfd = -1;
    }

    long raw;
    int opened_here = 0;
    if (verified_fd >= 0) {
        raw = verified_fd;
    } else {
        raw = verified_dir_open(host_dir);
        if (raw < 0) {
            __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
            return raw == -FP_ELOOP ? -FP_ELOOP : -1;
        }
        opened_here = 1;
    }
    long hfd = fp_sc3(FP_NR_fcntl, raw, FP_F_DUPFD_CLOEXEC, FP_FD_CACHE_MIN);
    if (opened_here) fp_sc1(FP_NR_close, raw);
    if (hfd < 0) {
        __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
        return -1;
    }
    e->epoch = epoch;
    e->hash = h;
    e->dirfd = (int)hfd;
    fp_strcpy(e->guest, guest_dir);
    __atomic_add_fetch(&e->refs, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
    if (slot_out) *slot_out = (int)idx;
    return (int)hfd;
}

void fp_fdcache_release(int slot) {
    if (slot >= 0 && slot < FP_FD_CACHE_SZ)
        __atomic_sub_fetch(&g_fdcache[slot].refs, 1, __ATOMIC_RELAXED);
}

static void fdcache_invalidate_slot(int slot) {
    if (slot < 0 || slot >= FP_FD_CACHE_SZ || fp_in_vfork_child()) return;
    FpFdEntry *e = &g_fdcache[slot];
    if (__atomic_exchange_n(&e->lock, 1U, __ATOMIC_ACQUIRE) != 0) return;
    fdcache_reclaim_poisoned(e);
    if (e->dirfd > 0 && __atomic_load_n(&e->refs, __ATOMIC_RELAXED) == 0) {
        fp_sc1(FP_NR_close, e->dirfd);
        e->dirfd = -1;
    }
    __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
}

void fp_dircache_drop_fd(const char *guest_dir) {
    size_t n = fp_strlen(guest_dir);
    uint32_t h = fnv1a(guest_dir, n);
    fdcache_invalidate_slot((int)(h & (FP_FD_CACHE_SZ - 1)));
}

void fp_dircache_drop_all_fds(void) {
    fp_dircache_invalidate();
    for (int i = 0; i < FP_FD_CACHE_SZ; i++)
        fdcache_invalidate_slot(i);
}

void fp_vroot_strip(const char *in, char *out, size_t out_sz) {
    if (!in) in = "/";
    uint32_t idx = __atomic_load_n(&g_vroot_cur, __ATOMIC_ACQUIRE) & 1U;
    const char *vroot = g_vroot_slot[idx];
    const char *p = in;
    if (vroot[1] != '\0') {
        size_t vl = fp_strlen(vroot);
        if (fp_strncmp(in, vroot, vl) == 0 && (in[vl] == '\0' || in[vl] == '/'))
            p = (in[vl] == '\0') ? "/" : in + vl;
    }
    size_t len = fp_strnlen(p, out_sz - 1);
    fp_memcpy(out, p, len);
    out[len] = '\0';
}

void fp_fdcache_drop_dirfd(int fd) {
    if (fd < FP_FD_CACHE_MIN || fp_in_vfork_child())
        return;
    for (int i = 0; i < FP_FD_CACHE_SZ; i++) {
        FpFdEntry *e = &g_fdcache[i];
        /* Bounded retry: the owner may be a thread inside fdcache_pin; spinning
         * forever would deadlock if that thread is this one.  A slot that stays
         * locked keeps its stale pin for one eviction cycle at worst. */
        int locked = 1;
        for (int tries = 0; tries < 64 && locked; tries++)
            locked = __atomic_exchange_n(&e->lock, 1U, __ATOMIC_ACQUIRE) != 0;
        if (locked) {
            /* Give-up: the number now belongs to the guest.  Only set the
             * poison byte; the owner may still be inside fdcache_pin writing
             * the other fields, and it may yet install the guest's number here
             * as a "pin".  A poisoned slot is reclaimed (never closed) by the
             * next pin / invalidate that gets the lock. */
            __atomic_store_n(&e->poisoned, 1U, __ATOMIC_RELEASE);
            continue;
        }
        if (e->dirfd == fd) {
            /* The guest now owns this number: never close it, just forget the pin. */
            e->dirfd = -1;
            e->epoch = 0;
        }
        __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
    }
}

static void pop_component(char *path) {
    size_t len = fp_strlen(path);
    if (len <= 1) {
        path[0] = '/';
        path[1] = '\0';
        return;
    }
    while (len > 1 && path[len - 1] == '/') len--;
    while (len > 1 && path[len - 1] != '/') len--;
    if (len > 1) len--;
    path[len] = '\0';
    if (len == 0) {
        path[0] = '/';
        path[1] = '\0';
    }
}

/* True when the first component of a relative path is "." or "..".  The
 * walker resolves those lexically ("." is a no-op, ".." pops) without ever
 * stat-ing the descriptor, which is exactly where a non-directory dirfd could
 * otherwise escape; the kernel still requires the dirfd to name a directory. */
static int first_component_is_dot(const char *p) {
    while (*p == '/') p++;
    if (p[0] != '.') return 0;
    if (p[1] == '\0' || p[1] == '/') return 1;
    return p[1] == '.' && (p[2] == '\0' || p[2] == '/');
}

__attribute__((unused))
static int parse_proc_pid(const char *seg, long my_pid) {
    if (fp_strcmp(seg, "self") == 0 || fp_strcmp(seg, "thread-self") == 0)
        return 1;
    long v = 0;
    if (!seg[0]) return 0;
    for (size_t i = 0; seg[i]; i++) {
        if (seg[i] < '0' || seg[i] > '9') return 0;
        v = v * 10 + (seg[i] - '0');
    }
    return v == my_pid;
}

/* Keep a scoped walk inside scope_base_guest after a '..' or relative symlink
 * pop.  BENEATH reports EXDEV on escape; IN_ROOT clamps at the scope root. */
static int scope_after_pop(char *cur_guest, const char *scope_base_guest,
                           unsigned flags, int scope_used) {
    if (!scope_used || !scope_base_guest) return 0;
    size_t bl = fp_strlen(scope_base_guest);
    if (bl <= 1) return 0;
    if (path_is_prefix(scope_base_guest, bl, cur_guest, fp_strlen(cur_guest)))
        return 0;
    if (flags & FP_XLATE_IN_ROOT) {
        fp_strcpy(cur_guest, scope_base_guest);
        return 0;
    }
    return -FP_EXDEV;
}

/* BENEATH must reject a magic-link target outside the dirfd scope at
 * resolution time, before later components can walk back inside.  IN_ROOT
 * keeps its existing clamping/final-path behavior. */
static int scope_magic_target(const char *target, const char *scope_base_guest,
                              unsigned flags) {
    if (!scope_base_guest || (flags & FP_XLATE_IN_ROOT)) return 0;
    size_t bl = fp_strlen(scope_base_guest);
    while (bl > 1 && scope_base_guest[bl - 1] == '/') bl--;
    if (bl <= 1) return 0;
    if (path_is_prefix(scope_base_guest, bl, target, fp_strlen(target)))
        return 0;
    return -FP_EXDEV;
}

/* Compact a clean-path candidate into `out`, appended to `prefix` (the guest
 * cwd, or NULL for an absolute input).  Returns the resulting length, or 0 when
 * the path is unusable (trailing '/', embedded "..", overflow): the caller then
 * falls back to the component walker. */
static size_t compact_path(const char *prefix, const char *user_path, char *out) {
    size_t pos = 0;
    if (prefix) {
        pos = fp_strlen(prefix);
        if (pos == 1 && prefix[0] == '/') pos = 0;
        if (pos >= FP_PATH_MAX) return 0;
        if (prefix != out) fp_memcpy(out, prefix, pos);
    }
    const char *q = user_path;
    while (*q) {
        while (*q == '/') q++;
        if (*q == '\0') return 0;
        const char *sl = fp_strchr(q, '/');
        size_t clen = sl ? (size_t)(sl - q) : fp_strlen(q);
        if (clen == 1 && q[0] == '.') {
            if (!sl || sl[1] == '\0') return 0; /* trailing "/./": walker */
            q = sl + 1;
            continue;
        }
        if (clen == 2 && q[0] == '.' && q[1] == '.') return 0;
        if (pos + 1 + clen >= FP_PATH_MAX) return 0;
        out[pos++] = '/';
        fp_memcpy(out + pos, q, clen);
        pos += clen;
        if (!sl) break;
        q = sl + 1;
        if (*q == '\0') return 0;
    }
    if (pos == 0) return 0;
    out[pos] = '\0';
    return pos;
}

/* One-pass classifier for an absolute clean-path candidate.  Returns 1 when
 * the path is canonical (no empty, "." or ".." components), 0 when
 * compact_path() can normalise it (empty/"." components only), -1 when it
 * contains ".." and must use the component walker.  len_out is the string
 * length and last_slash_out the index of the last '/' (valid when >= 0). */
static int clean_abs_scan(const char *p, size_t *len_out, size_t *last_slash_out) {
    size_t i = 0, last = 0;
    int compact = 0;
    if (p[0] != '/') return -1;
    while (p[i]) {
        if (p[i] != '/') { i++; continue; }
        size_t start = i + 1;
        size_t j = start;
        while (p[j] && p[j] != '/') j++;
        size_t clen = j - start;
        if (clen == 0) {
            compact = 1;
        } else if (clen == 1 && p[start] == '.') {
            compact = 1;
        } else if (clen == 2 && p[start] == '.' && p[start + 1] == '.') {
            return -1;
        } else {
            last = i;
        }
        i = j;
    }
    *len_out = i;
    *last_slash_out = last;
    return compact ? 0 : 1;
}

/* Check if path is clean (no '.', '..', '//', or '/proc') and try fast parent
 * verification via lock-free dircache or single O_PATH open.
 */
static int try_fast_clean(int dirfd, const char *user_path, int follow_final,
                          char *host_out, char *guest_out,
                          struct fp_stat *st_out, int *st_valid, int *st_rc,
                          int *pinned_dirfd, int *pinned_slot, const char **base_out,
                          FpScratch *s) {
    if (st_valid) *st_valid = 0;
    if (st_rc) *st_rc = 0;
    if (pinned_dirfd) *pinned_dirfd = -1;
    if (pinned_slot) *pinned_slot = -1;
    if (base_out) *base_out = NULL;
    /* Overlay resolution can pick a lower child even when the parent exists
     * only in upper; pinning/dircache would resolve the child against the
     * upper parent only.  Always use the component walker for overlay paths. */
    if (g_cfg->overlay_lower[0]) return 0;

    const char *full_guest = user_path;
    size_t glen = 0, last_slash_idx = 0;
    if (user_path[0] != '/') {
        if (dirfd != FP_AT_FDCWD) return 0;
        fp_cwd_get(s->scratch2, FP_PATH_MAX);
        glen = compact_path(s->scratch2, user_path, s->scratch2);
        if (!glen) return 0;
        full_guest = s->scratch2;
        last_slash_idx = glen;
        while (last_slash_idx > 0 && full_guest[last_slash_idx - 1] != '/')
            last_slash_idx--;
        if (last_slash_idx == 0) return 0;
        last_slash_idx--;
    } else {
        int scan = clean_abs_scan(user_path, &glen, &last_slash_idx);
        if (scan < 0) return 0;
        if (scan == 0) {
            glen = compact_path(NULL, user_path, s->scratch2);
            if (!glen) return 0;
            full_guest = s->scratch2;
            last_slash_idx = glen;
            while (last_slash_idx > 0 && full_guest[last_slash_idx - 1] != '/')
                last_slash_idx--;
            if (last_slash_idx == 0) return 0;
            last_slash_idx--;
        }
    }
    if (last_slash_idx + 1 >= glen) return 0;
    if (fp_strncmp(full_guest, "/proc", 5) == 0 && (full_guest[5] == '\0' || full_guest[5] == '/'))
        return 0;
    const char *last_slash = full_guest + last_slash_idx;

    int have_parent = 0;
    int verified_fd = -1;
    if (last_slash != full_guest) {
        size_t plen = last_slash_idx;
        fp_memcpy(s->guest2, full_guest, plen);
        s->guest2[plen] = '\0';

        if (dircache_lookup(s->guest2, plen, s->host2)) {
            have_parent = 1;
        } else {
            if (guest_to_host_len(s->guest2, plen, s->scratch) < 0)
                return 0;
            long vfd = verified_dir_open(s->scratch);
            if (vfd < 0) return 0;
            verified_fd = (int)vfd;
            fp_memcpy(s->host2, s->scratch, fp_strlen(s->scratch) + 1);
            dircache_store(s->guest2, plen, s->host2);
            have_parent = 1;
        }
    }

    if (glen >= FP_PATH_MAX) {
        if (verified_fd >= 0) fp_sc1(FP_NR_close, verified_fd);
        return 0;
    }
    if (guest_out)
        fp_memcpy(guest_out, full_guest, glen + 1);
    if (guest_to_host_len(full_guest, glen, host_out) < 0) {
        if (verified_fd >= 0) fp_sc1(FP_NR_close, verified_fd);
        return 0;
    }

    int can_pin = have_parent && !fp_is_mountpoint(full_guest) &&
                  !(g_cfg->android_compat &&
                    !fp_guest_has_covering_bind(full_guest) &&
                    (fp_strcmp(full_guest, "/dev") == 0 ||
                     fp_strncmp(full_guest, "/dev/", 5) == 0 ||
                     fp_strcmp(full_guest, "/linkerconfig/ld.config.txt") == 0 ||
                     fp_strcmp(full_guest, "/etc/resolv.conf") == 0 ||
                     is_guest_dev_shm(full_guest)));
    if (g_cfg->android_compat && g_cfg->resolv_override &&
        fp_strcmp(full_guest, "/etc/resolv.conf") == 0) {
        if (verified_fd >= 0) fp_sc1(FP_NR_close, verified_fd);
        return 0;
    }
    if (follow_final) {
        struct fp_stat tmp_st;
        struct fp_stat *dst = st_out ? st_out : &tmp_st;
        long r = -1;
        int used_pin = 0;
        if (can_pin) {
            int pslot = -1;
            int pfd = fdcache_pin(s->guest2, last_slash_idx, s->host2,
                                  verified_fd, &pslot);
            if (verified_fd >= 0) {
                fp_sc1(FP_NR_close, verified_fd);
                verified_fd = -1;
            }
            if (pfd == -FP_ELOOP) return 0;
            if (pfd > 0) {
                r = fp_sc4(FP_NR_newfstatat, pfd, (long)(last_slash + 1),
                           (long)dst, FP_AT_SYMLINK_NOFOLLOW);
                fp_fdcache_release(pslot);
                if (r == -FP_EBADF || r == -FP_ENOTDIR) {
                    fdcache_invalidate_slot(pslot);
                } else {
                    used_pin = 1;
                }
            }
        }
        if (!used_pin) {
            r = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host_out,
                       (long)dst, FP_AT_SYMLINK_NOFOLLOW);
        }
        if (verified_fd >= 0) fp_sc1(FP_NR_close, verified_fd);
        if (r == 0) {
            if (FP_S_ISLNK(dst->st_mode))
                return 0;
            if (st_out && st_valid) {
                *st_valid = 1;
                if (st_rc) *st_rc = 0;
            }
        } else if ((r == -FP_ENOENT || r == -FP_ENOTDIR) && st_out && st_valid) {
            if (r == -FP_ENOENT && fp_is_virtual_bind_parent(full_guest))
                return 0;
            *st_valid = 1;
            if (st_rc) *st_rc = (int)r;
        }
    } else if (can_pin && pinned_dirfd && pinned_slot && base_out && guest_out) {
        int pslot = -1;
        int pfd = fdcache_pin(s->guest2, last_slash_idx, s->host2,
                              verified_fd, &pslot);
        if (verified_fd >= 0) {
            fp_sc1(FP_NR_close, verified_fd);
            verified_fd = -1;
        }
        if (pfd == -FP_ELOOP) return 0;
        if (pfd > 0) {
            *pinned_dirfd = pfd;
            *pinned_slot = pslot;
            *base_out = guest_out + last_slash_idx + 1;
        }
    }
    if (verified_fd >= 0) fp_sc1(FP_NR_close, verified_fd);
    return 1;
}

/* Bytes available from p to the end of one of the current scratch slot's
 * valid buffers, or 0 when p is not inside such a buffer. */
static size_t scratch_buf_avail(const FpScratch *s, const char *p) {
    if (!s || !p) return 0;
    static const struct { size_t off, len; } bufs[] = {
#define FP_SBUF(field) { offsetof(FpScratch, field), \
                         sizeof(((FpScratch *)0)->field) }
        FP_SBUF(stack_pad), FP_SBUF(host1), FP_SBUF(guest1), FP_SBUF(host2),
        FP_SBUF(guest2), FP_SBUF(scratch), FP_SBUF(scratch2),
        FP_SBUF(xhost1), FP_SBUF(xguest1), FP_SBUF(ov_up), FP_SBUF(ov_lo),
        FP_SBUF(ov_tmp1), FP_SBUF(ov_tmp2), FP_SBUF(ov_data),
        FP_SBUF(ov_guest), FP_SBUF(upath), FP_SBUF(dent_stage),
#undef FP_SBUF
    };
    uintptr_t base = (uintptr_t)s;
    uintptr_t a = (uintptr_t)p;
    if (a < base) return 0;
    size_t rel = (size_t)(a - base);
    for (size_t i = 0; i < sizeof(bufs) / sizeof(bufs[0]); i++) {
        if (rel >= bufs[i].off && rel < bufs[i].off + bufs[i].len)
            return bufs[i].off + bufs[i].len - rel;
    }
    return 0;
}

/* Validate and copy an incoming path pointer without dereferencing it in
 * loader space: chunked at page boundaries through copy_from_guest, so a
 * bad guest pointer answers -1 (EFAULT) and an overlong string -2
 * (ENAMETOOLONG) instead of a loader SIGSEGV.  Only addresses inside one
 * of the current scratch slot's live buffers bypass the kernel-mediated
 * copy (composed paths in scratch fields); any other address, including
 * other slots or guard pages in the pool range, goes through
 * copy_from_guest and fails with -EFAULT. */
static long path_copy_user(const char *user_path, const FpScratch *s,
                           char *dst, size_t dst_sz) {
    if (!user_path || !dst || dst_sz == 0) return -1;
    /* The caller already staged the string in dst (e.g. a path that is
     * passed back through translate after stage_guest_path): only measure
     * the existing bytes instead of copying them over themselves. */
    if (user_path == dst) {
        for (size_t i = 0; i < dst_sz; i++)
            if (dst[i] == '\0') return (long)i;
        return -2;
    }
    size_t pagesz = g_page_size ? (size_t)g_page_size : 4096;
    size_t total = 0;
    /* Cap the first copy at 256 bytes: most pathnames terminate well before
     * a full page, and the previous code copied a whole page per call. */
    size_t chunk_cap = 256;
    while (total < dst_sz) {
        uintptr_t cur = (uintptr_t)user_path + total;
        if (cur < (uintptr_t)user_path) return -1;
        size_t off = (size_t)(cur & (pagesz - 1));
        size_t want = pagesz - off;
        if (want > chunk_cap) want = chunk_cap;
        if (want > dst_sz - total) want = dst_sz - total;
        size_t inbuf = scratch_buf_avail(s, (const char *)cur);
        if (inbuf > 0) {
            if (want > inbuf) want = inbuf;
            fp_memcpy(dst + total, user_path + total, want);
        } else if (copy_from_guest(dst + total, user_path + total, want) < 0)
            return -1;
        for (size_t i = 0; i < want; i++)
            if (dst[total + i] == '\0') return (long)(total + i);
        total += want;
        chunk_cap = pagesz;
    }
    return -2;
}
/* Stage a guest pathname into a loader-owned buffer without ever
 * dereferencing the guest pointer in-process: predicates in trap.c
 * (fake-proc leaves, clean-component fast paths, magic-link scans)
 * run on this copy, so a bad guest pointer answers -1 (EFAULT)
 * instead of faulting the loader.  Returns the string length, -1 on
 * a copy fault, -2 when no NUL fits in dst_sz. */
long fp_copy_guest_path(const char *user_path, FpScratch *s,
                        char *dst, size_t dst_sz) {
    return path_copy_user(user_path, s, dst, dst_sz);
}

/* readlink("/proc/self/fd/N") appends " (deleted)" for an unlinked
 * object; strip it so detranslation sees the guest identity again.
 * Returns 1 when the suffix was present. */
static int path_strip_deleted(char *p) {
    static const char suf[] = " (deleted)";
    size_t n = fp_strlen(p);
    size_t sl = sizeof(suf) - 1;
    if (n >= sl && fp_memcmp(p + n - sl, suf, sl) == 0) {
        p[n - sl] = '\0';
        return 1;
    }
    return 0;
}

int fp_translate_clean_fd(int dirfd, const char *user_path,
                          char *host_out, char *guest_out,
                          int *pinned_dirfd, int *pinned_slot,
                          const char **base_out, FpScratch *s) {
    if (pinned_dirfd) *pinned_dirfd = -1;
    if (pinned_slot) *pinned_slot = -1;
    if (base_out) *base_out = NULL;
    if (!s) return 0;
    long plen = path_copy_user(user_path, s, s->upath, FP_PATH_MAX);
    if (plen <= 0) return 0;
    if (dirfd != FP_AT_FDCWD && s->upath[0] != '/')
        return 0;
    if (!fp_vroot_is_root())
        return 0;
    return try_fast_clean(dirfd, s->upath, 0, host_out, guest_out,
                          NULL, NULL, NULL, pinned_dirfd, pinned_slot, base_out, s);
}

static int translate_path_stat_impl(int dirfd, const char *user_path, int follow_final,
                                    char *host_out, char *guest_out, int *special_out,
                                    struct fp_stat *st_out, int *st_valid, int *st_rc,
                                    unsigned flags, FpScratch *s,
                                    const char *scope_base_guest) {
    if (special_out) *special_out = FP_SPECIAL_NONE;
    if (st_valid) *st_valid = 0;
    if (st_rc) *st_rc = 0;
    if (!user_path || !s)
        return -FP_EFAULT;
    long plen_ll = path_copy_user(user_path, s, s->upath, FP_PATH_MAX);
    if (plen_ll < 0)
        return plen_ll == -2 ? -FP_ENAMETOOLONG : -FP_EFAULT;
    user_path = s->upath;
    if (plen_ll == 0)
        return -FP_ENOENT;
    s->l2s_hit = 0;

    size_t ulen = (size_t)plen_ll;

    if (!scope_base_guest &&
        !(flags & (FP_XLATE_NO_SYMLINKS | FP_XLATE_NO_XDEV | FP_XLATE_NO_MAGICLINKS)) &&
        (dirfd == FP_AT_FDCWD || user_path[0] == '/') && fp_vroot_is_root() &&
        try_fast_clean(dirfd, user_path, follow_final, host_out, guest_out,
                       st_out, st_valid, st_rc, NULL, NULL, NULL, s))
        return 0;

    char *rem = s->scratch;
    char *cur_guest = s->guest2;
    char *cur_host = s->host2;
    char *vroot = s->host1;   /* free in this walker; keeps the frame small */
    fp_virtual_root_get(vroot, FP_PATH_MAX);
    size_t vroot_len = (vroot[1] == '\0') ? 0 : fp_strlen(vroot);

    int scope_used = 0;
    if (scope_base_guest && scope_base_guest[0] == '/' && user_path[0] == '/') {
        size_t bl = fp_strlen(scope_base_guest);
        if (bl == 1) {
            fp_strcpy(cur_guest, "/");
            fp_strcpy(rem, user_path + 1);
            scope_used = 1;
        } else if (fp_strncmp(user_path, scope_base_guest, bl) == 0 &&
                   (user_path[bl] == '\0' || user_path[bl] == '/')) {
            fp_strcpy(cur_guest, scope_base_guest);
            fp_strcpy(rem, user_path[bl] ? user_path + bl + 1 : "");
            scope_used = 1;
        }
    }
    if (!scope_used && user_path[0] == '/') {
        fp_strcpy(cur_guest, vroot);
        fp_strcpy(rem, user_path + 1);
    } else if (scope_used) {
        /* Composed scoped path is already reduced to base + suffix; the walk
         * starts in the dirfd's mount domain rather than at '/'. */
    } else if (dirfd == FP_AT_FDCWD) {
        fp_cwd_get(cur_guest, FP_PATH_MAX);
        fp_strcpy(rem, user_path);
    } else {
        /* A relative path whose first component is "." or ".." is folded by
         * the lexical walk below, which never stats the descriptor.  The
         * kernel still rejects a non-directory dirfd for any relative operand
         * (ENOTDIR), so prove it here — only for these spellings, keeping the
         * ordinary dirfd-relative syscall path free of extra stats.  The stat
         * is no-follow on the descriptor itself, so an O_PATH fd to a symlink
         * is not a directory even when its target is one, matching openat(2). */
        if (first_component_is_dot(user_path)) {
            struct fp_stat dstat;
            long dr = fp_sc4(FP_NR_newfstatat, dirfd, (long)"",
                             (long)&dstat, FP_AT_EMPTY_PATH);
            if (dr < 0)
                return (int)dr;
            if (!FP_S_ISDIR(dstat.st_mode))
                return -FP_ENOTDIR;
        }
        /* A tracked directory (virtual bind parent, external tmp dir) names a
         * guest path directly, exactly as its /proc/self/fd spelling does; the
         * readlink/detranslate path below would otherwise detranslate the
         * scratch host dir it really points at. */
        char *vg = s->guest1;
        if (fp_vdir_guest(dirfd, vg, FP_PATH_MAX)) {
            fp_strcpy(cur_guest, vg);
        } else {
            char fdlink[48];
            fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", dirfd);
            long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)fdlink,
                            (long)s->scratch2, FP_PATH_MAX - 1);
            if (n < 0)
                return (int)n;
            s->scratch2[n] = '\0';
            /* A deleted dirfd's name may already denote a new directory:
             * walking by name would silently switch objects.  Fail
             * closed instead of substituting the recreated directory. */
            if (path_strip_deleted(s->scratch2))
                return -FP_ENOENT;
            if (fp_detranslate_path(s->scratch2, cur_guest) < 0) {
                /* Not under the rootfs and not a bind host: only compat
                 * namespaces (guest spelling == host spelling, or /dev/shm)
                 * may be mapped back into guest space.  The component walker
                 * then re-applies ".." clamping and the /proc/<pid>/root
                 * guard, so no host window opens. */
                const char *mapped = fp_compat_guest_for_host(s->scratch2, s->scratch,
                                                             FP_PATH_MAX);
                if (!mapped)
                    return -FP_EACCES;
                fp_strcpy(cur_guest, mapped);
            }
        }
        fp_strcpy(rem, user_path);
    }

    int trailing_slash = (ulen > 0 && user_path[ulen - 1] == '/');
    int xdev_active = (flags & FP_XLATE_NO_XDEV) != 0;
    uint64_t xdev_base = 0;
    const char *xdev_start = scope_used ? scope_base_guest : cur_guest;
    int xdev_base_mount = xdev_active ? guest_mount_domain(xdev_start) : -1;
    int xdev_have = 0;
    if (xdev_active && fp_guest_to_host_lookup(xdev_start, s->scratch2) == 0) {
        struct fp_stat xs;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch2,
                   (long)&xs, 0) == 0) {
            xdev_base = xs.st_dev;
            xdev_have = 1;
        }
    }
    long my_pid = -1;   /* resolved lazily: only /proc/<pid> paths need it */
    int symlinks = 0;

    while (rem[0] != '\0') {
        if (rem[0] == '/') {
            /* Skip all leading slashes with one shift: the per-byte
             * loop is O(L^2) on paths with thousands of slashes. */
            const char *p = rem;
            while (*p == '/') p++;
            size_t nl = fp_strlen(p);
            for (size_t i = 0; i <= nl; i++) rem[i] = p[i];
        }
        if (rem[0] == '\0')
            break;

        const char *sl = fp_strchr(rem, '/');
        size_t clen = sl ? (size_t)(sl - rem) : fp_strlen(rem);
        if (clen >= 256)
            return -FP_ENAMETOOLONG;

        char comp[256];
        fp_memcpy(comp, rem, clen);
        comp[clen] = '\0';

        /* Advance rem */
        if (sl) {
            const char *next = sl + 1;
            while (*next == '/') next++;
            size_t nl = fp_strlen(next);
            for (size_t i = 0; i <= nl; i++) rem[i] = next[i];
        } else {
            rem[0] = '\0';
        }
        int is_final = (rem[0] == '\0');

        if (fp_strcmp(comp, ".") == 0)
            continue;
        if (fp_strcmp(comp, "..") == 0) {
            pop_component(cur_guest);
            if (vroot_len > 0 && fp_strlen(cur_guest) < vroot_len)
                fp_strcpy(cur_guest, vroot);
            int scrc = scope_after_pop(cur_guest, scope_base_guest, flags, scope_used);
            if (scrc < 0) return scrc;
            if (xdev_active && guest_mount_domain(cur_guest) != xdev_base_mount)
                return -FP_EXDEV;
            if (xdev_active && xdev_have &&
                fp_guest_to_host_lookup(cur_guest, cur_host) == 0) {
                struct fp_stat xs;
                if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cur_host,
                           (long)&xs, 0) == 0 &&
                    xs.st_dev != xdev_base)
                    return -FP_EXDEV;
            }
            continue;
        }

        /* Append comp to cur_guest */
        size_t cgl = fp_strlen(cur_guest);
        if (cgl + 1 + clen >= FP_PATH_MAX)
            return -FP_ENAMETOOLONG;
        if (!(cgl == 1 && cur_guest[0] == '/')) {
            cur_guest[cgl++] = '/';
        }
        fp_memcpy(cur_guest + cgl, comp, clen + 1);

        /* RESOLVE_NO_MAGICLINKS/NO_SYMLINKS apply to every component already
         * walked, including /proc/self itself (a magic symlink) and relative
         * paths that only become /proc/self/... after cwd or a symlink. */
        if ((flags & (FP_XLATE_NO_MAGICLINKS | FP_XLATE_NO_SYMLINKS)) &&
            fp_path_has_magiclink(cur_guest))
            return -FP_ELOOP;
        /* Special /proc/<self|thread-self|pid>[/task/<tid>]/{exe,root,cwd,fd}
         * handling.  Foreign pids in the same UID cannot expose host magic
         * links; only our own process/threads are translated. */
        if (fp_strncmp(cur_guest, "/proc/", 6) == 0) {
            if (my_pid < 0) my_pid = fp_sc0(FP_NR_getpid);
            const char *pid_tok, *what;
            size_t pid_len;
            if (proc_path_parts(cur_guest, &pid_tok, &pid_len, &what)) {
                int same = proc_id_is_self(pid_tok, pid_len, my_pid);
                int is_magic = (fp_strcmp(what, "exe") == 0 ||
                                fp_strcmp(what, "root") == 0 ||
                                fp_strcmp(what, "cwd") == 0 ||
                                fp_strncmp(what, "fd/", 3) == 0);
                if (is_magic && (flags & FP_XLATE_NO_MAGICLINKS))
                    return -FP_ELOOP;
                if (is_magic && !same)
                    return -FP_EACCES;
                if (same && fp_strcmp(what, "exe") == 0) {
                    if (flags & FP_XLATE_NO_SYMLINKS) return -FP_ELOOP;
                    if (is_final && !follow_final && !trailing_slash) {
                        if (special_out) *special_out = FP_SPECIAL_PROC_EXE;
                        break;
                    }
                    /* Follow /proc/self/exe to g_state.guest_exe */
                    if (g_state.guest_exe[0]) {
                        int smrc = scope_magic_target(g_state.guest_exe,
                                                      scope_base_guest, flags);
                        if (smrc < 0) return smrc;
                        if (++symlinks > 40) return -FP_ELOOP;
                        cur_guest[0] = '/';
                        cur_guest[1] = '\0';
                        size_t elen = fp_strlen(g_state.guest_exe + 1);
                        size_t rlen = fp_strlen(rem);
                        if (elen + 1 + rlen >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
                        if (rlen > 0) {
                            for (long i = (long)rlen; i >= 0; i--)
                                rem[i + elen + 1] = rem[i];
                            fp_memcpy(rem, g_state.guest_exe + 1, elen);
                            rem[elen] = '/';
                        } else {
                            fp_strcpy(rem, g_state.guest_exe + 1);
                        }
                        continue;
                    }
                } else if (same && fp_strcmp(what, "root") == 0) {
                    /* RESOLVE_BENEATH: /proc/self/root is the process
                     * root, outside any dirfd scope -- EXDEV now, before
                     * the vroot substitution below can escape it.  (IN_ROOT
                     * scopes legitimately re-root at the dirfd.) */
                    if (scope_base_guest && !(flags & FP_XLATE_IN_ROOT))
                        return -FP_EXDEV;
                    if (flags & FP_XLATE_NO_SYMLINKS) return -FP_ELOOP;
                    if (is_final && !follow_final && !trailing_slash) {
                        if (special_out) *special_out = FP_SPECIAL_PROC_ROOT;
                        break;
                    }
                    if (++symlinks > 40) return -FP_ELOOP;
                    fp_strcpy(cur_guest, vroot);
                    continue;
                } else if (same && fp_strcmp(what, "cwd") == 0) {
                    if (flags & FP_XLATE_NO_SYMLINKS) return -FP_ELOOP;
                    if (is_final && !follow_final && !trailing_slash) {
                        if (special_out) *special_out = FP_SPECIAL_PROC_CWD;
                        break;
                    }
                    if (++symlinks > 40) return -FP_ELOOP;
                    fp_cwd_get(cur_guest, FP_PATH_MAX);
                    if (vroot_len > 0 && fp_strlen(cur_guest) < vroot_len)
                        fp_strcpy(cur_guest, vroot);
                    int smrc = scope_magic_target(cur_guest,
                                                  scope_base_guest, flags);
                    if (smrc < 0) return smrc;
                    continue;
                } else if (same && fp_strncmp(what, "fd/", 3) == 0) {
                    if (flags & FP_XLATE_NO_SYMLINKS) return -FP_ELOOP;
                    if (is_final && !follow_final && !trailing_slash) {
                        if (special_out) *special_out = FP_SPECIAL_PROC_FD;
                        fp_strcpy(cur_host, cur_guest);
                        fp_strcpy(host_out, cur_host);
                        if (guest_out) fp_strcpy(guest_out, cur_guest);
                        return 0;
                    }
                    /* Resolve all followed /proc/self/fd/<N> spellings
                     * (including a final one) to the descriptor's guest
                     * path.  Breaking out would let the compat fallback
                     * open the host magic link and bypass ro_deny(path),
                     * write checks and RESOLVE_* scoping. */
                    const char *q = what + 3;
                    long fdnum = 0;
                    int ndig = 0;
                    if (*q < '0' || *q > '9') return -FP_ENOENT;
                    while (*q >= '0' && *q <= '9' && ndig < 9) {
                        fdnum = fdnum * 10 + (*q - '0');
                        q++; ndig++;
                    }
                    if (*q != '\0') return -FP_ENOENT;
                    if (++symlinks > 40) return -FP_ELOOP;
                    /* A tracked directory keeps its guest identity even
                     * when its host target is a scratch dir. */
                    if (fp_vdir_guest((int)fdnum, s->guest1, FP_PATH_MAX)) {
                        fp_strcpy(cur_guest, s->guest1);
                        int smrc = scope_magic_target(cur_guest,
                                                      scope_base_guest, flags);
                        if (smrc < 0) return smrc;
                        continue;
                    }
                    if (fp_guest_to_host_lookup(cur_guest, cur_host) < 0)
                        return -FP_ENOENT;
                    long ln = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                                     (long)cur_host, (long)s->scratch2,
                                     FP_PATH_MAX - 1);
                    if (ln < 0 && g_cfg->android_compat)
                        ln = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                                    (long)cur_guest, (long)s->scratch2,
                                    FP_PATH_MAX - 1);
                    if (ln <= 0) return ln < 0 ? (int)ln : -FP_ENOENT;
                    s->scratch2[ln] = '\0';
                    int was_deleted = path_strip_deleted(s->scratch2);
                    if (fp_detranslate_path(s->scratch2, cur_guest) < 0) {
                        /* Same compat mapping the dirfd argument uses,
                         * so both spellings of one descriptor agree. */
                        if (!fp_compat_guest_for_host(s->scratch2, cur_guest,
                                                      FP_PATH_MAX)) {
                            /* Reopening an inherited host descriptor (stdin,
                             * pipes, sockets, memfds) is not a path escape:
                             * the guest already owns the fd.  Only allow the
                             * final non-directory object; a directory fd must
                             * stay unresolvable so it cannot anchor a host
                             * path walk. */
                            struct fp_stat fst;
                            if (is_final && !trailing_slash &&
                                (flags & FP_XLATE_FD_REOPEN) &&
                                fp_sc2(FP_NR_fstat, fdnum, (long)&fst) == 0 &&
                                !FP_S_ISDIR(fst.st_mode)) {
                                fp_snprintf(cur_host, FP_PATH_MAX,
                                            "/proc/self/fd/%ld", fdnum);
                                fp_strcpy(host_out, cur_host);
                                if (guest_out) fp_strcpy(guest_out, cur_guest);
                                return 0;
                            }
                            return -FP_EACCES;
                        }
                    }
                    {
                        int smrc = scope_magic_target(cur_guest,
                                                      scope_base_guest, flags);
                        if (smrc < 0) return smrc;
                    }
                    if (was_deleted) {
                        /* The descriptor names an unlinked inode: the
                         * detranslated/compat guest spelling may already
                         * denote a different, new object.  Only the magic
                         * link still denotes this descriptor's own inode,
                         * and only as the final component; a deleted
                         * directory mid-path cannot be walked by name. */
                        if (is_final && !trailing_slash) {
                            fp_snprintf(cur_host, FP_PATH_MAX,
                                        "/proc/self/fd/%ld", fdnum);
                            fp_strcpy(host_out, cur_host);
                            if (guest_out) fp_strcpy(guest_out, cur_guest);
                            return 0;
                        }
                        return -FP_ENOENT;
                    }
                    continue;
                }
            }
        }

        int rc = fp_guest_to_host_lookup(cur_guest, cur_host);
        if (rc < 0)
            return rc;

        if (xdev_active &&
            guest_mount_domain(cur_guest) != xdev_base_mount)
            return -FP_EXDEV;

        if (xdev_active && xdev_have) {
            struct fp_stat xs;
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cur_host,
                       (long)&xs, FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                xs.st_dev != xdev_base)
                return -FP_EXDEV;
        }

        if (is_final && !follow_final && !trailing_slash &&
            !(flags & FP_XLATE_NO_SYMLINKS))
            break;

        struct fp_stat st;
        long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cur_host,
                         (long)&st, FP_AT_SYMLINK_NOFOLLOW);
        if (sr < 0) {
            if (g_cfg->android_compat) {
                const char *pc = cur_guest;
                size_t vl = fp_strlen(vroot);
                if (vl > 1 && path_is_prefix(vroot, vl, cur_guest, fp_strlen(cur_guest)))
                    pc = cur_guest + vl;
                if (fp_proc_escape_subpath(pc)) return -FP_EACCES;
            }
            if ((sr == -FP_ENOENT || sr == -FP_EACCES) &&
                (fp_is_virtual_bind_parent(cur_guest) ||
                 (g_cfg->android_compat &&
                  (fp_strcmp(cur_guest, "/proc") == 0 ||
                   fp_strcmp(cur_guest, "/proc/self") == 0 ||
                   fp_strcmp(cur_guest, "/proc/thread-self") == 0 ||
                   fp_strncmp(cur_guest, "/proc/self/", 11) == 0 ||
                   fp_strncmp(cur_guest, "/proc/thread-self/", 18) == 0 ||
                   fp_strcmp(cur_guest, "/proc/sys") == 0 ||
                   fp_strncmp(cur_guest, "/proc/sys/", 10) == 0 ||
                   (fp_strncmp(cur_guest, "/proc/", 6) == 0 &&
                    cur_guest[6] >= '0' && cur_guest[6] <= '9') ||
                   fp_strcmp(cur_guest, "/dev") == 0 ||
                   fp_strcmp(cur_guest, "/dev/fd") == 0 ||
                   fp_strcmp(cur_guest, "/dev/pts") == 0)))) {
                if (!is_final || trailing_slash)
                    continue;
                break;
            }
            if (is_final)
                break; /* Missing final component (O_CREAT, ENOENT by kernel) */
            return (int)sr;
        }
        /* A marker-hidden component (deleted or opaque-covered lower,
         * no upper object) must not be walked through, including its
         * lower symlinks.  Non-final (or trailing-slash) fails ENOENT;
         * a final component breaks so the mode-specific mapping in
         * fp_guest_to_host decides (ENOENT for reads, upper create). */
        if (g_cfg->overlay_lower[0] && fp_overlay_gone(cur_guest)) {
            if (!is_final || trailing_slash)
                return -FP_ENOENT;
            break;
        }
        if (FP_S_ISLNK(st.st_mode)) {
            if (flags & FP_XLATE_NO_SYMLINKS)
                return -FP_ELOOP;
            if (++symlinks > 40)
                return -FP_ELOOP;
            long ln = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)cur_host,
                             (long)s->scratch2, FP_PATH_MAX - 1);
            if (ln < 0)
                return (int)ln;
            s->scratch2[ln] = '\0';
            if ((flags & FP_XLATE_NO_MAGICLINKS) &&
                fp_path_has_magiclink(s->scratch2))
                return -FP_ELOOP;
            if (fp_strstr(s->scratch2, "/.fp.l2s.") != NULL)
                s->l2s_hit = 1;

            if (s->scratch2[0] == '/') {
                if (scope_used) {
                    if (flags & FP_XLATE_IN_ROOT)
                        fp_strcpy(cur_guest, scope_base_guest);
                    else
                        return -FP_EXDEV;
                } else {
                    fp_strcpy(cur_guest, vroot);
                }
            } else {
                pop_component(cur_guest);
            }
            int scrc = scope_after_pop(cur_guest, scope_base_guest, flags, scope_used);
            if (scrc < 0) return scrc;
            if (xdev_active &&
                guest_mount_domain(cur_guest) != xdev_base_mount)
                return -FP_EXDEV;

            const char *tgt = s->scratch2;
            while (*tgt == '/') tgt++;
            size_t tlen = fp_strlen(tgt);
            if (is_final && tlen > 0 && tgt[tlen - 1] == '/')
                trailing_slash = 1;
            size_t rlen = fp_strlen(rem);
            if (tlen + 1 + rlen >= FP_PATH_MAX)
                return -FP_ENAMETOOLONG;
            if (rlen > 0 && tlen > 0) {
                for (long i = (long)rlen; i >= 0; i--)
                    rem[i + tlen + 1] = rem[i];
                fp_memcpy(rem, tgt, tlen);
                rem[tlen] = '/';
            } else if (tlen > 0) {
                fp_strcpy(rem, tgt);
            }
            /* trailing_slash from the target applies only when the symlink
             * was the final component; a mid-path symlink to "sub/" must
             * not poison the remaining components with ENOTDIR. */
            continue;
        }

        if ((!is_final || trailing_slash) && !FP_S_ISDIR(st.st_mode))
            return -FP_ENOTDIR;
    }

    int rc = fp_guest_to_host(cur_guest, host_out);
    if (rc < 0)
        return rc;
    if (xdev_active && guest_mount_domain(cur_guest) != xdev_base_mount)
        return -FP_EXDEV;
    if (xdev_active && xdev_have) {
        struct fp_stat xs;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host_out,
                   (long)&xs, FP_AT_SYMLINK_NOFOLLOW) == 0 &&
            xs.st_dev != xdev_base)
            return -FP_EXDEV;
    }
    if (trailing_slash && fp_strcmp(host_out, "/") != 0) {
        size_t hl = fp_strlen(host_out);
        if (hl + 1 < FP_PATH_MAX && host_out[hl - 1] != '/') {
            host_out[hl] = '/';
            host_out[hl + 1] = '\0';
        }
    }
    if (guest_out)
        fp_strcpy(guest_out, cur_guest);
    return 0;
}

int fp_translate_path_stat_ex(int dirfd, const char *user_path, int follow_final,
                              char *host_out, char *guest_out, int *special_out,
                              struct fp_stat *st_out, int *st_valid, int *st_rc,
                              unsigned flags, FpScratch *s) {
    return translate_path_stat_impl(dirfd, user_path, follow_final, host_out, guest_out,
                                    special_out, st_out, st_valid, st_rc, flags, s, NULL);
}

int fp_translate_path_scoped_ex(int dirfd, const char *user_path, int follow_final,
                                char *host_out, char *guest_out, int *special_out,
                                unsigned flags, FpScratch *s,
                                const char *scope_base_guest) {
    return translate_path_stat_impl(dirfd, user_path, follow_final, host_out, guest_out,
                                    special_out, NULL, NULL, NULL, flags, s,
                                    scope_base_guest);
}

int fp_translate_path_stat(int dirfd, const char *user_path, int follow_final,
                           char *host_out, char *guest_out, int *special_out,
                           struct fp_stat *st_out, int *st_valid, int *st_rc,
                           FpScratch *s) {
    return fp_translate_path_stat_ex(dirfd, user_path, follow_final, host_out, guest_out,
                                     special_out, st_out, st_valid, st_rc, 0U, s);
}

int fp_translate_path_ex(int dirfd, const char *user_path, int follow_final,
                         char *host_out, char *guest_out, int *special_out,
                         unsigned flags, FpScratch *s) {
    return fp_translate_path_stat_ex(dirfd, user_path, follow_final, host_out, guest_out,
                                     special_out, NULL, NULL, NULL, flags, s);
}

int fp_translate_path(int dirfd, const char *user_path, int follow_final,
                      char *host_out, char *guest_out, int *special_out,
                      FpScratch *s) {
    return fp_translate_path_stat_ex(dirfd, user_path, follow_final, host_out, guest_out,
                                     special_out, NULL, NULL, NULL, 0U, s);
}

/* Kernel-mediated guest-memory copy used only after a guest installs its own
 * seccomp filter.  process_vm_* is a guest-visible helper syscall and may be
 * blocked; a private memfd lets write(2)/pread64(2) perform the same
 * copy_from_user/copy_to_user validation without dereferencing a guest pointer
 * in the runtime.  A filter that blocks memfd_create itself (or the copy
 * syscalls with ENOSYS/EPERM) reports "unavailable" so callers can preserve
 * the legacy direct-copy behavior. */
static int safe_copy_memfd(void) {
    long fd = fp_sc2(FP_NR_memfd_create, (long)"fp-copy", 1 /* MFD_CLOEXEC */);
    if (fd < 0 && fd != -FP_ENOSYS && fd != -FP_EPERM && fd != -FP_EACCES)
        return (int)fd;
    if (fd < 0)
        fd = fp_sc2(FP_NR_memfd_create, (long)"fp-copy", 0);
    return (int)fd;
}

long fp_safe_copy_from_guest(void *dst, const void *src, size_t len) {
    if (len == 0) return 0;
    long fd = safe_copy_memfd();
    if (fd < 0) return fd;
    long w = fp_sc3(FP_NR_write, fd, (long)src, (long)len);
    long r = -FP_EFAULT;
    if (w == (long)len)
        r = fp_sc4(FP_NR_pread64, fd, (long)dst, (long)len, 0);
    (void)fp_sc1(FP_NR_close, fd);
    if (w < 0 && (w == -FP_ENOSYS || w == -FP_EPERM || w == -FP_EACCES))
        return w;
    if (w == (long)len && r == (long)len)
        return 0;
    if (r < 0 && r != -FP_EFAULT)
        return r;
    return -FP_EFAULT;
}

long fp_safe_copy_to_guest(void *dst, const void *src, size_t len) {
    if (len == 0) return 0;
    long fd = safe_copy_memfd();
    if (fd < 0) return fd;
    long w = fp_sc4(FP_NR_pwrite64, fd, (long)src, (long)len, 0);
    long r = -FP_EFAULT;
    if (w == (long)len)
        r = fp_sc4(FP_NR_pread64, fd, (long)dst, (long)len, 0);
    (void)fp_sc1(FP_NR_close, fd);
    if (w < 0 && (w == -FP_ENOSYS || w == -FP_EPERM || w == -FP_EACCES))
        return w;
    if (w == (long)len && r == (long)len)
        return 0;
    if (r < 0 && r != -FP_EFAULT)
        return r;
    return -FP_EFAULT;
}
