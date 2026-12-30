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
/* Nonzero while a non-CLOEXEC close_range owns the fdcache sweep: pins refuse
 * new lookups so no fd is created between the sweep and the kernel close. */
static volatile uint32_t g_fdcache_blocks;
/* Directory invalidation epoch: MAP_SHARED page lets siblings invalidate our
 * dircache/pins; local word is the fallback when unmappable. */
#define FP_DIR_EPOCH_FILE ".fp-dir-epoch"
static volatile uint32_t g_dir_epoch = 1;         /* local fallback */
static volatile uint32_t *g_dir_epoch_shm = NULL; /* shared page word */
/* 0 = uninitialised, 1 = initialising, 2 = shared mapped, 3 = local only */
static volatile uint32_t g_dir_epoch_state = 0;
static uint64_t g_cntfrq = 0;
/* Low 32 bits = seqlock sequence, high 32 = writer tid while odd; one 64-bit
 * atomic makes ownership and odd sequence visible together (self re-entry). */
static volatile uint64_t g_cwd_word = 0;
static inline uint32_t cwd_word_seq(uint64_t w) { return (uint32_t)w; }
/* Self-re-entrant updates buffered here and drained by the outer writer
 * before releasing the seqlock (only the owner thread writes them). */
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
/* Double-buffered virtual root: slot published only after full copy, so readers
 * (and fork children) always see one coherent value. */
static char g_vroot_slot[2][FP_PATH_MAX] = { "/", "/" };
static volatile uint32_t g_vroot_cur = 0;
/* One fp_strcpy critical section: reaching this bound means the owner is dead. */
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

/* Map shared epoch word once per image (fork inherits, exec reopens rt_dir);
 * raw syscalls only so signal handlers cannot recurse.  Failure keeps local word. */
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
    /* Grow file to one page before mmap (never truncate a live mapping -> SIGBUS). */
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
    /* Page word 0 means "no epoch": publish 1 before exposing the mapping. */
    volatile uint32_t *word = (volatile uint32_t *)p;
    uint32_t expect = 0;
    (void)__atomic_compare_exchange_n(word, &expect, 1U, 0, __ATOMIC_ACQ_REL,
                                      __ATOMIC_ACQUIRE);
    g_dir_epoch_shm = word;
    __atomic_store_n(&g_dir_epoch_state, 2U, __ATOMIC_RELEASE);
}

static inline volatile uint32_t *dir_epoch_word(void) {
    uint32_t st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
    /* Steady state (state 2) already published g_dir_epoch_shm. */
    if (st == 2U)
        return g_dir_epoch_shm;
    if (st == 0) {
        uint32_t expect = 0;
        if (__atomic_compare_exchange_n(&g_dir_epoch_state, &expect, 1U, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            dir_epoch_map_init();
        st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
    }
    /* Another thread is publishing: bounded wait, then local fallback (never
     * spin). Immediate fallback would silently drop sibling invalidations
     * during the init window. */
    for (int i = 0; st == 1 && i < 4096; i++) {
        fp_cpu_relax();
        st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
    }
    if (st == 2 && g_dir_epoch_shm) return g_dir_epoch_shm;
    return &g_dir_epoch;
}

/* Local fallback (!shared) cannot see sibling mutations, so callers disable caches. */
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
        /* Acquire load pairs with state-2 release store; re-reading pointer keeps flag coherent. */
        uint32_t st = __atomic_load_n(&g_dir_epoch_state, __ATOMIC_ACQUIRE);
        *shared = (st == 2U && g_dir_epoch_shm == w);
    }
    return epoch;
}

void fp_dircache_invalidate(void) {
    /* Zero is the "no epoch" sentinel: CAS makes MAX -> 1 atomically. */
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
    /* Fork during init would strand child on state==1: reset to uninitialized. */
    if (__atomic_load_n(&g_dir_epoch_state, __ATOMIC_RELAXED) == 1U) {
        g_dir_epoch_shm = NULL;
        __atomic_store_n(&g_dir_epoch_state, 0U, __ATOMIC_RELAXED);
    }
    for (int i = 0; i < FP_FD_CACHE_SZ; i++) {
        /* Pins held by other threads die with parent; stale refs would block eviction. */
        __atomic_store_n(&g_fdcache[i].refs, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fdcache[i].lock, 0U, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_fdcache_blocks, 0U, __ATOMIC_RELEASE);
    uint64_t cw = __atomic_load_n(&g_cwd_word, __ATOMIC_RELAXED);
    uint32_t cs = cwd_word_seq(cw);
    if (cs & 1U) {
        /* Mid-copy parent writer is gone: repair buffer directly (CAS would spin)
         * and publish an even sequence; child is single-threaded so COW buffers are safe. */
        static char host[FP_PATH_MAX];
        static char guest[FP_PATH_MAX];
        long n = fp_sc3(FP_NR_getcwd, (long)host, sizeof(host), 0);
        /* fork() keeps host cwd: valid source. */
        uint32_t cidx = __atomic_load_n(&g_state.guest_cwd_cur, __ATOMIC_RELAXED) & 1U;
        if (n > 0 && fp_detranslate_path(host, guest) == 0) {
            fp_strcpy(g_state.guest_cwd[cidx], guest);
        } else if (n > 0 && fp_compat_guest_for_host(host, guest, sizeof(guest))) {
            /* Compat spelling still translates the host cwd. */
            fp_strcpy(g_state.guest_cwd[cidx], guest);
        }
        /* Leave active buffer untouched: last committed cwd is still valid. */
        __atomic_store_n(&g_cwd_word, (uint64_t)((cs & ~1U) + 2U),
                         __ATOMIC_RELEASE);
    }
    /* Clear pending nested slots (owner threads do not exist in child). */
    for (int i = 0; i < FP_CWD_PENDING_SLOTS; i++)
        __atomic_store_n(&g_cwd_pending[i].seq, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_cwd_pending_seq, 0ULL, __ATOMIC_RELEASE);
    /* Vroot needs no data repair (half-copied slot never published); release
     * writer lock so the child's next chroot() does not spin. */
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

/* Readers spin briefly on odd sequence; a self-interrupted handler would never
 * see even, so after a bounded spin copy the possibly-torn buffer. */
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
    /* Double-buffered slot: writers fill inactive slot under lock, flip index with
     * release store; readers never spin on a self-interrupted writer. */
    uint32_t idx = __atomic_load_n(&g_state.guest_cwd_cur, __ATOMIC_ACQUIRE) & 1U;
    size_t len = fp_strnlen(g_state.guest_cwd[idx], out_sz - 1);
    fp_memcpy(out, g_state.guest_cwd[idx], len);
    out[len] = '\0';
}

void fp_cwd_set(const char *cwd) {
    const uint32_t my_tid = (uint32_t)fp_sc0(FP_NR_gettid);
    const uint64_t owner = (uint64_t)my_tid << 32;
    /* Calibrate tgkill lazily before stealing: seccomp-denied tgkill must not look
     * like a dead owner; uncontended chdir pays no getpid/tgkill. */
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
                /* Self re-entry: buffer update for interrupted writer. */
                cwd_enqueue_pending(cwd, my_tid);
                return;
            }
            /* Wait for live owner (bounded); after FP_SEQ_SPIN steal only from a
             * dead owner (tgkill ESRCH) via CAS so a killed thread cannot wedge. */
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
        /* Drain nested updates into the same inactive slot; later signals caught after release. */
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
    /* Serialise writers: only self re-entry may publish without the lock; a foreign
     * holder always releases, so waiting cannot deadlock. */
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

/* Virtual mount identity for RESOLVE_NO_XDEV: host st_dev cannot see binds sharing
 * a fs; most-specific bind is the domain, crossing to rootfs/another bind crosses. */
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

/* Fd opened through a read-only bind stays read-only even if another writable spelling exists. */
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

/* Compat namespace dirfd with identical guest/host spelling (or /dev/shm), else
 * NULL; never returns a host-only path so the walker keeps clamps/guards. */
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

/* Parse /proc/<id>[/task/<tid>]/<what>; 1 when id + following component exist. */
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
 * are host magic links; never fall back to host /proc via android_compat. */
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
        /* Explicit -b SRC:/dev is authoritative; otherwise rootfs /dev lists whitelist. */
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

/* 1 when an explicit bind covers guest_path: compat fallbacks must not override it. */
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

/* Android compat /dev whitelist (null/zero/console...): unbinded leaves map to
 * host devices so 2>/dev/null cannot poison rootfs /dev.  /dev stays rootfs-backed
 * for listings; unlisted names use normal translation.  Returns 1 mapped,
 * 0 unhandled, negative errno if host path exceeds FP_PATH_MAX. */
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
        /* Result is 6 bytes longer than "/dev/<leaf>": bound actual destination. */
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

/* Lookup walk: resolve existing upper/lower object without write/create semantics. */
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
    /* Rootfs(overlay upper) and overlay lower are host prefixes for the same guest
     * namespace: pick longest match so lower-backed paths detranslate. */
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

/* Reclaim poisoned pin (caller holds lock); cached fd may now be guest's, never close. */
static void fdcache_reclaim_poisoned(FpFdEntry *e) {
    if (!__atomic_load_n(&e->poisoned, __ATOMIC_RELAXED)) return;
    e->dirfd = -1;
    e->epoch = 0;
    e->hash = 0;
    /* In-flight pin may still hold refs: never zero under it (underflow kills slot). */
    if (__atomic_load_n(&e->refs, __ATOMIC_RELAXED) == 0)
        __atomic_store_n(&e->poisoned, 0U, __ATOMIC_RELEASE);
}

/* Open host_dir component-wise with O_PATH|O_NOFOLLOW, rejecting any symlink
 * (returns -FP_ELOOP) and proving each step is a directory. */
static long verified_dir_open(const char *host_dir) {
    if (!host_dir || host_dir[0] != '/') return -FP_EINVAL;
    size_t hlen = fp_strlen(host_dir);
    /* Anchor at longest configured host base prefix (rootfs/overlay upper, lower,
     * binds).  Trusted base open may follow symlinks inside it (e.g. /data/data);
     * guest tail still walks O_NOFOLLOW with S_ISDIR per component. */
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
        /* No candidate matched: walk from "/". */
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
        /* Reject ".."/"//" defensively so tail cannot leave the anchored base. */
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

/* verified_fd >= 0: caller-owned verified dirfd (borrowed, duplicated above
 * FP_FD_CACHE_MIN); else open host path component-wise with O_NOFOLLOW. */
static int fdcache_pin(const char *guest_dir, size_t n, const char *host_dir,
                       int verified_fd, int *slot_out) {
    if (slot_out) *slot_out = -1;
    /* Pins live at >= FP_FD_CACHE_MIN + FP_FD_CACHE_SZ; exact equality would hit EMFILE. */
    if (!g_cfg || g_cfg->rlim_nofile < FP_FD_CACHE_MIN + FP_FD_CACHE_SZ || fp_in_vfork_child()) return -1;
    uint32_t epoch;
    if (!dir_epoch_is_shared(&epoch)) return -1;
    if (n == 0 || n >= FP_PATH_MAX) return -1;
    uint32_t h = fnv1a(guest_dir, n);
    uint32_t idx = h & (FP_FD_CACHE_SZ - 1);
    FpFdEntry *e = &g_fdcache[idx];

    if (__atomic_exchange_n(&e->lock, 1U, __ATOMIC_ACQUIRE) != 0)
        return -1;

    if (__atomic_load_n(&g_fdcache_blocks, __ATOMIC_ACQUIRE) != 0) {
        __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
        return -1;
    }
    fdcache_reclaim_poisoned(e);
    if (e->dirfd > 0 && e->epoch == epoch && e->hash == h && fp_strcmp(e->guest, guest_dir) == 0) {
        /* Drain lock-timeout can poison after reclaim_poisoned above; never
         * hand out a dirfd the in-flight close_range may have reclaimed. */
        if (__atomic_load_n(&e->poisoned, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
            return -1;
        }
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
    /* Drain lock-timeout poisons an unlocked slot; a pin past the blocks check
     * must not publish an fd the in-flight close_range would then reclaim. */
    if (__atomic_load_n(&e->poisoned, __ATOMIC_ACQUIRE)) {
        fp_sc1(FP_NR_close, hfd);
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

/* close_range sweep: unlike fdcache_invalidate_slot, never skip a busy slot.
 * Pin lookups are blocked above, so waiting for the owner lock and in-flight
 * refs lets the later kernel close reclaim the whole range without closing a
 * dirfd that another thread is currently using. */
static void fdcache_drain_slot(int slot) {
    FpFdEntry *e = &g_fdcache[slot];
    int locked = 0;
    for (long spins = 0; spins < (1L << 22); spins++) {
        if (__atomic_exchange_n(&e->lock, 1U, __ATOMIC_ACQUIRE) == 0) {
            locked = 1;
            break;
        }
        fp_cpu_relax();
    }
    if (!locked) {
        /* Owner stuck (self re-entry/signal): never close its fd. */
        __atomic_store_n(&e->poisoned, 1U, __ATOMIC_RELEASE);
        return;
    }
    fdcache_reclaim_poisoned(e);
    long spins = 0;
    while (__atomic_load_n(&e->refs, __ATOMIC_ACQUIRE) != 0 &&
           spins < (1L << 22)) {
        fp_cpu_relax();
        spins++;
    }
    if (__atomic_load_n(&e->refs, __ATOMIC_ACQUIRE) == 0) {
        if (e->dirfd > 0) {
            fp_sc1(FP_NR_close, e->dirfd);
            e->dirfd = -1;
        }
        e->epoch = 0;
        e->hash = 0;
        __atomic_store_n(&e->poisoned, 0U, __ATOMIC_RELEASE);
    } else {
        /* Drain timed out: kernel close will reclaim the number; poison the
         * slot so a later reclaim never closes a followed-by number. */
        e->epoch = 0;
        e->hash = 0;
        __atomic_store_n(&e->poisoned, 1U, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&e->lock, 0U, __ATOMIC_RELEASE);
}

void fp_dircache_close_range_begin(void) {
    __atomic_add_fetch(&g_fdcache_blocks, 1U, __ATOMIC_ACQ_REL);
}

void fp_dircache_close_range_end(void) {
    __atomic_sub_fetch(&g_fdcache_blocks, 1U, __ATOMIC_ACQ_REL);
}

void fp_dircache_drop_all_fds(void) {
    fp_dircache_invalidate();
    for (int i = 0; i < FP_FD_CACHE_SZ; i++)
        fdcache_drain_slot(i);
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
        /* Bounded retry: owner may be this thread inside fdcache_pin. */
        int locked = 1;
        for (int tries = 0; tries < 64 && locked; tries++)
            locked = __atomic_exchange_n(&e->lock, 1U, __ATOMIC_ACQUIRE) != 0;
        if (locked) {
            /* Give-up: set only poison (owner may still write other fields); next
             * pin/invalidate reclaims without closing. */
            __atomic_store_n(&e->poisoned, 1U, __ATOMIC_RELEASE);
            continue;
        }
        if (e->dirfd == fd) {
            /* Guest owns this number: never close, just forget pin. */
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

/* True when first component is "." / "..": lexical walk does not stat the dirfd,
 * while the kernel still requires a directory dirfd (ENOTDIR). */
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

/* Keep scoped walk inside scope_base_guest; BENEATH -> EXDEV, IN_ROOT clamps. */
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

/* BENEATH rejects off-scope magic-link targets immediately; IN_ROOT clamps. */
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

/* Compact clean-path into out (prefix = guest cwd or NULL); 0 = fall back to walker. */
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

/* Classify absolute clean-path: 1 canonical, 0 compact_path() can normalize,
 * -1 contains ".." (use walker).  len_out/last_slash_out report geometry. */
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

/* Clean path (no '.', '..', '//', '/proc'): try fast parent verification. */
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
    /* Overlay resolution may pick lower child under upper-only parent: always walk. */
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

/* Bytes from p to end of its current scratch-slot buffer, or 0. */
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

/* Validate/copy guest path pointer without dereferencing in loader space
 * (page-chunked copy_from_guest): bad pointer -1 (EFAULT), too long -2.
 * Only current scratch-slot buffers bypass; other slots/guards go via kernel. */
static long path_copy_user(const char *user_path, const FpScratch *s,
                           char *dst, size_t dst_sz) {
    if (!user_path || !dst || dst_sz == 0) return -1;
    /* Already staged in dst: measure existing bytes instead of self-copying. */
    if (user_path == dst) {
        for (size_t i = 0; i < dst_sz; i++)
            if (dst[i] == '\0') return (long)i;
        return -2;
    }
    size_t pagesz = g_page_size ? (size_t)g_page_size : 4096;
    size_t total = 0;
    /* Cap first copy at 256 bytes: most pathnames terminate well before a page. */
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
/* Stage guest pathname into loader buffer for trap.c predicates: returns
 * length, -1 copy fault, -2 no NUL fits. */
long fp_copy_guest_path(const char *user_path, FpScratch *s,
                        char *dst, size_t dst_sz) {
    return path_copy_user(user_path, s, dst, dst_sz);
}

/* Strip " (deleted)" suffix from readlink /proc/self/fd/N; 1 if present. */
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
        /* Composed scoped path: walk starts in the dirfd's mount domain, not '/'. */
    } else if (dirfd == FP_AT_FDCWD) {
        fp_cwd_get(cur_guest, FP_PATH_MAX);
        fp_strcpy(rem, user_path);
    } else {
        /* "."/".." prefix is folded lexically (never stats dirfd), but kernel still
         * rejects non-directory dirfd: prove it here (no-follow, O_PATH symlink is not a dir). */
        if (first_component_is_dot(user_path)) {
            struct fp_stat dstat;
            long dr = fp_sc4(FP_NR_newfstatat, dirfd, (long)"",
                             (long)&dstat, FP_AT_EMPTY_PATH);
            if (dr < 0)
                return (int)dr;
            if (!FP_S_ISDIR(dstat.st_mode))
                return -FP_ENOTDIR;
        }
        /* Tracked dir names a guest path directly (readlink would detranslate scratch host dir). */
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
            /* Deleted dirfd name may denote a new dir: fail closed, never switch objects. */
            if (path_strip_deleted(s->scratch2))
                return -FP_ENOENT;
            if (fp_detranslate_path(s->scratch2, cur_guest) < 0) {
                /* Not rootfs/bind host: only compat namespaces map back (walker re-applies guards). */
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
            /* Skip leading slashes with one shift (avoids O(L^2) on many slashes). */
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

        size_t cgl = fp_strlen(cur_guest);
        if (cgl + 1 + clen >= FP_PATH_MAX)
            return -FP_ENAMETOOLONG;
        if (!(cgl == 1 && cur_guest[0] == '/')) {
            cur_guest[cgl++] = '/';
        }
        fp_memcpy(cur_guest + cgl, comp, clen + 1);

        /* NO_MAGICLINKS/NO_SYMLINKS cover every walked component, including /proc/self itself. */
        if ((flags & (FP_XLATE_NO_MAGICLINKS | FP_XLATE_NO_SYMLINKS)) &&
            fp_path_has_magiclink(cur_guest))
            return -FP_ELOOP;
        /* /proc/<self|thread-self|pid> special handling; only our own process/threads translate. */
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
                    /* Follow /proc/self/exe */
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
                    /* RESOLVE_BENEATH: /proc/self/root exits any dirfd scope -> EXDEV now
                     * (IN_ROOT may re-root at dirfd). */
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
                    /* Resolve all followed /proc/self/fd/<N> (including final) so compat
                     * fallback cannot bypass ro_deny/write checks/RESOLVE_* scoping. */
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
                    /* Tracked dir keeps guest identity even over scratch host dir. */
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
                        /* Same compat mapping as dirfd argument (both spellings agree). */
                        if (!fp_compat_guest_for_host(s->scratch2, cur_guest,
                                                      FP_PATH_MAX)) {
                            /* Inherited fd reopen is not an escape (guest owns fd): allow
                             * only final non-directory; directory stays unresolvable. */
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
                        /* Unlinked inode: guest spelling may denote a new object; only the
                         * magic link denotes this inode, only as final component. */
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
        /* Marker-hidden component must not be walked (including lower symlinks):
         * non-final -> ENOENT; final breaks so fp_guest_to_host decides. */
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
            /* trailing_slash applies only to a final symlink; mid-path "sub/" must not poison rest. */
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

/* Guest-seccomp copy path: process_vm_* may be blocked, so a private memfd lets
 * write/pread64 validate guest memory without in-process dereference; blocked
 * memfd/copy syscalls report unavailable for legacy direct-copy fallback. */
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
