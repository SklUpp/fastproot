#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"

/* Global runtime state */
FpConfig *g_cfg = NULL;
FpProcState g_state;
uint64_t g_gate_addr = FP_GATE_ADDR;
uint64_t g_page_size = 4096;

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
static uintptr_t g_scratch_lo, g_scratch_hi;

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
static unsigned char g_runtime_altstack[FP_RUNTIME_ALTSTACK_SIZE]
    __attribute__((aligned(16)));

static void runtime_altstack_install(void *sp, size_t size) {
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
} g_scratch_state[FP_SCRATCH_SLOTS];
static size_t g_scratch_slotbytes;
static int g_scratch_guarded;

int fp_scratch_init(void) {
    size_t page = g_page_size ? (size_t)g_page_size : 4096U;
    size_t slot = (sizeof(FpScratch) + page - 1) & ~(page - 1);
    size_t stride = slot + page;   /* trailing guard for the NEXT slot */
    size_t sz = (size_t)FP_SCRATCH_SLOTS * stride;
    long p = fp_sc6(FP_NR_mmap, 0, (long)sz, FP_PROT_NONE,
                    FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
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
        g_scratch_state[0].mapped = 1;
        return 0;
    }
    /* Page-size mismatch: make the whole reservation usable, unpacked
     * layout.  Slots still fit FP_SCRATCH_SLOTS times (sz is larger). */
    (void)fp_sc3(FP_NR_mprotect, p, (long)sz, FP_PROT_READ | FP_PROT_WRITE);
    g_scratch_stride = sizeof(FpScratch);
    g_scratch_pool = (FpScratch *)p;
    return 0;
}

FpScratch *fp_scratch_acquire(void) {
    if (!g_scratch_pool) return NULL;
    for (int i = 0; i < FP_SCRATCH_SLOTS; i++) {
        if (__atomic_exchange_n(&g_scratch_state[i].in_use, 1U,
                                __ATOMIC_ACQUIRE) == 0) {
            /* Slot is exclusively ours (in_use just flipped), so no
             * exchange on mapped is needed: load it, mprotect, and only
             * then publish mapped=1.  Publishing first would strand
             * mapped=1 on a PROT_NONE slot if mprotect failed, or if a
             * concurrent fork copied the flag into a child whose page
             * was not yet mprotect'd. */
            if (g_scratch_guarded &&
                !__atomic_load_n(&g_scratch_state[i].mapped, __ATOMIC_RELAXED)) {
                FpScratch *slot = scratch_slot(i);
                if (fp_sc3(FP_NR_mprotect, (long)slot,
                           (long)g_scratch_slotbytes,
                           FP_PROT_READ | FP_PROT_WRITE) < 0) {
                    __atomic_store_n(&g_scratch_state[i].in_use, 0U,
                                     __ATOMIC_RELEASE);
                    continue;
                }
                __atomic_store_n(&g_scratch_state[i].mapped, 1U,
                                 __ATOMIC_RELEASE);
            }
            FpScratch *slot = scratch_slot(i);
            fp_overlay_bind_scratch(slot);
            return slot;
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
        if (idx >= 0 && idx < FP_SCRATCH_SLOTS)
            __atomic_store_n(&g_scratch_state[idx].in_use, 0U,
                             __ATOMIC_RELEASE);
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
        if (idx >= 0 && idx < FP_SCRATCH_SLOTS)
            __atomic_store_n(&g_scratch_state[idx].in_use, 0U,
                             __ATOMIC_RELEASE);
    }
}

/* Virtualized SIGSYS action for guest */
static struct fp_k_sigaction g_guest_sigsys_act;
/* Owner-tagged lock word: low bit odd = held, low 32-bit sequence, high
 * 32-bit owner tid.  The owner is published atomically with the held bit. */
static volatile uint64_t g_sigact_word = 0;
/* Guest seccomp filter state.  `pending` counts in-flight
 * seccomp(SECCOMP_SET_MODE_FILTER) calls so a concurrent handler treats the
 * filter as installed until the call returns; `installed` latches only on
 * success and is restored across guest exec from the loader's __FP_SECCOMP
 * marker.  Trap helpers use process_vm_* only while both are clear, since a
 * guest filter may block process_vm_* (or any other syscall we consume). */
static volatile uint32_t g_guest_seccomp_installed = 0;
static volatile uint32_t g_guest_seccomp_pending = 0;

int fp_guest_seccomp_active(void) {
    return __atomic_load_n(&g_guest_seccomp_installed, __ATOMIC_ACQUIRE) != 0 ||
           __atomic_load_n(&g_guest_seccomp_pending, __ATOMIC_ACQUIRE) != 0;
}

void fp_guest_seccomp_restore(int active) {
    __atomic_store_n(&g_guest_seccomp_installed, active ? 1U : 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_guest_seccomp_pending, 0U, __ATOMIC_RELEASE);
}
/* The handler runs asynchronously and only needs the guest function pointer.
 * Publish it separately with an atomic store so a concurrent guest
 * rt_sigaction() cannot tear or race the unlocked handler read. */
static void *volatile g_guest_sigsys_fn = NULL;

/* Virtualized brk heap (256 MiB anonymous region, committed/released on demand) */
#define FP_BRK_MAX (256ULL * 1024ULL * 1024ULL)
static uintptr_t g_brk_base = 0;
static uintptr_t g_brk_cur = 0;
static uintptr_t g_brk_committed = 0;
static volatile uint64_t g_brk_word = 0;

/* Loader records the guest initial argv/envp/auxv before jumping, so the
 * synthesized /proc/self/{cmdline,environ,auxv} describe the guest rather
 * than the launcher the kernel actually exec'd. */
uintptr_t fp_guest_argv_addr = 0;
uintptr_t fp_guest_envp_addr = 0;
uintptr_t fp_guest_auxv_addr = 0;
uint32_t fp_guest_argc = 0;
uint32_t fp_guest_envc = 0;
uint32_t fp_guest_auxv_words = 0;

static uint32_t fp_thread_token(void) {
    uint64_t tp = 0;
    __asm__ __volatile__("mrs %0, tpidr_el0" : "=r"(tp));
    uint32_t v = (uint32_t)(tp ^ (tp >> 32));
    return v ? v : 1U;
}

static int tid_lock_acquire(volatile uint64_t *word, uint32_t tid) {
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

static void tid_lock_release(volatile uint64_t *word) {
    uint64_t s = __atomic_load_n(word, __ATOMIC_RELAXED);
    __atomic_store_n(word, (uint64_t)(((uint32_t)s + 1U) & ~1U),
                     __ATOMIC_RELEASE);
}

static int brk_lock_acquire(uint32_t my_tid) {
    return tid_lock_acquire(&g_brk_word, my_tid);
}

static void brk_lock_release(void) {
    tid_lock_release(&g_brk_word);
}

static long emulate_brk(uintptr_t req) {
    uint32_t my_tid = fp_thread_token();
    if (!brk_lock_acquire(my_tid))
        return (long)__atomic_load_n(&g_brk_cur, __ATOMIC_RELAXED);
    if (g_brk_base == 0) {
        long p = fp_sc6(FP_NR_mmap, 0, (long)FP_BRK_MAX,
                        FP_PROT_NONE, FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        if (p < 0) {
            brk_lock_release();
            return 0;
        }
        g_brk_base = (uintptr_t)p;
        g_brk_cur = g_brk_base;
        g_brk_committed = g_brk_base;
    }
    if (req == 0 || req < g_brk_base || req > g_brk_base + FP_BRK_MAX) {
        uintptr_t cur = g_brk_cur;
        brk_lock_release();
        return (long)cur;
    }
    uintptr_t aligned = (req + g_page_size - 1) & ~(g_page_size - 1);
    if (aligned > g_brk_committed) {
        if (fp_sc3(FP_NR_mprotect, (long)g_brk_committed,
                   (long)(aligned - g_brk_committed),
                   FP_PROT_READ | FP_PROT_WRITE) < 0) {
            uintptr_t cur = g_brk_cur;
            brk_lock_release();
            return (long)cur;
        }
        g_brk_committed = aligned;
    } else if (aligned < g_brk_committed) {
        fp_sc3(FP_NR_madvise, (long)aligned, (long)(g_brk_committed - aligned), FP_MADV_DONTNEED);
        fp_sc3(FP_NR_mprotect, (long)aligned, (long)(g_brk_committed - aligned), FP_PROT_NONE);
        g_brk_committed = aligned;
    }
    g_brk_cur = req;
    brk_lock_release();
    return (long)req;
}

static long write_readlink_str(const char *str, char *buf, size_t bufsiz) {
    if (!buf) return -FP_EFAULT;
    if (bufsiz == 0) return -FP_EINVAL;
    size_t len = fp_strlen(str);
    size_t n = (len < bufsiz) ? len : bufsiz;
    fp_memcpy(buf, str, n);
    return (long)n;
}

/* Guest spelling of a host readlink() target: a tracked virtual dir, the
 * rootfs/bind mapping, or a compat namespace.  NULL when the target is a
 * non-path string (pipe:[...], socket:[...]) or maps to nothing; the caller
 * then passes the raw target through unchanged. */
static const char *host_link_to_guest(const char *host_target, int fd, FpScratch *s) {
    if (host_target[0] != '/') return NULL;
    if (fd >= 0 && fp_vdir_guest(fd, s->guest1, FP_PATH_MAX)) return s->guest1;
    if (fp_detranslate_path(host_target, s->guest1) == 0) return s->guest1;
    return fp_compat_guest_for_host(host_target, s->guest1, FP_PATH_MAX);
}

/* Trailing decimal component of a /proc/self/fd/N guest spelling. */
static int trailing_fd_number(const char *path) {
    const char *sl = fp_strrchr(path, '/');
    if (!sl || sl[1] < '0' || sl[1] > '9') return -1;
    long v = 0;
    for (const char *q = sl + 1; *q; q++) {
        if (*q < '0' || *q > '9' || v > 1000000) return -1;
        v = v * 10 + (*q - '0');
    }
    return (int)v;
}

/* Short, shared rendezvous for host AF_UNIX pathnames longer than sun_path.
 * The kernel stores the string passed to bind/connect and resolves symlinks in
 * directory components, so a stable symlink in the launcher's private
 * runtime unix_dir to the long host parent directory lets every process in
 * this runtime use the same short "<unix_dir>/.fp-ux-<hash>/<basename>"
 * spelling.  unix_dir is created outside the rootfs and every bind source
 * (or remains empty when no private directory is available), so guest path
 * translation cannot reach the mutable symlinks.  Unlike the /proc/self/fd
 * fallback below, this survives across processes and after the syscall fd is
 * closed. */
static const char unix_hex[] = "0123456789abcdef";

static int unix_alias_prefix(char *out, size_t out_sz) {
    if (!g_cfg->unix_dir[0]) return -FP_ENOENT;
    int n = fp_snprintf(out, out_sz, "%s/.fp-ux-", g_cfg->unix_dir);
    if (n < 0 || (size_t)n >= out_sz) return -FP_ENAMETOOLONG;
    return n;
}

static uint64_t unix_parent_hash(const char *parent) {
    uint64_t h = 1469598103934665603ULL;
    for (const char *q = parent; *q; q++) {
        h ^= (unsigned char)*q;
        h *= 1099511628211ULL;
    }
    return h;
}

/* Ensure unix_dir/.fp-ux-<hash> is a symlink to parent; put its path in s->scratch. */
static int unix_parent_alias(const char *parent, FpScratch *s) {
    int pn = unix_alias_prefix(s->scratch, FP_PATH_MAX);
    if (pn < 0) return pn;
    if ((size_t)pn + 16 >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
    uint64_t h = unix_parent_hash(parent);
    for (int i = 0; i < 16; i++)
        s->scratch[pn + i] = unix_hex[(h >> (60 - 4 * i)) & 15ULL];
    s->scratch[pn + 16] = '\0';
    struct fp_stat st;
    long lr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                     (long)&st, FP_AT_SYMLINK_NOFOLLOW);
    if (lr == 0) {
        if (!FP_S_ISLNK(st.st_mode)) return -FP_EEXIST;
        long rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->scratch,
                         (long)s->scratch2, FP_PATH_MAX - 1);
        if (rl < 0) return (int)rl;
        if ((size_t)rl != fp_strlen(parent) ||
            fp_memcmp(s->scratch2, parent, (size_t)rl) != 0)
            return -FP_EEXIST;
        return 0;
    }
    if (lr != -FP_ENOENT) return (int)lr;
    long sr = fp_sc3(FP_NR_symlinkat, (long)parent, FP_AT_FDCWD, (long)s->scratch);
    if (sr == 0) return 0;
    if (sr != -FP_EEXIST) return (int)sr;
    /* Another process won the symlink/create race: recheck its target. */
    lr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                (long)&st, FP_AT_SYMLINK_NOFOLLOW);
    if (lr != 0 || !FP_S_ISLNK(st.st_mode)) return -FP_EEXIST;
    long rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->scratch,
                     (long)s->scratch2, FP_PATH_MAX - 1);
    if (rl < 0) return (int)rl;
    return ((size_t)rl == fp_strlen(parent) &&
            fp_memcmp(s->scratch2, parent, (size_t)rl) == 0) ? 0 : -FP_EEXIST;
}

/* Map a bound alias path back to the long host path; returns 0 on success. */
static int unix_alias_to_host(const char *path, FpScratch *s) {
    int pn = unix_alias_prefix(s->scratch, FP_PATH_MAX);
    if (pn < 0) return -1;
    if (fp_strncmp(path, s->scratch, (size_t)pn) != 0) return -1;
    const char *q = path + pn;
    const char *slash = q;
    while (*slash && *slash != '/') slash++;
    if (*slash != '/' || (size_t)(slash - q) != 16) return -1;
    for (int i = 0; i < 16; i++) {
        char c = q[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return -1;
    }
    size_t alen = (size_t)(slash - path);
    if (alen >= FP_PATH_MAX) return -1;
    fp_memcpy(s->scratch, path, alen);
    s->scratch[alen] = '\0';
    long rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->scratch,
                     (long)s->host2, FP_PATH_MAX - 1);
    if (rl <= 0) return -1;
    s->host2[rl] = '\0';
    /* Never trust an alias symlink that does not match the hash encoded in
     * its name; the alias directory is private, but a damaged or replaced
     * symlink must fail closed rather than redirect bind/connect. */
    if (s->host2[0] != '/') return -1;
    uint64_t want = unix_parent_hash(s->host2);
    for (int i = 0; i < 16; i++)
        if (q[i] != unix_hex[(want >> (60 - 4 * i)) & 15ULL]) return -1;
    size_t blen = (size_t)rl;
    size_t rest = fp_strlen(slash);
    if (blen + rest >= FP_PATH_MAX) return -1;
    if (blen == 1 && s->host2[0] == '/' && slash[1]) {
        fp_memcpy(s->host2, slash, rest + 1);
    } else {
        fp_memcpy(s->host2 + blen, slash, rest + 1);
    }
    return 0;
}

static int prepare_unix_sock_addr(const struct fp_sockaddr_un *addr, long path_len,
                                  struct fp_sockaddr_un *kaddr, uint32_t *klen_out,
                                  int *pin_fd_out, FpScratch *s) {
    *pin_fd_out = -1;
    /* Local copy: fp_translate_path() may use s->scratch for its own cwd
     * lookup on a dircache miss, and user_path must survive that. */
    char sun_copy[sizeof(addr->sun_path)];
    size_t maxp = (size_t)path_len;
    fp_memcpy(sun_copy, addr->sun_path, maxp);
    sun_copy[maxp] = '\0';

    int rc = fp_translate_path(FP_AT_FDCWD, sun_copy, 1, s->host1, s->guest1, NULL, s);
    if (rc < 0) return rc;

    fp_memset(kaddr, 0, sizeof(*kaddr));
    kaddr->sun_family = FP_AF_UNIX;
    size_t hlen = fp_strlen(s->host1);
    if (fp_sockaddr_host_path_fits(hlen)) {
        fp_memcpy(kaddr->sun_path, s->host1, hlen + 1);
    } else {
        const char *sl = fp_strrchr(s->host1, '/');
        if (!sl || !sl[1]) return -FP_ENAMETOOLONG;
        size_t plen = (size_t)(sl - s->host1);
        fp_memcpy(s->host2, s->host1, plen ? plen : 1);
        s->host2[plen ? plen : 1] = '\0';
        /* Prefer a persistent symlink alias so the bound name resolves in
         * another process too.  Fall back to an O_PATH pin only when the
         * private unix_dir alias cannot be represented inside sun_path. */
        int ar = unix_parent_alias(s->host2, s);
        if (ar == 0) {
            int n = fp_snprintf(kaddr->sun_path, sizeof(kaddr->sun_path),
                                "%s/%s", s->scratch, sl + 1);
            if (n > 0 && (size_t)n < sizeof(kaddr->sun_path)) {
                *klen_out = (uint32_t)(2 + (size_t)n + 1);
                return 0;
            }
        }
        int pfd = (int)fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host2,
                              FP_O_PATH | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
        if (pfd < 0) return ar < 0 ? ar : pfd;
        int n = fp_snprintf(kaddr->sun_path, sizeof(kaddr->sun_path),
                            "/proc/self/fd/%d/%s", pfd, sl + 1);
        if (n < 0 || (size_t)n >= sizeof(kaddr->sun_path)) {
            fp_sc1(FP_NR_close, pfd);
            return -FP_ENAMETOOLONG;
        }
        *pin_fd_out = pfd;
    }
    *klen_out = (uint32_t)(2 + fp_strlen(kaddr->sun_path) + 1);
    return 0;
}

/* Abstract AF_UNIX names have no filesystem node, so path translation cannot
 * scope them.  In opt-in isolation mode the host name is
 *   NUL + ".fp-abs-" + 8-hex-config-hash + ":" + guest-name
 * which gives same-rootfs processes a rendezvous point while keeping the host
 * and other rootfs/config views separate.  The guest spelling is restored on
 * readback.  The tag costs 17 bytes of the 107-byte abstract-name budget. */
#define FP_ABS_PREFIX_LEN 17U
#define FP_ABS_MAX_NAME   (sizeof(((struct fp_sockaddr_un *)0)->sun_path) - 1U - FP_ABS_PREFIX_LEN)

static void abstract_prefix(char out[FP_ABS_PREFIX_LEN + 1]) {
    uint64_t h = 1469598103934665603ULL;
    const char *r = g_cfg->rootfs;
    for (size_t i = 0; r[i]; i++) {
        h ^= (unsigned char)r[i];
        h *= 1099511628211ULL;
    }
    h ^= 0xff;
    h *= 1099511628211ULL;
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        const char *parts[3] = { b->guest, b->host, b->ro ? "1" : "0" };
        for (int k = 0; k < 3; k++) {
            for (size_t j = 0; parts[k][j]; j++) {
                h ^= (unsigned char)parts[k][j];
                h *= 1099511628211ULL;
            }
            h ^= 0x1f;
            h *= 1099511628211ULL;
        }
    }
    static const char hex[] = "0123456789abcdef";
    fp_memcpy(out, ".fp-abs-", 8);
    for (int i = 0; i < 8; i++)
        out[8 + i] = hex[(h >> (uint32_t)(28 - 4 * i)) & 0xfU];
    out[16] = ':';
    out[17] = '\0';
}

/* 1 when addr names an abstract AF_UNIX socket; *name_len receives the bytes
 * after the leading NUL (bounded by sun_path). */
static int guest_abstract_name(const struct fp_sockaddr_un *addr, long addrlen,
                               size_t *name_len) {
    if (!addr || addrlen <= 3 || addr->sun_family != FP_AF_UNIX ||
        addr->sun_path[0] != '\0')
        return 0;
    size_t n = (size_t)addrlen - 3;
    if (n > sizeof(addr->sun_path) - 1U) n = sizeof(addr->sun_path) - 1U;
    *name_len = n;
    return 1;
}

static long prepare_abstract_addr(const struct fp_sockaddr_un *addr, long addrlen,
                                  struct fp_sockaddr_un *kaddr, uint32_t *klen) {
    size_t n = 0;
    if (!g_cfg->isolate_abstract ||
        !guest_abstract_name(addr, addrlen, &n))
        return 0; /* not isolated abstract: pass through or handled as path */
    if (n > FP_ABS_MAX_NAME) return -FP_ENAMETOOLONG;
    char pref[FP_ABS_PREFIX_LEN + 1];
    abstract_prefix(pref);
    fp_memset(kaddr, 0, sizeof(*kaddr));
    kaddr->sun_family = FP_AF_UNIX;
    kaddr->sun_path[0] = '\0';
    fp_memcpy(kaddr->sun_path + 1, pref, FP_ABS_PREFIX_LEN);
    fp_memcpy(kaddr->sun_path + 1 + FP_ABS_PREFIX_LEN, addr->sun_path + 1, n);
    *klen = (uint32_t)(2 + 1 + FP_ABS_PREFIX_LEN + n);
    return 1;
}

static uint32_t g_abs_autobind_seq;

/* Linux autobinds an unbound AF_UNIX datagram socket to an untagged abstract
 * host name on its first send/connect.  In isolate mode that name is visible to
 * the host and cannot be reconstructed by a guest reply, so bind a tagged
 * guest-visible "auto-<pid>-<seq>" name before the operation.  Sockets already
 * bound to a pathname or abstract name are left untouched. */
static long abstract_autobind(long sockfd) {
    if (!g_cfg->isolate_abstract) return 0;
    struct fp_sockaddr_storage sa;
    uint32_t sl = (uint32_t)sizeof(sa);
    fp_memset(&sa, 0, sizeof(sa));
    long gr = fp_sc3(FP_NR_getsockname, sockfd, (long)&sa, (long)&sl);
    if (gr < 0) return gr;
    if (sl < 2 || sa.ss_family != FP_AF_UNIX) return 0;
    if (sl > 2) return 0; /* already bound (pathname or abstract) */
    char pref[FP_ABS_PREFIX_LEN + 1];
    abstract_prefix(pref);
    long pid = fp_sc1(FP_NR_getpid, 0);
    if (pid <= 0) pid = 1;
    for (int attempt = 0; attempt < 8; attempt++) {
        uint32_t seq = __atomic_fetch_add(&g_abs_autobind_seq, 1U, __ATOMIC_RELAXED);
        char gname[48];
        int n = fp_snprintf(gname, sizeof(gname), "auto-%ld-%u", pid, (unsigned)seq);
        if (n <= 0 || (size_t)n > FP_ABS_MAX_NAME) return -FP_ENAMETOOLONG;
        struct fp_sockaddr_un k;
        fp_memset(&k, 0, sizeof(k));
        k.sun_family = FP_AF_UNIX;
        k.sun_path[0] = '\0';
        fp_memcpy(k.sun_path + 1, pref, FP_ABS_PREFIX_LEN);
        fp_memcpy(k.sun_path + 1 + FP_ABS_PREFIX_LEN, gname, (size_t)n);
        uint32_t klen = (uint32_t)(2 + 1 + FP_ABS_PREFIX_LEN + (size_t)n);
        long br = fp_sc3(FP_NR_bind, sockfd, (long)&k, (long)klen);
        if (br == 0) return 0;
        if (br != -98 /* EADDRINUSE */) return br;
    }
    return -98;
}

/* Explicit bind(fd, {AF_UNIX}, sizeof(sa_family_t)) asks the kernel to
 * autobind.  Do the same in guest-isolated space so the socket never gets a
 * raw host abstract name.  A repeated family-only bind on an already-bound
 * socket is accepted by Linux; keep that behavior while retaining our tag. */
static long explicit_abstract_bind(long sockfd) {
    struct fp_sockaddr_storage sa;
    uint32_t sl = (uint32_t)sizeof(sa);
    fp_memset(&sa, 0, sizeof(sa));
    long gr = fp_sc3(FP_NR_getsockname, sockfd, (long)&sa, (long)&sl);
    if (gr < 0) return gr;
    if (sl >= 2 && sa.ss_family != FP_AF_UNIX) return -FP_EINVAL;
    if (sl > 2) return 0;
    return abstract_autobind(sockfd);
}

/* Translate any guest AF_UNIX address we own.  Returns 1 and fills kaddr on
 * success, 0 when the syscall must pass the original address through, or a
 * negative errno for a fail-closed refusal (oversized isolated abstract name). */
static long prepare_unix_sock_addr_any(const struct fp_sockaddr_un *addr, long addrlen,
                                       struct fp_sockaddr_un *kaddr, uint32_t *klen_out,
                                       int *pin_fd_out, FpScratch *s) {
    *pin_fd_out = -1;
    if (!addr || addrlen <= 2) return 0;
    if (addr->sun_family == FP_AF_UNIX && addr->sun_path[0] == '\0') {
        return prepare_abstract_addr(addr, addrlen, kaddr, klen_out);
    }
    long path_len = fp_sockaddr_guest_name_len(addr, addrlen);
    if (path_len < 0) return 0;
    int rc = prepare_unix_sock_addr(addr, path_len, kaddr, klen_out, pin_fd_out, s);
    return rc < 0 ? rc : 1;
}

static long handle_unix_sock_addr(long nr, long sockfd, const struct fp_sockaddr_un *addr,
                                  long addrlen, FpScratch *s) {
    if (nr == FP_NR_bind && g_cfg->isolate_abstract && addr && addrlen == 2 &&
        addr->sun_family == FP_AF_UNIX)
        return explicit_abstract_bind(sockfd);
    struct fp_sockaddr_un kaddr;
    uint32_t klen = 0;
    int pin_fd = -1;
    long tr = prepare_unix_sock_addr_any(addr, addrlen, &kaddr, &klen, &pin_fd, s);
    if (tr < 0) return tr;
    if (tr == 0)
        return fp_sc3(nr, sockfd, (long)addr, addrlen);
    if (nr == FP_NR_connect) {
        long ab = abstract_autobind(sockfd);
        if (ab < 0) return ab;
    }
    long r = fp_sc3(nr, sockfd, (long)&kaddr, (long)klen);
    if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
    return r;
}

/* Rewrite a kernel non-abstract AF_UNIX address back into guest space.  Shared
 * by accept/recvmsg/getsockname/getpeername so they cannot drift. */
static void unix_sock_addr_to_guest(struct fp_sockaddr_un *kaddr, uint32_t *klen, FpScratch *s) {
    /* Strip our abstract-name tag so getsockname/getpeername/accept/recvmsg
     * hand the guest back exactly the name it bound. */
    if (g_cfg->isolate_abstract && *klen > 2 && kaddr->sun_family == FP_AF_UNIX &&
        kaddr->sun_path[0] == '\0' && *klen > 2 + 1 + FP_ABS_PREFIX_LEN) {
        char pref[FP_ABS_PREFIX_LEN + 1];
        abstract_prefix(pref);
        if (fp_memcmp(kaddr->sun_path + 1, pref, FP_ABS_PREFIX_LEN) == 0) {
            size_t n = (size_t)(*klen - 2) - 1U - FP_ABS_PREFIX_LEN;
            if (n > sizeof(kaddr->sun_path) - 1U) n = sizeof(kaddr->sun_path) - 1U;
            for (size_t i = 0; i < n; i++)
                kaddr->sun_path[1 + i] =
                    kaddr->sun_path[1 + FP_ABS_PREFIX_LEN + i];
            if (n < sizeof(kaddr->sun_path)) kaddr->sun_path[1 + n] = '\0';
            *klen = (uint32_t)(2 + 1 + n);
            return;
        }
    }
    long sl = fp_sockaddr_host_name_len(kaddr, *klen);
    if (sl < 0) return;
    size_t slen = (size_t)sl;
    fp_memcpy(s->host1, kaddr->sun_path, slen);
    s->host1[slen] = '\0';
    if (unix_alias_to_host(s->host1, s) == 0)
        fp_strcpy(s->host1, s->host2);
    if (fp_detranslate_path(s->host1, s->guest1) == 0) {
        size_t glen = fp_strlen(s->guest1);
        if (fp_sockaddr_guest_path_fits(glen)) {
            fp_memcpy(kaddr->sun_path, s->guest1, glen + 1);
            *klen = (uint32_t)(2 + glen + 1);
        }
    }
}

/* Detranslate the kernel address (if AF_UNIX) and copy at most the guest
 * buffer capacity back, reporting the kernel's real length either way. */
static void copy_out_sock_addr(void *uaddr, uint32_t orig_len, uint32_t *uaddrlen_out,
                               struct fp_sockaddr_storage *kaddr, uint32_t klen, FpScratch *s) {
    if (klen >= 2 && kaddr->ss_family == FP_AF_UNIX)
        unix_sock_addr_to_guest((struct fp_sockaddr_un *)kaddr, &klen, s);
    uint32_t cpy = fp_sockaddr_copy_len(klen, orig_len);
    fp_memcpy(uaddr, kaddr, cpy);
    *uaddrlen_out = klen;
}

static long handle_get_sock_name(long nr, long sockfd, struct fp_sockaddr_un *addr,
                                 uint32_t *addrlen, FpScratch *s) {
    if (!addr || !addrlen) return -FP_EFAULT;
    uint32_t orig_len = *addrlen;
    struct fp_sockaddr_storage kaddr;
    kaddr.ss_family = 0;
    uint32_t klen = sizeof(kaddr);
    long r = fp_sc3(nr, sockfd, (long)&kaddr, (long)&klen);
    if (r < 0) return r;
    copy_out_sock_addr(addr, orig_len, addrlen, &kaddr, klen, s);
    return 0;
}

#define FP_MAX_VDIRS 64
typedef struct {
    volatile uint32_t lock;
    int fd;
    uint8_t done;
    uint8_t synthetic;
    uint8_t kernel_eof;
    uint8_t used;
    uint32_t emitted;
    uint64_t eof_pos;
    uint64_t ov_off;
    uint64_t dev;
    uint64_t ino;
    char guest[FP_PATH_MAX];
} FpVdirSlot;

static FpVdirSlot g_vdirs[FP_MAX_VDIRS];
static volatile uint64_t g_vdir_mask = 0;
static volatile uint64_t g_vdir_word = 0;

static int vdir_lock_acquire(void) {
    return tid_lock_acquire(&g_vdir_word, fp_thread_token());
}

static void vdir_lock_release(void) {
    tid_lock_release(&g_vdir_word);
}

static int has_bind_children(const char *guest_dir) {
    size_t glen = fp_strlen(guest_dir);
    if (glen >= FP_PATH_MAX) return 0;
    if (g_cfg->android_compat && fp_strcmp(guest_dir, "/") == 0)
        return 1;
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (glen == 1 && guest_dir[0] == '/') {
            if (b->glen > 1 && b->guest[0] == '/')
                return 1;
        } else if (b->glen > glen && fp_memcmp(b->guest, guest_dir, glen) == 0 && b->guest[glen] == '/') {
            return 1;
        }
    }
    return 0;
}

#define FP_DIRFD_SAFE_SZ 4096
static volatile uint32_t g_vdir_high_count = 0;
static uint8_t g_dirfd_safe[FP_DIRFD_SAFE_SZ];
static uint8_t g_vdir_probed[FP_DIRFD_SAFE_SZ];
static int g_proc_pid;
static volatile uint32_t g_vfork_active;

int fp_in_vfork_child(void) {
    if (__atomic_load_n(&g_vfork_active, __ATOMIC_ACQUIRE) == 0)
        return 0;
    return (int)fp_sc0(FP_NR_getpid) != g_proc_pid;
}

/* Bound-or-acquire scratch for trap helpers that historically used 4 KiB
 * stack buffers (loader builds with -Wframe-larger-than=2048).  Mirrors
 * the overlay guard in src/overlay.c. */
static FpScratch *trap_scratch_get(FpScratch **prev_out, int *owned_out) {
    *prev_out = NULL;
    *owned_out = 0;
    FpScratch *s = fp_overlay_bound_scratch();
    if (s) return s;
    s = fp_scratch_acquire_save(prev_out);
    if (s) *owned_out = 1;
    return s;
}
static void trap_scratch_put(FpScratch *s, FpScratch *prev, int owned) {
    if (owned) fp_scratch_release_restore(s, prev);
}

/* CLONE_VFORK suspends only the calling task; sibling threads keep running and
 * can race the vfork snapshot/restore.  Demote vfork to a fork-like clone
 * whenever the thread group has more than one task.  /proc/self/task is the
 * authoritative view; if it is unavailable, a non-leader caller is still
 * detected with gettid != getpid. */
static int process_has_other_threads(void) {
    char buf[512];
    long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/task",
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (dfd >= 0) {
        int count = 0, bad = 0;
        for (;;) {
            long n = fp_sc3(FP_NR_getdents64, dfd, (long)buf, sizeof(buf));
            if (n == -FP_EINTR) continue;
            if (n < 0) { bad = 1; break; }
            if (n == 0) break;
            long pos = 0;
            while (pos < n) {
                struct fp_linux_dirent64 *de =
                    (struct fp_linux_dirent64 *)(buf + pos);
                if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                    pos + (long)de->d_reclen > n) {
                    bad = 1;
                    break;
                }
                const char *nm = de->d_name;
                if (nm[0] >= '0' && nm[0] <= '9') {
                    const char *p = nm;
                    while (*p >= '0' && *p <= '9') p++;
                    if (*p == '\0' && ++count > 1) break;
                }
                pos += de->d_reclen;
            }
            if (bad || count > 1) break;
        }
        fp_sc1(FP_NR_close, dfd);
        if (!bad) return count > 1;
    }
    {
        long sfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/status",
                          FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (sfd >= 0) {
            /* Chunked scan for "Threads:" with a 15-byte carry so the
             * marker cannot hide across a 512-byte read boundary. */
            char buf[512];
            char scan[512 + 16];
            size_t carry = 0;
            for (;;) {
                long n = fp_sc3(FP_NR_read, sfd, (long)buf, sizeof(buf));
                if (n <= 0) break;
                size_t sl = carry;
                fp_memcpy(scan + sl, buf, (size_t)n);
                sl += (size_t)n;
                scan[sl] = '\0';
                const char *p = fp_strstr(scan, "Threads:");
                if (p) {
                    p += 8;
                    while (*p == ' ' || *p == '\t') p++;
                    if (*p >= '0' && *p <= '9') {
                        long threads = 0;
                        while (*p >= '0' && *p <= '9')
                            threads = threads * 10 + (*p++ - '0');
                        fp_sc1(FP_NR_close, sfd);
                        return threads > 1;
                    }
                    /* Marker at the very end: carry from it and continue. */
                }
                size_t keep = sl < 15 ? sl : 15;
                fp_memcpy(scan, scan + sl - keep, keep);
                carry = keep;
            }
            fp_sc1(FP_NR_close, sfd);
        }
    }
    long tid = fp_sc0(FP_NR_gettid);
    long pid = fp_sc0(FP_NR_getpid);
    if (tid < 0 || pid < 0) return 0;
    return tid != pid;
}

/* A vfork child runs translated syscalls in the parent's mm (CLONE_VM), so
 * chroot/setuid/prctl(dumpable) inside it would silently rewrite the frozen
 * parent's state. Snapshot before clone, restore once the parent resumes (it
 * is suspended for the child's whole life; single-threaded restore is
 * race-free; multithreaded callers are demoted to a fork-like clone above).
 * The snapshot lives in the vfork scratch slot's string fields; the child's
 * alternate stack is the separate stack_pad span above them. */
static volatile uint32_t g_sigsys_kill_active;
struct fp_vfork_hdr {
    uint32_t id[8];
    uint8_t dumpable;
    uint8_t pad[3];
    uint32_t sigsys_kill_active;   /* shared-mm flag: see vfork_snapshot */
};
_Static_assert(FP_SCRATCH_SLOTS > 2, "vfork needs dispatch, Tier B and vfork slots");
_Static_assert(sizeof(((FpScratch *)0)->guest2) >= sizeof(struct fp_vfork_hdr),
               "vfork snapshot header must fit guest2");
_Static_assert(sizeof(((FpScratch *)0)->scratch) >= FP_DIRFD_SAFE_SZ,
               "vfork dirfd snapshot must fit scratch");
_Static_assert(sizeof(((FpScratch *)0)->stack_pad) >= FP_ALTSTACK_FRAME_MIN,
               "vfork child altstack must cover the dispatch frame");
_Static_assert(offsetof(FpScratch, stack_pad) +
                   sizeof(((FpScratch *)0)->stack_pad) <= sizeof(FpScratch),
               "stack_pad must be inside FpScratch");

static void vfork_snapshot(FpScratch *vs) {
    struct fp_vfork_hdr *h = (struct fp_vfork_hdr *)(void *)vs->guest2;
    h->id[0] = g_state.uid;   h->id[1] = g_state.euid;
    h->id[2] = g_state.suid;  h->id[3] = g_state.fsuid;
    h->id[4] = g_state.gid;   h->id[5] = g_state.egid;
    h->id[6] = g_state.sgid;  h->id[7] = g_state.fsgid;
    h->dumpable = g_state.dumpable;
    /* The vfork child shares this mm: if it dies via the guest-seccomp
     * SIGSYS kill path it sets g_sigsys_kill_active=1 in shared memory.
     * Without restore, the parent would keep answering later foreign
     * SIGSYS traps with silent success. */
    h->sigsys_kill_active =
        __atomic_load_n(&g_sigsys_kill_active, __ATOMIC_RELAXED);
    fp_virtual_root_get(vs->host1, FP_PATH_MAX);
    fp_cwd_get(vs->guest1, FP_PATH_MAX);
    fp_memcpy(vs->scratch, g_dirfd_safe, sizeof(g_dirfd_safe));
}

static void vfork_restore(const FpScratch *vs) {
    const struct fp_vfork_hdr *h = (const struct fp_vfork_hdr *)(const void *)vs->guest2;
    g_state.uid = h->id[0];   g_state.euid = h->id[1];
    g_state.suid = h->id[2];  g_state.fsuid = h->id[3];
    g_state.gid = h->id[4];   g_state.egid = h->id[5];
    g_state.sgid = h->id[6];  g_state.fsgid = h->id[7];
    g_state.dumpable = h->dumpable;
    __atomic_store_n(&g_sigsys_kill_active, h->sigsys_kill_active,
                     __ATOMIC_RELAXED);
    fp_virtual_root_set(vs->host1);
    fp_cwd_set(vs->guest1);
    fp_memcpy(g_dirfd_safe, vs->scratch, sizeof(g_dirfd_safe));
}
static int is_clean_single_component(const char *s) {
    if (!s || s[0] == '\0' || s[0] == '/') return 0;
    if (s[0] == '.' && (s[1] == '\0' || (s[1] == '.' && s[2] == '\0'))) return 0;
    for (const char *p = s; *p; p++) {
        if (*p == '/') return 0;
    }
    return 1;
}

static int dirfd_is_safe_guest(const char *guest_dir) {
    if (!g_cfg) return 0;
    /* Under --overlay a pinned guest dirfd would bypass the merged view
     * in fstatat/statx fast paths (lower-only files invisible through an
     * upper dirfd, whiteouts visible through a lower dirfd). */
    if (g_cfg->overlay_lower[0]) return 0;
    if (!guest_dir || guest_dir[0] != '/') return 0;
    if (fp_strcmp(guest_dir, "/") == 0) return 0;
    if (fp_strncmp(guest_dir, "/proc", 5) == 0 && (guest_dir[5] == '\0' || guest_dir[5] == '/'))
        return 0;
    /* /dev/fd/N and /dev/std* are kernel symlink families: a dirfd under /dev
     * would let the pinned walk reach a host target behind the guest's back. */
    if (fp_strcmp(guest_dir, "/dev") == 0 || fp_strncmp(guest_dir, "/dev/", 5) == 0)
        return 0;
    if (g_cfg->android_compat &&
        (fp_strcmp(guest_dir, "/etc") == 0 ||
         fp_strcmp(guest_dir, "/linkerconfig") == 0))
        return 0;
    if (has_bind_children(guest_dir)) return 0;
    return 1;
}

/* dev/ino (and optionally dir-ness) of an fd, so a reused descriptor
 * number can be recognised.  Only directories may occupy vdir slots. */
static int vdir_fd_identity(int fd, uint64_t *dev, uint64_t *ino, int *is_dir) {
    unsigned char st[256];
    if (fp_sc2(FP_NR_fstat, fd, (long)st) != 0)
        return -1;
    fp_memcpy(dev, st, 8);       /* struct stat: st_dev lo, st_ino lo */
    fp_memcpy(ino, st + 8, 8);
    if (is_dir) {
        unsigned int m = 0;
        fp_memcpy(&m, st + 16, 4); /* struct stat: st_mode follows dev+ino */
        *is_dir = FP_S_ISDIR(m);
    }
    return 0;
}

static void vdir_clear_slot_unlocked(int i) {
    int fd = g_vdirs[i].fd;
    g_vdirs[i].fd = -1;
    g_vdirs[i].done = 0;
    g_vdirs[i].synthetic = 0;
    g_vdirs[i].kernel_eof = 0;
    g_vdirs[i].emitted = 0;
    g_vdirs[i].eof_pos = 0;
    g_vdirs[i].ov_off = 0;
    g_vdirs[i].dev = 0;
    g_vdirs[i].ino = 0;
    g_vdirs[i].guest[0] = '\0';
    __atomic_store_n(&g_vdirs[i].used, 0, __ATOMIC_RELEASE);
    if (fd >= 64) __atomic_sub_fetch(&g_vdir_high_count, 1U, __ATOMIC_RELEASE);
}

static void vdir_clear_unlocked(int fd) {
    if (fd < 0) return;
    if (fd < 64) {
        if (!(__atomic_load_n(&g_vdir_mask, __ATOMIC_RELAXED) & (1ULL << fd))) return;
    } else if (__atomic_load_n(&g_vdir_high_count, __ATOMIC_RELAXED) == 0) {
        return;
    }
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        vdir_clear_slot_unlocked(i);
    }
    if (fd < 64) __atomic_and_fetch(&g_vdir_mask, ~(1ULL << fd), __ATOMIC_RELEASE);
}

static void vdir_clear(int fd) {
    if (fp_in_vfork_child()) return;
    if (!vdir_lock_acquire()) return;
    vdir_clear_unlocked(fd);
    vdir_lock_release();
}

static int vdir_register_unlocked(int fd, const char *guest_dir, int synthetic,
                                   uint64_t dev, uint64_t ino) {
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (g_vdirs[i].used) continue;
        g_vdirs[i].fd = fd;
        g_vdirs[i].done = 0;
        g_vdirs[i].synthetic = (uint8_t)(synthetic != 0);
        g_vdirs[i].kernel_eof = 0;
        g_vdirs[i].emitted = 0;
        g_vdirs[i].eof_pos = 0;
        g_vdirs[i].ov_off = 0;
        g_vdirs[i].dev = dev;
        g_vdirs[i].ino = ino;
        fp_strcpy(g_vdirs[i].guest, guest_dir);
        __atomic_store_n(&g_vdirs[i].used, 1, __ATOMIC_RELEASE);
        if (fd < 64) __atomic_or_fetch(&g_vdir_mask, (1ULL << fd), __ATOMIC_RELEASE);
        else __atomic_add_fetch(&g_vdir_high_count, 1U, __ATOMIC_RELEASE);
        return 1;
    }
    return 0;
}

/* close() is native, so a closed or reused fd leaves a stale slot behind.
 * When the table is full, evict one slot whose fd is gone (fcntl fails)
 * or no longer names the registered directory.  Identity checks run
 * WITHOUT the vdir lock; the slot is revalidated under the lock before
 * clearing, so a live re-registration is never evicted by mistake. */
static int vdir_evict_one_dead(void) {
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        int fd;
        uint64_t dev = 0, ino = 0;
        if (!vdir_lock_acquire()) return 0;
        if (!g_vdirs[i].used) { vdir_lock_release(); continue; }
        fd = g_vdirs[i].fd;
        dev = g_vdirs[i].dev;
        ino = g_vdirs[i].ino;
        vdir_lock_release();
        int dead = 0;
        if (fp_sc3(FP_NR_fcntl, fd, FP_F_GETFD, 0) < 0) {
            dead = 1;
        } else {
            uint64_t d2 = 0, i2 = 0;
            int is_dir = 0;
            if (vdir_fd_identity(fd, &d2, &i2, &is_dir) != 0 || !is_dir ||
                d2 != dev || i2 != ino)
                dead = 1;
        }
        if (!dead) continue;
        if (!vdir_lock_acquire()) return 0;
        if (g_vdirs[i].used && g_vdirs[i].fd == fd &&
            g_vdirs[i].dev == dev && g_vdirs[i].ino == ino) {
            vdir_clear_slot_unlocked(i);
            vdir_lock_release();
            return 1;
        }
        vdir_lock_release();
    }
    return 0;
}

static int vdir_register(int fd, const char *guest_dir, int synthetic) {
    if (fd < 0 || fp_in_vfork_child()) return 0;
    size_t glen = fp_strlen(guest_dir);
    if (glen >= FP_PATH_MAX) return 0;
    uint64_t dev = 0, ino = 0;
    int is_dir = 0;
    if (vdir_fd_identity(fd, &dev, &ino, &is_dir) != 0 || !is_dir) return 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!vdir_lock_acquire()) return 0;
        vdir_clear_unlocked(fd);
        int ok = vdir_register_unlocked(fd, guest_dir, synthetic, dev, ino);
        vdir_lock_release();
        if (ok) return 1;
        if (!vdir_evict_one_dead()) return 0;
    }
    return 0;
}
/* Synthetic entries are handed out with d_off in [FP_SYNTH_BASE, +items); once
 * the kernel part reported EOF it is never consulted again (some Android
 * kernels restart a directory at f_pos 0 after EOF, which would loop forever),
 * the repertoire is resumed from the stored cursor instead.  rewinddir() is not
 * intercepted, so a second listing pass sees only the kernel part. */
#define FP_SYNTH_BASE 0x7fff0000ULL

static void vdir_store(int fd, uint32_t emitted, int kernel_eof, int done,
                       uint64_t eof_pos, uint64_t ov_off) {
    if (fp_in_vfork_child() || !vdir_lock_acquire()) return;
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        g_vdirs[i].emitted = emitted;
        g_vdirs[i].kernel_eof = (uint8_t)kernel_eof;
        g_vdirs[i].done = (uint8_t)done;
        g_vdirs[i].eof_pos = eof_pos;
        g_vdirs[i].ov_off = ov_off;
        break;
    }
    vdir_lock_release();
}

static int vdir_snapshot(int fd, char *dir_guest, size_t dir_guest_sz,
                         int *is_syn, int *already_done, int *kernel_eof,
                         uint32_t *emitted, uint64_t *eof_pos, uint64_t *ov_off,
                         uint64_t *slot_dev, uint64_t *slot_ino) {
    int found = 0;
    if (dir_guest_sz == 0 || !vdir_lock_acquire()) return 0;
    dir_guest[0] = '\0';
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        fp_snprintf(dir_guest, dir_guest_sz, "%s", g_vdirs[i].guest);
        *is_syn = g_vdirs[i].synthetic;
        *already_done = g_vdirs[i].done;
        *kernel_eof = g_vdirs[i].kernel_eof;
        *emitted = g_vdirs[i].emitted;
        *eof_pos = g_vdirs[i].eof_pos;
        *ov_off = g_vdirs[i].ov_off;
        *slot_dev = g_vdirs[i].dev;
        *slot_ino = g_vdirs[i].ino;
        found = 1;
        break;
    }
    vdir_lock_release();
    return found;
}

/* A duplicated descriptor shares the file description, so it must keep the
 * same guest identity: otherwise a synthetic dir would leak the host tmp_dir
 * listing and a tracked dir would lose every bind entry on the duplicate. */
/* Guest name of a tracked directory fd, if the number still names the same
 * object; lets the path walker resolve /proc/self/fd/<N>/<rest> for synthetic
 * and bound-parent directories. */
int fp_vdir_guest(int fd, char *out, size_t out_sz) {
    if (fd < 0) return 0;
    if (fd < 64 && !((__atomic_load_n(&g_vdir_mask, __ATOMIC_ACQUIRE) >> fd) & 1U) &&
        __atomic_load_n(&g_vdir_high_count, __ATOMIC_ACQUIRE) == 0)
        return 0;
    uint64_t dev = 0, ino = 0;
    if (vdir_fd_identity(fd, &dev, &ino, NULL) != 0) return 0;
    if (!vdir_lock_acquire()) return 0;
    int rc = 0;
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        if (g_vdirs[i].guest[0] && g_vdirs[i].dev == dev && g_vdirs[i].ino == ino) {
            fp_snprintf(out, out_sz, "%s", g_vdirs[i].guest);
            rc = 1;
        }
        break;
    }
    vdir_lock_release();
    return rc;
}

static void vdir_alias(int oldfd, int newfd) {
    if (fp_in_vfork_child()) return;
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    char *guest = ss ? ss->ov_tmp1 : NULL;
    int syn = 0, found = 0;
    if (guest) guest[0] = '\0';
    uint64_t old_dev = 0, old_ino = 0, new_dev = 0, new_ino = 0;
    int old_ok = 0, new_ok = 0;
    if (oldfd >= 0 &&
        ((oldfd < 64 && (__atomic_load_n(&g_vdir_mask, __ATOMIC_RELAXED) & (1ULL << oldfd))) ||
         (oldfd >= 64 && __atomic_load_n(&g_vdir_high_count, __ATOMIC_RELAXED) > 0))) {
        old_ok = (vdir_fd_identity(oldfd, &old_dev, &old_ino, NULL) == 0);
    }
    new_ok = (vdir_fd_identity(newfd, &new_dev, &new_ino, NULL) == 0);
    if (!vdir_lock_acquire()) {
        trap_scratch_put(ss, prev, owned);
        return;
    }
    if (old_ok && guest) {
        for (int i = 0; i < FP_MAX_VDIRS; i++) {
            if (!g_vdirs[i].used || g_vdirs[i].fd != oldfd) continue;
            if (old_dev == g_vdirs[i].dev && old_ino == g_vdirs[i].ino) {
                fp_strcpy(guest, g_vdirs[i].guest);
                syn = g_vdirs[i].synthetic;
                found = 1;
            }
            break;
        }
    }
    vdir_clear_unlocked(newfd);
    if (found && new_ok && guest)
        vdir_register_unlocked(newfd, guest, syn, new_dev, new_ino);
    vdir_lock_release();
    trap_scratch_put(ss, prev, owned);
}

/* Forget all guest bookkeeping for an fd number that now names a different
 * object (accepted, duplicated or SCM_RIGHTS-received descriptor). */
static void guest_fd_forget(int fd) {
    if (fd < 0 || fp_in_vfork_child()) return;
    if (fd < FP_DIRFD_SAFE_SZ) {
        __atomic_store_n(&g_dirfd_safe[fd], 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_vdir_probed[fd], 0, __ATOMIC_RELAXED);
    }
    vdir_clear(fd);
    fp_fdcache_drop_dirfd(fd);
}

/* accept/accept4: rewrite the returned guest sockaddr; the accepted fd is a
 * brand-new number with no guest identity of its own. */
static long handle_accept(long nr, long sockfd, long uaddr, long uaddrlen, long flags, FpScratch *s) {
    struct fp_sockaddr_storage kaddr;
    kaddr.ss_family = 0;
    uint32_t klen = sizeof(kaddr);
    long r;
    if (uaddr && !uaddrlen) return -FP_EFAULT;
    if (!uaddr)
        r = (nr == FP_NR_accept4) ? fp_sc4(nr, sockfd, 0, 0, flags)
                                  : fp_sc3(nr, sockfd, 0, 0);
    else if (nr == FP_NR_accept4)
        r = fp_sc4(nr, sockfd, (long)&kaddr, (long)&klen, flags);
    else
        r = fp_sc3(nr, sockfd, (long)&kaddr, (long)&klen);
    if (r < 0) return r;
    guest_fd_forget((int)r);
    if (uaddr)
        copy_out_sock_addr((void *)uaddr, *(uint32_t *)uaddrlen, (uint32_t *)uaddrlen,
                           &kaddr, klen, s);
    return r;
}

/* recvfrom: the kernel fills the source sockaddr with a host AF_UNIX path;
 * detranslate it before the guest sees it. */
static long handle_recvfrom(long sockfd, long buf, long len, long flags, long uaddr,
                            long uaddrlen, FpScratch *s) {
    if (!uaddr)
        return fp_sc6(FP_NR_recvfrom, sockfd, buf, len, flags, 0, 0);
    if (!uaddrlen) return -FP_EFAULT;
    struct fp_sockaddr_storage kaddr;
    kaddr.ss_family = 0;
    uint32_t klen = sizeof(kaddr);
    long r = fp_sc6(FP_NR_recvfrom, sockfd, buf, len, flags, (long)&kaddr, (long)&klen);
    if (r >= 0)
        copy_out_sock_addr((void *)uaddr, *(uint32_t *)uaddrlen, (uint32_t *)uaddrlen,
                           &kaddr, klen, s);
    return r;
}

/* SCM_RIGHTS descriptors arrived from a socket: none of them may inherit a
 * guest identity, and a stale pin must not survive the number's reuse. */
static void ro_ino_add(long fd);
static int fd_guest_ro(long fd, FpScratch *s);
static void sock_rights_forget(const struct fp_msghdr *msg, FpScratch *s) {
    if (!msg->msg_control || msg->msg_controllen == 0) return;
    size_t off = 0;
    while (off + sizeof(struct fp_cmsghdr) <= msg->msg_controllen) {
        const struct fp_cmsghdr *c =
            (const struct fp_cmsghdr *)((const char *)msg->msg_control + off);
        if (c->cmsg_len < sizeof(struct fp_cmsghdr)) break;
        if (c->cmsg_len > msg->msg_controllen - off) break;
        if (c->cmsg_level == FP_SOL_SOCKET && c->cmsg_type == FP_SCM_RIGHTS) {
            size_t n = (c->cmsg_len - sizeof(struct fp_cmsghdr)) / sizeof(int);
            const int *fds = (const int *)((const char *)c + sizeof(struct fp_cmsghdr));
            for (size_t i = 0; i < n; i++) {
                guest_fd_forget(fds[i]);
                /* A descriptor received from another process still names the
                 * same inode; if its current guest path is under a read-only
                 * bind, pin that identity for ftruncate/fchown checks. */
                if (fds[i] >= 0 && fd_guest_ro(fds[i], s))
                    ro_ino_add(fds[i]);
            }
        }
        off += (c->cmsg_len + 7UL) & ~7UL;
    }
}

/* Hide internal .fp.l2s.* backing files from directory listings when -L is
 * active (prevents tools like git gc/fsck from tripping over backing files). */
static long read_dents_filtered(int fd, void *buf, size_t sz, const char *dir_guest) {
    /* Markers hide lower entries only: an upper descriptor lists its real
     * files even when stale markers name them.  Identify the side by
     * comparing the fd identity with the upper dir path. */
    int own_is_lower = 1;
    if (g_cfg->overlay_lower[0] && dir_guest && dir_guest[0]) {
        /* Identity probe uses the bound scratch, not a 4 KiB stack path:
         * this runs inside dispatch on the altstack. */
        FpScratch *bs = fp_overlay_bound_scratch();
        int bacq = 0;
        if (!bs) { bs = fp_scratch_acquire(); bacq = bs != NULL; }
        if (bs) {
            struct fp_stat fst, ust;
            char *up = bs->ov_up;
            if (fp_sc2(FP_NR_fstat, fd, (long)&fst) == 0 &&
                fp_snprintf(up, FP_PATH_MAX, "%s%s", g_cfg->rootfs, dir_guest) < FP_PATH_MAX &&
                fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)up, (long)&ust,
                       FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                fst.st_dev == ust.st_dev && fst.st_ino == ust.st_ino)
                own_is_lower = 0;
            if (bacq) fp_scratch_release(bs);
        }
    }
    for (;;) {
        long r = fp_sc3(FP_NR_getdents64, fd, (long)buf, (long)sz);
        if (r <= 0 || (!g_cfg->link2symlink && !g_cfg->overlay_lower[0])) return r;
        size_t off = 0, out = 0;
        int moved = 0;
        while (off + 20 <= (size_t)r) {
            struct fp_linux_dirent64 *de = (struct fp_linux_dirent64 *)((char *)buf + off);
            size_t rl = de->d_reclen;
            if (rl < 20 || off + rl > (size_t)r) break;
            int hide = (g_cfg->link2symlink && rl >= 28 && de->d_name[0] == '.' &&
                        fp_strncmp(de->d_name, ".fp.l2s.", 8) == 0) ||
                       (g_cfg->overlay_lower[0] && own_is_lower && dir_guest &&
                        fp_overlay_hidden(dir_guest, de->d_name)) ||
                       (dir_guest && fp_strcmp(dir_guest, "/") == 0 &&
                        fp_strcmp(de->d_name, ".fp-wh") == 0);
            if (hide) {
                moved = 1;
            } else {
                if (moved) {
                    char *dst = (char *)buf + out;
                    const char *src = (const char *)de;
                    for (size_t k = 0; k < rl; k++) dst[k] = src[k];
                }
                out += rl;
            }
            off += rl;
        }
        if (!moved) return r;
        if (out > 0) return (long)out;
    }
}

static unsigned char dirent_type_from_mode(unsigned mode) {
    switch (mode & 0170000U) {
    case 0010000U: return 1;  /* FIFO */
    case 0020000U: return 2;  /* CHR */
    case 0040000U: return 4;  /* DIR */
    case 0060000U: return 6;  /* BLK */
    case 0100000U: return 8;  /* REG */
    case 0120000U: return 10; /* LNK */
    case 0140000U: return 12; /* SOCK */
    default: return 0;        /* DT_UNKNOWN */
    }
}

static const char *const g_dev_whitelist[] = {
    "null", "zero", "full", "random", "urandom", "tty", "ptmx", "console",
    "pts", "shm", "fd", "stdin", "stdout", "stderr"
};
#define FP_DEV_WHITELIST_N (sizeof(g_dev_whitelist) / sizeof(g_dev_whitelist[0]))

/* Host object currently backing a whitelisted /dev leaf, or NULL when this
 * host does not offer it.  This mirrors android_compat_host_override() so the
 * listing agrees with what an open of the same name resolves to. */
static const char *dev_whitelist_host(const char *name, char *buf, size_t bufsz) {
    if (fp_strcmp(name, "pts") == 0) { fp_strcpy(buf, "/dev/pts"); return buf; }
    if (fp_strcmp(name, "shm") == 0) {
        if (g_cfg->shm_dir[0]) { fp_strcpy(buf, g_cfg->shm_dir); return buf; }
        fp_strcpy(buf, "/dev/shm");
        return buf;
    }
    if (fp_strcmp(name, "fd") == 0) { fp_strcpy(buf, "/proc/self/fd"); return buf; }
    if (fp_strcmp(name, "stdin") == 0) { fp_strcpy(buf, "/proc/self/fd/0"); return buf; }
    if (fp_strcmp(name, "stdout") == 0) { fp_strcpy(buf, "/proc/self/fd/1"); return buf; }
    if (fp_strcmp(name, "stderr") == 0) { fp_strcpy(buf, "/proc/self/fd/2"); return buf; }
    if (fp_strcmp(name, "console") == 0) { fp_strcpy(buf, "/dev/tty"); return buf; }
    if (fp_snprintf(buf, bufsz, "/dev/%s", name) < 0) return NULL;
    return buf;
}

static long copy_to_guest(void *dst, const void *src, size_t len);

static int dev_has_explicit_bind(void) {
    for (uint32_t i = 0; i < g_cfg->nbinds; i++)
        if (g_cfg->binds[i].glen == 4 &&
            fp_strcmp(g_cfg->binds[i].guest, "/dev") == 0)
            return 1;
    return 0;
}

static int guest_dirfd_guest(int dfd, char *out, size_t outsz, FpScratch *s);

static long emit_guest_dirent(char *buf, size_t off, uint64_t ino, int64_t doff,
                              uint16_t reclen, uint8_t dtype, const char *name,
                              size_t nlen) {
    struct fp_linux_dirent64 *de;
    if (19 + nlen + 1 > reclen) return -FP_EINVAL;
    de = (struct fp_linux_dirent64 *)(buf + off);
    de->d_ino = ino;
    de->d_off = doff;
    de->d_reclen = reclen;
    de->d_type = dtype;
    fp_memcpy(de->d_name, name, nlen);
    de->d_name[nlen] = '\0';
    return 0;
}

struct fp_seen_ent { const char *p; size_t n; };

/* Overlay directory merge is kept out of handle_getdents64's own frame:
 * the dispatch stack is 32 KiB and the merge needs several path buffers.
 * Callers only enter here when --overlay is active. */
static __attribute__((noinline)) long overlay_merge_dirents(
        int fd, char *buf, size_t sz, const char *dir_guest, size_t dlen,
        struct fp_seen_ent *seen, int nseen, uint32_t *idx, uint32_t emitted,
        size_t *out_off, uint32_t *cursor, int *truncated,
        const char *cand_guest, const char *cand_rootfs, uint64_t *ov_off,
        FpScratch *s) {
    /* Path/dir buffers live in the scratch slot, not on the 32 KiB
     * altstack: up+lo+dbuf alone were 12 KiB before this frame. */
    char *up = s->ov_up, *lo = s->ov_lo;
    struct fp_stat fst, ust, lst, st;
    if (fp_snprintf(up, FP_PATH_MAX, "%s%s", g_cfg->rootfs, dir_guest) >= FP_PATH_MAX ||
        fp_snprintf(lo, FP_PATH_MAX, "%s%s", g_cfg->overlay_lower, dir_guest) >= FP_PATH_MAX ||
        fp_sc4(FP_NR_newfstatat, fd, (long)"", (long)&fst, FP_AT_EMPTY_PATH) != 0)
        return 0;
    int ustat = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)up, (long)&ust,
                       FP_AT_SYMLINK_NOFOLLOW) == 0;
    int lstat = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)lo, (long)&lst,
                       FP_AT_SYMLINK_NOFOLLOW) == 0;
    const char *other = NULL, *own = NULL;
    if (ustat && fst.st_dev == ust.st_dev && fst.st_ino == ust.st_ino && lstat) {
        other = lo; own = up;
    } else if (lstat && fst.st_dev == lst.st_dev && fst.st_ino == lst.st_ino && ustat) {
        other = up; own = lo;
    }
    if (!other) return 0;
    /* Opaque dir: the lower side contributes nothing (all hidden). */
    if (other == lo && fp_overlay_is_opaque(dir_guest)) return 0;
    long ofd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)other,
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (ofd < 0) return 0;
    int use_off = 0;
    if (*ov_off) {
        long sr = fp_sc3(FP_NR_lseek, ofd, (long)*ov_off, 0 /* SEEK_SET */);
        if (sr >= 0) use_off = 1;
        else *ov_off = 0;
    }
    uint64_t next_off = use_off ? *ov_off : 0;
    char *dbuf = s->ov_data;
    int done = 0;
    int lower_eof = 0;
    while (!done && !*truncated) {
        long dn = fp_sc3(FP_NR_getdents64, ofd, (long)dbuf, FP_PATH_MAX);
        if (dn < 0) { *ov_off = 0; fp_sc1(FP_NR_close, ofd); return 0; }
        if (dn == 0) { lower_eof = 1; break; }
        size_t doff = 0;
        while (doff + 20 <= (size_t)dn) {
            struct fp_linux_dirent64 *d2 = (struct fp_linux_dirent64 *)(dbuf + doff);
            size_t rl = d2->d_reclen;
            if (rl < 20 || doff + rl > (size_t)dn) break;
            doff += rl;
            const char *nm = d2->d_name;
            size_t nlen = fp_strlen(nm);
            uint64_t cur_off = (uint64_t)d2->d_off;
            if (nlen == 0 || nlen >= 256 || fp_strcmp(nm, ".") == 0 ||
                fp_strcmp(nm, "..") == 0 ||
                (fp_strcmp(dir_guest, "/") == 0 && fp_strcmp(nm, ".fp-wh") == 0) ||
                (other == lo && fp_overlay_hidden(dir_guest, nm))) {
                next_off = cur_off;
                continue;
            }
            int dup = 0;
            for (int si = 0; si < nseen; si++)
                if (seen[si].n == nlen && fp_memcmp(seen[si].p, nm, nlen) == 0) {
                    dup = 1; break;
                }
            if (dup) { next_off = cur_off; continue; }
            if (dlen + 1 + nlen >= FP_PATH_MAX) {
                done = 1;
                break;
            }
            char *cg = (char *)cand_guest;
            char *cr = (char *)cand_rootfs;
            if (dlen == 1) {
                fp_memcpy(cg + 1, nm, nlen);
                cg[0] = '/';
                cg[1 + nlen] = '\0';
            } else {
                fp_memcpy(cg, dir_guest, dlen);
                cg[dlen] = '/';
                fp_memcpy(cg + dlen + 1, nm, nlen);
                cg[dlen + 1 + nlen] = '\0';
            }
            if (fp_snprintf(cr, FP_PATH_MAX, "%s/%s", own, nm) >= FP_PATH_MAX) {
                done = 1;
                break;
            }
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                       (long)cr, (long)&st,
                       FP_AT_SYMLINK_NOFOLLOW) == 0) {
                /* other == up: skip only a visible own entry.  A hidden
                 * own name (whiteout/opaque over lower) must not suppress
                 * the upper file being merged. */
                if (other != up || !fp_overlay_hidden(dir_guest, nm)) {
                    next_off = cur_off;
                    continue;
                }
            }
            if (!use_off) {
                if ((*idx)++ < emitted) {
                    next_off = cur_off;
                    continue;
                }
            } else {
                (*idx)++;
            }
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (*out_off + reclen > sz) { *truncated = 1; break; }
            long er = emit_guest_dirent(buf, *out_off, d2->d_ino,
                                        (int64_t)(FP_SYNTH_BASE + 0x100000 + *cursor),
                                        (uint16_t)reclen,
                                        d2->d_type ? d2->d_type : 0, nm, nlen);
            if (er < 0) { fp_sc1(FP_NR_close, ofd); return er; }
            *out_off += reclen;
            (*cursor)++;
            next_off = cur_off;
        }
    }
    fp_sc1(FP_NR_close, ofd);
    if (*truncated) *ov_off = next_off;
    else if (lower_eof || done) *ov_off = 0;
    else *ov_off = next_off;
    return 0;
}

/* Reconstruct a directory fd's guest identity (inherited across exec or
 * evicted from a full table) and re-register it, then refresh the
 * snapshot outputs.  Shared by the first-probe and identity-mismatch
 * paths so both re-probe in the same getdents64 call. */
static void vdir_reprobe(int fd, char *dir_guest, size_t dir_guest_sz,
                         int *is_syn, int *already_done, int *kernel_eof,
                         uint32_t *emitted, uint64_t *eof_pos, uint64_t *ov_off,
                         uint64_t *slot_dev, uint64_t *slot_ino) {
    FpScratch *dprev = NULL;
    FpScratch *ds = fp_scratch_acquire_save(&dprev);
    if (!ds) return;
    if (guest_dirfd_guest(fd, ds->guest1, FP_PATH_MAX, ds) == 0 &&
        (has_bind_children(ds->guest1) ||
         g_cfg->overlay_lower[0] ||
         (g_cfg->android_compat && fp_strcmp(ds->guest1, "/dev") == 0))) {
        vdir_register(fd, ds->guest1, 0);
        (void)vdir_snapshot(fd, dir_guest, dir_guest_sz, is_syn, already_done,
                            kernel_eof, emitted, eof_pos, ov_off,
                            slot_dev, slot_ino);
    }
    fp_scratch_release_restore(ds, dprev);
}

static long handle_getdents64_buf(int fd, void *buf, size_t sz, char *dir_guest) {
    int is_syn = 0;
    int already_done = 0;
    int kernel_eof = 0;
    uint32_t emitted = 0;
    uint64_t eof_pos = 0;
    uint64_t ov_off = 0;
    uint64_t slot_dev = 0, slot_ino = 0;
    dir_guest[0] = 0;

    (void)vdir_snapshot(fd, dir_guest, FP_PATH_MAX, &is_syn,
                        &already_done, &kernel_eof, &emitted, &eof_pos,
                        &ov_off, &slot_dev, &slot_ino);
    if (!dir_guest[0] && fd >= 0 && !fp_in_vfork_child())
        vdir_reprobe(fd, dir_guest, FP_PATH_MAX, &is_syn, &already_done,
                     &kernel_eof, &emitted, &eof_pos, &ov_off,
                     &slot_dev, &slot_ino);
    if (fd >= 0 && fd < FP_DIRFD_SAFE_SZ)
        __atomic_store_n(&g_vdir_probed[fd], 1, __ATOMIC_RELAXED);

    if (!dir_guest[0]) {
        long r = read_dents_filtered(fd, buf, sz, dir_guest);
        if (r < 0) { vdir_clear(fd); return r; }
        return r;
    }
    if (dir_guest[0]) {
        /* close() is native, so the fd number may be reused by a socket, pipe
         * or another directory: answer with the kernel's own result for a
         * stranger instead of a stale guest identity. */
        uint64_t dev = 0, ino = 0;
        if (vdir_fd_identity(fd, &dev, &ino, NULL) != 0 || dev != slot_dev || ino != slot_ino) {
            vdir_clear(fd);
            if (fd >= 0 && fd < FP_DIRFD_SAFE_SZ && g_cfg->overlay_lower[0])
                __atomic_store_n(&g_vdir_probed[fd], 0, __ATOMIC_RELAXED);
            /* Re-probe in the same call: the whole directory may fit in
             * this buffer, so deferring to the next call would lose the
             * merged view for this listing. */
            dir_guest[0] = '\0'; /* reprobe must not inherit the stale identity */
            if (!fp_in_vfork_child())
                vdir_reprobe(fd, dir_guest, FP_PATH_MAX, &is_syn,
                             &already_done, &kernel_eof, &emitted, &eof_pos,
                             &ov_off, &slot_dev, &slot_ino);
            if (!dir_guest[0])
                return read_dents_filtered(fd, buf, sz, NULL);
            if (fd >= 0 && fd < FP_DIRFD_SAFE_SZ)
                __atomic_store_n(&g_vdir_probed[fd], 1, __ATOMIC_RELAXED);
        }
    }
    if (!is_syn && (kernel_eof || already_done)) {
        /* A seek/rewind moves f_pos away from the position where the kernel
         * reported EOF; restart the whole listing then.  Kernels that reset a
         * directory's f_pos to 0 at EOF make this indistinguishable from a
         * rewind, so a second pass may still come back empty there. */
        long pos = fp_sc3(FP_NR_lseek, fd, 0, FP_SEEK_CUR);
        if (pos >= 0 && (uint64_t)pos != eof_pos) {
            emitted = 0;
            ov_off = 0;
            already_done = 0;
            kernel_eof = 0;
        }
    }
    if (already_done) return 0;
    if (!is_syn && !kernel_eof) {
        long r = read_dents_filtered(fd, buf, sz, dir_guest);
        if (r < 0) { vdir_clear(fd); return r; }
        if (r > 0) return r;
        kernel_eof = 1;
        long pos = fp_sc3(FP_NR_lseek, fd, 0, FP_SEEK_CUR);
        eof_pos = pos > 0 ? (uint64_t)pos : 0;
        vdir_store(fd, emitted, 1, 0, eof_pos, ov_off);
    }

    /* Synthetic entries are written straight to the guest buffer, so first
     * fault-check that range through the kernel.  Without a guest seccomp
     * filter one multi-iovec process_vm_writev of a static zero page
     * validates the whole probe range (any unmapped page EFAULTs the
     * single call) -- no /dev/zero open/read/close per call.  With a
     * guest filter process_vm_* may be blocked, so keep the /dev/zero
     * read probe there. */
    if (sz > 0) {
        size_t probe = sz < 65536 ? sz : 65536;
        if (!fp_guest_seccomp_active()) {
            static const char zeros[4096];
            struct { void *base; size_t len; } liov[16], riov[16];
            size_t left = probe, off = 0;
            int nio = 0;
            while (left && nio < 16) {
                size_t c = left < sizeof(zeros) ? left : sizeof(zeros);
                liov[nio].base = (void *)zeros;
                liov[nio].len = c;
                riov[nio].base = (char *)buf + off;
                riov[nio].len = c;
                left -= c;
                off += c;
                nio++;
            }
            long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
            if (pid == 0) pid = fp_sc0(FP_NR_getpid);
            long zr = fp_sc6(FP_NR_process_vm_writev, pid, (long)liov, nio,
                             (long)riov, nio, 0);
            if (zr != (long)probe) return zr < 0 ? zr : -FP_EFAULT;
        } else {
            int zfd = (int)fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/dev/zero",
                                  FP_O_RDONLY | FP_O_CLOEXEC, 0);
            if (zfd < 0) return zfd;
            long zr = fp_sc3(FP_NR_read, zfd, (long)buf, (long)probe);
            (void)fp_sc1(FP_NR_close, zfd);
            if (zr != (long)probe) return zr < 0 ? zr : -FP_EFAULT;
        }
    }

    size_t dlen = fp_strlen(dir_guest);
    size_t out_off = 0;
    struct fp_seen_ent *seen = NULL;  /* bound to s->guest1 after acquire below */
    int nseen = 0;
    struct fp_stat st;

    uint32_t idx = 0, cursor = emitted;
    int truncated = 0;

    if (is_syn) {
        static const char *dots[2] = { ".", ".." };
        for (int d = 0; d < 2; d++) {
            size_t nlen = (size_t)(d + 1);
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (idx++ < emitted) continue;
            if (out_off + reclen > sz) { truncated = 1; break; }
            long er = emit_guest_dirent((char *)buf, out_off, (uint64_t)(d + 1),
                                        (int64_t)(d + 1), (uint16_t)reclen, 4,
                                        dots[d], nlen);
            if (er < 0) return er;
            out_off += reclen;
            cursor++;
        }
    }

    /* The synthetic pass needs two FP_PATH_MAX paths; pay for them only here,
     * after a real kernel listing came back empty. */
    FpScratch *sprev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&sprev);
    if (!s) return -FP_ENOMEM;
    char *cand_guest = s->scratch;
    char *cand_rootfs = s->host2;
    seen = (struct fp_seen_ent *)s->guest1;

    uint32_t total_items = g_cfg->nbinds + (g_cfg->android_compat ? 1U : 0U);
    for (uint32_t i = 0; i < total_items && !truncated; i++) {
        const char *bg = (i < g_cfg->nbinds) ? g_cfg->binds[i].guest : "/linkerconfig";
        size_t bglen = fp_strlen(bg);
        const char *sub = NULL;
        if (dlen == 1 && dir_guest[0] == '/') {
            if (bglen > 1 && bg[0] == '/') sub = bg + 1;
        } else if (bglen > dlen && fp_memcmp(bg, dir_guest, dlen) == 0 && bg[dlen] == '/') {
            sub = bg + dlen + 1;
        }
        if (!sub || !sub[0]) continue;
        const char *sl = fp_strchr(sub, '/');
        size_t nlen = sl ? (size_t)(sl - sub) : fp_strlen(sub);
        if (nlen == 0 || nlen >= 256) continue;

        int dup = 0;
        for (int si = 0; si < nseen; si++) {
            if (seen[si].n == nlen && fp_memcmp(seen[si].p, sub, nlen) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;
        seen[nseen].p = sub;
        seen[nseen].n = nlen;
        nseen++;

        if (dlen == 1) {
            cand_guest[0] = '/';
            fp_memcpy(cand_guest + 1, sub, nlen);
            cand_guest[1 + nlen] = '\0';
        } else {
            fp_memcpy(cand_guest, dir_guest, dlen);
            cand_guest[dlen] = '/';
            fp_memcpy(cand_guest + dlen + 1, sub, nlen);
            cand_guest[dlen + 1 + nlen] = '\0';
        }
        if (!is_syn) {
            int r_ok = 0;
            if (g_cfg->rootfs_len == 1 && g_cfg->rootfs[0] == '/') {
                r_ok = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cand_guest,
                               (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0);
            } else if (g_cfg->rootfs_len + fp_strlen(cand_guest) < FP_PATH_MAX) {
                fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s%s", g_cfg->rootfs, cand_guest);
                r_ok = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cand_rootfs,
                               (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0);
            }
            if (r_ok) continue;
        }

        size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
        if (idx++ < emitted) continue;
        if (out_off + reclen > sz) { truncated = 1; break; }
        long er = emit_guest_dirent((char *)buf, out_off, 0x46500000ULL + i,
                                    (int64_t)(FP_SYNTH_BASE + i + 1),
                                    (uint16_t)reclen, 4, sub, nlen);
        if (er < 0) { fp_scratch_release_restore(s, sprev); return er; }
        out_off += reclen;
        cursor++;
    }

    /* --overlay: merge the other tree into the directory listing. */
    if (!truncated && g_cfg->overlay_lower[0] && dir_guest[0] == '/') {
        long oer = overlay_merge_dirents(fd, (char *)buf, sz, dir_guest, dlen,
                                         seen, nseen, &idx, emitted,
                                         &out_off, &cursor, &truncated,
                                         cand_guest, cand_rootfs, &ov_off, s);
        if (oer < 0) { fp_scratch_release_restore(s, sprev); return oer; }
    }

    /* /dev is a whitelist zone unless an explicit -b SRC:/dev was supplied:
     * the rootfs (or the synthetic fallback) owns the directory, and entries
     * that exist only as compat path-resolution overlays are spliced in at
     * EOF.  Names already present in the rootfs are skipped below. */
    if (!truncated && g_cfg->android_compat && dlen == 4 &&
        fp_memcmp(dir_guest, "/dev", 4) == 0 && !dev_has_explicit_bind()) {
        char *hostbuf = s->ov_tmp1;
        for (size_t di = 0; di < FP_DEV_WHITELIST_N && !truncated; di++) {
            const char *name = g_dev_whitelist[di];
            size_t nlen = fp_strlen(name);
            const char *hostp = dev_whitelist_host(name, hostbuf, FP_PATH_MAX);
            if (!hostp) continue;
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)hostp,
                       (long)&st, FP_AT_SYMLINK_NOFOLLOW) != 0)
                continue;
            int dup = 0;
            for (int si = 0; si < nseen; si++)
                if (seen[si].n == nlen && fp_memcmp(seen[si].p, name, nlen) == 0) {
                    dup = 1;
                    break;
                }
            if (dup) continue;
            if (g_cfg->overlay_lower[0]) {
                struct fp_stat rst;
                int present = 0;
                if (g_cfg->rootfs_len + 5 + nlen < FP_PATH_MAX) {
                    fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s/dev/%s",
                                g_cfg->rootfs, name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_rootfs, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                }
                if (!present && !fp_overlay_hidden("/dev", name) &&
                    fp_strlen(g_cfg->overlay_lower) + 5 + nlen < FP_PATH_MAX) {
                    fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s/dev/%s",
                                g_cfg->overlay_lower, name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_rootfs, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                }
                if (present) continue;
            } else if (!is_syn) {
                /* A real rootfs /dev entry is listed by the kernel already;
                 * only absent names are spliced in. */
                struct fp_stat rst;
                int present = 0;
                if (g_cfg->rootfs_len == 1 && g_cfg->rootfs[0] == '/') {
                    fp_snprintf(cand_guest, FP_PATH_MAX, "/dev/%s", name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_guest, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                } else if (g_cfg->rootfs_len + 5 + nlen < FP_PATH_MAX) {
                    fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s/dev/%s",
                                g_cfg->rootfs, name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_rootfs, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                }
                if (present) continue;
                if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)hostp,
                           (long)&st, FP_AT_SYMLINK_NOFOLLOW) != 0)
                    continue;
            }
            seen[nseen].p = name;
            seen[nseen].n = nlen;
            nseen++;
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (idx++ < emitted) continue;
            if (out_off + reclen > sz) { truncated = 1; break; }
            long er = emit_guest_dirent((char *)buf, out_off, 0x46510000ULL + (uint64_t)di,
                                        (int64_t)(FP_SYNTH_BASE + total_items + di + 1),
                                        (uint16_t)reclen,
                                        dirent_type_from_mode((unsigned)st.st_mode),
                                        name, nlen);
            if (er < 0) { fp_scratch_release_restore(s, sprev); return er; }
            out_off += reclen;
            cursor++;
        }
    }

    vdir_store(fd, cursor, kernel_eof, truncated ? 0 : 1, eof_pos, ov_off);
    fp_scratch_release_restore(s, sprev);
    if (out_off == 0 && truncated) return -FP_EINVAL;
    return (long)out_off;
}

static long handle_getdents64(int fd, void *buf, size_t sz) {
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    if (!ss) return -FP_ENOMEM;
    long r = handle_getdents64_buf(fd, buf, sz, ss->ov_guest);
    trap_scratch_put(ss, prev, owned);
    return r;
}

/* Guest-visible owner of a host file: our real id is presented as the
 * configured target id under fake_id0; every other owner passes through. */
static uint32_t guest_owner_uid(uint32_t host_uid) {
    return (g_cfg->fake_id0 && host_uid == g_cfg->real_uid) ? g_cfg->target_uid : host_uid;
}

static uint32_t guest_owner_gid(uint32_t host_gid) {
    return (g_cfg->fake_id0 && host_gid == g_cfg->real_gid) ? g_cfg->target_gid : host_gid;
}

/* A no-follow walk of /proc/self/{root,cwd,exe} breaks before stat and hands
 * back a special marker; the kernel would report a symlink there. */
static int fill_special_link_stat(int special, struct fp_stat *st, char *tmp, size_t tmp_sz) {
    const char *tgt;
    if (special == FP_SPECIAL_PROC_ROOT) {
        tgt = "/";
    } else if (special == FP_SPECIAL_PROC_CWD) {
        fp_cwd_get(tmp, tmp_sz);
        tgt = tmp;
    } else if (special == FP_SPECIAL_PROC_EXE) {
        tgt = g_state.guest_exe[0] ? g_state.guest_exe : "";
    } else {
        return -1;
    }
    fp_memset(st, 0, sizeof(*st));
    st->st_mode = FP_S_IFLNK | 0777;
    st->st_nlink = 1;
    st->st_size = (long)fp_strlen(tgt);
    st->st_blksize = (int)g_page_size;
    st->st_dev = 1;
    st->st_ino = (unsigned long)special;
    st->st_uid = guest_owner_uid(g_cfg->real_uid);
    st->st_gid = guest_owner_gid(g_cfg->real_gid);
    return 0;
}

static void fill_virtual_dir_stat(struct fp_stat *st) {
    fp_memset(st, 0, sizeof(*st));
    st->st_mode = FP_S_IFDIR | 0755;
    st->st_nlink = 2;
    st->st_blksize = (int)g_page_size;
    st->st_uid = guest_owner_uid(g_cfg->real_uid);
    st->st_gid = guest_owner_gid(g_cfg->real_gid);
}

/* --- MAP_SHARED tracking -------------------------------------------------
 * svc-patching writes through the mapping; on a shared file mapping that
 * reaches the page cache and corrupts the file.  Ranges created by a trapped
 * mmap are remembered here; mprotect() adds the /proc/self/maps check because
 * an RW shared mapping never reaches the mmap handler. */
static int android_compat_host_override(const char *guest_path, char *out_host) {
    if (!g_cfg->android_compat) return 0;
    if (fp_proc_escape_subpath(guest_path)) return 0;
    if (g_cfg->linkerconfig_file[0] && fp_strcmp(guest_path, "/linkerconfig/ld.config.txt") == 0) {
        fp_strcpy(out_host, g_cfg->linkerconfig_file);
        return 1;
    }
    if (g_cfg->resolv_file[0] && fp_strcmp(guest_path, "/etc/resolv.conf") == 0) {
        fp_strcpy(out_host, g_cfg->resolv_file);
        return 1;
    }
    int dev_covered = fp_strncmp(guest_path, "/dev/", 5) == 0 &&
                      fp_guest_has_covering_bind(guest_path);
    if (g_cfg->shm_dir[0] && !dev_covered &&
        fp_strncmp(guest_path, "/dev/shm", 8) == 0 &&
        (guest_path[8] == '\0' || guest_path[8] == '/')) {
        fp_snprintf(out_host, FP_PATH_MAX, "%s%s", g_cfg->shm_dir, guest_path + 8);
        return 1;
    }
    if (dev_covered) {
        /* Explicit bind remains authoritative for this /dev subtree. */
    } else if (fp_strcmp(guest_path, "/dev/console") == 0) {
        fp_strcpy(out_host, "/dev/tty");
        return 1;
    } else if (fp_strcmp(guest_path, "/dev/null") == 0 ||
        fp_strcmp(guest_path, "/dev/zero") == 0 ||
        fp_strcmp(guest_path, "/dev/full") == 0 ||
        fp_strcmp(guest_path, "/dev/urandom") == 0 ||
        fp_strcmp(guest_path, "/dev/random") == 0 ||
        fp_strcmp(guest_path, "/dev/tty") == 0 ||
        fp_strcmp(guest_path, "/dev/ptmx") == 0 ||
        fp_strcmp(guest_path, "/dev/pts") == 0 ||
        fp_strncmp(guest_path, "/dev/pts/", 9) == 0) {
        fp_strcpy(out_host, guest_path);
        return 1;
    } else if (fp_strcmp(guest_path, "/dev/stdin") == 0) {
        fp_strcpy(out_host, "/proc/self/fd/0");
        return 1;
    } else if (fp_strcmp(guest_path, "/dev/stdout") == 0) {
        fp_strcpy(out_host, "/proc/self/fd/1");
        return 1;
    } else if (fp_strcmp(guest_path, "/dev/stderr") == 0) {
        fp_strcpy(out_host, "/proc/self/fd/2");
        return 1;
    } else if (fp_strcmp(guest_path, "/dev/fd") == 0 ||
               fp_strncmp(guest_path, "/dev/fd/", 8) == 0) {
        fp_snprintf(out_host, FP_PATH_MAX, "/proc/self/fd%s", guest_path + 7);
        return 1;
    }
    if (fp_strcmp(guest_path, "/proc") == 0 ||
        fp_strcmp(guest_path, "/proc/sys") == 0 ||
        fp_strcmp(guest_path, "/proc/self") == 0 ||
        fp_strcmp(guest_path, "/proc/thread-self") == 0 ||
        fp_strncmp(guest_path, "/proc/self/", 11) == 0 ||
        fp_strncmp(guest_path, "/proc/thread-self/", 18) == 0 ||
        fp_strncmp(guest_path, "/proc/sys/", 10) == 0 ||
        (fp_strncmp(guest_path, "/proc/", 6) == 0 &&
         guest_path[6] >= '0' && guest_path[6] <= '9') ||
        fp_strcmp(guest_path, "/proc/cpuinfo") == 0 ||
        fp_strcmp(guest_path, "/proc/meminfo") == 0 ||
        fp_strcmp(guest_path, "/proc/stat") == 0 ||
        fp_strcmp(guest_path, "/proc/uptime") == 0 ||
        fp_strcmp(guest_path, "/proc/version") == 0 ||
        fp_strcmp(guest_path, "/proc/loadavg") == 0 ||
        fp_strcmp(guest_path, "/proc/mounts") == 0 ||
        fp_strcmp(guest_path, "/proc/filesystems") == 0 ||
        fp_strcmp(guest_path, "/proc/devices") == 0 ||
        fp_strcmp(guest_path, "/proc/net") == 0 ||
        fp_strncmp(guest_path, "/proc/net/", 10) == 0) {
        fp_strcpy(out_host, guest_path);
        return 1;
    }
    return 0;
}

/* Host path to retry with after a recoverable error, or NULL.  Only the compat
 * namespace and the virtual-bind-parent tmp_dir fallback translate; mutating
 * directory ops must never take the tmp_dir path. */
static const char *compat_fallback_host(long err, const char *guest_path, int need_dir, FpScratch *s) {
    if (fp_errno_compat_retry(err)) {
        if (android_compat_host_override(guest_path, s->host2)) return s->host2;
    }
    if (fp_errno_bind_parent_retry(err) && need_dir &&
        fp_is_virtual_bind_parent(guest_path))
        return g_cfg->tmp_dir;
    return NULL;
}

/* Shared tail of every open path: recoverable host errors may be a compat
 * namespace or a virtual bind parent; success needs dirfd_safe bookkeeping and
 * vdir registration.  Kept in one place so openat's fast/slow paths and
 * openat2 cannot drift. */
static long ro_deny(const char *guest);

/* A kernel /proc/self/fd/N magic link bypasses guest path policy.  Reopening
 * an inherited host descriptor must not gain access the original fd lacked:
 * compare requested data access with the descriptor's own F_GETFL mode. */
static int magic_fd_open_denied(const char *host, int fl) {
    if (fp_strncmp(host, "/proc/self/fd/", 14) != 0) return 0;
    const char *p = host + 14;
    long fd = 0;
    int n = 0;
    while (*p >= '0' && *p <= '9' && n < 9) {
        fd = fd * 10 + (*p - '0');
        p++;
        n++;
    }
    if (n == 0 || *p != '\0') return 0;
    if (fl & FP_O_PATH) return 0;
    long fst = fp_sc3(FP_NR_fcntl, fd, FP_F_GETFL, 0);
    if (fst < 0) return 1;            /* fail closed if the fd raced away */
    int orig = (int)fst & FP_O_ACCMODE;
    int want = fl & FP_O_ACCMODE;
    int want_write = want == FP_O_WRONLY || want == FP_O_RDWR ||
                     (fl & (FP_O_TRUNC | FP_O_APPEND)) != 0;
    int have_read = orig == FP_O_RDONLY || orig == FP_O_RDWR;
    int have_write = orig == FP_O_WRONLY || orig == FP_O_RDWR;
    if (want == FP_O_RDONLY) return have_read && (!want_write || have_write) ? 0 : 1;
    if (want == FP_O_WRONLY) return have_write ? 0 : 1;
    if (want == FP_O_RDWR) return orig == FP_O_RDWR ? 0 : 1;
    return 1;
}

static long open_tail(long res, int fl, long mode, int cached_only, FpScratch *s) {
    int is_tmpfile = ((fl & FP_O_TMPFILE) == FP_O_TMPFILE);
    int syn = 0;
    if (res < 0) {
        const char *fb = compat_fallback_host(res, s->guest1,
                                              !is_tmpfile && (fl & FP_O_DIRECTORY) != 0, s);
        if (fb) {
            if (magic_fd_open_denied(fb, fl)) return -FP_EACCES;
            if (cached_only) {
                struct fp_open_how cb = {
                    (uint64_t)(uint32_t)fl, (uint64_t)mode, FP_RESOLVE_CACHED
                };
                res = fp_sc4(FP_NR_openat2, FP_AT_FDCWD, (long)fb,
                             (long)&cb, (long)sizeof(cb));
                if (res == -FP_ENOSYS)
                    res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)fb, fl, mode);
            } else {
                res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)fb, fl, mode);
            }
            syn = (fb == g_cfg->tmp_dir);
        }
    }
    if (res >= 0) {
        if (ro_deny(s->guest1))
            ro_ino_add(res);
        /* An O_TMPFILE fd has no name: dirfd/vdir bookkeeping would be a lie. */
        if (is_tmpfile || fp_in_vfork_child()) return res;
        {
            int want = has_bind_children(s->guest1) || g_cfg->overlay_lower[0] ||
                       (g_cfg->android_compat && fp_strcmp(s->guest1, "/dev") == 0);
            /* Write-mode opens cannot name a directory (kernel -EISDIR);
             * skip the registration fstat for plain files.  Registration
             * itself also refuses non-directories. */
            int may_reg = want && ((fl & FP_O_ACCMODE) == FP_O_RDONLY) &&
                          !(fl & FP_O_CREAT) && !(fl & FP_O_TRUNC);
            int reg = 0;
            if (may_reg)
                reg = vdir_register((int)res, s->guest1, syn);
            else
                vdir_clear((int)res);
            if (res < FP_DIRFD_SAFE_SZ) {
                __atomic_store_n(&g_dirfd_safe[res],
                                 (!syn && dirfd_is_safe_guest(s->guest1)) ? 1 : 0,
                                 __ATOMIC_RELAXED);
                /* A dir-capable open whose registration failed (full
                 * table, oversized guest path) must stay unprobed so the
                 * first getdents64 re-probes and registers instead of
                 * silently losing the merged view. */
                __atomic_store_n(&g_vdir_probed[res], (may_reg && !reg) ? 0 : 1,
                                 __ATOMIC_RELAXED);
            }
        }
    }
    return res;
}

/* openat/openat2 epilogue: resolv.conf override, link2symlink ELOOP retry, then
 * the shared open_tail bookkeeping. */
static long open_epilogue(int fl, long mode, int special, FpScratch *s,
                          const struct fp_open_how *open2) {
    long res;
    int used_override = 0;
    if (magic_fd_open_denied(s->host1, fl)) return -FP_EACCES;
    if (g_cfg->resolv_override && fp_strcmp(s->guest1, "/etc/resolv.conf") == 0 &&
        android_compat_host_override(s->guest1, s->host2)) {
        used_override = 1;
        res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host2, fl, mode);
    } else if (open2) {
        res = fp_sc4(FP_NR_openat2, FP_AT_FDCWD, (long)s->host1,
                     (long)open2, (long)sizeof(*open2));
        if (res == -FP_ENOSYS)
            res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host1, fl, mode);
    } else
        res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host1, fl, mode);
    if (res == -FP_ELOOP && g_cfg->link2symlink && (fl & FP_O_NOFOLLOW) &&
        special == FP_SPECIAL_NONE) {
        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                        (long)s->scratch, FP_PATH_MAX - 1);
        if (n > 0) {
            s->scratch[n] = '\0';
            if (fp_strstr(s->scratch, "/.fp.l2s.") != NULL &&
                fp_guest_to_host(s->scratch, s->host2) == 0) {
                if (open2) {
                    struct fp_open_how retry = *open2;
                    res = fp_sc4(FP_NR_openat2, FP_AT_FDCWD, (long)s->host2,
                                 (long)&retry, (long)sizeof(retry));
                    if (res == -FP_ENOSYS)
                        res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host2,
                                     fl, mode);
                } else {
                    res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host2, fl, mode);
                }
            }
        }
    }
    long out = open_tail(res, fl, mode, open2 && (open2->resolve & FP_RESOLVE_CACHED), s);
    if (out >= 0 && (fl & FP_O_CREAT) && !used_override &&
        special == FP_SPECIAL_NONE && g_cfg->overlay_lower[0])
        (void)fp_overlay_clear_whiteout(s->guest1);
    return out;
}

/* statx availability routing.  The supported floor (4.14) has statx, but an
 * app seccomp filter or an older/permissive host may still deny it; when the
 * probe says so, synthesize the basic fields from newfstatat. */
static uint32_t dev_major(unsigned long dev) {
    return (uint32_t)(((dev >> 8) & 0xfffUL) | ((dev >> 32) & 0xfffff000UL));
}

static uint32_t dev_minor(unsigned long dev) {
    return (uint32_t)((dev & 0xffUL) | ((dev >> 12) & 0xffffff00UL));
}

static void stat_to_statx(const struct fp_stat *st, struct fp_statx *stx) {
    fp_memset(stx, 0, sizeof(*stx));
    stx->stx_mask = 0x7ff;   /* STATX_BASIC_STATS */
    stx->stx_blksize = (uint32_t)st->st_blksize;
    stx->stx_nlink = st->st_nlink;
    stx->stx_uid = st->st_uid;
    stx->stx_gid = st->st_gid;
    stx->stx_mode = (uint16_t)st->st_mode;
    stx->stx_ino = st->st_ino;
    stx->stx_size = (uint64_t)st->st_size;
    stx->stx_blocks = (uint64_t)st->st_blocks;
    stx->stx_atime.tv_sec = st->fp_st_atime;
    stx->stx_atime.tv_nsec = (uint32_t)st->fp_st_atime_nsec;
    stx->stx_mtime.tv_sec = st->fp_st_mtime;
    stx->stx_mtime.tv_nsec = (uint32_t)st->fp_st_mtime_nsec;
    stx->stx_ctime.tv_sec = st->fp_st_ctime;
    stx->stx_ctime.tv_nsec = (uint32_t)st->fp_st_ctime_nsec;
    stx->stx_rdev_major = dev_major(st->st_rdev);
    stx->stx_rdev_minor = dev_minor(st->st_rdev);
    stx->stx_dev_major = dev_major(st->st_dev);
    stx->stx_dev_minor = dev_minor(st->st_dev);
    /* ponytail: no btime/mnt_id/dio alignment; add when a guest needs them. */
}

/* faccessat2 carries AT_EACCESS/AT_SYMLINK_NOFOLLOW/AT_EMPTY_PATH that the
 * legacy faccessat syscall cannot; only downgrade when the probe says the host
 * refuses faccessat2.  Validate flags/mode up front so the fallback rejects
 * the same malformed requests as the kernel. */
static long access_host(int use2, const char *path, long mode, long flags) {
    if (mode & ~7L) return -FP_EINVAL;
    if (flags & ~(FP_AT_EACCESS | FP_AT_SYMLINK_NOFOLLOW | FP_AT_EMPTY_PATH))
        return -FP_EINVAL;
    if (use2) {
        long r = fp_sc4(FP_NR_faccessat2, FP_AT_FDCWD, (long)path, mode, flags);
        if (r != -FP_ENOSYS) return r;
    }
    if (flags & FP_AT_SYMLINK_NOFOLLOW) {
        struct fp_stat st;
        long r = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)path, (long)&st,
                        FP_AT_SYMLINK_NOFOLLOW);
        if (r < 0) return r;
        /* access(2) on a symlink inode itself always sees 0777 on Linux. */
        if (FP_S_ISLNK(st.st_mode)) return 0;
    }
    return fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)path, mode);
}

static long access_fd_fallback(int fd, long mode, int flags) {
    struct fp_stat st;
    long r = fp_sc2(FP_NR_fstat, fd, (long)&st);
    if (r < 0) return r;
    if ((flags & FP_AT_SYMLINK_NOFOLLOW) && FP_S_ISLNK(st.st_mode)) return 0;
    char fdlink[48];
    fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    return fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)fdlink, mode);
}

static long fchmod_fd_fallback(int fd, long mode, int flags) {
    struct fp_stat st;
    long r = fp_sc2(FP_NR_fstat, fd, (long)&st);
    if (r < 0) return r;
    if ((flags & FP_AT_SYMLINK_NOFOLLOW) && FP_S_ISLNK(st.st_mode))
        return -FP_EOPNOTSUPP;
    r = fp_sc2(FP_NR_fchmod, fd, mode);
    if (r != -FP_EBADF) return r;
    /* O_PATH descriptors (and some procfs descriptors) cannot fchmod(2);
     * the proc fd link resolves to the same inode and works for chmod. */
    char fdlink[48];
    fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    return fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)fdlink, mode, 0);
}

/* Validate a guest range against /proc/self/maps, streamed line by line
 * (a dynamic guest can have far more than 32 KiB of maps text, and the
 * stack/BSS VMAs sit near the end).  The gate open/read/close used here
 * are syscalls any workable sandbox must allow for the guest's own I/O,
 * unlike memfd_create/process_vm_* which kill-on-deny profiles (file(1)'s
 * libseccomp sandbox) reject with SECCOMP_RET_KILL_PROCESS: a kernel-copy
 * helper syscall there kills the process before it can fall back.
 * Returns 1 when [ptr, ptr+len) is fully covered by VMAs with the wanted
 * permission (contiguously — a PROT_NONE/unmapped hole in the middle is a
 * failure, not just bad endpoints), 0 when not fully covered, -1 when
 * unavailable (memfd fallback). */
/* Stack-local buffers: this leaf runs on the 128 KiB handler stack, so
 * per-call chunk/line arrays make the function fully reentrant — no
 * global busy flag for a signal-interrupted holder to strand (which
 * forced nested copies onto the memfd path), and no fork reset.  Only
 * the address-range + permission prefix of each maps line (<40 bytes)
 * is parsed, so a 128-byte line buffer suffices regardless of path
 * length. */
int fp_guest_range_ok(const void *ptr, size_t len, int want_write) {
    if (len == 0) return 1;
    uintptr_t p0 = (uintptr_t)ptr;
    uintptr_t p1 = p0 + (uintptr_t)len;
    if (p1 < p0) return 0;
    char chunk[1024];
    char line[128];
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    while (fd == -FP_EINTR)
        fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (fd < 0) return -1;
    char want = want_write ? 'w' : 'r';
    int wi = want_write ? 1 : 0;
    uintptr_t next = p0;   /* coverage frontier: [p0, next) validated */
    int stop = 0;          /* covered, gap, or past-range: terminal */
    size_t llen = 0;
    while (!stop) {
        long n = fp_sc3(FP_NR_read, fd, (long)chunk, (long)sizeof(chunk));
        if (n == -FP_EINTR) continue;
        if (n <= 0) break;
        for (long k = 0; k < n && !stop; k++) {
            char c = chunk[k];
            if (c != '\n') {
                if (llen < sizeof(line)) line[llen++] = c;
                continue;
            }
            size_t i = 0;
            uintptr_t s = 0, e = 0;
            int bad = 0;
            while (i < llen) {
                char ch = line[i++];
                if (ch >= '0' && ch <= '9') s = (s << 4) | (uintptr_t)(ch - '0');
                else if (ch >= 'a' && ch <= 'f') s = (s << 4) | (uintptr_t)(ch - 'a' + 10);
                else if (ch >= 'A' && ch <= 'F') s = (s << 4) | (uintptr_t)(ch - 'A' + 10);
                else if (ch == '-') break;
                else { bad = 1; break; }
            }
            if (!bad) {
                while (i < llen) {
                    char ch = line[i++];
                    if (ch >= '0' && ch <= '9') e = (e << 4) | (uintptr_t)(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') e = (e << 4) | (uintptr_t)(ch - 'a' + 10);
                    else if (ch >= 'A' && ch <= 'F') e = (e << 4) | (uintptr_t)(ch - 'A' + 10);
                    else break;
                }
                while (i < llen && line[i] == ' ') i++;
                if (i + wi < llen && line[i + wi] == want && e > s) {
                    if (s <= next) {
                        if (e > next) next = e < p1 ? e : p1;
                        if (next >= p1) stop = 1;
                    } else {
                        /* s > next: a hole (or past the range).  Maps are
                         * sorted, so no later VMA can extend coverage. */
                        stop = 1;
                    }
                }
            }
            llen = 0;
        }
    }
    (void)fp_sc1(FP_NR_close, fd);
    return next >= p1 ? 1 : 0;
}

/* Copy to guest memory through the kernel: an invalid guest pointer must
 * produce -EFAULT, not a loader SIGSEGV. process_vm_writev on self needs no
 * privilege; if the host denies it, fail closed rather than write blindly. */
static long copy_to_guest(void *dst, const void *src, size_t len) {
    /* An installed guest filter may deny process_vm_writev; validate the
     * range against /proc/self/maps and copy directly (those gate syscalls
     * survive kill-on-deny sandboxes that reject memfd_create), falling
     * back to the memfd kernel-copy path only when maps is unavailable. */
    if (fp_guest_seccomp_active()) {
        int ok = fp_guest_range_ok(dst, len, 1);
        if (ok == 0) return -FP_EFAULT;
        if (ok > 0) { fp_memcpy(dst, src, len); return 0; }
        long r = fp_safe_copy_to_guest(dst, src, len);
        if (r == 0) return 0;
        if (r != -FP_ENOSYS && r != -FP_EPERM && r != -FP_EACCES)
            return r;
        fp_memcpy(dst, src, len);
        return 0;
    }
    struct { void *base; size_t len; } local = { (void *)src, len };
    struct { void *base; size_t len; } remote = { dst, len };
    /* vfork children differ from g_proc_pid; fp_in_vfork_child is
     * syscall-free unless a vfork is actually active. */
    long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
    if (pid == 0) pid = fp_sc0(FP_NR_getpid);
    long r = fp_sc6(FP_NR_process_vm_writev, pid, (long)&local, 1,
                    (long)&remote, 1, 0);
    if (r == (long)len) return 0;
    return r < 0 ? r : -FP_EFAULT;
}

static long copy_from_guest(void *dst, const void *src, size_t len) {
    if (fp_guest_seccomp_active()) {
        int ok = fp_guest_range_ok(src, len, 0);
        if (ok == 0) return -FP_EFAULT;
        if (ok > 0) { fp_memcpy(dst, src, len); return 0; }
        long r = fp_safe_copy_from_guest(dst, src, len);
        if (r == 0) return 0;
        if (r != -FP_ENOSYS && r != -FP_EPERM && r != -FP_EACCES)
            return r;
        fp_memcpy(dst, src, len);
        return 0;
    }
    struct { void *base; size_t len; } local = { (void *)src, len };
    struct { void *base; size_t len; } remote = { dst, len };
    long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
    if (pid == 0) pid = fp_sc0(FP_NR_getpid);
    long r = fp_sc6(FP_NR_process_vm_writev, pid, (long)&local, 1,
                    (long)&remote, 1, 0);
    if (r == (long)len) return 0;
    return r < 0 ? r : -FP_EFAULT;
}

static long host_statx(int dirfd, const char *path, int flags, uint32_t mask,
                       struct fp_statx *stx) {
    if (fp_have(FP_FEAT_STATX)) {
        long r = fp_sc5(FP_NR_statx, dirfd, (long)path, flags, mask, (long)stx);
        if (r != -FP_ENOSYS) return r;
        /* A host seccomp/LSM policy may start denying the syscall after the
         * one-shot probe; fall through to the newfstatat synthesis. */
    }
    if (!stx) return -FP_EFAULT;
    /* Same rejection the kernel applies before looking at the path, including
     * both AT_STATX_SYNC_TYPE bits set (0x6000 is not a valid sync type). */
    if ((flags & ~(FP_AT_SYMLINK_NOFOLLOW | FP_AT_NO_AUTOMOUNT |
                   FP_AT_EMPTY_PATH | FP_AT_STATX_SYNC_TYPE)) ||
        (flags & FP_AT_STATX_SYNC_TYPE) == FP_AT_STATX_SYNC_TYPE ||
        (mask & FP_STATX_RESERVED))
        return -FP_EINVAL;
    struct fp_stat st;
    long r = fp_sc4(FP_NR_newfstatat, dirfd, (long)path, (long)&st,
                    flags & (FP_AT_SYMLINK_NOFOLLOW | FP_AT_EMPTY_PATH));
    if (r < 0) return r;
    struct fp_statx tmp;
    stat_to_statx(&st, &tmp);
    /* Every caller passes a handler-local buffer (the statx handlers
     * publish with their own single copy_to_guest): write directly
     * instead of a second copy_to_guest into a local. */
    fp_memcpy(stx, &tmp, sizeof(tmp));
    return 0;
}

/* --- fake_id0 credentials -----------------------------------------------
 * Android's app seccomp blocks set*id and the host kernel would refuse them
 * anyway; emulate Linux's permission rules on the virtual credentials. */
static int fake_uid_in_set(uint32_t v) {
    return v == g_state.uid || v == g_state.euid || v == g_state.suid;
}

static int fake_gid_in_set(uint32_t v) {
    return v == g_state.gid || v == g_state.egid || v == g_state.sgid;
}

static long fake_setuid(long uid) {
    uint32_t u = (uint32_t)uid;
    if (u == 0xffffffffU) return -FP_EINVAL;
    if (g_state.euid == 0) {
        g_state.uid = g_state.euid = g_state.suid = g_state.fsuid = u;
        return 0;
    }
    /* Unprivileged setuid() may only switch the effective id, and only to
     * the real or saved id. */
    if (u != g_state.uid && u != g_state.suid) return -FP_EPERM;
    g_state.euid = g_state.fsuid = u;
    return 0;
}

static long fake_setgid(long gid) {
    uint32_t g = (uint32_t)gid;
    if (g == 0xffffffffU) return -FP_EINVAL;
    if (g_state.egid == 0) {
        g_state.gid = g_state.egid = g_state.sgid = g_state.fsgid = g;
        return 0;
    }
    if (g != g_state.gid && g != g_state.sgid) return -FP_EPERM;
    g_state.egid = g_state.fsgid = g;
    return 0;
}

static long fake_setreuid(long ruid, long euid) {
    uint32_t ru = (uint32_t)ruid;
    uint32_t eu = (uint32_t)euid;
    uint32_t old_uid = g_state.uid;
    if (g_state.euid != 0 &&
        ((ru != 0xffffffffU && !fake_uid_in_set(ru)) ||
         (eu != 0xffffffffU && !fake_uid_in_set(eu))))
        return -FP_EPERM;
    if (ru != 0xffffffffU) g_state.uid = ru;
    if (eu != 0xffffffffU) g_state.euid = g_state.fsuid = eu;
    if (ru != 0xffffffffU || (eu != 0xffffffffU && eu != old_uid))
        g_state.suid = g_state.euid;
    return 0;
}

static long fake_setregid(long rgid, long egid) {
    uint32_t rg = (uint32_t)rgid;
    uint32_t eg = (uint32_t)egid;
    uint32_t old_gid = g_state.gid;
    if (g_state.egid != 0 &&
        ((rg != 0xffffffffU && !fake_gid_in_set(rg)) ||
         (eg != 0xffffffffU && !fake_gid_in_set(eg))))
        return -FP_EPERM;
    if (rg != 0xffffffffU) g_state.gid = rg;
    if (eg != 0xffffffffU) g_state.egid = g_state.fsgid = eg;
    if (rg != 0xffffffffU || (eg != 0xffffffffU && eg != old_gid))
        g_state.sgid = g_state.egid;
    return 0;
}

static long fake_setresuid(long ruid, long euid, long suid) {
    uint32_t ru = (uint32_t)ruid;
    uint32_t eu = (uint32_t)euid;
    uint32_t su = (uint32_t)suid;
    if (g_state.euid != 0 &&
        ((ru != 0xffffffffU && !fake_uid_in_set(ru)) ||
         (eu != 0xffffffffU && !fake_uid_in_set(eu)) ||
         (su != 0xffffffffU && !fake_uid_in_set(su))))
        return -FP_EPERM;
    if (ru != 0xffffffffU) g_state.uid = ru;
    if (eu != 0xffffffffU) g_state.euid = g_state.fsuid = eu;
    if (su != 0xffffffffU) g_state.suid = su;
    return 0;
}

static long fake_setresgid(long rgid, long egid, long sgid) {
    uint32_t rg = (uint32_t)rgid;
    uint32_t eg = (uint32_t)egid;
    uint32_t sg = (uint32_t)sgid;
    if (g_state.egid != 0 &&
        ((rg != 0xffffffffU && !fake_gid_in_set(rg)) ||
         (eg != 0xffffffffU && !fake_gid_in_set(eg)) ||
         (sg != 0xffffffffU && !fake_gid_in_set(sg))))
        return -FP_EPERM;
    if (rg != 0xffffffffU) g_state.gid = rg;
    if (eg != 0xffffffffU) g_state.egid = g_state.fsgid = eg;
    if (sg != 0xffffffffU) g_state.sgid = sg;
    return 0;
}

static long fake_setfsuid(long uid) {
    uint32_t prev = g_state.fsuid;
    uint32_t u = (uint32_t)uid;
    if (u != 0xffffffffU && u != prev && (g_state.euid == 0 || fake_uid_in_set(u)))
        g_state.fsuid = u;
    return (long)prev;   /* setfsuid reports the previous id, never an error */
}

static long fake_setfsgid(long gid) {
    uint32_t prev = g_state.fsgid;
    uint32_t g = (uint32_t)gid;
    if (g != 0xffffffffU && g != prev && (g_state.egid == 0 || fake_gid_in_set(g)))
        g_state.fsgid = g;
    return (long)prev;
}

static long fake_setgroups(void) {
    return g_state.euid == 0 ? 0 : -FP_EPERM;
}

/* The fd must exist: chown(fd) on a bogus number is EBADF, not a silent 0. */
static long fake_fchown(long fd) {
    struct fp_stat st;
    return fp_sc2(FP_NR_fstat, fd, (long)&st) == 0 ? 0 : -FP_EBADF;
}

/* Documented fail-closed set (KERNELS.md §3, §9.5-9.6): newer introspection and
 * sandboxing calls whose results expose host state or grant capabilities the
 * translator does not mediate.  Scoped to the FP_TIER_ENOSYS rows on purpose:
 * failing arbitrary unknown nrs closed would break ordinary pass-through.
 * nr_policy.c owns the lookup; trap.c only emits the diagnostic, at most once
 * per nr per run and only under --verbose. */
static uint32_t g_enosys_warned[FP_NR_BITMAP_WORDS];

static void enosys_warn(long nr, const char *label) {
    if (!g_cfg || !g_cfg->verbose || !label) return;
    unsigned key = (uint16_t)nr;
    if (key >= FP_NR_BITMAP_WORDS * 32U) return;
    uint32_t mask = 1U << (key & 31U);
    if (__atomic_fetch_or(&g_enosys_warned[key >> 5], mask, __ATOMIC_RELAXED) & mask)
        return;
    char msg[128];
    int n = fp_snprintf(msg, sizeof(msg),
                        "fastproot: warning: %s (%d) is not implemented; "
                        "returning ENOSYS\n",
                        label, (int)nr);
    if (n > 0) fp_sc3(FP_NR_write, 2, (long)msg, (long)n);
}

/* Synthesized /proc/{stat,loadavg,uptime}.  Android SELinux denies these to
 * app uids and the path map keeps them at the host /proc, so every guest tier
 * (static, bionic, glibc/musl) would see EACCES.  Serving a memfd here covers
 * all of them; --fake-proc-stat=off restores the kernel behavior. */
/* True when the guest path resolves to the same host /proc path, i.e. no
 * bind or non-"/" rootfs redirects it.  A bind of /custom-proc over /proc must
 * win over synthesis, as must an exact file bind. */
static int proc_resolves_to_host(const char *upath) {
    const FpBind *best = NULL;
    size_t ulen = fp_strlen(upath);
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        size_t glen = fp_strlen(b->guest);
        if (glen > ulen) continue;
        int root_bind = (glen == 1 && b->guest[0] == '/');
        if (!root_bind && fp_strncmp(b->guest, upath, glen) != 0) continue;
        if (!root_bind && upath[glen] && upath[glen] != '/') continue;
        if (!best || glen > fp_strlen(best->guest)) best = b;
    }
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    char *resolved = ss ? ss->ov_data : NULL;
    const char *host = NULL;
    const char *suffix = upath;
    if (best) {
        size_t glen = fp_strlen(best->guest);
        host = best->host;
        if (!(glen == 1 && best->guest[0] == '/')) suffix = upath + glen;
    } else if (fp_strcmp(g_cfg->rootfs, "/") != 0) {
        host = g_cfg->rootfs;
    } else {
        trap_scratch_put(ss, prev, owned);
        return 1;
    }
    size_t hlen = fp_strlen(host);
    if (hlen && host[hlen - 1] == '/' && suffix[0] == '/') suffix++;
    int out = 0;
    if (resolved) {
        fp_snprintf(resolved, FP_PATH_MAX, "%s%s", host, suffix);
        if (fp_strcmp(resolved, upath) == 0)
            out = 1;
        else if (!best && g_cfg->android_compat)
            /* The compat fallback redirects /proc to the host when the rootfs
             * copy is absent or unreadable, which is the Android case this
             * bridge exists for.  A stat is not enough: a file can exist yet
             * fail to open. */
            out = fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)resolved, 4) < 0;
    }
    trap_scratch_put(ss, prev, owned);
    return out;
}

static int is_proc_leaf(const char *p) {
    return p && (fp_strcmp(p, "stat") == 0 || fp_strcmp(p, "loadavg") == 0 ||
                 fp_strcmp(p, "uptime") == 0 || fp_strcmp(p, "cmdline") == 0 ||
                 fp_strcmp(p, "environ") == 0 || fp_strcmp(p, "auxv") == 0 ||
                 fp_strcmp(p, "mounts") == 0);
}

static long write_full(long fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n) {
        long w = fp_sc3(FP_NR_write, fd, (long)p, n);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static long copy_in(void *dst, const void *src, size_t len) {
    if (fp_guest_seccomp_active()) {
        /* Same order as copy_from_guest: maps validation + direct copy
         * first (survives kill-on-deny filters), memfd kernel-copy only
         * when maps is unavailable. */
        int ok = fp_guest_range_ok(src, len, 0);
        if (ok == 0) return -FP_EFAULT;
        if (ok > 0) { fp_memcpy(dst, src, len); return (long)len; }
        long r = fp_safe_copy_from_guest(dst, src, len);
        if (r == 0) return (long)len;
        if (r != -FP_ENOSYS && r != -FP_EPERM && r != -FP_EACCES)
            return r;
        fp_memcpy(dst, src, len);
        return (long)len;
    }
    struct { void *base; size_t len; } local = { dst, len };
    struct { void *base; size_t len; } remote = { (void *)src, len };
    long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
    if (pid == 0) pid = fp_sc0(FP_NR_getpid);
    return fp_sc6(FP_NR_process_vm_readv, pid, (long)&local, 1,
                  (long)&remote, 1, 0);
}

static long write_lit(long fd, const char *s) {
    return write_full(fd, s, fp_strlen(s));
}

/* Copy one guest string without ever dereferencing a guest pointer directly:
 * the guest may unmap or shrink the original argv/environ pages. */
static long write_guest_string(long fd, const char *guess, char *scratch) {
    size_t total = 0;
    while (total < (1U << 20)) {
        long r = copy_in(scratch, guess, 256);
        if (r <= 0) return -1;
        for (size_t i = 0; i < (size_t)r; i++) {
            if (scratch[i] == '\0') {
                if (write_full(fd, scratch, i + 1) < 0) return -1;
                return 0;
            }
        }
        if (write_full(fd, scratch, (size_t)r) < 0) return -1;
        guess += r;
        total += (size_t)r;
    }
    return -1;
}

static long proc_write_status(long out, FpScratch *s) {
    long hfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/status",
                      FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (hfd < 0) return -1;
    char *inbuf = s->scratch;
    char *line = s->scratch2;
    size_t llen = 0;
    for (;;) {
        long r = fp_sc3(FP_NR_read, hfd, (long)inbuf, FP_PATH_MAX);
        if (r < 0) { fp_sc1(FP_NR_close, hfd); return -1; }
        if (r == 0) break;
        for (long i = 0; i < r; i++) {
            char c = inbuf[i];
            if (c != '\n' && llen + 1 < FP_PATH_MAX - 2) {
                line[llen++] = c;
                continue;
            }
            line[llen] = '\0';
            if (fp_strncmp(line, "Name:", 5) == 0) {
                const char *exe = g_state.guest_exe;
                const char *base = exe;
                for (const char *p = exe; *p; p++)
                    if (*p == '/') base = p + 1;
                if (!*base) base = "fastproot";
                if (write_lit(out, "Name:\t") < 0 ||
                    write_full(out, base, fp_strlen(base)) < 0 ||
                    write_lit(out, "\n") < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            } else if (fp_strncmp(line, "Uid:", 4) == 0 && g_cfg->fake_id0) {
                char nb[160];
                int n = fp_snprintf(nb, sizeof(nb), "Uid:\t%u\t%u\t%u\t%u\n",
                                    g_state.uid, g_state.euid, g_state.suid,
                                    g_state.fsuid);
                if (n <= 0 || write_full(out, nb, (size_t)n) < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            } else if (fp_strncmp(line, "Gid:", 4) == 0 && g_cfg->fake_id0) {
                char nb[160];
                int n = fp_snprintf(nb, sizeof(nb), "Gid:\t%u\t%u\t%u\t%u\n",
                                    g_state.gid, g_state.egid, g_state.sgid,
                                    g_state.fsgid);
                if (n <= 0 || write_full(out, nb, (size_t)n) < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            } else if (llen > 0) {
                if (write_full(out, line, llen) < 0 ||
                    write_lit(out, "\n") < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            }
            llen = 0;
            if (c == '\n') continue;
        }
    }
    if (llen > 0) {
        line[llen] = '\0';
        write_full(out, line, llen);
        write_lit(out, "\n");
    }
    fp_sc1(FP_NR_close, hfd);
    return 0;
}

/* True when a maps line's [start, end) range lies inside the scratch
 * pool reservation: those VMAs are loader-internal and must not leak
 * into the guest's synthesized maps. */
static int maps_line_in_scratch(const char *line) {
    if (!g_scratch_lo) return 0;
    uintptr_t a = 0, b = 0;
    const char *p = line;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
           (*p >= 'A' && *p <= 'F')) {
        char c = *p++;
        a = (a << 4) | (uintptr_t)(c <= '9' ? c - '0'
                                  : (c | 32) - 'a' + 10);
    }
    if (*p != '-') return 0;
    p++;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
           (*p >= 'A' && *p <= 'F')) {
        char c = *p++;
        b = (b << 4) | (uintptr_t)(c <= '9' ? c - '0'
                                  : (c | 32) - 'a' + 10);
    }
    return a >= g_scratch_lo && b <= g_scratch_hi && a < b;
}

static long proc_write_maps(long out, FpScratch *s) {
    long hfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                      FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (hfd < 0) return -1;
    char *inbuf = s->scratch;
    char *line = s->scratch2;
    size_t llen = 0;
    for (;;) {
        long r = fp_sc3(FP_NR_read, hfd, (long)inbuf, FP_PATH_MAX);
        if (r < 0) { fp_sc1(FP_NR_close, hfd); return -1; }
        if (r == 0) break;
        for (long i = 0; i < r; i++) {
            char c = inbuf[i];
            if (c != '\n' && llen + 1 < FP_PATH_MAX - 2) {
                line[llen++] = c;
                continue;
            }
            line[llen] = '\0';
            int slash = -1;
            for (size_t k = 1; k < llen; k++)
                if (line[k] == '/' && line[k - 1] == ' ') {
                    slash = (int)k;
                    break;
                }
            int wrote = maps_line_in_scratch(line) ? 1 : 0;
            if (!wrote && slash > 0) {
                size_t pend = llen;
                int deleted = 0;
                if (pend >= 10 && fp_strcmp(line + pend - 10, " (deleted)") == 0) {
                    deleted = 1;
                    pend -= 10;
                }
                size_t plen = pend - (size_t)slash;
                if (plen > 0 && plen < FP_PATH_MAX) {
                    fp_memcpy(s->host1, line + slash, plen);
                    s->host1[plen] = '\0';
                    if (fp_detranslate_path(s->host1, s->guest1) == 0) {
                        if (write_full(out, line, (size_t)slash) < 0 ||
                            write_full(out, s->guest1, fp_strlen(s->guest1)) < 0 ||
                            (deleted && write_lit(out, " (deleted)") < 0) ||
                            write_lit(out, "\n") < 0) {
                            fp_sc1(FP_NR_close, hfd);
                            return -1;
                        }
                        wrote = 1;
                    }
                }
            }
            if (!wrote) {
                if (llen > 0 && (write_full(out, line, llen) < 0 ||
                                 write_lit(out, "\n") < 0)) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            }
            llen = 0;
            if (c == '\n') continue;
        }
    }
    if (llen > 0) {
        line[llen] = '\0';
        if (!maps_line_in_scratch(line)) {
            write_full(out, line, llen);
            write_lit(out, "\n");
        }
    }
    fp_sc1(FP_NR_close, hfd);
    return 0;
}

/* /proc/<selfpid>/<leaf> and /proc/thread-self/<leaf> must synthesize
 * exactly like /proc/self/<leaf>: guest argv/environ/auxv and filtered
 * maps/status exist only behind the /proc/self spelling (a numeric pid
 * would otherwise resolve to the host's unfiltered real files).  Returns
 * out rewritten to /proc/self/<leaf>, or upath unchanged.  /task/<tid>/
 * leaves stay untouched (host thread entries remain valid). */
static const char *proc_self_spelling(const char *upath, char *out, size_t cap) {
    if (!upath || fp_strncmp(upath, "/proc/", 6) != 0) return upath;
    const char *tok = upath + 6;
    const char *slash = tok;
    while (*slash && *slash != '/') slash++;
    if (*slash != '/') return upath;
    size_t tlen = (size_t)(slash - tok);
    int self = (tlen == 11 && fp_strncmp(tok, "thread-self", 11) == 0);
    if (!self && tlen > 0 && tlen < 20) {
        long v = 0;
        int digits = 1;
        for (size_t i = 0; i < tlen; i++) {
            if (tok[i] < '0' || tok[i] > '9') { digits = 0; break; }
            v = v * 10 + (tok[i] - '0');
            if (v > 4194304L) { digits = 0; break; }
        }
        if (digits) {
            long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
            if (pid == 0) pid = fp_sc0(FP_NR_getpid);
            self = (v == pid);
        }
    }
    if (!self) return upath;
    if (fp_strncmp(slash + 1, "task/", 5) == 0) return upath;
    size_t rest = fp_strlen(slash);
    if (rest + 11 > cap) return upath;
    fp_memcpy(out, "/proc/self", 10);
    fp_memcpy(out + 10, slash, rest + 1);
    return out;
}

static long fake_proc_open(const char *upath, int fl, FpScratch *s) {
    if (!upath || upath[0] != '/') return -1;
    upath = proc_self_spelling(upath, s->ov_tmp1, FP_PATH_MAX);
    int kind = 0;
    if (fp_strcmp(upath, "/proc/self/cmdline") == 0) kind = 4;
    else if (fp_strcmp(upath, "/proc/self/environ") == 0) kind = 5;
    else if (fp_strcmp(upath, "/proc/self/auxv") == 0) kind = 6;
    else if (fp_strcmp(upath, "/proc/self/mounts") == 0 ||
             fp_strcmp(upath, "/proc/mounts") == 0) kind = 7;
    else if (fp_strcmp(upath, "/proc/self/status") == 0) kind = 8;
    else if (fp_strcmp(upath, "/proc/self/maps") == 0) kind = 9;
    int identity = kind >= 4;
    if (!identity) {
        if (!g_cfg->fake_proc_stat) return -1;
        kind = fp_strcmp(upath, "/proc/uptime") == 0 ? 1
             : fp_strcmp(upath, "/proc/loadavg") == 0 ? 2
             : fp_strcmp(upath, "/proc/stat") == 0 ? 3 : 0;
        if (!kind) return -1;
    }
    /* An explicit or exact bind over /proc (or a readable rootfs copy) wins:
     * synthesize only when this path really resolves to the host /proc. */
    if (!proc_resolves_to_host(upath)) return -1;
    if ((fl & 3) != 0 ||
        (fl & (FP_O_CREAT | FP_O_TRUNC | FP_O_TMPFILE | FP_O_PATH | FP_O_DIRECTORY)))
        return -1;
    uintptr_t vec = kind == 4 ? fp_guest_argv_addr
                  : kind == 5 ? fp_guest_envp_addr
                  : kind == 6 ? fp_guest_auxv_addr : 0;
    uint32_t count = kind == 4 ? fp_guest_argc
                   : kind == 5 ? fp_guest_envc
                   : kind == 6 ? fp_guest_auxv_words : 0;
    if (identity && kind >= 4 && kind <= 6 && (!vec || !count)) return -1;
    char *b = s->scratch;
    int n = 0;
    if (!identity) {
        struct fp_timespec mono = {0, 0}, real = {0, 0};
        fp_sc3(FP_NR_clock_gettime, 1, (long)&mono, 0);
        if (kind == 1) {
            n = fp_snprintf(b, FP_PATH_MAX, "%ld.00 0.00\n", mono.tv_sec);
        } else if (kind == 2) {
            long pid = fp_sc0(FP_NR_getpid);
            n = fp_snprintf(b, FP_PATH_MAX, "0.00 0.00 0.00 1/%ld %ld\n", pid, pid);
        } else {
            fp_sc3(FP_NR_clock_gettime, 0, (long)&real, 0);
            long btime = real.tv_sec - mono.tv_sec;
            n = fp_snprintf(b, FP_PATH_MAX,
                            "cpu  0 0 0 0 0 0 0 0 0 0\n"
                            "cpu0 0 0 0 0 0 0 0 0 0 0\n"
                            "intr 0\nctxt 0\nbtime %ld\n"
                            "processes 0\nprocs_running 1\nprocs_blocked 0\n", btime);
        }
        if (n <= 0) return -1;
    }
    /* Android SELinux denies opening /proc/self/fd, so a memfd cannot be
     * reopened read-only.  Use a named scratch file in tmp_dir instead: it
     * gives an exact O_RDONLY descriptor, honours O_CLOEXEC, and is unlinked
     * immediately after the reopen (the fd keeps it alive). */
    int cloexec = (fl & FP_O_CLOEXEC) ? FP_O_CLOEXEC : 0;
    char *tmp = s->ov_tmp1;  /* norm path is dead once kind is chosen */
    long pid = fp_sc0(FP_NR_getpid);
    struct fp_timespec m = {0, 0};
    fp_sc3(FP_NR_clock_gettime, 1, (long)&m, 0);
    static volatile uint32_t g_proc_tmp_seq;
    uint32_t seq = __atomic_add_fetch(&g_proc_tmp_seq, 1U, __ATOMIC_RELAXED);
    const char *rt = g_cfg->rt_dir[0] ? g_cfg->rt_dir : g_cfg->tmp_dir;
    fp_snprintf(tmp, FP_PATH_MAX, "%s/.fp-proc-%ld-%ld-%ld-%u",
                rt, pid, m.tv_sec, m.tv_nsec, seq);
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC | FP_O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    long wrote = -1;
    if (identity) {
        wrote = 0;
        if (kind == 8) {
            if (proc_write_status(fd, s) < 0) wrote = -1;
        } else if (kind == 9) {
            if (proc_write_maps(fd, s) < 0) wrote = -1;
        } else if (kind == 6) {
            size_t bytes = (size_t)count * 8;
            if (bytes > FP_PATH_MAX) { wrote = -1; }
            else {
                long r = copy_in(s->scratch2, (const void *)vec, bytes);
                if (r != (long)bytes) wrote = -1;
                else wrote = write_full(fd, s->scratch2, bytes);
            }
        } else if (kind == 7) {
            if (write_full(fd, g_cfg->rootfs, fp_strlen(g_cfg->rootfs)) < 0 ||
                write_lit(fd, " / ext4 rw 0 0\n") < 0)
                wrote = -1;
            for (uint32_t i = 0; wrote == 0 && i < g_cfg->nbinds; i++) {
                const FpBind *bd = &g_cfg->binds[i];
                if (write_full(fd, bd->host, fp_strlen(bd->host)) < 0 ||
                    write_lit(fd, " ") < 0 ||
                    write_full(fd, bd->guest, fp_strlen(bd->guest)) < 0 ||
                    write_lit(fd, bd->ro ? " none ro,bind 0 0\n"
                                         : " none rw,bind 0 0\n") < 0)
                    wrote = -1;
            }
        } else {
            uint32_t lim = count > 4096 ? 4096 : count;
            for (uint32_t i = 0; i < lim; i++) {
                uintptr_t ap = 0;
                if (copy_in(&ap, (const char *)vec + (size_t)i * 8, 8) != 8) {
                    wrote = -1; break;
                }
                if (!ap) break;
                if (write_guest_string(fd, (const char *)ap, s->scratch2) < 0) {
                    wrote = -1; break;
                }
            }
        }
    } else {
        wrote = write_full(fd, b, (size_t)n);
    }
    /* aarch64 fchmod(2): apply to the open descriptor, so no path is
     * re-resolved in a shared tmp_dir (and no registry row is needed for a
     * loader-internal call). */
    fp_sc3(52, fd, 0600, 0);
    fp_sc1(FP_NR_close, fd);
    if (wrote < 0) { fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0); return -1; }
    long ro = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp, FP_O_RDONLY | cloexec, 0);
    fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
    return ro;
}

/* Metadata for the same three paths: stat/statx/access must not expose the
 * host EACCES when open is synthesized.  Read-only regular file, 0444. */
static int fake_proc_meta_norm(const char *upath) {
    if (!upath) return 0;
    if (fp_strcmp(upath, "/proc/self/cmdline") == 0 ||
        fp_strcmp(upath, "/proc/self/environ") == 0 ||
        fp_strcmp(upath, "/proc/self/auxv") == 0 ||
        fp_strcmp(upath, "/proc/self/mounts") == 0 ||
        fp_strcmp(upath, "/proc/self/status") == 0 ||
        fp_strcmp(upath, "/proc/self/maps") == 0 ||
        fp_strcmp(upath, "/proc/mounts") == 0)
        return proc_resolves_to_host(upath);
    if (!g_cfg->fake_proc_stat) return 0;
    if (fp_strcmp(upath, "/proc/uptime") != 0 &&
        fp_strcmp(upath, "/proc/loadavg") != 0 &&
        fp_strcmp(upath, "/proc/stat") != 0) return 0;
    return upath[0] == '/' ? proc_resolves_to_host(upath) : 1;
}

static int fake_proc_meta(const char *upath) {
    if (!upath) return 0;
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    const char *npath = ss ? proc_self_spelling(upath, ss->ov_tmp2, FP_PATH_MAX)
                           : upath;
    int r = fake_proc_meta_norm(npath);
    trap_scratch_put(ss, prev, owned);
    return r;
}

static void fake_proc_fill_stat(const char *upath, struct fp_stat *st) {
    fp_memset(st, 0, sizeof(*st));
    st->st_mode = 0100444; /* S_IFREG | 0444 */
    st->st_nlink = 1;
    st->st_size = fp_strcmp(upath, "/proc/stat") == 0 ? 180 : 64;
    st->st_blksize = (int)g_page_size;
    st->st_blocks = 1;
}
static void fake_proc_fill_statx(const char *upath, struct fp_statx *sx) {
    struct fp_stat st;
    fp_memset(sx, 0, sizeof(*sx));
    fake_proc_fill_stat(upath, &st);
    sx->stx_mask = 0x7ffU;
    sx->stx_blksize = (uint32_t)g_page_size;
    sx->stx_nlink = 1;
    sx->stx_mode = 0100444;
    sx->stx_size = (uint64_t)st.st_size;
    sx->stx_blocks = 1;
    sx->stx_mtime.tv_sec = 0;
    sx->stx_ctime.tv_sec = 0;
}

struct fp_termios {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[19];
};

struct fp_termios2 {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[19];
    uint32_t c_ispeed, c_ospeed;
};

/* Android SELinux refuses termios2 on an app pty (glibc 2.42 builds isatty on
 * TCGETS2). Fall back to the termios requests the policy allows; the shared
 * 36-byte header carries every flag a caller checks. */
static long ioctl_termios2(long fd, unsigned long req, void *arg) {
    req = (uint32_t)req;
    long r = fp_sc3(FP_NR_ioctl, fd, (long)req, (long)arg);
    if (r != -FP_EACCES || !arg)
        return r;
    if (req == FP_TCGETS2) {
        struct fp_termios t;
        long g = fp_sc3(FP_NR_ioctl, fd, (long)FP_TCGETS, (long)&t);
        if (g < 0)
            return g;
        struct fp_termios2 t2;
        fp_memset(&t2, 0, sizeof(t2));
        fp_memcpy(&t2, &t, sizeof(t));
        t2.c_ispeed = t2.c_ospeed = 15; /* B38400 */
        return copy_to_guest(arg, &t2, sizeof(t2));
    }
    unsigned long creq = (req == FP_TCSETS2)  ? FP_TCSETS
                         : (req == FP_TCSETSW2) ? FP_TCSETSW
                                                : FP_TCSETSF;
    struct fp_termios t;
    long c = copy_from_guest(&t, arg, sizeof(t));
    if (c < 0)
        return c;
    return fp_sc3(FP_NR_ioctl, fd, (long)creq, (long)&t);
}

static long ro_deny(const char *guest) {
    return fp_guest_is_ro_bind(guest) ? -FP_EROFS : 0;
}

/* Resolve a dirfd to its guest spelling for openat2 RESOLVE_BENEATH/IN_ROOT. */
static int guest_dirfd_guest(int dfd, char *out, size_t outsz, FpScratch *s) {
    if (dfd == FP_AT_FDCWD) {
        fp_cwd_get(out, outsz);
        return 0;
    }
    if (dfd >= 0 && fp_vdir_guest(dfd, out, outsz))
        return 0;
    char link[48];
    fp_snprintf(link, sizeof(link), "/proc/self/fd/%d", dfd);
    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)link,
                    (long)s->host2, FP_PATH_MAX - 1);
    if (n <= 0) return n < 0 ? (int)n : -FP_ENOENT;
    s->host2[n] = '\0';
    if (fp_detranslate_path(s->host2, out) == 0)
        return 0;
    const char *cg = fp_compat_guest_for_host(s->host2, s->guest2, FP_PATH_MAX);
    if (cg) {
        fp_strcpy(out, cg);
        return 0;
    }
    return -FP_ENOENT;
}

static int guest_path_within(const char *base, const char *path) {
    size_t bl = fp_strlen(base);
    if (bl == 1 && base[0] == '/')
        return path[0] == '/';
    if (fp_strncmp(base, path, bl) != 0)
        return 0;
    return path[bl] == '\0' || path[bl] == '/';
}

/* Compose base+"/"+path without resolving ".." lexically: a ".." after a
 * symlink component must climb from the symlink TARGET's directory, not
 * from the component's lexical parent.  The path walker that consumes this
 * string pops ".." against its resolved stack and enforces BENEATH
 * (EXDEV above base) / IN_ROOT (clamp at base) there.  BENEATH still
 * rejects absolute names here. */
static int open2_compose(const char *base, const char *path, int in_root,
                         char *out, size_t outsz) {
    if (!path || !path[0]) return -FP_ENOENT;
    if (!in_root && path[0] == '/') return -FP_EXDEV;
    size_t bl = fp_strlen(base);
    if (bl == 0 || bl >= outsz) return -FP_ENAMETOOLONG;
    fp_memcpy(out, base, bl);
    out[bl] = '\0';
    size_t len = bl;
    const char *p = path;
    if (in_root && *p == '/') p++;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *slash = fp_strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : fp_strlen(p);
        const char *next = slash ? slash + 1 : p + clen;
        if (clen == 1 && p[0] == '.') {
            p = next;
            continue;
        }
        if (len + 1 + clen >= outsz) return -FP_ENAMETOOLONG;
        if (len == 0 || out[len - 1] != '/') out[len++] = '/';
        fp_memcpy(out + len, p, clen);
        len += clen;
        out[len] = '\0';
        p = next;
    }
    /* Preserve a trailing slash: the walker derives ENOTDIR for a regular
     * final component from it ("regfile/" must not open). */
    {
        size_t plen = fp_strlen(path);
        if (plen > 0 && path[plen - 1] == '/' && len > bl &&
            out[len - 1] != '/') {
            if (len + 2 >= outsz) return -FP_ENAMETOOLONG;
            out[len++] = '/';
            out[len] = '\0';
        }
    }
    if (len == 0) {
        if (outsz < 2) return -FP_ENAMETOOLONG;
        out[0] = '/';
        out[1] = '\0';
    }
    return 0;
}

static long ro_deny_open(const char *guest, int flags) {
    if ((flags & (FP_O_WRONLY | FP_O_RDWR | FP_O_CREAT | FP_O_TRUNC)) == 0)
        return 0;
    return ro_deny(guest);
}

/* Descriptor-scoped metadata calls carry no path; resolve the fd back to its
 * guest name so fchmod/fchownat/utimensat cannot edit a read-only bind. */
#define FP_RO_INO_MAX 1024
/* Renaming or unlinking an fd does not change its inode, so identity is kept
 * by (dev, ino) rather than by fd number or current pathname. */
static struct { unsigned long dev, ino; } g_ro_ino[FP_RO_INO_MAX];
static uint32_t g_ro_ino_n;
static volatile uint64_t g_ro_lock;

/* Cross-process read-only inode registry.  A descriptor can cross process
 * boundaries (SCM_RIGHTS) or change its pathname after a read-only open; the
 * per-process table alone cannot see that identity.  A small append-only file
 * in tmp_dir keyed by the rootfs + bind configuration is shared by every
 * process of the same runtime instance.  Each record is {dev, ino}; the
 * all-ones record is an overflow sentinel that denies metadata writes
 * fail-closed. */
#define FP_RO_GLOBAL_REC 16UL
#define FP_RO_GLOBAL_MAX 65536UL
static char g_ro_file[FP_PATH_MAX + 80];
static int g_ro_file_on;

void fp_ro_registry_init(void) {
    g_ro_file[0] = '\0';
    g_ro_file_on = 0;
    if (!g_cfg || !g_cfg->tmp_dir[0] || !g_cfg->rootfs[0])
        return;
    uint64_t h = 1469598103934665603ULL;
#define FP_RO_MIX_BYTE(c) do { h ^= (uint8_t)(c); h *= 1099511628211ULL; } while (0)
    for (const char *q = g_cfg->rootfs; *q; q++) FP_RO_MIX_BYTE(*q);
    FP_RO_MIX_BYTE(0);
    uint32_t nb = g_cfg->nbinds;
    int any_ro = 0;
    for (uint32_t i = 0; i < nb && i < FP_MAX_BINDS; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (b->ro) any_ro = 1;
        for (const char *q = b->host; *q; q++) FP_RO_MIX_BYTE(*q);
        FP_RO_MIX_BYTE(1);
        for (const char *q = b->guest; *q; q++) FP_RO_MIX_BYTE(*q);
        FP_RO_MIX_BYTE(b->ro ? 2 : 3);
    }
#undef FP_RO_MIX_BYTE
    const char *ro_rt = g_cfg->rt_dir[0] ? g_cfg->rt_dir : g_cfg->tmp_dir;
    fp_snprintf(g_ro_file, sizeof(g_ro_file), "%s/.fp-ro-%016lx",
                ro_rt, (unsigned long)h);
    /* Without any RO bind no inode can ever enter the registry, so the
     * per-mutation file scan in fd_guest_ro is pure overhead: keep the
     * registry completely off in that configuration. */
    g_ro_file_on = any_ro;
}

static int ro_global_has_stat(uint64_t dev, uint64_t ino) {
    if (!g_ro_file_on) return 0;
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_ro_file,
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (fd < 0) return 0;
    int found = 0;
    /* Buffered scan in 512-byte blocks (records are appended with single
     * 16-byte writes, so whole records fill each block except at EOF). */
    char buf[512];
    uint64_t off = 0;
    for (;;) {
        long n = fp_sc4(FP_NR_pread64, fd, (long)buf, (long)sizeof(buf), (long)off);
        if (n <= 0) break;
        off += (uint64_t)n;
        size_t recs = (size_t)n / FP_RO_GLOBAL_REC;
        for (size_t i = 0; i < recs && !found; i++) {
            uint64_t rec[2];
            fp_memcpy(rec, buf + i * FP_RO_GLOBAL_REC, sizeof(rec));
            if ((rec[0] == ~(uint64_t)0 && rec[1] == ~(uint64_t)0) ||
                (rec[0] == dev && rec[1] == ino))
                found = 1;
        }
        if (found || n < (long)sizeof(buf)) break;
    }
    fp_sc1(FP_NR_close, fd);
    return found;
}

static void ro_global_write_rec(uint64_t dev, uint64_t ino) {
    if (!g_ro_file_on) return;
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_ro_file,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_APPEND | FP_O_CLOEXEC, 0600);
    if (fd < 0) return;
    uint64_t rec[2] = { dev, ino };
    fp_sc3(FP_NR_write, fd, (long)rec, (long)sizeof(rec));
    fp_sc1(FP_NR_close, fd);
}

static void ro_global_add_stat(uint64_t dev, uint64_t ino) {
    if (!g_ro_file_on) return;
    if (ro_global_has_stat(dev, ino)) return;
    /* Bound growth; once full, publish the all-ones sentinel and fail closed. */
    struct fp_stat st;
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_ro_file,
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    uint64_t sz = 0;
    if (fd >= 0) {
        if (fp_sc2(FP_NR_fstat, fd, (long)&st) == 0)
            fp_memcpy(&sz, (const char *)&st + 48, sizeof(sz));
        fp_sc1(FP_NR_close, fd);
    }
    if (sz >= FP_RO_GLOBAL_MAX * FP_RO_GLOBAL_REC)
        ro_global_write_rec(~(uint64_t)0, ~(uint64_t)0);
    else
        ro_global_write_rec(dev, ino);
}

static int ro_ino_has(long fd) {
    struct fp_stat st;
    if (fp_sc2(FP_NR_fstat, fd, (long)&st) != 0)
        return 0;
    if (!tid_lock_acquire(&g_ro_lock, fp_thread_token()))
        return 1; /* fail closed on self re-entry/contention */
    int found = 0;
    for (uint32_t i = 0; i < g_ro_ino_n && i < FP_RO_INO_MAX; i++)
        if (g_ro_ino[i].dev == st.st_dev && g_ro_ino[i].ino == st.st_ino) {
            found = 1;
            break;
        }
    tid_lock_release(&g_ro_lock);
    return found;
}

static void ro_ino_add(long fd) {
    struct fp_stat st;
    if (fp_sc2(FP_NR_fstat, fd, (long)&st) != 0)
        return;
    int added = 0;
    if (!tid_lock_acquire(&g_ro_lock, fp_thread_token())) {
        ro_global_add_stat(st.st_dev, st.st_ino);
        return;
    }
    for (uint32_t i = 0; i < g_ro_ino_n && i < FP_RO_INO_MAX; i++)
        if (g_ro_ino[i].dev == st.st_dev && g_ro_ino[i].ino == st.st_ino) {
            /* repeated opens of one inode must not evict others */
            tid_lock_release(&g_ro_lock);
            return;
        }
    if (g_ro_ino_n < FP_RO_INO_MAX) {
        g_ro_ino[g_ro_ino_n].dev = st.st_dev;
        g_ro_ino[g_ro_ino_n].ino = st.st_ino;
        g_ro_ino_n++;
        added = 1;
    } else {
        added = 1;
    }
    tid_lock_release(&g_ro_lock);
    if (added)
        ro_global_add_stat(st.st_dev, st.st_ino);
}

/* fd-based mutations must never touch overlay_lower through a plain
 * O_RDONLY descriptor: resolve the fd, and when it names a lower object
 * copy it up (mode 1) and hand the caller the upper host path in
 * s->host1.  Returns 1 on a copy-up hit, 0 when the fd is not a lower
 * object (caller proceeds on the fd itself), <0 errno (fail closed:
 * do not fall through to the raw fd).  Callers run fd_guest_ro first
 * with the same scratch, so a NULL scratch needs no extra guard here. */
static int fd_overlay_upper_path(long fd, FpScratch *s) {
    if (!g_cfg->overlay_lower[0] || fd < 0 || !s) return 0;
    char link[64];
    fp_snprintf(link, sizeof(link), "/proc/self/fd/%ld", fd);
    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)link,
                    (long)s->host1, FP_PATH_MAX - 1);
    if (n <= 0 || n >= FP_PATH_MAX) return 0;
    s->host1[n] = '\0';
    /* "path (deleted)": mutating an unlinked inode cannot hurt the
     * lower tree, and linkat may legitimately resurrect it. */
    if (n > 10 && fp_strcmp(s->host1 + n - 10, " (deleted)") == 0) return 0;
    size_t llen = fp_strlen(g_cfg->overlay_lower);
    if (fp_strncmp(s->host1, g_cfg->overlay_lower, llen) != 0) return 0;
    if (s->host1[llen] != '\0' && s->host1[llen] != '/') return 0;
    if (s->host1[llen] == '\0') {
        /* The lower root itself: mutations apply to the upper root. */
        fp_strcpy(s->host1, g_cfg->rootfs);
        return 1;
    }
    fp_memcpy(s->guest1, s->host1 + llen, (size_t)n - llen + 1);
    int saved = fp_overlay_mode();
    fp_overlay_set_write(1);
    int rc = fp_overlay_map_guest(s->guest1, s->host1, s);
    fp_overlay_set_write(saved);
    if (rc < 0) return rc;
    return rc == 1 ? 1 : 0;
}

static int fd_guest_ro(long fd, FpScratch *s) {
    if (fd < 0)
        return 0;
    if (!s)
        return 1; /* fail closed: never mutate when scratch is exhausted */
    if (ro_ino_has(fd))
        return 1;
    if (g_ro_file_on) {
        struct fp_stat st;
        if (fp_sc2(FP_NR_fstat, fd, (long)&st) == 0 &&
            ro_global_has_stat(st.st_dev, st.st_ino))
            return 1;
    }
    char link[64];
    fp_snprintf(link, sizeof(link), "/proc/self/fd/%ld", fd);
    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)link,
                    (long)s->host1, FP_PATH_MAX - 1);
    if (n <= 0 || n >= FP_PATH_MAX)
        return 0;
    s->host1[n] = '\0';
    if (fp_host_is_ro_prefix(s->host1))
        return 1;
    if (fp_detranslate_path(s->host1, s->guest1) < 0)
        return 0;
    return fp_guest_is_ro_bind(s->guest1);
}

static long guest_rt_sigprocmask(int how, long setp, long oldp, uint64_t *newmask);

static long sock_sendmsg_one(long fd, long umsg_ptr, long flags, FpScratch *s) {
    const struct fp_msghdr *umsg = (const struct fp_msghdr *)umsg_ptr;
    if (umsg && umsg->msg_name) {
        const struct fp_sockaddr_un *ua = (const struct fp_sockaddr_un *)umsg->msg_name;
        struct fp_sockaddr_un kaddr;
        uint32_t klen = 0;
        int pin_fd = -1;
        long tr = prepare_unix_sock_addr_any(ua, (long)umsg->msg_namelen,
                                             &kaddr, &klen, &pin_fd, s);
        if (tr < 0) return tr;
        if (tr > 0) {
            struct fp_msghdr kmsg = *umsg;
            kmsg.msg_name = &kaddr;
            kmsg.msg_namelen = klen;
            long ab = abstract_autobind(fd);
            if (ab < 0) {
                if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
                return ab;
            }
            long r = fp_sc3(FP_NR_sendmsg, fd, (long)&kmsg, flags);
            if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
            return r;
        }
    }
    return fp_sc3(FP_NR_sendmsg, fd, umsg_ptr, flags);
}

static long sock_recvmsg_one(long fd, long umsg_ptr, long flags, FpScratch *s,
                             int umsg_local) {
    struct fp_msghdr *umsg = (struct fp_msghdr *)umsg_ptr;
    if (!umsg)
        return fp_sc3(FP_NR_recvmsg, fd, umsg_ptr, flags);
    uint32_t orig_ncap = umsg->msg_name ? umsg->msg_namelen : 0;
    int local_name = (umsg->msg_name != NULL && orig_ncap > 0);
    struct fp_msghdr kmsg = *umsg;
    struct fp_sockaddr_storage kaddr;
    if (local_name) {
        fp_memset(&kaddr, 0, sizeof(kaddr));
        kmsg.msg_name = &kaddr;
        kmsg.msg_namelen = (uint32_t)sizeof(kaddr);
    }
    long r = fp_sc3(FP_NR_recvmsg, fd, local_name ? (long)&kmsg : umsg_ptr, flags);
    if (r >= 0) {
        if (local_name) {
            struct fp_msghdr cm = *umsg;
            cm.msg_controllen = kmsg.msg_controllen;
            sock_rights_forget(&cm, s);
            uint32_t new_namelen = kmsg.msg_namelen;
            if (kmsg.msg_namelen > 0) {
                if (kaddr.ss_family == FP_AF_UNIX) {
                    unix_sock_addr_to_guest((struct fp_sockaddr_un *)&kaddr,
                                            &new_namelen, s);
                    uint32_t cpy = fp_sockaddr_copy_len(new_namelen, orig_ncap);
                    if (cpy > 0) {
                        long cw = copy_to_guest(umsg->msg_name, &kaddr, cpy);
                        if (cw < 0) return cw;
                    }
                } else {
                    uint32_t cpy = kmsg.msg_namelen < orig_ncap
                                       ? kmsg.msg_namelen : orig_ncap;
                    if (cpy > 0) {
                        long cw = copy_to_guest(umsg->msg_name, &kaddr, cpy);
                        if (cw < 0) return cw;
                    }
                }
            }
            if (umsg_local) {
                /* umsg is a handler-local struct (recvmmsg): write fields
                 * directly instead of three copy_to_guest round trips. */
                umsg->msg_namelen = new_namelen;
                umsg->msg_controllen = kmsg.msg_controllen;
                umsg->msg_flags = kmsg.msg_flags;
            } else if (copy_to_guest(&umsg->msg_namelen, &new_namelen,
                              sizeof(new_namelen)) < 0 ||
                copy_to_guest(&umsg->msg_controllen, &kmsg.msg_controllen,
                              sizeof(kmsg.msg_controllen)) < 0 ||
                copy_to_guest(&umsg->msg_flags, &kmsg.msg_flags,
                              sizeof(kmsg.msg_flags)) < 0)
                return -FP_EFAULT;
        } else {
            sock_rights_forget(umsg, s);
        }
    }
    return r;
}

static long dispatch_syscall_inner(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                            struct fp_ucontext *uc) {
    const char *enosys_label = NULL;
    if (fp_nr_fail_closed(nr, &enosys_label)) {
        enosys_warn(nr, enosys_label);
        return -FP_ENOSYS;
    }
    switch (nr) {
    case FP_NR_open_tree:
        /* open_tree(..., 0) mints an O_PATH fd to a host namespace entry that
         * no later syscall would translate; refuse it like the other
         * unsupported new mount API calls. */
        return -FP_ENOSYS;
    /* Fail-closed even on a permissive host: these expose mount topology or
     * allocate memory the guest cannot see through the path engine. */
    /* rseq/robust-list registration carries only userspace pointers in
     * this same process: once the host probe says the kernel answers,
     * forwarding natively is exact (the guest libc registers its own
     * areas).  Without the feature they stay fail-closed ENOSYS. */
    case FP_NR_rseq:
        return fp_have(FP_FEAT_RSEQ) ? fp_sc4(nr, a0, a1, a2, a3) : -FP_ENOSYS;
    case FP_NR_futex_waitv:
        return -FP_ENOSYS;
    case FP_NR_set_robust_list:
        if (!fp_have(FP_FEAT_ROBUST_LIST)) return -FP_ENOSYS;
        return fp_sc2(nr, a0, a1);
    case FP_NR_get_robust_list:
        if (!fp_have(FP_FEAT_ROBUST_LIST)) return -FP_ENOSYS;
        return fp_sc3(nr, a0, a1, a2);
    case FP_NR_clone3:
    /* Namespace/mount, handle and uring mediation is not implemented: fail
     * closed instead of forwarding them to the host.  fanotify_mark is also
     * fail-closed, but through the ENOSYS tier above. */
    case FP_NR_io_uring_setup:
    case FP_NR_io_uring_enter:
    case FP_NR_io_uring_register:
    case FP_NR_name_to_handle_at:
    case FP_NR_open_by_handle_at:
    case FP_NR_mount:
    case FP_NR_umount2:
    case FP_NR_pivot_root:
    case FP_NR_move_mount:
    case FP_NR_fsopen:
    case FP_NR_fsconfig:
    case FP_NR_fsmount:
    case FP_NR_fspick:
    case FP_NR_mount_setattr:
    case FP_NR_unshare:
    case FP_NR_setns:
        return -FP_ENOSYS;

    case FP_NR_close: {
        long r = fp_sc1(FP_NR_close, a0);
        if (r == 0 && a0 >= 0 && a0 < 0x7fffffffL)
            guest_fd_forget((int)a0);
        return r;
    }

    case FP_NR_close_range: {
        uint32_t c_first = (uint32_t)a0;
        uint32_t c_last = (uint32_t)a1;
        int in_vfork = fp_in_vfork_child();
        if (!in_vfork) {
            if (c_last >= FP_FD_CACHE_MIN)
                fp_dircache_drop_all_fds();
            if (c_first <= c_last) {
                for (int i = 0; i < FP_DIRFD_SAFE_SZ; i++) {
                    if ((uint32_t)i >= c_first && (uint32_t)i <= c_last)
                        __atomic_store_n(&g_dirfd_safe[i], 0, __ATOMIC_RELAXED);
                }
                for (int i = 0; i < FP_MAX_VDIRS; i++) {
                    int vfd = __atomic_load_n(&g_vdirs[i].fd, __ATOMIC_RELAXED);
                    if (vfd >= 0 && (uint32_t)vfd >= c_first && (uint32_t)vfd <= c_last)
                        vdir_clear(vfd);
                }
            }
        }
        long r = fp_sc3(FP_NR_close_range, a0, a1, a2);
        if (r == -FP_ENOSYS && (a2 == 0 || a2 == 4)) {
            uint32_t first = (uint32_t)a0;
            uint32_t last = (uint32_t)a1;
            if (first > last) return -FP_EINVAL;
            long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/fd",
                              FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
            if (dfd < 0) return -FP_ENOSYS;
            char dbuf[512];
            long err = 0;
            for (;;) {
                long n = fp_sc3(FP_NR_getdents64, dfd, (long)dbuf, sizeof(dbuf));
                if (n == -FP_EINTR) continue;
                if (n < 0) { err = n; break; }
                if (n == 0) break;
                long pos = 0;
                while (pos < n) {
                    struct fp_linux_dirent64 *de = (struct fp_linux_dirent64 *)(dbuf + pos);
                    if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                        pos + (long)de->d_reclen > n) {
                        err = -FP_EIO;
                        break;
                    }
                    if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
                        uint64_t fdnum = 0;
                        const char *p = de->d_name;
                        while (*p >= '0' && *p <= '9') {
                            fdnum = fdnum * 10ULL + (uint64_t)(*p - '0');
                            p++;
                        }
                        if (*p == '\0' && fdnum != (uint64_t)dfd &&
                            fdnum >= (uint64_t)first && fdnum <= (uint64_t)last) {
                            if (a2 == 4)
                                fp_sc3(FP_NR_fcntl, (long)fdnum, FP_F_SETFD, FP_FD_CLOEXEC);
                            else
                                fp_sc1(FP_NR_close, (long)fdnum);
                        }
                    }
                    pos += de->d_reclen;
                }
                if (err) break;
            }
            fp_sc1(FP_NR_close, dfd);
            return err;
        }
        return r;
    }

    case FP_NR_dup:
    case FP_NR_dup3: {
        long r = (nr == FP_NR_dup) ? fp_sc1(nr, a0) : fp_sc3(nr, a0, a1, a2);
        if (r >= 0 && !fp_in_vfork_child()) {
            guest_fd_forget((int)r);
            vdir_alias((int)a0, (int)r);
        }
        return r;
    }

    case FP_NR_fcntl: {
        long r = fp_sc3(FP_NR_fcntl, a0, a1, a2);
        if (r >= 0 && (a1 == FP_F_DUPFD || a1 == FP_F_DUPFD_CLOEXEC) && !fp_in_vfork_child()) {
            guest_fd_forget((int)r);
            vdir_alias((int)a0, (int)r);
        }
        return r;
    }
    case FP_NR_getdents64:
        if ((a0 >= 0 && a0 < 64 &&
             (__atomic_load_n(&g_vdir_mask, __ATOMIC_RELAXED) & (1ULL << a0))) ||
            (a0 >= 64 && __atomic_load_n(&g_vdir_high_count, __ATOMIC_RELAXED) > 0) ||
            (a0 >= 0 && a0 < FP_DIRFD_SAFE_SZ &&
             !__atomic_load_n(&g_vdir_probed[a0], __ATOMIC_RELAXED)))
            return handle_getdents64((int)a0, (void *)a1, (size_t)a2);
        return read_dents_filtered((int)a0, (void *)a1, (size_t)a2, NULL);

    case FP_NR_brk:
        return emulate_brk((uintptr_t)a0);

    case FP_NR_prctl:
        if (a0 == FP_PR_SET_DUMPABLE) {
            g_state.dumpable = (uint8_t)(a1 != 0);
            return 0;
        }
        if (a0 == FP_PR_GET_DUMPABLE)
            return g_state.dumpable;
        if (a0 == FP_PR_GET_SECCOMP)
            return 0;
        if (a0 == FP_PR_SET_SECCOMP)
            return -FP_EINVAL;
        return fp_sc5(nr, a0, a1, a2, a3, a4);

    case FP_NR_seccomp: {
        /* SECCOMP_SET_MODE_FILTER = 1.  Publish "pending" for the duration of
         * the call so concurrent trap handlers use the safe fallback, but only
         * latch `installed` when the kernel accepts the filter. */
        int installing = (a0 == 1);
        if (installing)
            __atomic_add_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
        long r = fp_sc3(nr, a0, a1, a2);
        if (installing) {
            /* A successful filter install returns 0, or a listener fd with
             * SECCOMP_FILTER_FLAG_NEW_LISTENER; only negative is failure. */
            if (r >= 0)
                __atomic_store_n(&g_guest_seccomp_installed, 1U, __ATOMIC_SEQ_CST);
            __atomic_sub_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
        }
        return r;
    }

    case FP_NR_uname: {
        long r = fp_sc1(FP_NR_uname, a0);
        if (r == 0 && g_cfg->compat_uname && a0) {
            struct fp_utsname *u = (struct fp_utsname *)a0;
            fp_memset(u->release, 0, sizeof(u->release));
            fp_memcpy(u->release, g_cfg->uts_release,
                      fp_strnlen(g_cfg->uts_release, sizeof(u->release) - 1));
        }
        return r;
    }

    case FP_NR_rt_sigprocmask:
        if (a3 != 8) return fp_sc4(FP_NR_rt_sigprocmask, a0, a1, a2, a3);
        return guest_rt_sigprocmask((int)a0, a1, a2, NULL);

    case FP_NR_rt_sigaction: {
        int sig = (int)a0;
        const struct fp_k_sigaction *act = (const struct fp_k_sigaction *)a1;
        struct fp_k_sigaction *oldact = (struct fp_k_sigaction *)a2;
        if (sig == FP_SIGSYS) {
            uint32_t tid = fp_thread_token();
            if (!tid_lock_acquire(&g_sigact_word, tid))
                return -FP_EBUSY;
            if (oldact) *oldact = g_guest_sigsys_act;
            if (act) {
                g_guest_sigsys_act = *act;
                __atomic_store_n(&g_guest_sigsys_fn, (void *)act->sa_handler_fn,
                                 __ATOMIC_RELEASE);
            }
            tid_lock_release(&g_sigact_word);
            return 0;
        }
        struct fp_k_sigaction clean_act;
        if (act && a3 == 8) {
            clean_act = *act;
            clean_act.sa_mask &= ~(1ULL << (FP_SIGSYS - 1));
            act = &clean_act;
        }
        return fp_sc4(FP_NR_rt_sigaction, a0, (long)act, (long)oldact, a3);
    }

    /* fake_id0 syscalls */
    case FP_NR_getuid:  return g_cfg->fake_id0 ? (long)g_state.uid  : fp_sc0(nr);
    case FP_NR_geteuid: return g_cfg->fake_id0 ? (long)g_state.euid : fp_sc0(nr);
    case FP_NR_getgid:  return g_cfg->fake_id0 ? (long)g_state.gid  : fp_sc0(nr);
    case FP_NR_getegid: return g_cfg->fake_id0 ? (long)g_state.egid : fp_sc0(nr);
    case FP_NR_getresuid:
        if (!g_cfg->fake_id0) return fp_sc3(nr, a0, a1, a2);
        if (!a0 || !a1 || !a2) return -FP_EFAULT;
        *(uint32_t *)a0 = g_state.uid;
        *(uint32_t *)a1 = g_state.euid;
        *(uint32_t *)a2 = g_state.suid;
        return 0;
    case FP_NR_getresgid:
        if (!g_cfg->fake_id0) return fp_sc3(nr, a0, a1, a2);
        if (!a0 || !a1 || !a2) return -FP_EFAULT;
        *(uint32_t *)a0 = g_state.gid;
        *(uint32_t *)a1 = g_state.egid;
        *(uint32_t *)a2 = g_state.sgid;
        return 0;
    case FP_NR_getgroups:
        if (!g_cfg->fake_id0) return fp_sc2(nr, a0, a1);
        {
            int gidsetsize = (int)a0;
            if (gidsetsize < 0) return -FP_EINVAL;
            if (gidsetsize == 0) return 1;
        }
        if (!a1) return -FP_EFAULT;
        *(uint32_t *)a1 = g_state.gid;
        return 1;
    case FP_NR_setuid:
        return g_cfg->fake_id0 ? fake_setuid(a0) : fp_sc1(nr, a0);
    case FP_NR_setgid:
        return g_cfg->fake_id0 ? fake_setgid(a0) : fp_sc1(nr, a0);
    case FP_NR_setreuid:
        return g_cfg->fake_id0 ? fake_setreuid(a0, a1) : fp_sc2(nr, a0, a1);
    case FP_NR_setregid:
        return g_cfg->fake_id0 ? fake_setregid(a0, a1) : fp_sc2(nr, a0, a1);
    case FP_NR_setresuid:
        return g_cfg->fake_id0 ? fake_setresuid(a0, a1, a2) : fp_sc3(nr, a0, a1, a2);
    case FP_NR_setresgid:
        return g_cfg->fake_id0 ? fake_setresgid(a0, a1, a2) : fp_sc3(nr, a0, a1, a2);
    case FP_NR_setfsuid:
        return g_cfg->fake_id0 ? fake_setfsuid(a0) : fp_sc1(nr, a0);
    case FP_NR_setfsgid:
        return g_cfg->fake_id0 ? fake_setfsgid(a0) : fp_sc1(nr, a0);
    case FP_NR_setgroups:
        return g_cfg->fake_id0 ? fake_setgroups() : fp_sc2(nr, a0, a1);
    case FP_NR_fchmod:
    case FP_NR_fchown: {
        FpScratch *fprev = NULL;
        FpScratch *fs = fp_scratch_acquire_save(&fprev);
        int ro = fd_guest_ro(a0, fs);
        int ov = (!ro && fs) ? fd_overlay_upper_path(a0, fs) : 0;
        if (ov < 0) { if (fs) fp_scratch_release_restore(fs, fprev); return ov; }
        if (ro) { if (fs) fp_scratch_release_restore(fs, fprev); return -FP_EROFS; }
        if (ov == 1) {
            long r;
            if (nr == FP_NR_fchmod)
                r = fp_sc3(FP_NR_fchmodat, FP_AT_FDCWD, (long)fs->host1, a1);
            else if (g_cfg->fake_id0)
                r = fake_fchown(a0);
            else
                r = fp_sc5(FP_NR_fchownat, FP_AT_FDCWD, (long)fs->host1, a1, a2, 0);
            fp_scratch_release_restore(fs, fprev);
            return r;
        }
        if (fs) fp_scratch_release_restore(fs, fprev);
        return nr == FP_NR_fchmod
                   ? fp_sc3(nr, a0, a1, a2)
                   : (g_cfg->fake_id0 ? fake_fchown(a0) : fp_sc3(nr, a0, a1, a2));
    }
    case FP_NR_fstat: {
        long r = fp_sc2(FP_NR_fstat, a0, a1);
        if (r == 0 && a1) {
            struct fp_stat *st = (struct fp_stat *)a1;
            st->st_uid = guest_owner_uid(st->st_uid);
            st->st_gid = guest_owner_gid(st->st_gid);
        }
        return r;
    }


    case FP_NR_newfstatat: {
        int dfd = (int)a0;
        const char *upath = (const char *)a1;
        if (a2 && dfd >= 0 && dfd < FP_DIRFD_SAFE_SZ &&
            !fp_in_vfork_child() &&
            __atomic_load_n(&g_dirfd_safe[dfd], __ATOMIC_RELAXED) == 1 &&
            is_clean_single_component(upath) && !is_proc_leaf(upath)) {
            /* Native branch: stat straight into the guest buffer (the
             * kernel answers EFAULT itself) and patch ids in place;
             * the link2symlink NOFOLLOW swap still falls through. */
            struct fp_stat *gp = (struct fp_stat *)a2;
            long r = fp_sc4(FP_NR_newfstatat, dfd, a1, (long)gp, a3 | FP_AT_SYMLINK_NOFOLLOW);
            int l2s_skip = (g_cfg->link2symlink && r == 0 && (a3 & FP_AT_SYMLINK_NOFOLLOW) &&
                            FP_S_ISLNK(gp->st_mode));
            if (!l2s_skip &&
                ((a3 & FP_AT_SYMLINK_NOFOLLOW) ||
                 r == -FP_ENOENT || r == -FP_ENOTDIR ||
                 (r == 0 && !FP_S_ISLNK(gp->st_mode)))) {
                if (r == 0) {
                    gp->st_uid = guest_owner_uid(gp->st_uid);
                    gp->st_gid = guest_owner_gid(gp->st_gid);
                }
                return r;
            }
        }
        break;
    }

    case FP_NR_statx: {
        if (a4 && fake_proc_meta((const char *)a1)) {
            struct fp_statx tmp;
            fake_proc_fill_statx((const char *)a1, &tmp);
            return copy_to_guest((void *)a4, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
        }
        int dfd = (int)a0;
        const char *upath = (const char *)a1;
        int fl = (int)a2;
        if (a4 && dfd >= 0 && dfd < FP_DIRFD_SAFE_SZ &&
            !fp_in_vfork_child() &&
            __atomic_load_n(&g_dirfd_safe[dfd], __ATOMIC_RELAXED) == 1 &&
            is_clean_single_component(upath)) {
            struct fp_statx *gp = (struct fp_statx *)a4;
            long r = host_statx(dfd, (const char *)a1, fl | FP_AT_SYMLINK_NOFOLLOW,
                                (uint32_t)a3, gp);
            int l2s_skip = (g_cfg->link2symlink && r == 0 && (fl & FP_AT_SYMLINK_NOFOLLOW) &&
                            FP_S_ISLNK(gp->stx_mode));
            if (!l2s_skip &&
                ((fl & FP_AT_SYMLINK_NOFOLLOW) ||
                 r == -FP_ENOENT || r == -FP_ENOTDIR ||
                 (r == 0 && !FP_S_ISLNK(gp->stx_mode)))) {
                if (r == 0) {
                    gp->stx_uid = guest_owner_uid(gp->stx_uid);
                    gp->stx_gid = guest_owner_gid(gp->stx_gid);
                }
                return r;
            }
        }
        break;
    }
    case FP_NR_clone: {
        long cflags = a0;
        uint64_t orig_child_stack = (uint64_t)a1;
        int is_vfork = ((cflags & (FP_CLONE_VM | FP_CLONE_VFORK)) == (FP_CLONE_VM | FP_CLONE_VFORK)) &&
                       !(cflags & FP_CLONE_THREAD);
        int mt = is_vfork ? process_has_other_threads() : 0;
        FpScratch *vs = is_vfork ? fp_scratch_acquire() : NULL;
        int alt_ok = is_vfork && vs && uc &&
                     uc->uc_stack.ss_size >= FP_ALTSTACK_FRAME_MIN;
        /* A vfork child resumes on the caller's stack, below the frozen
         * parent's frame. That is only safe when the parent's kernel frame
         * sits on an alternate stack big enough for our handler; without one
         * (SS_DISABLE, < 16 KiB, or no scratch slot) the child would clobber
         * the parent's resume state. Explicit-stack vfork (glibc posix_spawn)
         * keeps its shared-mm semantics by cloning with a NULL stack and
         * restoring the requested child SP in the child ucontext before
         * rt_sigreturn; other explicit-stack clones are demoted to a private-mm
         * fork-like clone with the same child-SP restoration. */
        int share_vfork = alt_ok && a1 != 0 && !(cflags & FP_CLONE_THREAD);
        if ((is_vfork && (!alt_ok || mt)) ||
            (a1 != 0 && !(cflags & FP_CLONE_THREAD) && !share_vfork)) {
            cflags &= ~(long)(FP_CLONE_VM | FP_CLONE_VFORK);
            a1 = 0;
            if (vs) fp_scratch_release(vs);
            vs = NULL;
            is_vfork = 0;
        }
        int is_clone_vm = (cflags & FP_CLONE_VM) != 0;
        void *saved_sp = NULL;
        size_t saved_size = 0;
        int saved_flags = 0;
        uint64_t saved_uc_sp = 0;
        if (is_vfork) {
            __atomic_add_fetch(&g_vfork_active, 1U, __ATOMIC_SEQ_CST);
            vfork_snapshot(vs);
            saved_uc_sp = uc ? uc->sp : 0;
            if (share_vfork) a1 = 0;
            /* aarch64 rt_sigreturn re-installs uc_stack, so point it at a
             * child-private altstack before the vfork child returns.
             * Otherwise the child's later SIGSYS frames overwrite the
             * blocked parent's sigframe on the shared gsignal stack and
             * the parent resumes at the child's pc. The parent restores
             * uc_stack once clone returns (after the child execs). */
            saved_sp = uc->uc_stack.ss_sp;
            saved_flags = uc->uc_stack.ss_flags;
            saved_size = uc->uc_stack.ss_size;
            uc->uc_stack.ss_sp = vs->stack_pad;
            uc->uc_stack.ss_flags = 0;
            uc->uc_stack.ss_size = sizeof(vs->stack_pad);
        }
        uint64_t child_sp = (orig_child_stack != 0 && !(cflags & FP_CLONE_THREAD))
                                ? orig_child_stack : 0;
        long r = fp_sc5(FP_NR_clone, cflags, a1, a2, a3, a4);
        if (r == 0) {
            /* The kernel normally switches an explicit-stack clone child to
             * child_stack before returning from the syscall.  In the demoted
             * and shared-vfork-with-NULL-stack paths, restore the requested
             * child SP in the child's ucontext before rt_sigreturn.  This
             * keeps libc clone/posix_spawn wrappers (which read fn/arg from
             * the child stack) working while preserving CLONE_VM error-field
             * sharing for explicit-stack vfork. */
            if (uc && child_sp != 0)
                uc->sp = child_sp;
            if (!is_vfork) {
                if (is_clone_vm) {
                    long asp = fp_sc6(FP_NR_mmap, 0, FP_RUNTIME_ALTSTACK_SIZE,
                                      FP_PROT_READ | FP_PROT_WRITE,
                                      FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
                    if (asp > 0) {
                        runtime_altstack_install((void *)asp, FP_RUNTIME_ALTSTACK_SIZE);
                        /* rt_sigreturn reinstalls uc_stack: point the child's
                         * frame at its private stack or the new mapping is
                         * orphaned and both threads share the parent stack. */
                        if (uc) {
                            uc->uc_stack.ss_sp = (void *)asp;
                            uc->uc_stack.ss_size = FP_RUNTIME_ALTSTACK_SIZE;
                            uc->uc_stack.ss_flags = 0;
                        }
                    }
                } else {
                    runtime_altstack_install(g_runtime_altstack,
                                             sizeof(g_runtime_altstack));
                }
            }
            if (!is_vfork && is_clone_vm && !(cflags & FP_CLONE_SIGHAND)) {
                /* No vfork handshake carries uc_stack: keep this clone child
                 * off the parent's shared altstack. */
                struct fp_k_sigaction sa;
                fp_memset(&sa, 0, sizeof(sa));
                sa.sa_handler_fn = (void *)fp_sigsys_handler;
                sa.sa_flags = FP_SA_SIGINFO | FP_SA_NODEFER | FP_SA_RESTORER;
                sa.sa_restorer = (void *)fp_rt_sigreturn_trampoline;
                fp_sc4(FP_NR_rt_sigaction, FP_SIGSYS, (long)&sa, 0, 8);
            }
            if (!(cflags & FP_CLONE_VM)) {
                g_proc_pid = (int)fp_sc0(FP_NR_getpid);
                __atomic_store_n(&g_vfork_active, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&g_brk_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_sigact_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_vdir_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_ro_lock, 0ULL, __ATOMIC_RELEASE);
                fp_locks_reset_after_fork();
                if (!is_vfork && g_cfg->overlay_lower[0])
                    fp_overlay_after_fork();
                if (g_scratch_pool) {
                    for (int i = 0; i < FP_SCRATCH_SLOTS; i++)
                        __atomic_store_n(&g_scratch_state[i].in_use, 0U, __ATOMIC_RELEASE);
                }
            }
        } else {
            if (is_vfork) {
                uc->uc_stack.ss_sp = saved_sp;
                uc->uc_stack.ss_flags = saved_flags;
                uc->uc_stack.ss_size = saved_size;
                if (uc) uc->sp = saved_uc_sp;
                vfork_restore(vs);
                __atomic_sub_fetch(&g_vfork_active, 1U, __ATOMIC_SEQ_CST);
            }
            if (vs)
                fp_scratch_release(vs);
        }
        return r;
    }

    case FP_NR_execve: {
        /* A tight-altstack dispatch blocked maskable signals; a successful
         * exec never returns through rt_sigreturn, so carry the interrupted
         * guest mask through the loader instead of unblocking here (which
         * would let a nested SA_ONSTACK signal overwrite this frame). */
        uint64_t em = uc ? (uc->uc_sigmask[0] & ~(1ULL << (FP_SIGSYS - 1))) : 0;
        long er = fp_exec_in_process((const char *)a0, (char *const *)a1,
                                     (char *const *)a2, FP_AT_FDCWD, 0, em, uc != NULL);
        if (er == -FP_EFAULT) {
            /* Registers only: the guest argv array is exactly what the kernel
             * refused, so dereferencing it here could turn EFAULT into SIGSEGV. */
            char d[96];
            fp_snprintf(d, sizeof(d), "a0=%lx a1=%lx",
                        (unsigned long)a0, (unsigned long)a1);
            fp_diag_fatal("exec-efault", d);
        }
        return er;
    }

    case FP_NR_execveat: {
        uint64_t em = uc ? (uc->uc_sigmask[0] & ~(1ULL << (FP_SIGSYS - 1))) : 0;
        return fp_exec_in_process((const char *)a1, (char *const *)a2,
                                  (char *const *)a3, (int)a0, (int)a4, em, uc != NULL);
    }
    }
    FpScratch *s = fp_scratch_acquire();
    if (!s) return -FP_ENOMEM;

    long res = -FP_ENOSYS;
    int special = FP_SPECIAL_NONE;

    switch (nr) {
    case FP_NR_getcwd: {
        char *buf = (char *)a0;
        size_t size = (size_t)a1;
        if (!buf) { res = -FP_EFAULT; break; }
        long cl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)"/proc/self/cwd",
                         (long)s->host2, FP_PATH_MAX - 1);
        if (cl > 0) {
            s->host2[cl] = '\0';
            if (fp_strstr(s->host2, " (deleted)") != NULL) {
                res = -FP_ENOENT;
                break;
            }
        }
        fp_cwd_get(s->host1, FP_PATH_MAX);
        fp_vroot_strip(s->host1, s->guest1, FP_PATH_MAX);
        size_t len = fp_strlen(s->guest1) + 1;
        if (size < len) { res = -FP_ERANGE; break; }
        fp_memcpy(buf, s->guest1, len);
        res = (long)len;
        break;
    }
    case FP_NR_openat: {
        const char *upath = (const char *)a1;
        int fl = (int)a2;
        if (!upath) { res = -FP_EFAULT; break; }
        /* build_open_flags(): O_TMPFILE with O_RDONLY is EINVAL before
         * any lookup (even against a non-directory dirfd). */
        if ((fl & FP_O_TMPFILE) == FP_O_TMPFILE &&
            (fl & FP_O_ACCMODE) == FP_O_RDONLY) {
            res = -FP_EINVAL;
            break;
        }
        long fake = fake_proc_open(upath, fl, s);
        if (fake >= 0) { res = fake; break; }
        if (upath && g_cfg->preload_path[0] && fp_strcmp(upath, FP_PRELOAD_GUEST_PATH) == 0) {
            if (fl & (FP_O_WRONLY | FP_O_RDWR | FP_O_CREAT | FP_O_TRUNC | FP_O_APPEND)) {
                res = -FP_EROFS;
                break;
            }
            res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_cfg->preload_path, a2, a3);
            break;
        }
        if (!(fl & (FP_O_PATH | FP_O_NOFOLLOW | FP_O_CREAT)) &&
            ((fl & FP_O_TMPFILE) != FP_O_TMPFILE)) {
            int pfd = -1, pslot = -1;
            const char *bname = NULL;
            if (fp_translate_clean_fd((int)a0, upath, s->host1, s->guest1,
                                      &pfd, &pslot, &bname, s)) {
                long deny = ro_deny_open(s->guest1, (int)fl);
                if (deny) { fp_fdcache_release(pslot); res = deny; break; }
                if (pfd > 0 && bname) {
                    res = fp_sc4(FP_NR_openat, pfd, (long)bname, (long)(fl | FP_O_NOFOLLOW), a3);
                    fp_fdcache_release(pslot);
                    if (res == -FP_EBADF ||
                        (res == -FP_ENOTDIR && !(fl & FP_O_DIRECTORY))) {
                        fp_dircache_drop_fd(s->guest2);
                        res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host1, (long)(fl | FP_O_NOFOLLOW), a3);
                    }
                } else {
                    res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host1, (long)(fl | FP_O_NOFOLLOW), a3);
                }
                if (res != -FP_ELOOP && !(res == -FP_ENOTDIR && (fl & FP_O_DIRECTORY))) {
                    res = open_tail(res, (int)a2, a3, 0, s);
                    break;
                }
            }
        }
        int follow = !((a2 & FP_O_NOFOLLOW) || ((a2 & (FP_O_CREAT | FP_O_EXCL)) == (FP_O_CREAT | FP_O_EXCL)));
        int rc = fp_translate_path_ex((int)a0, upath, follow,
                                      s->host1, s->guest1, &special,
                                      FP_XLATE_FD_REOPEN, s);
        if (rc < 0) { res = rc; break; }
        long fake2 = fake_proc_open(s->guest1, (int)a2, s);
        if (fake2 >= 0) { res = fake2; break; }
        long ro = ro_deny_open(s->guest1, (int)a2);
        if (ro) { res = ro; break; }
        res = open_epilogue((int)a2, a3, special, s, NULL);
        break;
    }
    case FP_NR_openat2: {
        const char *upath = (const char *)a1;
        const struct fp_open_how *how_user = (const struct fp_open_how *)a2;
        struct fp_open_how how_copy;
        const struct fp_open_how *how = &how_copy;
        if (a3 < (long)sizeof(how_copy)) { res = -FP_EINVAL; break; }
        if (!how_user || copy_from_guest(&how_copy, how_user, sizeof(how_copy)) != 0) {
            res = -FP_EFAULT;
            break;
        }
        if (!upath) { res = -FP_EFAULT; break; }
        /* openat2 rejects values openat(2) would truncate or ignore: keep the
         * same validation on the openat fallback path. */
        if ((how->flags >> 32) != 0) { res = -FP_EINVAL; break; }
        if (how->mode && !(how->flags & (FP_O_CREAT | FP_O_TMPFILE))) {
            res = -FP_EINVAL;
            break;
        }
        if (how->mode & ~07777ULL) { res = -FP_EINVAL; break; }
        uint64_t resf = how->resolve;
        if (resf & ~(uint64_t)FP_RESOLVE_VALID) { res = -FP_EINVAL; break; }
        if ((resf & FP_RESOLVE_BENEATH) && (resf & FP_RESOLVE_IN_ROOT)) {
            res = -FP_EINVAL;
            break;
        }
        if ((resf & (FP_RESOLVE_NO_MAGICLINKS | FP_RESOLVE_NO_SYMLINKS)) &&
            fp_path_has_magiclink(upath)) {
            res = -FP_ELOOP;
            break;
        }
        unsigned xflags = FP_XLATE_FD_REOPEN;
        if (resf & FP_RESOLVE_NO_SYMLINKS) xflags |= FP_XLATE_NO_SYMLINKS;
        if (resf & FP_RESOLVE_NO_XDEV) xflags |= FP_XLATE_NO_XDEV;
        if (resf & FP_RESOLVE_IN_ROOT) xflags |= FP_XLATE_IN_ROOT;
        if (resf & FP_RESOLVE_NO_MAGICLINKS) xflags |= FP_XLATE_NO_MAGICLINKS;
        int scope = (resf & (FP_RESOLVE_BENEATH | FP_RESOLVE_IN_ROOT)) != 0;
        const char *path = upath;
        int target_dfd = (int)a0;
        if (scope) {
            int gr = guest_dirfd_guest((int)a0, s->xhost1, FP_PATH_MAX, s);
            if (gr < 0) { res = gr; break; }
            int cr = open2_compose(s->xhost1, upath, (resf & FP_RESOLVE_IN_ROOT) != 0,
                                   s->xguest1, FP_PATH_MAX);
            if (cr < 0) { res = cr; break; }
            path = s->xguest1;
            target_dfd = FP_AT_FDCWD;
        }
        int fl = (int)how->flags;
        int follow = !((fl & FP_O_NOFOLLOW) || ((fl & (FP_O_CREAT | FP_O_EXCL)) == (FP_O_CREAT | FP_O_EXCL)));
        if (resf & FP_RESOLVE_NO_XDEV) {
            int special_chk = FP_SPECIAL_NONE;
            int chk = fp_translate_path_scoped_ex(target_dfd, path, follow,
                                                  s->host1, s->guest1, &special_chk,
                                                  xflags, s, scope ? s->xhost1 : NULL);
            if (chk == -FP_EXDEV) { res = -FP_EXDEV; break; }
        }
        long fake = fake_proc_open(path, (int)how->flags, s);
        if (fake >= 0) { res = fake; break; }
        if (path && g_cfg->preload_path[0] && fp_strcmp(path, FP_PRELOAD_GUEST_PATH) == 0) {
            if (how->flags & (FP_O_WRONLY | FP_O_RDWR | FP_O_CREAT | FP_O_TRUNC | FP_O_APPEND)) {
                res = -FP_EROFS;
                break;
            }
            res = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_cfg->preload_path,
                         (long)how->flags, (long)how->mode);
            break;
        }
        int rc = fp_translate_path_scoped_ex(target_dfd, path, follow,
                                             s->host1, s->guest1, &special,
                                             xflags, s, scope ? s->xhost1 : NULL);
        if (rc < 0) { res = rc; break; }
        if (scope && !guest_path_within(s->xhost1, s->guest1)) {
            res = -FP_EXDEV;
            break;
        }
        long fake2 = fake_proc_open(s->guest1, (int)how->flags, s);
        if (fake2 >= 0) { res = fake2; break; }
        long ro = ro_deny_open(s->guest1, (int)how->flags);
        if (ro) { res = ro; break; }
        struct fp_open_how host_how = *how;
        /* Paths are already scoped/translated.  CACHED is still forwarded to
         * the final host openat2 when available, so a cached-only caller keeps
         * its non-blocking semantics; other resolve bits are implemented by
         * the walker above and must not be re-applied to the translated path. */
        host_how.resolve = how->resolve & FP_RESOLVE_CACHED;
        res = open_epilogue((int)how->flags, (long)how->mode, special, s,
                            fp_have(FP_FEAT_OPENAT2) ? &host_how : NULL);
        break;
    }

    case FP_NR_newfstatat: {
        const char *upath = (const char *)a1;
        if (a2 && fake_proc_meta(upath)) {
            struct fp_stat tmp;
            fake_proc_fill_stat(upath, &tmp);
            res = copy_to_guest((void *)a2, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
            break;
        }
        /* Native branches stat straight into the guest buffer (the kernel
         * answers EFAULT itself) and patch uid/gid/nlink in place;
         * branches needing a whole-struct swap (link2symlink NOFOLLOW
         * target, cached stat, synthetic fills) keep the local buffer
         * and the single copy_to_guest publish. */
        struct fp_stat lst;
        struct fp_stat *sp = &lst;
        int direct = a2 && !(g_cfg->link2symlink && (a3 & FP_AT_SYMLINK_NOFOLLOW));
        if (upath && g_cfg->preload_path[0] && fp_strcmp(upath, FP_PRELOAD_GUEST_PATH) == 0) {
            res = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)g_cfg->preload_path, (long)&lst, a3);
        } else if ((a3 & FP_AT_EMPTY_PATH) && upath && upath[0] == '\0') {
            res = fp_sc4(FP_NR_newfstatat, a0, a1,
                         (long)(direct ? (struct fp_stat *)a2 : &lst), a3);
            if (direct && res == 0) sp = (struct fp_stat *)a2;
        } else {
            int follow = !(a3 & FP_AT_SYMLINK_NOFOLLOW);
            struct fp_stat cached_st;
            int cached_ok = 0;
            int cached_rc = 0;
            int rc = fp_translate_path_stat((int)a0, upath, follow,
                                            s->host1, s->guest1, &special,
                                            a2 ? &cached_st : NULL, &cached_ok, &cached_rc, s);
            if (rc < 0) { res = rc; break; }
            if (a2 && fake_proc_meta(s->guest1)) {
                struct fp_stat tmp;
                fake_proc_fill_stat(s->guest1, &tmp);
                res = copy_to_guest((void *)a2, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
                break;
            }
            if (special != FP_SPECIAL_NONE && special != FP_SPECIAL_PROC_FD && a2) {
                struct fp_stat tmp;
                if (fill_special_link_stat(special, &tmp, s->scratch, FP_PATH_MAX) == 0) {
                    res = copy_to_guest((void *)a2, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
                    break;
                }
            }
            int resolv_hit = g_cfg->resolv_override &&
                             fp_strcmp(s->guest1, "/etc/resolv.conf") == 0 &&
                             android_compat_host_override(s->guest1, s->host2);
            if (direct && special == FP_SPECIAL_NONE && !cached_ok && !resolv_hit)
                sp = (struct fp_stat *)a2;
            if (resolv_hit) {
                res = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2, (long)&lst, a3);
            } else if (cached_ok) {
                fp_memcpy(&lst, &cached_st, sizeof(lst));
                res = cached_rc;
            } else {
                res = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1, (long)sp, a3);
            }
            if (res < 0 && (res == -FP_ENOENT || res == -FP_EACCES)) {
                if (android_compat_host_override(s->guest1, s->host2)) {
                    res = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2, (long)sp, a3);
                } else if (fp_is_virtual_bind_parent(s->guest1)) {
                    if (a2) {
                        struct fp_stat tmp;
                        fill_virtual_dir_stat(&tmp);
                        res = copy_to_guest((void *)a2, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
                    } else {
                        res = -FP_EFAULT;   /* kernel copy-out to NULL */
                    }
                    break;
                }
            }
        }
        if (res == 0) {
            if (g_cfg->link2symlink && (a3 & FP_AT_SYMLINK_NOFOLLOW) &&
                FP_S_ISLNK(sp->st_mode) && special == FP_SPECIAL_NONE) {
                long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                                (long)s->scratch, FP_PATH_MAX - 1);
                if (n > 0) {
                    s->scratch[n] = '\0';
                    if (fp_strstr(s->scratch, "/.fp.l2s.") != NULL &&
                        fp_guest_to_host(s->scratch, s->host2) == 0) {
                        struct fp_stat tgt;
                        long rr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                                         (long)&tgt, 0);
                        if (rr == 0) {
                            fp_memcpy(sp, &tgt, sizeof(*sp));
                            if (sp->st_nlink < 2) sp->st_nlink = 2;
                        }
                    }
                }
            } else if (g_cfg->link2symlink && s->l2s_hit &&
                       sp->st_nlink < 2 && FP_S_ISREG(sp->st_mode) &&
                       special == FP_SPECIAL_NONE) {
                /* A followed stat through a link2symlink backing file must look
                 * like a real hardlink: shadow's useradd checks
                 * stat(lock).st_nlink == 2 and aborts("lock file already used")
                 * otherwise, which breaks every dpkg maintainer script that
                 * creates a system user. */
                sp->st_nlink = 2;
            }
            sp->st_uid = guest_owner_uid(sp->st_uid);
            sp->st_gid = guest_owner_gid(sp->st_gid);
            if (!a2)
                res = -FP_EFAULT;   /* kernel copy-out to NULL */
            else if (sp == &lst && copy_to_guest((void *)a2, &lst, sizeof(lst)) < 0)
                res = -FP_EFAULT;
        }
        break;
    }

    case FP_NR_statx: {
        const char *upath = (const char *)a1;
        /* Native branches statx straight into the guest buffer and patch
         * uid/gid/nlink in place; swap/synthetic branches keep the local
         * buffer + single copy_to_guest (see newfstatat). */
        struct fp_statx lstx;
        struct fp_statx *spx = &lstx;
        int direct = a4 && !(g_cfg->link2symlink && (a2 & FP_AT_SYMLINK_NOFOLLOW));
        if (upath && g_cfg->preload_path[0] && fp_strcmp(upath, FP_PRELOAD_GUEST_PATH) == 0) {
            res = host_statx(FP_AT_FDCWD, g_cfg->preload_path, (int)a2,
                             (uint32_t)a3, &lstx);
        } else if ((a2 & FP_AT_EMPTY_PATH) && upath && upath[0] == '\0') {
            res = host_statx((int)a0, (const char *)a1, (int)a2,
                             (uint32_t)a3, direct ? (struct fp_statx *)a4 : &lstx);
            if (direct && res == 0) spx = (struct fp_statx *)a4;
        } else {
            int follow = !(a2 & FP_AT_SYMLINK_NOFOLLOW);
            int rc = fp_translate_path((int)a0, upath, follow,
                                       s->host1, s->guest1, &special, s);
            if (rc < 0) { res = rc; break; }
            if (a4 && fake_proc_meta(s->guest1)) {
                struct fp_statx tmp;
                fake_proc_fill_statx(s->guest1, &tmp);
                res = copy_to_guest((void *)a4, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
                break;
            }
            if (special != FP_SPECIAL_NONE && special != FP_SPECIAL_PROC_FD && a4) {
                struct fp_stat lst;
                if (fill_special_link_stat(special, &lst, s->scratch, FP_PATH_MAX) == 0) {
                    struct fp_statx stx_s;
                    fp_memset(&stx_s, 0, sizeof(stx_s));
                    stx_s.stx_mask = 0x31f;
                    stx_s.stx_blksize = (uint32_t)lst.st_blksize;
                    stx_s.stx_nlink = (uint32_t)lst.st_nlink;
                    stx_s.stx_uid = lst.st_uid;
                    stx_s.stx_gid = lst.st_gid;
                    stx_s.stx_mode = (uint16_t)lst.st_mode;
                    stx_s.stx_ino = lst.st_ino;
                    stx_s.stx_size = (uint64_t)lst.st_size;
                    res = copy_to_guest((void *)a4, &stx_s, sizeof(stx_s)) == 0 ? 0 : -FP_EFAULT;
                    break;
                }
            }
            int resolv_hit = g_cfg->resolv_override &&
                             fp_strcmp(s->guest1, "/etc/resolv.conf") == 0 &&
                             android_compat_host_override(s->guest1, s->host2);
            if (direct && special == FP_SPECIAL_NONE && !resolv_hit)
                spx = (struct fp_statx *)a4;
            if (resolv_hit) {
                res = host_statx(FP_AT_FDCWD, s->host2, (int)a2,
                                 (uint32_t)a3, &lstx);
            } else {
                res = host_statx(FP_AT_FDCWD, s->host1, (int)a2,
                                 (uint32_t)a3, spx);
            }
            if (res < 0 && (res == -FP_ENOENT || res == -FP_EACCES)) {
                if (android_compat_host_override(s->guest1, s->host2)) {
                    res = host_statx(FP_AT_FDCWD, s->host2, (int)a2,
                                     (uint32_t)a3, spx);
                } else if (fp_is_virtual_bind_parent(s->guest1)) {
                    if (!a4) { res = -FP_EFAULT; break; }
                    struct fp_statx tmp;
                    fp_memset(&tmp, 0, sizeof(tmp));
                    tmp.stx_mask = 0x1f;   /* TYPE|MODE|NLINK|UID|GID */
                    tmp.stx_blksize = (uint32_t)g_page_size;
                    tmp.stx_nlink = 2;
                    tmp.stx_mode = FP_S_IFDIR | 0755;
                    tmp.stx_uid = guest_owner_uid(g_cfg->real_uid);
                    tmp.stx_gid = guest_owner_gid(g_cfg->real_gid);
                    res = copy_to_guest((void *)a4, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
                    break;
                }
            }
        }
        if (res == 0) {
            if (g_cfg->link2symlink && (a2 & FP_AT_SYMLINK_NOFOLLOW) &&
                FP_S_ISLNK(spx->stx_mode) && special == FP_SPECIAL_NONE) {
                long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                                (long)s->scratch, FP_PATH_MAX - 1);
                if (n > 0) {
                    s->scratch[n] = '\0';
                    if (fp_strstr(s->scratch, "/.fp.l2s.") != NULL &&
                        fp_guest_to_host(s->scratch, s->host2) == 0) {
                        struct fp_statx tgtx;
                        long rr = host_statx(FP_AT_FDCWD, s->host2, 0,
                                             (uint32_t)a3, &tgtx);
                        if (rr == 0) {
                            fp_memcpy(spx, &tgtx, sizeof(*spx));
                            if (spx->stx_nlink < 2) spx->stx_nlink = 2;
                        }
                    }
                }
            } else if (g_cfg->link2symlink && s->l2s_hit &&
                       spx->stx_nlink < 2 && FP_S_ISREG(spx->stx_mode) &&
                       special == FP_SPECIAL_NONE) {
                spx->stx_nlink = 2;
            }
            spx->stx_uid = guest_owner_uid(spx->stx_uid);
            spx->stx_gid = guest_owner_gid(spx->stx_gid);
            if (!a4)
                res = -FP_EFAULT;   /* kernel copy-out to NULL */
            else if (spx == &lstx && copy_to_guest((void *)a4, &lstx, sizeof(lstx)) < 0)
                res = -FP_EFAULT;
        }
        break;
    }

    case FP_NR_faccessat:
    case FP_NR_faccessat2: {
        const char *upath = (const char *)a1;
        int flags = (nr == FP_NR_faccessat2) ? (int)a3 : 0;
        int use2 = (nr == FP_NR_faccessat2) && fp_have(FP_FEAT_FACCESSAT2);
        if ((a2 & ~7L) ||
            (flags & ~(FP_AT_EACCESS | FP_AT_SYMLINK_NOFOLLOW | FP_AT_EMPTY_PATH))) {
            res = -FP_EINVAL;
            break;
        }
        if (!upath) { res = -FP_EFAULT; break; }
        if (upath[0] == '\0' && !(flags & FP_AT_EMPTY_PATH)) {
            res = -FP_ENOENT;
            break;
        }
        if (fake_proc_meta(upath) && !(flags & FP_AT_EMPTY_PATH)) {
            /* synthesized files are regular 0444: readable, not writable/exec */
            res = ((int)a2 & (2 | 1)) ? -FP_EACCES : 0;
            break;
        }
        if ((flags & FP_AT_EMPTY_PATH) && upath && upath[0] == '\0') {
            if (a0 < 0) { res = -FP_EBADF; break; }
            if (use2) {
                res = fp_sc4(FP_NR_faccessat2, a0, a1, a2, a3);
                if (res != -FP_ENOSYS) break;
            }
            res = access_fd_fallback((int)a0, a2, flags);
            break;
        }
        int follow = !(flags & FP_AT_SYMLINK_NOFOLLOW);
        int rc = fp_translate_path((int)a0, upath, follow,
                                   s->host1, s->guest1, &special, s);
        if (rc < 0) { res = rc; break; }
        if (fake_proc_meta(s->guest1)) {
            res = ((int)a2 & (2 | 1)) ? -FP_EACCES : 0;
            break;
        }
        if (g_cfg->resolv_override && fp_strcmp(s->guest1, "/etc/resolv.conf") == 0 &&
            android_compat_host_override(s->guest1, s->host2)) {
            res = access_host(use2, s->host2, a2, flags);
        } else {
            res = access_host(use2, s->host1, a2, flags);
        }
        if (res < 0 && (res == -FP_ENOENT || res == -FP_EACCES)) {
            if (android_compat_host_override(s->guest1, s->host2))
                res = access_host(use2, s->host2, a2, flags);
            else if (fp_is_virtual_bind_parent(s->guest1))
                res = 0;
        }
        break;
    }

    case FP_NR_readlinkat: {
        const char *upath = (const char *)a1;
        if (upath && upath[0] == '\0') {
            long n = fp_sc4(FP_NR_readlinkat, a0, a1, (long)s->scratch, FP_PATH_MAX - 1);
            if (n < 0) { res = n; break; }
            s->scratch[n] = '\0';
            const char *g = host_link_to_guest(s->scratch, (int)a0, s);
            res = write_readlink_str(g ? g : s->scratch, (char *)a2, (size_t)a3);
            break;
        }
        int rc = fp_translate_path((int)a0, upath, 0, s->host1, s->guest1, &special, s);
        if (rc < 0) { res = rc; break; }
        if (special == FP_SPECIAL_PROC_EXE) {
            fp_vroot_strip(g_state.guest_exe, s->host1, FP_PATH_MAX);
            res = write_readlink_str(s->host1, (char *)a2, (size_t)a3);
            break;
        }
        if (special == FP_SPECIAL_PROC_ROOT) {
            res = write_readlink_str("/", (char *)a2, (size_t)a3);
            break;
        }
        if (special == FP_SPECIAL_PROC_CWD) {
            fp_cwd_get(s->scratch, FP_PATH_MAX);
            fp_vroot_strip(s->scratch, s->host1, FP_PATH_MAX);
            res = write_readlink_str(s->host1, (char *)a2, (size_t)a3);
            break;
        }
        if (special == FP_SPECIAL_PROC_FD) {
            long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                            (long)s->scratch, FP_PATH_MAX - 1);
            if (n < 0) { res = n; break; }
            s->scratch[n] = '\0';
            int fdnum = trailing_fd_number(s->guest1);
            const char *g = host_link_to_guest(s->scratch, fdnum, s);
            res = write_readlink_str(g ? g : s->scratch, (char *)a2, (size_t)a3);
            break;
        }
        if (g_cfg->link2symlink) {
            long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                            (long)s->scratch, FP_PATH_MAX - 1);
            if (n < 0) { res = n; break; }
            s->scratch[n] = '\0';
            if (fp_strstr(s->scratch, "/.fp.l2s.") != NULL) {
                res = -FP_EINVAL;
                break;
            }
            res = write_readlink_str(s->scratch, (char *)a2, (size_t)a3);
            break;
        }
        res = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1, a2, a3);
        break;
    }
    case FP_NR_mkdirat: {
        int rc = fp_translate_path((int)a0, (const char *)a1, 0, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        /* Capture the pre-mkdir whiteout state: after a successful mkdir
         * the new upper dir exists, so gone() (upper wins) can no longer
         * report it.  A recreated dir over a whiteout is opaque: its
         * former lower children must stay deleted. */
        int had_wh = g_cfg->overlay_lower[0] && fp_overlay_gone(s->guest1);
        res = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)s->host1, a2);
        if (res == 0) {
            fp_dircache_invalidate();
            if (g_cfg->overlay_lower[0]) {
                (void)fp_overlay_clear_whiteout(s->guest1);
                if (had_wh) (void)fp_overlay_mark_opaque(s->guest1);
            }
        }
        break;
    }

    case FP_NR_unlinkat: {
        int rc = fp_translate_path((int)a0, (const char *)a1, 0, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        if (fp_is_mountpoint(s->guest1)) { res = -FP_EBUSY; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        if (g_cfg->overlay_lower[0]) {
            int dr = fp_overlay_delete_lower(s->guest1, (int)a2);
            if (dr > 0) { fp_dircache_invalidate(); res = 0; break; }
            if (dr < 0) { res = dr; break; }
        }
        res = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, a2);
        if (res == -FP_ENOTEMPTY && g_cfg->link2symlink && (a2 & FP_AT_REMOVEDIR)) {
            long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host1,
                              FP_O_RDONLY | FP_O_DIRECTORY | FP_O_NOFOLLOW, 0);
            if (dfd >= 0) {
                int only_l2s = 1, any_l2s = 0;
                for (;;) {
                    long dn = fp_sc3(FP_NR_getdents64, dfd, (long)s->scratch, FP_PATH_MAX);
                    if (dn < 0) { only_l2s = 0; break; }
                    if (dn == 0) break;
                    size_t off = 0;
                    while (off + 20 <= (size_t)dn) {
                        struct fp_linux_dirent64 *de = (struct fp_linux_dirent64 *)(s->scratch + off);
                        size_t rl = de->d_reclen;
                        if (rl < 20 || off + rl > (size_t)dn) { only_l2s = 0; break; }
                        if (fp_strcmp(de->d_name, ".") != 0 && fp_strcmp(de->d_name, "..") != 0) {
                            if (rl >= 28 && fp_strncmp(de->d_name, ".fp.l2s.", 8) == 0) any_l2s = 1;
                            else { only_l2s = 0; break; }
                        }
                        off += rl;
                    }
                    if (!only_l2s) break;
                }
                if (only_l2s && any_l2s && fp_sc3(FP_NR_lseek, dfd, 0, FP_SEEK_SET) == 0) {
                    for (;;) {
                        long dn = fp_sc3(FP_NR_getdents64, dfd, (long)s->scratch, FP_PATH_MAX);
                        if (dn <= 0) break;
                        size_t off = 0;
                        while (off + 20 <= (size_t)dn) {
                            struct fp_linux_dirent64 *de = (struct fp_linux_dirent64 *)(s->scratch + off);
                            size_t rl = de->d_reclen;
                            if (rl < 20 || off + rl > (size_t)dn) break;
                            if (rl >= 28 && fp_strncmp(de->d_name, ".fp.l2s.", 8) == 0)
                                fp_sc3(FP_NR_unlinkat, dfd, (long)de->d_name, 0);
                            off += rl;
                        }
                    }
                    res = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, a2);
                }
                fp_sc1(FP_NR_close, dfd);
            }
        }
        if (res == 0) {
            fp_dircache_invalidate();
            if (g_cfg->overlay_lower[0]) (void)fp_overlay_whiteout(s->guest1);
        }
        break;
    }

    case FP_NR_mknodat: {
        int rc = fp_translate_path((int)a0, (const char *)a1, 0, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc4(FP_NR_mknodat, FP_AT_FDCWD, (long)s->host1, a2, a3);
        if (res == 0) { fp_dircache_invalidate(); if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest1); }
        break;
    }

    case FP_NR_renameat:
    case FP_NR_renameat2: {
        uint32_t rflags = (nr == FP_NR_renameat2) ? (uint32_t)a4 : 0;
        /* Kernel do_renameat2 validates flags before any lookup:
         * unknown bits, and EXCHANGE combined with NOREPLACE or
         * WHITEOUT, are EINVAL. */
        if (nr == FP_NR_renameat2 &&
            ((rflags & ~7U) != 0 || ((rflags & 2U) != 0 && (rflags & 5U) != 0))) {
            res = -FP_EINVAL;
            break;
        }
        if ((rflags & 4U) != 0) {
            /* Pre-6.0 kernels EPERM whiteout creation without
             * CAP_MKNOD before parent resolution; 6.0+ exempt the
             * internal whiteout mknod from the capability check and
             * the host kernel decides.  capget is not in the syscall
             * registry and traps under guest seccomp, so read CapEff
             * from /proc/self/status. */
            long urc = fp_sc6(FP_NR_uname, (long)s->scratch, 0, 0, 0, 0, 0);
            int major = 99;
            if (urc == 0) {
                const char *rel = s->scratch + 130; /* utsname.release */
                major = 0;
                while (*rel >= '0' && *rel <= '9') {
                    major = major * 10 + (*rel - '0');
                    rel++;
                }
            }
            if (major < 6) {
                unsigned long long eff = 0;
                long ofd = fp_sc4(FP_NR_openat, FP_AT_FDCWD,
                                  (long)"/proc/self/status", FP_O_RDONLY, 0);
                if (ofd >= 0) {
                    long total = 0;
                    const char *p = NULL;
                    while (total < FP_PATH_MAX - 1) {
                        long chunk = fp_sc3(FP_NR_read, ofd,
                                            (long)(s->scratch + total),
                                            FP_PATH_MAX - 1 - total);
                        if (chunk <= 0) break;
                        total += chunk;
                        s->scratch[total] = '\0';
                        p = fp_strstr(s->scratch, "CapEff:");
                        if (p) break;
                    }
                    fp_sc1(FP_NR_close, ofd);
                    if (p) {
                        p += 7;
                        while (*p == ' ' || *p == '\t') p++;
                        while ((*p >= '0' && *p <= '9') ||
                               (*p >= 'a' && *p <= 'f') ||
                               (*p >= 'A' && *p <= 'F')) {
                            unsigned d = (*p <= '9') ? (unsigned)(*p - '0')
                                                     : (unsigned)((*p | 32) - 'a' + 10);
                            eff = (eff << 4) | d;
                            p++;
                        }
                    }
                }
                if (!(eff & (1ULL << 27))) { res = -FP_EPERM; break; }
            }
        }
        {
            /* Kernel resolves both parents (filename_parent) before
             * looking up the source: a non-directory newdirfd answers
             * ENOTDIR even when the source is missing. */
            if ((int)a2 != FP_AT_FDCWD) {
                struct fp_stat pst;
                long prc = fp_sc2(FP_NR_fstat, a2, (long)&pst);
                if (prc != 0) { res = prc; break; }
                if (!FP_S_ISDIR(pst.st_mode)) {
                    if (FP_S_ISLNK(pst.st_mode)) {
                        char fdlink[64];
                        fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%ld", a2);
                        prc = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                     (long)fdlink, (long)&pst, 0);
                        if (prc != 0) { res = prc; break; }
                    }
                    if (!FP_S_ISDIR(pst.st_mode)) { res = -FP_ENOTDIR; break; }
                }
            }
        }
        /* Overlay rename source must be copied up first (mode 8): a
         * read-mode translation would hand the kernel the lower path and
         * rename (or fail on) the lower object instead of the upper copy. */
        int ov_saved_src = fp_overlay_mode();
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(8);
        int rc = fp_translate_path((int)a0, (const char *)a1, 0, s->host1, s->guest1, NULL, s);
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_src);
        if (rc < 0) { res = rc; break; }
        if (fp_is_mountpoint(s->guest1)) { res = -FP_EBUSY; break; }
        fp_strcpy(s->xhost1, s->host1);
        fp_strcpy(s->xguest1, s->guest1);
        /* EXCHANGE needs the destination copied up too (mode 8); plain
         * replacement uses mode 11 so the victim is never copied up. */
        { int ov_saved = fp_overlay_mode(); if (g_cfg->overlay_lower[0]) fp_overlay_set_write((rflags & 2U) ? 8 : 11); rc = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s); if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved); }
        if (rc < 0) { res = rc; break; }
        if (fp_is_mountpoint(s->guest2)) { res = -FP_EBUSY; break; }
        fp_strcpy(s->host1, s->xhost1);
        fp_strcpy(s->guest1, s->xguest1);
        if ((rflags & 4U) == 0) {
            /* Kernel order (do_renameat2): both parents are resolved by
             * the translates above, then the source is looked up
             * (ENOENT if missing) before NOREPLACE destination
             * existence is tested below.  WHITEOUT renames skip these
             * pre-checks so the host kernel decides (its whiteout
             * creation can answer EPERM after the lookups). */
            if (g_cfg->overlay_lower[0] && fp_overlay_gone(s->guest1)) { res = -FP_ENOENT; break; }
            {
                struct fp_stat sst;
                long r1 = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                                 (long)&sst, FP_AT_SYMLINK_NOFOLLOW);
                if (r1 != 0) {
                    long r2 = -FP_ENOENT;
                    int lo_ok = 0;
                    if (g_cfg->overlay_lower[0] &&
                        fp_snprintf(s->scratch, FP_PATH_MAX, "%s%s",
                                    g_cfg->overlay_lower, s->guest1) < FP_PATH_MAX) {
                        r2 = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                    (long)s->scratch, (long)&sst,
                                    FP_AT_SYMLINK_NOFOLLOW);
                        lo_ok = (r2 == 0);
                    }
                    if (!lo_ok) {
                        res = (r1 == -FP_ENOENT && g_cfg->overlay_lower[0]) ? r2 : r1;
                        break;
                    }
                }
            }
        }
        long ro = ro_deny(s->guest1);
        if (!ro) ro = ro_deny(s->guest2);
        if (ro) { res = ro; break; }
        if (g_cfg->overlay_lower[0] && (rflags & 3U)) {
            /* NOREPLACE/EXCHANGE act on the merged view: a whiteout-only or
             * lower-only destination is not the host upper path the kernel
             * renameat2 would see, so decide visibility here. */
            int dst_visible = 0;
            if (!fp_overlay_gone(s->guest2)) {
                struct fp_stat dst_st;
                if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                           (long)&dst_st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                    dst_visible = 1;
                } else if (fp_snprintf(s->scratch, FP_PATH_MAX, "%s%s",
                                       g_cfg->overlay_lower, s->guest2) < FP_PATH_MAX &&
                           fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                                  (long)&dst_st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                    dst_visible = 1;
                }
            }
            if ((rflags & 1U) && dst_visible) { res = -FP_EEXIST; break; }
            if ((rflags & 2U) && !dst_visible) { res = -FP_ENOENT; break; }
        }
        if (g_cfg->overlay_lower[0] && (rflags & 3U) == 0 &&
            fp_strcmp(s->guest1, s->guest2) != 0 &&
            !fp_overlay_gone(s->guest2)) {
            /* (Self-rename excluded: rename(dir, dir) is a no-op success
             * natively, even for a non-empty directory.) */
            /* Plain rename onto a lower-only (or mixed) destination: mode
             * 11 hands the kernel the upper path, which is missing there,
             * so type/emptiness conflicts against the lower object would
             * never be reported.  Check them against the merged view. */
            struct fp_stat src_st, up_st, lo_st;
            int have_up = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                                 (long)&up_st, FP_AT_SYMLINK_NOFOLLOW) == 0;
            int have_lo = 0;
            if (fp_snprintf(s->scratch, FP_PATH_MAX, "%s%s",
                            g_cfg->overlay_lower, s->guest2) < FP_PATH_MAX)
                have_lo = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                                 (long)&lo_st, FP_AT_SYMLINK_NOFOLLOW) == 0;
            if ((have_up || have_lo) &&
                fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                       (long)&src_st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                int src_dir = FP_S_ISDIR(src_st.st_mode) != 0;
                int dst_dir = have_up ? FP_S_ISDIR(up_st.st_mode) != 0
                                      : FP_S_ISDIR(lo_st.st_mode) != 0;
                if (!src_dir && dst_dir) { res = -FP_EISDIR; break; }
                if (src_dir && !dst_dir) { res = -FP_ENOTDIR; break; }
                if (src_dir && dst_dir) {
                    int nonempty = 0;
                    if (have_up) {
                        long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host2,
                                          FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
                        if (dfd >= 0) {
                            /* Scratch buffers, not stack: these arrays
                             * inflated every dispatch frame by ~4.5 KiB. */
                            char *dbuf = s->ov_data;
                            long rn;
                            while (!nonempty &&
                                   (rn = fp_sc3(FP_NR_getdents64, dfd, (long)dbuf,
                                                (long)FP_PATH_MAX)) > 0) {
                                for (long off = 0;
                                     off + (long)sizeof(struct fp_linux_dirent64) <= rn;) {
                                    struct fp_linux_dirent64 *de =
                                        (struct fp_linux_dirent64 *)(dbuf + off);
                                    if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                                        off + (long)de->d_reclen > rn)
                                        break;
                                    const char *nm = de->d_name;
                                    if (fp_strcmp(nm, ".") != 0 && fp_strcmp(nm, "..") != 0 &&
                                        fp_strcmp(nm, ".fp-wh") != 0) {
                                        nonempty = 1;
                                        break;
                                    }
                                    off += (long)de->d_reclen;
                                }
                            }
                            fp_sc1(FP_NR_close, dfd);
                        }
                    }
                    if (!nonempty && have_lo) {
                        /* Lower children still visible through the merged
                         * destination (not whiteouted) block the rename. */
                        if (fp_snprintf(s->scratch, FP_PATH_MAX, "%s%s",
                                        g_cfg->overlay_lower, s->guest2) < FP_PATH_MAX) {
                            long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->scratch,
                                              FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
                            if (dfd >= 0) {
                                char *dbuf = s->ov_data;
                                char *child = s->xguest1;  /* fp_overlay_gone uses ov_tmp1/ov_tmp2 internally */
                                long rn;
                                while (!nonempty &&
                                       (rn = fp_sc3(FP_NR_getdents64, dfd, (long)dbuf,
                                                    (long)FP_PATH_MAX)) > 0) {
                                    for (long off = 0;
                                         off + (long)sizeof(struct fp_linux_dirent64) <= rn;) {
                                        struct fp_linux_dirent64 *de =
                                            (struct fp_linux_dirent64 *)(dbuf + off);
                                        if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                                            off + (long)de->d_reclen > rn)
                                            break;
                                        const char *nm = de->d_name;
                                        if (fp_strcmp(nm, ".") != 0 &&
                                            fp_strcmp(nm, "..") != 0 &&
                                            fp_snprintf(child, FP_PATH_MAX, "%s/%s",
                                                        s->guest2, nm) < FP_PATH_MAX &&
                                            !fp_overlay_gone(child)) {
                                            nonempty = 1;
                                            break;
                                        }
                                        off += (long)de->d_reclen;
                                    }
                                }
                                fp_sc1(FP_NR_close, dfd);
                            }
                        }
                    }
                    if (nonempty) { res = -FP_ENOTEMPTY; break; }
                }
            }
        }
        if (nr == FP_NR_renameat2) {
            res = fp_sc5(FP_NR_renameat2, FP_AT_FDCWD, (long)s->host1,
                         FP_AT_FDCWD, (long)s->host2, a4);
            /* Plain renameat2(flags=0) is exactly renameat(2); never emulate
             * NOREPLACE/EXCHANGE/WHITEOUT with a non-atomic or overwriting call. */
            if (res == -FP_ENOSYS && a4 == 0)
                res = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
                             FP_AT_FDCWD, (long)s->host2);
        } else {
            res = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1, FP_AT_FDCWD, (long)s->host2);
        }
        if (res == 0) {
            fp_dircache_invalidate();
            if (g_cfg->overlay_lower[0]) {
                (void)fp_overlay_clear_whiteout(s->guest2);
                /* Destination dir: children of the old lower destination
                 * must stay hidden under the moved-in tree.  When
                 * lower/<dst> is a directory, mark dst opaque instead of
                 * clearing; otherwise drop stale markers.  EXCHANGE
                 * applies the same rule to the source side. */
                {
                    struct fp_stat rst;
                    char *lop = s->ov_tmp1;
                    int dst_dir = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                                         (long)&rst, FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                                  (rst.st_mode & 0170000U) == 0040000U;
                    int lo_dst_dir = 0;
                    if (dst_dir &&
                        fp_snprintf(lop, FP_PATH_MAX, "%s%s",
                                    g_cfg->overlay_lower, s->guest2) < FP_PATH_MAX)
                        lo_dst_dir = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                            (long)lop, (long)&rst,
                                            FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                                     ((rst.st_mode & 0170000U) == 0040000U ||
                                      (rst.st_mode & 0170000U) == 0120000U);
                    if (lo_dst_dir)
                        (void)fp_overlay_mark_opaque(s->guest2);
                    else
                        (void)fp_overlay_clear_opaque(s->guest2);
                    if (rflags & 2U) {
                        int src_dir = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                             (long)s->host1, (long)&rst,
                                             FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                                      (rst.st_mode & 0170000U) == 0040000U;
                        int lo_src_dir = 0;
                        if (src_dir &&
                            fp_snprintf(lop, FP_PATH_MAX, "%s%s",
                                        g_cfg->overlay_lower,
                                        s->guest1) < FP_PATH_MAX)
                            lo_src_dir = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                                (long)lop, (long)&rst,
                                                FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                                         ((rst.st_mode & 0170000U) == 0040000U ||
                                          (rst.st_mode & 0170000U) == 0120000U);
                        if (lo_src_dir)
                            (void)fp_overlay_mark_opaque(s->guest1);
                        else
                            (void)fp_overlay_clear_opaque(s->guest1);
                    }
                }
                /* EXCHANGE leaves a real object at the source path (the
                 * destination's old one); whiteouting it would hide the
                 * swapped-in file.  Plain rename must whiteout the source. */
                if ((rflags & 2U) == 0 && fp_strcmp(s->guest1, s->guest2) != 0)
                    (void)fp_overlay_whiteout(s->guest1);
            }
        }
        break;
    }

    case FP_NR_symlinkat: {
        int rc = fp_translate_path((int)a1, (const char *)a2, 0, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc3(FP_NR_symlinkat, a0, FP_AT_FDCWD, (long)s->host1);
        if (res == 0) { fp_dircache_invalidate(); if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest1); }
        break;
    }

    case FP_NR_linkat: {
        static volatile uint32_t g_l2s_seq = 0;
        /* linkat(fd, "", AT_FDCWD, newpath, AT_EMPTY_PATH) names an O_TMPFILE
         * fd: the old path is a bare fd, so translate only the new path. */
        if ((a4 & FP_AT_EMPTY_PATH) && a1 && ((const char *)a1)[0] == '\0') {
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                int ov = fd_overlay_upper_path(a0, s);
                if (ov < 0) { res = ov; break; }
                if (ov == 1) {
                    /* Link the upper copy, never the lower inode.  The
                     * destination translate clobbers host1, so park the
                     * source path in xhost1 across it (same pattern as
                     * the path-form branch below). */
                    fp_strcpy(s->xhost1, s->host1);
                    fp_strcpy(s->xguest1, s->guest1);
                    int ov_saved_e2 = fp_overlay_mode();
                    if (g_cfg->overlay_lower[0]) fp_overlay_set_write(10);
                    int rc2 = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s);
                    if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_e2);
                    if (rc2 < 0) { res = rc2; break; }
                    long ro2 = ro_deny(s->guest2);
                    if (ro2) { res = ro2; break; }
                    fp_strcpy(s->host1, s->xhost1);
                    fp_strcpy(s->guest1, s->xguest1);
                    res = fp_sc5(FP_NR_linkat, FP_AT_FDCWD, (long)s->host1,
                                 FP_AT_FDCWD, (long)s->host2,
                                 a4 & FP_AT_SYMLINK_FOLLOW);
                    if ((res == -FP_EACCES || res == -FP_EPERM) &&
                        g_cfg->link2symlink) {
                        /* Same emulation as the path-form branch: Android
                         * storage refuses hardlinks, guest-visible result
                         * is a symlink to the (upper) source guest path. */
                        struct fp_stat st_old;
                        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                                   (long)&st_old, FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                            FP_S_ISREG(st_old.st_mode))
                            res = fp_sc3(FP_NR_symlinkat, (long)s->guest1,
                                         FP_AT_FDCWD, (long)s->host2);
                    }
                    if (res == 0) {
                        fp_dircache_invalidate();
                        if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest2);
                    }
                    break;
                }
            }
            int ov_saved_e = fp_overlay_mode();
            if (g_cfg->overlay_lower[0]) fp_overlay_set_write(10);
            int rc = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s);
            if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_e);
            if (rc < 0) { res = rc; break; }
            long ro = ro_deny(s->guest2);
            if (ro) { res = ro; break; }
            res = fp_sc5(FP_NR_linkat, a0, a1, FP_AT_FDCWD, (long)s->host2, a4);
            if (res == 0) {
                fp_dircache_invalidate();
                if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest2);
            }
            break;
        }
        int follow = (a4 & FP_AT_SYMLINK_FOLLOW) != 0;
        /* Source: copy it up first (mode 1) so a lower-only object links
         * from its upper copy, never from the lower tree.  Destination:
         * mode 10 (creation destination: upper parents materialised,
         * whiteout-only names allowed, lower-only names -EEXIST). */
        int ov_saved_src = fp_overlay_mode();
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(1);
        int rc = fp_translate_path((int)a0, (const char *)a1, follow, s->host1, s->guest1, NULL, s);
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_src);
        if (rc < 0) { res = rc; break; }
        long ro_src = ro_deny(s->guest1);
        if (ro_src) { res = ro_src; break; }
        fp_strcpy(s->xhost1, s->host1);
        fp_strcpy(s->xguest1, s->guest1);
        { int ov_saved = fp_overlay_mode(); if (g_cfg->overlay_lower[0]) fp_overlay_set_write(10); rc = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s); if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved); }
        if (rc < 0) { res = rc; break; }
        fp_strcpy(s->host1, s->xhost1);
        fp_strcpy(s->guest1, s->xguest1);
        long ro = ro_deny(s->guest2);
        if (ro) { res = ro; break; }
        res = fp_sc5(FP_NR_linkat, FP_AT_FDCWD, (long)s->host1, FP_AT_FDCWD, (long)s->host2, a4);
        if ((res == -FP_EACCES || res == -FP_EPERM) && !g_cfg->link2symlink) {
            /* Android app storage refuses hardlinks across its FUSE/SELinux
             * boundary; package managers then report a cryptic EACCES. */
            static int hinted = 0;
            if (!__atomic_exchange_n(&hinted, 1, __ATOMIC_RELAXED)) {
                static const char hint[] =
                    "fastproot: warning: hardlink failed with EACCES/EPERM on this "
                    "filesystem; hardlink emulation is disabled (--no-link2symlink); "
                    "re-enable with -L/--link2symlink\n";
                fp_sc3(FP_NR_write, 2, (long)hint, sizeof(hint) - 1);
            }
        }
        if ((res == -FP_EACCES || res == -FP_EPERM) && g_cfg->link2symlink &&
            !fp_guest_is_ro_bind(s->guest1)) {
            struct fp_stat st_old, st_new;
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                       (long)&st_new, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                res = -FP_EEXIST;
                break;
            }
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                       (long)&st_old, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                if (FP_S_ISLNK(st_old.st_mode)) {
                    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                                    (long)s->scratch, FP_PATH_MAX - 1);
                    if (n > 0) {
                        s->scratch[n] = '\0';
                        res = fp_sc3(FP_NR_symlinkat, (long)s->scratch, FP_AT_FDCWD, (long)s->host2);
                    } else {
                        res = fp_sc3(FP_NR_symlinkat, (long)s->guest1, FP_AT_FDCWD, (long)s->host2);
                    }
                } else if (FP_S_ISREG(st_old.st_mode)) {
                    const char *hsl = fp_strrchr(s->host1, '/');
                    const char *gsl = fp_strrchr(s->guest1, '/');
                    const char *tsl = fp_strrchr(s->host2, '/');
                    if (hsl && gsl && tsl) {
                        uint32_t seq = __atomic_add_fetch(&g_l2s_seq, 1U, __ATOMIC_RELAXED);
                        long pid = fp_sc0(FP_NR_getpid);
                        size_t hdlen = (size_t)(hsl - s->host1);
                        size_t gdlen = (size_t)(gsl - s->guest1);
                        size_t tdlen = (size_t)(tsl - s->host2);
                        char tag[64], probe[96];
                        fp_snprintf(tag, sizeof(tag), ".fp.l2s.%ld.%u", pid, seq);
                        fp_snprintf(probe, sizeof(probe), ".fp.l2s.probe.%ld.%u",
                                    pid, seq);
                        /* Preflight the target directory before mutating the
                         * source: a permission error on link(2) must not turn
                         * the source into an l2s symlink when the target
                         * directory cannot accept the replacement symlink. */
                        size_t td_ok = 0;
                        if (tdlen + 1 + fp_strlen(probe) < FP_PATH_MAX) {
                            fp_memcpy(s->scratch, s->host2, tdlen);
                            if (tdlen == 0) {
                                s->scratch[0] = '/';
                                td_ok = 1;
                            } else {
                                s->scratch[tdlen] = '/';
                                td_ok = 1;
                            }
                            fp_strcpy(s->scratch + tdlen + td_ok, probe);
                            if (fp_sc3(FP_NR_symlinkat, (long)"x", FP_AT_FDCWD,
                                       (long)s->scratch) == 0) {
                                fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD,
                                       (long)s->scratch, 0);
                            } else {
                                td_ok = 0;
                            }
                        }
                        if (td_ok &&
                            hdlen + 1 + fp_strlen(tag) < FP_PATH_MAX &&
                            gdlen + 1 + fp_strlen(tag) < FP_PATH_MAX) {
                            fp_memcpy(s->scratch, s->host1, hdlen);
                            s->scratch[hdlen] = '/';
                            fp_strcpy(s->scratch + hdlen + 1, tag);
                            fp_memcpy(s->scratch2, s->guest1, gdlen);
                            s->scratch2[gdlen] = '/';
                            fp_strcpy(s->scratch2 + gdlen + 1, tag);
                            if (fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
                                       FP_AT_FDCWD, (long)s->scratch) == 0) {
                                if (fp_sc3(FP_NR_symlinkat, (long)s->scratch2,
                                           FP_AT_FDCWD, (long)s->host1) == 0) {
                                    res = fp_sc3(FP_NR_symlinkat, (long)s->scratch2,
                                                 FP_AT_FDCWD, (long)s->host2);
                                    if (res != 0) {
                                        /* Roll back the source conversion when
                                         * the final link cannot be created. */
                                        (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD,
                                                     (long)s->host1, 0);
                                        (void)fp_sc4(FP_NR_renameat, FP_AT_FDCWD,
                                                     (long)s->scratch, FP_AT_FDCWD,
                                                     (long)s->host1);
                                    }
                                } else {
                                    (void)fp_sc4(FP_NR_renameat, FP_AT_FDCWD,
                                                 (long)s->scratch, FP_AT_FDCWD,
                                                 (long)s->host1);
                                }
                            }
                        }
                    }
                } else {
                    res = -FP_EPERM;
                }
            }
        }
        if (res == 0) {
            fp_dircache_invalidate();
            if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest2);
        }
        break;
    }

    case FP_NR_fchmodat:
    case FP_NR_fchmodat2: {
        int flags = (nr == FP_NR_fchmodat2) ? (int)a3 : 0;
        const char *upath = (const char *)a1;
        if (flags & ~(FP_AT_SYMLINK_NOFOLLOW | FP_AT_EMPTY_PATH)) {
            res = -FP_EINVAL;
            break;
        }
        if (!upath) { res = -FP_EFAULT; break; }
        if (upath[0] == '\0' && !(flags & FP_AT_EMPTY_PATH)) {
            res = -FP_ENOENT;
            break;
        }
        if ((flags & FP_AT_EMPTY_PATH) && upath[0] == '\0') {
            if (a0 < 0) { res = -FP_EBADF; break; }
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                int ov = fd_overlay_upper_path(a0, s);
                if (ov < 0) { res = ov; break; }
                if (ov == 1) {
                    if (nr == FP_NR_fchmodat2 && fp_have(FP_FEAT_FCHMODAT2)) {
                        res = fp_sc4(FP_NR_fchmodat2, FP_AT_FDCWD, (long)s->host1,
                                     a2, flags & FP_AT_SYMLINK_NOFOLLOW);
                        if (res != -FP_ENOSYS) break;
                    }
                    if (flags & FP_AT_SYMLINK_NOFOLLOW) { res = -FP_EOPNOTSUPP; break; }
                    res = fp_sc3(FP_NR_fchmodat, FP_AT_FDCWD, (long)s->host1, a2);
                    break;
                }
            }
            if (nr == FP_NR_fchmodat2 && fp_have(FP_FEAT_FCHMODAT2)) {
                res = fp_sc4(FP_NR_fchmodat2, a0, a1, a2, a3);
                if (res != -FP_ENOSYS) break;
            }
            res = fchmod_fd_fallback((int)a0, a2, flags);
            break;
        }
        int follow = !(flags & FP_AT_SYMLINK_NOFOLLOW);
        int rc = fp_translate_path((int)a0, upath, follow, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        if (nr == FP_NR_fchmodat2 && fp_have(FP_FEAT_FCHMODAT2)) {
            /* Native fchmodat2 also owns the symlink EOPNOTSUPP case. */
            res = fp_sc4(FP_NR_fchmodat2, FP_AT_FDCWD, (long)s->host1, a2, a3);
            if (res != -FP_ENOSYS) break;
        }
        if (!follow) {
            struct fp_stat st;
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1, (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                FP_S_ISLNK(st.st_mode)) {
                res = -FP_EOPNOTSUPP;
                break;
            }
        }
        res = fp_sc3(FP_NR_fchmodat, FP_AT_FDCWD, (long)s->host1, a2);
        break;
    }
    case FP_NR_fchownat: {
        const char *upath = (const char *)a1;
        if ((a4 & FP_AT_EMPTY_PATH) && upath && upath[0] == '\0') {
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                int ov = fd_overlay_upper_path(a0, s);
                if (ov < 0) { res = ov; break; }
                if (ov == 1) {
                    res = g_cfg->fake_id0
                              ? fake_fchown(a0)
                              : fp_sc5(FP_NR_fchownat, FP_AT_FDCWD, (long)s->host1,
                                       a2, a3, a4 & FP_AT_SYMLINK_NOFOLLOW);
                    break;
                }
            }
            res = g_cfg->fake_id0 ? fake_fchown(a0)
                                  : fp_sc5(FP_NR_fchownat, a0, a1, a2, a3, a4);
            break;
        }
        int follow = !(a4 & FP_AT_SYMLINK_NOFOLLOW);
        int rc = fp_translate_path((int)a0, upath, follow, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        if (g_cfg->fake_id0) {
            struct fp_stat st;
            res = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                         (long)&st, follow ? 0 : FP_AT_SYMLINK_NOFOLLOW);
        } else {
            res = fp_sc5(FP_NR_fchownat, FP_AT_FDCWD, (long)s->host1, a2, a3, a4);
        }
        break;
    }

    case FP_NR_utimensat: {
        const char *upath = (const char *)a1;
        if (!upath || ((a3 & FP_AT_EMPTY_PATH) && upath[0] == '\0')) {
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                int ov = fd_overlay_upper_path(a0, s);
                if (ov < 0) { res = ov; break; }
                if (ov == 1) {
                    res = fp_sc4(FP_NR_utimensat, FP_AT_FDCWD, (long)s->host1, a2,
                                 a3 & ~FP_AT_EMPTY_PATH);
                    break;
                }
            }
            res = fp_sc4(FP_NR_utimensat, a0, a1, a2, a3);
            break;
        }
        int follow = !(a3 & FP_AT_SYMLINK_NOFOLLOW);
        int rc = fp_translate_path((int)a0, upath, follow, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc4(FP_NR_utimensat, FP_AT_FDCWD, (long)s->host1, a2, a3);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc4(FP_NR_utimensat, FP_AT_FDCWD, (long)fb, a2, a3);
        }
        break;
    }
    case FP_NR_ftruncate: {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
        res = fp_sc2(FP_NR_ftruncate, a0, a1);
        break;
    }
    case FP_NR_truncate: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, 1, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc2(FP_NR_truncate, (long)s->host1, a1);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc2(FP_NR_truncate, (long)fb, a1);
        }
        break;
    }

    case FP_NR_statfs: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, 1, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        res = fp_sc2(FP_NR_statfs, (long)s->host1, a1);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc2(FP_NR_statfs, (long)fb, a1);
        }
        break;
    }

    case FP_NR_getxattr:
    case FP_NR_lgetxattr: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, nr == FP_NR_getxattr, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        res = fp_sc4(nr, (long)s->host1, a1, a2, a3);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc4(nr, (long)fb, a1, a2, a3);
        }
        break;
    }

    case FP_NR_setxattr:
    case FP_NR_lsetxattr: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, nr == FP_NR_setxattr, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc5(nr, (long)s->host1, a1, a2, a3, a4);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc5(nr, (long)fb, a1, a2, a3, a4);
        }
        break;
    }

    case FP_NR_listxattr:
    case FP_NR_llistxattr: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, nr == FP_NR_listxattr, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        res = fp_sc3(nr, (long)s->host1, a1, a2);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc3(nr, (long)fb, a1, a2);
        }
        break;
    }

    case FP_NR_removexattr:
    case FP_NR_lremovexattr: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, nr == FP_NR_removexattr, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc2(nr, (long)s->host1, a1);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc2(nr, (long)fb, a1);
        }
        break;
    }

    case FP_NR_fsetxattr: {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
        {
            int ov = fd_overlay_upper_path(a0, s);
            if (ov < 0) { res = ov; break; }
            if (ov == 1) {
                res = fp_sc5(FP_NR_setxattr, (long)s->host1, a1, a2, a3, a4);
                break;
            }
        }
        res = fp_sc5(FP_NR_fsetxattr, a0, a1, a2, a3, a4);
        break;
    }
    case FP_NR_fremovexattr: {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
        {
            int ov = fd_overlay_upper_path(a0, s);
            if (ov < 0) { res = ov; break; }
            if (ov == 1) {
                res = fp_sc2(FP_NR_removexattr, (long)s->host1, a1);
                break;
            }
        }
        res = fp_sc2(FP_NR_fremovexattr, a0, a1);
        break;
    }

    case FP_NR_inotify_add_watch: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a1, 1, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        res = fp_sc3(FP_NR_inotify_add_watch, a0, (long)s->host1, a2);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc3(FP_NR_inotify_add_watch, a0, (long)fb, a2);
        }
        break;
    }

    case FP_NR_chdir: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, 1, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        struct fp_stat st;
        const char *host = s->host1;
        long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0);
        if (sr < 0) {
            host = compat_fallback_host(sr, s->guest1, 1, s);
            if (!host) { res = sr; break; }
            sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0);
            if (sr < 0) { res = sr; break; }
        }
        if (!FP_S_ISDIR(st.st_mode)) { res = -FP_ENOTDIR; break; }
        long cr = fp_sc1(FP_NR_chdir, (long)host);
        if (cr < 0) { res = cr; break; }
        if (!fp_in_vfork_child()) fp_cwd_set(s->guest1);
        res = 0;
        break;
    }

    case FP_NR_fchdir: {
        /* A tracked directory names a guest path even when its host target is
         * scratch; detranslating the host path would lose it (and EACCES). */
        if (fp_vdir_guest((int)a0, s->guest1, FP_PATH_MAX)) {
            long cr = fp_sc1(FP_NR_fchdir, a0);
            if (cr < 0) { res = cr; break; }
            if (!fp_in_vfork_child()) fp_cwd_set(s->guest1);
            res = 0;
            break;
        }
        char fdlink[48];
        fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", (int)a0);
        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)fdlink,
                        (long)s->host1, FP_PATH_MAX - 1);
        if (n < 0) {
            /* A closed fd has no /proc entry: report EBADF like fchdir(2),
             * but only pay for the extra check on this rare path. */
            if (n == -FP_ENOENT && fp_sc2(FP_NR_fcntl, a0, FP_F_GETFD) < 0)
                res = -FP_EBADF;
            else
                res = n;
            break;
        }
        s->host1[n] = '\0';
        /* Only a guest-visible directory may become the cwd: a raw host path
         * leaking through a dirfd would escape the rootfs view. */
        const char *g = NULL;
        if (fp_detranslate_path(s->host1, s->guest2) == 0)
            g = s->guest2;
        else
            g = fp_compat_guest_for_host(s->host1, s->guest2, FP_PATH_MAX);
        if (!g) { res = -FP_EACCES; break; }
        long cr = fp_sc1(FP_NR_fchdir, a0);
        if (cr < 0) { res = cr; break; }
        if (!fp_in_vfork_child()) fp_cwd_set(g);
        res = 0;
        break;
    }

    case FP_NR_chroot: {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, 1, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        struct fp_stat st;
        const char *host = s->host1;
        long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0);
        if (sr < 0) {
            host = compat_fallback_host(sr, s->guest1, 1, s);
            if (!host) { res = sr; break; }
            sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0);
            if (sr < 0) { res = sr; break; }
        }
        if (!FP_S_ISDIR(st.st_mode)) { res = -FP_ENOTDIR; break; }
        if (!(g_cfg->fake_id0 && g_state.euid == 0)) { res = -FP_EPERM; break; }
        fp_virtual_root_set(s->guest1);
        fp_cwd_set(s->guest1);
        fp_memset(g_dirfd_safe, 0, sizeof(g_dirfd_safe));
        res = 0;
        break;
    }
    case FP_NR_bind:
    case FP_NR_connect:
        res = handle_unix_sock_addr(nr, a0, (const struct fp_sockaddr_un *)a1, a2, s);
        break;

    case FP_NR_sendto: {
        const struct fp_sockaddr_un *ua = (const struct fp_sockaddr_un *)a4;
        struct fp_sockaddr_un kaddr;
        uint32_t klen = 0;
        int pin_fd = -1;
        long tr = prepare_unix_sock_addr_any(ua, a5, &kaddr, &klen, &pin_fd, s);
        if (tr < 0) { res = tr; break; }
        if (tr == 0) {
            res = fp_sc6(FP_NR_sendto, a0, a1, a2, a3, a4, a5);
            break;
        }
        long ab = abstract_autobind(a0);
        if (ab < 0) {
            if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
            res = ab;
            break;
        }
        res = fp_sc6(FP_NR_sendto, a0, a1, a2, a3, (long)&kaddr, (long)klen);
        if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
        break;
    }

    case FP_NR_sendmsg:
        res = sock_sendmsg_one(a0, a1, a2, s);
        break;
    case FP_NR_getsockname:
    case FP_NR_getpeername:
        res = handle_get_sock_name(nr, a0, (struct fp_sockaddr_un *)a1, (uint32_t *)a2, s);
        break;

    case FP_NR_accept:
    case FP_NR_accept4:
        res = handle_accept(nr, a0, a1, a2, a3, s);
        break;

    case FP_NR_recvfrom:
        res = handle_recvfrom(a0, a1, a2, a3, a4, a5, s);
        break;

    case FP_NR_recvmsg:
        res = sock_recvmsg_one(a0, a1, a2, s, 0);
        break;

    case FP_NR_sendmmsg: {
        struct fp_mmsghdr *arr = (struct fp_mmsghdr *)a1;
        uint32_t vlen = (uint32_t)a2;   /* kernel vlen is unsigned int */
        res = 0;
        for (uint32_t i = 0; i < vlen; i++) {
            struct fp_msghdr lh;
            if (copy_from_guest(&lh, &arr[i].msg_hdr, sizeof(lh)) < 0) {
                res = i ? (long)i : -FP_EFAULT;
                break;
            }
            long r = sock_sendmsg_one(a0, (long)&lh, a3, s);
            if (r < 0) { if (i == 0) res = r; break; }
            unsigned int ml = (unsigned int)r;
            if (copy_to_guest(&arr[i].msg_len, &ml, sizeof(ml)) < 0) {
                res = i ? (long)i : -FP_EFAULT;
                break;
            }
            res = (long)i + 1;
        }
        break;
    }

    case FP_NR_recvmmsg: {
        struct fp_mmsghdr *arr = (struct fp_mmsghdr *)a1;
        uint32_t vlen = (uint32_t)a2;
        /* The timeout is copied and validated up front: the kernel faults
         * a bad timespec pointer with -EFAULT before any receive. */
        int have_deadline = 0;
        uint64_t deadline_ns = 0;
        if (a4) {
            struct fp_timespec ts, now;
            if (copy_from_guest(&ts, (const void *)a4, sizeof(ts)) < 0) {
                res = -FP_EFAULT;
                break;
            }
            if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) {
                res = -FP_EINVAL;
                break;
            }
            if (fp_sc3(FP_NR_clock_gettime, 1, (long)&now, 0) < 0) {
                res = -FP_EINVAL;
                break;
            }
            uint64_t now_ns = (uint64_t)now.tv_sec * 1000000000ULL +
                              (uint64_t)now.tv_nsec;
            uint64_t rel_ns = ts.tv_sec > 10000000000L
                ? UINT64_MAX
                : (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
            deadline_ns = (UINT64_MAX - now_ns < rel_ns) ? UINT64_MAX
                                                         : now_ns + rel_ns;
            have_deadline = 1;
        }
        /* O_NONBLOCK sockets never wait: a ppoll here would block a
         * nonblocking caller (and hang forever with a NULL timeout). */
        int sock_nonblock = 0;
        {
            long fl2 = fp_sc3(FP_NR_fcntl, a0, FP_F_GETFL, 0);
            if (fl2 >= 0 && (fl2 & FP_O_NONBLOCK)) sock_nonblock = 1;
        }
        res = 0;
        for (uint32_t i = 0; i < vlen; i++) {
            struct fp_msghdr lh;
            if (copy_from_guest(&lh, &arr[i].msg_hdr, sizeof(lh)) < 0) {
                res = i ? (long)i : -FP_EFAULT;
                break;
            }
            /* MSG_WAITFORONE: only the first receive blocks, later ones are
             * nonblocking.  Without it every element blocks (bounded by the
             * deadline when a timeout was given). */
            long fl = a3 & ~(long)FP_MSG_WAITFORONE;
            if (i > 0 && (a3 & FP_MSG_WAITFORONE)) fl |= FP_MSG_DONTWAIT;
            int dontwait_eff = (fl & FP_MSG_DONTWAIT) || sock_nonblock;
            long r;
            if (!dontwait_eff && have_deadline) {
                /* Try a ready datagram first (a {0,0} timeout must still
                 * drain what is already queued), then wait out the
                 * remaining budget; expiry returns the count so far.
                 * A ppoll wakeup that finds no datagram (spurious, or a
                 * racing consumer took it) loops back into ppoll with
                 * the recomputed budget instead of failing EAGAIN. */
                int done = 0;
                r = sock_recvmsg_one(a0, (long)&lh, fl | FP_MSG_DONTWAIT, s, 1);
                while (r == -FP_EAGAIN && !done) {
                    struct { int fd; short events; short revents; } pfd;
                    struct fp_timespec now;
                    if (fp_sc3(FP_NR_clock_gettime, 1, (long)&now, 0) < 0) {
                        res = i ? (long)i : -FP_EAGAIN;
                        done = 1;
                        break;
                    }
                    uint64_t now_ns = (uint64_t)now.tv_sec * 1000000000ULL +
                                      (uint64_t)now.tv_nsec;
                    if (now_ns >= deadline_ns) {
                        res = (long)i;
                        done = 1;
                        break;
                    }
                    /* arm64 has no poll(2); ppoll(73) with the remaining
                     * budget as a relative timespec is the deadline wait. */
                    struct fp_timespec rem;
                    uint64_t rem_ns = deadline_ns - now_ns;
                    rem.tv_sec = (long)(rem_ns / 1000000000ULL);
                    rem.tv_nsec = (long)(rem_ns % 1000000000ULL);
                    pfd.fd = (int)a0;
                    pfd.events = 1;   /* POLLIN */
                    pfd.revents = 0;
                    long pr = fp_sc5(FP_NR_ppoll, (long)&pfd, 1, (long)&rem, 0, 0);
                    if (pr == 0) { res = (long)i; done = 1; break; }
                    if (pr < 0) {
                        /* recvmmsg with a timeout is not restarted by signals (signal(7)): report -EINTR (or partial count) instead of swallowing it and sleeping to the deadline. */
                        res = i ? (long)i : pr;
                        done = 1;
                        break;
                    }
                    r = sock_recvmsg_one(a0, (long)&lh, fl | FP_MSG_DONTWAIT, s, 1);
                }
                if (done) break;
                if (r < 0) { res = i ? (long)i : r; break; }
            } else {
                r = sock_recvmsg_one(a0, (long)&lh, fl, s, 1);
                if (r < 0) { res = i ? (long)i : r; break; }
            }
            struct fp_mmsghdr tmp;
            fp_memset(&tmp, 0, sizeof(tmp));
            fp_memcpy(&tmp.msg_hdr, &lh, sizeof(lh));
            tmp.msg_len = (unsigned int)r;
            if (copy_to_guest(&arr[i], &tmp, sizeof(tmp)) < 0) {
                res = i ? (long)i : -FP_EFAULT;
                break;
            }
            res = (long)i + 1;
        }
        break;
    }

    case FP_NR_ioctl: {
        uint32_t req = (uint32_t)a1;
        void *arg = (void *)a2;
        if (req == FP_TCGETS2 || req == FP_TCSETS2 ||
            req == FP_TCSETSW2 || req == FP_TCSETSF2) {
            res = ioctl_termios2((long)a0, req, arg);
            break;
        }
        if (req == FP_TIOCGSID) {
            res = fp_sc3(FP_NR_ioctl, a0, (long)req, a2);
            if (res == -FP_EACCES && arg) {
                long sid = fp_sc1(FP_NR_getsid, 0);
                if (sid < 0) { res = sid; break; }
                int v = (int)sid;
                res = copy_to_guest(arg, &v, sizeof(v));
            }
            break;
        }
        res = fp_sc3(FP_NR_ioctl, a0, (long)req, a2);
        break;
    }

    case FP_NR_socket:
        /* Android denies NETLINK_AUDIT to app uids. Report the errno a kernel
         * without audit support returns, which shadow-utils and libaudit treat
         * as "no audit" and carry on (EACCES aborts every useradd). */
        if (a0 == FP_AF_NETLINK && (a1 & FP_SOCK_TYPE_MASK) == FP_SOCK_RAW &&
            a2 == FP_NETLINK_AUDIT) {
            res = -FP_EPROTONOSUPPORT;
            break;
        }
        res = fp_sc6(nr, a0, a1, a2, a3, a4, a5);
        break;
    default:
        res = fp_sc6(nr, a0, a1, a2, a3, a4, a5);
        break;
    }

    fp_scratch_release(s);
    return res;
}

static int overlay_write_syscall(long nr, long a2)
{
    if (nr == FP_NR_openat || nr == FP_NR_openat2) {
        uint64_t fl = 0;
        if (nr == FP_NR_openat) {
            fl = (uint64_t)a2;
        } else if (copy_from_guest(&fl, (const void *)a2, sizeof(fl)) != 0) {
            return 2;
        }
        int wr = (fl & (FP_O_WRONLY | FP_O_RDWR | FP_O_TRUNC | FP_O_APPEND)) != 0;
        int cr = (fl & FP_O_CREAT) != 0;
        if (cr && (fl & FP_O_EXCL)) return 5;
        if (cr) return 3;
        if (wr) return 4;
        return 2;
    }
    switch (nr) {
    case FP_NR_unlinkat:
        return (a2 & FP_AT_REMOVEDIR) ? 7 : 9;
    case FP_NR_renameat:
    case FP_NR_renameat2:
        return 8;
    case FP_NR_mkdirat:
    case FP_NR_symlinkat:
    case FP_NR_linkat:
    case FP_NR_mknodat:
        return 10;
    case FP_NR_fchmodat:
    case FP_NR_fchmodat2:
    case FP_NR_fchownat:
    case FP_NR_utimensat:
    case FP_NR_truncate:
    case FP_NR_fchmod:
    case FP_NR_fchown:
    case FP_NR_ftruncate:
    case FP_NR_setxattr:
    case FP_NR_lsetxattr:
    case FP_NR_fsetxattr:
    case FP_NR_removexattr:
    case FP_NR_lremovexattr:
    case FP_NR_fremovexattr:
        return 1;
    default:
        return 0;
    }
}

static long dispatch_syscall(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                             struct fp_ucontext *uc)
{
    int ov = g_cfg->overlay_lower[0] != 0;
    int saved_ov_mode = ov ? fp_overlay_mode() : 0;
    if (ov)
        fp_overlay_set_write(overlay_write_syscall(nr, a2));
    long r = dispatch_syscall_inner(nr, a0, a1, a2, a3, a4, a5, uc);
    if (ov)
        fp_overlay_set_write(saved_ov_mode);
    return r;
}

long fp_dispatch_raw(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return dispatch_syscall(nr, a0, a1, a2, a3, a4, a5, NULL);
}

long fp_dispatch_raw_uc(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                        struct fp_ucontext *uc) {
    return dispatch_syscall(nr, a0, a1, a2, a3, a4, a5, uc);
}

extern long fp_dispatch_on_stack(long nr, long a0, long a1, long a2,
                                 long a3, long a4, long a5, uintptr_t new_sp);
extern long fp_dispatch_on_stack_uc(long nr, long a0, long a1, long a2,
                                    long a3, long a4, long a5,
                                    uintptr_t new_sp, struct fp_ucontext *uc);

long fp_svc_dispatch(uint64_t *regs, uint64_t resume_pc) {
    (void)resume_pc;
    long r;
    FpScratch *stk = fp_scratch_acquire();
    if (stk) {
        uintptr_t new_sp = ((uintptr_t)(stk->stack_pad + sizeof(stk->stack_pad))) & ~15ULL;
        r = fp_dispatch_on_stack((long)regs[8],
                                 (long)regs[0], (long)regs[1], (long)regs[2],
                                 (long)regs[3], (long)regs[4], (long)regs[5],
                                 new_sp);
        fp_scratch_release(stk);
    } else {
        r = dispatch_syscall((long)regs[8],
                             (long)regs[0], (long)regs[1], (long)regs[2],
                             (long)regs[3], (long)regs[4], (long)regs[5], NULL);
    }
    return r;
}

long fp_preload_dispatch(long a0, long a1, long a2, long a3, long a4, long a5, long nr) {
    return dispatch_syscall(nr, a0, a1, a2, a3, a4, a5, NULL);
}
/* Absolute size of the dispatch frame (classic SIGSTKSZ ~8 KiB + slack).
 * Deliberately not scaled by page size: an active altstack below this cannot
 * hold the frame on any kernel. */

static void replay_guest_sigsys(const struct fp_siginfo *info, void *uctx) {
    void *fn = __atomic_load_n(&g_guest_sigsys_fn, __ATOMIC_ACQUIRE);
    if (fn && (uintptr_t)fn > 1)
        ((void (*)(int, const struct fp_siginfo *, void *))fn)(FP_SIGSYS, info, uctx);
}

/* Set while guest_sigsys_default_kill issues its raw syscalls: a host
 * (Android) seccomp trap of those handler-local calls lands back here with
 * call_ip outside the gate and no trap tag.  Without the guard this handler
 * recursed into the kill path forever.  The trapped internal call is
 * answered as a no-op success; the exit_group fallback still terminates. */

static void guest_sigsys_default_kill(void) {
    struct fp_k_sigaction dfl;
    fp_memset(&dfl, 0, sizeof(dfl));
    /* Gate-mediated calls execute with svc ip inside the gate page, which
     * the seccomp filter ALLOWs even from handler context: resetting
     * SIGSYS to SIG_DFL and signalling ourselves makes the kernel
     * terminate the process BY SIGSYS (WIFSIGNALED), like a native
     * disposition.  Cached pid: getpid may be the very syscall the guest
     * filter trapped.  A host filter that traps even gate calls answers
     * ENOSYS (handler gate branch); fall back to SIGKILL, then raw
     * exit_group (guarded by g_sigsys_kill_active against re-entry). */
    __atomic_store_n(&g_sigsys_kill_active, 1U, __ATOMIC_RELEASE);
    (void)fp_sc4(FP_NR_rt_sigaction, FP_SIGSYS, (long)&dfl, 0, 8);
    /* In a vfork child g_proc_pid is the PARENT's pid (shared memory,
     * refreshed only on the private-mm fork path): signalling it would
     * kill the parent.  Ask the kernel for our own pid there; the cached
     * value is kept elsewhere because getpid may be the trapped nr. */
    long self = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : g_proc_pid;
    if (self > 0) {
        (void)fp_sc2(FP_NR_kill, self, FP_SIGSYS);
        (void)fp_sc2(FP_NR_kill, self, FP_SIGKILL);
    }
    for (;;)
        (void)fp_raw_sc6(FP_NR_exit_group, 128 + FP_SIGSYS, 0, 0, 0, 0, 0);
}

/* Guest rt_sigprocmask without process_vm_* (guest seccomp may block it):
 * let the host kernel copy/validate the guest pointers and apply the request
 * atomically, then clear the runtime-owned SIGSYS bit from the real mask.
 * This preserves native error ordering (EFAULT before EINVAL, invalid how
 * ignored for a pure query) and leaves exactly the guest-requested mask in
 * place, minus SIGSYS, without an old-mask restore window. */
static long guest_rt_sigprocmask_fallback(int how, long setp, long oldp,
                                           uint64_t *newmask);

static long guest_rt_sigprocmask_safe(int how, long setp, long oldp,
                                       uint64_t *newmask) {
    const uint64_t sigsys_bit = 1ULL << (FP_SIGSYS - 1);
    uint64_t nv = 0;
    long cr = copy_from_guest(&nv, (const void *)setp, 8);
    if (cr == -FP_EFAULT) return -FP_EFAULT;
    if (cr != 0)
        return guest_rt_sigprocmask_fallback(how, setp, oldp, newmask);
    if (how != FP_SIG_BLOCK && how != FP_SIG_UNBLOCK && how != FP_SIG_SETMASK)
        return -FP_EINVAL;
    uint64_t clean = nv & ~sigsys_bit;
    /* Let the kernel copy oldp directly after applying `clean`: it remains
     * fault-safe, preserves the native mask-applied-then-EFAULT behavior, and
     * avoids a second process_vm call that a guest filter could block. */
    long r = fp_sc4(FP_NR_rt_sigprocmask, how, (long)&clean, oldp, 8);
    uint64_t cur = 0;
    long q = fp_sc4(FP_NR_rt_sigprocmask, FP_SIG_BLOCK, 0L, (long)&cur, 8);
    if (q == 0 && newmask) *newmask = cur & ~sigsys_bit;
    return r < 0 ? r : q;
}

static long guest_rt_sigprocmask_fallback(int how, long setp, long oldp,
                                           uint64_t *newmask) {
    const uint64_t sigsys_bit = 1ULL << (FP_SIGSYS - 1);
    if (!setp)
        return fp_sc4(FP_NR_rt_sigprocmask, how, 0L, oldp, 8);
    long r = fp_sc4(FP_NR_rt_sigprocmask, how, setp, oldp, 8);
    uint64_t cur = 0;
    uint64_t sigsys_only = sigsys_bit;
    (void)fp_sc4(FP_NR_rt_sigprocmask, FP_SIG_UNBLOCK, (long)&sigsys_only, 0L, 8);
    long q = fp_sc4(FP_NR_rt_sigprocmask, FP_SIG_BLOCK, 0L, (long)&cur, 8);
    if (q < 0) return r < 0 ? r : q;
    if (newmask) *newmask = cur & ~sigsys_bit;
    return r;
}

static long guest_rt_sigprocmask(int how, long setp, long oldp, uint64_t *newmask) {
    if (!setp) return fp_sc4(FP_NR_rt_sigprocmask, how, 0L, oldp, 8);
    if (!fp_guest_seccomp_active())
        return guest_rt_sigprocmask_safe(how, setp, oldp, newmask);
    return guest_rt_sigprocmask_fallback(how, setp, oldp, newmask);
}

void fp_sigsys_handler(int sig, struct fp_siginfo *info, void *uctx) {
    (void)sig;
    struct fp_ucontext *uc = (struct fp_ucontext *)uctx;

    if (!info || info->si_code != FP_SYS_SECCOMP) {
        replay_guest_sigsys(info, uctx);
        return;
    }
    uint16_t tag = (uint16_t)(info->si_errno & 0xffff);
    long nr = (long)uc->regs[8];
    uintptr_t call_ip = (uintptr_t)info->fp_si_call_addr;

    /* Gate membership is tested BEFORE the trap tag: an Android host
     * seccomp trap of an already-gated syscall carries no FP_TRAP_TAG, so
     * the tag test would misclassify it as foreign (and, with a guest
     * filter active, take the default-kill path for a runtime-internal
     * syscall, losing the setuid/setgid fake-id handling below). */
    if (call_ip >= g_gate_addr && call_ip < g_gate_addr + g_page_size) {
        /* Host Android app seccomp trapped an already-gated syscall: never recurse */
        switch (nr) {
        case FP_NR_setuid:
        case FP_NR_setgid:
            uc->regs[0] = ((uint32_t)uc->regs[0] == (nr == FP_NR_setuid ? g_cfg->real_uid : g_cfg->real_gid))
                          ? 0ULL : (uint64_t)(-FP_EPERM);
            return;
        case FP_NR_setreuid:
        case FP_NR_setregid:
        case FP_NR_setresuid:
        case FP_NR_setresgid:
        case FP_NR_setfsuid:
        case FP_NR_setfsgid:
        case FP_NR_setgroups:
            uc->regs[0] = (uint64_t)(-FP_EPERM);
            return;
        default:
            uc->regs[0] = (uint64_t)(-FP_ENOSYS);
            return;
        }
    }
    if (__atomic_load_n(&g_sigsys_kill_active, __ATOMIC_ACQUIRE)) {
        /* Internal raw syscall of guest_sigsys_default_kill trapped by a
         * host filter: answer no-op success instead of recursing. */
        uc->regs[0] = 0;
        return;
    }
    if (tag != FP_TRAP_TAG) {
        /* Not our gate trap.  With a guest handler, replay it; with an
         * active guest filter and SIG_DFL, the default action kills; with
         * no guest filter this is a host-policy trap inside the runtime, so
         * answer ENOSYS instead of dying or swallowing the syscall. */
        void *fn = __atomic_load_n(&g_guest_sigsys_fn, __ATOMIC_ACQUIRE);
        if (fn && (uintptr_t)fn > 1) {
            replay_guest_sigsys(info, uctx);
        } else if (!fn && fp_guest_seccomp_active()) {
            guest_sigsys_default_kill();
        } else if (!fn) {
            uc->regs[0] = (uint64_t)(-(long)FP_ENOSYS);
        }
        return;
    }
    if (nr == FP_NR_rt_sigprocmask && (long)uc->regs[3] == 8) {
        uint64_t newmask = uc->uc_sigmask[0];
        long r = guest_rt_sigprocmask((int)uc->regs[0], (long)uc->regs[1],
                                       (long)uc->regs[2], &newmask);
        /* Even an oldp EFAULT can leave the kernel-applied mask changed. */
        if (uc->regs[1]) uc->uc_sigmask[0] = newmask;
        uc->regs[0] = (uint64_t)r;
        return;
    }
    /* Normally dispatch stays on the guest alternate stack: while sp is inside
     * it the kernel refuses to reuse it for a nested signal, so our SIGSYS
     * frame survives. An active altstack smaller than our absolute dispatch
     * requirement (classic SIGSTKSZ ~8 KiB + frame) cannot hold it, so run on
     * the interrupted guest stack instead. The threshold is fixed, not
     * page-derived: a page-sized lower bound would misclassify a small
     * altstack on a 16 KiB kernel. Disabling the altstack first is not an
     * option: sigaltstack() returns EPERM while sp is on it. Instead block
     * maskable signals for the duration, so a nested one cannot land on the
     * altstack and overwrite the frame we are about to leave there; the
     * handler's mask is restored by rt_sigreturn. */
    long r;
    int altstack_active = uc->uc_stack.ss_size != 0 &&
                          !(uc->uc_stack.ss_flags & FP_SS_DISABLE);
    int tight_altstack = altstack_active &&
                         uc->uc_stack.ss_size < FP_ALTSTACK_FRAME_MIN;
    if (tight_altstack) {
        uint64_t maskable_signals = ~(uint64_t)0 & ~(1ULL << (FP_SIGSYS - 1));
        fp_sc4(FP_NR_rt_sigprocmask, 0 /* SIG_BLOCK */,
               (long)&maskable_signals, 0, 8);
        uintptr_t gsp = (uintptr_t)uc->sp & ~(uintptr_t)15;
        r = fp_dispatch_on_stack_uc(nr,
                                    (long)uc->regs[0], (long)uc->regs[1], (long)uc->regs[2],
                                    (long)uc->regs[3], (long)uc->regs[4], (long)uc->regs[5],
                                    gsp, uc);
    } else {
        r = dispatch_syscall(nr,
                             (long)uc->regs[0], (long)uc->regs[1], (long)uc->regs[2],
                             (long)uc->regs[3], (long)uc->regs[4], (long)uc->regs[5], uc);
    }
    if (__atomic_load_n(&g_vfork_active, __ATOMIC_ACQUIRE) == 0)
        fp_diag_trap(nr, r);
    uc->regs[0] = (uint64_t)r;
}

void fp_trap_init(void) {
    g_proc_pid = (int)fp_sc0(FP_NR_getpid);
    runtime_altstack_install(g_runtime_altstack, sizeof(g_runtime_altstack));
    struct fp_k_sigaction sa;
    fp_memset(&sa, 0, sizeof(sa));
    sa.sa_handler_fn = (void *)fp_sigsys_handler;
    sa.sa_flags = FP_SA_SIGINFO | FP_SA_NODEFER | FP_SA_RESTORER | FP_SA_ONSTACK;
    sa.sa_restorer = (void *)fp_rt_sigreturn_trampoline;
    sa.sa_mask = 0;
    fp_sc4(FP_NR_rt_sigaction, FP_SIGSYS, (long)&sa, 0, 8);
    /* A parent may spawn with SIGSYS blocked (Rust blocks it around a small
     * alternate stack); exec preserves the mask, so the handler would never
     * run and the first trapped syscall would kill the child.  The runtime
     * owns this signal: clear it once in every image. */
    uint64_t unblock = 1ULL << (FP_SIGSYS - 1);
    fp_sc4(FP_NR_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8);
}
