#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* Global runtime state */
FpConfig *g_cfg = NULL;
FpProcState g_state;
uint64_t g_gate_addr = FP_GATE_ADDR;
uint64_t g_page_size = 4096;

/* Per-fd link2symlink verdict cache for FP_NR_fstat.  `known` says the fd
 * has been probed via /proc/self/fd/N, `is` records whether that path is an
 * l2s backing; a hit skips readlink+strstr on every later fstat.  Every path
 * that replaces/installs a descriptor clears the affected bits. */
#define FP_L2S_FD_MAX 4096
#define FP_L2S_FD_WORDS (FP_L2S_FD_MAX / 64)
static uint64_t g_l2s_fd_known[FP_L2S_FD_WORDS];
static uint64_t g_l2s_fd_is[FP_L2S_FD_WORDS];
/* close(2) is Tier 0 unless --track-close, so a closed fd can be reused by
 * an untrapped syscall before any clear hook runs: validate the cached
 * verdict against the descriptor's (dev, ino) identity too. */
static uint64_t g_l2s_fd_dev[FP_L2S_FD_MAX];
static uint64_t g_l2s_fd_ino[FP_L2S_FD_MAX];

static void l2s_fd_clear(long fd) {
    if (fd < 0 || fd >= FP_L2S_FD_MAX) return;
    uint32_t w = (uint32_t)fd >> 6;
    uint64_t bit = 1ULL << ((uint32_t)fd & 63U);
    __atomic_fetch_and(&g_l2s_fd_known[w], ~bit, __ATOMIC_RELAXED);
    __atomic_fetch_and(&g_l2s_fd_is[w], ~bit, __ATOMIC_RELAXED);
}

static void l2s_fd_clear_range(uint32_t first, uint32_t last) {
    if (first > last || first >= FP_L2S_FD_MAX) return;
    if (last >= FP_L2S_FD_MAX) last = FP_L2S_FD_MAX - 1;
    uint32_t w0 = first >> 6, w1 = last >> 6;
    for (uint32_t w = w0; w <= w1; w++) {
        uint64_t mask = ~0ULL;
        if (w == w0) mask &= ~0ULL << (first & 63U);
        if (w == w1) {
            uint32_t hi = last & 63U;
            if (hi != 63U) mask &= (1ULL << (hi + 1U)) - 1ULL;
        }
        __atomic_fetch_and(&g_l2s_fd_known[w], ~mask, __ATOMIC_RELAXED);
        __atomic_fetch_and(&g_l2s_fd_is[w], ~mask, __ATOMIC_RELAXED);
    }
}

static void l2s_fd_clear_all(void) {
    for (uint32_t w = 0; w < FP_L2S_FD_WORDS; w++) {
        __atomic_store_n(&g_l2s_fd_known[w], 0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_l2s_fd_is[w], 0ULL, __ATOMIC_RELAXED);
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

static volatile uint32_t g_guest_seccomp_has_trap = 0;

void fp_guest_seccomp_restore(int active, int has_trap) {
    __atomic_store_n(&g_guest_seccomp_installed, active ? 1U : 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_guest_seccomp_has_trap, has_trap ? 1U : 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&g_guest_seccomp_pending, 0U, __ATOMIC_RELEASE);
}

int fp_guest_seccomp_has_trap(void) {
    return __atomic_load_n(&g_guest_seccomp_has_trap, __ATOMIC_ACQUIRE) != 0;
}

/* Does the guest filter at fprog (guest VA) contain a SECCOMP_RET_TRAP
 * return?  A foreign (e.g. Android Zygote) TRAP of a syscall must be
 * answered ENOSYS when the guest filter itself never traps, but must
 * kill like the kernel default when it does -- the handler cannot
 * tell the two apart from the trap alone.  Read failures fail safe
 * toward "has trap" (historical default-kill).  Chunked 64-insn
 * copies through the guest-seccomp-aware copy path. */
static int guest_fprog_has_trap_s(FpScratch *s, uintptr_t fprog) {
    unsigned char hdr[16];
    if (copy_from_guest(hdr, (void *)fprog, sizeof(hdr)) != 0) return 1;
    unsigned int len = (unsigned int)hdr[0] | ((unsigned int)hdr[1] << 8);
    uintptr_t filter = 0;
    fp_memcpy(&filter, hdr + 8, sizeof(filter));
    if (!filter || len == 0 || len > 4096) return 1;
    for (unsigned int off = 0; off < len;) {
        unsigned int chunk = len - off;
        if (chunk > 64) chunk = 64;
        if (copy_from_guest(s->scratch,
                            (void *)(filter + (uintptr_t)off * 8),
                            chunk * 8) != 0)
            return 1;
        for (unsigned int i = 0; i < chunk; i++) {
            const unsigned char *in =
                (const unsigned char *)s->scratch + i * 8;
            unsigned int code = (unsigned int)in[0] | ((unsigned int)in[1] << 8);
            unsigned int k = (unsigned int)in[4] | ((unsigned int)in[5] << 8) |
                             ((unsigned int)in[6] << 16) |
                             ((unsigned int)in[7] << 24);
            if (code == 6 /* BPF_RET */ && (k & 0xffff0000U) == 0x00030000U)
                return 1;
        }
        off += chunk;
    }
    return 0;
}

static int guest_fprog_has_trap(uintptr_t fprog) {
    FpScratch *prev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&prev);
    if (!s) return 1;
    int r = guest_fprog_has_trap_s(s, fprog);
    fp_scratch_release_restore(s, prev);
    return r;
}
/* --- Guest seccomp proxy filter (Phase 0.3 audit) -----------------------
 * The guest filter is installed PROXIED: a prologue ALLOWs syscalls
 * issued from the gate page / loader image (the trap handler's own
 * calls trampoline through the gate and must not be killed/errno'd
 * by a guest allowlist), then the guest's original filter runs
 * unchanged.  One carve-out keeps the W2.5 contract: a large mmap
 * (len >= 16 MiB, e.g. the brk reservation of >= FP_BRK_MIN) falls
 * through to the guest filter, so a deny-large-mmap filter still
 * degrades brk; handler temp mmaps are page-scale and stay allowed.
 * SPEC_ALLOW is added to the install flags so the guest filter cannot
 * silently re-enable SSBD.  NEW_LISTENER installs forward unproxied
 * (a listener fd must name the exact filter the guest expects). */
struct fp_bpf_insn { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };
#define FP_PROXY_MAX_INSNS 4096
#define FP_PROXY_PROLOGUE 32
#define FP_PROXY_MMAP_LEN_MAX 0x01000000U /* 16 MiB, below FP_BRK_MIN */
static struct fp_bpf_insn g_proxy_filter[FP_PROXY_MAX_INSNS];
static volatile uint32_t g_proxy_lock;
static uint64_t g_loader_lo, g_loader_hi; /* cached image range, 0 = unset */

static void proxy_emit_range(struct fp_bpf_insn *p, int *pos, uint64_t lo, uint64_t hi) {
    /* 6 insns: ip in [lo,hi) -> RET ALLOW; else fall through. */
    uint32_t lo32 = (uint32_t)lo;
    uint32_t hi32 = (uint32_t)(hi - 1 < lo ? lo : hi - 1);
    int i = *pos;
    p[i + 0] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 12}; /* LD ip_hi */
    p[i + 1] = (struct fp_bpf_insn){0x05 | 0x10 | 0x00, 0, 4,
                                    (uint32_t)(lo >> 32)};        /* JEQ hi, else out */
    p[i + 2] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 8}; /* LD ip_lo */
    p[i + 3] = (struct fp_bpf_insn){0x05 | 0x30 | 0x00, 0, 2, lo32}; /* JGE lo */
    /* JGE hi_end -> out.  At a 4GiB boundary hi32==0xffffffff and
     * hi32+1 wraps to 0 (always >=, would skip ALLOW): use jt=0 there
     * (fall through to ALLOW; the JGE lo above already bounds below
     * and every 32-bit ip_lo is < 2^32). */
    p[i + 4] = (struct fp_bpf_insn){0x05 | 0x30 | 0x00,
                                     hi32 == 0xffffffffU ? 0 : 1, 0,
                                     hi32 + 1};
    p[i + 5] = (struct fp_bpf_insn){0x06 | 0x00, 0, 0, 0x7fff0000U}; /* ALLOW */
    *pos = i + 6;
}

/* Range of the loader image from /proc/self/maps (VMA pathname == exe).
 * Cached after first successful scan; failures yield [0,0) (the
 * prologue then allows nothing and the guest filter applies as-is). */
static int proxy_loader_range(FpScratch *s, uint64_t *lo_out, uint64_t *hi_out) {
    static int tried;
    if (g_loader_lo) {
        *lo_out = g_loader_lo;
        *hi_out = g_loader_hi;
        return 1;
    }
    if (tried) return 0;
    tried = 1;
    /* No >=512B stack buffer in freestanding code: the exe path goes
     * into the scratch host1 field (maps scan below uses scratch). */
    char *exepath = s->host1;
    long en = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)"/proc/self/exe", (long)exepath,
                     (long)FP_PATH_MAX - 1);
    if (en <= 0) return 0;
    exepath[en] = 0;
    long fd = fp_sc3(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps", FP_O_RDONLY);
    if (fd < 0) return 0;
    char *buf = s->scratch;
    size_t cap = FP_PATH_MAX;
    uint64_t lo = ~0ULL, hi = 0;
    size_t len = 0;
    int eof = 0;
    while (!eof) {
        long n = fp_sc3(FP_NR_read, fd, (long)(buf + len), (long)(cap - len));
        if (n < 0) break;
        if (n == 0) {
            eof = 1;
        }
        len += (size_t)n;
        size_t start = 0;
        for (size_t i = 0; i <= len; i++) {
            if (i == len || buf[i] == '\n') {
                if (i > start) {
                    /* line: lo-hi perms off dev ino pathname */
                    uint64_t v_lo = 0, v_hi = 0;
                    int ok = 1;
                    size_t j = start;
                    for (int part = 0; part < 2 && ok; part++) {
                        uint64_t v = 0;
                        int any = 0;
                        while (j < i && buf[j] != '-' && buf[j] != ' ') {
                            char c = buf[j];
                            int d = (c >= '0' && c <= '9') ? c - '0' :
                                (c >= 'a' && c <= 'f')     ? c - 'a' + 10 :
                                (c >= 'A' && c <= 'F')     ? c - 'A' + 10 :
                                                             -1;
                            if (d < 0) {
                                ok = 0;
                                break;
                            }
                            v = (v << 4) | (uint64_t)d;
                            any = 1;
                            j++;
                        }
                        if (!any) ok = 0;
                        if (part == 0) v_lo = v;
                        else
                            v_hi = v;
                        if (j < i && buf[j] == '-') j++;
                    }
                    if (ok) {
                        /* pathname is the field after ino: find it and
                         * compare with exepath */
                        size_t k = start;
                        int field = 0;
                        while (k < i && field < 5) {
                            while (k < i && buf[k] == ' ') k++;
                            if (k < i && buf[k] != ' ') field++;
                            while (k < i && buf[k] != ' ') k++;
                        }
                        while (k < i && buf[k] == ' ') k++;
                        size_t pl = (size_t)en;
                        if (k + pl == i) {
                            int same = 1;
                            for (size_t t = 0; t < pl; t++)
                                if (buf[k + t] != exepath[t]) {
                                    same = 0;
                                    break;
                                }
                            if (same) {
                                if (v_lo < lo) lo = v_lo;
                                if (v_hi > hi) hi = v_hi;
                            }
                        }
                    }
                }
                start = i + 1;
            }
        }
        if (start) {
            for (size_t t = start; t < len; t++) buf[t - start] = buf[t];
            len -= start;
        }
        if (eof) break;
        if (len >= cap - 4096) break; /* pathological line; stop */
    }
    fp_sc1(FP_NR_close, fd);
    if (hi > lo && lo != ~0ULL) {
        g_loader_lo = lo;
        g_loader_hi = hi;
        *lo_out = lo;
        *hi_out = hi;
        return 1;
    }
    return 0;
}

/* Install guest fprog at gfprog with proxies flags.  Returns kernel r,
 * or -FP_EINVAL when the guest filter + prologue exceeds BPF_MAXINSNS. */
static long guest_seccomp_install_proxy(FpScratch *s, uintptr_t gfprog, long gflags) {
    unsigned char hdr[16];
    if (copy_from_guest(hdr, (void *)gfprog, sizeof(hdr)) != 0) return -FP_EFAULT;
    unsigned int len = (unsigned int)hdr[0] | ((unsigned int)hdr[1] << 8);
    uintptr_t filter = 0;
    fp_memcpy(&filter, hdr + 8, sizeof(filter));
    if (!filter || len == 0 || len > FP_PROXY_MAX_INSNS) return -FP_EINVAL;
    int prologue = 0;
    uint64_t llo = 0, lhi = 0;
    /* Serialize build + first range scan: installs are rare; a bounded
     * spin is fine.  The scan runs under the lock so racing first
     * installs cannot observe a half-published loader range. */
    unsigned spins = 0;
    while (__atomic_exchange_n(&g_proxy_lock, 1U, __ATOMIC_ACQUIRE)) {
        __asm__ __volatile__("yield" ::: "memory");
        if (++spins > 1000000U) return -FP_EBUSY;
    }
    int have_loader = proxy_loader_range(s, &llo, &lhi);
    struct fp_bpf_insn *p = g_proxy_filter;
    int pos = 0;
    /* nr/len pre-check (indices 0..5; IPCHECKS starts at 6):
     *   non-mmap            -> IPCHECKS
     *   mmap, len >= 16MiB  -> GUEST (original filter)
     *   mmap, len <  16MiB  -> IPCHECKS
     * The two GUEST jumps are patched once the prologue length (pos)
     * is known: insn3 jf and insn5 jt both target index pos. */
    p[pos++] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 0};  /* LD nr */
    p[pos++] = (struct fp_bpf_insn){0x05 | 0x10 | 0x00, 0, 4, FP_NR_mmap}; /* JEQ mmap */
    p[pos++] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 28}; /* LD len_hi */
    p[pos++] = (struct fp_bpf_insn){0x05 | 0x10 | 0x00, 0, 0, 0};  /* JEQ 0 (patched) */
    p[pos++] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 24}; /* LD len_lo */
    p[pos++] = (struct fp_bpf_insn){0x05 | 0x30 | 0x00, 0, 0,
                                     FP_PROXY_MMAP_LEN_MAX}; /* JGE max (patched) */
    /* IPCHECKS: gate page + loader image.  The gate page is required:
     * every internal loader syscall trampolines through g_fp_gate
     * (fp_sys.h), so its svc executes at gate ip.  Accepted leak,
     * consistent with the non-sandbox threat model: guest fast-allow
     * syscalls also execute at gate ip and are thereby exempt from
     * the guest filter; handler re-issues of traced syscalls are
     * exempt for the same reason.  The nr/len pre-check above keeps
     * large-mmap semantics (brk degradation) guest-filtered. */
    proxy_emit_range(p, &pos, g_gate_addr, g_gate_addr + g_page_size);
    if (have_loader) {
        /* split at 4GiB boundary if the image straddles it */
        uint64_t mid = (llo & ~0xffffffffULL) + 0x100000000ULL;
        if (lhi > mid && (llo >> 32) != ((lhi - 1) >> 32)) {
            proxy_emit_range(p, &pos, llo, mid);
            proxy_emit_range(p, &pos, mid, lhi);
        } else {
            proxy_emit_range(p, &pos, llo, lhi);
        }
    }
    prologue = pos;
    p[3].jf = (uint8_t)(prologue - 4);
    p[5].jt = (uint8_t)(prologue - 6);
    if ((unsigned int)prologue + len > FP_PROXY_MAX_INSNS) {
        __atomic_store_n(&g_proxy_lock, 0U, __ATOMIC_RELEASE);
        return -FP_EINVAL;
    }
    for (unsigned int off = 0; off < len;) {
        unsigned int chunk = len - off;
        if (chunk > 64) chunk = 64;
        if (copy_from_guest(&p[prologue + off], (void *)(filter + (uintptr_t)off * 8),
                            chunk * 8) != 0) {
            __atomic_store_n(&g_proxy_lock, 0U, __ATOMIC_RELEASE);
            return -FP_EFAULT;
        }
        off += chunk;
    }
    struct fp_sock_fprog_bits { uint16_t len; uint16_t pad; void *filter; } pf;
    pf.len = (uint16_t)(prologue + len);
    pf.pad = 0;
    pf.filter = p;
    /* SPEC_ALLOW (4) so the guest filter cannot re-enable SSBD; TSYNC and
     * other guest flags pass through.  Retry without SPEC_ALLOW if the
     * kernel refuses it (pre-4.17 or seccomp restrictions). */
    long r = fp_sc3(FP_NR_seccomp, 1, gflags | 4L, (long)&pf);
    if (r == -FP_EINVAL && (gflags & 4L) == 0)
        r = fp_sc3(FP_NR_seccomp, 1, gflags, (long)&pf);
    __atomic_store_n(&g_proxy_lock, 0U, __ATOMIC_RELEASE);
    return r;
}

/* The handler runs asynchronously and only needs the guest function pointer.
 * Publish it separately with an atomic store so a concurrent guest
 * rt_sigaction() cannot tear or race the unlocked handler read. */
static void *volatile g_guest_sigsys_fn = NULL;

/* Virtualized brk heap (2 GiB anonymous reservation, committed/released
 * on demand; the reservation itself costs only VA).  On hosts where a
 * 2 GiB reservation is refused (low overcommit/VA limits), degrade to
 * 256 MiB and then 32 MiB instead of failing brk outright. */
#define FP_BRK_MAX (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define FP_BRK_MID (256ULL * 1024ULL * 1024ULL)
#define FP_BRK_MIN (32ULL * 1024ULL * 1024ULL)
static uintptr_t g_brk_base = 0;
static uintptr_t g_brk_cur = 0;
static uintptr_t g_brk_committed = 0;
static uintptr_t g_brk_limit = 0;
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
        static const uintptr_t sizes[3] = { FP_BRK_MAX, FP_BRK_MID, FP_BRK_MIN };
        long p = -1;
        for (int i = 0; i < 3; i++) {
            p = fp_sc6(FP_NR_mmap, 0, (long)sizes[i],
                       FP_PROT_NONE, FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
            if (p >= 0) {
                g_brk_limit = sizes[i];
                break;
            }
        }
        if (p < 0) {
            brk_lock_release();
            return 0;
        }
        g_brk_base = (uintptr_t)p;
        g_brk_cur = g_brk_base;
        g_brk_committed = g_brk_base;
    }
    if (req == 0 || req < g_brk_base || req > g_brk_base + g_brk_limit) {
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
    if (copy_to_guest(buf, str, n) < 0) return -FP_EFAULT;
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

/* Per-thread altstacks for shared-VM clone children (CLONE_THREAD and raw
 * CLONE_VM).  Each pool slot records the child tid returned by clone; a
 * later allocation reuses the mapping once kill(tid, 0) answers -ESRCH, so
 * a long-lived process creating threads sequentially (pthread_create, Go,
 * Rust) does not leak 128 KiB of VA/RSS per thread.  States: 0 = free,
 * -1 = claim in progress, >0 = owner tid. */
#define FP_THR_ALT_SLOTS 256
static struct {
    unsigned char *asp;
    volatile long tgid;
    volatile long tid;
} g_thr_alts[FP_THR_ALT_SLOTS];
#define FP_UNPOOLED_ALT_SLOTS 128
static struct {
    unsigned char *asp;
    volatile long tgid;
    volatile long tid;
} g_unpooled_alts[FP_UNPOOLED_ALT_SLOTS];

static int thr_alt_owner_dead(long tg, long t, long my_tgid) {
    if (tg <= 0 || t <= 0) return 0;
    long r = fp_sc3(FP_NR_tgkill, tg, t, 0);
    return r == -FP_ESRCH || (r == -FP_EPERM && tg != my_tgid);
}

/* Calibrate tgkill against ourselves before trusting ESRCH/EPERM
 * verdicts from it: a guest seccomp filter that fakes tgkill errors
 * must never make live altstack owners look dead. */
static int thr_alt_kill_ok(long my_tgid) {
    long my_tid = fp_sc0(FP_NR_gettid);
    return fp_sc3(FP_NR_tgkill, my_tgid, my_tid, 0) == 0;
}

/* Release one unpooled slot: claim it (tid -> -1), unmap its altstack
 * and publish it empty.  Aborted/forked slots used to keep asp != NULL
 * with tid == 0, which neither claim nor track would ever reuse. */
static void unpooled_slot_release(int i) {
    long t = __atomic_load_n(&g_unpooled_alts[i].tid, __ATOMIC_ACQUIRE);
    if (!__atomic_compare_exchange_n(&g_unpooled_alts[i].tid, &t, -1L, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    unsigned char *a = g_unpooled_alts[i].asp;
    if (a) {
        fp_sc2(FP_NR_munmap, (long)a, FP_RUNTIME_ALTSTACK_SIZE);
        g_unpooled_alts[i].asp = NULL;
    }
    __atomic_store_n(&g_unpooled_alts[i].tgid, 0L, __ATOMIC_RELAXED);
    __atomic_store_n(&g_unpooled_alts[i].tid, 0L, __ATOMIC_RELEASE);
}

static void thr_altstack_track_unpooled(unsigned char *asp, long child_tid,
                                        long child_tgid) {
    if (!asp) return;
    long my_tgid = fp_sc0(FP_NR_getpid);
    int kill_ok = 0;
    for (int i = 0; i < FP_UNPOOLED_ALT_SLOTS; i++) {
        long t = __atomic_load_n(&g_unpooled_alts[i].tid, __ATOMIC_ACQUIRE);
        if (t < 0) continue;
        if (t > 0) {
            if (!kill_ok) kill_ok = thr_alt_kill_ok(my_tgid);
            if (!kill_ok) continue;
            long tg = __atomic_load_n(&g_unpooled_alts[i].tgid, __ATOMIC_RELAXED);
            if (!thr_alt_owner_dead(tg, t, my_tgid)) continue;
        }
        if (!__atomic_compare_exchange_n(&g_unpooled_alts[i].tid, &t, -1L, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        unsigned char *old = g_unpooled_alts[i].asp;
        if (old) fp_sc2(FP_NR_munmap, (long)old, FP_RUNTIME_ALTSTACK_SIZE);
        g_unpooled_alts[i].asp = asp;
        __atomic_store_n(&g_unpooled_alts[i].tgid, child_tgid, __ATOMIC_RELAXED);
        __atomic_store_n(&g_unpooled_alts[i].tid, child_tid, __ATOMIC_RELEASE);
        return;
    }
}

static unsigned char *thr_altstack_claim(int *slot_out) {
    *slot_out = -1;
    long my_tgid = fp_sc0(FP_NR_getpid);
    int kill_ok = 0;
    for (int i = 0; i < FP_THR_ALT_SLOTS; i++) {
        long t = __atomic_load_n(&g_thr_alts[i].tid, __ATOMIC_ACQUIRE);
        if (t == 0) {
            if (!__atomic_compare_exchange_n(&g_thr_alts[i].tid, &t, -1L, 0,
                                             __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
        } else if (t > 0) {
            if (!kill_ok) kill_ok = thr_alt_kill_ok(my_tgid);
            long tg = __atomic_load_n(&g_thr_alts[i].tgid, __ATOMIC_RELAXED);
            if (!kill_ok || !thr_alt_owner_dead(tg, t, my_tgid))
                continue; /* live, unknown, or seccomp-denied probe */
            if (!__atomic_compare_exchange_n(&g_thr_alts[i].tid, &t, -1L, 0,
                                             __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
        } else {
            continue; /* claim in progress */
        }
        unsigned char *a = g_thr_alts[i].asp;
        if (!a) {
            long m = fp_sc6(FP_NR_mmap, 0, FP_RUNTIME_ALTSTACK_SIZE,
                            FP_PROT_READ | FP_PROT_WRITE,
                            FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
            if (m <= 0) {
                __atomic_store_n(&g_thr_alts[i].tgid, 0L, __ATOMIC_RELAXED);
                __atomic_store_n(&g_thr_alts[i].tid, 0L, __ATOMIC_RELEASE);
                return NULL;
            }
            a = (unsigned char *)m;
            g_thr_alts[i].asp = a;
        }
        *slot_out = i;
        return a;
    }
    /* Pool full of live owners: reclaim a dead tracked unpooled mapping
     * (slot encodes FP_THR_ALT_SLOTS + index) instead of leaking a fresh
     * 128 KiB mapping per extra thread.  Ownerless burned slots
     * (tid == 0 with a mapping left by an abort/fork) are reused
     * directly -- the frame copy overwrites the stale contents. */
    for (int i = 0; i < FP_UNPOOLED_ALT_SLOTS; i++) {
        long t = __atomic_load_n(&g_unpooled_alts[i].tid, __ATOMIC_ACQUIRE);
        if (t < 0) continue;
        if (t > 0) {
            if (!kill_ok) kill_ok = thr_alt_kill_ok(my_tgid);
            long tg = __atomic_load_n(&g_unpooled_alts[i].tgid, __ATOMIC_RELAXED);
            if (!kill_ok || !thr_alt_owner_dead(tg, t, my_tgid)) continue;
        }
        /* Claim first, read asp only while holding tid == -1:
         * unpooled_slot_release() munmaps and NULLs asp under the
         * same claim (tid -> -1 ... -> 0), so a pre-CAS asp read
         * could return a mapping already unmapped by a concurrent
         * release.  A NULL under our claim means the slot was just
         * released: hand it back and move on. */
        if (!__atomic_compare_exchange_n(&g_unpooled_alts[i].tid, &t, -1L, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        unsigned char *a = g_unpooled_alts[i].asp;
        if (!a) {
            __atomic_store_n(&g_unpooled_alts[i].tgid, 0L, __ATOMIC_RELAXED);
            __atomic_store_n(&g_unpooled_alts[i].tid, 0L, __ATOMIC_RELEASE);
            continue;
        }
        *slot_out = FP_THR_ALT_SLOTS + i;
        return a;
    }
    return NULL;
}

static void thr_altstack_commit(int slot, long child_tid, long child_tgid) {
    if (slot >= 0 && slot < FP_THR_ALT_SLOTS) {
        __atomic_store_n(&g_thr_alts[slot].tgid, child_tgid, __ATOMIC_RELAXED);
        __atomic_store_n(&g_thr_alts[slot].tid, child_tid, __ATOMIC_RELEASE);
    } else if (slot >= FP_THR_ALT_SLOTS &&
               slot < FP_THR_ALT_SLOTS + FP_UNPOOLED_ALT_SLOTS) {
        int i = slot - FP_THR_ALT_SLOTS;
        __atomic_store_n(&g_unpooled_alts[i].tgid, child_tgid, __ATOMIC_RELAXED);
        __atomic_store_n(&g_unpooled_alts[i].tid, child_tid, __ATOMIC_RELEASE);
    }
}

static void thr_altstack_abort(int slot) {
    if (slot >= 0 && slot < FP_THR_ALT_SLOTS) {
        __atomic_store_n(&g_thr_alts[slot].tgid, 0L, __ATOMIC_RELAXED);
        __atomic_store_n(&g_thr_alts[slot].tid, 0L, __ATOMIC_RELEASE);
    } else if (slot >= FP_THR_ALT_SLOTS &&
               slot < FP_THR_ALT_SLOTS + FP_UNPOOLED_ALT_SLOTS) {
        /* Unmap and clear: leaving asp set with tid == 0 burned the
         * slot for both claim and track forever. */
        unpooled_slot_release(slot - FP_THR_ALT_SLOTS);
    }
}
static void thr_altstack_after_fork(void) {
    uintptr_t sp;
    __asm__ __volatile__("mov %0, sp" : "=r"(sp));
    for (int i = 0; i < FP_THR_ALT_SLOTS; i++) {
        __atomic_store_n(&g_thr_alts[i].tgid, 0L, __ATOMIC_RELAXED);
        __atomic_store_n(&g_thr_alts[i].tid, 0L, __ATOMIC_RELEASE);
    }
    for (int i = 0; i < FP_UNPOOLED_ALT_SLOTS; i++) {
        unsigned char *a = g_unpooled_alts[i].asp;
        if (a) {
            uintptr_t lo = (uintptr_t)a;
            uintptr_t hi = lo + FP_RUNTIME_ALTSTACK_SIZE;
            /* A forking thread >256 uses an unpooled altstack as its live
             * handler stack; the child resumes on it, so unmapping it would
             * fault.  Leave it mapped and ownerless (tid=0) so claim/track
             * can reuse the slot. */
            if (sp < lo || sp >= hi) {
                fp_sc2(FP_NR_munmap, (long)a, FP_RUNTIME_ALTSTACK_SIZE);
                g_unpooled_alts[i].asp = NULL;
            }
        }
        __atomic_store_n(&g_unpooled_alts[i].tgid, 0L, __ATOMIC_RELAXED);
        __atomic_store_n(&g_unpooled_alts[i].tid, 0L, __ATOMIC_RELEASE);
    }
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
                        (fp_strcmp(de->d_name, ".fp-wh") == 0 ||
                         fp_strcmp(de->d_name, ".fp-cu") == 0));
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


static int dev_has_explicit_bind(void) {
    for (uint32_t i = 0; i < g_cfg->nbinds; i++)
        if (g_cfg->binds[i].glen == 4 &&
            fp_strcmp(g_cfg->binds[i].guest, "/dev") == 0)
            return 1;
    return 0;
}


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

/* Build one dirent in the scratch staging buffer and publish it with
 * copy_to_guest: a guest buffer whose later pages are unmapped answers
 * -EFAULT (or a short partial count) instead of faulting the loader. */
static long emit_dirent_to_guest(void *buf, size_t off, FpScratch *s,
                                 uint64_t ino, int64_t doff, uint16_t reclen,
                                 uint8_t dtype, const char *name, size_t nlen) {
    long er = emit_guest_dirent(s->dent_stage, 0, ino, doff, reclen, dtype,
                                name, nlen);
    if (er < 0) return er;
    return copy_to_guest((char *)buf + off, s->dent_stage, reclen) < 0
               ? -FP_EFAULT
               : 0;
}

struct fp_seen_ent { const char *p; size_t n; };

/* Overlay directory merge is kept out of handle_getdents64's own frame:
 * the dispatch stack is 32 KiB and the merge needs several path buffers.
 * Callers only enter here when --overlay is active. */
int fp_overlay_merge_precheck(const char *dir_guest, FpScratch *s,
                              int *wh_dir_exists);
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
    /* W3.5: walk dir_guest's ancestors + check its marker dir once before
     * the getdents loop.  A hidden/opaque dir means the lower side
     * contributes nothing; with no upper/.fp-wh/<dir_guest> dir no
     * per-child whiteout can exist, so fp_overlay_hidden() is skipped. */
    int wh_dir_exists = 0;
    int dir_hidden = fp_overlay_merge_precheck(dir_guest, s, &wh_dir_exists);
    if (other == lo && dir_hidden) return 0;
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
    /* Continuation pass: idx must carry the previously emitted total,
     * not just this pass's synth entries -- otherwise the /dev
     * whitelist loop after this merge skips entries that were never
     * emitted (idx < emitted stays true for the first items).  Raise
     * only (B2): the bind loop above already advanced *idx over bind
     * candidates that are part of `emitted`, so += double-counts them
     * and the /dev loop would skip entries never emitted. */
    if (use_off && *idx < emitted) *idx = emitted;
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
                (fp_strcmp(dir_guest, "/") == 0 &&
                 (fp_strcmp(nm, ".fp-wh") == 0 ||
                  fp_strcmp(nm, ".fp-cu") == 0)) ||
                (other == lo && wh_dir_exists &&
                 fp_overlay_hidden(dir_guest, nm))) {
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
                if (other != up || (!dir_hidden && !wh_dir_exists) ||
                    !fp_overlay_hidden(dir_guest, nm)) {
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
            long er = emit_dirent_to_guest(buf, *out_off, s, d2->d_ino,
                                           (int64_t)(FP_SYNTH_BASE + 0x100000 + *cursor),
                                           (uint16_t)reclen,
                                           d2->d_type ? d2->d_type : 0, nm, nlen);
            if (er < 0) {
                if (er == -FP_EFAULT && *out_off > 0) { *truncated = 1; break; }
                fp_sc1(FP_NR_close, ofd);
                return er;
            }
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
static int vdir_reprobe(int fd, char *dir_guest, size_t dir_guest_sz,
                        int *is_syn, int *already_done, int *kernel_eof,
                        uint32_t *emitted, uint64_t *eof_pos, uint64_t *ov_off,
                        uint64_t *slot_dev, uint64_t *slot_ino) {
    int ok = 0;
    FpScratch *dprev = NULL;
    FpScratch *ds = fp_scratch_acquire_save(&dprev);
    if (!ds) return 0;
    if (guest_dirfd_guest(fd, ds->guest1, FP_PATH_MAX, ds) == 0 &&
        (has_bind_children(ds->guest1) ||
         g_cfg->overlay_lower[0] ||
         (g_cfg->android_compat && fp_strcmp(ds->guest1, "/dev") == 0))) {
        ok = vdir_register(fd, ds->guest1, 0);
        if (ok)
            ok = vdir_snapshot(fd, dir_guest, dir_guest_sz, is_syn,
                               already_done, kernel_eof, emitted, eof_pos,
                               ov_off, slot_dev, slot_ino);
        if (!ok && dir_guest && dir_guest_sz) {
            /* g_vdirs full: still return the reconstructed guest path so
             * read_dents_filtered can filter whiteouts without a slot. */
            size_t n = fp_strlen(ds->guest1);
            if (n < dir_guest_sz) fp_memcpy(dir_guest, ds->guest1, n + 1);
            else dir_guest[0] = '\0';
        }
    }
    fp_scratch_release_restore(ds, dprev);
    return ok;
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

    int have_slot = vdir_snapshot(fd, dir_guest, FP_PATH_MAX, &is_syn,
                                  &already_done, &kernel_eof, &emitted,
                                  &eof_pos, &ov_off, &slot_dev, &slot_ino);
    if (!have_slot && fd >= 0 && !fp_in_vfork_child())
        have_slot = vdir_reprobe(fd, dir_guest, FP_PATH_MAX, &is_syn,
                                 &already_done, &kernel_eof, &emitted,
                                 &eof_pos, &ov_off, &slot_dev, &slot_ino);
    if (have_slot && fd >= 0 && fd < FP_DIRFD_SAFE_SZ)
        __atomic_store_n(&g_vdir_probed[fd], 1, __ATOMIC_RELAXED);

    if (!have_slot || !dir_guest[0]) {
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
            have_slot = 0;
            if (!fp_in_vfork_child())
                have_slot = vdir_reprobe(fd, dir_guest, FP_PATH_MAX, &is_syn,
                                         &already_done, &kernel_eof, &emitted,
                                         &eof_pos, &ov_off, &slot_dev,
                                         &slot_ino);
            if (!have_slot)
                return read_dents_filtered(fd, buf, sz, dir_guest);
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


    size_t dlen = fp_strlen(dir_guest);
    size_t out_off = 0;
    struct fp_seen_ent *seen = NULL;  /* bound to s->guest1 after acquire below */
    int nseen = 0;
    struct fp_stat st;

    uint32_t idx = 0, cursor = emitted;
    int truncated = 0;
    /* Synthetic entries are built in s->dent_stage and published one by
     * one with copy_to_guest (see emit_dirent_to_guest): no up-front
     * zero-fill probe of the guest buffer, and a buffer that faults
     * part-way answers -EFAULT or a partial count, never a loader
     * SIGSEGV.  The slot is taken before the dots loop for the same
     * reason. */
    FpScratch *sprev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&sprev);
    if (!s) return -FP_ENOMEM;
    char *cand_guest = s->scratch;
    char *cand_rootfs = s->host2;
    seen = (struct fp_seen_ent *)s->guest1;

    if (is_syn) {
        static const char *dots[2] = { ".", ".." };
        for (int d = 0; d < 2; d++) {
            size_t nlen = (size_t)(d + 1);
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (idx++ < emitted) continue;
            if (out_off + reclen > sz) { truncated = 1; break; }
            long er = emit_dirent_to_guest(buf, out_off, s, (uint64_t)(d + 1),
                                           (int64_t)(d + 1), (uint16_t)reclen, 4,
                                           dots[d], nlen);
            if (er < 0) {
                if (er == -FP_EFAULT && out_off > 0) { truncated = 1; break; }
                fp_scratch_release_restore(s, sprev);
                return er;
            }
            out_off += reclen;
            cursor++;
        }
    }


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
        if (nseen < 256) {
            seen[nseen].p = sub;
            seen[nseen].n = nlen;
            nseen++;
        }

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
        long er = emit_dirent_to_guest(buf, out_off, s, 0x46500000ULL + i,
                                       (int64_t)(FP_SYNTH_BASE + i + 1),
                                       (uint16_t)reclen, 4, sub, nlen);
        if (er < 0) {
            if (er == -FP_EFAULT && out_off > 0) { truncated = 1; break; }
            fp_scratch_release_restore(s, sprev);
            return er;
        }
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
            if (nseen < 256) {
                seen[nseen].p = name;
                seen[nseen].n = nlen;
                nseen++;
            }
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (idx++ < emitted) continue;
            if (out_off + reclen > sz) { truncated = 1; break; }
            long er = emit_dirent_to_guest(buf, out_off, s, 0x46510000ULL + (uint64_t)di,
                                           (int64_t)(FP_SYNTH_BASE + total_items + di + 1),
                                           (uint16_t)reclen,
                                           dirent_type_from_mode((unsigned)st.st_mode),
                                           name, nlen);
            if (er < 0) {
                if (er == -FP_EFAULT && out_off > 0) { truncated = 1; break; }
                fp_scratch_release_restore(s, sprev);
                return er;
            }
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

/* B2: overlay directories report st_nlink=1 (Linux OverlayFS contract).
 * A merged dir whose upper side has no subdirectories carries the
 * upper nlink=2, and GNU find's leaf optimization then skips every
 * lower subdirectory.  Explicit binds and the virtual /proc, /dev,
 * /sys trees keep their native nlink. */
static int overlay_dir_nlink_fix(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/') return 0;
    if (fp_guest_has_covering_bind(guest)) return 0;
    static const char *const excl[3] = {"/proc", "/dev", "/sys"};
    for (int i = 0; i < 3; i++) {
        size_t n = fp_strlen(excl[i]);
        if (fp_strncmp(guest, excl[i], n) == 0 &&
            (guest[n] == '\0' || guest[n] == '/'))
            return 0;
    }
    return 1;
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

/* Resolve a link2symlink target to the host path of its backing file.
 * Supports relative "./.fp.l2s.*" targets (next to link_host) and absolute
 * guest targets containing "/.fp.l2s." (e.g. "/work/.fp.l2s.<id>"). */
static int l2s_resolve_target(const char *link_host, const char *target,
                              char *out_host) {
    if (!target || !target[0]) return -1;
    if (fp_strncmp(target, "./.fp.l2s.", 10) == 0) {
        const char *sl = fp_strrchr(link_host, '/');
        if (!sl) return -1;
        size_t dlen = (size_t)(sl - link_host);
        size_t tlen = fp_strlen(target);
        if (dlen == 0) {
            if (1 + tlen >= FP_PATH_MAX) return -1;
            out_host[0] = '/';
            fp_memcpy(out_host + 1, target, tlen + 1);
        } else {
            if (dlen + 1 + tlen >= FP_PATH_MAX) return -1;
            fp_memcpy(out_host, link_host, dlen);
            out_host[dlen] = '/';
            fp_memcpy(out_host + dlen + 1, target, tlen + 1);
        }
        return 0;
    }
    if (target[0] == '/' && fp_strstr(target, "/.fp.l2s.") != NULL &&
        fp_guest_to_host(target, out_host) == 0)
        return 0;
    return -1;
}

/* W5.1: CAP_DAC_OVERRIDE emulation under fake_id0 (-0).  Only host paths
 * inside the rootfs upper layer are considered; read-only binds,
 * overlay_lower and /proc, /sys, /dev stay untouched. */
static int dac_path_prefix(const char *prefix, const char *path) {
    size_t plen = fp_strlen(prefix);
    if (plen == 0) return 0;
    if (fp_strncmp(prefix, path, plen) != 0) return 0;
    if (plen == 1 && prefix[0] == '/') return 1;
    return path[plen] == '\0' || path[plen] == '/';
}

int dac_override_eligible(const char *host, const char *guest) {
    if (!g_cfg || !g_cfg->fake_id0 || g_state.euid != 0 || g_state.fsuid != 0)
        return 0;
    if (!host || !guest || host[0] != '/' || guest[0] != '/') return 0;
    if (dac_path_prefix("/proc", guest) || dac_path_prefix("/sys", guest) ||
        dac_path_prefix("/dev", guest))
        return 0;
    if (fp_guest_is_ro_bind(guest) || fp_host_is_ro_prefix(host)) return 0;
    if (g_cfg->overlay_lower[0] &&
        dac_path_prefix(g_cfg->overlay_lower, host))
        return 0;
    if (!g_cfg->rootfs[0] || !dac_path_prefix(g_cfg->rootfs, host)) return 0;
    return 1;
}

/* C4: per-inode refcount for temporary DAC-override widenings.  The
 * first thread to widen an inode records its true original mode;
 * concurrent threads on the same (dev,ino) bump refs and only the
 * last drop restores the original.  Without this, thread A's restore
 * clobbers thread B's in-flight widen (EACCES mid-retry) or B records
 * the already-widened mode as "original" and leaves 0755 behind.
 * Table overflow or lock self-reentry degrades to the legacy
 * widen/restore pair (best-effort, never deadlock: all syscalls run
 * outside the slot lock).  Reset wholesale after fork (clone child). */
#define FP_DAC_SLOTS 64
struct fp_dac_slot {
    uint64_t dev;
    uint64_t ino;
    uint32_t orig;
    uint32_t refs;
    uint32_t used;
};
static struct fp_dac_slot g_dac_slots[FP_DAC_SLOTS];
static volatile uint64_t g_dac_word;

/* Owner token for the DAC slot lock: the real gettid, not
 * fp_thread_token().  Threads cloned without CLONE_SETTLS inherit
 * the parent's tpidr_el0 and would all present the same token,
 * making tid_lock_acquire report self-reentry and silently degrade
 * every widen to the racy legacy path. */
static uint32_t dac_lock_token(void) {
    long tid = fp_sc0(FP_NR_gettid);
    return tid > 0 ? (uint32_t)tid : fp_thread_token();
}

/* Drop one widen reference by slot identity (dev,ino) handed back by
 * dac_widen_ref; host is only the final-restore chmod path.  Keyed by
 * identity, not by a fresh pathname stat: a concurrent rename/delete
 * of the parent must not leak the reference (slot exhaustion would
 * degrade every later widen to legacy).  Lock acquisition retries a
 * bounded number of times; persistent failure leaks the one
 * reference rather than corrupting a peer's count. */
static void dac_widen_unref_id(uint64_t dev, uint64_t ino, const char *host) {
    uint32_t tok = dac_lock_token();
    int locked = 0;
    for (int tries = 0; tries < 3 && !locked; tries++)
        locked = tid_lock_acquire(&g_dac_word, tok);
    if (!locked) return;
    struct fp_dac_slot *hit = NULL;
    for (int i = 0; i < FP_DAC_SLOTS; i++) {
        struct fp_dac_slot *sl = &g_dac_slots[i];
        if (sl->used && sl->dev == dev && sl->ino == ino) { hit = sl; break; }
    }
    if (hit && --hit->refs == 0) {
        /* Restore while still holding the slot lock: releasing the
         * slot first would expose a (no slot + still widened) window
         * in which peers conclude "already widened" on a stale stat
         * and skip their own widen, then fail EACCES after our
         * restore lands.  fchmodat on a local dir does not block. */
        (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host,
                     (long)hit->orig, 0);
        hit->used = 0;
    }
    tid_lock_release(&g_dac_word);
}

/* Take a widen reference on host for want_bits.  Returns 1 = ref held
 * (caller must dac_widen_unref_id(*dev_out, *ino_out, host)),
 * 0 = no widen needed (bits already present and no slot, or stat
 * failed), -1 = table full / lock contention (caller degrades to the
 * legacy widen/restore pair).  Decisions and the widen chmod run
 * under the slot lock on a fresh re-stat, so a peer's disjoint widen
 * bits are never clobbered by a stale chmod target and slot->orig
 * is never a peer's widened mode. */
static int dac_widen_ref(const char *host, uint32_t want_bits,
                         uint64_t *dev_out, uint64_t *ino_out) {
    /* Restat loop: a peer may widen+restore between our stat and lock,
     * leaving bits-sufficient with no slot -- re-stat a few times
     * before reporting "no widen needed" (0). */
    for (int attempt = 0; attempt < 3; attempt++) {
        struct fp_stat st;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0) != 0)
            return 0;
        uint32_t tok = dac_lock_token();
        if (!tid_lock_acquire(&g_dac_word, tok)) return -1;
        /* Refresh under the lock: the pre-lock stat may be stale. */
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0) != 0) {
            tid_lock_release(&g_dac_word);
            return 0;
        }
        uint32_t cur = (uint32_t)st.st_mode & 07777U;
        struct fp_dac_slot *slot = NULL, *free_slot = NULL;
        for (int i = 0; i < FP_DAC_SLOTS; i++) {
            struct fp_dac_slot *sl = &g_dac_slots[i];
            if (sl->used && sl->dev == (uint64_t)st.st_dev &&
                sl->ino == (uint64_t)st.st_ino) { slot = sl; break; }
            if (!sl->used && !free_slot) free_slot = sl;
        }
        if (!slot && (cur & want_bits) == want_bits) {
            tid_lock_release(&g_dac_word);
            continue; /* restat: peer may have just restored */
        }
        if (!slot && !free_slot) {
            tid_lock_release(&g_dac_word);
            return -1;
        }
        if (!slot) {
            slot = free_slot;
            slot->used = 1;
            slot->dev = (uint64_t)st.st_dev;
            slot->ino = (uint64_t)st.st_ino;
            slot->orig = cur;
            slot->refs = 0;
        }
        slot->refs++;
        if ((cur & want_bits) != want_bits &&
            fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host,
                   (long)(cur | want_bits), 0) != 0) {
            if (--slot->refs == 0) slot->used = 0;
            tid_lock_release(&g_dac_word);
            /* Transient chmod failure (e.g. EINTR): re-stat and retry
             * instead of reporting "no widen needed", which would send
             * the caller down a bare retry that re-fails EACCES once a
             * peer's restore lands in the window. */
            continue;
        }
        *dev_out = (uint64_t)st.st_dev;
        *ino_out = (uint64_t)st.st_ino;
        tid_lock_release(&g_dac_word);
        return 1;
    }
    return 0;
}

/* Temporarily add owner write+search bits to the parent directory of host
 * under -0 (CAP_DAC_OVERRIDE emulation for creations/deletions in 0555
 * directories).  Returns 2 = refcounted widen (restore via
 * dac_parent_restore_w with the dev/ino identity), 1 = legacy widen
 * (restore chmods *orig), 0 = nothing widened by us (caller retries
 * bare -- bits may be present via a peer).  Parent receives the
 * directory path and orig the pre-widen mode. */
int dac_parent_widen(const char *host, char *parent, size_t cap,
                     uint32_t *orig, uint64_t *dev_out, uint64_t *ino_out) {
    const char *sl = fp_strrchr(host, '/');
    if (!sl) return 0;
    size_t plen = (size_t)(sl - host);
    if (plen == 0) {
        if (cap < 2) return 0;
        parent[0] = '/';
        parent[1] = '\0';
    } else {
        if (plen >= cap) return 0;
        fp_memcpy(parent, host, plen);
        parent[plen] = '\0';
    }
    struct fp_stat st;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)parent, (long)&st, 0) != 0)
        return 0;
    if (!FP_S_ISDIR(st.st_mode)) return 0;
    uint32_t o = (uint32_t)st.st_mode & 07777U;
    uint32_t want = o | 0300U;
    /* No want==o shortcut here: when another thread's widen is in
     * flight the bits are already present, but the caller still needs
     * a refcounted retry window -- dac_widen_ref decides (slot hit
     * takes a ref even when bits are sufficient). */
    uint64_t dev = 0, ino = 0;
    int wr = dac_widen_ref(parent, 0300U, &dev, &ino);
    /* Transient lock contention must not drop us into the legacy
     * chmod/restore pair: a legacy restore can land inside a peer's
     * refcounted retry window and re-deny its open.  Retry the
     * refcounted path first; legacy remains the last resort. */
    for (int tries = 0; wr < 0 && tries < 8; tries++) {
        __asm__ __volatile__("yield" ::: "memory");
        wr = dac_widen_ref(parent, 0300U, &dev, &ino);
    }
    if (wr > 0) { *orig = o; *dev_out = dev; *ino_out = ino; return 2; }
    if (wr == 0) return 0;
    /* Table full / lock contention: legacy widen/restore pair, but
     * only when the bits are actually missing -- if a peer already
     * widened, our recorded orig would be the widened mode and the
     * legacy restore would leave the directory widened forever.
     * Return 0 instead and let the caller's bare retry proceed. */
    if ((o & 0300U) == 0300U) return 0;
    if (fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)parent, (long)want, 0) != 0)
        return 0;
    *orig = o;
    return 1;
}

/* Pairing-exact restore: the kind returned by dac_parent_widen (or
 * dac_widen_ref) decides ownership -- never guess via slot probing,
 * which could consume a peer's reference or chmod a stale orig. */
void dac_parent_restore_w(const char *parent, uint32_t orig, int w,
                          uint64_t dev, uint64_t ino) {
    if (w == 2) {
        dac_widen_unref_id(dev, ino, parent);
        return;
    }
    if (w == 1)
        (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)parent, (long)orig, 0);
}

static long dac_open_retry(const char *host, int fl, long mode,
                           const struct fp_open_how *open2) {
    if (open2) {
        long r = fp_sc4(FP_NR_openat2, FP_AT_FDCWD, (long)host,
                        (long)open2, (long)sizeof(*open2));
        if (r != -FP_ENOSYS) return r;
    }
    return fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)host, fl, mode);
}

/* C4: exact-match helper for the security.capability xattr name.
 * Copies at most 23 bytes through the guest-safe path; a fault or a
 * longer name simply does not match. */
static int guest_xattr_is_security_capability(long uname) {
    char nb[24];
    fp_memset(nb, 0, sizeof(nb));
    /* 21 bytes = name + NUL: a name+terminator ending exactly at a
     * page boundary must not fault the copy (C4-6). */
    if (copy_from_guest(nb, (void *)uname, 21) != 0) return 0;
    return fp_strcmp(nb, "security.capability") == 0;
}

/* On -EACCES for an open-family call under -0, temporarily add the owner
 * permission bits the open needs, retry once, and unconditionally restore
 * the original mode.  The returned fd keeps the access it was granted.
 * O_CREAT also widens a parent directory lacking owner write/search (0555
 * etc.) and restores it after the retry. */
static long dac_open_override(const char *host, const char *guest, int fl,
                              long mode, const struct fp_open_how *open2,
                              long res, FpScratch *s) {
    if (res != -FP_EACCES || !dac_override_eligible(host, guest)) return res;
    if (fl & FP_O_PATH) return res;
    struct fp_stat st;
    int stflags = (fl & FP_O_NOFOLLOW) ? FP_AT_SYMLINK_NOFOLLOW : 0;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, stflags) == 0 &&
        !FP_S_ISLNK(st.st_mode)) {
        uint32_t need = 0;
        int acc = fl & FP_O_ACCMODE;
        if (acc != FP_O_WRONLY) need |= 0400U;
        if (acc != FP_O_RDONLY || (fl & (FP_O_TRUNC | FP_O_APPEND))) need |= 0200U;
        if (FP_S_ISDIR(st.st_mode) || (st.st_mode & 0111)) need |= 0100U;
        uint32_t orig = (uint32_t)st.st_mode & 07777U;
        uint32_t want = orig | need;
        if (need != 0) {
            /* C4: refcounted widen -- concurrent threads on this inode
             * share one recorded original; only the last drop restores. */
            uint64_t dev = 0, ino = 0;
            int wr = dac_widen_ref(host, need, &dev, &ino);
            if (wr > 0) {
                long r2 = dac_open_retry(host, fl, mode, open2);
                dac_widen_unref_id(dev, ino, host);
                return r2;
            }
            if (wr == 0) {
                /* Bits already present (concurrent widen in flight):
                 * retry once without touching modes. */
                return dac_open_retry(host, fl, mode, open2);
            }
            /* Table full / lock contention: legacy pair, best-effort --
             * only when bits are actually missing (see parent widen). */
            if ((orig & need) == need)
                return dac_open_retry(host, fl, mode, open2);
            if (fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host, (long)want, 0) == 0) {
                long r2 = dac_open_retry(host, fl, mode, open2);
                (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host, (long)orig, 0);
                return r2;
            }
        }
    }
    if ((fl & FP_O_CREAT) && s) {
        uint32_t orig = 0;
        uint64_t dev = 0, ino = 0;
        int w = dac_parent_widen(host, s->scratch, FP_PATH_MAX, &orig,
                                 &dev, &ino);
        long r2 = dac_open_retry(host, fl, mode, open2);
        dac_parent_restore_w(s->scratch, orig, w, dev, ino);
        return r2;
    }
    return res;
}

/* Retry a rename after widening eligible parent directories, restoring both
 * modes unconditionally.  Host1/host2 stay untouched; parents live in the
 * overlay work buffers (dead at this point in the rename dispatch). */
static long dac_rename_override(long nr, long a4, FpScratch *s, long res) {
    if (res != -FP_EACCES) return res;
    int w1 = 0, w2 = 0;
    uint32_t o1 = 0, o2 = 0;
    uint64_t d1 = 0, i1 = 0, d2 = 0, i2 = 0;
    if (dac_override_eligible(s->host1, s->guest1))
        w1 = dac_parent_widen(s->host1, s->ov_up, FP_PATH_MAX, &o1, &d1, &i1);
    if (dac_override_eligible(s->host2, s->guest2))
        w2 = dac_parent_widen(s->host2, s->ov_lo, FP_PATH_MAX, &o2, &d2, &i2);
    /* Attempt once even when neither parent needed widening (bits may
     * be present via a peer's in-flight widen whose slot just freed);
     * on a genuine EACCES this simply returns res again. */
    long r;
    if (nr == FP_NR_renameat2) {
        r = fp_sc5(FP_NR_renameat2, FP_AT_FDCWD, (long)s->host1,
                   FP_AT_FDCWD, (long)s->host2, a4);
        if (r == -FP_ENOSYS && a4 == 0)
            r = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
                       FP_AT_FDCWD, (long)s->host2);
    } else {
        r = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
                   FP_AT_FDCWD, (long)s->host2);
    }
    dac_parent_restore_w(s->ov_lo, o2, w2, d2, i2);
    dac_parent_restore_w(s->ov_up, o1, w1, d1, i1);
    return r;
}

static long dac_unlink_override(FpScratch *s, long res, long flags) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, flags);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

static long dac_mkdir_override(FpScratch *s, long res, long mode) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)s->host1, mode);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

static long dac_symlink_override(long target, FpScratch *s, long res) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc3(FP_NR_symlinkat, target, FP_AT_FDCWD, (long)s->host1);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

static long dac_mknod_override(FpScratch *s, long res, long mode, long dev) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t ddev = 0, dino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &ddev,
                             &dino);
    long r = fp_sc4(FP_NR_mknodat, FP_AT_FDCWD, (long)s->host1, mode, dev);
    dac_parent_restore_w(s->scratch, orig, w, ddev, dino);
    return r;
}

static long dac_link_override(FpScratch *s, long res, long src_fd,
                              long src_path, long flags) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host2, s->guest2))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host2, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc5(FP_NR_linkat, src_fd, src_path, FP_AT_FDCWD,
                    (long)s->host2, flags);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

static int l2s_convert_and_link(FpScratch *s);

/* Link2symlink conversion creates backing files and symlinks in the
 * source/destination parents; under fake-id0 those parents may be 0555.
 * Parent paths live in ov_up/ov_lo (unused by l2s_convert_and_link) and
 * are restored on every return from the conversion. */
static long dac_l2s_convert(FpScratch *s) {
    int w1 = 0, w2 = 0;
    uint32_t o1 = 0, o2 = 0;
    uint64_t d1 = 0, i1 = 0, d2 = 0, i2 = 0;
    if (dac_override_eligible(s->host1, s->guest1))
        w1 = dac_parent_widen(s->host1, s->ov_up, FP_PATH_MAX, &o1, &d1, &i1);
    if (dac_override_eligible(s->host2, s->guest2))
        w2 = dac_parent_widen(s->host2, s->ov_lo, FP_PATH_MAX, &o2, &d2, &i2);
    long r = l2s_convert_and_link(s);
    dac_parent_restore_w(s->ov_lo, o2, w2, d2, i2);
    dac_parent_restore_w(s->ov_up, o1, w1, d1, i1);
    return r;
}

/* Shared tail of every open path: recoverable host errors may be a compat
 * namespace or a virtual bind parent; success needs dirfd_safe bookkeeping and
 * vdir registration.  Kept in one place so openat's fast/slow paths and
 * openat2 cannot drift. */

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
            /* Lazy registration: a plain O_RDONLY file open under
             * --overlay would otherwise pay an fstat per open just to
             * learn it is not a directory.  Dir-capable opens stay
             * unprobed (below) and the first getdents64 probes and
             * registers; only synthetic fallback dirs register here. */
            if (may_reg && syn)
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
    const char *attempt_host = s->host1;
    if (magic_fd_open_denied(s->host1, fl)) return -FP_EACCES;
    if (g_cfg->resolv_override && fp_strcmp(s->guest1, "/etc/resolv.conf") == 0 &&
        android_compat_host_override(s->guest1, s->host2)) {
        used_override = 1;
        attempt_host = s->host2;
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
                l2s_resolve_target(s->host1, s->scratch, s->host2) == 0) {
                attempt_host = s->host2;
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
    if (res == -FP_EACCES)
        res = dac_open_override(attempt_host, s->guest1, fl, mode, open2, res, s);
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
 * length.  W6-B4: the read chunk is 4 KiB from a fresh scratch slot when
 * one is available (fewer /proc/self/maps reads on Linux 4.4 without
 * process_vm_*), else a 1 KiB stack buffer. */
static int fp_guest_range_ok_chunk(const void *ptr, size_t len, int want_write,
                                   char *chunk, size_t chunk_sz) {
    if (len == 0) return 1;
    uintptr_t p0 = (uintptr_t)ptr;
    uintptr_t p1 = p0 + (uintptr_t)len;
    if (p1 < p0) return 0;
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
        long n = fp_sc3(FP_NR_read, fd, (long)chunk, (long)chunk_sz);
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

int fp_guest_range_ok(const void *ptr, size_t len, int want_write) {
    /* A fresh slot's scratch is not live caller state; bound dispatcher
     * scratch fields may hold path data, so never borrow those. */
    FpScratch *prev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&prev);
    if (s) {
        int r = fp_guest_range_ok_chunk(ptr, len, want_write,
                                        s->scratch, FP_PATH_MAX);
        fp_scratch_release_restore(s, prev);
        return r;
    }
    char chunk[1024];
    return fp_guest_range_ok_chunk(ptr, len, want_write, chunk, sizeof(chunk));
}

/* Unified guest-memory copy fallback.  process_vm_* on self needs no
 * privilege, but Linux 4.4 without CONFIG_CROSS_MEMORY_ATTACH (or a sandbox
 * filter) may return ENOSYS/EPERM/EACCES; latch that once and use the same
 * maps-validated direct copy + memfd fallback as the guest-seccomp path. */
static volatile int g_pvm_unavailable = 0;

/* W6-B4: one cached memfd at >= FP_FD_CACHE_MIN for safe copies once
 * process_vm_* is known unavailable (Linux 4.4) and no guest seccomp filter
 * is active.  pwrite/pread at offset 0 need no /proc/self/maps parse (two
 * syscalls per copy); the thread-token lock serializes the single backing
 * file so concurrent threads cannot overwrite each other's payload.  Self
 * re-entry (signal) and vfork children skip the cache. */
static volatile int g_safecopy_fd = -1;
static volatile uint64_t g_safecopy_word = 0;

static int safecopy_fd_create(void) {
    if (!g_cfg || g_cfg->rlim_nofile < FP_FD_CACHE_MIN + FP_FD_CACHE_SZ ||
        fp_in_vfork_child())
        return -1;
    long raw = fp_sc2(FP_NR_memfd_create, (long)"fp-copy", 1 /* MFD_CLOEXEC */);
    if (raw < 0) return -1;
    long fd = fp_sc3(FP_NR_fcntl, raw, FP_F_DUPFD_CLOEXEC, FP_FD_CACHE_MIN);
    fp_sc1(FP_NR_close, raw);
    return fd >= FP_FD_CACHE_MIN ? (int)fd : -1;
}

static long safecopy_cached(void *dst, const void *src, size_t len) {
    /* from_guest: pwrite(guest src) validates the guest range, pread(host dst)
     * copies out.  to_guest: pwrite(host src), then pread(guest dst) validates
     * the guest range on copy_to_user.  Same two syscalls either way. */
    if (fp_in_vfork_child()) return -FP_ENOSYS;
    uint32_t tok = fp_thread_token();
    if (!tid_lock_acquire(&g_safecopy_word, tok)) return -FP_ENOSYS;
    long ret = -FP_ENOSYS;
    for (int attempt = 0; attempt < 2; attempt++) {
        long fd = __atomic_load_n(&g_safecopy_fd, __ATOMIC_ACQUIRE);
        if (fd < 0) {
            int nfd = safecopy_fd_create();
            if (nfd < 0) { ret = -FP_ENOSYS; break; }
            __atomic_store_n(&g_safecopy_fd, nfd, __ATOMIC_RELEASE);
            fd = nfd;
        }
        long w = fp_sc4(FP_NR_pwrite64, fd, (long)src, (long)len, 0);
        if (w == (long)len) {
            long r = fp_sc4(FP_NR_pread64, fd, (long)dst, (long)len, 0);
            ret = (r == (long)len) ? 0 : (r < 0 ? r : -FP_EFAULT);
            break;
        }
        if (w == -FP_EBADF) {
            /* Guest closed or replaced the cached descriptor (close,
             * close_range, dup3): never close the number again, it may
             * belong to the guest now. */
            __atomic_store_n(&g_safecopy_fd, -1, __ATOMIC_RELEASE);
            continue;
        }
        ret = w < 0 ? w : -FP_EFAULT;
        break;
    }
    tid_lock_release(&g_safecopy_word);
    return ret;
}

/* Guest close/dup3/close_range on a cached-fd number must serialize with an
 * in-flight safecopy_cached() so the descriptor cannot be reused for a guest
 * file mid-copy; invalidation is checked under the same lock. */
static void safecopy_fd_replaced(long fd) {
    if (fd >= 0 &&
        __atomic_load_n(&g_safecopy_fd, __ATOMIC_RELAXED) == (int)fd)
        __atomic_store_n(&g_safecopy_fd, -1, __ATOMIC_RELEASE);
}

long fp_copy_guest_safe(void *dst, const void *src, size_t len, int to_guest) {
    if (len == 0) return 0;
    if (!fp_guest_seccomp_active() &&
        !__atomic_load_n(&g_pvm_unavailable, __ATOMIC_RELAXED)) {
        struct { void *base; size_t len; } local;
        struct { void *base; size_t len; } remote;
        local.base = to_guest ? (void *)src : dst;
        local.len = len;
        remote.base = to_guest ? dst : (void *)src;
        remote.len = len;
        /* vfork children differ from g_proc_pid; fp_in_vfork_child is
         * syscall-free unless a vfork is actually active. */
        long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
        if (pid == 0) pid = fp_sc0(FP_NR_getpid);
        long r = fp_sc6(to_guest ? FP_NR_process_vm_writev
                                 : FP_NR_process_vm_readv,
                        pid, (long)&local, 1, (long)&remote, 1, 0);
        if (r == (long)len) return 0;
        if (r == -FP_ENOSYS || r == -FP_EPERM || r == -FP_EACCES)
            __atomic_store_n(&g_pvm_unavailable, 1, __ATOMIC_RELAXED);
        else
            return r < 0 ? r : -FP_EFAULT;
    }
    if (!fp_guest_seccomp_active() &&
        __atomic_load_n(&g_pvm_unavailable, __ATOMIC_RELAXED) &&
        fp_have(FP_FEAT_MEMFD_CREATE)) {
        long mr = safecopy_cached(dst, src, len);
        if (mr == 0) return 0;
        if (mr != -FP_ENOSYS && mr != -FP_EPERM && mr != -FP_EACCES)
            return mr;
    }
    int ok = fp_guest_range_ok(to_guest ? (const void *)dst : src, len,
                               to_guest ? 1 : 0);
    if (ok == 0) return -FP_EFAULT;
    if (ok > 0) { fp_memcpy(dst, src, len); return 0; }
    long r = to_guest ? fp_safe_copy_to_guest(dst, src, len)
                      : fp_safe_copy_from_guest(dst, src, len);
    if (r == 0) return 0;
    if (r != -FP_ENOSYS && r != -FP_EPERM && r != -FP_EACCES)
        return r;
    fp_memcpy(dst, src, len);
    return 0;
}

long copy_to_guest(void *dst, const void *src, size_t len) {
    return fp_copy_guest_safe(dst, src, len, 1);
}

long copy_from_guest(void *dst, const void *src, size_t len) {
    return fp_copy_guest_safe(dst, src, len, 0);
}

/* Stage a guest pathname into s->upath without dereferencing the guest
 * pointer in-process: every predicate below (fake-proc leaves, clean
 * fast paths, magic-link/empty checks, preload spelling) runs on this
 * copy, so a bad pointer answers -EFAULT (or -ENAMETOOLONG past
 * FP_PATH_MAX) instead of faulting the loader.  Callers keep the
 * original guest pointer for translate/native calls; s->scratch stays
 * free as the walker work buffer. */
static long stage_guest_path(const char *upath, FpScratch *s, const char **out) {
    /* Stage into s->upath (translate's own field): predicates read it
     * immediately, and a later translate of the staged pointer hits
     * path_copy_user's self-copy fast path instead of re-copying.
     * s->scratch stays free for walker temporaries. */
    long n = fp_copy_guest_path(upath, s, s->upath, FP_PATH_MAX);
    if (n == -2) return -FP_ENAMETOOLONG;
    if (n < 0) return -FP_EFAULT;
    *out = s->upath;
    return 0;
}

/* Empty-string probe for AT_EMPTY_PATH branches: 1 empty, 0 nonempty,
 * -FP_EFAULT on a bad pointer.  One kernel-mediated byte, no staging. */
static long guest_path_empty(const char *upath) {
    char c = 0;
    if (copy_from_guest(&c, upath, 1) != 0) return -FP_EFAULT;
    return c == '\0';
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
    /* Contract: `stx` MUST be a handler-local buffer.  The native
     * branch may write it from the kernel and the fallback memcpy
     * writes it directly; a raw guest pointer here would fault the
     * loader on the fallback path instead of returning -EFAULT.
     * Guest-buffer callers go through host_statx_guest(). */
    fp_memcpy(stx, &tmp, sizeof(tmp));
    return 0;
}

/* Statx into a raw guest buffer: native kernel write only (it returns
 * -EFAULT itself for a bad pointer, and only called when the feature
 * probe passed); any fallback synthesizes into a local and publishes
 * via copy_to_guest, so a bad guest pointer yields -EFAULT, never a
 * loader fault from the fallback memcpy. */
static long host_statx_guest(int dirfd, const char *path, int flags, uint32_t mask,
                             struct fp_statx *gstx) {
    if (fp_have(FP_FEAT_STATX)) {
        long r = fp_sc5(FP_NR_statx, dirfd, (long)path, flags, mask,
                        (long)gstx);
        if (r != -FP_ENOSYS) return r;
        /* Post-probe denial: fall through to the local synthesis. */
    }
    struct fp_statx tmp;
    long r = host_statx(dirfd, path, flags, mask, &tmp);
    if (r < 0) return r;
    return copy_to_guest(gstx, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
}

/* --- fake_id0 credentials -----------------------------------------------
 * Android's app seccomp blocks set*id and the host kernel would refuse them
 * anyway; emulate Linux's permission rules on the virtual credentials. */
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

/* Resolve a dirfd to its guest spelling for openat2 RESOLVE_BENEATH/IN_ROOT. */
int guest_dirfd_guest(int dfd, char *out, size_t outsz, FpScratch *s) {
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

static long guest_rt_sigprocmask(int how, long setp, long oldp, uint64_t *newmask);

static volatile uint32_t g_l2s_seq;

/* -L hardlink emulation for a regular source file: move the source to a
 * hidden sibling, then point both names at it as symlinks, so stat NOFOLLOW
 * on either swaps to the target (l2s postprocessing) and the pair reads as
 * one regular file with nlink >= 2.  Same-directory pairs use a relative
 * "./.fp.l2s.<pid>.<seq>" target so a later rename of the directory keeps
 * the links valid; cross-directory pairs use a ".fp.l2s.x.<pid>.<seq>"
 * backing and an absolute guest target.  Preflights the destination
 * directory before mutating the source and rolls back on failure. */
static int l2s_convert_and_link(FpScratch *s) {
    const char *hsl = fp_strrchr(s->host1, '/');
    const char *gsl = fp_strrchr(s->guest1, '/');
    const char *tsl = fp_strrchr(s->host2, '/');
    const char *dgsl = fp_strrchr(s->guest2, '/');
    if (!hsl || !gsl || !tsl || !dgsl) return -1;
    size_t hdlen = (size_t)(hsl - s->host1);
    size_t gdlen = (size_t)(gsl - s->guest1);
    size_t tdlen = (size_t)(tsl - s->host2);
    size_t dgdlen = (size_t)(dgsl - s->guest2);
    int same_dir = gdlen == dgdlen &&
                   fp_memcmp(s->guest1, s->guest2, gdlen) == 0;
    uint32_t seq = __atomic_add_fetch(&g_l2s_seq, 1U, __ATOMIC_RELAXED);
    long pid = fp_sc0(FP_NR_getpid);
    char tag[64], probe[96];
    fp_snprintf(tag, sizeof(tag),
                same_dir ? ".fp.l2s.%ld.%u" : ".fp.l2s.x.%ld.%u", pid, seq);
    fp_snprintf(probe, sizeof(probe), ".fp.l2s.probe.%ld.%u", pid, seq);
    /* Preflight the target directory before mutating the source: a
     * permission error on link(2) must not turn the source into an l2s
     * symlink when the target directory cannot accept the replacement. */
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
            fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch, 0);
        } else {
            td_ok = 0;
        }
    }
    size_t taglen = fp_strlen(tag);
    if (!td_ok || hdlen + 1 + taglen >= FP_PATH_MAX) return -1;
    if (same_dir) {
        if (2 + taglen >= FP_PATH_MAX) return -1;
    } else if (gdlen + 1 + taglen >= FP_PATH_MAX) {
        return -1;
    }
    fp_memcpy(s->scratch, s->host1, hdlen);
    s->scratch[hdlen] = '/';
    fp_memcpy(s->scratch + hdlen + 1, tag, taglen + 1);
    if (same_dir) {
        s->scratch2[0] = '.';
        s->scratch2[1] = '/';
        fp_memcpy(s->scratch2 + 2, tag, taglen + 1);
    } else {
        fp_memcpy(s->scratch2, s->guest1, gdlen);
        s->scratch2[gdlen] = '/';
        fp_memcpy(s->scratch2 + gdlen + 1, tag, taglen + 1);
    }
    if (fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
               FP_AT_FDCWD, (long)s->scratch) != 0)
        return -1;
    if (fp_sc3(FP_NR_symlinkat, (long)s->scratch2,
               FP_AT_FDCWD, (long)s->host1) != 0) {
        (void)fp_sc4(FP_NR_renameat, FP_AT_FDCWD,
                     (long)s->scratch, FP_AT_FDCWD, (long)s->host1);
        return -1;
    }
    if (fp_sc3(FP_NR_symlinkat, (long)s->scratch2,
               FP_AT_FDCWD, (long)s->host2) != 0) {
        /* Roll back the source conversion when the final link cannot
         * be created. */
        (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, 0);
        (void)fp_sc4(FP_NR_renameat, FP_AT_FDCWD,
                     (long)s->scratch, FP_AT_FDCWD, (long)s->host1);
        l2s_fd_clear_all();
        return -1;
    }
    l2s_fd_clear_all();
    return 0;
}

/* A relative local target "./.fp.l2s.<id>" (not a cross-dir backing or a
 * marker-suffixed name) is eligible for reference-counted GC. */
static int l2s_local_base(const char *target) {
    if (!target || fp_strncmp(target, "./.fp.l2s.", 10) != 0) return 0;
    const char *b = target + 2;
    if (fp_strncmp(b, ".fp.l2s.", 8) != 0) return 0;
    if (fp_strncmp(b, ".fp.l2s.x.", 10) == 0) return 0;
    size_t bl = fp_strlen(b);
    if (bl > 2 && b[bl - 2] == '.' && b[bl - 1] == 'x') return 0;
    return 1;
}

/* Try to remove a local backing file after an unlink (or a rename replacing
 * a -L symlink) left a directory with no remaining "./.fp.l2s.<id>" link.
 * A ".fp.l2s.<id>.x" marker pins the backing while a cross-directory link
 * references it.  link_host is the path whose directory is scanned; target
 * is the symlink target text read from that directory entry. */
static void l2s_gc_for_target(FpScratch *s, const char *link_host,
                              const char *target) {
    if (!l2s_local_base(target)) return;
    const char *base = target + 2;
    size_t blen = fp_strlen(base);
    const char *hsl = fp_strrchr(link_host, '/');
    if (!hsl) return;
    size_t hdlen = (size_t)(hsl - link_host);
    size_t plen;
    if (hdlen == 0) {
        s->guest2[0] = '/';
        s->guest2[1] = '\0';
        plen = 1;
    } else {
        if (hdlen >= FP_PATH_MAX) return;
        fp_memcpy(s->guest2, link_host, hdlen);
        s->guest2[hdlen] = '\0';
        plen = hdlen;
    }
    if (plen + 1 + blen + 2 >= FP_PATH_MAX) return;
    fp_memcpy(s->scratch, s->guest2, plen);
    s->scratch[plen] = '/';
    fp_memcpy(s->scratch + plen + 1, base, blen);
    s->scratch[plen + 1 + blen] = '.';
    s->scratch[plen + 1 + blen + 1] = 'x';
    s->scratch[plen + 1 + blen + 2] = '\0';
    struct fp_stat mst;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch, (long)&mst,
               FP_AT_SYMLINK_NOFOLLOW) == 0)
        return;
    long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->guest2,
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (dfd < 0) return;
    int ref = 0;
    for (;;) {
        long dn = fp_sc3(FP_NR_getdents64, dfd, (long)s->scratch, FP_PATH_MAX);
        if (dn < 0) { ref = 1; break; }
        if (dn == 0) break;
        size_t off = 0;
        while (off + 20 <= (size_t)dn) {
            struct fp_linux_dirent64 *de =
                (struct fp_linux_dirent64 *)(s->scratch + off);
            size_t rl = de->d_reclen;
            if (rl < 20 || off + rl > (size_t)dn) { ref = 1; break; }
            /* Only symlinks (or DT_UNKNOWN, where the fs did not report
             * a type) can reference a local l2s backing. */
            if ((de->d_type == 10 /* DT_LNK */ || de->d_type == 0 /* DT_UNKNOWN */) &&
                fp_strcmp(de->d_name, ".") != 0 &&
                fp_strcmp(de->d_name, "..") != 0) {
                long tn = fp_sc4(FP_NR_readlinkat, dfd, (long)de->d_name,
                                 (long)s->scratch2, FP_PATH_MAX - 1);
                if (tn > 0) {
                    s->scratch2[tn] = '\0';
                    if (fp_strcmp(s->scratch2, target) == 0) {
                        ref = 1;
                        break;
                    }
                }
            }
            off += rl;
        }
        if (ref) break;
    }
    fp_sc1(FP_NR_close, dfd);
    if (ref) return;
    if (plen + 1 + blen >= FP_PATH_MAX) return;
    fp_memcpy(s->scratch, s->guest2, plen);
    s->scratch[plen] = '/';
    fp_memcpy(s->scratch + plen + 1, base, blen + 1);
    (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch, 0);
}

static void l2s_gc_after_unlink(FpScratch *s) {
    l2s_gc_for_target(s, s->host1, s->host2);
}

/* rmdir cleanup may delete local l2s backing files, but never cross-dir
 * ".fp.l2s.x.*" backings or marker ".x" files: those pin a cross-directory
 * link that survives the source directory. */
static int l2s_rmdir_removable(const char *name) {
    if (fp_strncmp(name, ".fp.l2s.", 8) != 0) return 0;
    if (fp_strncmp(name, ".fp.l2s.x.", 10) == 0) return 0;
    size_t l = fp_strlen(name);
    if (l > 2 && name[l - 2] == '.' && name[l - 1] == 'x') return 0;
    return 1;
}

/* FpScratch field map for dispatch (see include/fp_runtime.h):
 *   host1/guest1   translated src path (primary)    host2/guest2  dst path
 *   xhost1/xguest1 saved src path across dst translation (two-path calls)
 *   scratch/scratch2 generic staging (fdlink text, copies, probes)
 *   ov_up/ov_lo    overlay upper/lower paths        ov_tmp1/2_tmp2  temps
 *   ov_data        file content staging (materialize/copy paths)
 *   ov_guest       guest path seen by overlay layer (must survive nested
 *                  validate translates — hence dedicated upath below)
 *   upath          validated copy of the incoming user path
 *   dent_stage     synthetic dirent emission (copy_to_guest only)
 *   l2s_hit        walker resolved a link2symlink backing file
 * Discipline: a helper that borrows scratch/scratch2 must not assume the
 * caller still needs them afterwards unless saved via trap_scratch_get;
 * ov_* fields are owned by the overlay layer for the call duration. */
static long dispatch_syscall_inner(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                            struct fp_ucontext *uc) {
    if (nr == FP_NR_exit || nr == FP_NR_exit_group) {
        /* Never returns: exit without taking a scratch slot.  A dying
         * thread used to leak its dispatcher slot; FP_SCRATCH_SLOTS
         * threaded exits then made every sibling's trapped syscall
         * fail with ENOMEM. */
        (void)fp_sc1(nr, a0);
        for (;;) __asm__ __volatile__("" ::: "memory");
    }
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
        /* Same-process guest: the waiters array pointer is directly
         * usable by the kernel once the host probe says futex_waitv
         * answers; forwarding is exact.  Without the feature it stays
         * fail-closed ENOSYS. */
        return fp_have(FP_FEAT_FUTEX_WAITV)
                   ? fp_sc5(nr, a0, a1, a2, a3, a4)
                   : -FP_ENOSYS;
    case FP_NR_set_robust_list:
        if (!fp_have(FP_FEAT_ROBUST_LIST)) return -FP_ENOSYS;
        return fp_sc2(nr, a0, a1);
    case FP_NR_get_robust_list:
        if (!fp_have(FP_FEAT_ROBUST_LIST)) return -FP_ENOSYS;
        return fp_sc3(nr, a0, a1, a2);
    case FP_NR_clone3: {
        /* Basic clone3 -> clone translation for the plain shapes glibc
         * and Go actually use: no pidfd, no set_tid array, no cgroup.
         * Anything richer stays fail-closed ENOSYS.  The translated
         * arguments fall through into the clone case below, whose
         * ucontext/thread-frame handling a native forward cannot do.
         * clone_args layout (kernel UAPI): flags, pidfd, child_tid,
         * parent_tid, exit_signal, stack, stack_size, tls, set_tid,
         * set_tid_size, cgroup -- 64 bytes through tls (VER0 minimum). */
        unsigned long ca[11];
        for (int i = 0; i < 11; i++) ca[i] = 0;
        long cpy = a1 < 88 ? a1 : 88;
        if (cpy < 64) return -FP_EINVAL;
        if (copy_from_guest(ca, (void *)a0, (size_t)cpy) < 0)
            return -FP_EFAULT;
        /* flags low byte carries exit_signal only in legacy clone;
         * clone3 keeps it separate (ca[4]).  CLONE_PIDFD (0x1000) with
         * ca[1] == 0 must not leak into the legacy parent_tid slot,
         * and bits >= 32 (CLEAR_SIGHAND, INTO_CGROUP) are not
         * translatable.  exit_signal must fit the legacy signal byte
         * and the kernel's <= 64 bound. */
        if (ca[0] & (0xffULL | 0x1000ULL | (~0ULL << 32)))
            return -FP_EINVAL;
        if ((ca[4] & ~0xffULL) || ca[4] > 64) return -FP_EINVAL;
        if (ca[1] || ca[8] || ca[9] || ca[10])
            return -FP_ENOSYS; /* pidfd / set_tid / cgroup: unsupported */
        {
            unsigned long top = ca[5];
            if (ca[5] && ca[6]) {
                top = ca[5] + ca[6];
                if (top < ca[5]) return -FP_EINVAL;
            }
            a0 = (long)(ca[0] | (ca[4] & 0xffUL));
            a1 = (long)top;
            a2 = (long)ca[3];
            a3 = (long)ca[7];
            a4 = (long)ca[2];
        }
        goto clone_dispatch;
    }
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
        long r;
        if (a0 >= (long)FP_FD_CACHE_MIN && !fp_in_vfork_child()) {
            uint32_t tok = fp_thread_token();
            int locked = tid_lock_acquire(&g_safecopy_word, tok);
            r = fp_sc1(FP_NR_close, a0);
            if (r == 0) safecopy_fd_replaced(a0);
            if (locked) tid_lock_release(&g_safecopy_word);
        } else {
            r = fp_sc1(FP_NR_close, a0);
            if (r == 0 && a0 >= (long)FP_FD_CACHE_MIN)
                safecopy_fd_replaced(a0);
        }
        if (r == 0 && a0 >= 0 && a0 < 0x7fffffffL)
            guest_fd_forget((int)a0);
        if (r == 0) l2s_fd_clear(a0);
        return r;
    }

    case FP_NR_close_range: {
        uint32_t c_first = (uint32_t)a0;
        uint32_t c_last = (uint32_t)a1;
        int in_vfork = fp_in_vfork_child();
        /* Kernel validates flags and range before closing anything:
         * unknown flag bits and first > last are EINVAL and must not
         * disturb fd tracking -- a rejected close_range leaves every
         * descriptor open, so range-keyed caches stay valid. */
        /* Kernel-supported flags are CLOSE_RANGE_UNSHARE (2) and
         * CLOSE_RANGE_CLOEXEC (4); bit 0 is undefined and must be EINVAL. */
        if ((a2 & ~6L) != 0 || c_first > c_last) return -FP_EINVAL;
        if (!(a2 & 4)) l2s_fd_clear_range(c_first, c_last);
        /* CLOSE_RANGE_CLOEXEC (4) only sets FD_CLOEXEC: fds stay open,
         * so vdir/dircache/dircache-safe tracking must survive. */
        if (!in_vfork && !(a2 & 4)) {
            if (c_last >= FP_FD_CACHE_MIN)
                fp_dircache_drop_all_fds();
            for (int i = 0; i < FP_DIRFD_SAFE_SZ; i++) {
                if ((uint32_t)i >= c_first && (uint32_t)i <= c_last) {
                    __atomic_store_n(&g_dirfd_safe[i], 0, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_vdir_probed[i], 0, __ATOMIC_RELAXED);
                }
            }
            vdir_clear_range(c_first, c_last);
        }
        int cache_lock = 0;
        if (!(a2 & 4) && c_last >= FP_FD_CACHE_MIN) {
            if (!in_vfork)
                cache_lock = tid_lock_acquire(&g_safecopy_word,
                                              fp_thread_token());
            int cfd = __atomic_load_n(&g_safecopy_fd, __ATOMIC_RELAXED);
            if (cfd >= 0 && (uint32_t)cfd >= c_first &&
                (uint32_t)cfd <= c_last)
                __atomic_store_n(&g_safecopy_fd, -1, __ATOMIC_RELEASE);
        }
        long r = fp_sc3(FP_NR_close_range, a0, a1, a2);
        if (r == -FP_ENOSYS && (a2 & 2)) {
            if (cache_lock) tid_lock_release(&g_safecopy_word);
            return -FP_ENOSYS;  /* no CLOSE_RANGE_UNSHARE before 5.9 */
        }
        if (r == -FP_ENOSYS && (a2 == 0 || a2 == 4)) {
            uint32_t first = (uint32_t)a0;
            uint32_t last = (uint32_t)a1;
            if (first > last) {
                if (cache_lock) tid_lock_release(&g_safecopy_word);
                return -FP_EINVAL;
            }
            long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/fd",
                              FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
            if (dfd < 0) {
                if (cache_lock) tid_lock_release(&g_safecopy_word);
                return -FP_ENOSYS;
            }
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
            if (cache_lock) tid_lock_release(&g_safecopy_word);
            return err;
        }
        if (cache_lock) tid_lock_release(&g_safecopy_word);
        return r;
    }

    case FP_NR_dup:
    case FP_NR_dup3: {
        long r;
        if (nr == FP_NR_dup3 && a1 >= (long)FP_FD_CACHE_MIN &&
            !fp_in_vfork_child()) {
            uint32_t tok = fp_thread_token();
            int locked = tid_lock_acquire(&g_safecopy_word, tok);
            r = fp_sc3(nr, a0, a1, a2);
            if (r >= 0) safecopy_fd_replaced(a1);
            if (locked) tid_lock_release(&g_safecopy_word);
        } else {
            r = (nr == FP_NR_dup) ? fp_sc1(nr, a0) : fp_sc3(nr, a0, a1, a2);
            if (r >= 0 && nr == FP_NR_dup3 && a1 >= (long)FP_FD_CACHE_MIN)
                safecopy_fd_replaced(a1);
        }
        if (r >= 0) l2s_fd_clear(r);
        if (r >= 0 && !fp_in_vfork_child()) {
            guest_fd_forget((int)r);
            vdir_alias((int)a0, (int)r);
        }
        return r;
    }

    case FP_NR_fcntl: {
        long r = fp_sc3(FP_NR_fcntl, a0, a1, a2);
        if (r >= 0 && (a1 == FP_F_DUPFD || a1 == FP_F_DUPFD_CLOEXEC) && !fp_in_vfork_child()) {
            l2s_fd_clear(r);
            guest_fd_forget((int)r);
            vdir_alias((int)a0, (int)r);
        }
        return r;
    }
    case FP_NR_getdents64:
        if ((a0 >= 0 && a0 < 64 &&
             (__atomic_load_n(&g_vdir_mask, __ATOMIC_RELAXED) & (1ULL << a0))) ||
            (a0 >= 64 && a0 < FP_DIRFD_SAFE_SZ &&
             __atomic_load_n(&g_vdir_high_count, __ATOMIC_RELAXED) > 0) ||
            a0 >= FP_DIRFD_SAFE_SZ ||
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
        if (a0 == FP_PR_SET_SECCOMP) {
            /* prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER=2, &prog) is the
             * classic filter-install path (no listener flag exists
             * there); run it through seccomp(SET_MODE_FILTER) with the
             * same pending/installed latch as the seccomp() case so
             * the trap copy paths keep their safe fallback meanwhile. */
            if (a1 != 2) return -FP_EINVAL;
            if (!a2) return -FP_EFAULT;
            int has_trap = guest_fprog_has_trap((uintptr_t)a2);
            __atomic_add_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
            long r;
            {
                FpScratch *prev = NULL, *ps = fp_scratch_acquire_save(&prev);
                r = ps ? guest_seccomp_install_proxy(ps, (uintptr_t)a2, 0) : -FP_ENOMEM;
                if (ps) fp_scratch_release_restore(ps, prev);
            }
            if (r >= 0) {
                __atomic_store_n(&g_guest_seccomp_installed, 1U, __ATOMIC_SEQ_CST);
                /* Monotonic (C1): kernel filters stack cumulatively, so a
                 * later non-TRAP filter must not erase an earlier TRAP. */
                if (has_trap)
                    __atomic_store_n(&g_guest_seccomp_has_trap, 1U,
                                     __ATOMIC_SEQ_CST);
            }
            __atomic_sub_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
            return r;
        }
        return fp_sc5(nr, a0, a1, a2, a3, a4);

    case FP_NR_seccomp: {
        /* SECCOMP_SET_MODE_FILTER = 1.  Publish "pending" for the duration of
         * the call so concurrent trap handlers use the safe fallback, but only
         * latch `installed` when the kernel accepts the filter. */
        if (a0 == 0) return -FP_EINVAL; /* SET_MODE_STRICT: never forward */
        int installing = (a0 == 1);
        /* SECCOMP_FILTER_FLAG_NEW_LISTENER (8): forward unproxied. */
        int listener = installing && (a1 & 8L);
        int has_trap = 0;
        if (installing) {
            has_trap = guest_fprog_has_trap((uintptr_t)a2);
            __atomic_add_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
        }
        long r;
        if (installing && !listener) {
            FpScratch *prev = NULL, *ps = fp_scratch_acquire_save(&prev);
            r = ps ? guest_seccomp_install_proxy(ps, (uintptr_t)a2, a1) : -FP_ENOMEM;
            if (ps) fp_scratch_release_restore(ps, prev);
        } else {
            r = fp_sc3(nr, a0, a1, a2);
        }
        if (installing) {
            /* A successful filter install returns 0, or a listener fd with
             * SECCOMP_FILTER_FLAG_NEW_LISTENER; only negative is failure. */
            if (r >= 0) {
                __atomic_store_n(&g_guest_seccomp_installed, 1U, __ATOMIC_SEQ_CST);
                /* Monotonic (C1): kernel filters stack cumulatively, so a
                 * later non-TRAP filter must not erase an earlier TRAP. */
                if (has_trap)
                    __atomic_store_n(&g_guest_seccomp_has_trap, 1U,
                                     __ATOMIC_SEQ_CST);
            }
            __atomic_sub_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
        }
        return r;
    }

    case FP_NR_uname: {
        if (!a0) return fp_sc1(FP_NR_uname, a0);
        if (!g_cfg->compat_uname) return fp_sc1(FP_NR_uname, a0);
        /* Local buffer + copy_to_guest: a bad guest pointer gives
         * -EFAULT, never a loader fault (W6.3). */
        struct fp_utsname buf;
        long r = fp_sc1(FP_NR_uname, (long)&buf);
        if (r != 0) return r;
        fp_memset(buf.release, 0, sizeof(buf.release));
        fp_memcpy(buf.release, g_cfg->uts_release,
                  fp_strnlen(g_cfg->uts_release, sizeof(buf.release) - 1));
        return copy_to_guest((void *)a0, &buf, sizeof(buf)) < 0 ? -FP_EFAULT : 0;
    }

    case FP_NR_rt_sigprocmask:
        if (a3 != 8) return fp_sc4(FP_NR_rt_sigprocmask, a0, a1, a2, a3);
        return guest_rt_sigprocmask((int)a0, a1, a2, NULL);

    case FP_NR_rt_sigaction: {
        int sig = (int)a0;
        const struct fp_k_sigaction *act = (const struct fp_k_sigaction *)a1;
        struct fp_k_sigaction *oldact = (struct fp_k_sigaction *)a2;
        if (sig == FP_SIGSYS) {
            /* Guest pointers: validate through copy helpers so a bad act
             * or oldact yields -EFAULT instead of a loader SIGSEGV. */
            struct fp_k_sigaction newact;
            if (act && copy_from_guest(&newact, act, sizeof(newact)) < 0)
                return -FP_EFAULT;
            uint32_t tid = fp_thread_token();
            if (!tid_lock_acquire(&g_sigact_word, tid))
                return -FP_EBUSY;
            if (oldact && copy_to_guest(oldact, &g_guest_sigsys_act,
                                        sizeof(g_guest_sigsys_act)) < 0) {
                tid_lock_release(&g_sigact_word);
                return -FP_EFAULT;
            }
            if (act) {
                g_guest_sigsys_act = newact;
                __atomic_store_n(&g_guest_sigsys_fn, (void *)newact.sa_handler_fn,
                                 __ATOMIC_RELEASE);
            }
            tid_lock_release(&g_sigact_word);
            return 0;
        }
        struct fp_k_sigaction clean_act;
        if (act && a3 == 8) {
            if (copy_from_guest(&clean_act, act, sizeof(clean_act)) < 0)
                return -FP_EFAULT;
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
        /* Kernel put_user() semantics: a NULL argument faults, so any
         * NULL is -EFAULT (golden contract), and a bad non-NULL pointer
         * must be -EFAULT via copy_to_guest, never a loader SIGSEGV. */
        if (!a0 || !a1 || !a2) return -FP_EFAULT;
        if (copy_to_guest((void *)a0, &g_state.uid, 4) < 0) return -FP_EFAULT;
        if (copy_to_guest((void *)a1, &g_state.euid, 4) < 0) return -FP_EFAULT;
        if (copy_to_guest((void *)a2, &g_state.suid, 4) < 0) return -FP_EFAULT;
        return 0;
    case FP_NR_getresgid:
        if (!g_cfg->fake_id0) return fp_sc3(nr, a0, a1, a2);
        if (!a0 || !a1 || !a2) return -FP_EFAULT;
        if (copy_to_guest((void *)a0, &g_state.gid, 4) < 0) return -FP_EFAULT;
        if (copy_to_guest((void *)a1, &g_state.egid, 4) < 0) return -FP_EFAULT;
        if (copy_to_guest((void *)a2, &g_state.sgid, 4) < 0) return -FP_EFAULT;
        return 0;
    case FP_NR_getgroups:
        if (!g_cfg->fake_id0) return fp_sc2(nr, a0, a1);
        {
            int gidsetsize = (int)a0;
            if (gidsetsize < 0) return -FP_EINVAL;
            if (gidsetsize == 0) return 1;
        }
        if (!a1) return -FP_EFAULT;
        if (copy_to_guest((void *)a1, &g_state.gid, 4) < 0) return -FP_EFAULT;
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
        /* fd-only callers: an O_PATH descriptor keeps native semantics
         * (EBADF from fchmod/fchown itself); path-form fchownat handles
         * O_PATH via its own empty-path branch. */
        int ov = (!ro && fs) ? fd_overlay_upper_path(a0, fs, 0) : 0;
        if (ov < 0) { if (fs) fp_scratch_release_restore(fs, fprev); return ov; }
        if (ro) { if (fs) fp_scratch_release_restore(fs, fprev); return -FP_EROFS; }
        if (ov >= 1) {
            long r;
            int tfd = fp_overlay_tmp_fd();
            if (nr == FP_NR_fchmod)
                r = tfd >= 0 ? fp_sc3(FP_NR_fchmod, tfd, a1, 0)
                             : fp_sc3(FP_NR_fchmodat, FP_AT_FDCWD, (long)fs->host1, a1);
            else if (g_cfg->fake_id0)
                r = fake_fchown(a0);
            else if (tfd >= 0)
                r = fp_sc3(FP_NR_fchown, tfd, a1, a2);
            else
                r = fp_sc5(FP_NR_fchownat, FP_AT_FDCWD, (long)fs->host1, a1, a2,
                           ov == 2 ? FP_AT_SYMLINK_NOFOLLOW : 0);
            fp_scratch_release_restore(fs, fprev);
            return r;
        }
        if (fs) fp_scratch_release_restore(fs, fprev);
        return nr == FP_NR_fchmod
                   ? fp_sc3(nr, a0, a1, a2)
                   : (g_cfg->fake_id0 ? fake_fchown(a0) : fp_sc3(nr, a0, a1, a2));
    }
    case FP_NR_fstat: {
        /* Local buffer + copy_to_guest (W6.3): direct guest dereferences
         * below would fault the loader on a bad stat pointer. */
        struct fp_stat stbuf;
        long r = fp_sc2(FP_NR_fstat, a0, (long)&stbuf);
        if (r == 0 && !a1) return -FP_EFAULT; /* kernel NULL-buf semantics */
        if (r == 0 && a1) {
            struct fp_stat *st = &stbuf;
            if (g_cfg->link2symlink && FP_S_ISREG(st->st_mode) &&
                st->st_nlink == 1) {
                int cacheable = a0 >= 0 && a0 < FP_L2S_FD_MAX &&
                                !fp_in_vfork_child();
                uint32_t w = 0;
                uint64_t bit = 0;
                int known = 0, is_l2s = 0;
                if (cacheable) {
                    w = (uint32_t)a0 >> 6;
                    bit = 1ULL << ((uint32_t)a0 & 63U);
                    if (__atomic_load_n(&g_l2s_fd_known[w], __ATOMIC_ACQUIRE) &
                        bit) {
                        /* dev/ino RELAXED loads pair with the RELEASE
                         * store of the known bit after the plain stores
                         * became atomic stores below (C4). */
                        if (__atomic_load_n(&g_l2s_fd_dev[(uint32_t)a0],
                                            __ATOMIC_RELAXED) ==
                                (uint64_t)st->st_dev &&
                            __atomic_load_n(&g_l2s_fd_ino[(uint32_t)a0],
                                            __ATOMIC_RELAXED) ==
                                (uint64_t)st->st_ino) {
                            known = 1;
                            is_l2s = (__atomic_load_n(&g_l2s_fd_is[w],
                                                      __ATOMIC_RELAXED) &
                                      bit) != 0;
                        }
                    }
                }
                if (!known) {
                    int probed = 0;
                    FpScratch *fprev = NULL;
                    FpScratch *fs = fp_scratch_acquire_save(&fprev);
                    if (fs) {
                        char fdlink[48];
                        fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d",
                                    (int)a0);
                        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                                        (long)fdlink, (long)fs->scratch,
                                        FP_PATH_MAX - 1);
                        if (n > 0) {
                            fs->scratch[n] = '\0';
                            is_l2s = fp_strstr(fs->scratch, "/.fp.l2s.") != NULL;
                            probed = 1;
                        }
                        fp_scratch_release_restore(fs, fprev);
                    }
                    if (cacheable && probed) {
                        /* C4-5: on fd reuse the known bit is already set,
                         * so clear it before the dev/ino stores -- a
                         * concurrent reader must never pair a torn
                         * (new dev, old ino) with the old is-bit. */
                        __atomic_fetch_and(&g_l2s_fd_known[w], ~bit,
                                           __ATOMIC_RELAXED);
                        __atomic_store_n(&g_l2s_fd_dev[(uint32_t)a0],
                                         (uint64_t)st->st_dev, __ATOMIC_RELAXED);
                        __atomic_store_n(&g_l2s_fd_ino[(uint32_t)a0],
                                         (uint64_t)st->st_ino, __ATOMIC_RELAXED);
                        if (is_l2s)
                            __atomic_fetch_or(&g_l2s_fd_is[w], bit,
                                              __ATOMIC_RELAXED);
                        else
                            __atomic_fetch_and(&g_l2s_fd_is[w], ~bit,
                                               __ATOMIC_RELAXED);
                        __atomic_fetch_or(&g_l2s_fd_known[w], bit,
                                          __ATOMIC_RELEASE);
                    }
                }
                if (is_l2s) st->st_nlink = 2;
            }
            if (FP_S_ISDIR(st->st_mode) && g_cfg->overlay_lower[0]) {
                FpScratch *nprev = NULL;
                FpScratch *ns = fp_scratch_acquire_save(&nprev);
                if (ns) {
                    int fixed = 0;
                    int got_vdir = fp_vdir_guest((int)a0, ns->guest1, FP_PATH_MAX);
                    if (got_vdir)
                        fixed = overlay_dir_nlink_fix(ns->guest1);
                    if (!got_vdir) {
                        /* Unregistered dirfd: resolve via the fd link and
                         * strip the upper (rootfs) prefix, with boundary
                         * checks so sibling prefixes (/upper2 for rootfs
                         * /upper) never synthesize a false guest path. */
                        fp_snprintf(ns->host1, FP_PATH_MAX, "/proc/self/fd/%d",
                                    (int)a0);
                        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                                        (long)ns->host1, (long)ns->guest1,
                                        FP_PATH_MAX - 1);
                        if (n > 0) {
                            ns->guest1[n] = '\0';
                            size_t rl = g_cfg->rootfs_len;
                            const char *gp = NULL;
                            if (rl > 0 && fp_strncmp(ns->guest1, g_cfg->rootfs, rl) == 0) {
                                if ((size_t)n == rl)
                                    gp = "/";
                                else if (ns->guest1[rl] == '/')
                                    gp = ns->guest1 + rl;
                                else if (rl == 1)
                                    gp = ns->guest1; /* rootfs "/" */
                                else if (g_cfg->rootfs[rl - 1] == '/') {
                                    fp_snprintf(ns->host1, FP_PATH_MAX, "/%s",
                                                ns->guest1 + rl);
                                    gp = ns->host1;
                                }
                            }
                            if (gp) fixed = overlay_dir_nlink_fix(gp);
                        }
                    }
                    if (fixed) st->st_nlink = 1;
                    fp_scratch_release_restore(ns, nprev);
                }
            }
            st->st_uid = guest_owner_uid(st->st_uid);
            st->st_gid = guest_owner_gid(st->st_gid);
            if (copy_to_guest((void *)a1, &stbuf, sizeof(stbuf)) < 0)
                return -FP_EFAULT;
        }
        return r;
    }

    /* C3: zero-scratch fast paths in the pre-scratch switch.  accept
     * with a NULL address and recvfrom with a NULL source address
     * need no sockaddr translation, so they must not hold an
     * FpScratch slot while blocking.  Mirrors the NULL branches of
     * handle_accept/handle_recvfrom in sock_unix.c (including
     * guest_fd_forget on the accepted fd); non-NULL falls through
     * via break to the slow switch below. */
    case FP_NR_accept:
        if (!a1) {
            long r = fp_sc3(nr, a0, 0, 0);
            if (r >= 0) guest_fd_forget((int)r);
            return r;
        }
        break;
    case FP_NR_accept4:
        if (!a1) {
            long r = fp_sc4(nr, a0, 0, 0, a3);
            if (r >= 0) guest_fd_forget((int)r);
            return r;
        }
        break;
    case FP_NR_recvfrom:
        if (!a4) return fp_sc6(nr, a0, a1, a2, a3, 0, 0);
        break;

    case FP_NR_newfstatat: {
        int dfd = (int)a0;
        const char *upath = (const char *)a1;
        if (a2 && dfd >= 0 && dfd < FP_DIRFD_SAFE_SZ &&
            !fp_in_vfork_child() &&
            __atomic_load_n(&g_dirfd_safe[dfd], __ATOMIC_RELAXED) == 1) {
            /* Predicates run on a staged copy: a bad guest pointer falls
             * through to the slow path's -EFAULT, never faults here. */
            FpScratch *fprev = NULL;
            int fowned = 0;
            FpScratch *fs = trap_scratch_get(&fprev, &fowned);
            const char *supath = NULL;
            if (fs && stage_guest_path(upath, fs, &supath) == 0 &&
                is_clean_single_component(supath) && !is_proc_leaf(supath)) {
            /* Native branch.  NOFOLLOW writes straight into the guest
             * buffer (kernel EFAULT semantics).  A following stat uses a
             * local buffer first: the probe is lstat, so a dangling
             * symlink must not leave lstat data in the guest buffer
             * before the slow path returns -ENOENT. */
            int follow_req = !(a3 & FP_AT_SYMLINK_NOFOLLOW);
            struct fp_stat lst;
            struct fp_stat *gp = follow_req ? &lst : (struct fp_stat *)a2;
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
                    if (follow_req &&
                        copy_to_guest((void *)a2, gp, sizeof(*gp)) < 0) {
                        trap_scratch_put(fs, fprev, fowned);
                        return -FP_EFAULT;
                    }
                }
                trap_scratch_put(fs, fprev, fowned);
                return r;
            }
            }
            if (fs) trap_scratch_put(fs, fprev, fowned);
        }
        break;
    }

    case FP_NR_statx: {
        int dfd = (int)a0;
        const char *upath = (const char *)a1;
        int fl = (int)a2;
        FpScratch *fprev = NULL;
        int fowned = 0;
        FpScratch *fs = NULL;
        const char *supath = NULL;
        int staged = 0;
        if (a4) {
            /* fake-proc and clean-component predicates run on a staged
             * copy; a bad pointer breaks to the slow path's -EFAULT. */
            fs = trap_scratch_get(&fprev, &fowned);
            staged = fs && stage_guest_path(upath, fs, &supath) == 0;
            if (staged && fake_proc_meta(supath)) {
                struct fp_statx tmp;
                fake_proc_fill_statx(supath, &tmp);
                trap_scratch_put(fs, fprev, fowned);
                return copy_to_guest((void *)a4, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
            }
        }
        if (a4 && fp_have(FP_FEAT_STATX) && dfd >= 0 && dfd < FP_DIRFD_SAFE_SZ &&
            !fp_in_vfork_child() &&
            __atomic_load_n(&g_dirfd_safe[dfd], __ATOMIC_RELAXED) == 1 &&
            staged && is_clean_single_component(supath) && !is_proc_leaf(supath)) {
            /* Local buffer: a fallthrough to the slow path must not
             * leave lstat data in the guest buffer when the slow path
             * then fails (the kernel writes nothing on error). */
            struct fp_statx gstx;
            struct fp_statx *gp = &gstx;
            long r = host_statx(dfd, (const char *)a1,
                                fl | FP_AT_SYMLINK_NOFOLLOW,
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
                    if (copy_to_guest((void *)a4, gp, sizeof(*gp)) < 0) {
                        trap_scratch_put(fs, fprev, fowned);
                        return -FP_EFAULT;
                    }
                }
                trap_scratch_put(fs, fprev, fowned);
                return r;
            }
        }
        if (fs) trap_scratch_put(fs, fprev, fowned);
        break;
    }
clone_dispatch:;
    case FP_NR_clone: {
        long cflags = a0;
        uint64_t orig_child_stack = (uint64_t)a1;
        int is_vfork = ((cflags & (FP_CLONE_VM | FP_CLONE_VFORK)) == (FP_CLONE_VM | FP_CLONE_VFORK)) &&
                       !(cflags & FP_CLONE_THREAD);
        int mt = is_vfork ? process_has_other_threads() : 0;
        FpScratch *vs = NULL, *vs_prev = NULL;
        if (is_vfork) {
            vs = fp_scratch_acquire_save(&vs_prev);
            if (vs) fp_overlay_bind_scratch(NULL);
        }
        int alt_ok = is_vfork && vs && uc &&
                     !(uc->uc_stack.ss_flags & FP_SS_DISABLE) &&
                     uc->uc_stack.ss_sp != NULL &&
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
            if (vs) fp_scratch_release_restore(vs, vs_prev);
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
        /* Shared-VM child (CLONE_THREAD or raw CLONE_VM): the child must not
         * resume on the parent's handler stack (shared mm, concurrent use).
         * Prebuild a copy of the signal frame on a private mapping and call
         * clone through the gate's child-start entry: the child loads the
         * continuation from that private stack, switches SP, and rt_sigreturns
         * straight into the guest with x0=0, SP=orig_child_stack and its own
         * altstack (asp).  This also keeps every thread's SIGSYS frame off the
         * parent's altstack on kernels that inherit the altstack across
         * clone(CLONE_THREAD). */
        if ((cflags & FP_CLONE_SETTLS) && g_cfg->overlay_lower[0])
            fp_overlay_invalidate_tls_key((uint64_t)a3);
        if (is_clone_vm && !is_vfork) {
            if (!uc) return -FP_ENOSYS;
            int alt_slot = -1;
            unsigned char *asp = thr_altstack_claim(&alt_slot);
            if (!asp) {
                /* Every pooled slot is owned by a live thread (or its mmap
                 * failed): fall back to an unpooled mapping. */
                long m = fp_sc6(FP_NR_mmap, 0, FP_RUNTIME_ALTSTACK_SIZE,
                                FP_PROT_READ | FP_PROT_WRITE,
                                FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
                if (m <= 0) return (int)(m == 0 ? -FP_ENOMEM : m);
                asp = (unsigned char *)m;
                alt_slot = -1;
            }
            /* Keep the copied frame 8 KiB above the mapping base: the child
             * runs with SP=fbuf, so even an unexpected signal frame (4688
             * bytes) still lands inside the mapping instead of below it. */
            char *fbuf = (char *)asp + 8192;
            /* Copy the whole arm64 rt_sigframe: siginfo (128) + ucontext
             * including its 16-byte aligned 4096-byte __reserved area
             * (464 + 4096).  The kernel packs the fpsimd/sve/esr contexts
             * into __reserved; a truncated copy loses sve_context (VL=16
             * needs 1112 bytes after fpsimd_context) and rt_sigreturn kills
             * the child on SVE hardware. */
            fp_memcpy(fbuf, (const char *)uc - 128, 128 + 464 + 4096);
            /* SVE VL > 512 / SME extension state lives in extra_context
             * records inside __reserved whose datap points past the frame
             * (on the parent's stack).  Relocate that data behind the copy
             * so the child's rt_sigreturn never reads the parent's stack. */
            {
                char *resv = fbuf + 128 + 464;
                char *xend = resv + 4096;
                size_t avail = (size_t)((char *)asp + FP_RUNTIME_ALTSTACK_SIZE - xend);
                if (fp_relocate_extra_context(resv, 4096, xend, avail) < 0) {
                    if (alt_slot >= 0)
                        thr_altstack_abort(alt_slot);
                    else
                        (void)fp_sc2(FP_NR_munmap, (long)asp,
                                     FP_RUNTIME_ALTSTACK_SIZE);
                    return -FP_ENOMEM;
                }
            }
            struct fp_ucontext *cuc = (struct fp_ucontext *)(fbuf + 128);
            cuc->regs[0] = 0;
            if (orig_child_stack != 0) cuc->sp = orig_child_stack;
            cuc->uc_stack.ss_sp = (void *)asp;
            cuc->uc_stack.ss_flags = 0;
            cuc->uc_stack.ss_size = FP_RUNTIME_ALTSTACK_SIZE;
            uintptr_t *top = (uintptr_t *)(asp + FP_RUNTIME_ALTSTACK_SIZE - 16);
            top[0] = (uintptr_t)fp_clone_child_resume;
            top[1] = (uintptr_t)fbuf;
            long (*cg)(long, long, long, long, long, long, long) =
                (void *)(FP_GATE_ADDR + FP_GATE_CLONE_OFF);
            /* Block maskable signals (except SIGSYS) across clone: the child
             * reaches rt_sigreturn on its private stack before any handler
             * can run, and rt_sigreturn atomically restores cuc->uc_sigmask,
             * uc_stack and orig_child_stack. */
            uint64_t bset = ~(1ULL << (FP_SIGSYS - 1));
            uint64_t oset = 0;
            long smr = fp_sc4(FP_NR_rt_sigprocmask, FP_SIG_BLOCK,
                              (long)&bset, (long)&oset, 8);
            long r = cg(cflags, (long)top, a2, a3, a4, 0, FP_NR_clone);
            if (smr == 0)
                (void)fp_sc4(FP_NR_rt_sigprocmask, FP_SIG_SETMASK,
                             (long)&oset, 0, 8);
            if (r > 0) {
                /* CLONE_THREAD: the child joins our thread group (tgid ==
                 * g_proc_pid); raw CLONE_VM without CLONE_THREAD starts its
                 * own group whose tgid is the child's pid r. */
                long child_tgid = (cflags & FP_CLONE_THREAD) ? (long)fp_sc0(FP_NR_getpid) : r;
                if (alt_slot < 0)
                    thr_altstack_track_unpooled(asp, r, child_tgid);
                else
                    thr_altstack_commit(alt_slot, r, child_tgid);
            } else {
                if (alt_slot >= 0)
                    thr_altstack_abort(alt_slot);
                else
                    (void)fp_sc2(FP_NR_munmap, (long)asp,
                                 FP_RUNTIME_ALTSTACK_SIZE);
            }
            return (int)r;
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
            if (is_vfork) {
                /* vfork shares the parent's mm, so this call chain runs on
                 * the parent's frozen handler/dispatch frames.  Unwinding
                 * through them or calling any helper that spills to the
                 * stack would clobber the parent's saved registers and return
                 * address.  Resume the guest straight from the saved
                 * sigframe (uc_stack already points at vs->stack_pad). */
                uc->regs[0] = 0;
                /* rt_sigreturn reads the frame from the current SP: arm64
                 * rt_sigframe is { struct siginfo info; struct ucontext uc; }
                 * with a 128-byte siginfo, so the frame starts 128 bytes
                 * before uc. */
                uintptr_t fsp = (uintptr_t)uc - 128;
                __asm__ __volatile__("mov sp, %0\n\tbr %1" ::
                                     "r"(fsp),
                                     "r"(fp_rt_sigreturn_trampoline) : "memory");
            }
            runtime_altstack_install(g_runtime_altstack,
                                     sizeof(g_runtime_altstack));
            if (!(cflags & FP_CLONE_VM)) {
                g_proc_pid = (int)fp_sc0(FP_NR_getpid);
                __atomic_store_n(&g_vfork_active, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&g_brk_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_sigact_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_vdir_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_ro_lock, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_ro_global_lock, 0ULL, __ATOMIC_RELEASE);
                ro_global_after_fork();
                {
                    int inherited = __atomic_exchange_n(&g_safecopy_fd, -1,
                                                        __ATOMIC_RELEASE);
                    if (inherited >= 0) fp_sc1(FP_NR_close, inherited);
                }
                __atomic_store_n(&g_safecopy_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_dac_word, 0ULL, __ATOMIC_RELEASE);
                fp_memset(g_dac_slots, 0, sizeof(g_dac_slots));
                fp_locks_reset_after_fork();
                vdir_after_fork();
                if (!is_vfork && g_cfg->overlay_lower[0])
                    fp_overlay_after_fork();
                fp_scratch_reset_all();
                thr_altstack_after_fork();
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
                fp_scratch_release_restore(vs, vs_prev);
        }
        return r;
    }

    case FP_NR_execve: {
        /* A tight-altstack dispatch blocked maskable signals; a successful
         * exec never returns through rt_sigreturn, so carry the interrupted
         * guest mask through the loader instead of unblocking here (which
         * would let a nested SA_ONSTACK signal overwrite this frame). */
        uint64_t em = uc ? (uc->uc_sigmask[0] & ~(1ULL << (FP_SIGSYS - 1))) : 0;
        l2s_fd_clear_all();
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
        l2s_fd_clear_all();
        return fp_exec_in_process((const char *)a1, (char *const *)a2,
                                  (char *const *)a3, (int)a0, (int)a4, em, uc != NULL);
    }
    }
    /* Reuse the scratch slot whose stack_pad is our current dispatch stack
     * (fp_svc_dispatch's altstack slot): one slot per in-flight syscall
     * instead of two, so preempted threads cannot exhaust the
     * FP_SCRATCH_SLOTS-slot pool at ~FP_SCRATCH_SLOTS/2 concurrent
     * trapped syscalls.  Other paths (SIGSYS on the guest or runtime
     * altstack) acquire their own slot as before. */
    /* Only the svc dispatcher (uc == NULL) owns the slot whose stack_pad is
     * our stack.  A SIGSYS handler runs on an altstack: in a vfork child
     * that altstack is the parent's snapshot slot's stack_pad, whose string
     * fields hold the frozen parent's cwd/vroot/dirfd snapshot — reusing it
     * as scratch would overwrite the snapshot before vfork_restore(). */
    FpScratch *s = uc ? NULL : fp_scratch_from_sp();
    int s_owned = 0;
    int s_busy = 0;
    FpScratch *s_prev = NULL;
    if (s) {
        s_busy = 1;
        s_prev = fp_overlay_bound_scratch();
        fp_overlay_bind_scratch(s);
    } else {
        /* Save the outer dispatcher's binding so a nested signal handler's
         * dispatch does not strand it (release restores prev first). */
        s = fp_scratch_acquire_save(&s_prev);
        s_owned = 1;
    }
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
        if (copy_to_guest(buf, s->guest1, len) < 0) { res = -FP_EFAULT; break; }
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
        const char *supath = NULL;
        {
            long sgr = stage_guest_path(upath, s, &supath);
            if (sgr) { res = sgr; break; }
        }
        long fake = fake_proc_open(supath, fl, s);
        if (fake >= 0) { res = fake; break; }
        if (supath && g_cfg->preload_path[0] && fp_strcmp(supath, FP_PRELOAD_GUEST_PATH) == 0) {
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
                if (res == -FP_EACCES)
                    res = dac_open_override(s->host1, s->guest1,
                                            (int)a2 | FP_O_NOFOLLOW, a3, NULL,
                                            res, s);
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
        if (how->mode && !(how->flags & FP_O_CREAT) &&
            (how->flags & FP_O_TMPFILE) != FP_O_TMPFILE) {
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
        const char *supath = NULL;
        {
            long sgr = stage_guest_path(upath, s, &supath);
            if (sgr) { res = sgr; break; }
        }
        if ((resf & (FP_RESOLVE_NO_MAGICLINKS | FP_RESOLVE_NO_SYMLINKS)) &&
            fp_path_has_magiclink(supath)) {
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
            int cr = open2_compose(s->xhost1, supath, (resf & FP_RESOLVE_IN_ROOT) != 0,
                                   s->xguest1, FP_PATH_MAX);
            if (cr < 0) { res = cr; break; }
            path = s->xguest1;
            target_dfd = FP_AT_FDCWD;
        }
        int fl = (int)how->flags;
        int follow = !((fl & FP_O_NOFOLLOW) || ((fl & (FP_O_CREAT | FP_O_EXCL)) == (FP_O_CREAT | FP_O_EXCL)));
        /* The lookup pass exists to pin overlay reads before any copy-up
         * and to let EXDEV precede fake-proc synthesis.  Outside overlay
         * and outside /proc the main walker enforces NO_XDEV itself via
         * xflags, so a second full translation is skipped there. */
        if ((resf & FP_RESOLVE_NO_XDEV) &&
            (g_cfg->overlay_lower[0] || fp_strcmp(path, "/proc") == 0 ||
             fp_strncmp(path, "/proc/", 6) == 0)) {
            /* Lookup-only EXDEV verdict pass: pin the overlay to read
             * mode so it cannot create or copy-up before the RO check
             * below has run, and run before fake_proc_open (a synthetic
             * /proc file still crosses a bind and has to fail EXDEV). */
            int ov_saved = fp_overlay_mode();
            if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_READ);
            int special_chk = FP_SPECIAL_NONE;
            int chk = fp_translate_path_scoped_ex(target_dfd, path, follow,
                                                  s->host1, s->guest1, &special_chk,
                                                  xflags, s, scope ? s->xhost1 : NULL);
            if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved);
            if (chk == -FP_EXDEV) { res = -FP_EXDEV; break; }
        }
        long fake = fake_proc_open(scope ? path : supath, (int)how->flags, s);
        if (fake >= 0) { res = fake; break; }
        if (g_cfg->preload_path[0] && fp_strcmp(scope ? path : supath, FP_PRELOAD_GUEST_PATH) == 0) {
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
        const char *supath = NULL;
        {
            long sgr = stage_guest_path(upath, s, &supath);
            if (sgr) { res = sgr; break; }
        }
        if (a2 && fake_proc_meta(supath)) {
            struct fp_stat tmp;
            fake_proc_fill_stat(supath, &tmp);
            res = copy_to_guest((void *)a2, &tmp, sizeof(tmp)) == 0 ? 0 : -FP_EFAULT;
            break;
        }
        /* Native branches stat straight into the guest buffer (the kernel
         * answers EFAULT itself) and patch uid/gid/nlink in place;
         * branches needing a whole-struct swap (link2symlink NOFOLLOW
         * target, cached stat, synthetic fills) keep the local buffer
         * and the single copy_to_guest publish. */
        int l2s_empty_fd = 0;
        struct fp_stat lst;
        struct fp_stat *sp = &lst;
        int l2s_empty = (a3 & FP_AT_EMPTY_PATH) && supath[0] == '\0';
        int direct = a2 && !(g_cfg->link2symlink &&
                             ((a3 & FP_AT_SYMLINK_NOFOLLOW) || l2s_empty));
        if (supath && g_cfg->preload_path[0] && fp_strcmp(supath, FP_PRELOAD_GUEST_PATH) == 0) {
            res = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)g_cfg->preload_path, (long)&lst, a3);
        } else if ((a3 & FP_AT_EMPTY_PATH) && supath[0] == '\0') {
            l2s_empty_fd = 1;
            fp_snprintf(s->host1, FP_PATH_MAX, "/proc/self/fd/%d", (int)a0);
            res = fp_sc4(FP_NR_newfstatat, a0, a1,
                         (long)(direct ? (struct fp_stat *)a2 : &lst), a3);
            if (direct && res == 0) sp = (struct fp_stat *)a2;
        } else {
            int follow = !(a3 & FP_AT_SYMLINK_NOFOLLOW);
            /* The cleaner stats with lstat; only a NOFOLLOW request may
             * publish those bytes directly into the guest buffer. */
            int stat_direct = direct && (a3 & FP_AT_SYMLINK_NOFOLLOW);
            struct fp_stat cached_st;
            int cached_ok = 0;
            int cached_rc = 0;
            int rc = fp_translate_path_stat((int)a0, upath, follow,
                                            s->host1, s->guest1, &special,
                                            stat_direct ? (struct fp_stat *)a2
                                                        : (a2 ? &cached_st : NULL),
                                            &cached_ok, &cached_rc, s);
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
                if (stat_direct && special == FP_SPECIAL_NONE) {
                    /* try_fast_clean already statted straight into the
                     * guest buffer (kernel copy-out, -EFAULT safe);
                     * resolv_hit is excluded by the else-if chain. */
                    sp = (struct fp_stat *)a2;
                } else {
                    fp_memcpy(&lst, &cached_st, sizeof(lst));
                }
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
            if (g_cfg->link2symlink &&
                ((a3 & FP_AT_SYMLINK_NOFOLLOW) || l2s_empty_fd) &&
                FP_S_ISLNK(sp->st_mode) && special == FP_SPECIAL_NONE) {
                /* AT_EMPTY_PATH: /proc/self/fd/N readlink yields the
                 * symlink's own pathname, never its .fp.l2s.* target text;
                 * readlinkat(fd, "") yields the target text itself. */
                long n = l2s_empty_fd
                    ? fp_sc4(FP_NR_readlinkat, (int)a0, (long)"",
                             (long)s->scratch, FP_PATH_MAX - 1)
                    : fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                             (long)s->scratch, FP_PATH_MAX - 1);
                if (n > 0) {
                    s->scratch[n] = '\0';
                    const char *link_host = s->host1;
                    int can_resolve = 1;
                    if (l2s_empty_fd) {
                        can_resolve = 0;
                        long hn = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                                         (long)s->host1, (long)s->xhost1,
                                         FP_PATH_MAX - 1);
                        if (hn > 0) {
                            s->xhost1[hn] = '\0';
                            link_host = s->xhost1;
                            can_resolve = 1;
                        }
                    }
                    if (can_resolve &&
                        fp_strstr(s->scratch, "/.fp.l2s.") != NULL &&
                        l2s_resolve_target(link_host, s->scratch, s->host2) == 0) {
                        struct fp_stat tgt;
                        long rr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                                         (long)&tgt, 0);
                        if (rr == 0) {
                            fp_memcpy(sp, &tgt, sizeof(*sp));
                            if (sp->st_nlink == 1) sp->st_nlink = 2;
                        }
                    }
                }
            } else if (g_cfg->link2symlink && s->l2s_hit &&
                       sp->st_nlink == 1 && FP_S_ISREG(sp->st_mode) &&
                       special == FP_SPECIAL_NONE) {
                /* A followed stat through a link2symlink backing file must look
                 * like a real hardlink: shadow's useradd checks
                 * stat(lock).st_nlink == 2 and aborts("lock file already used")
                 * otherwise, which breaks every dpkg maintainer script that
                 * creates a system user. */
                sp->st_nlink = 2;
            }
            if (FP_S_ISDIR(sp->st_mode) && special == FP_SPECIAL_NONE) {
                if (!l2s_empty_fd) {
                    if (overlay_dir_nlink_fix(s->guest1)) sp->st_nlink = 1;
                } else if (fp_vdir_guest((int)a0, s->guest1, FP_PATH_MAX) &&
                           overlay_dir_nlink_fix(s->guest1)) {
                    sp->st_nlink = 1;
                }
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
        const char *supath = NULL;
        {
            long sgr = stage_guest_path(upath, s, &supath);
            if (sgr) { res = sgr; break; }
        }
        /* Native branches statx straight into the guest buffer and patch
         * uid/gid/nlink in place; swap/synthetic branches keep the local
         * buffer + single copy_to_guest (see newfstatat). */
        int l2s_empty_fd = 0;
        struct fp_statx lstx;
        struct fp_statx *spx = &lstx;
        int l2s_empty = (a2 & FP_AT_EMPTY_PATH) && supath[0] == '\0';
        int direct = a4 && fp_have(FP_FEAT_STATX) &&
                     !(g_cfg->link2symlink &&
                       ((a2 & FP_AT_SYMLINK_NOFOLLOW) || l2s_empty));
        if (supath && g_cfg->preload_path[0] && fp_strcmp(supath, FP_PRELOAD_GUEST_PATH) == 0) {
            res = host_statx(FP_AT_FDCWD, g_cfg->preload_path, (int)a2,
                             (uint32_t)a3, &lstx);
        } else if ((a2 & FP_AT_EMPTY_PATH) && supath[0] == '\0') {
            l2s_empty_fd = 1;
            fp_snprintf(s->host1, FP_PATH_MAX, "/proc/self/fd/%d", (int)a0);
            res = direct ? host_statx_guest((int)a0, (const char *)a1, (int)a2,
                                            (uint32_t)a3, (struct fp_statx *)a4)
                         : host_statx((int)a0, (const char *)a1, (int)a2,
                                      (uint32_t)a3, &lstx);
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
                res = spx == (struct fp_statx *)a4
                          ? host_statx_guest(FP_AT_FDCWD, s->host1, (int)a2,
                                             (uint32_t)a3, spx)
                          : host_statx(FP_AT_FDCWD, s->host1, (int)a2,
                                       (uint32_t)a3, spx);
            }
            if (res < 0 && (res == -FP_ENOENT || res == -FP_EACCES)) {
                if (android_compat_host_override(s->guest1, s->host2)) {
                    res = spx == (struct fp_statx *)a4
                              ? host_statx_guest(FP_AT_FDCWD, s->host2, (int)a2,
                                                 (uint32_t)a3, spx)
                              : host_statx(FP_AT_FDCWD, s->host2, (int)a2,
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
            if (g_cfg->link2symlink &&
                ((a2 & FP_AT_SYMLINK_NOFOLLOW) || l2s_empty_fd) &&
                FP_S_ISLNK(spx->stx_mode) && special == FP_SPECIAL_NONE) {
                long n = l2s_empty_fd
                    ? fp_sc4(FP_NR_readlinkat, (int)a0, (long)"",
                             (long)s->scratch, FP_PATH_MAX - 1)
                    : fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                             (long)s->scratch, FP_PATH_MAX - 1);
                if (n > 0) {
                    s->scratch[n] = '\0';
                    const char *link_host = s->host1;
                    int can_resolve = 1;
                    if (l2s_empty_fd) {
                        can_resolve = 0;
                        long hn = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                                         (long)s->host1, (long)s->xhost1,
                                         FP_PATH_MAX - 1);
                        if (hn > 0) {
                            s->xhost1[hn] = '\0';
                            link_host = s->xhost1;
                            can_resolve = 1;
                        }
                    }
                    if (can_resolve &&
                        fp_strstr(s->scratch, "/.fp.l2s.") != NULL &&
                        l2s_resolve_target(link_host, s->scratch, s->host2) == 0) {
                        struct fp_statx tgtx;
                        long rr = host_statx(FP_AT_FDCWD, s->host2, 0,
                                             (uint32_t)a3, &tgtx);
                        if (rr == 0) {
                            fp_memcpy(spx, &tgtx, sizeof(*spx));
                            if (spx->stx_nlink == 1) spx->stx_nlink = 2;
                        }
                    }
                }
            } else if (g_cfg->link2symlink && s->l2s_hit &&
                       spx->stx_nlink == 1 && FP_S_ISREG(spx->stx_mode) &&
                       special == FP_SPECIAL_NONE) {
                spx->stx_nlink = 2;
            }
            if (FP_S_ISDIR(spx->stx_mode) && special == FP_SPECIAL_NONE) {
                if (!l2s_empty_fd) {
                    if (overlay_dir_nlink_fix(s->guest1)) spx->stx_nlink = 1;
                } else if (fp_vdir_guest((int)a0, s->guest1, FP_PATH_MAX) &&
                           overlay_dir_nlink_fix(s->guest1)) {
                    spx->stx_nlink = 1;
                }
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
        const char *supath = NULL;
        {
            long sgr = stage_guest_path(upath, s, &supath);
            if (sgr) { res = sgr; break; }
        }
        if (supath[0] == '\0' && !(flags & FP_AT_EMPTY_PATH)) {
            res = -FP_ENOENT;
            break;
        }
        if (fake_proc_meta(supath) && !(flags & FP_AT_EMPTY_PATH)) {
            /* synthesized files are regular 0444: readable, not writable/exec */
            res = ((int)a2 & (2 | 1)) ? -FP_EACCES : 0;
            break;
        }
        if ((flags & FP_AT_EMPTY_PATH) && supath[0] == '\0') {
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
        {
            long ee = upath ? guest_path_empty(upath) : 0;
            if (ee < 0) { res = (int)ee; break; }
            if (ee) {
            long n = fp_sc4(FP_NR_readlinkat, a0, a1, (long)s->scratch, FP_PATH_MAX - 1);
            if (n < 0) { res = n; break; }
            s->scratch[n] = '\0';
            const char *g = host_link_to_guest(s->scratch, (int)a0, s);
            res = write_readlink_str(g ? g : s->scratch, (char *)a2, (size_t)a3);
            break;
            }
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
        res = dac_mkdir_override(s, res, a2);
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
        int l2s_rel = 0;
        if (g_cfg->link2symlink && !(a2 & FP_AT_REMOVEDIR)) {
            long tn = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host1,
                             (long)s->host2, FP_PATH_MAX - 1);
            if (tn > 0) {
                s->host2[tn] = '\0';
                if (l2s_local_base(s->host2)) l2s_rel = 1;
            }
        }
        res = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, a2);
        res = dac_unlink_override(s, res, a2);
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
                            if (l2s_rmdir_removable(de->d_name)) any_l2s = 1;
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
                            if (l2s_rmdir_removable(de->d_name))
                                fp_sc3(FP_NR_unlinkat, dfd, (long)de->d_name, 0);
                            off += rl;
                        }
                    }
                    res = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, a2);
                    res = dac_unlink_override(s, res, a2);
                }
                fp_sc1(FP_NR_close, dfd);
            }
        }
        if (res == 0) {
            if (l2s_rel) l2s_gc_after_unlink(s);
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
        res = dac_mknod_override(s, res, a2, a3);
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
            /* Kernel order: getname(oldname) then getname(newname), both
             * copy the user string before any parent (dirfd) lookup.  Check
             * the old pointer first so renameat(AT_FDCWD, NULL, -1, "b")
             * answers EFAULT like Linux, not ENOTDIR from newdirfd. */
            char oc0 = 0;
            if (copy_from_guest(&oc0, (void *)a1, 1) != 0) {
                res = -FP_EFAULT;
                break;
            }
            /* Kernel resolves both parents (filename_parent) before
             * looking up the source: a non-directory newdirfd answers
             * ENOTDIR even when the source is missing.  An absolute
             * newpath ignores newdirfd entirely (renameat(AT_FDCWD,
             * "/a", -1, "/b") must succeed), so validate it only for a
             * relative newpath; an O_PATH symlink fd is not a directory
             * parent and must not be followed. */
            char nc0 = 0;
            if (copy_from_guest(&nc0, (void *)a3, 1) != 0) {
                res = -FP_EFAULT;
                break;
            }
            if (oc0 == '\0' || nc0 == '\0') {
                res = -FP_ENOENT;
                break;
            }
            if (nc0 != '/' && (int)a2 != FP_AT_FDCWD) {
                struct fp_stat pst;
                long prc = fp_sc2(FP_NR_fstat, a2, (long)&pst);
                if (prc != 0) { res = prc; break; }
                if (!FP_S_ISDIR(pst.st_mode)) { res = -FP_ENOTDIR; break; }
            }
        }
        if (g_cfg->overlay_lower[0] && (rflags & 4U) == 0) {
            /* Fail-before-copy-up verdicts in read mode: the mode-8
             * source translation below copies the lower tree up, so
             * mountpoint/missing/RO/conflict answers the kernel would
             * give anyway are taken here first, against the merged
             * view, without mutating upper.  The post-translation
             * checks below re-run identically on the mode-8/11 paths. */
            int ov_saved_pre = fp_overlay_mode();
            fp_overlay_set_write(FP_OV_MODE_READ);
            int pre_err = 0;
            struct fp_stat pre_src_st, pre_dst_st;
            int have_src = 0, have_dst = 0;
            int prc_pre = fp_translate_path((int)a0, (const char *)a1, 0,
                                            s->host1, s->guest1, NULL, s);
            if (prc_pre == 0 && fp_is_mountpoint(s->guest1))
                pre_err = -FP_EBUSY;
            if (!pre_err && prc_pre == 0) {
                /* Park the source paths: the destination translate below
                 * borrows host1/guest1 as walker cursors and would
                 * clobber them before the source stat. */
                fp_strcpy(s->xhost1, s->host1);
                fp_strcpy(s->xguest1, s->guest1);
                int prc_pre2 = fp_translate_path((int)a2, (const char *)a3, 0,
                                                 s->host2, s->guest2, NULL, s);
                if (prc_pre2 == 0 && fp_is_mountpoint(s->guest2))
                    pre_err = -FP_EBUSY;
                if (!pre_err && prc_pre2 == 0) {
                    if (fp_overlay_gone(s->xguest1)) {
                        pre_err = -FP_ENOENT;
                    } else if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->xhost1,
                                      (long)&pre_src_st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                        have_src = 1;
                    } else if (fp_snprintf(s->scratch, FP_PATH_MAX, "%s%s",
                                           g_cfg->overlay_lower, s->xguest1) < FP_PATH_MAX &&
                               fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                                      (long)&pre_src_st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                        have_src = 1;
                    } else {
                        pre_err = -FP_ENOENT;
                    }
                    if (!pre_err) {
                        long ro_pre = ro_deny(s->xguest1);
                        if (!ro_pre) ro_pre = ro_deny(s->guest2);
                        if (ro_pre) pre_err = (int)ro_pre;
                    }
                    if (!pre_err && !fp_overlay_gone(s->guest2)) {
                        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                                   (long)&pre_dst_st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                            have_dst = 1;
                        } else if (fp_snprintf(s->scratch, FP_PATH_MAX, "%s%s",
                                               g_cfg->overlay_lower, s->guest2) < FP_PATH_MAX &&
                                   fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                                          (long)&pre_dst_st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                            have_dst = 1;
                        }
                    }
                    if (!pre_err && (rflags & 1U) && have_dst) pre_err = -FP_EEXIST;
                    if (!pre_err && (rflags & 2U) && have_src && !have_dst) pre_err = -FP_ENOENT;
                    if (!pre_err && have_src && have_dst && (rflags & 3U) == 0 &&
                        fp_strcmp(s->xguest1, s->guest2) != 0) {
                        int src_dir = FP_S_ISDIR(pre_src_st.st_mode) != 0;
                        int dst_dir = FP_S_ISDIR(pre_dst_st.st_mode) != 0;
                        if (!src_dir && dst_dir) pre_err = -FP_EISDIR;
                        else if (src_dir && !dst_dir) pre_err = -FP_ENOTDIR;
                        else if (src_dir && dst_dir &&
                                 fp_overlay_dir_has_visible_children(s->guest2, s))
                            pre_err = -FP_ENOTEMPTY;
                    }
                }
            }
            fp_overlay_set_write(ov_saved_pre);
            if (pre_err) { res = pre_err; break; }
        }
        /* Overlay rename source must be copied up first (mode 8): a
         * read-mode translation would hand the kernel the lower path and
         * rename (or fail on) the lower object instead of the upper copy. */
        int ov_saved_src = fp_overlay_mode();
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_RENAME);
        int rc = fp_translate_path((int)a0, (const char *)a1, 0, s->host1, s->guest1, NULL, s);
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_src);
        if (rc < 0) { res = rc; break; }
        if (fp_is_mountpoint(s->guest1)) { res = -FP_EBUSY; break; }
        fp_strcpy(s->xhost1, s->host1);
        fp_strcpy(s->xguest1, s->guest1);
        /* EXCHANGE needs the destination copied up too (mode 8); plain
         * replacement uses mode 11 so the victim is never copied up. */
        { int ov_saved = fp_overlay_mode(); if (g_cfg->overlay_lower[0]) fp_overlay_set_write((rflags & 2U) ? FP_OV_MODE_RENAME : FP_OV_MODE_RENAME_DST); rc = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s); if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved); }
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
                                        fp_strcmp(nm, ".fp-wh") != 0 &&
                                        fp_strcmp(nm, ".fp-cu") != 0) {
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
        /* A plain rename over a -L symlink removes the only name keeping a
         * local l2s backing alive; read the victim's target before the host
         * rename replaces it so the backing can be GC'd on success (EXCHANGE
         * leaves the old destination symlink in place, so it is exempt). */
        int l2s_dst_rel = 0;
        if (g_cfg->link2symlink && (rflags & 2U) == 0) {
            long tn = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->host2,
                             (long)s->ov_tmp1, FP_PATH_MAX - 1);
            if (tn > 0) {
                s->ov_tmp1[tn] = '\0';
                if (l2s_local_base(s->ov_tmp1)) {
                    /* Survive the overlay post-step, which reuses ov_tmp1. */
                    fp_strcpy(s->xhost1, s->ov_tmp1);
                    l2s_dst_rel = 1;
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
        res = dac_rename_override(nr, a4, s, res);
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
        if (res == 0 && l2s_dst_rel)
            l2s_gc_for_target(s, s->host2, s->xhost1);
        break;
    }

    case FP_NR_symlinkat: {
        int rc = fp_translate_path((int)a1, (const char *)a2, 0, s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc3(FP_NR_symlinkat, a0, FP_AT_FDCWD, (long)s->host1);
        res = dac_symlink_override(a0, s, res);
        if (res == 0) { fp_dircache_invalidate(); if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest1); }
        break;
    }

    case FP_NR_linkat: {
        /* linkat(fd, "", AT_FDCWD, newpath, AT_EMPTY_PATH) names an O_TMPFILE
         * fd: the old path is a bare fd, so translate only the new path. */
        int linkat_empty = 0;
        if ((a4 & FP_AT_EMPTY_PATH) && a1) {
            long ee = guest_path_empty((const char *)a1);
            if (ee < 0) { res = (int)ee; break; }
            linkat_empty = ee != 0;
        }
        if (linkat_empty) {
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                int ov = fd_overlay_upper_path(a0, s, 1);
                if (ov < 0) { res = ov; break; }
                if (ov >= 1 && fp_overlay_tmp_fd() >= 0) {
                    /* Detached temp: the source has no host name to hardlink
                     * (and linkat AT_EMPTY_PATH on an unlinked inode needs
                     * CAP_DAC_READ_SEARCH on kernels < 6.9).  Materialize its
                     * content at the translated upper destination, then run
                     * the same cache/whiteout epilogue as a path link. */
                    int tfd = fp_overlay_tmp_fd();
                    int ov_saved_e2 = fp_overlay_mode();
                    if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_CREATE_DST);
                    int rc2 = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s);
                    if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_e2);
                    if (rc2 < 0) { res = rc2; break; }
                    long ro2 = ro_deny(s->guest2);
                    if (ro2) { res = ro2; break; }
                    res = fp_overlay_link_fd(tfd, s->host2, s);
                    if (res == 0) {
                        fp_dircache_invalidate();
                        if (g_cfg->overlay_lower[0])
                            (void)fp_overlay_clear_whiteout(s->guest2);
                    }
                    break;
                }
                if (ov >= 1) {
                    /* Link the upper copy, never the lower inode.  The
                     * destination translate clobbers host1, so park the
                     * source path in xhost1 across it (same pattern as
                     * the path-form branch below). */
                    fp_strcpy(s->xhost1, s->host1);
                    fp_strcpy(s->xguest1, s->guest1);
                    int ov_saved_e2 = fp_overlay_mode();
                    if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_CREATE_DST);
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
                    res = dac_link_override(s, res, FP_AT_FDCWD, (long)s->host1,
                                            a4 & FP_AT_SYMLINK_FOLLOW);
                    if ((res == -FP_EACCES || res == -FP_EPERM) &&
                        g_cfg->link2symlink && !fp_guest_is_ro_bind(s->guest1)) {
                        /* Same .fp.l2s.* conversion as the path-form
                         * branch: a plain symlink to the source guest
                         * path would stat as a symlink, not as the shared
                         * regular file hardlink semantics require. */
                        struct fp_stat st_old, st_dst;
                        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2,
                                   (long)&st_dst, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                            res = -FP_EEXIST;
                        } else if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                                          (long)&st_old, FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                                   FP_S_ISREG(st_old.st_mode)) {
                            if (dac_l2s_convert(s) == 0) res = 0;
                        }
                    }
                    if (res == 0) {
                        fp_dircache_invalidate();
                        if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest2);
                    }
                    break;
                }
            }
            int ov_saved_e = fp_overlay_mode();
            if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_CREATE_DST);
            int rc = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s);
            if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_e);
            if (rc < 0) { res = rc; break; }
            long ro = ro_deny(s->guest2);
            if (ro) { res = ro; break; }
            res = fp_sc5(FP_NR_linkat, a0, a1, FP_AT_FDCWD, (long)s->host2, a4);
            res = dac_link_override(s, res, a0, a1, a4);
            if ((res == -FP_ENOENT || res == -FP_EACCES || res == -FP_EPERM) &&
                g_cfg->overlay_lower[0]) {
                /* Unlinked/O_TMPFILE regular descriptors cannot be linked
                 * with AT_EMPTY_PATH without CAP_DAC_READ_SEARCH on kernels
                 * < 6.9; materialize the content into upper instead. */
                struct fp_stat st_src;
                if (fp_sc2(FP_NR_fstat, a0, (long)&st_src) == 0 &&
                    FP_S_ISREG(st_src.st_mode) && st_src.st_nlink == 0)
                    res = fp_overlay_link_fd((int)a0, s->host2, s);
            }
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
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_MUTATE);
        int rc = fp_translate_path((int)a0, (const char *)a1, follow, s->host1, s->guest1, NULL, s);
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_src);
        if (rc < 0) { res = rc; break; }
        long ro_src = ro_deny(s->guest1);
        if (ro_src) { res = ro_src; break; }
        fp_strcpy(s->xhost1, s->host1);
        fp_strcpy(s->xguest1, s->guest1);
        { int ov_saved = fp_overlay_mode(); if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_CREATE_DST); rc = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s); if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved); }
        if (rc < 0) { res = rc; break; }
        fp_strcpy(s->host1, s->xhost1);
        fp_strcpy(s->guest1, s->xguest1);
        long ro = ro_deny(s->guest2);
        if (ro) { res = ro; break; }
        /* Native linkat resolves the source first: a missing source is
         * -ENOENT even when the host fs (or a foreign filter above the
         * loader) would deny the link itself with EPERM/EACCES.  Plain
         * translate maps a missing leaf without error (overlay mode-1
         * translate already ENOENTs on whiteouts), so check the source
         * explicitly before the host call. */
        {
            struct fp_stat st_src;
            long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                             (long)&st_src, follow ? 0 : FP_AT_SYMLINK_NOFOLLOW);
            if (sr != 0) { res = (int)sr; break; }
        }
        res = fp_sc5(FP_NR_linkat, FP_AT_FDCWD, (long)s->host1, FP_AT_FDCWD, (long)s->host2, a4);
        res = dac_link_override(s, res, FP_AT_FDCWD, (long)s->host1, a4);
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
                        if (l2s_local_base(s->scratch)) {
                            const char *gsl = fp_strrchr(s->guest1, '/');
                            const char *dgsl = fp_strrchr(s->guest2, '/');
                            int same_dir = gsl && dgsl &&
                                (size_t)(gsl - s->guest1) ==
                                    (size_t)(dgsl - s->guest2) &&
                                fp_memcmp(s->guest1, s->guest2,
                                          (size_t)(gsl - s->guest1)) == 0;
                            if (same_dir) {
                                res = fp_sc3(FP_NR_symlinkat, (long)s->scratch,
                                             FP_AT_FDCWD, (long)s->host2);
                            } else {
                                const char *hsl = fp_strrchr(s->host1, '/');
                                const char *base = s->scratch + 2;
                                size_t blen = fp_strlen(base);
                                res = -FP_EPERM;
                                if (hsl && gsl) {
                                    size_t hdlen = (size_t)(hsl - s->host1);
                                    size_t gdlen = (size_t)(gsl - s->guest1);
                                    if (hdlen + 1 + blen + 2 < FP_PATH_MAX &&
                                        gdlen + 1 + blen < FP_PATH_MAX) {
                                        /* Marker pins the local backing while
                                         * this cross-dir link references it. */
                                        fp_memcpy(s->xhost1, s->host1, hdlen);
                                        s->xhost1[hdlen] = '/';
                                        fp_memcpy(s->xhost1 + hdlen + 1, base, blen);
                                        s->xhost1[hdlen + 1 + blen] = '.';
                                        s->xhost1[hdlen + 1 + blen + 1] = 'x';
                                        s->xhost1[hdlen + 1 + blen + 2] = '\0';
                                        long mfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD,
                                                          (long)s->xhost1,
                                                          FP_O_WRONLY | FP_O_CREAT | FP_O_CLOEXEC,
                                                          0600);
                                        if (mfd >= 0) {
                                            (void)fp_sc1(FP_NR_close, mfd);
                                            if (gdlen == 0) {
                                                s->xguest1[0] = '/';
                                                fp_memcpy(s->xguest1 + 1, base, blen + 1);
                                            } else {
                                                fp_memcpy(s->xguest1, s->guest1, gdlen);
                                                s->xguest1[gdlen] = '/';
                                                fp_memcpy(s->xguest1 + gdlen + 1, base,
                                                          blen + 1);
                                            }
                                            res = fp_sc3(FP_NR_symlinkat,
                                                         (long)s->xguest1,
                                                         FP_AT_FDCWD,
                                                         (long)s->host2);
                                        } else {
                                            res = mfd;
                                        }
                                    }
                                }
                            }
                        } else {
                            res = fp_sc3(FP_NR_symlinkat, (long)s->scratch,
                                         FP_AT_FDCWD, (long)s->host2);
                        }
                    } else {
                        res = fp_sc3(FP_NR_symlinkat, (long)s->guest1, FP_AT_FDCWD, (long)s->host2);
                    }
                } else if (FP_S_ISREG(st_old.st_mode)) {
                    if (dac_l2s_convert(s) == 0) res = 0;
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
        const char *supath = NULL;
        {
            long sgr = stage_guest_path(upath, s, &supath);
            if (sgr) { res = sgr; break; }
        }
        if (supath[0] == '\0' && !(flags & FP_AT_EMPTY_PATH)) {
            res = -FP_ENOENT;
            break;
        }
        if ((flags & FP_AT_EMPTY_PATH) && supath[0] == '\0') {
            if (a0 < 0) { res = -FP_EBADF; break; }
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                int ov = fd_overlay_upper_path(a0, s, 1);
                if (ov < 0) { res = ov; break; }
                if (ov == 2) { res = -FP_EOPNOTSUPP; break; }
                if (ov == 1) {
                    int tfd = fp_overlay_tmp_fd();
                    if (tfd >= 0) {
                        res = fp_sc3(FP_NR_fchmod, tfd, a2, 0);
                        break;
                    }
                    if (nr == FP_NR_fchmodat2 && fp_have(FP_FEAT_FCHMODAT2)) {
                        res = fp_sc4(FP_NR_fchmodat2, FP_AT_FDCWD, (long)s->host1,
                                     a2, flags & FP_AT_SYMLINK_NOFOLLOW);
                        if (res != -FP_ENOSYS) break;
                    }
                    /* ov == 2 (symlink target) was rejected above; a regular
                     * lower-backed file must honour AT_EMPTY_PATH |
                     * AT_SYMLINK_NOFOLLOW even without native fchmodat2. */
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
        int chown_empty = 0;
        if ((a4 & FP_AT_EMPTY_PATH) && upath) {
            long ee = guest_path_empty(upath);
            if (ee < 0) { res = (int)ee; break; }
            chown_empty = ee != 0;
        }
        if (chown_empty) {
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                int ov = fd_overlay_upper_path(a0, s, 1);
                if (ov < 0) { res = ov; break; }
                if (ov >= 1) {
                    int tfd = fp_overlay_tmp_fd();
                    if (tfd >= 0 && !g_cfg->fake_id0)
                        res = fp_sc3(FP_NR_fchown, tfd, a2, a3);
                    else
                        res = g_cfg->fake_id0
                                  ? fake_fchown(a0)
                                  : fp_sc5(FP_NR_fchownat, FP_AT_FDCWD, (long)s->host1,
                                           a2, a3, (a4 & FP_AT_SYMLINK_NOFOLLOW) |
                                                   (ov == 2 ? FP_AT_SYMLINK_NOFOLLOW : 0));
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
        int utim_empty = 0;
        if (upath && (a3 & FP_AT_EMPTY_PATH)) {
            long ee = guest_path_empty(upath);
            if (ee < 0) { res = (int)ee; break; }
            utim_empty = ee != 0;
        }
        if (!upath || utim_empty) {
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            {
                /* futimens(fd) passes a NULL pathname: an O_PATH fd must
                 * stay native and fail with -EBADF, so only the explicit
                 * empty-path form enables path translation. */
                int ov = fd_overlay_upper_path(a0, s, upath != NULL);
                if (ov < 0) { res = ov; break; }
                if (ov >= 1) {
                    int tfd = fp_overlay_tmp_fd();
                    if (tfd >= 0)
                        res = fp_sc4(FP_NR_utimensat, tfd, 0, a2, 0);
                    else
                        res = fp_sc4(FP_NR_utimensat, FP_AT_FDCWD, (long)s->host1, a2,
                                     (a3 & ~FP_AT_EMPTY_PATH) |
                                     (ov == 2 ? FP_AT_SYMLINK_NOFOLLOW : 0));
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
        /* A read-only descriptor (including O_PATH, whose access mode
         * bits read as O_RDONLY) can never truncate: answer natively
         * (-EINVAL/-EBADF) before any copy-up side effect, so a mere
         * ftruncate(rdonly_lower_fd) leaves upper untouched. */
        long fl = fp_sc3(FP_NR_fcntl, a0, FP_F_GETFL, 0);
        if (fl >= 0 && (fl & FP_O_ACCMODE) == FP_O_RDONLY) {
            res = fp_sc2(FP_NR_ftruncate, a0, a1);
            break;
        }
        /* A lower-layer write fd (inherited or SCM_RIGHTS-passed) must
         * copy up first, like every other fd mutation.  Reopen the upper
         * file with the fd's own access mode. */
        int ov = fd_overlay_upper_path(a0, s, 0);
        if (ov < 0) { res = ov; break; }
        if (ov >= 1) {
            int tfd = fp_overlay_tmp_fd();
            if (tfd >= 0) {
                res = fp_sc2(FP_NR_ftruncate, tfd, a1);
                break;
            }
            int acc = fl < 0 ? FP_O_RDWR : (int)(fl & FP_O_ACCMODE);
            long nfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host1,
                              acc | FP_O_CLOEXEC, 0);
            if (nfd < 0) { res = nfd; break; }
            res = fp_sc2(FP_NR_ftruncate, nfd, a1);
            fp_sc1(FP_NR_close, nfd);
            break;
        }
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
        if (fp_guest_is_ro_bind(s->guest1)) {
            /* C4: expose ST_RDONLY on :ro binds via a local buffer
             * (the kernel writes nothing on error; NULL a1 -> EFAULT
             * via copy_to_guest, matching native branches). */
            struct fp_statfs sf;
            res = fp_sc2(FP_NR_statfs, (long)s->host1, (long)&sf);
            if (res == 0) {
                sf.f_flags |= 1UL; /* ST_RDONLY */
                if (copy_to_guest((void *)a1, &sf, sizeof(sf)) < 0)
                    res = -FP_EFAULT;
            }
            break;
        }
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
        /* C4: under -0 without host CAP_SETFCAP the kernel EPERMs
         * security.capability; report EOPNOTSUPP (capability xattrs
         * unsupported) instead of a misleading permission error. */
        if (res == -FP_EPERM && g_cfg->fake_id0 && a1 &&
            guest_xattr_is_security_capability(a1))
            res = -FP_EOPNOTSUPP;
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
        if (res == -FP_EPERM && g_cfg->fake_id0 && a1 &&
            guest_xattr_is_security_capability(a1))
            res = -FP_EOPNOTSUPP;
        break;
    }

    case FP_NR_fsetxattr: {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
        {
            int ov = fd_overlay_upper_path(a0, s, 0);
            if (ov < 0) { res = ov; break; }
            if (ov == 1) {
                int tfd = fp_overlay_tmp_fd();
                res = tfd >= 0
                          ? fp_sc5(FP_NR_fsetxattr, tfd, a1, a2, a3, a4)
                          : fp_sc5(FP_NR_setxattr, (long)s->host1, a1, a2, a3, a4);
            } else {
                res = fp_sc5(FP_NR_fsetxattr, a0, a1, a2, a3, a4);
            }
        }
        if (res == -FP_EPERM && g_cfg->fake_id0 && a1 &&
            guest_xattr_is_security_capability(a1))
            res = -FP_EOPNOTSUPP;
        break;
    }
    case FP_NR_fremovexattr: {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
        {
            int ov = fd_overlay_upper_path(a0, s, 0);
            if (ov < 0) { res = ov; break; }
            if (ov == 1) {
                int tfd = fp_overlay_tmp_fd();
                res = tfd >= 0
                          ? fp_sc2(FP_NR_fremovexattr, tfd, a1)
                          : fp_sc2(FP_NR_removexattr, (long)s->host1, a1);
            } else {
                res = fp_sc2(FP_NR_fremovexattr, a0, a1);
            }
        }
        if (res == -FP_EPERM && g_cfg->fake_id0 && a1 &&
            guest_xattr_is_security_capability(a1))
            res = -FP_EOPNOTSUPP;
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
        const struct fp_sockaddr_un *orig = ua;
        struct fp_sockaddr_un kua;
        int have_local = 0;
        if (ua && a5 > 0) {
            int cr = sock_addr_localize(ua, a5, &kua);
            if (cr < 0) { res = cr; break; }
            ua = &kua;
            have_local = 1;
        }
        struct fp_sockaddr_un kaddr;
        uint32_t klen = 0;
        int pin_fd = -1;
        long tr = prepare_unix_sock_addr_any(ua, a5, &kaddr, &klen, &pin_fd, s, 0);
        if (tr < 0) { res = tr; break; }
        if (tr == 0) {
            res = fp_sc6(FP_NR_sendto, a0, a1, a2, a3,
                         (have_local && a5 <= (long)sizeof(kua))
                             ? (long)&kua : (long)orig, a5);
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
        res = sock_sendmsg_one(a0, a1, a2, s, 0);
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
            long r = sock_sendmsg_one(a0, (long)&lh, a3, s, 1);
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
        /* Kernel writes the remaining timeout back to the user timespec
         * (0 on expiry) when the call returns a non-negative count. */
        if (have_deadline && res >= 0) {
            struct fp_timespec now2, rem2;
            if (fp_sc3(FP_NR_clock_gettime, 1, (long)&now2, 0) == 0) {
                uint64_t now_ns = (uint64_t)now2.tv_sec * 1000000000ULL +
                                  (uint64_t)now2.tv_nsec;
                uint64_t rem_ns = now_ns >= deadline_ns
                    ? 0 : deadline_ns - now_ns;
                rem2.tv_sec = (long)(rem_ns / 1000000000ULL);
                rem2.tv_nsec = (long)(rem_ns % 1000000000ULL);
                if (copy_to_guest((void *)a4, &rem2, sizeof(rem2)) < 0)
                    res = -FP_EFAULT;
            }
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

    if (s_owned)
        fp_scratch_release_restore(s, s_prev);
    else if (s_busy) {
        fp_overlay_bind_scratch(s_prev);
        fp_scratch_unbusy(s);
    }
    if (res >= 0 && (nr == FP_NR_openat || nr == FP_NR_openat2))
        l2s_fd_clear(res);
    return res;
}

static int overlay_write_syscall(long nr, long a2)
{
    if (nr == FP_NR_openat || nr == FP_NR_openat2) {
        uint64_t fl = 0;
        if (nr == FP_NR_openat) {
            fl = (uint64_t)a2;
        } else if (copy_from_guest(&fl, (const void *)a2, sizeof(fl)) != 0) {
            return FP_OV_MODE_OPEN_READ;
        }
        int wr = (fl & (FP_O_WRONLY | FP_O_RDWR | FP_O_TRUNC | FP_O_APPEND)) != 0;
        int cr = (fl & FP_O_CREAT) != 0;
        /* O_TMPFILE creates an anonymous inode inside the named directory:
         * treat it as creation so a lower-only directory is materialized
         * (empty) in upper and the inode lives on the upper filesystem,
         * leaving the lower tree and its directory untouched. */
        if ((fl & FP_O_TMPFILE) == FP_O_TMPFILE) return FP_OV_MODE_MUTATE;
        if (cr && (fl & FP_O_EXCL)) return FP_OV_MODE_OPEN_CREAT_EXCL;
        /* B3: O_TRUNC write-opens take the metadata-only copy-up modes
         * (13 = with O_CREAT, 14 = without); overlay.c re-checks write
         * permission before truncating anything (ov_can_trunc). */
        if ((fl & FP_O_TRUNC) &&
            ((fl & FP_O_ACCMODE) != FP_O_RDONLY))
            return cr ? FP_OV_MODE_OPEN_CREAT_TRUNC
                      : FP_OV_MODE_OPEN_WRITE_TRUNC;
        if (cr) return FP_OV_MODE_OPEN_CREAT;
        if (wr) return FP_OV_MODE_OPEN_WRITE;
        return FP_OV_MODE_OPEN_READ;
    }
    switch (nr) {
    case FP_NR_unlinkat:
        return (a2 & FP_AT_REMOVEDIR) ? FP_OV_MODE_RMDIR : FP_OV_MODE_UNLINK;
    case FP_NR_renameat:
    case FP_NR_renameat2:
        return FP_OV_MODE_RENAME;
    case FP_NR_mkdirat:
    case FP_NR_symlinkat:
    case FP_NR_linkat:
    case FP_NR_mknodat:
        return FP_OV_MODE_CREATE_DST;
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
        return FP_OV_MODE_MUTATE;
    default:
        return FP_OV_MODE_READ;
    }
}

static long dispatch_syscall(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                             struct fp_ucontext *uc)
{
    int ov = g_cfg->overlay_lower[0] != 0;
    int saved_ov_mode = ov ? fp_overlay_mode() : FP_OV_MODE_READ;
    FpScratch *saved_bound = fp_overlay_bound_scratch();
    fp_overlay_bind_scratch(NULL);
    if (ov)
        fp_overlay_set_write(overlay_write_syscall(nr, a2));
    long r = dispatch_syscall_inner(nr, a0, a1, a2, a3, a4, a5, uc);
    if (ov)
        fp_overlay_set_write(saved_ov_mode);
    fp_overlay_bind_scratch(saved_bound);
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
    if (regs[8] == (uint64_t)FP_NR_exit || regs[8] == (uint64_t)FP_NR_exit_group) {
        /* Never returns; do not hold the altstack slot across exit or a
         * dying thread leaks one slot per thread. */
        (void)fp_sc1((long)regs[8], (long)regs[0]);
        for (;;) __asm__ __volatile__("" ::: "memory");
    }
    /* C3-1: NULL-address accept/recvfrom must not hold the altstack
     * scratch slot across a blocking wait (mirrors the pre-scratch
     * fast paths in dispatch_syscall_inner). */
    if (regs[8] == (uint64_t)FP_NR_accept && regs[1] == 0) {
        long r = fp_sc3(FP_NR_accept, (long)regs[0], 0, 0);
        if (r >= 0) guest_fd_forget((int)r);
        return r;
    }
    if (regs[8] == (uint64_t)FP_NR_accept4 && regs[1] == 0) {
        long r = fp_sc4(FP_NR_accept4, (long)regs[0], 0, 0, (long)regs[3]);
        if (r >= 0) guest_fd_forget((int)r);
        return r;
    }
    if (regs[8] == (uint64_t)FP_NR_recvfrom && regs[4] == 0)
        return fp_sc6(FP_NR_recvfrom, (long)regs[0], (long)regs[1],
                      (long)regs[2], (long)regs[3], 0, 0);
    long r;
    FpScratch *prev = NULL;
    FpScratch *stk = fp_scratch_acquire_save(&prev);
    if (stk) {
        uintptr_t new_sp = ((uintptr_t)(stk->stack_pad + sizeof(stk->stack_pad))) & ~15ULL;
        /* Allow dispatch_syscall_inner on this stack to reuse the slot's
         * buffers (it claims them with the data_busy CAS); ownership stays
         * with stk here and is released below. */
        fp_scratch_unbusy(stk);
        r = fp_dispatch_on_stack((long)regs[8],
                                 (long)regs[0], (long)regs[1], (long)regs[2],
                                 (long)regs[3], (long)regs[4], (long)regs[5],
                                 new_sp);
        fp_scratch_release_restore(stk, prev);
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
    /* Always the safe path: its copy_from_guest is guest-seccomp aware.
     * The fallback applies the raw guest mask first (SIGSYS included),
     * leaving a window with SIGSYS blocked before the corrective
     * UNBLOCK; safe() still degrades internally when a checked copy is
     * unavailable for reasons other than EFAULT. */
    return guest_rt_sigprocmask_safe(how, setp, oldp, newmask);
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
        /* Not our gate trap.  With a guest handler, replay it.  A guest
         * filter that itself traps (RET_TRAP present) gets the kernel
         * default action (kill) for SIG_DFL/SIG_IGN dispositions.  A
         * foreign host-policy trap (e.g. Android Zygote) under a guest
         * filter WITHOUT RET_TRAP must not kill: answer ENOSYS -- the
         * guest never asked to trap this syscall itself. */
        void *fn = __atomic_load_n(&g_guest_sigsys_fn, __ATOMIC_ACQUIRE);
        if (fn && (uintptr_t)fn > 1) {
            replay_guest_sigsys(info, uctx);
        } else if (__atomic_load_n(&g_guest_seccomp_has_trap,
                                   __ATOMIC_ACQUIRE)) {
            guest_sigsys_default_kill();
        } else {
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
        if (nr == FP_NR_exit || nr == FP_NR_exit_group) {
            /* Never returns; exit without taking/leaking a scratch slot. */
            (void)fp_sc1(nr, (long)uc->regs[0]);
            for (;;) __asm__ __volatile__("" ::: "memory");
        }
        FpScratch *prev = NULL;
        FpScratch *stk = fp_scratch_acquire_save(&prev);
        uint64_t maskable_signals = ~(uint64_t)0 & ~(1ULL << (FP_SIGSYS - 1));
        fp_sc4(FP_NR_rt_sigprocmask, 0 /* SIG_BLOCK */,
               (long)&maskable_signals, 0, 8);
        if (stk) {
            /* 128 KiB guard-paged stack_pad instead of the guest's 2 KiB
             * goroutine stack: deep path translation overflowed uc->sp. */
            uintptr_t nsp =
                ((uintptr_t)(stk->stack_pad + sizeof(stk->stack_pad))) &
                ~(uintptr_t)15;
            r = fp_dispatch_on_stack_uc(nr,
                                        (long)uc->regs[0], (long)uc->regs[1], (long)uc->regs[2],
                                        (long)uc->regs[3], (long)uc->regs[4], (long)uc->regs[5],
                                        nsp, uc);
            fp_scratch_release_restore(stk, prev);
        } else {
            uintptr_t gsp = (uintptr_t)uc->sp & ~(uintptr_t)15;
            r = fp_dispatch_on_stack_uc(nr,
                                        (long)uc->regs[0], (long)uc->regs[1], (long)uc->regs[2],
                                        (long)uc->regs[3], (long)uc->regs[4], (long)uc->regs[5],
                                        gsp, uc);
        }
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
