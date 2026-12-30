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

/* Virtualized SIGSYS action for guest */
static struct fp_k_sigaction g_guest_sigsys_act;
/* Owner-tagged lock: low bit held, low 32-bit sequence, high 32-bit owner tid;
 * owner published atomically with the held bit. */
volatile uint64_t g_sigact_word = 0;
/* Guest seccomp state: `pending` counts in-flight filter installs (handler
 * treats the filter as installed until return); `installed` latches only on
 * success and is restored across exec from __FP_SECCOMP.  Trap helpers use
 * process_vm_* only while both are clear (a guest filter may block it). */
static volatile uint32_t g_guest_seccomp_installed = 0;
/* In-flight install count; clone.c resets it in fork child (only forking thread survives). */
volatile uint32_t g_guest_seccomp_pending = 0;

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

/* Does the guest filter at fprog (guest VA) contain SECCOMP_RET_TRAP?  A
 * foreign TRAP is answered ENOSYS when the guest never traps itself, else
 * killed like the kernel default.  Read failure fails toward "has trap".
 * 64-insn chunks via the guest-seccomp-aware copy path. */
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
/* Guest filter is installed PROXIED: a prologue ALLOWs syscalls from the
 * gate page / loader image (handler trampolines must not be killed by a
 * guest allowlist), then the guest filter runs unchanged.  mmap len >= 16 MiB
 * falls through to the guest filter so deny-large-mmap still degrades brk.
 * SPEC_ALLOW stops the filter re-enabling SSBD; NEW_LISTENER forwards unproxied. */
struct fp_bpf_insn { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };
#define FP_PROXY_MAX_INSNS 4096
#define FP_PROXY_PROLOGUE 32
#define FP_PROXY_MMAP_LEN_MAX 0x01000000U /* 16 MiB, below FP_BRK_MIN */
static struct fp_bpf_insn g_proxy_filter[FP_PROXY_MAX_INSNS];
/* Owner-tagged lock (same encoding as g_brk_word); clone.c resets in fork child. */
volatile uint64_t g_proxy_lock = 0;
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
    /* At 4GiB boundary hi32+1 wraps to 0: use jt=0 to fall through to ALLOW
     * (JGE lo already bounds below). */
    p[i + 4] = (struct fp_bpf_insn){0x05 | 0x30 | 0x00,
                                     hi32 == 0xffffffffU ? 0 : 1, 0,
                                     hi32 + 1};
    p[i + 5] = (struct fp_bpf_insn){0x06 | 0x00, 0, 0, 0x7fff0000U}; /* ALLOW */
    *pos = i + 6;
}

/* Loader image range from /proc/self/maps (VMA pathname == exe), streamed
 * line by line.  Only success is cached; failure yields [0,0) (no prologue
 * exemptions, guest filter applies as-is). */
static int proxy_loader_range(FpScratch *s, uint64_t *lo_out, uint64_t *hi_out) {
    uint64_t cached = __atomic_load_n(&g_loader_lo, __ATOMIC_ACQUIRE);
    if (cached) {
        *lo_out = cached;
        *hi_out = __atomic_load_n(&g_loader_hi, __ATOMIC_ACQUIRE);
        return 1;
    }
    /* No >=512B stack buffer: exe in host1, chunk in scratch, line in scratch2. */
    char *exepath = s->host1;
    long en;
    while ((en = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)"/proc/self/exe",
                        (long)exepath, (long)FP_PATH_MAX - 1)) == -FP_EINTR) {}
    if (en <= 0) return 0;
    exepath[en] = 0;
    long fd;
    while ((fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                        FP_O_RDONLY | FP_O_CLOEXEC, 0)) == -FP_EINTR) {}
    if (fd < 0) return 0;
    char *chunk = s->scratch;
    char *line = s->scratch2;
    const size_t line_cap = FP_PATH_MAX;
    uint64_t lo = ~0ULL, hi = 0;
    size_t llen = 0;
    int overflow = 0;
    for (;;) {
        long n = fp_sc3(FP_NR_read, fd, (long)chunk, (long)FP_PATH_MAX);
        if (n == -FP_EINTR) continue;
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            char c = chunk[i];
            if (c != '\n') {
                if (llen < line_cap - 1) line[llen++] = c;
                else overflow = 1;
                continue;
            }
            if (!overflow && llen > 0) {
                /* line: lo-hi perms off dev ino pathname */
                uint64_t v_lo = 0, v_hi = 0;
                int ok = 1;
                size_t j = 0;
                for (int part = 0; part < 2 && ok; part++) {
                    uint64_t v = 0;
                    int any = 0;
                    while (j < llen && line[j] != '-' && line[j] != ' ') {
                        char dch = line[j];
                        int d = (dch >= '0' && dch <= '9') ? dch - '0' :
                            (dch >= 'a' && dch <= 'f')  ? dch - 'a' + 10 :
                            (dch >= 'A' && dch <= 'F')  ? dch - 'A' + 10 :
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
                    if (j < llen && line[j] == '-') j++;
                }
                if (ok) {
                    /* pathname is the field after ino */
                    size_t k = 0;
                    int field = 0;
                    while (k < llen && field < 5) {
                        while (k < llen && line[k] == ' ') k++;
                        if (k < llen && line[k] != ' ') field++;
                        while (k < llen && line[k] != ' ') k++;
                    }
                    while (k < llen && line[k] == ' ') k++;
                    size_t pl = (size_t)en;
                    if (k + pl == llen) {
                        int same = 1;
                        for (size_t t = 0; t < pl; t++)
                            if (line[k + t] != exepath[t]) {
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
            llen = 0;
            overflow = 0;
        }
    }
    fp_sc1(FP_NR_close, fd);
    if (hi > lo && lo != ~0ULL) {
        __atomic_store_n(&g_loader_hi, hi, __ATOMIC_RELEASE);
        __atomic_store_n(&g_loader_lo, lo, __ATOMIC_RELEASE);
        *lo_out = lo;
        *hi_out = hi;
        return 1;
    }
    return 0;
}

/* Install guest fprog with proxy flags; -FP_EINVAL if filter + prologue > BPF_MAXINSNS. */
static long guest_seccomp_install_proxy(FpScratch *s, uintptr_t gfprog, long gflags) {
    unsigned char hdr[16];
    if (copy_from_guest(hdr, (void *)gfprog, sizeof(hdr)) != 0) return -FP_EFAULT;
    unsigned int len = (unsigned int)hdr[0] | ((unsigned int)hdr[1] << 8);
    uintptr_t filter = 0;
    fp_memcpy(&filter, hdr + 8, sizeof(filter));
    if (!filter || len == 0 || len > FP_PROXY_MAX_INSNS) return -FP_EINVAL;
    int prologue = 0;
    uint64_t llo = 0, lhi = 0;
    /* Serialize build + first range scan under owner-tagged lock so racing
     * installs cannot see a half-published range; exhausted bound -> EBUSY. */
    if (!tid_lock_acquire(&g_proxy_lock, fp_thread_token())) return -FP_EBUSY;
    int have_loader = proxy_loader_range(s, &llo, &lhi);
    struct fp_bpf_insn *p = g_proxy_filter;
    int pos = 0;
    /* nr/len pre-check: non-mmap or mmap <16MiB -> IPCHECKS; mmap >=16MiB
     * -> GUEST.  Both GUEST jumps are patched to pos once prologue length is known. */
    p[pos++] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 0};  /* LD nr */
    p[pos++] = (struct fp_bpf_insn){0x05 | 0x10 | 0x00, 0, 4, FP_NR_mmap}; /* JEQ mmap */
    p[pos++] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 28}; /* LD len_hi */
    p[pos++] = (struct fp_bpf_insn){0x05 | 0x10 | 0x00, 0, 0, 0};  /* JEQ 0 (patched) */
    p[pos++] = (struct fp_bpf_insn){0x00 | 0x00 | 0x20, 0, 0, 24}; /* LD len_lo */
    p[pos++] = (struct fp_bpf_insn){0x05 | 0x30 | 0x00, 0, 0,
                                     FP_PROXY_MMAP_LEN_MAX}; /* JGE max (patched) */
    /* IPCHECKS: gate page + loader image.  Internal, fast-allow and handler
     * syscalls execute at gate ip, so they are exempt from the guest filter
     * (accepted leak, consistent with the non-sandbox threat model). */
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
        tid_lock_release(&g_proxy_lock);
        return -FP_EINVAL;
    }
    for (unsigned int off = 0; off < len;) {
        unsigned int chunk = len - off;
        if (chunk > 64) chunk = 64;
        if (copy_from_guest(&p[prologue + off], (void *)(filter + (uintptr_t)off * 8),
                            chunk * 8) != 0) {
            tid_lock_release(&g_proxy_lock);
            return -FP_EFAULT;
        }
        off += chunk;
    }
    struct fp_sock_fprog_bits { uint16_t len; uint16_t pad; void *filter; } pf;
    pf.len = (uint16_t)(prologue + len);
    pf.pad = 0;
    pf.filter = p;
    /* SPEC_ALLOW stops guest filter re-enabling SSBD; retry without it if
     * refused (pre-4.17 or seccomp restrictions). */
    long r = fp_sc3(FP_NR_seccomp, 1, gflags | 4L, (long)&pf);
    if (r == -FP_EINVAL && (gflags & 4L) == 0)
        r = fp_sc3(FP_NR_seccomp, 1, gflags, (long)&pf);
    tid_lock_release(&g_proxy_lock);
    return r;
}

/* Published atomically so concurrent guest rt_sigaction() cannot race the handler read. */
static void *volatile g_guest_sigsys_fn = NULL;

/* Virtualized brk heap: 2 GiB anonymous reservation (costs only VA), degraded
 * to 256 MiB then 32 MiB when a host refuses the reservation. */
#define FP_BRK_MAX (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define FP_BRK_MID (256ULL * 1024ULL * 1024ULL)
#define FP_BRK_MIN (32ULL * 1024ULL * 1024ULL)
static uintptr_t g_brk_base = 0;
static uintptr_t g_brk_cur = 0;
static uintptr_t g_brk_committed = 0;
static uintptr_t g_brk_limit = 0;
volatile uint64_t g_brk_word = 0;

/* Loader records guest initial argv/envp/auxv so synthesized /proc/self files describe the guest. */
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
        static const uintptr_t sizes[4] = {
            FP_BRK_MAX, FP_BRK_MID, FP_BRK_MIN, 4ULL * 1024ULL * 1024ULL
        };
        unsigned long as_rlim[2] = { 0, 0 };
        int as_ok = (fp_sc2(FP_NR_getrlimit, 9 /* RLIMIT_AS */,
                            (long)as_rlim) == 0 &&
                     as_rlim[0] != ~0UL);
        long p = -1;
        for (int i = 0; i < 4; i++) {
            /* Leave room for scratch/loader/guest; skip oversized candidates. */
            if (as_ok && sizes[i] > as_rlim[0] / 4U) continue;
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

/* Guest spelling of a host readlink() target, or NULL for non-path strings
 * (pipe:[...], socket:[...]) and unmapped paths; caller passes raw target through. */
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

/* Short rendezvous for AF_UNIX host paths longer than sun_path: a stable
 * symlink in private unix_dir (outside rootfs/binds) to the long host parent
 * gives every process the same short spelling; survives fd close. */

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
    /* Under --overlay a pinned dirfd bypasses the merged view in stat fast paths. */
    if (g_cfg->overlay_lower[0]) return 0;
    if (!guest_dir || guest_dir[0] != '/') return 0;
    if (fp_strcmp(guest_dir, "/") == 0) return 0;
    if (fp_strncmp(guest_dir, "/proc", 5) == 0 && (guest_dir[5] == '\0' || guest_dir[5] == '/'))
        return 0;
    /* /dev/fd/N and /dev/std* symlinks would let a pinned /dev dirfd escape. */
    if (fp_strcmp(guest_dir, "/dev") == 0 || fp_strncmp(guest_dir, "/dev/", 5) == 0)
        return 0;
    if (g_cfg->android_compat &&
        (fp_strcmp(guest_dir, "/etc") == 0 ||
         fp_strcmp(guest_dir, "/linkerconfig") == 0))
        return 0;
    if (has_bind_children(guest_dir)) return 0;
    return 1;
}

/* Guest-visible owner: real id presented as configured target id under fake_id0. */
/* No-follow walk of /proc/self/{root,cwd,exe} returns a special marker, not a symlink. */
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

/* Overlay dirs report st_nlink=1 (OverlayFS contract) so GNU find's leaf
 * optimization does not skip lower subdirs; binds and /proc,/dev,/sys keep native nlink. */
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

/* Guest spelling of an open dir fd plus whether overlay nlink=1 applies:
 * vdir table first, else /proc/self/fd/N detranslated (covers rootfs,
 * overlay_lower and binds). */
static int overlay_fd_nlink_fix(int fd, FpScratch *s) {
    if (!g_cfg->overlay_lower[0] || fd < 0) return 0;
    if (fp_vdir_guest(fd, s->guest2, FP_PATH_MAX))
        return overlay_dir_nlink_fix(s->guest2);
    fp_snprintf(s->guest2, FP_PATH_MAX, "/proc/self/fd/%d", fd);
    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->guest2,
                    (long)s->scratch2, FP_PATH_MAX - 1);
    if (n <= 0) return 0;
    s->scratch2[n] = '\0';
    if (fp_detranslate_path(s->scratch2, s->guest2) != 0) return 0;
    return overlay_dir_nlink_fix(s->guest2);
}

/* MAP_SHARED tracking: svc-patching writes through shared file mappings reach
 * the page cache and corrupt the file.  Remember trapped mmap ranges;
 * mprotect checks /proc/self/maps (RW shared mappings bypass the mmap handler). */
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

/* Host path to retry after a recoverable error: compat namespace or virtual
 * bind parent (mutating dir ops must never take the tmp_dir path). */
static const char *compat_fallback_host(long err, const char *guest_path, int need_dir, FpScratch *s) {
    if (fp_errno_compat_retry(err)) {
        if (android_compat_host_override(guest_path, s->host2)) return s->host2;
    }
    if (fp_errno_bind_parent_retry(err) && need_dir &&
        fp_is_virtual_bind_parent(guest_path))
        return g_cfg->tmp_dir;
    return NULL;
}

/* Shared tail for all open paths: retry compat/bind-parent errors; on success
 * do dirfd_safe bookkeeping + vdir registration (keeps openat/openat2 in sync). */

/* Reopening an inherited /proc/self/fd/N must not gain access beyond the
 * descriptor's F_GETFL mode. */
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
            /* Write-mode opens cannot name a dir (-EISDIR); skip fstat. */
            int may_reg = want && ((fl & FP_O_ACCMODE) == FP_O_RDONLY) &&
                          !(fl & FP_O_CREAT) && !(fl & FP_O_TRUNC);
            int reg = 0;
            /* Lazy registration: plain O_RDONLY opens skip fstat under
             * --overlay; dir-capable opens stay unprobed until getdents64. */
            if (may_reg && syn)
                reg = vdir_register((int)res, s->guest1, syn);
            else
                vdir_clear((int)res);
            if (res < FP_DIRFD_SAFE_SZ) {
                __atomic_store_n(&g_dirfd_safe[res],
                                 (!syn && dirfd_is_safe_guest(s->guest1)) ? 1 : 0,
                                 __ATOMIC_RELAXED);
                /* Failed dir registration stays unprobed so getdents64 retries. */
                __atomic_store_n(&g_vdir_probed[res], (may_reg && !reg) ? 0 : 1,
                                 __ATOMIC_RELAXED);
            }
        }
    }
    return res;
}

/* openat/openat2 epilogue: resolv override, l2s ELOOP retry, open_tail. */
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
        special == FP_SPECIAL_NONE && g_cfg->overlay_lower[0]) {
        (void)fp_overlay_clear_whiteout(s->guest1);
        /* Publish epoch only after mutation so sibling ancestor caches miss. */
        fp_dircache_invalidate();
    }
    return out;
}

/* statx availability: 4.4 lacks it and filters may deny it on newer kernels;
 * when unavailable (probe or ENOSYS), synthesize basic fields from newfstatat. */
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

/* faccessat2 carries flags legacy faccessat cannot; downgrade only when the
 * probe says unavailable, validating flags/mode first like the kernel. */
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
    /* O_PATH/procfs fds cannot fchmod(2); the proc fd link reaches the same inode. */
    char fdlink[48];
    fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", fd);
    return fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)fdlink, mode, 0);
}

static long host_statx(int dirfd, const char *path, int flags, uint32_t mask,
                       struct fp_statx *stx) {
    if (fp_have(FP_FEAT_STATX)) {
        long r = fp_sc5(FP_NR_statx, dirfd, (long)path, flags, mask, (long)stx);
        if (r != -FP_ENOSYS) return r;
        /* Post-probe denial falls through to newfstatat synthesis. */
    }
    if (!stx) return -FP_EFAULT;
    /* Kernel-style rejection before path lookup, incl. both SYNC_TYPE bits set. */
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
    /* `stx` MUST be handler-local: fallback memcpy would fault on a raw guest
     * pointer instead of returning -EFAULT.  Guest-buffer callers use host_statx_guest(). */
    fp_memcpy(stx, &tmp, sizeof(tmp));
    return 0;
}

/* Statx into raw guest buffer: native kernel write only (handles -EFAULT);
 * fallback synthesizes locally and copies via copy_to_guest. */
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

/* fake_id0: emulates Linux credential permission rules (set*id blocked by seccomp/host). */
/* Documented fail-closed set (KERNELS.md §3, §9.5-9.6): introspection/sandboxing
 * calls exposing host state, scoped to FP_TIER_ENOSYS rows.  nr_policy.c owns
 * lookup; trap.c emits the diagnostic at most once per nr under --verbose. */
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

/* Synthesized /proc/{stat,loadavg,uptime}: SELinux denies the host files to
 * app uids; served from memfd; --fake-proc-stat=off restores kernel behavior. */
/* True when guest path resolves to the host /proc path (no bind/rootfs redirect). */
/* SELinux refuses termios2 on app ptys (glibc isatty uses TCGETS2); fall back to
 * allowed termios requests; the 36-byte shared header carries every flag checked. */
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

/* Compose base+"/"+path without lexically resolving ".." (a ".." after a
 * symlink climbs from the target's dir); walker enforces BENEATH/IN_ROOT. */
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
    /* Trailing slash makes the walker derive ENOTDIR for a regular final component. */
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

/* FpScratch field map: host1/guest1 src, host2/guest2 dst, xhost1/xguest1
 * saved src across dst translate, scratch/scratch2 generic staging, ov_up/ov_lo
 * overlay paths, ov_tmp1/2_tmp2 temps, ov_data content, ov_guest overlay guest
 * path, upath validated user path, dent_stage dirents, l2s_hit l2s backing.
 * Helpers borrowing scratch/scratch2 must save via trap_scratch_get first;
 * ov_* fields belong to the overlay layer for the call. */
/* Dispatch case helpers, defined before dispatch_syscall_inner. */
/* close_range: the pre-5.9 fallback walks /proc/self/fd with a 512-byte dbuf
 * kept in this frame (off the dispatcher). It stays stack-local because
 * trap_scratch_get can fail under pool pressure and this run is rare. */
static __attribute__((noinline)) long handle_close_range(long a0, long a1, long a2) {
    uint32_t c_first = (uint32_t)a0;
    uint32_t c_last = (uint32_t)a1;
    int in_vfork = fp_in_vfork_child();
    int fd_blocked = 0;
    int cache_lock = 0;
    int ro_lock = 0;
    long res = -FP_ENOSYS;
    do {
        /* Validate range/flags before closing (EINVAL leaves fds and caches intact);
         * supported flags are UNSHARE (2) and CLOEXEC (4). */
        if ((a2 & ~6L) != 0 || c_first > c_last) { res = -FP_EINVAL; break; }
        if (!(a2 & 4)) l2s_fd_clear_range(c_first, c_last);
        /* CLOSE_RANGE_CLOEXEC only sets FD_CLOEXEC: tracking must survive. */
        if (!in_vfork && !(a2 & 4)) {
            if (c_last >= FP_FD_CACHE_MIN) {
                fp_dircache_close_range_begin();
                fd_blocked = 1;
            }
            for (int i = 0; i < FP_DIRFD_SAFE_SZ; i++) {
                if ((uint32_t)i >= c_first && (uint32_t)i <= c_last) {
                    __atomic_store_n(&g_dirfd_safe[i], 0, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_vdir_probed[i], 0, __ATOMIC_RELAXED);
                }
            }
            vdir_clear_range(c_first, c_last);
        }
        if (!(a2 & 4) && c_last >= FP_FD_CACHE_MIN) {
            if (!in_vfork) {
                cache_lock = tid_lock_acquire(&g_safecopy_word,
                                              fp_thread_token());
                ro_lock = tid_lock_acquire(&g_ro_global_lock,
                                           fp_thread_token());
                fp_dircache_drop_all_fds();
            }
            int cfd = __atomic_load_n(&g_safecopy_fd, __ATOMIC_RELAXED);
            if (cfd >= 0 && (uint32_t)cfd >= c_first &&
                (uint32_t)cfd <= c_last)
                __atomic_store_n(&g_safecopy_fd, -1, __ATOMIC_RELEASE);
            ro_rd_fd_replaced_range((long)c_first, (long)c_last);
        }
        long r = fp_sc3(FP_NR_close_range, a0, a1, a2);
        if (r == -FP_ENOSYS && (a2 & 2)) {
            res = -FP_ENOSYS;  /* no CLOSE_RANGE_UNSHARE before 5.9 */
            break;
        }
        if (r == -FP_ENOSYS && (a2 == 0 || a2 == 4)) {
            uint32_t first = (uint32_t)a0;
            uint32_t last = (uint32_t)a1;
            if (first > last) { res = -FP_EINVAL; break; }
            long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD,
                              (long)"/proc/self/fd",
                              FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
            if (dfd < 0) { res = -FP_ENOSYS; break; }
            char dbuf[512];
            long err = 0;
            for (;;) {
                long n = fp_sc3(FP_NR_getdents64, dfd, (long)dbuf,
                                sizeof(dbuf));
                if (n == -FP_EINTR) continue;
                if (n < 0) { err = n; break; }
                if (n == 0) break;
                long pos = 0;
                while (pos < n) {
                    struct fp_linux_dirent64 *de =
                        (struct fp_linux_dirent64 *)(dbuf + pos);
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
                            fdnum >= (uint64_t)first &&
                            fdnum <= (uint64_t)last) {
                            if (a2 == 4)
                                fp_sc3(FP_NR_fcntl, (long)fdnum, FP_F_SETFD,
                                       FP_FD_CLOEXEC);
                            else
                                fp_sc1(FP_NR_close, (long)fdnum);
                        }
                    }
                    pos += de->d_reclen;
                }
                if (err) break;
            }
            fp_sc1(FP_NR_close, dfd);
            res = err;
            break;
        }
        res = r;
        break;
    } while (0);
    if (fd_blocked) fp_dircache_close_range_end();
    if (ro_lock) tid_lock_release(&g_ro_global_lock);
    if (cache_lock) tid_lock_release(&g_safecopy_word);
    return res;
}
/* Path xattr ops: translate -> [ro_deny] -> syscall -> compat fallback. */
static __attribute__((noinline, cold)) long handle_xattr_get(long nr, long a0, long a1,
                                                             long a2, long a3,
                                                             FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0,
                                   nr == FP_NR_getxattr, s->host1, s->guest1,
                                   NULL, s);
        if (rc < 0) { res = rc; break; }
        res = fp_sc4(nr, (long)s->host1, a1, a2, a3);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc4(nr, (long)fb, a1, a2, a3);
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_xattr_set(long nr, long a0, long a1,
                                                             long a2, long a3, long a4,
                                                             FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0,
                                   nr == FP_NR_setxattr, s->host1, s->guest1,
                                   NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc5(nr, (long)s->host1, a1, a2, a3, a4);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc5(nr, (long)fb, a1, a2, a3, a4);
        }
        /* Under -0 without CAP_SETFCAP, report EOPNOTSUPP instead of EPERM. */
        if (res == -FP_EPERM && g_cfg->fake_id0 && a1 &&
            guest_xattr_is_security_capability(a1))
            res = -FP_EOPNOTSUPP;
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_xattr_list(long nr, long a0, long a1,
                                                              long a2, FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0,
                                   nr == FP_NR_listxattr, s->host1, s->guest1,
                                   NULL, s);
        if (rc < 0) { res = rc; break; }
        res = fp_sc3(nr, (long)s->host1, a1, a2);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc3(nr, (long)fb, a1, a2);
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_xattr_remove(long nr, long a0, long a1,
                                                                FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0,
                                   nr == FP_NR_removexattr, s->host1, s->guest1,
                                   NULL, s);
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
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_fsetxattr(long a0, long a1, long a2,
                                                              long a3, long a4,
                                                              FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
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
        if (res == -FP_EPERM && g_cfg->fake_id0 && a1 &&
            guest_xattr_is_security_capability(a1))
            res = -FP_EOPNOTSUPP;
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_fremovexattr(long a0, long a1,
                                                                 FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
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
        if (res == -FP_EPERM && g_cfg->fake_id0 && a1 &&
            guest_xattr_is_security_capability(a1))
            res = -FP_EOPNOTSUPP;
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_ioctl(long a0, long a1, long a2) {
    uint32_t req = (uint32_t)a1;
    void *arg = (void *)a2;
    long res = -FP_ENOSYS;
    do {
        if (req == FP_TCGETS2 || req == FP_TCSETS2 ||
            req == FP_TCSETSW2 || req == FP_TCSETSF2) {
            res = ioctl_termios2(a0, req, arg);
            break;
        }
        res = fp_sc3(FP_NR_ioctl, a0, (long)req, a2);
        if (req == FP_TIOCGSID && res == -FP_EACCES && arg) {
            long sid = fp_sc1(FP_NR_getsid, 0);
            if (sid < 0) { res = sid; break; }
            int v = (int)sid;
            res = copy_to_guest(arg, &v, sizeof(v));
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_chroot(long a0, FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path(FP_AT_FDCWD, (const char *)a0, 1,
                                   s->host1, s->guest1, NULL, s);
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
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_execve(long a0, long a1, long a2,
                                                    struct fp_ucontext *uc) {
    /* Tight-altstack dispatch blocked maskable signals; carry the guest
     * mask through the loader (unblocking here risks nested SA_ONSTACK overwrite). */
    uint64_t em = uc ? (uc->uc_sigmask[0] & ~(1ULL << (FP_SIGSYS - 1))) : 0;
    l2s_fd_clear_all();
    long er = fp_exec_in_process((const char *)a0, (char *const *)a1,
                                 (char *const *)a2, FP_AT_FDCWD, 0, em, uc != NULL);
    if (er == -FP_EFAULT) {
        /* Registers only: dereferencing the refused guest argv would turn EFAULT into SIGSEGV. */
        char d[96];
        fp_snprintf(d, sizeof(d), "a0=%lx a1=%lx",
                    (unsigned long)a0, (unsigned long)a1);
        fp_diag_fatal("exec-efault", d);
    }
    return er;
}
static __attribute__((noinline)) long handle_execveat(long a0, long a1, long a2,
                                                      long a3, long a4,
                                                      struct fp_ucontext *uc) {
    uint64_t em = uc ? (uc->uc_sigmask[0] & ~(1ULL << (FP_SIGSYS - 1))) : 0;
    l2s_fd_clear_all();
    return fp_exec_in_process((const char *)a1, (char *const *)a2,
                              (char *const *)a3, (int)a0, (int)a4, em, uc != NULL);
}
static __attribute__((noinline)) long handle_prctl(long nr, long a0, long a1, long a2,
                                                   long a3, long a4) {
    long res = -FP_ENOSYS;
    do {
        if (a0 == FP_PR_SET_DUMPABLE) {
            g_state.dumpable = (uint8_t)(a1 != 0);
            res = 0;
            break;
        }
        if (a0 == FP_PR_GET_DUMPABLE) { res = g_state.dumpable; break; }
        if (a0 == FP_PR_GET_SECCOMP) { res = 0; break; }
        if (a0 == FP_PR_SET_SECCOMP) {
            /* Classic filter install: route through seccomp(SET_MODE_FILTER)
             * with the same pending/installed latch. */
            if (a1 != 2) { res = -FP_EINVAL; break; }
            if (!a2) { res = -FP_EFAULT; break; }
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
                /* Monotonic: a later non-TRAP filter must not erase an earlier TRAP. */
                if (has_trap)
                    __atomic_store_n(&g_guest_seccomp_has_trap, 1U,
                                     __ATOMIC_SEQ_CST);
            }
            __atomic_sub_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
            res = r;
            break;
        }
        res = fp_sc5(nr, a0, a1, a2, a3, a4);
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_seccomp(long nr, long a0, long a1,
                                                     long a2) {
    long res = -FP_ENOSYS;
    do {
        /* Publish pending during install so handlers use the safe fallback;
         * latch installed only on success. */
        if (a0 == 0) { res = -FP_EINVAL; break; } /* SET_MODE_STRICT: never forward */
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
            /* Success returns 0 or a listener fd; only negative is failure. */
            if (r >= 0) {
                __atomic_store_n(&g_guest_seccomp_installed, 1U, __ATOMIC_SEQ_CST);
                /* Monotonic: a later non-TRAP filter must not erase an earlier TRAP. */
                if (has_trap)
                    __atomic_store_n(&g_guest_seccomp_has_trap, 1U,
                                     __ATOMIC_SEQ_CST);
            }
            __atomic_sub_fetch(&g_guest_seccomp_pending, 1U, __ATOMIC_SEQ_CST);
        }
        res = r;
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_uname(long a0) {
    long res = -FP_ENOSYS;
    do {
        if (!a0 || !g_cfg->compat_uname) {
            res = fp_sc1(FP_NR_uname, a0);
            break;
        }
        /* Local buffer + copy_to_guest: bad guest pointer -> -EFAULT, never loader fault.
         * Stack-local: this run is rare and Phase A scratch acquire can fail/consume a slot. */
        struct fp_utsname buf;
        long r = fp_sc1(FP_NR_uname, (long)&buf);
        if (r != 0) { res = r; break; }
        fp_memset(buf.release, 0, sizeof(buf.release));
        fp_memcpy(buf.release, g_cfg->uts_release,
                  fp_strnlen(g_cfg->uts_release, sizeof(buf.release) - 1));
        res = copy_to_guest((void *)a0, &buf, sizeof(buf)) < 0 ? -FP_EFAULT : 0;
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_rt_sigaction(long a0, long a1, long a2,
                                                          long a3) {
    long res = -FP_ENOSYS;
    do {
        int sig = (int)a0;
        const struct fp_k_sigaction *act = (const struct fp_k_sigaction *)a1;
        struct fp_k_sigaction *oldact = (struct fp_k_sigaction *)a2;
        if (sig == FP_SIGSYS) {
            /* Validate act/oldact via copy helpers so bad pointers yield -EFAULT. */
            struct fp_k_sigaction newact;
            if (act && copy_from_guest(&newact, act, sizeof(newact)) < 0) {
                res = -FP_EFAULT;
                break;
            }
            uint32_t tid = fp_thread_token();
            if (!tid_lock_acquire(&g_sigact_word, tid)) {
                res = -FP_EBUSY;
                break;
            }
            if (oldact && copy_to_guest(oldact, &g_guest_sigsys_act,
                                        sizeof(g_guest_sigsys_act)) < 0) {
                tid_lock_release(&g_sigact_word);
                res = -FP_EFAULT;
                break;
            }
            if (act) {
                g_guest_sigsys_act = newact;
                __atomic_store_n(&g_guest_sigsys_fn, (void *)newact.sa_handler_fn,
                                 __ATOMIC_RELEASE);
            }
            tid_lock_release(&g_sigact_word);
            res = 0;
            break;
        }
        struct fp_k_sigaction clean_act;
        if (act && a3 == 8) {
            if (copy_from_guest(&clean_act, act, sizeof(clean_act)) < 0) {
                res = -FP_EFAULT;
                break;
            }
            clean_act.sa_mask &= ~(1ULL << (FP_SIGSYS - 1));
            act = &clean_act;
        }
        res = fp_sc4(FP_NR_rt_sigaction, a0, (long)act, (long)oldact, a3);
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_id_meta(long nr, long a0, long a1,
                                                     long a2) {
    switch (nr) {
    case FP_NR_getuid:  return g_cfg->fake_id0 ? (long)g_state.uid  : fp_sc0(nr);
    case FP_NR_geteuid: return g_cfg->fake_id0 ? (long)g_state.euid : fp_sc0(nr);
    case FP_NR_getgid:  return g_cfg->fake_id0 ? (long)g_state.gid  : fp_sc0(nr);
    case FP_NR_getegid: return g_cfg->fake_id0 ? (long)g_state.egid : fp_sc0(nr);
    case FP_NR_getresuid:
        if (!g_cfg->fake_id0) return fp_sc3(nr, a0, a1, a2);
        /* put_user() semantics: NULL or bad pointer -> -EFAULT via copy_to_guest. */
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
    default:
        return -FP_ENOSYS;
    }
}
static __attribute__((noinline)) long handle_dup(long nr, long a0, long a1, long a2) {
    long r;
    if (nr == FP_NR_dup3 && a1 >= (long)FP_FD_CACHE_MIN &&
        !fp_in_vfork_child()) {
        uint32_t tok = fp_thread_token();
        int locked = tid_lock_acquire(&g_safecopy_word, tok);
        int rlocked = tid_lock_acquire(&g_ro_global_lock, tok);
        r = fp_sc3(nr, a0, a1, a2);
        if (r >= 0) {
            safecopy_fd_replaced(a1);
            ro_rd_fd_replaced(a1);
        }
        if (rlocked) tid_lock_release(&g_ro_global_lock);
        if (locked) tid_lock_release(&g_safecopy_word);
    } else {
        r = (nr == FP_NR_dup) ? fp_sc1(nr, a0) : fp_sc3(nr, a0, a1, a2);
        if (r >= 0 && nr == FP_NR_dup3 && a1 >= (long)FP_FD_CACHE_MIN) {
            safecopy_fd_replaced(a1);
            ro_rd_fd_replaced(a1);
        }
    }
    if (r >= 0) l2s_fd_clear(r);
    if (r >= 0 && !fp_in_vfork_child()) {
        guest_fd_forget((int)r);
        vdir_alias((int)a0, (int)r);
    }
    return r;
}
static __attribute__((noinline)) long handle_fcntl(long a0, long a1, long a2) {
    long r = fp_sc3(FP_NR_fcntl, a0, a1, a2);
    if (r >= 0 && (a1 == FP_F_DUPFD || a1 == FP_F_DUPFD_CLOEXEC) &&
        !fp_in_vfork_child()) {
        l2s_fd_clear(r);
        guest_fd_forget((int)r);
        vdir_alias((int)a0, (int)r);
    }
    return r;
}
static __attribute__((noinline, cold)) long handle_sendto(long a0, long a1, long a2,
                                                          long a3, long a4, long a5,
                                                          FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        /* kua/kaddr stay stack-local: prepare_unix_sock_addr_any borrows
         * s->host1/host2/guest1/scratch/scratch2/xhost1 internally. */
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
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_sendmmsg(long a0, long a1, long a2,
                                                            long a3, FpScratch *s) {
    struct fp_mmsghdr *arr = (struct fp_mmsghdr *)a1;
    uint32_t vlen = (uint32_t)a2;   /* kernel vlen is unsigned int */
    long res = 0;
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
    return res;
}
static __attribute__((noinline, cold)) long handle_socket(long a0, long a1, long a2,
                                                          long a3, long a4, long a5) {
    /* Android denies NETLINK_AUDIT to app uids; retry the socket against
     * the kernel and only translate its EACCES to no-audit EPROTONOSUPPORT
     * so shadow-utils continues instead of aborting useradd. */
    if (a0 == FP_AF_NETLINK && (a1 & FP_SOCK_TYPE_MASK) == FP_SOCK_RAW &&
        a2 == FP_NETLINK_AUDIT) {
        long r = fp_sc6(FP_NR_socket, a0, a1, a2, a3, a4, a5);
        if (r == -FP_EACCES) r = -FP_EPROTONOSUPPORT;
        return r;
    }
    return fp_sc6(FP_NR_socket, a0, a1, a2, a3, a4, a5);
}
static __attribute__((noinline, cold)) long handle_mkdirat(long a0, long a1, long a2,
                                                           FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path((int)a0, (const char *)a1, 0,
                                   s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        /* Capture pre-mkdir whiteout state: gone() cannot see it after mkdir.
         * Recreated dir over whiteout is opaque (old lower children stay deleted). */
        int had_wh = g_cfg->overlay_lower[0] && fp_overlay_gone(s->guest1);
        res = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)s->host1, a2);
        res = dac_mkdir_override(s, res, a2);
        if (res == 0) {
            if (g_cfg->overlay_lower[0]) {
                (void)fp_overlay_clear_whiteout(s->guest1);
                if (had_wh) (void)fp_overlay_mark_opaque(s->guest1);
            }
            fp_dircache_invalidate();
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_mknodat(long a0, long a1, long a2,
                                                           long a3, FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path((int)a0, (const char *)a1, 0,
                                   s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc4(FP_NR_mknodat, FP_AT_FDCWD, (long)s->host1, a2, a3);
        res = dac_mknod_override(s, res, a2, a3);
        if (res == 0) {
            if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest1);
            fp_dircache_invalidate();
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_symlinkat(long a0, long a1, long a2,
                                                             FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path((int)a1, (const char *)a2, 0,
                                   s->host1, s->guest1, NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc3(FP_NR_symlinkat, a0, FP_AT_FDCWD, (long)s->host1);
        res = dac_symlink_override(a0, s, res);
        if (res == 0) {
            if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest1);
            fp_dircache_invalidate();
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_fchmodat(long nr, long a0, long a1,
                                                            long a2, long a3,
                                                            FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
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
                    /* Regular lower-backed file honours AT_EMPTY_PATH|NOFOLLOW without fchmodat2. */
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
        int rc = fp_translate_path((int)a0, upath, follow, s->host1, s->guest1,
                                   NULL, s);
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
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1, (long)&st,
                       FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                FP_S_ISLNK(st.st_mode)) {
                res = -FP_EOPNOTSUPP;
                break;
            }
        }
        res = fp_sc3(FP_NR_fchmodat, FP_AT_FDCWD, (long)s->host1, a2);
        break;
    } while (0);
    return res;
}
/* fake_id0 fchown/fchownat empty-path skip copy-up; an open fd whose guest
 * name is whiteouted/opaque-hidden still answers ENOENT like READ lookup.
 * /proc/self/fd carries " (deleted)" for unlinked upper inodes: strip it on the
 * helper-local copy, then fall back to merged visibility so an unlinked
 * upper-only name (no whiteout marker) is still ENOENT unless recreated.
 * Binds bypass the overlay view. */
static int fd_guest_overlay_hidden(long fd, FpScratch *s) {
    if (!g_cfg->overlay_lower[0] || fd < 0 || !s) return 0;
    if (guest_dirfd_guest((int)fd, s->guest1, FP_PATH_MAX, s) != 0) return 0;
    static const char del[] = " (deleted)";
    size_t gl = fp_strlen(s->guest1), dl = sizeof(del) - 1;
    int deleted = gl >= dl && fp_memcmp(s->guest1 + gl - dl, del, dl) == 0;
    if (deleted) s->guest1[gl - dl] = '\0';
    if (s->guest1[0] != '/') return 0;
    if (fp_guest_has_covering_bind(s->guest1)) return 0;
    if (fp_overlay_gone(s->guest1)) return 1;
    if (!deleted) return 0;
    /* Deleted upper inode without a whiteout marker: hidden unless the guest
     * name was recreated in the merged READ view. */
    int ov = fp_overlay_map_guest(s->guest1, s->host2, s);
    if (ov < 0) return 1;
    struct fp_stat st;
    return fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host2, (long)&st,
                  FP_AT_SYMLINK_NOFOLLOW) != 0;
}
static __attribute__((noinline, cold)) long handle_fchownat(long a0, long a1, long a2,
                                                            long a3, long a4,
                                                            FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        const char *upath = (const char *)a1;
        int chown_empty = 0;
        if ((a4 & FP_AT_EMPTY_PATH) && upath) {
            long ee = guest_path_empty(upath);
            if (ee < 0) { res = (int)ee; break; }
            chown_empty = ee != 0;
        }
        if (chown_empty) {
            if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
            if (g_cfg->fake_id0) {
                res = fd_guest_overlay_hidden(a0, s) ? -FP_ENOENT : fake_fchown(a0);
                break;
            }
            {
                int ov = fd_overlay_upper_path(a0, s, 1);
                if (ov < 0) { res = ov; break; }
                if (ov >= 1) {
                    int tfd = fp_overlay_tmp_fd();
                    res = tfd >= 0
                              ? fp_sc3(FP_NR_fchown, tfd, a2, a3)
                              : fp_sc5(FP_NR_fchownat, FP_AT_FDCWD, (long)s->host1,
                                       a2, a3, (a4 & FP_AT_SYMLINK_NOFOLLOW) |
                                               (ov == 2 ? FP_AT_SYMLINK_NOFOLLOW : 0));
                    break;
                }
            }
            res = fp_sc5(FP_NR_fchownat, a0, a1, a2, a3, a4);
            break;
        }
        int follow = !(a4 & FP_AT_SYMLINK_NOFOLLOW);
        int rc = fp_translate_path((int)a0, upath, follow, s->host1, s->guest1,
                                   NULL, s);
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
    } while (0);
    return res;
}
static __attribute__((noinline, cold)) long handle_utimensat(long a0, long a1, long a2,
                                                             long a3, FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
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
                /* futimens(fd) passes NULL: O_PATH stays native -EBADF; only explicit "" translates. */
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
        int rc = fp_translate_path((int)a0, upath, follow, s->host1, s->guest1,
                                   NULL, s);
        if (rc < 0) { res = rc; break; }
        long ro = ro_deny(s->guest1);
        if (ro) { res = ro; break; }
        res = fp_sc4(FP_NR_utimensat, FP_AT_FDCWD, (long)s->host1, a2, a3);
        if (res < 0) {
            const char *fb = compat_fallback_host(res, s->guest1, 0, s);
            if (fb) res = fp_sc4(FP_NR_utimensat, FP_AT_FDCWD, (long)fb, a2, a3);
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_fchmod_fchown(long nr, long a0, long a1,
                                                           long a2) {
    FpScratch *fprev = NULL;
    FpScratch *fs = fp_scratch_acquire_save(&fprev);
    int ro = fd_guest_ro(a0, fs);
    if (ro) { if (fs) fp_scratch_release_restore(fs, fprev); return -FP_EROFS; }
    if (nr == FP_NR_fchown && g_cfg->fake_id0) {
        long r = fd_guest_overlay_hidden(a0, fs) ? -FP_ENOENT : fake_fchown(a0);
        if (fs) fp_scratch_release_restore(fs, fprev);
        return r;
    }
    /* fd-only O_PATH keeps native EBADF; path-form fchownat has its own empty-path branch. */
    int ov = fs ? fd_overlay_upper_path(a0, fs, 0) : 0;
    if (ov < 0) { if (fs) fp_scratch_release_restore(fs, fprev); return ov; }
    if (ov >= 1) {
        long r;
        int tfd = fp_overlay_tmp_fd();
        if (nr == FP_NR_fchmod)
            r = tfd >= 0 ? fp_sc3(FP_NR_fchmod, tfd, a1, 0)
                         : fp_sc3(FP_NR_fchmodat, FP_AT_FDCWD, (long)fs->host1, a1);
        else if (tfd >= 0)
            r = fp_sc3(FP_NR_fchown, tfd, a1, a2);
        else
            r = fp_sc5(FP_NR_fchownat, FP_AT_FDCWD, (long)fs->host1, a1, a2,
                       ov == 2 ? FP_AT_SYMLINK_NOFOLLOW : 0);
        fp_scratch_release_restore(fs, fprev);
        return r;
    }
    if (fs) fp_scratch_release_restore(fs, fprev);
    return fp_sc3(nr, a0, a1, a2);
}
static __attribute__((noinline, cold)) long handle_unlinkat(long a0, long a1, long a2,
                                                            FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        int rc = fp_translate_path((int)a0, (const char *)a1, 0,
                                   s->host1, s->guest1, NULL, s);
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
            if (g_cfg->overlay_lower[0]) (void)fp_overlay_whiteout(s->guest1);
            fp_dircache_invalidate();
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_openat(long a0, long a1, long a2, long a3,
                                                    FpScratch *s) {
    long res = -FP_ENOSYS;
    int special = FP_SPECIAL_NONE;
    do {
        const char *upath = (const char *)a1;
        int fl = (int)a2;
        if (!upath) { res = -FP_EFAULT; break; }
        /* O_TMPFILE with O_RDONLY is EINVAL before any lookup. */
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
    } while (0);
    return res;
}
/* openat2 tail bytes beyond struct fp_open_how must be zero (E2BIG); an
 * unreadable tail is EFAULT.  Chunks stay within aligned unsigned-long words
 * in address order (kernel check_zeroed_user first word masking): the first
 * chunk is clamped to the next word boundary, later chunks are word-sized and
 * aligned.  Cost is bounded by size <= page size. */
static long openat2_tail_ok(const char *uargs, unsigned long size,
                            FpScratch *s) {
    unsigned long off = (unsigned long)sizeof(struct fp_open_how);
    while (off < size) {
        unsigned long rem = size - off;
        size_t bound = sizeof(long) -
            (size_t)((uintptr_t)(uargs + off) & (sizeof(long) - 1));
        size_t chunk = rem > (unsigned long)bound ? bound : (size_t)rem;
        long cr;
        do {
            cr = copy_from_guest(s->scratch2, (const void *)(uargs + off), chunk);
        } while (cr == -FP_EINTR);
        if (cr < 0) return -FP_EFAULT;
        for (size_t i = 0; i < chunk; i++) {
            if (s->scratch2[i] != 0) return -FP_E2BIG;
        }
        off += chunk;
    }
    return 0;
}
static __attribute__((noinline)) long handle_openat2(long a0, long a1, long a2, long a3,
                                                     FpScratch *s) {
    long res = -FP_ENOSYS;
    int special = FP_SPECIAL_NONE;
    do {
        const char *upath = (const char *)a1;
        const struct fp_open_how *how_user = (const struct fp_open_how *)a2;
        struct fp_open_how how_copy;
        const struct fp_open_how *how = &how_copy;
        long pgsz = (long)(g_page_size ? g_page_size : 4096);
        if (a3 < (long)sizeof(how_copy)) { res = -FP_EINVAL; break; }
        if (a3 > pgsz) { res = -FP_E2BIG; break; }
        if (!how_user) { res = -FP_EFAULT; break; }
        if (a3 > (long)sizeof(how_copy)) {
            long tr = openat2_tail_ok((const char *)how_user,
                                      (unsigned long)a3, s);
            if (tr < 0) { res = tr; break; }
        }
        if (copy_from_guest(&how_copy, how_user, sizeof(how_copy)) != 0) {
            res = -FP_EFAULT;
            break;
        }
        if (!upath) { res = -FP_EFAULT; break; }
        /* openat2 rejects flags openat ignores: keep validation on fallback. */
        if ((how->flags >> 32) != 0) { res = -FP_EINVAL; break; }
        /* O_TMPFILE with O_RDONLY is EINVAL before any lookup. */
        if ((how->flags & FP_O_TMPFILE) == FP_O_TMPFILE &&
            (how->flags & FP_O_ACCMODE) == FP_O_RDONLY) {
            res = -FP_EINVAL;
            break;
        }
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
        /* Lookup pass pins overlay reads before copy-up and lets EXDEV precede
         * fake-proc synthesis; skipped outside overlay/proc where walker enforces NO_XDEV. */
        if ((resf & FP_RESOLVE_NO_XDEV) &&
            (g_cfg->overlay_lower[0] || fp_strcmp(path, "/proc") == 0 ||
             fp_strncmp(path, "/proc/", 6) == 0)) {
            /* Read-mode EXDEV pass before the RO check and fake_proc_open. */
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
        /* Already scoped/translated; forward CACHED only (other resolve bits
         * are implemented by the walker). */
        host_how.resolve = how->resolve & FP_RESOLVE_CACHED;
        res = open_epilogue((int)how->flags, (long)how->mode, special, s,
                            fp_have(FP_FEAT_OPENAT2) ? &host_how : NULL);
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_newfstatat(long a0, long a1, long a2, long a3,
                                                        FpScratch *s) {
    long res = -FP_ENOSYS;
    int special = FP_SPECIAL_NONE;
    do {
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
        /* Native branches stat straight into the guest buffer (kernel handles
         * EFAULT) and patch uid/gid/nlink; swap/synthetic branches use a local
         * buffer and single copy_to_guest publish. */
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
            /* Cleaner uses lstat; only NOFOLLOW may publish straight to guest. */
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
                    /* try_fast_clean already statted into guest buffer (-EFAULT safe). */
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
                /* AT_EMPTY_PATH: /proc/self/fd/N readlink gives the symlink name,
                 * readlinkat(fd, "") gives the .fp.l2s.* target text. */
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
                /* Followed stat through l2s backing must look like a hardlink:
                 * shadow useradd requires st_nlink == 2. */
                sp->st_nlink = 2;
            }
            if (FP_S_ISDIR(sp->st_mode) && special == FP_SPECIAL_NONE) {
                if (!l2s_empty_fd) {
                    if (overlay_dir_nlink_fix(s->guest1)) sp->st_nlink = 1;
                } else if (overlay_fd_nlink_fix((int)a0, s)) {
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
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_statx(long a0, long a1, long a2, long a3,
                                                   long a4, FpScratch *s) {
    long res = -FP_ENOSYS;
    int special = FP_SPECIAL_NONE;
    do {
        const char *upath = (const char *)a1;
        const char *supath = NULL;
        {
            long sgr = stage_guest_path(upath, s, &supath);
            if (sgr) { res = sgr; break; }
        }
        /* Native branches statx into guest buffer; swap/synthetic use local + copy_to_guest. */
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
                } else if (overlay_fd_nlink_fix((int)a0, s)) {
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
    } while (0);
    return res;
}
/* Merged-view rename conflict check (type conflict, non-empty destination). */
static int ren_merged_conflict(int src_dir, int dst_dir, const char *dst_guest,
                               FpScratch *s) {
    if (!src_dir && dst_dir) return -FP_EISDIR;
    if (src_dir && !dst_dir) return -FP_ENOTDIR;
    if (src_dir && dst_dir &&
        fp_overlay_dir_has_visible_children(dst_guest, s))
        return -FP_ENOTEMPTY;
    return 0;
}

static __attribute__((noinline)) long handle_renameat(long nr, long a0, long a1, long a2,
                                                      long a3, long a4, FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        uint32_t rflags = (nr == FP_NR_renameat2) ? (uint32_t)a4 : 0;
        /* Kernel validates flags first: unknown bits, or EXCHANGE with NOREPLACE/WHITEOUT -> EINVAL. */
        if (nr == FP_NR_renameat2 &&
            ((rflags & ~7U) != 0 || ((rflags & 2U) != 0 && (rflags & 5U) != 0))) {
            res = -FP_EINVAL;
            break;
        }
        if ((rflags & 4U) != 0) {
            /* Pre-6.0 kernels EPERM whiteout mknod without CAP_MKNOD; 6.0+
             * exempt it.  Read CapEff from /proc/self/status (capget traps). */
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
            /* Kernel order: getname(old) then getname(new) before parent lookup;
             * check old pointer first for EFAULT like Linux. */
            char oc0 = 0;
            if (copy_from_guest(&oc0, (void *)a1, 1) != 0) {
                res = -FP_EFAULT;
                break;
            }
            /* Kernel resolves both parents before the source: non-directory
             * newdirfd -> ENOTDIR even if source missing; absolute newpath
             * ignores newdirfd.  Validate relative newpath only (no follow). */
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
            /* Read-mode fail-before-copy-up verdicts (mountpoint/missing/RO/
             * conflict) against merged view before mode-8 copies lower up. */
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
                /* Park source paths: destination translate borrows host1/guest1. */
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
                        pre_err = ren_merged_conflict(
                            FP_S_ISDIR(pre_src_st.st_mode) != 0,
                            FP_S_ISDIR(pre_dst_st.st_mode) != 0,
                            s->guest2, s);
                    }
                }
            }
            fp_overlay_set_write(ov_saved_pre);
            if (pre_err) { res = pre_err; break; }
        }
        /* Overlay rename source copies up first (mode 8) so the lower object is not renamed. */
        int ov_saved_src = fp_overlay_mode();
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_RENAME);
        int rc = fp_translate_path((int)a0, (const char *)a1, 0, s->host1, s->guest1, NULL, s);
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved_src);
        if (rc < 0) { res = rc; break; }
        if (fp_is_mountpoint(s->guest1)) { res = -FP_EBUSY; break; }
        fp_strcpy(s->xhost1, s->host1);
        fp_strcpy(s->xguest1, s->guest1);
        /* EXCHANGE copies destination up too (mode 8); plain replace uses mode 11. */
        { int ov_saved = fp_overlay_mode(); if (g_cfg->overlay_lower[0]) fp_overlay_set_write((rflags & 2U) ? FP_OV_MODE_RENAME : FP_OV_MODE_RENAME_DST); rc = fp_translate_path((int)a2, (const char *)a3, 0, s->host2, s->guest2, NULL, s); if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved); }
        if (rc < 0) { res = rc; break; }
        if (fp_is_mountpoint(s->guest2)) { res = -FP_EBUSY; break; }
        fp_strcpy(s->host1, s->xhost1);
        fp_strcpy(s->guest1, s->xguest1);
        if ((rflags & 4U) == 0) {
            /* Kernel looks up source (ENOENT) before NOREPLACE existence;
             * WHITEOUT skips these pre-checks so the host kernel decides. */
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
            /* NOREPLACE/EXCHANGE decide visibility on the merged view. */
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
            /* (Self-rename is a no-op success.) */
            /* Lower-only/mixed destination: check type/emptiness on merged view. */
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
                int cc = ren_merged_conflict(
                    FP_S_ISDIR(src_st.st_mode) != 0,
                    have_up ? FP_S_ISDIR(up_st.st_mode) != 0
                            : FP_S_ISDIR(lo_st.st_mode) != 0,
                    s->guest2, s);
                if (cc) { res = cc; break; }
            }
        }
        /* Save victim l2s target before rename replaces it for GC on success
         * (EXCHANGE leaves the symlink in place, so exempt). */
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
            /* flags=0 is renameat(2); never emulate flags with non-atomic/overwriting calls. */
            if (res == -FP_ENOSYS && a4 == 0)
                res = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
                             FP_AT_FDCWD, (long)s->host2);
        } else {
            res = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1, FP_AT_FDCWD, (long)s->host2);
        }
        res = dac_rename_override(nr, a4, s, res);
        if (res == 0) {
            /* Marker updates land before the epoch bump (sibling cannot cache pre-marker state). */
            if (g_cfg->overlay_lower[0]) {
                (void)fp_overlay_clear_whiteout(s->guest2);
                /* Destination dir: old lower children must stay hidden; mark
                 * opaque if lower/<dst> is a dir, else clear markers (same for EXCHANGE source). */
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
                /* EXCHANGE leaves a real object at source: do not whiteout it; plain rename must. */
                if ((rflags & 2U) == 0 && fp_strcmp(s->guest1, s->guest2) != 0)
                    (void)fp_overlay_whiteout(s->guest1);
            }
            fp_dircache_invalidate();
        }
        if (res == 0 && l2s_dst_rel)
            l2s_gc_for_target(s, s->host2, s->xhost1);
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_linkat(long a0, long a1, long a2, long a3,
                                                    long a4, FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        /* linkat(fd, "", ..., AT_EMPTY_PATH): bare fd source, translate new path only. */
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
                    /* Detached temp: materialize content at upper destination,
                     * then run the same cache/whiteout epilogue as a path link. */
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
                        if (g_cfg->overlay_lower[0])
                            (void)fp_overlay_clear_whiteout(s->guest2);
                        fp_dircache_invalidate();
                    }
                    break;
                }
                if (ov >= 1) {
                    /* Link upper copy, never lower inode; park source in xhost1 across dst translate. */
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
                        /* .fp.l2s.* conversion so link stats as a shared regular file as hardlinks require. */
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
                        if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest2);
                        fp_dircache_invalidate();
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
                /* Unlinked/O_TMPFILE fds lack CAP_DAC_READ_SEARCH on <6.9; materialize into upper. */
                struct fp_stat st_src;
                if (fp_sc2(FP_NR_fstat, a0, (long)&st_src) == 0 &&
                    FP_S_ISREG(st_src.st_mode) && st_src.st_nlink == 0)
                    res = fp_overlay_link_fd((int)a0, s->host2, s);
            }
            if (res == 0) {
                if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest2);
                fp_dircache_invalidate();
            }
            break;
        }
        int follow = (a4 & FP_AT_SYMLINK_FOLLOW) != 0;
        /* Source copies up first (mode 1); destination mode 10 (upper parents,
         * whiteouts allowed, lower-only -> -EEXIST). */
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
        /* Native linkat checks source first: missing source -> -ENOENT even
         * if link would be EPERM/EACCES.  Plain translate maps missing leaf
         * without error, so check source explicitly before the host call. */
        {
            struct fp_stat st_src;
            long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->host1,
                             (long)&st_src, follow ? 0 : FP_AT_SYMLINK_NOFOLLOW);
            if (sr != 0) { res = (int)sr; break; }
        }
        res = fp_sc5(FP_NR_linkat, FP_AT_FDCWD, (long)s->host1, FP_AT_FDCWD, (long)s->host2, a4);
        res = dac_link_override(s, res, FP_AT_FDCWD, (long)s->host1, a4);
        if ((res == -FP_EACCES || res == -FP_EPERM) && !g_cfg->link2symlink) {
            /* Android app storage refuses hardlinks across FUSE/SELinux (cryptic EACCES). */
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
                                /* Repeated links hit an existing .fp.l2s.* symlink; parent may be 0555. */
                                uint32_t orig = 0;
                                uint64_t dev = 0, ino = 0;
                                int w = 0;
                                if (dac_override_eligible(s->host2, s->guest2))
                                    w = dac_parent_widen(s->host2, s->ov_lo,
                                                         FP_PATH_MAX, &orig,
                                                         &dev, &ino);
                                res = fp_sc3(FP_NR_symlinkat, (long)s->scratch,
                                             FP_AT_FDCWD, (long)s->host2);
                                dac_parent_restore_w(s->ov_lo, orig, w, dev, ino);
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
                                        /* Marker pins local backing while linked. */
                                        fp_memcpy(s->xhost1, s->host1, hdlen);
                                        s->xhost1[hdlen] = '/';
                                        fp_memcpy(s->xhost1 + hdlen + 1, base, blen);
                                        s->xhost1[hdlen + 1 + blen] = '.';
                                        s->xhost1[hdlen + 1 + blen + 1] = 'x';
                                        s->xhost1[hdlen + 1 + blen + 2] = '\0';
                                        /* Marker in source parent, symlink in dest; both may be 0555; restore on exit. */
                                        uint32_t o1 = 0, o2 = 0;
                                        uint64_t d1 = 0, i1 = 0, d2 = 0, i2 = 0;
                                        int w1 = 0, w2 = 0;
                                        if (dac_override_eligible(s->host1, s->guest1))
                                            w1 = dac_parent_widen(s->host1, s->ov_up,
                                                                 FP_PATH_MAX, &o1,
                                                                 &d1, &i1);
                                        if (dac_override_eligible(s->host2, s->guest2))
                                            w2 = dac_parent_widen(s->host2, s->ov_lo,
                                                                 FP_PATH_MAX, &o2,
                                                                 &d2, &i2);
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
                                        dac_parent_restore_w(s->ov_lo, o2, w2, d2, i2);
                                        dac_parent_restore_w(s->ov_up, o1, w1, d1, i1);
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
            if (g_cfg->overlay_lower[0]) (void)fp_overlay_clear_whiteout(s->guest2);
            fp_dircache_invalidate();
        }
        break;
    } while (0);
    return res;
}
static __attribute__((noinline)) long handle_recvmmsg(long a0, long a1, long a2, long a3,
                                                      long a4, FpScratch *s) {
    long res = -FP_ENOSYS;
    do {
        struct fp_mmsghdr *arr = (struct fp_mmsghdr *)a1;
        uint32_t vlen = (uint32_t)a2;
        /* Validate timeout up front: bad timespec -> -EFAULT before any receive. */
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
        /* O_NONBLOCK sockets never wait (NULL timeout would hang). */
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
            /* MSG_WAITFORONE: only first receive blocks; later ones are nonblocking. */
            long fl = a3 & ~(long)FP_MSG_WAITFORONE;
            if (i > 0 && (a3 & FP_MSG_WAITFORONE)) fl |= FP_MSG_DONTWAIT;
            int dontwait_eff = (fl & FP_MSG_DONTWAIT) || sock_nonblock;
            long r;
            if (!dontwait_eff && have_deadline) {
                /* Drain queued datagrams first ({0,0} timeout included), then
                 * wait remaining budget; spurious/raced wakeups loop back. */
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
                    /* arm64 has no poll(2); ppoll with remaining budget as relative timespec. */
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
                        /* Timed recvmmsg is not restarted by signals: report -EINTR/partial. */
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
        /* Kernel writes remaining timeout back on non-negative count. */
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
    } while (0);
    return res;
}

static long dispatch_syscall_inner(long nr, long a0, long a1, long a2, long a3, long a4, long a5,
                            struct fp_ucontext *uc, int ov_mode_init) {
    if (nr == FP_NR_exit || nr == FP_NR_exit_group) {
        /* Never returns: exit without taking a scratch slot (leaked slots
         * would make siblings' trapped syscalls fail with ENOMEM). */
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
        /* open_tree(..., 0) mints an untranslatable host namespace fd; refuse it. */
        return -FP_ENOSYS;
    /* Fail-closed even on a permissive host: exposes mount topology / hidden memory. */
    /* rseq/robust-list: same-process userspace pointers, native forwarding is exact once probed. */
    case FP_NR_rseq:
        return fp_have(FP_FEAT_RSEQ) ? fp_sc4(nr, a0, a1, a2, a3) : -FP_ENOSYS;
    case FP_NR_futex_waitv:
        /* Same-process waiters pointer: exact native forward once probed; else ENOSYS. */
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
        return handle_clone3(a0, a1, a2, a3, a4, uc);
    }
    /* Namespace/mount, handle and uring mediation unimplemented: fail closed. */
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
            int rlocked = tid_lock_acquire(&g_ro_global_lock, tok);
            r = fp_sc1(FP_NR_close, a0);
            if (r == 0) {
                safecopy_fd_replaced(a0);
                ro_rd_fd_replaced(a0);
            }
            if (rlocked) tid_lock_release(&g_ro_global_lock);
            if (locked) tid_lock_release(&g_safecopy_word);
        } else {
            r = fp_sc1(FP_NR_close, a0);
            if (r == 0 && a0 >= (long)FP_FD_CACHE_MIN) {
                safecopy_fd_replaced(a0);
                ro_rd_fd_replaced(a0);
            }
        }
        if (r == 0 && a0 >= 0 && a0 < 0x7fffffffL)
            guest_fd_forget((int)a0);
        if (r == 0) l2s_fd_clear(a0);
        return r;
    }

    case FP_NR_close_range:
        return handle_close_range(a0, a1, a2);

    case FP_NR_dup:
    case FP_NR_dup3:
        return handle_dup(nr, a0, a1, a2);

    case FP_NR_fcntl:
        return handle_fcntl(a0, a1, a2);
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
        return handle_prctl(nr, a0, a1, a2, a3, a4);

    case FP_NR_seccomp:
        return handle_seccomp(nr, a0, a1, a2);

    case FP_NR_uname:
        return handle_uname(a0);

    case FP_NR_rt_sigprocmask:
        if (a3 != 8) return fp_sc4(FP_NR_rt_sigprocmask, a0, a1, a2, a3);
        return guest_rt_sigprocmask((int)a0, a1, a2, NULL);

    case FP_NR_rt_sigaction:
        return handle_rt_sigaction(a0, a1, a2, a3);

    /* fake_id0 syscalls */
    case FP_NR_getuid:
    case FP_NR_geteuid:
    case FP_NR_getgid:
    case FP_NR_getegid:
    case FP_NR_getresuid:
    case FP_NR_getresgid:
    case FP_NR_getgroups:
    case FP_NR_setuid:
    case FP_NR_setgid:
    case FP_NR_setreuid:
    case FP_NR_setregid:
    case FP_NR_setresuid:
    case FP_NR_setresgid:
    case FP_NR_setfsuid:
    case FP_NR_setfsgid:
    case FP_NR_setgroups:
        return handle_id_meta(nr, a0, a1, a2);
    case FP_NR_fchmod:
    case FP_NR_fchown:
        return handle_fchmod_fchown(nr, a0, a1, a2);
    case FP_NR_fstat: {
        /* Local buffer + copy_to_guest: bad stat pointer must not fault the loader. */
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
                        /* RELAXED dev/ino loads pair with RELEASE known-bit store below. */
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
                        /* On fd reuse clear known before dev/ino stores so a reader
                         * never pairs torn (new dev, old ino) with old is-bit. */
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
                    if (overlay_fd_nlink_fix((int)a0, ns)) st->st_nlink = 1;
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

    /* Zero-scratch fast paths: NULL-address accept/recvfrom need no sockaddr
     * translation and must not hold a slot while blocking; non-NULL breaks
     * through to the slow switch (mirrors sock_unix.c NULL branches). */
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
            /* Predicates run on staged copy: bad pointer breaks to slow -EFAULT. */
            FpScratch *fprev = NULL;
            int fowned = 0;
            FpScratch *fs = trap_scratch_get(&fprev, &fowned);
            const char *supath = NULL;
            if (fs && stage_guest_path(upath, fs, &supath) == 0 &&
                is_clean_single_component(supath) && !is_proc_leaf(supath)) {
            /* NOFOLLOW writes straight to guest buffer; following stat probes
             * lstat into a local buffer so a dangling symlink leaves no data. */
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
            /* Predicates on staged copy; bad pointer breaks to slow -EFAULT. */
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
            /* Local buffer: fallthrough must not leave lstat data in guest buffer. */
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
    case FP_NR_clone:
        return handle_clone(a0, a1, a2, a3, a4, uc);

    case FP_NR_execve:
        return handle_execve(a0, a1, a2, uc);

    case FP_NR_execveat:
        return handle_execveat(a0, a1, a2, a3, a4, uc);
    }
    /* Reuse the altstack slot backing this dispatch stack (one slot per
     * in-flight syscall instead of two, avoiding pool exhaustion). */
    /* Only the svc dispatcher (uc == NULL) owns that slot: in a vfork child
     * a SIGSYS altstack is the parent snapshot slot's stack_pad, and reusing
     * it would overwrite the frozen snapshot before vfork_restore(). */
    FpScratch *s = uc ? NULL : fp_scratch_from_sp();
    int s_owned = 0;
    int s_busy = 0;
    FpScratch *s_prev = NULL;
    if (s) {
        s_busy = 1;
        s_prev = fp_overlay_bound_scratch();
        fp_overlay_bind_scratch(s);
    } else {
        /* Save outer binding so a nested handler's dispatch does not strand it. */
        s = fp_scratch_acquire_save(&s_prev);
        s_owned = 1;
    }
    if (!s) return -FP_ENOMEM;
    /* Slotless threads read overlay mode from this dispatch scratch. */
    s->ov_mode = ov_mode_init;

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
        res = handle_openat(a0, a1, a2, a3, s);
        break;
    }
    case FP_NR_openat2: {
        res = handle_openat2(a0, a1, a2, a3, s);
        break;
    }

    case FP_NR_newfstatat: {
        res = handle_newfstatat(a0, a1, a2, a3, s);
        break;
    }

    case FP_NR_statx: {
        res = handle_statx(a0, a1, a2, a3, a4, s);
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
            if (g_cfg->link2symlink &&
                fp_strstr(s->scratch, "/.fp.l2s.") != NULL) {
                res = -FP_EINVAL;
                break;
            }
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
    case FP_NR_mkdirat:
        res = handle_mkdirat(a0, a1, a2, s);
        break;

    case FP_NR_unlinkat:
        res = handle_unlinkat(a0, a1, a2, s);
        break;

    case FP_NR_mknodat:
        res = handle_mknodat(a0, a1, a2, a3, s);
        break;

    case FP_NR_renameat:
    case FP_NR_renameat2: {
        res = handle_renameat(nr, a0, a1, a2, a3, a4, s);
        break;
    }

    case FP_NR_symlinkat:
        res = handle_symlinkat(a0, a1, a2, s);
        break;

    case FP_NR_linkat: {
        res = handle_linkat(a0, a1, a2, a3, a4, s);
        break;
    }

    case FP_NR_fchmodat:
    case FP_NR_fchmodat2:
        res = handle_fchmodat(nr, a0, a1, a2, a3, s);
        break;
    case FP_NR_fchownat:
        res = handle_fchownat(a0, a1, a2, a3, a4, s);
        break;

    case FP_NR_utimensat:
        res = handle_utimensat(a0, a1, a2, a3, s);
        break;
    case FP_NR_ftruncate: {
        if (fd_guest_ro(a0, s)) { res = -FP_EROFS; break; }
        /* Read-only descriptor (incl. O_PATH) can never truncate: answer
         * natively before any copy-up side effect. */
        long fl = fp_sc3(FP_NR_fcntl, a0, FP_F_GETFL, 0);
        if (fl >= 0 && (fl & FP_O_ACCMODE) == FP_O_RDONLY) {
            res = fp_sc2(FP_NR_ftruncate, a0, a1);
            break;
        }
        /* Lower-layer write fd (inherited/SCM_RIGHTS) copies up first; reopen upper with same mode. */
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
            /* Expose ST_RDONLY on :ro binds via local buffer (NULL a1 -> EFAULT). */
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
    case FP_NR_lgetxattr:
        res = handle_xattr_get(nr, a0, a1, a2, a3, s);
        break;

    case FP_NR_setxattr:
    case FP_NR_lsetxattr:
        res = handle_xattr_set(nr, a0, a1, a2, a3, a4, s);
        break;

    case FP_NR_listxattr:
    case FP_NR_llistxattr:
        res = handle_xattr_list(nr, a0, a1, a2, s);
        break;

    case FP_NR_removexattr:
    case FP_NR_lremovexattr:
        res = handle_xattr_remove(nr, a0, a1, s);
        break;

    case FP_NR_fsetxattr:
        res = handle_fsetxattr(a0, a1, a2, a3, a4, s);
        break;

    case FP_NR_fremovexattr:
        res = handle_fremovexattr(a0, a1, s);
        break;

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
        /* Tracked dir names a guest path even over scratch; detranslating would lose it. */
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
            /* Closed fd has no /proc entry: report EBADF like fchdir(2). */
            if (n == -FP_ENOENT && fp_sc2(FP_NR_fcntl, a0, FP_F_GETFD) < 0)
                res = -FP_EBADF;
            else
                res = n;
            break;
        }
        s->host1[n] = '\0';
        /* Only guest-visible directory may become cwd (host dirfd would escape rootfs). */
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

    case FP_NR_chroot:
        res = handle_chroot(a0, s);
        break;
    case FP_NR_bind:
    case FP_NR_connect:
        res = handle_unix_sock_addr(nr, a0, (const struct fp_sockaddr_un *)a1, a2, s);
        break;

    case FP_NR_sendto:
        res = handle_sendto(a0, a1, a2, a3, a4, a5, s);
        break;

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

    case FP_NR_sendmmsg:
        res = handle_sendmmsg(a0, a1, a2, a3, s);
        break;

    case FP_NR_recvmmsg: {
        res = handle_recvmmsg(a0, a1, a2, a3, a4, s);
        break;
    }

    case FP_NR_ioctl:
        res = handle_ioctl(a0, a1, a2);
        break;

    case FP_NR_socket:
        res = handle_socket(a0, a1, a2, a3, a4, a5);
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
        /* O_TMPFILE: treat as creation so lower-only dir materializes in upper. */
        if ((fl & FP_O_TMPFILE) == FP_O_TMPFILE) return FP_OV_MODE_MUTATE;
        if (cr && (fl & FP_O_EXCL)) return FP_OV_MODE_OPEN_CREAT_EXCL;
        /* O_TRUNC write-opens take metadata-only copy-up modes 13 (with CREAT) /
         * 14 (without); overlay.c re-checks write permission (ov_can_trunc). */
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
    case FP_NR_fchownat:
    case FP_NR_fchown:
        /* fake_id0 chown is validation-only: READ keeps lower objects
         * uncopied and preserves whiteout ENOENT; real chown copy-ups. */
        return g_cfg->fake_id0 ? FP_OV_MODE_READ : FP_OV_MODE_MUTATE;
    case FP_NR_fchmodat:
    case FP_NR_fchmodat2:
    case FP_NR_utimensat:
    case FP_NR_truncate:
    case FP_NR_fchmod:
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
    int init_mode = ov ? overlay_write_syscall(nr, a2) : FP_OV_MODE_READ;
    int saved_ov_mode = ov ? fp_overlay_mode() : FP_OV_MODE_READ;
    FpScratch *saved_bound = fp_overlay_bound_scratch();
    fp_overlay_bind_scratch(NULL);
    if (ov)
        fp_overlay_set_write(init_mode);
    long r = dispatch_syscall_inner(nr, a0, a1, a2, a3, a4, a5, uc, init_mode);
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
        /* Never returns: exit without holding the altstack slot. */
        (void)fp_sc1((long)regs[8], (long)regs[0]);
        for (;;) __asm__ __volatile__("" ::: "memory");
    }
    /* NULL-address accept/recvfrom must not hold a slot across a blocking wait. */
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
        /* Let dispatch_syscall_inner reuse the slot's buffers (data_busy CAS); release below. */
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
/* Absolute dispatch frame size (~8 KiB + slack); not page-scaled. */

static void replay_guest_sigsys(const struct fp_siginfo *info, void *uctx) {
    void *fn = __atomic_load_n(&g_guest_sigsys_fn, __ATOMIC_ACQUIRE);
    if (fn && (uintptr_t)fn > 1)
        ((void (*)(int, const struct fp_siginfo *, void *))fn)(FP_SIGSYS, info, uctx);
}

/* Set while guest_sigsys_default_kill issues raw syscalls: a host seccomp trap
 * of those handler-local calls lands back here (outside gate, no tag) and
 * would recurse forever.  Answer the trapped internal call as no-op success. */

static void guest_sigsys_default_kill(void) {
    struct fp_k_sigaction dfl;
    fp_memset(&dfl, 0, sizeof(dfl));
    /* Reset SIGSYS to SIG_DFL and self-signal so the kernel terminates BY
     * SIGSYS (WIFSIGNALED).  Cached pid: getpid may be the trapped syscall.
     * If gate calls trap too, fall back to SIGKILL then raw exit_group. */
    __atomic_store_n(&g_sigsys_kill_active, 1U, __ATOMIC_RELEASE);
    (void)fp_sc4(FP_NR_rt_sigaction, FP_SIGSYS, (long)&dfl, 0, 8);
    /* In a vfork child g_proc_pid is the parent's pid; ask the kernel for our
     * own pid there (cached value elsewhere because getpid may be trapped). */
    long self = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : g_proc_pid;
    if (self > 0) {
        (void)fp_sc2(FP_NR_kill, self, FP_SIGSYS);
        (void)fp_sc2(FP_NR_kill, self, FP_SIGKILL);
    }
    for (;;)
        (void)fp_raw_sc6(FP_NR_exit_group, 128 + FP_SIGSYS, 0, 0, 0, 0, 0);
}

/* Guest rt_sigprocmask without process_vm_*: kernel copies/validates the
 * pointers and applies atomically, then clear the runtime-owned SIGSYS bit.
 * Preserves native error ordering; no old-mask restore window. */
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
    /* Kernel copies oldp directly: fault-safe and matches mask-applied-then-EFAULT. */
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
    /* Safe path is guest-seccomp aware; fallback applies raw mask first
     * (brief SIGSYS-blocked window), and safe() still degrades on copy errors. */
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

    /* Test gate membership BEFORE the trap tag: a host seccomp trap of a
     * gated syscall carries no FP_TRAP_TAG and would be misclassified. */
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
        /* Trapped internal kill syscall: no-op success instead of recursing. */
        uc->regs[0] = 0;
        return;
    }
    if (tag != FP_TRAP_TAG) {
        /* Not our gate trap.  Guest handler replays it; guest RET_TRAP with
         * SIG_DFL/SIG_IGN dies like kernel default.  Foreign host-policy trap
         * under a guest filter without RET_TRAP -> ENOSYS (guest never asked). */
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
    /* Stay on the guest altstack when it can hold the absolute dispatch frame
     * (kernel refuses reuse while sp is on it, preserving our frame).  A smaller
     * altstack runs on the interrupted guest stack with maskable signals blocked
     * (sigaltstack returns EPERM while sp is on it); rt_sigreturn restores mask. */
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
            /* 128 KiB guard-paged stack_pad instead of a small guest goroutine stack. */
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
    /* Exec preserves a blocked SIGSYS mask (e.g. Rust); clear the runtime-owned
     * signal once per image so the first trapped syscall does not kill. */
    uint64_t unblock = 1ULL << (FP_SIGSYS - 1);
    fp_sc4(FP_NR_rt_sigprocmask, 1 /* SIG_UNBLOCK */, (long)&unblock, 0, 8);
}
