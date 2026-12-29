/* Unit-test stubs for fastproot's freestanding modules.
 *
 * The modules under test (svc_patch.c, path.c) issue raw syscalls through
 * g_fp_gate and use g_cfg / g_state / scratch slots. This file provides a
 * fake gate backed by an in-memory filesystem plus real anonymous mappings
 * for mmap (placement matters for branch range), so tests run natively
 * with no rootfs and no privileges.
 */
#include "fp_runtime.h"
#include "stubs.h"

#include <stdarg.h>
#include <sys/mman.h>
/* ---- globals normally owned by trap.c / loader.c ---- */
FpConfig g_test_cfg;
FpConfig *g_cfg = &g_test_cfg;
FpProcState g_state;
uint64_t g_gate_addr = FP_GATE_ADDR;
uint64_t g_page_size = 4096;
/* Empty range: path_copy_user's pool fast path never triggers in unit
 * tests, matching the pre-existing copy_from_guest behavior. */
uintptr_t g_scratch_lo = 0, g_scratch_hi = 0;
void fp_svc_entry(void) { }
int fp_in_vfork_child(void) { return 0; }
int fp_vdir_guest(int fd, char *out, size_t out_sz)
{
    (void)fd; (void)out; (void)out_sz;
    return 0;
}
static int copy_from_guest_n;
static uintptr_t copy_from_guest_fail_lo, copy_from_guest_fail_hi;

int stub_copy_from_guest_calls(void) { return copy_from_guest_n; }

void stub_copy_from_guest_fail_range(uintptr_t lo, uintptr_t hi)
{
    copy_from_guest_fail_lo = lo;
    copy_from_guest_fail_hi = hi;
}

long copy_from_guest(void *dst, const void *src, size_t len)
{
    copy_from_guest_n++;
    if (!dst || !src) return -FP_EFAULT;
    if (copy_from_guest_fail_hi &&
        (uintptr_t)src >= copy_from_guest_fail_lo &&
        (uintptr_t)src < copy_from_guest_fail_hi)
        return -FP_EFAULT;
    /* Bytewise to the NUL: path_copy_user requests page-bounded chunks
     * that may extend past a short string literal; a bulk memcpy would
     * read the ASan redzone past the literal.  Zero-fill the tail so
     * the destination is fully defined over len, like a successful
     * full copy (production copy_from_guest copies all len bytes). */
    unsigned char *d = dst;
    const unsigned char *p = src;
    size_t i = 0;
    while (i < len) {
        d[i] = p[i];
        if (p[i] == '\0') { i++; break; }
        i++;
    }
    for (; i < len; i++) d[i] = 0;
    return 0;
}
long copy_to_guest(void *dst, const void *src, size_t len)
{
    if (!dst || !src) return -FP_EFAULT;
    fp_memcpy(dst, src, len);
    return 0;
}

/* ---- minimal fp_snprintf: %s %d/%i %u %ld/%li %lu %% ---- */
static void sn_put(char *buf, size_t size, size_t *pos, int *total, char c)
{
    if (*pos + 1 < size)
        buf[*pos] = c;
    (*pos)++;
    (*total)++;
}

static void sn_ulong(char *buf, size_t size, size_t *pos, int *total,
                     unsigned long v)
{
    char tmp[32];
    int n = 0;
    if (v == 0) {
        sn_put(buf, size, pos, total, '0');
        return;
    }
    while (v > 0 && n < (int)sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (n-- > 0)
        sn_put(buf, size, pos, total, tmp[n]);
}

int fp_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    size_t pos = 0;
    int total = 0;
    va_start(ap, fmt);
    for (; *fmt; fmt++) {
        if (*fmt != '%') {
            sn_put(buf, size, &pos, &total, *fmt);
            continue;
        }
        fmt++;
        int is_long = 0;
        if (*fmt == 'l') {
            is_long = 1;
            fmt++;
        }
        if (*fmt == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s)
                s = "";
            while (*s)
                sn_put(buf, size, &pos, &total, *s++);
        } else if (*fmt == 'd' || *fmt == 'i') {
            long v = is_long ? va_arg(ap, long) : (long)va_arg(ap, int);
            if (v < 0) {
                sn_put(buf, size, &pos, &total, '-');
                v = -v;
            }
            sn_ulong(buf, size, &pos, &total, (unsigned long)v);
        } else if (*fmt == 'u') {
            unsigned long v = is_long ? va_arg(ap, unsigned long)
                                      : (unsigned long)va_arg(ap, unsigned int);
            sn_ulong(buf, size, &pos, &total, v);
        } else if (*fmt == '%') {
            sn_put(buf, size, &pos, &total, '%');
        } else {
            sn_put(buf, size, &pos, &total, '%');
            if (is_long)
                sn_put(buf, size, &pos, &total, 'l');
            sn_put(buf, size, &pos, &total, *fmt);
        }
    }
    va_end(ap);
    if (size > 0)
        buf[pos < size ? pos : size - 1] = '\0';
    return total;
}

/* ---- scratch pool ---- */
static FpScratch scratch_pool[2];
static int scratch_used[2];
FpScratch *fp_scratch_acquire(void)
{
    for (int i = 0; i < 2; i++) {
        if (!scratch_used[i]) {
            scratch_used[i] = 1;
            return &scratch_pool[i];
        }
    }
    return 0;
}
void fp_scratch_release(FpScratch *s)
{
    for (int i = 0; i < 2; i++) {
        if (&scratch_pool[i] == s)
            scratch_used[i] = 0;
    }
}
FpScratch *fp_scratch_acquire_save(FpScratch **prev_out)
{
    if (prev_out) *prev_out = 0;
    return fp_scratch_acquire();
}
void fp_scratch_release_restore(FpScratch *s, FpScratch *prev)
{
    (void)prev;
    fp_scratch_release(s);
}

/* ---- in-memory filesystem ----
 * Host-keyed nodes. Missing paths -> -ENOENT, mid-path files -> -ENOTDIR. */
struct FNode {
    const char *p;
    char k; /* 'd' dir, 'f' file, 'l' symlink */
    const char *t;
};
static const struct FNode fnodes[] = {
    {"/", 'd', 0},
    {"/r", 'd', 0},
    {"/r/a", 'd', 0},
    {"/r/a/b", 'd', 0},
    {"/r/b", 'd', 0},
    {"/r/sub", 'd', 0},
    {"/r/d", 'd', 0},
    {"/r/proc", 'd', 0},
    {"/r/proc/self", 'd', 0},
    {"/r/proc/self/fd", 'd', 0},
    {"/r/bin", 'd', 0},
    {"/r/t", 'f', 0},
    {"/r/f", 'f', 0},
    {"/r/bin/prog", 'f', 0},
    {"/r/.fp.l2s.9", 'f', 0},
    {"/r/l", 'l', "t"},
    {"/r/abs", 'l', "/b"},
    {"/r/loop", 'l', "loop"},
    {"/r/sh", 'l', "/.fp.l2s.9"},
    {"/r/proclink", 'l', "/proc/self/fd/0"},
};
static const struct FNode *find_node(const char *p)
{
    for (size_t i = 0; i < sizeof(fnodes) / sizeof(fnodes[0]); i++) {
        if (fp_strcmp(fnodes[i].p, p) == 0)
            return &fnodes[i];
    }
    return 0;
}

/* ---- fake fds ---- */
#define FDS_MAX 80
struct FFd {
    int used;
    int num;
    int kind; /* 0 = path dir, 1 = memfile, 2 = /proc/self/stat, 3 = /proc/self/mem */
    int memidx;
    char path[FP_PATH_MAX];
    size_t off;
};
static struct FFd ffds[FDS_MAX];
static int next_high = 9000;

static struct FFd *fd_by_num(int num)
{
    for (int i = 0; i < FDS_MAX; i++) {
        if (ffds[i].used && ffds[i].num == num)
            return &ffds[i];
    }
    return 0;
}
static struct FFd *fd_alloc_num(int num)
{
    for (int i = 0; i < FDS_MAX; i++) {
        if (!ffds[i].used) {
            ffds[i].used = 1;
            ffds[i].num = num;
            ffds[i].kind = 0;
            ffds[i].memidx = -1;
            ffds[i].off = 0;
            ffds[i].path[0] = '\0';
            return &ffds[i];
        }
    }
    return 0;
}

void stub_fd_alias(int num, const char *path)
{
    struct FFd *f = fd_alloc_num(0);
    if (!f)
        return;
    f->num = num;
    f->kind = 0;
    fp_strcpy(f->path, path);
}

/* ---- in-memory file store (svc cache + tmp) ---- */
#define MEMF_MAX 4
#define MEMF_CAP 66000
struct MemF {
    int used;
    char path[256];
    unsigned char buf[MEMF_CAP];
    size_t len;
};
static struct MemF memfs[MEMF_MAX];
static struct MemF *mem_find(const char *path)
{
    for (int i = 0; i < MEMF_MAX; i++) {
        if (memfs[i].used && fp_strcmp(memfs[i].path, path) == 0)
            return &memfs[i];
    }
    return 0;
}


/* ---- mprotect log ---- */
#define MPROT_MAX 2048
static struct {
    uintptr_t addr;
    size_t len;
    long prot;
} mprot_log[MPROT_MAX];
static int mprot_n;
static int mprot_fail_armed;
static long mprot_fail_prot;
static int munmap_n;

/* ---- fd-2 write recorder ---- */
static char last_w2[1024];
static long last_w2_len;
static int w2_calls;

/* ---- unexpected syscall counter ---- */
static long unexpected_n;
static int stat_opens;
static int mem_opens;
static int mem_open_fail;
static int pwrite_calls;
static int pwrite_ok;
static int pwrite_fail_after = -1;
static int pwrite_eintr_left;
static int pwrite_short_once = -1; /* >=0: next kind-3 pwrite returns this count */

/* ---- fixed /proc/self/stat: single-threaded (num_threads = 1) ----
 * Field 20 after ")" must read 1; the module parses it by counting tokens. */
static const char proc_stat_str[] =
    "1234 (unit) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 1 0 0\n";

static long fake_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    (void)a4; (void)a5;
    switch (nr) {
    case FP_NR_getpid:
        return 1234;
    case FP_NR_gettid:
        return 7777;
    case FP_NR_getcwd: {
        const char *cwd = "/";
        size_t n = fp_strlen(cwd) + 1;
        if ((size_t)a1 < n)
            return -FP_ERANGE;
        fp_memcpy((void *)a0, cwd, n);
        return 1;
    }
    case FP_NR_newfstatat: {
        char full[FP_PATH_MAX];
        if (a0 == FP_AT_FDCWD) {
            const char *p = (const char *)a1;
            if (fp_strlen(p) >= sizeof(full))
                return -FP_ENAMETOOLONG;
            fp_strcpy(full, p);
        } else {
            struct FFd *f = fd_by_num((int)a0);
            if (!f)
                return -FP_EBADF;
            const char *p = (const char *)a1;
            size_t bl = fp_strlen(f->path);
            size_t pl = fp_strlen(p);
            if (bl + 1 + pl >= sizeof(full))
                return -FP_ENAMETOOLONG;
            fp_memcpy(full, f->path, bl);
            full[bl] = '/';
            fp_strcpy(full + bl + 1, p);
        }
        const struct FNode *nd = find_node(full);
        if (!nd)
            return -FP_ENOENT;
        struct fp_stat *st = (struct fp_stat *)a2;
        fp_memset(st, 0, sizeof(*st));
        if (nd->k == 'd') {
            st->st_mode = (unsigned int)(FP_S_IFDIR | 0755);
            st->st_nlink = 2;
        } else if (nd->k == 'f') {
            st->st_mode = (unsigned int)(FP_S_IFREG | 0644);
            st->st_nlink = 1;
        } else {
            st->st_mode = (unsigned int)(FP_S_IFLNK | 0777);
            st->st_nlink = 1;
        }
        return 0;
    }
    case FP_NR_fstat: {
        struct FFd *f = fd_by_num((int)a0);
        if (!f)
            return -FP_EBADF;
        if (!f) return -FP_EBADF;
        const struct FNode *nd = find_node(f->path);
        if (!nd)
            return -FP_ENOENT;
        if (!nd) return -FP_ENOENT;
        struct fp_stat *st = (struct fp_stat *)a1;
        fp_memset(st, 0, sizeof(*st));
        if (nd->k == 'd') {
            st->st_mode = (unsigned int)(FP_S_IFDIR | 0755);
            st->st_nlink = 2;
        } else if (nd->k == 'f') {
            st->st_mode = (unsigned int)(FP_S_IFREG | 0644);
            st->st_nlink = 1;
        } else {
            st->st_mode = (unsigned int)(FP_S_IFLNK | 0777);
            st->st_nlink = 1;
        }
        return 0;
    }
    case FP_NR_readlinkat: {
        const char *p = (const char *)a1;
        char *out = (char *)a2;
        size_t cap = (size_t)a3;
        /* "/proc/self/fd/" is 14 chars including the slash. The stub
         * NUL-terminates like a fresh mapping so stale scratch tails
         * cannot corrupt the next lookup. */
        if (fp_strncmp(p, "/proc/self/fd/", 14) == 0) {
            long num = 0;
            const char *q = p + 14;
            if (*q < '0' || *q > '9')
                return -FP_ENOENT;
            while (*q >= '0' && *q <= '9') {
                num = num * 10 + (*q - '0');
                q++;
            }
            if (*q)
                return -FP_ENOENT;
            struct FFd *f = fd_by_num((int)num);
            if (!f)
                return -FP_ENOENT;
            size_t n = fp_strlen(f->path);
            if (n > cap)
                n = cap;
            /* readlinkat does not NUL-terminate; the production walker must. */
            fp_memcpy(out, f->path, n);
            return (long)n;
        }
        if (fp_strcmp(p, "/proc/self/cwd") == 0) {
            if (cap < 1)
                return -FP_EINVAL;
            out[0] = '/';
            return 1;
        }
        const struct FNode *nd = find_node(p);
        if (!nd)
            return -FP_ENOENT;
        if (nd->k != 'l')
            return -FP_EINVAL;
        size_t n = fp_strlen(nd->t);
        if (n > cap)
            n = cap;
        fp_memcpy(out, nd->t, n);
        return (long)n;
    }
    case FP_NR_openat: {
        char full[FP_PATH_MAX];
        const char *p = (const char *)a1;
        long flags = a2;
        if (a0 != FP_AT_FDCWD) {
            struct FFd *base = fd_by_num((int)a0);
            if (!base)
                return -FP_EBADF;
            if (!base) return -FP_EBADF;
            size_t bl = fp_strlen(base->path);
            size_t pl = fp_strlen(p);
            if (bl == 1 && base->path[0] == '/') {
                if (1 + pl >= sizeof(full))
                    return -FP_ENAMETOOLONG;
                if (1 + pl >= sizeof(full)) return -FP_ENAMETOOLONG;
                full[0] = '/';
                fp_strcpy(full + 1, p);
            } else {
                if (bl + 1 + pl >= sizeof(full))
                    return -FP_ENAMETOOLONG;
                if (bl + 1 + pl >= sizeof(full)) return -FP_ENAMETOOLONG;
                fp_memcpy(full, base->path, bl);
                full[bl] = '/';
                fp_strcpy(full + bl + 1, p);
            }
            p = full;
        }
        if (fp_strcmp(p, "/proc/self/mem") == 0) {
            mem_opens++;
            if (mem_open_fail)
                return -FP_EACCES;
            struct FFd *f = fd_alloc_num(0);
            if (!f)
                return -FP_EMFILE;
            f->num = 200 + (int)(f - ffds);
            f->kind = 3;
            return f->num;
        }
        if (fp_strstr(p, ".tmp.") != NULL) {
            if (mem_find(p))
                return -FP_EEXIST;
            for (int i = 0; i < MEMF_MAX; i++) {
                if (!memfs[i].used) {
                    struct FFd *f = fd_alloc_num(0);
                    if (!f)
                        return -FP_EMFILE;
                    memfs[i].used = 1;
                    memfs[i].len = 0;
                    fp_strcpy(memfs[i].path, p);
                    f->num = 200 + (int)(f - ffds);
                    f->kind = 1;
                    f->memidx = i;
                    f->off = 0;
                    return f->num;
                }
            }
            return -FP_ENOSPC;
        }
        if (fp_strstr(p, ".fp-svc-") != NULL) {
            struct MemF *m = mem_find(p);
            if (!m)
                return -FP_ENOENT;
            struct FFd *f = fd_alloc_num(0);
            if (!f)
                return -FP_EMFILE;
            f->num = 200 + (int)(f - ffds);
            f->kind = 1;
            f->memidx = (int)(m - memfs);
            f->off = 0;
            return f->num;
        }
        if (fp_strcmp(p, "/proc/self/stat") == 0) {
            stat_opens++;
            struct FFd *f = fd_alloc_num(0);
            if (!f)
                return -FP_EMFILE;
            f->num = 200 + (int)(f - ffds);
            f->kind = 2;
            f->off = 0;
            return f->num;
        }
        const struct FNode *nd = find_node(p);
        if (!nd)
            return -FP_ENOENT;
        if ((flags & FP_O_DIRECTORY) && nd->k != 'd')
            return -FP_ENOTDIR;
        struct FFd *f = fd_alloc_num(0);
        if (!f)
            return -FP_EMFILE;
        f->num = 100 + (int)(f - ffds);
        f->kind = 0;
        fp_strcpy(f->path, p);
        return f->num;
    }
    case FP_NR_read: {
        struct FFd *f = fd_by_num((int)a0);
        char *out = (char *)a1;
        size_t cap = (size_t)a2;
        if (!f)
            return -FP_EBADF;
        if (f->kind == 2) {
            size_t total = fp_strlen(proc_stat_str);
            if (f->off >= total)
                return 0;
            size_t n = total - f->off;
            if (n > cap)
                n = cap;
            fp_memcpy(out, proc_stat_str + f->off, n);
            f->off += n;
            return (long)n;
        }
        if (f->kind != 1)
            return -FP_EBADF;
        struct MemF *m = &memfs[f->memidx];
        if (f->off >= m->len)
            return 0;
        size_t n = m->len - f->off;
        if (n > cap)
            n = cap;
        fp_memcpy(out, m->buf + f->off, n);
        f->off += n;
        return (long)n;
    }
    case FP_NR_write: {
        if (a0 == 2) {
            size_t n = (size_t)a2;
            if (n > sizeof(last_w2) - 1)
                n = sizeof(last_w2) - 1;
            fp_memcpy(last_w2, (const void *)a1, n);
            last_w2[n] = '\0';
            last_w2_len = (long)a2;
            w2_calls++;
            return a2;
        }
        struct FFd *f = fd_by_num((int)a0);
        if (!f || f->kind != 1)
            return -FP_EBADF;
        struct MemF *m = &memfs[f->memidx];
        size_t n = (size_t)a2;
        if (m->len + n > sizeof(m->buf))
            return -FP_ENOSPC;
        fp_memcpy(m->buf + m->len, (const void *)a1, n);
        m->len += n;
        return a2;
    }
    case FP_NR_pwrite64: {
        struct FFd *f = fd_by_num((int)a0);
        if (!f || f->kind != 3)
            return -FP_EBADF;
        pwrite_calls++;
        if (pwrite_eintr_left > 0) {
            pwrite_eintr_left--;
            return -FP_EINTR;
        }
        if (pwrite_fail_after >= 0 && pwrite_ok >= pwrite_fail_after)
            return -FP_EIO;
        if (pwrite_short_once >= 0) {
            int n = pwrite_short_once;
            pwrite_short_once = -1;
            if ((size_t)n)
                fp_memcpy((void *)(uintptr_t)a3, (const void *)a1, (size_t)n);
            pwrite_ok++;
            return n;
        }
        if ((size_t)a2)
            fp_memcpy((void *)(uintptr_t)a3, (const void *)a1, (size_t)a2);
        pwrite_ok++;
        return a2;
    }
    case FP_NR_close: {
        struct FFd *f = fd_by_num((int)a0);
        if (f)
            f->used = 0;
        return 0;
    }
    case FP_NR_fcntl: {
        struct FFd *f = fd_by_num((int)a0);
        if (!f)
            return -FP_EBADF;
        struct FFd *n = fd_alloc_num(0);
        if (!n)
            return -FP_EMFILE;
        n->num = next_high++;
        n->kind = f->kind;
        n->memidx = f->memidx;
        fp_strcpy(n->path, f->path);
        return n->num;
    }
    /* Relay placement must land near the site (±128 MiB branch range), so
     * mmap really maps: exact hints via MAP_FIXED_NOREPLACE, anything else
     * via the libc allocator. mprotect stays fake (logged only): the tests
     * assert the coalesced ranges, and real PROT_EXEC is unnecessary. */
    case FP_NR_mmap: {
        size_t len = ((size_t)a1 + 4095) & ~(size_t)4095;
        void *p;
        if (len == 0)
            return -FP_ENOMEM;
        if (a0 != 0) {
            if (a0 & 4095)
                return -FP_EINVAL;
            p = mmap((void *)a0, len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                     -1, 0);
        } else {
            p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        }
        return p == MAP_FAILED ? -FP_ENOMEM : (long)p;
    }
    case FP_NR_munmap:
        munmap((void *)a0, (size_t)a1);
        munmap_n++;
        return 0;
    case FP_NR_mprotect: {
        if (mprot_n < MPROT_MAX) {
            mprot_log[mprot_n].addr = (uintptr_t)a0;
            mprot_log[mprot_n].len = (size_t)a1;
            mprot_log[mprot_n].prot = a2;
            mprot_n++;
        }
        if (mprot_fail_armed && a2 == mprot_fail_prot)
            return -FP_EACCES;
        return 0;
    }
    case FP_NR_renameat: {
        const char *oldp = (const char *)a1;
        const char *newp = (const char *)a3;
        struct MemF *m = mem_find(oldp);
        if (!m)
            return -FP_ENOENT;
        struct MemF *d = mem_find(newp);
        if (d)
            d->used = 0;
        fp_strcpy(m->path, newp);
        return 0;
    }
    case FP_NR_unlinkat: {
        struct MemF *m = mem_find((const char *)a1);
        if (!m)
            return -FP_ENOENT;
        m->used = 0;
        return 0;
    }
    case FP_NR_mkdirat:
        /* Directory existence is not modeled; the svc stats subdir
         * creation is best-effort in production code. */
        return 0;
    default:
        unexpected_n++;
        return -FP_ENOSYS;
    }
}

fp_gate_t g_fp_gate = fake_gate;

void stubs_reset_cfg(void)
{
    fp_memset(&g_test_cfg, 0, sizeof(g_test_cfg));
    g_test_cfg.magic = FP_MAGIC;
    g_test_cfg.version = FP_VERSION;
    g_test_cfg.rlim_nofile = 65536;
    g_test_cfg.page_size = 4096;
    g_test_cfg.gate_addr = FP_GATE_ADDR;
    g_test_cfg.svc_patch = 1;
    fp_strcpy(g_test_cfg.rootfs, "/r");
    g_test_cfg.rootfs_len = 2;
    fp_strcpy(g_test_cfg.tmp_dir, "/tmp");
    g_cfg = &g_test_cfg;
    fp_memset(&g_state, 0, sizeof(g_state));
    fp_strcpy(g_state.guest_cwd[0], "/");
    g_state.guest_cwd_cur = 0;
    g_gate_addr = FP_GATE_ADDR;
    g_page_size = 4096;
    for (int i = 0; i < FDS_MAX; i++)
        ffds[i].used = 0;
    next_high = 9000;
    stub_cache_clear();
    stub_write_reset();
    stub_mprot_reset();
    mprot_fail_armed = 0;
    mprot_fail_prot = 0;
    munmap_n = 0;
    unexpected_n = 0;
    scratch_used[0] = scratch_used[1] = 0;
    copy_from_guest_n = 0;
    copy_from_guest_fail_lo = copy_from_guest_fail_hi = 0;
    stat_opens = 0;
    stub_mem_reset();
}

void stub_write_reset(void)
{
    last_w2[0] = '\0';
    last_w2_len = 0;
    w2_calls = 0;
}
int stub_write_calls_fd(int fd)
{
    return fd == 2 ? w2_calls : 0;
}
const char *stub_last_write(int fd, long *len_out)
{
    if (fd != 2)
        return 0;
    if (len_out)
        *len_out = last_w2_len;
    return last_w2;
}

void stub_mprot_reset(void)
{
    mprot_n = 0;
}
void stub_mprot_fail_prot(long prot)
{
    mprot_fail_armed = 1;
    mprot_fail_prot = prot;
}
void stub_mprot_clear_fail(void)
{
    mprot_fail_armed = 0;
    mprot_fail_prot = 0;
}
void stub_munmap_reset(void)
{
    munmap_n = 0;
}
int stub_munmap_count(void)
{
    return munmap_n;
}
int stub_mprot_count(void)
{
    return mprot_n;
}
void stub_mprot_get(int i, uintptr_t *addr, size_t *len, long *prot)
{
    if (i < 0 || i >= mprot_n) {
        if (addr)
            *addr = 0;
        if (len)
            *len = 0;
        if (prot)
            *prot = 0;
        return;
    }
    if (addr)
        *addr = mprot_log[i].addr;
    if (len)
        *len = mprot_log[i].len;
    if (prot)
        *prot = mprot_log[i].prot;
}

void stub_cache_inject(const char *path, const void *data, size_t len)
{
    stub_cache_clear();
    for (int i = 0; i < MEMF_MAX; i++) {
        if (!memfs[i].used) {
            memfs[i].used = 1;
            fp_strcpy(memfs[i].path, path);
            if (len > sizeof(memfs[i].buf))
                len = sizeof(memfs[i].buf);
            fp_memcpy(memfs[i].buf, data, len);
            memfs[i].len = len;
            return;
        }
    }
}
int stub_cache_exists(const char *path)
{
    return mem_find(path) != 0;
}
size_t stub_cache_len(const char *path)
{
    struct MemF *m = mem_find(path);
    return m ? m->len : 0;
}
void stub_cache_clear(void)
{
    for (int i = 0; i < MEMF_MAX; i++)
        memfs[i].used = 0;
}

long stub_unexpected(void)
{
    return unexpected_n;
}

void stub_stat_reset(void) { stat_opens = 0; }
int stub_stat_opens(void) { return stat_opens; }

void stub_mem_reset(void)
{
    mem_opens = 0;
    mem_open_fail = 0;
    pwrite_calls = 0;
    pwrite_ok = 0;
    pwrite_fail_after = -1;
    pwrite_eintr_left = 0;
    pwrite_short_once = -1;
}
int stub_mem_opens(void) { return mem_opens; }
void stub_mem_open_fail(int fail) { mem_open_fail = fail; }
void stub_pwrite_fail_after(int n) { pwrite_fail_after = n; }
void stub_pwrite_eintr(int count) { pwrite_eintr_left = count; }
void stub_pwrite_short_once(int n) { pwrite_short_once = n; }
int stub_pwrite_calls(void) { return pwrite_calls; }
int stub_pwrite_ok(void) { return pwrite_ok; }

void fp_overlay_set_write(int on) { (void)on; }
int fp_overlay_mode(void) { return 0; }
int fp_overlay_hidden(const char *dir_guest, const char *name) { (void)dir_guest; (void)name; return 0; }
int fp_overlay_gone(const char *guest) { (void)guest; return 0; }
int fp_overlay_is_opaque(const char *guest) { (void)guest; return 0; }
int fp_overlay_whiteout(const char *guest) { (void)guest; return 0; }
int fp_overlay_map_guest(const char *guest, char *host_out, FpScratch *s) { (void)guest; (void)host_out; (void)s; return 0; }
void fp_overlay_tmp_detached_clear(void) {}
FpScratch *fp_overlay_bound_scratch(void) { return NULL; }
void fp_overlay_bind_scratch(FpScratch *s) { (void)s; }
