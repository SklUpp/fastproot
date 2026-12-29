/* Standalone W6-B2 probe for src/overlay.c (host C, no loader):
 *  - copy-up provenance markers live under upper/.fp-cu (.cu), reads
 *    dual-read the legacy upper/.fp-wh/.cu location;
 *  - .fp-cu is hidden from merged-view directory visibility checks;
 *  - ov_tmp_fd_get dups the detached temp fd to >= FP_FD_CACHE_MIN via
 *    F_DUPFD_CLOEXEC (or below RLIMIT_NOFILE when it is smaller); mode-12
 *    temp mappings leave host_out empty and expose the fd through
 *    fp_overlay_tmp_fd();
 *  - two mode-12 copies on one cached temp rewind the offset after
 *    ftruncate and stay byte-identical without FICLONE/copy_file_range;
 *  - fp_overlay_link_fd materializes an unlinked/detached fd into upper with
 *    strict no-replace publish and preserves mode/scratch fields.
 * Build/run:
 *   cc -std=gnu11 -O1 -g -Wall -Wextra -Iinclude tests/manual/w6_overlay_probe.c \
 *      -o /tmp/w6_overlay_probe && /tmp/w6_overlay_probe
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fp_runtime.h"

/* Overlay accessors; weak so the same probe also builds against pre-fix
 * overlay.c versions to show the RED state. */
extern int fp_overlay_tmp_fd(void) __attribute__((weak));
/* Wave-2 linkat AT_EMPTY_PATH materialization helper. */
extern int fp_overlay_link_fd(int fd, const char *dst, FpScratch *s)
    __attribute__((weak));

#include "../../src/overlay.c"

static FpConfig test_cfg;
FpConfig *g_cfg = &test_cfg;
FpProcState g_state;
fp_gate_t g_fp_gate;

int fp_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n < 0 ? 0 : n;
}

static FpScratch scratch_store;
static int scratch_used;
FpScratch *fp_scratch_acquire_save(FpScratch **prev_out)
{
    if (prev_out) *prev_out = NULL;
    if (scratch_used) return NULL;
    scratch_used = 1;
    return &scratch_store;
}
void fp_scratch_release_restore(FpScratch *s, FpScratch *prev)
{
    (void)prev;
    if (s == &scratch_store) scratch_used = 0;
}

#define NODES_MAX 128
#define NODE_PATH_MAX 256
#define NODE_DATA_MAX 4096
struct Node {
    int used;
    int linked;
    char path[NODE_PATH_MAX];
    unsigned int mode;
    unsigned long ino;
    unsigned char data[NODE_DATA_MAX];
    size_t len;
};
static struct Node nodes[NODES_MAX];

#define FDS_MAX 64
struct OpenFd {
    int used;
    int fd;
    int node;
    size_t off;
    int dents_done;
    char link[NODE_PATH_MAX + 16];
};
static struct OpenFd ofds[FDS_MAX];
static int next_low_fd = 3;

static int fs_find(const char *path)
{
    if (!path || strlen(path) >= NODE_PATH_MAX) return -1;
    for (int i = 0; i < NODES_MAX; i++)
        if (nodes[i].used && nodes[i].linked &&
            strcmp(nodes[i].path, path) == 0)
            return i;
    return -1;
}
static int fs_add(const char *path, unsigned int mode)
{
    if (!path || strlen(path) >= NODE_PATH_MAX)
        return -FP_ENAMETOOLONG;
    if (fs_find(path) >= 0) return -FP_EEXIST;
    for (int i = 0; i < NODES_MAX; i++) {
        if (!nodes[i].used) {
            memset(&nodes[i], 0, sizeof(nodes[i]));
            nodes[i].used = 1;
            nodes[i].linked = 1;
            snprintf(nodes[i].path, sizeof(nodes[i].path), "%s", path);
            nodes[i].mode = mode;
            nodes[i].ino = (unsigned long)(i + 100);
            return i;
        }
    }
    return -FP_ENOSPC;
}
static struct OpenFd *ofd_find(int fd)
{
    for (int i = 0; i < FDS_MAX; i++)
        if (ofds[i].used && ofds[i].fd == fd) return &ofds[i];
    return NULL;
}
static int ofd_alloc(int node, const char *link) {
    for (int i = 0; i < FDS_MAX; i++) {
        if (ofds[i].used) continue;
        memset(&ofds[i], 0, sizeof(ofds[i]));
        ofds[i].used = 1;
        ofds[i].node = node;
        ofds[i].fd = next_low_fd++;
        snprintf(ofds[i].link, sizeof(ofds[i].link), "%s", link);
        return ofds[i].fd;
    }
    return -FP_EMFILE;
}

#define GATE_PID 1234
static long probe_gate(long a0, long a1, long a2, long a3, long a4,
                       long a5, long nr)
{
    (void)a4; (void)a5;
    switch (nr) {
    case FP_NR_getpid: return GATE_PID;
    case FP_NR_gettid: return 7777;
    case FP_NR_tgkill: return 0;
    case FP_NR_newfstatat: {
        int idx = fs_find((const char *)a1);
        if (idx < 0) return -FP_ENOENT;
        struct fp_stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = 7;
        st.st_ino = nodes[idx].ino;
        st.st_mode = nodes[idx].mode;
        st.st_nlink = 1;
        st.st_size = (long)nodes[idx].len;
        memcpy((void *)a2, &st, sizeof(st));
        return 0;
    }
    case FP_NR_mkdirat: {
        const char *p = (const char *)a1;
        int r = fs_add(p, FP_S_IFDIR | ((unsigned int)a2 & 07777));
        return r < 0 ? r : 0;
    }
    case FP_NR_openat: {
        const char *p = (const char *)a1;
        long flags = a2;
        int idx = fs_find(p);
        if (idx >= 0) {
            if ((flags & FP_O_CREAT) && (flags & FP_O_EXCL))
                return -FP_EEXIST;
            if ((flags & FP_O_DIRECTORY) &&
                (nodes[idx].mode & 0170000U) != 0040000U)
                return -FP_ENOTDIR;
            if (flags & FP_O_TRUNC) nodes[idx].len = 0;
            return ofd_alloc(idx, p);
        }
        if (!(flags & FP_O_CREAT)) return -FP_ENOENT;
        int nidx = fs_add(p, FP_S_IFREG | ((unsigned int)a3 & 07777));
        if (nidx < 0) return nidx;
        return ofd_alloc(nidx, p);
    }
    case FP_NR_fcntl: {
        if (a1 == FP_F_GETFL) return 0;
        if (a1 == FP_F_DUPFD || a1 == FP_F_DUPFD_CLOEXEC) {
            struct OpenFd *f = ofd_find((int)a0);
            if (!f) return -FP_EBADF;
            long base = a2;
            unsigned long lim = test_cfg.rlim_nofile;
            if (base < 0) return -FP_EINVAL;
            if (lim && (unsigned long)base >= lim) return -FP_EINVAL;
            for (long fd = base; !lim || (unsigned long)fd < lim; fd++) {
                int taken = 0;
                for (int j = 0; j < FDS_MAX; j++)
                    if (ofds[j].used && ofds[j].fd == fd) taken = 1;
                if (taken) continue;
                for (int i = 0; i < FDS_MAX; i++) {
                    if (ofds[i].used) continue;
                    ofds[i] = *f;
                    ofds[i].fd = (int)fd;
                    return (int)fd;
                }
                return -FP_EMFILE;
            }
            return -FP_EMFILE;
        }
        return -FP_EINVAL;
    }
    case FP_NR_readlinkat: {
        const char *p = (const char *)a1;
        const char *pfx = "/proc/self/fd/";
        size_t pl = strlen(pfx);
        if (strncmp(p, pfx, pl) != 0) return -FP_ENOENT;
        int fd = 0;
        const char *q = p + pl;
        if (*q < '0' || *q > '9') return -FP_ENOENT;
        while (*q >= '0' && *q <= '9') fd = fd * 10 + (*q++ - '0');
        if (*q) return -FP_ENOENT;
        struct OpenFd *f = ofd_find(fd);
        if (!f) return -FP_ENOENT;
        size_t n = strlen(f->link);
        if (n > (size_t)a3) n = (size_t)a3;
        memcpy((void *)a2, f->link, n);
        return (long)n;
    }
    case FP_NR_unlinkat: {
        int idx = fs_find((const char *)a1);
        if (idx < 0) return -FP_ENOENT;
        nodes[idx].linked = 0;
        return 0;
    }
    case FP_NR_fstat: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        struct fp_stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = 7;
        st.st_ino = nodes[f->node].ino;
        st.st_mode = nodes[f->node].mode;
        st.st_nlink = 1;
        st.st_size = (long)nodes[f->node].len;
        memcpy((void *)a1, &st, sizeof(st));
        return 0;
    }
    case FP_NR_pread64: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        struct Node *nd = &nodes[f->node];
        long off = (long)a3;
        if (off < 0) return -FP_EINVAL;
        if ((size_t)off >= nd->len) return 0;
        size_t n = (size_t)a2;
        if (n > nd->len - (size_t)off) n = nd->len - (size_t)off;
        memcpy((void *)a1, nd->data + off, n);
        return (long)n;
    }
    case FP_NR_renameat:
    case FP_NR_renameat2: {
        const char *src = (const char *)a1;
        const char *dst = (const char *)a3;
        int si = fs_find(src);
        if (si < 0) return -FP_ENOENT;
        int di = fs_find(dst);
        if (nr == FP_NR_renameat2) {
            if (a4 != 1) return -FP_EINVAL;
            if (di >= 0) return -FP_EEXIST;
        } else if (di >= 0) {
            nodes[di].linked = 0;
        }
        snprintf(nodes[si].path, sizeof(nodes[si].path), "%s", dst);
        return 0;
    }
    case FP_NR_write: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        size_t n = (size_t)a2;
        struct Node *nd = &nodes[f->node];
        if (f->off + n > NODE_DATA_MAX) return -FP_ENOSPC;
        memcpy(nd->data + f->off, (const void *)a1, n);
        f->off += n;
        if (f->off > nd->len) nd->len = f->off;
        return (long)n;
    }
    case FP_NR_read: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        struct Node *nd = &nodes[f->node];
        size_t n = (size_t)a2;
        if (f->off >= nd->len) return 0;
        if (n > nd->len - f->off) n = nd->len - f->off;
        memcpy((void *)a1, nd->data + f->off, n);
        f->off += n;
        return (long)n;
    }
    case FP_NR_close: {
        struct OpenFd *f = ofd_find((int)a0);
        if (f) f->used = 0;
        return 0;
    }
    case FP_NR_fchmod: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        nodes[f->node].mode = (nodes[f->node].mode & 0170000U) |
                              ((unsigned int)a1 & 07777);
        return 0;
    }
    case FP_NR_fchmodat: {
        int idx = fs_find((const char *)a1);
        if (idx < 0) return -FP_ENOENT;
        nodes[idx].mode = (nodes[idx].mode & 0170000U) |
                          ((unsigned int)a2 & 07777);
        return 0;
    }
    case FP_NR_ftruncate: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        nodes[f->node].len = (size_t)a1;
        return 0;
    }
    case FP_NR_lseek: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        long off = (long)a1;
        if (a2 == 1) off += (long)f->off;
        else if (a2 == 2)
            off += (long)nodes[f->node].len;
        else if (a2 != 0)
            return -FP_EINVAL;
        if (off < 0) return -FP_EINVAL;
        f->off = (size_t)off;
        return off;
    }
    case FP_NR_utimensat: {
        if (a0 >= 0 && a1 == 0) return 0;
        return -FP_ENOENT;
    }
    case FP_NR_ioctl:
    case FP_NR_copy_file_range:
        return -FP_ENOSYS;
    case FP_NR_getdents64: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f) return -FP_EBADF;
        if (f->dents_done) return 0;
        f->dents_done = 1;
        const char *dir = nodes[f->node].path;
        size_t dl = strlen(dir);
        char *out = (char *)a1;
        size_t cap = (size_t)a2, off = 0;
        unsigned long seq = 0;
        const char *self = ".";
        const char *parent = "..";
        for (int pass = 0; pass < 2; pass++) {
            const char *nm = pass == 0 ? self : parent;
            size_t nl = strlen(nm);
            size_t rl = (19 + nl + 1 + 7) & ~(size_t)7;
            if (rl < 20) rl = 20;
            if (off + rl > cap) return (long)off;
            struct fp_linux_dirent64 *de =
                (struct fp_linux_dirent64 *)(out + off);
            de->d_ino = ++seq;
            de->d_off = (long)seq;
            de->d_reclen = (unsigned short)rl;
            de->d_type = 4;
            memcpy(de->d_name, nm, nl + 1);
            off += rl;
        }
        for (int i = 0; i < NODES_MAX; i++) {
            if (!nodes[i].used || !nodes[i].linked) continue;
            const char *p = nodes[i].path;
            if (strncmp(p, dir, dl) != 0 || p[dl] != '/') continue;
            const char *rest = p + dl + 1;
            if (!*rest || strchr(rest, '/')) continue;
            size_t nl = strlen(rest);
            size_t rl = (19 + nl + 1 + 7) & ~(size_t)7;
            if (rl < 20) rl = 20;
            if (off + rl > cap) return (long)off;
            struct fp_linux_dirent64 *de =
                (struct fp_linux_dirent64 *)(out + off);
            de->d_ino = nodes[i].ino;
            de->d_off = (long)(++seq);
            de->d_reclen = (unsigned short)rl;
            de->d_type = (nodes[i].mode & 0170000U) == 0040000U ? 4 : 8;
            memcpy(de->d_name, rest, nl + 1);
            off += rl;
        }
        return (long)off;
    }
    default:
        return -FP_ENOSYS;
    }
}

static int fails;
static int checks;
static void chk(int cond, const char *what)
{
    checks++;
    if (!cond) {
        fails++;
        printf("FAIL: %s\n", what);
    } else {
        printf("PASS: %s\n", what);
    }
}
static int node_has(const char *path)
{
    return fs_find(path) >= 0;
}
static int node_read(const char *path, void *out, size_t cap)
{
    int i = fs_find(path);
    if (i < 0) return -1;
    size_t n = nodes[i].len < cap ? nodes[i].len : cap;
    memcpy(out, nodes[i].data, n);
    return (int)n;
}
static long fd_read_from_zero(int fd, void *buf, size_t cap) {
    long off = fp_sc3(FP_NR_lseek, fd, 0, FP_SEEK_SET);
    if (off < 0) return off;
    return fp_sc3(FP_NR_read, fd, (long)buf, (long)cap);
}
static void node_put(const char *path, const void *data, size_t len)
{
    int i = fs_find(path);
    if (i < 0) return;
    if (len > NODE_DATA_MAX) len = NODE_DATA_MAX;
    memcpy(nodes[i].data, data, len);
    nodes[i].len = len;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&test_cfg, 0, sizeof(test_cfg));
    memset(nodes, 0, sizeof(nodes));
    memset(ofds, 0, sizeof(ofds));
    memset(&scratch_store, 0, sizeof(scratch_store));
    scratch_used = 0;
    test_cfg.magic = FP_MAGIC;
    test_cfg.version = FP_VERSION;
    test_cfg.page_size = 4096;
    test_cfg.rlim_nofile = 32768;
    fp_strcpy(test_cfg.rootfs, "/u");
    fp_strcpy(test_cfg.overlay_lower, "/l");
    g_cfg = &test_cfg;
    g_fp_gate = probe_gate;
    fp_overlay_after_fork();

    fs_add("/u", FP_S_IFDIR | 0755);
    fs_add("/l", FP_S_IFDIR | 0755);

    /* ---- item 1: .cu markers under .fp-cu, hidden from visibility ---- */
    int la = fs_add("/l/a", FP_S_IFREG | 0644);
    int ua = fs_add("/u/a", FP_S_IFREG | 0644);
    node_put("/l/a", "abc", 3);
    struct fp_stat lst;
    memset(&lst, 0, sizeof(lst));
    lst.st_dev = 7;
    lst.st_ino = nodes[la].ino;
    lst.st_mode = nodes[la].mode;
    ov_record_copyup_origin("/l/a", "/u/a", &lst, &scratch_store);
    chk(node_has("/u/.fp-cu/a.cu"), "copy-up provenance writes .fp-cu/a.cu");
    chk(!node_has("/u/.fp-wh/a.cu"),
        "copy-up provenance no longer writes .fp-wh/a.cu");

    struct fp_stat su;
    memset(&su, 0, sizeof(su));
    su.st_dev = 7;
    su.st_ino = nodes[ua].ino;
    su.st_mode = nodes[ua].mode;
    chk(ov_copyup_origin_matches("/a", &su, lst.st_dev, lst.st_ino,
                                 &scratch_store),
        "provenance matches from new .fp-cu marker");

    unsigned char cu[sizeof(struct ov_cu_origin)];
    int cun = node_read("/u/.fp-cu/a.cu", cu, sizeof(cu));
    (void)fs_add("/u/.fp-wh", FP_S_IFDIR | 0700);
    int oldidx = fs_find("/u/.fp-wh/a.cu");
    if (oldidx < 0) oldidx = fs_add("/u/.fp-wh/a.cu", FP_S_IFREG | 0600);
    if (cun > 0) {
        nodes[oldidx].len = (size_t)cun;
        memcpy(nodes[oldidx].data, cu, (size_t)cun);
    }
    int newidx = fs_find("/u/.fp-cu/a.cu");
    if (newidx >= 0) nodes[newidx].linked = 0; /* only legacy remains */
    chk(ov_copyup_origin_matches("/a", &su, lst.st_dev, lst.st_ino,
                                 &scratch_store),
        "provenance falls back to legacy .fp-wh/a.cu");
    struct ov_cu_origin bad;
    memset(&bad, 0, sizeof(bad));
    bad.magic = OV_CU_MAGIC;
    bad.ldev = 7;
    bad.lino = 999; /* valid new marker, stale/mismatching origin */
    bad.udev = 7;
    bad.uino = su.st_ino;
    if (newidx < 0) newidx = fs_add("/u/.fp-cu/a.cu", FP_S_IFREG | 0600);
    nodes[newidx].linked = 1;
    node_put("/u/.fp-cu/a.cu", &bad, sizeof(bad));
    chk(!ov_copyup_origin_matches("/a", &su, lst.st_dev, lst.st_ino,
                                  &scratch_store),
        "new .fp-cu marker takes precedence over legacy fallback");

    /* Hidden-in-listing check: upper dir with only .fp-wh/.fp-cu children
     * and an empty lower dir has no visible children. */
    fs_add("/u/d", FP_S_IFDIR | 0755);
    fs_add("/l/d", FP_S_IFDIR | 0755);
    fs_add("/u/d/.fp-wh", FP_S_IFDIR | 0700);
    fs_add("/u/d/.fp-cu", FP_S_IFDIR | 0700);
    chk(fp_overlay_dir_has_visible_children("/d", &scratch_store) == 0,
        ".fp-cu is hidden alongside .fp-wh in directory visibility");
    fs_add("/u/d/real", FP_S_IFREG | 0644);
    chk(fp_overlay_dir_has_visible_children("/d", &scratch_store) == 1,
        "real upper child stays visible");

    /* ---- item 2: detached tmp fd >= FP_FD_CACHE_MIN, empty host_out ---- */
    int tfd = ov_tmp_fd_get(&scratch_store);
    chk(tfd >= FP_FD_CACHE_MIN,
        "ov_tmp_fd_get dups tmp fd to >= FP_FD_CACHE_MIN");
    chk(ov_tmp_fd_get(&scratch_store) == tfd,
        "ov_tmp_fd_get reuses cached high tmp fd");
    chk(node_has("/u/.fp-cu"),
        "detached tmp dir lives under .fp-cu");

    char host_out[FP_PATH_MAX];
    memset(host_out, 'x', 16);
    host_out[16] = '\0';
    int mr = ov_mode12_temp("/l/a", &lst, 1, host_out, &scratch_store);
    chk(mr == 1 && host_out[0] == '\0',
        "mode-12 detached temp leaves host_out empty (no /proc/self/fd/N)");
    if (&fp_overlay_tmp_fd) {
        chk(fp_overlay_tmp_fd() == tfd,
            "fp_overlay_tmp_fd exposes detached tmp fd");
    } else {
        chk(0, "fp_overlay_tmp_fd accessor present");
    }

    /* Detached mode-12 mapping clears the accessor on a later normal
     * upper-path mapping (copy-up origin matches the open fd identity). */
    int lc = fs_add("/l/c", FP_S_IFREG | 0644);
    int uc = fs_add("/u/c", FP_S_IFREG | 0644);
    node_put("/l/c", "xyz", 3);
    struct fp_stat lcst;
    memset(&lcst, 0, sizeof(lcst));
    lcst.st_dev = 7;
    lcst.st_ino = nodes[lc].ino;
    lcst.st_mode = nodes[lc].mode;
    ov_record_copyup_origin("/l/c", "/u/c", &lcst, &scratch_store);
    fp_overlay_set_fd_identity(1, lcst.st_dev, lcst.st_ino);
    fp_overlay_set_write(12);
    int mapr = fp_overlay_map_guest("/c", host_out, &scratch_store);
    fp_overlay_set_write(0);
    chk(mapr == 1 && strcmp(host_out, "/u/c") == 0,
        "mode-12 genuine origin maps to upper path");
    if (&fp_overlay_tmp_fd)
        chk(fp_overlay_tmp_fd() == -1,
            "normal upper-path mapping clears fp_overlay_tmp_fd");
    (void)uc;

    /* ---- RLIMIT_NOFILE <= FP_FD_CACHE_MIN fallback (rlim=1024) ---- */
    fp_overlay_after_fork();
    test_cfg.rlim_nofile = 1024;
    int lowfd = ov_tmp_fd_get(&scratch_store);
    chk(lowfd >= 0 && lowfd < 1024, "ov_tmp_fd_get falls back below RLIMIT_NOFILE=1024");
    chk(lowfd > 2 && ov_tmp_fd_get(&scratch_store) == lowfd,
        "low tmp fd (< FP_FD_CACHE_MIN) still reused");
    int lowl = fs_add("/l/lowrlim", FP_S_IFREG | 0644);
    node_put("/l/lowrlim", "LOW", 3);
    struct fp_stat lowst;
    memset(&lowst, 0, sizeof(lowst));
    lowst.st_dev = 7;
    lowst.st_ino = nodes[lowl].ino;
    lowst.st_mode = nodes[lowl].mode;
    host_out[0] = '\0';
    int lowm = ov_mode12_temp("/l/lowrlim", &lowst, 1, host_out, &scratch_store);
    chk(lowm == 1 && fp_overlay_tmp_fd() == lowfd,
        "mode-12 detached fd below RLIMIT floor stays exposed");

    /* ---- two mode-12 copies on one cached temp (no FICLONE/CFR) ---- */
    fp_overlay_after_fork();
    test_cfg.rlim_nofile = 32768;
    int t1 = fs_add("/l/two1", FP_S_IFREG | 0644);
    int t2 = fs_add("/l/two2", FP_S_IFREG | 0644);
    node_put("/l/two1", "AAAAAAAAAA", 10);
    node_put("/l/two2", "BBBBB", 5);
    struct fp_stat st1, st2;
    memset(&st1, 0, sizeof(st1));
    memset(&st2, 0, sizeof(st2));
    st1.st_dev = st2.st_dev = 7;
    st1.st_ino = nodes[t1].ino;
    st2.st_ino = nodes[t2].ino;
    st1.st_mode = nodes[t1].mode;
    st2.st_mode = nodes[t2].mode;
    host_out[0] = '\0';
    int m1 = ov_mode12_temp("/l/two1", &st1, 1, host_out, &scratch_store);
    int m2 = ov_mode12_temp("/l/two2", &st2, 1, host_out, &scratch_store);
    int twofd = ov_tmp_fd_get(&scratch_store);
    char twobuf[32];
    memset(twobuf, 0, sizeof(twobuf));
    long twon = fd_read_from_zero(twofd, twobuf, sizeof(twobuf));
    chk(m1 == 1 && m2 == 1 && twon == 5 && memcmp(twobuf, "BBBBB", 5) == 0,
        "two mode-12 copies rewind the temp offset (no FICLONE/CFR)");

    /* ---- linkat AT_EMPTY_PATH detached fd materialization ---- */
    int lk = fs_add("/l/linkme", FP_S_IFREG | 0640);
    node_put("/l/linkme", "LINKED-CONTENT", 14);
    struct fp_stat lkst;
    memset(&lkst, 0, sizeof(lkst));
    lkst.st_dev = 7;
    lkst.st_ino = nodes[lk].ino;
    lkst.st_mode = nodes[lk].mode;
    host_out[0] = '\0';
    int lkm = ov_mode12_temp("/l/linkme", &lkst, 1, host_out, &scratch_store);
    int lktfd = fp_overlay_tmp_fd();
    fp_strcpy(scratch_store.host2, "/u/keep-host2");
    fp_strcpy(scratch_store.guest2, "/keep-guest2");
    if (&fp_overlay_link_fd) {
        int lr1 = fp_overlay_link_fd(lktfd, "/u/linked_out", &scratch_store);
        char lkbuf[32];
        int lkn = node_read("/u/linked_out", lkbuf, sizeof(lkbuf));
        struct fp_stat ost;
        int ostok = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)"/u/linked_out",
                           (long)&ost, FP_AT_SYMLINK_NOFOLLOW) == 0;
        chk(lkm == 1 && lr1 == 0 && lkn == 14 &&
                memcmp(lkbuf, "LINKED-CONTENT", 14) == 0 && ostok &&
                (ost.st_mode & 07777) == 0640,
            "linkat AT_EMPTY_PATH materializes detached content+mode");
        chk(strcmp(scratch_store.host2, "/u/keep-host2") == 0 &&
                strcmp(scratch_store.guest2, "/keep-guest2") == 0,
            "materialize preserves host2/guest2 scratch fields");
        int lr2 = fp_overlay_link_fd(lktfd, "/u/linked_out", &scratch_store);
        chk(lr2 == -FP_EEXIST && node_read("/u/linked_out", lkbuf, sizeof(lkbuf)) == 14 &&
                memcmp(lkbuf, "LINKED-CONTENT", 14) == 0,
            "materialize refuses to replace an existing destination");
    } else {
        chk(0, "fp_overlay_link_fd materializes detached link");
    }

    printf("SUMMARY w6_overlay_probe: checks %d, failed %d\n", checks, fails);
    return fails ? 1 : 0;
}
