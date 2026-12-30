/* Logic-level tests for src/overlay.c (#included for statics; stubs.c not
 * linked). Copy-up and getdents listing are covered by integration. */
#include "unit.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Deterministic sweep-cooldown clock replaces overlay's weak default. */
#define FP_OVERLAY_TEST_CLOCK 1
#include "../../src/overlay.c"

static uint64_t ov_fake_ticks;
uint64_t fp_ov_now_ticks(void) { return ov_fake_ticks; }

/* ---- shared runtime globals ---- */
static FpConfig test_cfg;
FpConfig *g_cfg = &test_cfg;
FpProcState g_state; /* ov_can_trunc reads euid/fsuid */
fp_gate_t g_fp_gate;

/* No shared runtime dir in unit model: epoch snapshot forces ancestor-cache bypass. */
uint32_t fp_dir_epoch_snapshot(int *shared)
{
    if (shared)
        *shared = 0;
    return 1;
}

int fp_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n < 0 ? 0 : n;
}

/* Four scratch slots cover the deepest nested guard chain. */
static FpScratch scratch_pool[4];
static int scratch_used[4];
static uint64_t scratch_bind_key[4];
static uint64_t scratch_bind_seq[4];
static uint64_t scratch_bind_ctr;
static int scratch_pool_idx(const FpScratch *s)
{
    for (int i = 0; i < 4; i++)
        if (&scratch_pool[i] == s)
            return i;
    return -1;
}
void fp_scratch_bind_key(FpScratch *s, uint64_t key)
{
    int i = scratch_pool_idx(s);
    if (i < 0)
        return;
    scratch_bind_key[i] = key;
    scratch_bind_seq[i] = ++scratch_bind_ctr;
}
void fp_scratch_unbind_key(uint64_t key)
{
    for (int i = 0; i < 4; i++)
        if (scratch_bind_key[i] == key)
            scratch_bind_key[i] = 0;
}
FpScratch *fp_scratch_find_bound(uint64_t key)
{
    FpScratch *best = NULL;
    uint64_t best_seq = 0;
    for (int i = 0; i < 4; i++) {
        if (scratch_bind_key[i] != key)
            continue;
        if (!best || scratch_bind_seq[i] > best_seq) {
            best = &scratch_pool[i];
            best_seq = scratch_bind_seq[i];
        }
    }
    return best;
}
FpScratch *fp_scratch_acquire_save(FpScratch **prev_out)
{
    if (prev_out)
        *prev_out = NULL;
    for (int i = 0; i < 4; i++) {
        if (!scratch_used[i]) {
            scratch_used[i] = 1;
            scratch_pool[i].ov_mode = 0;
            scratch_bind_key[i] = 0;
            return &scratch_pool[i];
        }
    }
    return NULL;
}
void fp_scratch_release_restore(FpScratch *s, FpScratch *prev)
{
    (void)prev;
    for (int i = 0; i < 4; i++) {
        if (&scratch_pool[i] == s) {
            scratch_used[i] = 0;
            scratch_bind_key[i] = 0;
        }
    }
}

/* ---- in-memory node table + minimal syscall gate ---- */
#define NODES_MAX 128
#define NODE_PATH_MAX 256
struct Node {
    int used;
    char path[NODE_PATH_MAX];
    unsigned int mode;
    char target[NODE_PATH_MAX];
    /* File body for origin-marker round trips (write/read via gate). */
    unsigned char body[128];
    int body_len;
};
static struct Node nodes[NODES_MAX];

#define OFDS_MAX 32
struct OpenFd {
    int used;
    int fd;
    int node; /* index into nodes[] */
    int off;
};
static struct OpenFd ofds[OFDS_MAX];
static int next_unit_fd = 300;

static int fs_find(const char *path)
{
    if (!path || strlen(path) >= NODE_PATH_MAX)
        return -1;
    for (int i = 0; i < NODES_MAX; i++)
        if (nodes[i].used && strcmp(nodes[i].path, path) == 0)
            return i;
    return -1;
}
static int fs_add(const char *path, unsigned int mode)
{
    if (!path || strlen(path) >= NODE_PATH_MAX)
        return -FP_ENAMETOOLONG;
    if (fs_find(path) >= 0)
        return -FP_EEXIST;
    for (int i = 0; i < NODES_MAX; i++) {
        if (!nodes[i].used) {
            nodes[i].used = 1;
            snprintf(nodes[i].path, sizeof(nodes[i].path), "%s", path);
            nodes[i].mode = mode;
            nodes[i].body_len = 0;
            return 0;
        }
    }
    return -FP_ENOSPC;
}
static int fs_del(const char *path)
{
    int i = fs_find(path);
    if (i < 0)
        return -FP_ENOENT;
    nodes[i].used = 0;
    nodes[i].path[0] = '\0';
    nodes[i].target[0] = '\0';
    nodes[i].body_len = 0;
    return 0;
}
static int fs_mkdir(const char *path, unsigned int mode)
{
    if (fs_find(path) >= 0)
        return -FP_EEXIST;
    return fs_add(path, FP_S_IFDIR | (mode & 07777));
}
static int fs_symlink(const char *target, const char *path)
{
    if (!target || target[0] != '/')
        return -FP_EINVAL;
    int r = fs_add(path, FP_S_IFLNK | 0777);
    if (r < 0)
        return r;
    int idx = fs_find(path);
    snprintf(nodes[idx].target, sizeof(nodes[idx].target), "%s", target);
    return 0;
}
/* Resolve symlinks like the kernel: each component replaced by its absolute
 * target; final followed unless follow_final is 0 (AT_SYMLINK_NOFOLLOW). */
static int fs_resolve(const char *path, char *out, size_t cap, int follow_final)
{
    if (!path || path[0] != '/' || strlen(path) >= cap)
        return 0;
    snprintf(out, cap, "%s", path);
    for (int hop = 0; hop < 8; hop++) {
        int replaced = 0;
        char prefix[FP_PATH_MAX];
        size_t plen = 0;
        prefix[0] = '\0';
        const char *p = out;
        while (*p) {
            while (*p == '/') p++;
            if (!*p) break;
            const char *e = p;
            while (*e && *e != '/') e++;
            size_t nlen = (size_t)(e - p);
            if (plen + 1 + nlen + 1 > sizeof(prefix)) return 0;
            prefix[plen++] = '/';
            memcpy(prefix + plen, p, nlen);
            plen += nlen;
            prefix[plen] = '\0';
            const char *q = e;
            while (*q == '/') q++;
            int final = (*q == '\0');
            int idx = fs_find(prefix);
            if (idx >= 0 && FP_S_ISLNK(nodes[idx].mode) &&
                (!final || follow_final)) {
                if (nodes[idx].target[0] != '/') return 0;
                char next[FP_PATH_MAX];
                int n = snprintf(next, sizeof(next), "%s%s%s",
                                 nodes[idx].target, *q ? "/" : "", q);
                if (n < 0 || (size_t)n >= sizeof(next)) return 0;
                snprintf(out, cap, "%s", next);
                replaced = 1;
                break;
            }
            p = e;
        }
        if (!replaced) return 1;
    }
    return 0;
}
static struct OpenFd *ofd_find(int fd)
{
    for (int i = 0; i < OFDS_MAX; i++)
        if (ofds[i].used && ofds[i].fd == fd)
            return &ofds[i];
    return NULL;
}
static int ofd_alloc(int node_idx)
{
    for (int i = 0; i < OFDS_MAX; i++) {
        if (!ofds[i].used) {
            ofds[i].used = 1;
            ofds[i].fd = next_unit_fd++;
            ofds[i].node = node_idx;
            ofds[i].off = 0;
            return ofds[i].fd;
        }
    }
    return -FP_EMFILE;
}
static void ofd_close(int fd)
{
    struct OpenFd *f = ofd_find(fd);
    if (f) {
        f->used = 0;
        f->node = -1;
    }
}

/* Publish-path knobs: -FP_ENOSYS mirrors kernels/filesystems without the call. */
static long gate_renameat2_ret = -FP_ENOSYS;
static long gate_linkat_ret = -FP_ENOSYS;

/* Configurable tgkill results for owner-dead checks and calibration. */
static long gate_tgkill_self = 0;
static long gate_tgkill_other = -FP_ESRCH;
static int gate_tgkill_calls;
static long gate_tgkill_last_tgid, gate_tgkill_last_tid;
static int gate_gettid_ret = 7777;

#define GATE_PID 1234

static long overlay_gate(long a0, long a1, long a2, long a3, long a4,
                         long a5, long nr)
{
    (void)a4; (void)a5;
    switch (nr) {
    case FP_NR_getpid:
        return GATE_PID;
    case FP_NR_gettid:
        return gate_gettid_ret;
    case FP_NR_tgkill:
        gate_tgkill_calls++;
        gate_tgkill_last_tgid = a0;
        gate_tgkill_last_tid = a1;
        if (a0 == GATE_PID && a1 == 7777)
            return gate_tgkill_self;
        return gate_tgkill_other;
    case FP_NR_newfstatat: {
        const char *p = (const char *)a1;
        char resolved[FP_PATH_MAX];
        if (p && p[0] == '/') {
            if (!fs_resolve(p, resolved, sizeof(resolved),
                            (a3 & FP_AT_SYMLINK_NOFOLLOW) == 0))
                return -FP_ENOENT;
            p = resolved;
        }
        int idx = fs_find(p);
        if (idx < 0)
            return -FP_ENOENT;
        struct fp_stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = 1;
        st.st_ino = (unsigned long)(idx + 1);
        st.st_mode = nodes[idx].mode;
        st.st_nlink = 1;
        memcpy((void *)a2, &st, sizeof(st));
        return 0;
    }
    case FP_NR_fstat: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f)
            return -FP_EBADF;
        struct fp_stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = 1;
        st.st_ino = (unsigned long)(f->node + 1);
        st.st_mode = nodes[f->node].mode;
        st.st_nlink = 1;
        memcpy((void *)a1, &st, sizeof(st));
        return 0;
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
            if (flags & FP_O_TRUNC)
                nodes[idx].body_len = 0;
            return ofd_alloc(idx);
        }
        if (!(flags & FP_O_CREAT))
            return -FP_ENOENT;
        unsigned int m = FP_S_IFREG | (unsigned int)(a3 & 07777);
        int r = fs_add(p, m);
        if (r < 0)
            return r;
        return ofd_alloc(fs_find(p));
    }
    case FP_NR_write: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f)
            return -FP_EBADF;
        struct Node *nd = &nodes[f->node];
        long n = a2;
        if (n < 0 || (size_t)f->off + (size_t)n > sizeof(nd->body))
            return -FP_ENOSPC;
        memcpy(nd->body + f->off, (const void *)a1, (size_t)n);
        f->off += (int)n;
        if (f->off > nd->body_len)
            nd->body_len = f->off;
        return n;
    }
    case FP_NR_read: {
        struct OpenFd *f = ofd_find((int)a0);
        if (!f)
            return -FP_EBADF;
        struct Node *nd = &nodes[f->node];
        long n = a2;
        if (n < 0)
            return -FP_EINVAL;
        if (f->off >= nd->body_len)
            return 0;
        size_t avail = (size_t)(nd->body_len - f->off);
        if ((size_t)n < avail)
            avail = (size_t)n;
        memcpy((void *)a1, nd->body + f->off, avail);
        f->off += (int)avail;
        return (long)avail;
    }
    case FP_NR_close:
        ofd_close((int)a0);
        return 0;
    case FP_NR_mkdirat: {
        const char *p = (const char *)a1;
        return fs_mkdir(p, (unsigned int)a2);
    }
    case FP_NR_unlinkat: {
        const char *p = (const char *)a1;
        return fs_del(p);
    }
    case FP_NR_fchmodat:
        return fs_find((const char *)a1) >= 0 ? 0 : -FP_ENOENT;
    case FP_NR_fchmod:
        return ofd_find((int)a0) ? 0 : -FP_EBADF;
    case FP_NR_ftruncate:
        return ofd_find((int)a0) ? 0 : -FP_EBADF;
    case FP_NR_renameat2: {
        if (gate_renameat2_ret != 0)
            return gate_renameat2_ret;
        const char *oldp = (const char *)a1;
        const char *newp = (const char *)a3;
        int oi = fs_find(oldp);
        if (oi < 0)
            return -FP_ENOENT;
        if (fs_find(newp) >= 0)
            return -FP_EEXIST;
        snprintf(nodes[oi].path, sizeof(nodes[oi].path), "%s", newp);
        return 0;
    }
    case FP_NR_linkat: {
        if (gate_linkat_ret != -FP_ENOSYS)
            return gate_linkat_ret;
        const char *oldp = (const char *)a1;
        const char *newp = (const char *)a3;
        int oi = fs_find(oldp);
        if (oi < 0)
            return -FP_ENOENT;
        if (fs_find(newp) >= 0)
            return -FP_EEXIST;
        return fs_add(newp, nodes[oi].mode);
    }
    case FP_NR_renameat: {
        const char *oldp = (const char *)a1;
        const char *newp = (const char *)a3;
        int oi = fs_find(oldp);
        if (oi < 0)
            return -FP_ENOENT;
        int ni = fs_find(newp);
        if (ni >= 0)
            fs_del(newp);
        snprintf(nodes[oi].path, sizeof(nodes[oi].path), "%s", newp);
        return 0;
    }
    default:
        return -FP_ENOSYS;
    }
}

static void nodes_clear(void)
{
    memset(nodes, 0, sizeof(nodes));
    memset(ofds, 0, sizeof(ofds));
    next_unit_fd = 300;
}

static void setup(void)
{
    memset(&test_cfg, 0, sizeof(test_cfg));
    test_cfg.magic = FP_MAGIC;
    test_cfg.version = FP_VERSION;
    test_cfg.page_size = 4096;
    fp_strcpy(test_cfg.rootfs, "/u");
    fp_strcpy(test_cfg.overlay_lower, "/l");
    g_cfg = &test_cfg;
    g_fp_gate = overlay_gate;
    nodes_clear();
    memset(scratch_used, 0, sizeof(scratch_used));
    memset(scratch_pool, 0, sizeof(scratch_pool));
    memset(scratch_bind_key, 0, sizeof(scratch_bind_key));
    memset(scratch_bind_seq, 0, sizeof(scratch_bind_seq));
    scratch_bind_ctr = 0;
    fp_overlay_after_fork();
    gate_renameat2_ret = -FP_ENOSYS;
    gate_linkat_ret = -FP_ENOSYS;
    gate_tgkill_self = 0;
    gate_tgkill_other = -FP_ESRCH;
    gate_tgkill_calls = 0;
    gate_tgkill_last_tgid = gate_tgkill_last_tid = 0;
    gate_gettid_ret = 7777;
    ov_fake_ticks = 1000000ULL;
}

static int node_is(const char *path, unsigned int type)
{
    int i = fs_find(path);
    return i >= 0 && (nodes[i].mode & 0170000U) == type;
}

/* ---- A. component and path encoding ---- */
static uint64_t test_fnv64(const char *s, size_t n)
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void t_encoding(void)
{
    CASE("encoding");
    for (int c = 0; c < 256; c++) {
        int plain = c >= 0x80 || (c >= '0' && c <= '9') ||
                    (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    c == '_' || c == '-';
        EXPECT(fp_ov_enc_plain((unsigned char)c) == plain);
    }

    char out[512];
    size_t len = 0;
    EXPECT(fp_ov_enc_component(out, sizeof(out), &len, "Ab_09-", 6) == 1);
    EXPECT(len == 6);
    out[len] = '\0';
    EXPECT(strcmp(out, "Ab_09-") == 0);

    const char special[] = "a.b c/\xC3\xA9";
    len = 0;
    EXPECT(fp_ov_enc_component(out, sizeof(out), &len, special,
                            sizeof(special) - 1) == 1);
    out[len] = '\0';
    EXPECT(strcmp(out, "a%2Eb%20c%2F\xC3\xA9") == 0);
    EXPECT(len == strlen("a%2Eb%20c%2F\xC3\xA9"));

    /* len is an in/out prefix cursor; capacity includes the terminator. */
    len = 0;
    out[0] = 'x';
    out[1] = 'y';
    len = 2;
    EXPECT(fp_ov_enc_component(out, 4, &len, "ab", 2) == 0);
    EXPECT(len == 2);
    EXPECT(fp_ov_enc_component(out, 5, &len, "ab", 2) == 1);
    out[len] = '\0';
    EXPECT(strcmp(out, "xyab") == 0 && len == 4);

    /* 240 encoded bytes stay literal; 241 hash to H.<fnv64 hex>. */
    char plain240[241];
    memset(plain240, 'a', 240);
    len = 0;
    char buf300[300];
    EXPECT(fp_ov_enc_component(buf300, sizeof(buf300), &len, plain240, 240) == 1);
    buf300[len] = '\0';
    EXPECT(len == 240 && strncmp(buf300, plain240, 240) == 0);

    char plain241[242];
    memset(plain241, 'a', 241);
    char want_hash[64];
    snprintf(want_hash, sizeof(want_hash), "H.%016llx",
             (unsigned long long)test_fnv64(plain241, 241));
    len = 0;
    EXPECT(fp_ov_enc_component(buf300, sizeof(buf300), &len, plain241, 241) == 1);
    buf300[len] = '\0';
    EXPECT(len == 18);
    EXPECT(strcmp(buf300, want_hash) == 0);

    len = 0;
    EXPECT(fp_ov_enc_component(buf300, 18, &len, plain241, 241) == 0);
    len = 0;
    EXPECT(fp_ov_enc_component(buf300, 19, &len, plain241, 241) == 1 && len == 18);

    /* Expansion pushes over the 240-byte threshold (81 spaces -> 243). */
    char spaces[81];
    memset(spaces, ' ', 81);
    len = 0;
    EXPECT(fp_ov_enc_component(buf300, sizeof(buf300), &len, spaces, 81) == 1);
    buf300[len] = '\0';
    EXPECT(len == 18 && strncmp(buf300, "H.", 2) == 0);

    /* Embedded NUL is encoded, not treated as terminator. */
    const char nulcmp[] = {'a', '\0', 'b'};
    len = 0;
    EXPECT(fp_ov_enc_component(out, sizeof(out), &len, nulcmp, 3) == 1);
    out[len] = '\0';
    EXPECT(strcmp(out, "a%00b") == 0);
    ENDCASE();
}

static void t_join_and_paths(void)
{
    CASE("join-and-paths");
    setup();
    char out[64];
    EXPECT(ov_join(out, sizeof(out), "/a", "b") == 3);
    EXPECT(strcmp(out, "/ab") == 0);
    EXPECT(ov_join(out, 4, "ab", "c") == 3);
    EXPECT(strcmp(out, "abc") == 0);
    out[0] = 'z';
    EXPECT(ov_join(out, 3, "ab", "c") == 0);
    EXPECT(out[0] == 'z'); /* no partial write */

    EXPECT(ov_join_n(out, sizeof(out), "/u", "/guest/path", 6) == 8);
    EXPECT(strcmp(out, "/u/guest") == 0);
    out[0] = 'z';
    EXPECT(ov_join_n(out, 8, "/u", "/guest/path", 6) == 0);
    EXPECT(out[0] == 'z');
    EXPECT(ov_join_n(out, 9, "/u", "/guest/path", 6) == 8);
    EXPECT(strcmp(out, "/u/guest") == 0);

    char m[FP_PATH_MAX];
    EXPECT(ov_marker_path("/a/b", m, sizeof(m), ".wh") == 1);
    EXPECT(strcmp(m, "/u/.fp-wh/a/b.wh") == 0);
    EXPECT(ov_marker_path("/a/b", m, sizeof(m), ".opaque") == 1);
    EXPECT(strcmp(m, "/u/.fp-wh/a/b.opaque") == 0);
    EXPECT(ov_marker_path("/a/b c.d", m, sizeof(m), ".wh") == 1);
    EXPECT(strcmp(m, "/u/.fp-wh/a/b%20c%2Ed.wh") == 0);
    EXPECT(ov_marker_path("/\xC3\xA9", m, sizeof(m), ".wh") == 1);
    EXPECT(strcmp(m, "/u/.fp-wh/\xC3\xA9.wh") == 0);
    EXPECT(ov_marker_path("//a//b/", m, sizeof(m), ".wh") == 1);
    EXPECT(strcmp(m, "/u/.fp-wh/a/b.wh") == 0);

    EXPECT(ov_marker_path("/", m, sizeof(m), ".wh") == 0);
    EXPECT(ov_marker_path("", m, sizeof(m), ".wh") == 0);
    EXPECT(ov_marker_path(NULL, m, sizeof(m), ".wh") == 0);
    EXPECT(ov_marker_path("rel", m, sizeof(m), ".wh") == 0);
    EXPECT(ov_marker_path("/a", m, 4, ".wh") == 0);
    EXPECT(ov_marker_path("/a", m, 5, ".wh") == 0);
    EXPECT(ov_marker_path("/a", m, 6, ".wh") == 0);
    EXPECT(ov_marker_path("/a", m, 14, ".wh") == 0);
    EXPECT(ov_marker_path("/a", m, 15, ".wh") == 1);
    EXPECT(strcmp(m, "/u/.fp-wh/a.wh") == 0);

    const char buf[] = "/a/bXXXX";
    EXPECT(ov_marker_path_n(buf, 2, m, sizeof(m), ".wh") == 1);
    EXPECT(strcmp(m, "/u/.fp-wh/a.wh") == 0);

    const char *guest = NULL;
    size_t glen = 0;
    EXPECT(ov_guest_from_lower("/l/a/b", &guest, &glen) == 1);
    EXPECT(glen == 4 && strncmp(guest, "/a/b", 4) == 0);
    EXPECT(ov_guest_from_lower("/l", &guest, &glen) == 0);
    EXPECT(ov_guest_from_lower("/l/", &guest, &glen) == 0);
    EXPECT(ov_guest_from_lower("/lx/a", &guest, &glen) == 0);
    EXPECT(ov_guest_from_lower("/a", &guest, &glen) == 0);
    fp_strcpy(test_cfg.overlay_lower, "/");
    EXPECT(ov_guest_from_lower("/a/b", &guest, &glen) == 1);
    EXPECT(glen == 4 && strncmp(guest, "/a/b", 4) == 0);
    EXPECT(ov_guest_from_lower("/", &guest, &glen) == 0);
    fp_strcpy(test_cfg.overlay_lower, "");
    EXPECT(ov_guest_from_lower("/a", &guest, &glen) == 0);
    ENDCASE();
}

/* ---- B. owner packing and thread slots ---- */
static int count_slots_by_key(uint64_t key, int *idx_out)
{
    int n = 0;
    for (int i = 0; i < FP_OV_THREAD_SLOTS; i++) {
        if (__atomic_load_n(&g_ov_threads[i].key, __ATOMIC_ACQUIRE) == key) {
            n++;
            if (idx_out)
                *idx_out = i;
        }
    }
    return n;
}

static void t_owner_and_slots(void)
{
    CASE("owner-and-slots");
    setup();

    fp_strcpy(test_cfg.overlay_lower, "");
    fp_overlay_set_write(5);
    EXPECT(fp_overlay_mode() == 0);
    EXPECT(fp_overlay_bound_scratch() == NULL);
    fp_overlay_bind_scratch(&scratch_pool[0]);
    fp_overlay_set_fd_identity(1, 1, 2);
    for (int i = 0; i < FP_OV_THREAD_SLOTS; i++)
        EXPECT(g_ov_threads[i].key == 0 && g_ov_threads[i].owner == 0);
    fp_overlay_after_fork();

    fp_strcpy(test_cfg.overlay_lower, "/l");
    EXPECT(fp_overlay_mode() == 0);
    uint64_t key = ov_thread_key();
    int idx = -1;
    EXPECT(count_slots_by_key(key, &idx) == 1);
    EXPECT(g_ov_threads[idx].owner ==
           (((uint64_t)GATE_PID << 32) | 7777ULL));
    EXPECT(g_ov_threads[idx].mode == 0);

    fp_overlay_set_write(6);
    EXPECT(fp_overlay_mode() == 6);
    EXPECT(count_slots_by_key(key, &idx) == 1);
    EXPECT(g_ov_threads[idx].mode == 6);
    fp_overlay_set_write(0);
    EXPECT(fp_overlay_mode() == 0);

    fp_overlay_set_fd_identity(1, 0x1111, 0x2222);
    EXPECT(g_ov_threads[idx].fd_id_valid == 1);
    EXPECT(g_ov_threads[idx].fd_dev == 0x1111);
    EXPECT(g_ov_threads[idx].fd_ino == 0x2222);
    fp_overlay_set_fd_identity(0, 0x3333, 0x4444);
    EXPECT(g_ov_threads[idx].fd_id_valid == 0);
    EXPECT(g_ov_threads[idx].fd_dev == 0x3333);

    EXPECT(fp_overlay_bound_scratch() == NULL);
    fp_overlay_bind_scratch(&scratch_pool[2]);
    EXPECT(fp_overlay_bound_scratch() == &scratch_pool[2]);
    fp_overlay_bind_scratch(NULL);
    EXPECT(fp_overlay_bound_scratch() == NULL);

    fp_overlay_after_fork();
    fp_overlay_set_fd_identity(1, 7, 8);
    EXPECT(count_slots_by_key(key, &idx) == 1);
    EXPECT(g_ov_threads[idx].fd_id_valid == 1 &&
           g_ov_threads[idx].fd_dev == 7 && g_ov_threads[idx].fd_ino == 8);

    fp_overlay_after_fork();
    for (int i = 0; i < FP_OV_THREAD_SLOTS; i++)
        EXPECT(g_ov_threads[i].key == 0 && g_ov_threads[i].owner == 0);
    ENDCASE();
}

static void t_owner_pack_dead(void)
{
    CASE("owner-pack-dead");
    setup();

    EXPECT(ov_owner_pack(100, 200, 0xdead) == ((100ULL << 32) | 200ULL));
    EXPECT(ov_owner_pack((1L << 30) - 1, 0xffffffffL, 1) ==
           (((uint64_t)((1L << 30) - 1) << 32) | 0xffffffffULL));

    const uint64_t mask = (1ULL << 62) - 1;
    uint64_t r = ov_owner_pack(0, 200, 0x1234);
    EXPECT(r == (FP_OV_OWNER_UNKNOWN | (0x1234ULL & mask)));
    EXPECT((r & FP_OV_OWNER_UNKNOWN) != 0);
    EXPECT(ov_owner_pack(100, 0, 5) == (FP_OV_OWNER_UNKNOWN | 5));
    EXPECT(ov_owner_pack(-1, 5, 5) == (FP_OV_OWNER_UNKNOWN | 5));
    EXPECT(ov_owner_pack(100, -1, 5) == (FP_OV_OWNER_UNKNOWN | 5));
    EXPECT(ov_owner_pack(1L << 30, 5, 5) == (FP_OV_OWNER_UNKNOWN | 5));
    EXPECT(ov_owner_pack(1, 0x100000000L, 5) == (FP_OV_OWNER_UNKNOWN | 5));
    /* Key bits above bit 61 are masked off in the fallback token. */
    EXPECT(ov_owner_pack(0, 0, ~0ULL) == (FP_OV_OWNER_UNKNOWN | mask));
    EXPECT(ov_owner_pack(0, 0, 0) == FP_OV_OWNER_UNKNOWN);

    uint64_t tp = 0x123456789abcdef0ULL;
    EXPECT(ov_key_from_tp(tp) == (tp ^ (tp >> 32)));
    EXPECT(ov_key_from_tp(1) == 1);
    uint64_t folded = 0;
    {
        uint64_t a = 0x0000000000000001ULL << 32;
        folded = a ^ (a >> 32);
        EXPECT(folded != 0 && ov_key_from_tp(a) == folded);
    }
    gate_gettid_ret = 7777;
    uint64_t tid = 7777ULL * 0x9E3779B97F4A7C15ULL;
    uint64_t want = tid ^ (tid >> 32);
    EXPECT(ov_key_from_tp(0) == (want ? want : 1));
    gate_gettid_ret = -1;
    EXPECT(ov_key_from_tp(0) == 1);

    gate_tgkill_other = 0;
    gate_tgkill_calls = 0;
    EXPECT(ov_owner_dead(0, 1234) == 0);
    EXPECT(ov_owner_dead(FP_OV_OWNER_UNKNOWN, 1234) == 0);
    EXPECT(ov_owner_dead(FP_OV_OWNER_UNKNOWN | 5, 1234) == 0);
    EXPECT(ov_owner_dead(FP_OV_OWNER_INIT, 1234) == 0);
    EXPECT(ov_owner_dead((100ULL << 32) | 0, 1234) == 0);
    EXPECT(ov_owner_dead((0ULL << 32) | 200, 1234) == 0);
    EXPECT(gate_tgkill_calls == 0);

    uint64_t own = (123ULL << 32) | 456ULL;
    EXPECT(ov_owner_dead(own, 1234) == 0);
    EXPECT(gate_tgkill_calls == 1);
    EXPECT(gate_tgkill_last_tgid == 123 && gate_tgkill_last_tid == 456);

    gate_tgkill_other = -FP_ESRCH;
    EXPECT(ov_owner_dead(own, 1234) == 1);
    gate_tgkill_other = -FP_EPERM;
    EXPECT(ov_owner_dead(own, 1234) == 1);
    EXPECT(ov_owner_dead(own, 123) == 0);
    /* INIT bit is ignored when extracting base owner. */
    gate_tgkill_other = -FP_ESRCH;
    EXPECT(ov_owner_dead(own | FP_OV_OWNER_INIT, 1234) == 1);
    ENDCASE();
}

static void t_tls_key_invalidate(void)
{
    CASE("tls-key-invalidate");
    setup();

    /* Inactive overlay never touches the table. */
    fp_strcpy(test_cfg.overlay_lower, "");
    uint64_t tpv = 0x1111222233334444ULL;
    uint64_t key = ov_key_from_tp(tpv);
    g_ov_threads[3].key = key;
    g_ov_threads[3].owner = (555ULL << 32) | 666ULL;
    fp_overlay_invalidate_tls_key(tpv);
    EXPECT(g_ov_threads[3].owner == ((555ULL << 32) | 666ULL));
    fp_overlay_after_fork();

    fp_strcpy(test_cfg.overlay_lower, "/l");
    int idx = 4;
    g_ov_threads[idx].key = key;
    g_ov_threads[idx].owner = (555ULL << 32) | 666ULL;
    g_ov_threads[idx].tid = 666;
    g_ov_threads[idx].tgid = 555;
    g_ov_threads[idx].mode = 7;
    g_ov_threads[idx].scratch = &scratch_pool[0];
    g_ov_threads[idx].fd_id_valid = 1;
    g_ov_threads[idx].fd_dev = 9;
    g_ov_threads[idx].fd_ino = 10;
    g_ov_threads[idx].tmp_id = 11;
    g_ov_threads[idx].tmp_fd = 12;

    gate_tgkill_self = -FP_ESRCH; /* calibration fails: leave slot alone */
    gate_tgkill_calls = 0;
    fp_overlay_invalidate_tls_key(tpv);
    EXPECT(gate_tgkill_calls == 1);
    EXPECT(g_ov_threads[idx].owner == ((555ULL << 32) | 666ULL));
    EXPECT(g_ov_threads[idx].key == key);

    gate_tgkill_self = 0;
    gate_tgkill_other = -FP_ESRCH;
    gate_tgkill_calls = 0;
    fp_overlay_invalidate_tls_key(tpv);
    EXPECT(gate_tgkill_calls == 2);
    EXPECT(g_ov_threads[idx].owner == FP_OV_OWNER_TOMB);
    EXPECT(g_ov_threads[idx].key == 0);
    EXPECT(g_ov_threads[idx].tid == 0 && g_ov_threads[idx].tgid == 0);
    EXPECT(g_ov_threads[idx].mode == 0);
    EXPECT(g_ov_threads[idx].scratch == NULL);
    EXPECT(g_ov_threads[idx].fd_id_valid == 0);
    EXPECT(g_ov_threads[idx].fd_dev == 0 && g_ov_threads[idx].fd_ino == 0);
    EXPECT(g_ov_threads[idx].tmp_id == 0 && g_ov_threads[idx].tmp_fd == 0);

    /* Live owner is never invalidated. */
    fp_overlay_after_fork();
    g_ov_threads[idx].key = key;
    g_ov_threads[idx].owner = ((uint64_t)GATE_PID << 32) | 7777ULL;
    gate_tgkill_self = 0;
    gate_tgkill_other = 0;
    fp_overlay_invalidate_tls_key(tpv);
    EXPECT(g_ov_threads[idx].owner ==
           (((uint64_t)GATE_PID << 32) | 7777ULL));
    EXPECT(g_ov_threads[idx].key == key);

    /* Invalidating a key that is not present is a no-op. */
    fp_overlay_after_fork();
    gate_tgkill_self = 0;
    fp_overlay_invalidate_tls_key(tpv);
    for (int i = 0; i < FP_OV_THREAD_SLOTS; i++)
        EXPECT(g_ov_threads[i].owner == 0 && g_ov_threads[i].key == 0);

    /* In-progress own claim uses slotless scratch mode instead of stealing. */
    fp_overlay_after_fork();
    uint64_t my_key = ov_thread_key();
    uint64_t my_owner = ((uint64_t)GATE_PID << 32) | 7777ULL;
    uint64_t h = my_key ^ (my_key >> 32) ^ (my_key >> 16);
    size_t hidx = (size_t)(h & (FP_OV_THREAD_SLOTS - 1));
    g_ov_threads[hidx].owner = my_owner | FP_OV_OWNER_INIT;
    fp_overlay_bind_scratch(&scratch_pool[3]);
    fp_overlay_set_write(9);
    EXPECT(scratch_pool[3].ov_mode == 9);
    EXPECT(fp_overlay_mode() == 9);
    EXPECT(g_ov_threads[hidx].owner == (my_owner | FP_OV_OWNER_INIT));
    fp_overlay_bind_scratch(NULL);
    fp_overlay_after_fork();
    ENDCASE();
}

/* ---- B2. slot exhaustion: mode lives in dispatch scratch, never shared ---- */
static void fill_slots_live(void)
{
    for (int i = 0; i < FP_OV_THREAD_SLOTS; i++) {
        g_ov_threads[i].key = 0x5000ULL + (uint64_t)i;
        g_ov_threads[i].owner =
            ((uint64_t)GATE_PID << 32) | (uint64_t)(1000 + i);
    }
}

static void t_slot_exhaustion_mode(void)
{
    CASE("slot-exhaustion-mode");
    setup();
    fp_strcpy(test_cfg.overlay_lower, "/l");
    gate_tgkill_other = 0; /* every occupier looks live: no slot reclaim */

    fill_slots_live();
    int idx = -1;
    EXPECT(count_slots_by_key(ov_thread_key(), &idx) == 0);

    fp_overlay_bind_scratch(&scratch_pool[0]);
    EXPECT(fp_overlay_bound_scratch() == &scratch_pool[0]);
    fp_overlay_set_write(FP_OV_MODE_LOOKUP);
    EXPECT(scratch_pool[0].ov_mode == FP_OV_MODE_LOOKUP);
    EXPECT(fp_overlay_mode() == FP_OV_MODE_LOOKUP);
    EXPECT(count_slots_by_key(ov_thread_key(), &idx) == 0);

    /* Second scratch mode must not alias the first (no shared fallback word). */
    fp_overlay_bind_scratch(&scratch_pool[1]);
    fp_overlay_set_write(FP_OV_MODE_RENAME);
    EXPECT(scratch_pool[1].ov_mode == FP_OV_MODE_RENAME);
    EXPECT(scratch_pool[0].ov_mode == FP_OV_MODE_LOOKUP);
    EXPECT(fp_overlay_mode() == FP_OV_MODE_RENAME);

    fp_overlay_bind_scratch(NULL);
    EXPECT(fp_overlay_bound_scratch() == NULL);
    fp_overlay_set_write(FP_OV_MODE_MUTATE);
    EXPECT(fp_overlay_mode() == FP_OV_MODE_READ);

    /* B2a. Slotless unbind must not fall into the slot claim/sweep path. */
    fp_overlay_after_fork();
    fill_slots_live();
    gate_tgkill_self = 0;
    gate_tgkill_other = 0;
    gate_tgkill_calls = 0;
    uint64_t my_key = ov_thread_key();
    fp_scratch_bind_key(&scratch_pool[0], my_key);
    EXPECT(fp_scratch_find_bound(my_key) == &scratch_pool[0]);
    fp_overlay_bind_scratch(NULL);
    EXPECT(gate_tgkill_calls == 0);
    EXPECT(count_slots_by_key(my_key, &idx) == 0);
    EXPECT(fp_scratch_find_bound(my_key) == NULL);
    EXPECT(fp_overlay_bound_scratch() == NULL);

    /* B2b. Repeated failed all-slot sweeps back off within the cooldown. */
    fp_overlay_after_fork();
    fill_slots_live();
    gate_tgkill_self = 0;
    gate_tgkill_other = 0;
    gate_tgkill_calls = 0;
    ov_fake_ticks = 1000000ULL;
    EXPECT(ov_mode_slot() == NULL);
    int sweep_calls = gate_tgkill_calls;
    EXPECT(sweep_calls > 0);
    ov_fake_ticks += 1;
    EXPECT(ov_mode_slot() == NULL);
    EXPECT(gate_tgkill_calls == sweep_calls);
    /* Once the cooldown window elapses a fresh sweep is allowed. */
    ov_fake_ticks += ov_tick_freq() * FP_OV_SWEEP_COOLDOWN_MS / 1000ULL + 1;
    gate_tgkill_calls = 0;
    EXPECT(ov_mode_slot() == NULL);
    EXPECT(gate_tgkill_calls > 0);
    /* TLS-key invalidation resets the cooldown. */
    gate_tgkill_calls = 0;
    fp_overlay_invalidate_tls_key(0x123456789aULL);
    EXPECT(gate_tgkill_calls == 0);
    EXPECT(ov_mode_slot() == NULL);
    EXPECT(gate_tgkill_calls > 0);
    /* Fork resets the cooldown too (same fake tick as prior failure). */
    fp_overlay_after_fork();
    fill_slots_live();
    gate_tgkill_calls = 0;
    EXPECT(ov_mode_slot() == NULL);
    EXPECT(gate_tgkill_calls > 0);

    /* B2c. Slotless mode-12 fd identity lives in the bound FpScratch. */
    fp_overlay_after_fork();
    fill_slots_live();
    gate_tgkill_self = 0;
    gate_tgkill_other = 0;
    gate_tgkill_calls = 0;
    memset(&scratch_pool[0], 0, sizeof(scratch_pool[0]));
    uint64_t ckey = ov_thread_key();
    fp_scratch_bind_key(&scratch_pool[0], ckey);
    fp_overlay_set_fd_identity(1, 0x1234UL, 0x5678UL);
    EXPECT(gate_tgkill_calls == 0);
    EXPECT(scratch_pool[0].fd_id_valid == 1);
    EXPECT(scratch_pool[0].fd_dev == 0x1234UL);
    EXPECT(scratch_pool[0].fd_ino == 0x5678UL);
    fp_overlay_set_fd_identity(0, 0x9aUL, 0xbcUL);
    EXPECT(scratch_pool[0].fd_id_valid == 0);
    EXPECT(scratch_pool[0].fd_dev == 0x9aUL);
    EXPECT(scratch_pool[0].fd_ino == 0xbcUL);
    EXPECT(count_slots_by_key(ckey, &idx) == 0);

    /* Mode-12 translation must consume the scratch identity: an existing
     * upper object whose recorded copy-up origin matches the open inode maps
     * to the upper path instead of falling into the detached-temp EMFILE. */
    nodes_clear();
    fs_add("/u", FP_S_IFDIR | 0755);
    fs_add("/l", FP_S_IFDIR | 0755);
    fs_add("/l/x", FP_S_IFREG | 0644);
    fs_add("/u/x", FP_S_IFREG | 0644);
    int lidx = fs_find("/l/x");
    EXPECT(lidx >= 0);
    fp_overlay_set_write(FP_OV_MODE_FD_MUTATE);
    EXPECT(scratch_pool[0].ov_mode == FP_OV_MODE_FD_MUTATE);
    fp_overlay_set_fd_identity(1, 1UL, (unsigned long)(lidx + 1));
    struct fp_stat lst;
    memset(&lst, 0, sizeof(lst));
    lst.st_dev = 1;
    lst.st_ino = (unsigned long)(lidx + 1);
    ov_record_copyup_origin("/l/x", "/u/x", &lst, &scratch_pool[0]);
    char out[FP_PATH_MAX];
    out[0] = '\0';
    EXPECT(fp_overlay_map_guest("/x", out, &scratch_pool[0]) == 1);
    EXPECT(strcmp(out, "/u/x") == 0);
    EXPECT(count_slots_by_key(ckey, &idx) == 0);

    fp_overlay_after_fork();
    ENDCASE();
}

/* ---- B2b. claim migration: slotless mode+scratch move into the claimed slot ---- */
static void t_slot_claim_migration(void)
{
    CASE("slot-claim-migration");
    setup();
    fp_strcpy(test_cfg.overlay_lower, "/l");
    gate_tgkill_other = 0; /* occupiers look live */

    for (int i = 0; i < FP_OV_THREAD_SLOTS; i++) {
        g_ov_threads[i].key = 0x6000ULL + (uint64_t)i;
        g_ov_threads[i].owner =
            ((uint64_t)GATE_PID << 32) | (uint64_t)(2000 + i);
    }
    int idx = -1;
    EXPECT(count_slots_by_key(ov_thread_key(), &idx) == 0);

    /* Slotless: mode and fd identity land in the bound scratch only. */
    fp_overlay_bind_scratch(&scratch_pool[0]);
    fp_overlay_set_write(FP_OV_MODE_LOOKUP);
    fp_overlay_set_fd_identity(1, 0x12345UL, 0x6789aUL);
    EXPECT(scratch_pool[0].ov_mode == FP_OV_MODE_LOOKUP);
    EXPECT(scratch_pool[0].fd_id_valid == 1);
    EXPECT(scratch_pool[0].fd_dev == 0x12345UL);
    EXPECT(scratch_pool[0].fd_ino == 0x6789aUL);
    EXPECT(count_slots_by_key(ov_thread_key(), &idx) == 0);

    /* Free one slot; the next mode access must claim it and migrate the
     * mode value, bound scratch pointer, and fd identity into the slot. */
    g_ov_threads[0].owner = 0;
    g_ov_threads[0].key = 0;
    EXPECT(fp_overlay_mode() == FP_OV_MODE_LOOKUP);
    EXPECT(count_slots_by_key(ov_thread_key(), &idx) == 1);
    EXPECT(g_ov_threads[idx].mode == FP_OV_MODE_LOOKUP);
    EXPECT(g_ov_threads[idx].fd_id_valid == 1);
    EXPECT(g_ov_threads[idx].fd_dev == 0x12345UL);
    EXPECT(g_ov_threads[idx].fd_ino == 0x6789aUL);
    EXPECT(fp_overlay_bound_scratch() == &scratch_pool[0]);

    fp_overlay_bind_scratch(NULL);
    fp_overlay_after_fork();
    ENDCASE();
}

/* ---- C. marker / whiteout / opaque semantics ---- */
static void make_lower(const char *guest, int dir)
{
    char p[FP_PATH_MAX];
    snprintf(p, sizeof(p), "/l%s", guest);
    fs_add(p, dir ? (FP_S_IFDIR | 0755) : (FP_S_IFREG | 0644));
}
static void make_upper(const char *guest, int dir)
{
    char p[FP_PATH_MAX];
    snprintf(p, sizeof(p), "/u%s", guest);
    fs_add(p, dir ? (FP_S_IFDIR | 0755) : (FP_S_IFREG | 0644));
}
static void make_marker(const char *guest, const char *suffix)
{
    char p[FP_PATH_MAX];
    (void)fs_mkdir("/u/.fp-wh", 0700);
    EXPECT(ov_marker_path(guest, p, sizeof(p), suffix) == 1);
    /* Mirror tree: marker creation mkdir -p's every intermediate component under .fp-wh. */
    char *base = p + strlen("/u/.fp-wh");
    for (char *q = base; *q; q++) {
        if (*q != '/' || q == base) continue;
        *q = '\0';
        (void)fs_mkdir(p, 0700);
        *q = '/';
    }
    fs_add(p, FP_S_IFREG | 0600);
}

static void t_markers(void)
{
    CASE("markers");
    setup();
    fs_add("/u", FP_S_IFDIR | 0755);
    fs_add("/l", FP_S_IFDIR | 0755);

    fp_strcpy(test_cfg.overlay_lower, "");
    EXPECT(fp_overlay_whiteout("/a") == 0);
    EXPECT(fp_overlay_hidden("/", "a") == 0);
    EXPECT(fp_overlay_gone("/a") == 0);
    EXPECT(fp_overlay_is_opaque("/a") == 0);
    fp_strcpy(test_cfg.overlay_lower, "/l");

    EXPECT(fp_overlay_whiteout(NULL) == 0);
    EXPECT(fp_overlay_whiteout("/") == 0);
    EXPECT(fp_overlay_whiteout("rel") == 0);
    EXPECT(fp_overlay_clear_whiteout(NULL) == 0);
    EXPECT(fp_overlay_clear_whiteout("rel") == 0);
    EXPECT(fp_overlay_mark_opaque(NULL) == 0);
    EXPECT(fp_overlay_mark_opaque("/") == 0);
    EXPECT(fp_overlay_clear_opaque(NULL) == 0);
    EXPECT(fp_overlay_gone(NULL) == 0);
    EXPECT(fp_overlay_gone("rel") == 0);
    EXPECT(fp_overlay_is_opaque(NULL) == 0);
    EXPECT(fp_overlay_hidden(NULL, "a") == 0);
    EXPECT(fp_overlay_hidden("/", NULL) == 0);

    /* Missing lower object: whiteout is a no-op and no marker is made. */
    EXPECT(fp_overlay_whiteout("/missing") == 0);
    EXPECT(!node_is("/u/.fp-wh/missing.wh", FP_S_IFREG));
    EXPECT(fp_overlay_gone("/missing") == 0);
    EXPECT(fp_overlay_hidden("/", "missing") == 0);

    /* Upper-only object: whiteout skipped, upper always wins. */
    make_upper("/upperonly", 0);
    EXPECT(fp_overlay_whiteout("/upperonly") == 0);
    EXPECT(!node_is("/u/.fp-wh/upperonly.wh", FP_S_IFREG));
    EXPECT(fp_overlay_gone("/upperonly") == 0);

    /* Lower-only file: whiteout marker hides it. */
    make_lower("/a", 0);
    EXPECT(fp_overlay_gone("/a") == 0);
    EXPECT(fp_overlay_whiteout("/a") == 0);
    EXPECT(node_is("/u/.fp-wh/a.wh", FP_S_IFREG));
    EXPECT(fp_overlay_hidden("/", "a") == 1);
    EXPECT(fp_overlay_hidden("/x", "a") == 0);
    EXPECT(fp_overlay_gone("/a") == 1);
    EXPECT(fp_overlay_gone("/a/child") == 1);

    /* Upper object wins over a stale whiteout marker. */
    make_upper("/a", 0);
    EXPECT(fp_overlay_gone("/a") == 0);
    EXPECT(fp_overlay_hidden("/", "a") == 0);

    /* Whiteout creation is idempotent, clearing removes the marker. */
    EXPECT(fp_overlay_whiteout("/a") == 0);
    EXPECT(fp_overlay_clear_whiteout("/a") == 0);
    EXPECT(!node_is("/u/.fp-wh/a.wh", FP_S_IFREG));
    EXPECT(fp_overlay_clear_whiteout("/a") == 0);
    EXPECT(fp_overlay_hidden("/", "a") == 0);

    make_lower("/a b/c.d", 0);
    EXPECT(fp_overlay_whiteout("/a b/c.d") == 0);
    EXPECT(node_is("/u/.fp-wh/a%20b/c%2Ed.wh", FP_S_IFREG));
    EXPECT(fp_overlay_hidden("/a b", "c.d") == 1);
    EXPECT(fp_overlay_gone("/a b/c.d") == 1);
    EXPECT(fp_overlay_clear_whiteout("/a b/c.d") == 0);

    /* Opaque directory hides lower descendants; upper itself still wins. */
    make_lower("/od", 1);
    make_upper("/od", 1);
    make_lower("/od/child", 0);
    EXPECT(fp_overlay_is_opaque("/od") == 0);
    EXPECT(fp_overlay_mark_opaque("/od") == 0);
    EXPECT(node_is("/u/.fp-wh/od.opaque", FP_S_IFREG));
    EXPECT(fp_overlay_is_opaque("/od") == 1);
    EXPECT(fp_overlay_gone("/od") == 0);
    EXPECT(fp_overlay_gone("/od/child") == 1);
    EXPECT(fp_overlay_hidden("/od", "child") == 1);
    EXPECT(fp_overlay_clear_opaque("/od") == 0);
    EXPECT(fp_overlay_is_opaque("/od") == 0);
    EXPECT(fp_overlay_gone("/od/child") == 0);
    EXPECT(fp_overlay_clear_opaque("/od") == 0);

    /* Whiteout on an upper-existing prefix is shadowed: hides lower children, not upper object. */
    make_lower("/sh", 1);
    make_upper("/sh", 1);
    make_lower("/sh/child", 0);
    make_marker("/sh", ".wh");
    EXPECT(fp_overlay_is_opaque("/sh") == 1);
    EXPECT(fp_overlay_gone("/sh") == 0);
    EXPECT(fp_overlay_gone("/sh/child") == 1);
    EXPECT(fp_overlay_hidden("/sh", "child") == 1);

    /* Deep marker under the mirror tree: ancestor walk descends .fp-wh/<prefix> chain. */
    make_lower("/m1/m2/child", 0);
    make_marker("/m1/m2", ".wh");
    EXPECT(fp_overlay_gone("/m1/m2") == 1);
    EXPECT(fp_overlay_gone("/m1/m2/child") == 1);
    make_lower("/m1/other", 0);
    EXPECT(fp_overlay_gone("/m1/other") == 0);

    /* Symlinked .fp-wh/<prefix>: the descent probe must follow the final
     * symlink (flags=0), else it caches ANC_NONE and resurrects the child. */
    EXPECT(fs_mkdir("/u/.fp-wh/realdir", 0700) == 0);
    EXPECT(fs_symlink("/u/.fp-wh/realdir", "/u/.fp-wh/msym") == 0);
    EXPECT(fs_add("/u/.fp-wh/realdir/m2.wh", FP_S_IFREG | 0600) == 0);
    make_lower("/msym/m2", 0);
    make_lower("/msym/m2/child", 0);
    EXPECT(fp_overlay_gone("/msym/m2") == 1);
    EXPECT(fp_overlay_gone("/msym/m2/child") == 1);
    /* Symlink to a regular file is not a directory: descent may stop. */
    EXPECT(fs_add("/u/.fp-wh/realfile", FP_S_IFREG | 0600) == 0);
    EXPECT(fs_symlink("/u/.fp-wh/realfile", "/u/.fp-wh/fsym") == 0);
    EXPECT(fp_overlay_gone("/fsym/x") == 0);

    /* delete_lower: lower-only file gets whiteouted, then is ENOENT. */
    make_lower("/del", 0);
    EXPECT(fp_overlay_delete_lower(NULL, 0) == 0);
    EXPECT(fp_overlay_delete_lower("/", 0) == 0);
    EXPECT(fp_overlay_delete_lower("rel", 0) == 0);
    EXPECT(fp_overlay_delete_lower("/del", 0) == 1);
    EXPECT(node_is("/u/.fp-wh/del.wh", FP_S_IFREG));
    EXPECT(fp_overlay_delete_lower("/del", 0) == -FP_ENOENT);
    make_upper("/delu", 0);
    EXPECT(fp_overlay_delete_lower("/delu", 0) == 0);
    EXPECT(fp_overlay_delete_lower("/nolower", 0) == 0);
    /* lower directory without REMOVEDIR is EISDIR */
    make_lower("/ad", 1);
    EXPECT(fp_overlay_delete_lower("/ad", 0) == -FP_EISDIR);
    ENDCASE();
}

/* ---- D. map_guest read/create paths ---- */
static FpScratch *map_scratch;

static int do_map(const char *guest, int mode, char *out, size_t cap)
{
    out[0] = '\0';
    fp_overlay_set_write(mode);
    int r = fp_overlay_map_guest(guest, out, map_scratch);
    fp_overlay_set_write(0);
    (void)cap;
    return r;
}

static void t_map_modes(void)
{
    CASE("map-modes");
    setup();
    map_scratch = &scratch_pool[0];
    scratch_used[0] = 1;
    fs_add("/u", FP_S_IFDIR | 0755);
    fs_add("/l", FP_S_IFDIR | 0755);
    char out[FP_PATH_MAX];

    fp_strcpy(test_cfg.overlay_lower, "");
    EXPECT(fp_overlay_map_guest("/x", out, map_scratch) == 0);
    fp_strcpy(test_cfg.overlay_lower, "/l");
    EXPECT(fp_overlay_map_guest("rel", out, map_scratch) == 0);
    EXPECT(fp_overlay_map_guest("", out, map_scratch) == 0);

    EXPECT(fp_overlay_map_guest("/", out, map_scratch) == 1);
    EXPECT(strcmp(out, "/u") == 0);

    make_lower("/f", 0);
    make_lower("/odd", 1);
    make_lower("/d", 1);
    make_upper("/uf", 0);
    make_lower("/uf", 0);
    make_lower("/w", 0);
    make_marker("/w", ".wh");
    make_lower("/bw", 0);
    make_marker("/bw", ".wh");
    make_upper("/bw", 0);

    /* Read modes: upper wins, else lower, else upper default. */
    EXPECT(do_map("/uf", 0, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/uf") == 0);
    EXPECT(do_map("/f", 0, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/l/f") == 0);
    EXPECT(do_map("/missing", 0, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/missing") == 0);
    EXPECT(do_map("/bw", 0, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/bw") == 0);
    EXPECT(do_map("/w", 0, out, sizeof(out)) == -FP_ENOENT);
    EXPECT(do_map("/w", 2, out, sizeof(out)) == -FP_ENOENT);

    /* Mode 6 (path-walk lookup) ignores whiteouts. */
    EXPECT(do_map("/w", 6, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/l/w") == 0);
    EXPECT(do_map("/f", 6, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/l/f") == 0);
    make_upper("/f", 0);
    EXPECT(do_map("/f", 6, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/f") == 0);
    fs_del("/u/f");

    /* Mode 4 (write without O_CREAT): no copy-up; lower dir handed back for EISDIR. */
    EXPECT(do_map("/uf", 4, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/uf") == 0);
    EXPECT(do_map("/odd", 4, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/l/odd") == 0);
    EXPECT(do_map("/missing", 4, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/missing") == 0);

    EXPECT(do_map("/uf", 5, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/uf") == 0);
    EXPECT(do_map("/f", 5, out, sizeof(out)) == -FP_EEXIST);
    EXPECT(do_map("/odd", 5, out, sizeof(out)) == -FP_EEXIST);
    EXPECT(do_map("/new", 5, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/new") == 0);
    EXPECT(do_map("/d/new", 5, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/d/new") == 0);
    EXPECT(node_is("/u/d", FP_S_IFDIR));

    /* A whiteouted parent is not resurrected for a new child. */
    make_lower("/hid", 1);
    make_marker("/hid", ".wh");
    EXPECT(do_map("/hid/new", 5, out, sizeof(out)) == -FP_ENOENT);

    /* Mode 5 on a whiteouted name proceeds in upper, marker kept until cleared. */
    make_lower("/cw", 0);
    make_marker("/cw", ".wh");
    EXPECT(do_map("/cw", 5, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/cw") == 0);
    EXPECT(node_is("/u/.fp-wh/cw.wh", FP_S_IFREG));

    /* Mode 9 (unlink) and 10 (create dest) and 11 (rename dest). */
    EXPECT(do_map("/f", 9, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/f") == 0);
    EXPECT(do_map("/uf", 10, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/uf") == 0);
    EXPECT(do_map("/odd", 10, out, sizeof(out)) == -FP_EEXIST);
    EXPECT(do_map("/new10", 10, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/new10") == 0);
    EXPECT(do_map("/uf", 11, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/uf") == 0);
    EXPECT(do_map("/new11", 11, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/new11") == 0);

    /* Mode 7: missing creates upper, lower non-dir answers ENOTDIR. */
    EXPECT(do_map("/missing", 7, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/missing") == 0);
    EXPECT(do_map("/f", 7, out, sizeof(out)) == -FP_ENOTDIR);

    EXPECT(do_map("/missing", 1, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/missing") == 0);

    /* Shadowed ancestor hides lower children from lookup. */
    make_lower("/sh", 1);
    make_upper("/sh", 1);
    make_lower("/sh/child", 0);
    make_marker("/sh", ".wh");
    EXPECT(do_map("/sh/child", 0, out, sizeof(out)) == 1);
    EXPECT(strcmp(out, "/u/sh/child") == 0);
    ENDCASE();
}

/* ---- 2-way ancestor negative cache ---- */
static void t_anc_cache(void)
{
    CASE("anc-cache");
    setup();
    memset(g_ov_anc_cache, 0, sizeof(g_ov_anc_cache));
    memset(g_ov_anc_rr, 0, sizeof(g_ov_anc_rr));
    const uint32_t ep = 42;

    /* Prefixes >= OV_ANC_KEY_MAX bypass (no truncation aliasing); epoch/zero key miss. */
    char big[OV_ANC_KEY_MAX + 16];
    memset(big, 'a', sizeof(big));
    big[0] = '/';
    ov_anc_cache_store(big, OV_ANC_KEY_MAX, ep);
    EXPECT(ov_anc_cache_hit(big, OV_ANC_KEY_MAX, ep) == 0);
    size_t maxk = OV_ANC_KEY_MAX - 1;
    ov_anc_cache_store(big, maxk, ep);
    EXPECT(ov_anc_cache_hit(big, maxk, ep) == 1);
    EXPECT(ov_anc_cache_hit(big, maxk, ep + 1) == 0);
    ov_anc_cache_store(big, 0, ep);
    EXPECT(ov_anc_cache_hit(big, 0, ep) == 0);

    /* Three keys in one set: two coexist in the 2 ways, third evicts one. */
    char k[3][16];
    uint32_t h[3] = {0, 0, 0};
    int found = 0;
    size_t kl = 8; /* "/c%06d" */
    for (int i = 0; i < 100000 && found < 3; i++) {
        char t[16];
        snprintf(t, sizeof(t), "/c%06d", i);
        uint32_t hh = ov_anc_hash(t, kl);
        if (found == 0) {
            memcpy(k[0], t, sizeof(t));
            h[0] = hh;
            found = 1;
            continue;
        }
        if ((hh & (OV_ANC_SETS - 1)) != (h[0] & (OV_ANC_SETS - 1)))
            continue;
        if (hh == h[0] || (found == 2 && hh == h[1]))
            continue;
        memcpy(k[found], t, sizeof(t));
        h[found] = hh;
        found++;
    }
    EXPECT(found == 3);
    ov_anc_cache_store(k[0], kl, ep);
    EXPECT(ov_anc_cache_hit(k[0], kl, ep) == 1);
    ov_anc_cache_store(k[1], kl, ep);
    EXPECT(ov_anc_cache_hit(k[0], kl, ep) == 1);
    EXPECT(ov_anc_cache_hit(k[1], kl, ep) == 1);
    ov_anc_cache_store(k[2], kl, ep);
    EXPECT(ov_anc_cache_hit(k[2], kl, ep) == 1);
    int h0 = ov_anc_cache_hit(k[0], kl, ep);
    int h1 = ov_anc_cache_hit(k[1], kl, ep);
    EXPECT(h0 + h1 == 1);
    ENDCASE();
}

/* ---- post-fork repair of interrupted ancestor-cache writers ---- */
static void t_anc_cache_after_fork(void)
{
    CASE("anc-cache-after-fork");
    setup();
    memset(g_ov_anc_cache, 0, sizeof(g_ov_anc_cache));
    /* Odd seq = store interrupted at fork: child publishes empty even-seq slot. */
    g_ov_anc_cache[0].seq = 7;
    g_ov_anc_cache[0].epoch = 42;
    g_ov_anc_cache[1].seq = 8;
    g_ov_anc_cache[1].epoch = 99;
    g_ov_anc_cache[OV_ANC_SETS * OV_ANC_WAYS - 1].seq = 11;
    g_ov_anc_cache[OV_ANC_SETS * OV_ANC_WAYS - 1].epoch = 77;
    fp_overlay_after_fork();
    EXPECT(g_ov_anc_cache[0].seq == 8);
    EXPECT(g_ov_anc_cache[0].epoch == 0);
    EXPECT(g_ov_anc_cache[1].seq == 8);
    EXPECT(g_ov_anc_cache[1].epoch == 99);
    EXPECT(g_ov_anc_cache[OV_ANC_SETS * OV_ANC_WAYS - 1].seq == 12);
    EXPECT(g_ov_anc_cache[OV_ANC_SETS * OV_ANC_WAYS - 1].epoch == 0);
    ENDCASE();
}

/* ---- B1: strict publish fallthrough (renameat2 ENOSYS + linkat EPERM) ---- */
static void t_publish_link_strict(void)
{
    setup();
    /* Android storage: no RENAME_NOREPLACE/hardlinks; linkat EPERM falls through to stat+renameat. */
    gate_linkat_ret = -FP_EPERM;
    EXPECT(fs_add("/u/.fp-cu.tmp", FP_S_IFREG | 0600) == 0);
    EXPECT(ov_publish_link_strict("/u/.fp-cu.tmp", "/u/dst") == 0);
    EXPECT(fs_find("/u/dst") >= 0);
    EXPECT(fs_find("/u/.fp-cu.tmp") < 0);

    /* Existing destination: surface -EEXIST, leave destination untouched. */
    EXPECT(fs_add("/u/.fp-cu.t2", FP_S_IFREG | 0600) == 0);
    EXPECT(fs_add("/u/dst2", FP_S_IFREG | 0644) == 0);
    gate_linkat_ret = -FP_EEXIST;
    EXPECT(ov_publish_link_strict("/u/.fp-cu.t2", "/u/dst2") == -FP_EEXIST);
    EXPECT(fs_find("/u/dst2") >= 0);

    gate_renameat2_ret = -FP_EEXIST;
    EXPECT(ov_publish_link_strict("/u/.fp-cu.t2", "/u/dst2") == -FP_EEXIST);
    ENDCASE();
}

int main(void)
{
    t_publish_link_strict();
    t_anc_cache();
    t_anc_cache_after_fork();
    t_encoding();
    t_join_and_paths();
    t_owner_and_slots();
    t_owner_pack_dead();
    t_tls_key_invalidate();
    t_slot_exhaustion_mode();
    t_slot_claim_migration();
    t_markers();
    t_map_modes();
    SUMMARY("overlay");
}
