/* Logic-level unit tests for src/path.c.
 *
 * The module is #included so pure helpers (compact_path, path_is_prefix,
 * pop_component, parse_proc_pid, fnv1a) are tested directly; the walker
 * (fp_translate_path_stat) runs against the stubs' in-memory filesystem.
 */
#include "unit.h"
#include "stubs.h"

#include <string.h>

#include "../../src/path.c"

static FpScratch *ts;

/* The stubs model no fstat/AT_EMPTY_PATH, but the walker now proves a
 * dot-leading dirfd operand with newfstatat(dirfd, "", AT_EMPTY_PATH).  Map
 * that onto the stub's fd->host table (readlink of /proc/self/fd/N) and a
 * normal path stat, so the walker sees the alias' real node type. */
static fp_gate_t base_gate;
static long unit_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    if (nr == FP_NR_newfstatat && a0 != FP_AT_FDCWD &&
        (a3 & FP_AT_EMPTY_PATH) && a1 && ((const char *)a1)[0] == '\0') {
        char link[48], host[FP_PATH_MAX];
        fp_snprintf(link, sizeof(link), "/proc/self/fd/%d", (int)a0);
        long n = base_gate(FP_AT_FDCWD, (long)link, (long)host,
                           FP_PATH_MAX - 1, 0, 0, FP_NR_readlinkat);
        if (n < 0)
            return -FP_EBADF;   /* kernel fstat on a dead descriptor */
        host[n] = '\0';
        return base_gate(FP_AT_FDCWD, (long)host, a2, 0, 0, 0,
                         FP_NR_newfstatat);
    }
    return base_gate(a0, a1, a2, a3, a4, a5, nr);
}

static volatile uint32_t test_epoch_word = 1;

static void preset(void)
{
    if (!base_gate) {
        base_gate = g_fp_gate;
        g_fp_gate = unit_gate;
    }
    stubs_reset_cfg();
    /* The unit gate has no syscall model for the runtime epoch file: model a
     * successful MAP_SHARED epoch mapping so the shared-mode cache tests
     * exercise the normal SHM path.  Local-mode fallback is covered by
     * t_dir_epoch_local. */
    g_dir_epoch_shm = &test_epoch_word;
    g_dir_epoch_state = 2;
    fp_dircache_invalidate();
    stub_fd_alias(3, "/r/sub"); /* caller-held dirfd for relative tests */
    stub_fd_alias(4, "/r/t");   /* caller-held non-directory dirfd */
    stub_fd_alias(5, "/r/l");   /* O_PATH-style symlink descriptor */
    fp_dircache_drop_all_fds();
    fp_virtual_root_set("/");
    ts = fp_scratch_acquire();
}

static void postset(void)
{
    fp_scratch_release(ts);
}

struct TRes {
    int rc;
    char host[FP_PATH_MAX];
    char guest[FP_PATH_MAX];
    int special;
};

static struct TRes tx(int dirfd, const char *path, int follow)
{
    struct TRes r;
    r.host[0] = r.guest[0] = '\0';
    r.special = -1;
    r.rc = fp_translate_path_stat(dirfd, path, follow, r.host, r.guest,
                                   &r.special, NULL, NULL, NULL, ts);
    return r;
}

static void t_compact(void)
{
    CASE("compact");
    char out[FP_PATH_MAX];
    preset();
    EXPECT(compact_path(NULL, "/a/b/c", out) > 0);
    EXPECT_STREQ(out, "/a/b/c");
    EXPECT(compact_path(NULL, "/a//b/./c", out) > 0);
    EXPECT_STREQ(out, "/a/b/c");
    EXPECT(compact_path(NULL, "/a/", out) == 0); /* trailing slash: walker */
    EXPECT(compact_path(NULL, "/", out) == 0); /* nothing to compact */
    EXPECT(compact_path(NULL, "/a/b/", out) == 0);
    EXPECT(compact_path(NULL, "/a/../b", out) == 0); /* ..: walker */
    EXPECT(compact_path(NULL, "/../x", out) == 0);
    EXPECT(compact_path(NULL, "/a/.", out) == 0); /* dot tail: walker */
    EXPECT(compact_path(NULL, "/a/./", out) == 0); /* trailing slash after dot: walker */
    EXPECT(compact_path("/x/y", "a/b", out) > 0);
    EXPECT_STREQ(out, "/x/y/a/b");
    EXPECT(compact_path("/", "a", out) > 0);
    EXPECT_STREQ(out, "/a");
    {
        /* Overflow at exactly FP_PATH_MAX. */
        char pre[FP_PATH_MAX];
        pre[0] = '/';
        fp_memset(pre + 1, 'p', sizeof(pre) - 2);
        pre[sizeof(pre) - 1] = '\0';
        EXPECT(compact_path(pre, "/ab", out) == 0);
    }
    postset();
    ENDCASE();
}

static void t_prefix_pop_pid(void)
{
    CASE("prefix-pop-pid");
    preset();
    EXPECT(path_is_prefix("/", 1, "/", 1) == 1);
    EXPECT(path_is_prefix("/", 1, "/x", 2) == 1);
    EXPECT(path_is_prefix("/a", 2, "/ab", 3) == 0); /* component split */
    EXPECT(path_is_prefix("/a", 2, "/a", 2) == 1);
    EXPECT(path_is_prefix("/a", 2, "/a/b", 4) == 1);
    EXPECT(path_is_prefix("/ab", 3, "/a", 2) == 0);
    {
        char p[FP_PATH_MAX];
        fp_strcpy(p, "/a/b");
        pop_component(p);
        EXPECT_STREQ(p, "/a");
        pop_component(p);
        EXPECT_STREQ(p, "/");
        pop_component(p);
        EXPECT_STREQ(p, "/");
        fp_strcpy(p, "/a/b/");
        pop_component(p);
        EXPECT_STREQ(p, "/a");
    }
    EXPECT(parse_proc_pid("self", 1234) == 1);
    EXPECT(parse_proc_pid("thread-self", 1234) == 1);
    EXPECT(parse_proc_pid("1234", 1234) == 1);
    EXPECT(parse_proc_pid("1235", 1234) == 0);
    EXPECT(parse_proc_pid("12a", 1234) == 0);
    EXPECT(parse_proc_pid("", 1234) == 0);
    EXPECT(parse_proc_pid("0", 1234) == 0);
    /* FNV-1a reference vector: a prime/xor flip breaks this. */
    EXPECT(fnv1a("a", 1) == 0xe40c292cU);
    EXPECT(fnv1a("", 0) == 2166136261U);
    postset();
    ENDCASE();
}

static void t_proc_escape(void)
{
    CASE("proc-escape");
    preset();
    EXPECT(fp_proc_escape_subpath("/proc/self/root") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/self/root/x") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/self/task/7/root") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/thread-self/root") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/123/root") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/self/cwd") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/self/fd/3") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/self/exe") == 1);
    EXPECT(fp_proc_escape_subpath("/proc/self/fdinfo/3") == 0);
    EXPECT(fp_proc_escape_subpath("/proc/x/root") == 0);
    EXPECT(fp_proc_escape_subpath("/proc/self/rooted") == 0);
    EXPECT(fp_proc_escape_subpath("/proc/self/task/x/root") == 0);
    EXPECT(fp_proc_escape_subpath("/etc/passwd") == 0);
    postset();
    ENDCASE();
}

static void t_magiclink_flags(void)
{
    CASE("magiclink-flags");
    char host[FP_PATH_MAX], guest[FP_PATH_MAX];
    int special = FP_SPECIAL_NONE;
    preset();
    EXPECT(fp_path_has_magiclink(NULL) == 0);
    EXPECT(fp_path_has_magiclink("/etc/passwd") == 0);
    EXPECT(fp_path_has_magiclink("/proc") == 0);
    EXPECT(fp_path_has_magiclink("/proc/self") == 1);
    EXPECT(fp_path_has_magiclink("/proc/self/status") == 1);
    EXPECT(fp_path_has_magiclink("/proc/thread-self/cwd") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/fd/3") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/task/123/fd/3") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/root") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/cwd/x") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/exe") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/mem") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/map_files") == 1);
    EXPECT(fp_path_has_magiclink("/proc/123/fdinfo/3") == 0);
    EXPECT(fp_path_has_magiclink("/proc/123/status") == 0);
    EXPECT(fp_path_has_magiclink("/proc/123/task/foo/fd/3") == 0);
    EXPECT(fp_path_has_magiclink("/proc/123/fd/") == 0);
    EXPECT(fp_path_has_magiclink("/proc/abc/fd/3") == 0);
    EXPECT(fp_path_has_magiclink("/dev/fd/3") == 1);
    EXPECT(fp_path_has_magiclink("/dev/fd") == 0);

    EXPECT(fp_translate_path_scoped_ex(
               FP_AT_FDCWD, "/proc/self/fd/3", 0, host, guest, &special,
               FP_XLATE_NO_MAGICLINKS | FP_XLATE_FD_REOPEN, ts, NULL) == -FP_ELOOP);
    EXPECT(fp_translate_path_scoped_ex(
               FP_AT_FDCWD, "/proc/self/status", 0, host, guest, &special,
               FP_XLATE_NO_SYMLINKS, ts, NULL) == -FP_ELOOP);
    EXPECT(fp_translate_path_scoped_ex(
               FP_AT_FDCWD, "/proclink", 1, host, guest, &special,
               FP_XLATE_NO_MAGICLINKS, ts, NULL) == -FP_ELOOP);
    EXPECT(fp_translate_path_scoped_ex(
               FP_AT_FDCWD, "/l", 0, host, guest, &special,
               FP_XLATE_NO_SYMLINKS, ts, NULL) == -FP_ELOOP);
    postset();
    ENDCASE();
}

static void t_guest_to_host(void)
{
    CASE("guest-to-host");
    char host[FP_PATH_MAX];
    preset();
    EXPECT(fp_guest_to_host("/", host) == 0);
    EXPECT_STREQ(host, "/r");
    EXPECT(fp_guest_to_host("/a", host) == 0);
    EXPECT_STREQ(host, "/r/a");
    /* Identity rootfs. */
    fp_strcpy(g_cfg->rootfs, "/");
    g_cfg->rootfs_len = 1;
    EXPECT(fp_guest_to_host("/a", host) == 0);
    EXPECT_STREQ(host, "/a");
    fp_strcpy(g_cfg->rootfs, "/r");
    g_cfg->rootfs_len = 2;
    /* Overflow at exactly FP_PATH_MAX. */
    {
        char g[FP_PATH_MAX];
        g[0] = '/';
        fp_memset(g + 1, 'a', sizeof(g) - 2);
        g[sizeof(g) - 1] = '\0';
        EXPECT(fp_guest_to_host(g, host) == -FP_ENAMETOOLONG);
    }
    /* First matching bind wins (binds are ordered longest-first by cfg). */
    g_cfg->nbinds = 2;
    fp_strcpy(g_cfg->binds[0].guest, "/data");
    fp_strcpy(g_cfg->binds[0].host, "/h/data");
    g_cfg->binds[0].glen = 5;
    g_cfg->binds[0].hlen = 7;
    fp_strcpy(g_cfg->binds[1].guest, "/data/sub");
    fp_strcpy(g_cfg->binds[1].host, "/h/sub2");
    g_cfg->binds[1].glen = 9;
    g_cfg->binds[1].hlen = 7;
    EXPECT(fp_guest_to_host("/data/x", host) == 0);
    EXPECT_STREQ(host, "/h/data/x");
    EXPECT(fp_guest_to_host("/data/sub/y", host) == 0);
    EXPECT_STREQ(host, "/h/data/sub/y");
    EXPECT(fp_guest_to_host("/data", host) == 0);
    EXPECT_STREQ(host, "/h/data");
    /* Guest "/" bind: rest is the whole path. */
    g_cfg->nbinds = 1;
    fp_strcpy(g_cfg->binds[0].guest, "/");
    fp_strcpy(g_cfg->binds[0].host, "/hr");
    g_cfg->binds[0].glen = 1;
    g_cfg->binds[0].hlen = 3;
    EXPECT(fp_guest_to_host("/x", host) == 0);
    EXPECT_STREQ(host, "/hr/x");
    /* Host "/" bind. */
    fp_strcpy(g_cfg->binds[0].guest, "/g");
    fp_strcpy(g_cfg->binds[0].host, "/");
    g_cfg->binds[0].glen = 2;
    g_cfg->binds[0].hlen = 1;
    EXPECT(fp_guest_to_host("/g/x", host) == 0);
    EXPECT_STREQ(host, "/x");
    EXPECT(stub_unexpected() == 0);
    postset();
    ENDCASE();
}

static void t_detranslate(void)
{
    CASE("detranslate");
    char guest[FP_PATH_MAX];
    preset();
    g_cfg->nbinds = 1;
    fp_strcpy(g_cfg->binds[0].guest, "/data");
    fp_strcpy(g_cfg->binds[0].host, "/h/data");
    g_cfg->binds[0].glen = 5;
    g_cfg->binds[0].hlen = 7;
    EXPECT(fp_detranslate_path("/h/data/x", guest) == 0);
    EXPECT_STREQ(guest, "/data/x");
    EXPECT(fp_detranslate_path("/h/data", guest) == 0);
    EXPECT_STREQ(guest, "/data");
    EXPECT(fp_detranslate_path("/r/y", guest) == 0);
    EXPECT_STREQ(guest, "/y");
    EXPECT(fp_detranslate_path("/r", guest) == 0);
    EXPECT_STREQ(guest, "/");
    EXPECT(fp_detranslate_path("/other", guest) == -FP_ENOENT);
    /* Longest host prefix wins. */
    g_cfg->nbinds = 2;
    fp_strcpy(g_cfg->binds[0].guest, "/a");
    fp_strcpy(g_cfg->binds[0].host, "/ha");
    g_cfg->binds[0].glen = 2;
    g_cfg->binds[0].hlen = 3;
    fp_strcpy(g_cfg->binds[1].guest, "/ab");
    fp_strcpy(g_cfg->binds[1].host, "/ha/sub");
    g_cfg->binds[1].glen = 3;
    g_cfg->binds[1].hlen = 7;
    EXPECT(fp_detranslate_path("/ha/sub/z", guest) == 0);
    EXPECT_STREQ(guest, "/ab/z");
    /* Rootfs ties a bind host: rootfs is preferred. */
    fp_strcpy(g_cfg->binds[1].guest, "/rr");
    fp_strcpy(g_cfg->binds[1].host, "/r");
    g_cfg->binds[1].glen = 3;
    g_cfg->binds[1].hlen = 2;
    EXPECT(fp_detranslate_path("/r/x", guest) == 0);
    EXPECT_STREQ(guest, "/x");
    /* Overflow in the guest tail. */
    {
        g_cfg->nbinds = 1;
        fp_strcpy(g_cfg->binds[0].guest, "/data");
        fp_strcpy(g_cfg->binds[0].host, "/h/data");
        g_cfg->binds[0].glen = 5;
        g_cfg->binds[0].hlen = 7;
        char h[FP_PATH_MAX + 64];
        fp_strcpy(h, "/h/data/");
        fp_memset(h + 8, 'a', sizeof(h) - 9);
        h[sizeof(h) - 1] = '\0';
        EXPECT(fp_detranslate_path(h, guest) == -FP_ENAMETOOLONG);
    }
    postset();
    ENDCASE();
}

static void t_vroot(void)
{
    CASE("vroot");
    char out[FP_PATH_MAX];
    preset();
    fp_virtual_root_set("/ch/");
    fp_virtual_root_get(out, sizeof(out));
    EXPECT_STREQ(out, "/ch"); /* trailing slash stripped */
    fp_vroot_strip("/ch/a", out, sizeof(out));
    EXPECT_STREQ(out, "/a");
    fp_vroot_strip("/ch", out, sizeof(out));
    EXPECT_STREQ(out, "/");
    fp_vroot_strip("/other", out, sizeof(out));
    EXPECT_STREQ(out, "/other");
    fp_virtual_root_set("");
    fp_virtual_root_get(out, sizeof(out));
    EXPECT_STREQ(out, "/");
    /* The walker prefixes absolute paths with the virtual root. */
    fp_virtual_root_set("/ch");
    {
        struct TRes r = tx(FP_AT_FDCWD, "/a", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/ch/a");
        EXPECT_STREQ(r.host, "/r/ch/a");
    }
    postset();
    ENDCASE();
}

static void t_cwd(void)
{
    CASE("cwd");
    char out[FP_PATH_MAX];
    preset();
    fp_cwd_set("/a/b");
    fp_cwd_get(out, sizeof(out));
    EXPECT_STREQ(out, "/a/b");
    /* Relative resolution against the guest cwd (fast path). */
    fp_cwd_set("/a");
    {
        struct TRes r = tx(FP_AT_FDCWD, "t", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/a/t");
        EXPECT_STREQ(r.host, "/r/a/t");
    }
    fp_cwd_set("/");
    {
        struct TRes r = tx(FP_AT_FDCWD, "t", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/t");
        EXPECT_STREQ(r.host, "/r/t");
    }
    postset();
    ENDCASE();
}

static void t_basic_errors(void)
{
    CASE("basic-errors");
    preset();
    {
        char h[FP_PATH_MAX], g[FP_PATH_MAX];
        int sp = -1;
        EXPECT(fp_translate_path_stat(FP_AT_FDCWD, NULL, 0, h, g, &sp, NULL,
                                      NULL, NULL, ts) == -FP_EFAULT);
        EXPECT(fp_translate_path_stat(FP_AT_FDCWD, "", 0, h, g, &sp, NULL,
                                      NULL, NULL, ts) == -FP_ENOENT);
    }
    {
        /* Exactly FP_PATH_MAX bytes: ENAMETOOLONG, not truncation. */
        char big[FP_PATH_MAX + 1];
        fp_memset(big, 'a', sizeof(big) - 1);
        big[0] = '/';
        big[sizeof(big) - 1] = '\0';
        struct TRes r = tx(FP_AT_FDCWD, big, 0);
        EXPECT(r.rc == -FP_ENAMETOOLONG);
    }
    {
        /* A 256-byte component is rejected by the walker. (Absolute clean
         * paths take the fast path, which defers basename validation to
         * the kernel at use time; dirfd-relative forces the walker.) */
        char c[300];
        fp_memset(c, 'x', 256);
        c[256] = '\0';
        EXPECT(tx(3, c, 0).rc == -FP_ENAMETOOLONG);
    }
    {
        /* 255-byte component is legal; missing final is not an error. */
        char c[300];
        c[0] = '/';
        fp_memset(c + 1, 'x', 255);
        c[256] = '\0';
        struct TRes r = tx(FP_AT_FDCWD, c, 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, c);
    }
    postset();
    ENDCASE();
}

static void t_root(void)
{
    CASE("root");
    preset();
    {
        struct TRes r = tx(FP_AT_FDCWD, "/", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/");
        /* Root input carries its trailing slash into the host path. */
        EXPECT_STREQ(r.host, "/r/");
    }
    postset();
    ENDCASE();
}

static void t_normalize(void)
{
    CASE("normalize");
    preset();
    {
        struct TRes r = tx(FP_AT_FDCWD, "/a//b/./c", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/a/b/c");
        EXPECT_STREQ(r.host, "/r/a/b/c");
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/a/b/../c", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/a/c");
        EXPECT_STREQ(r.host, "/r/a/c");
    }
    {
        /* ".." clamps at the guest root, never escapes above it. */
        struct TRes r = tx(FP_AT_FDCWD, "/../x", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/x");
        EXPECT_STREQ(r.host, "/r/x");
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/d/", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/d");
        EXPECT_STREQ(r.host, "/r/d/");
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/t/", 0);
        EXPECT(r.rc == -FP_ENOTDIR); /* trailing slash on a file */
    }
    {
        /* Trailing slash on a missing path still resolves (mkdir-style). */
        struct TRes r = tx(FP_AT_FDCWD, "/nope/", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/nope");
        EXPECT_STREQ(r.host, "/r/nope/");
    }
    EXPECT(stub_unexpected() == 0);
    postset();
    ENDCASE();
}

static void t_symlink(void)
{
    CASE("symlink");
    preset();
    {
        struct TRes r = tx(FP_AT_FDCWD, "/l", 1);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/t");
        EXPECT_STREQ(r.host, "/r/t");
        EXPECT(ts->l2s_hit == 0);
    }
    {
        /* readlinkat returns the byte count without terminating the buffer;
         * the walker must terminate it. Poison the scratch so a missing
         * terminator inherits stale bytes and breaks the guest result. */
        memset(ts->scratch2, 0x5A, 64);
        struct TRes r = tx(FP_AT_FDCWD, "/l", 1);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/t");
        EXPECT_STREQ(r.host, "/r/t");
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/l", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/l");
        EXPECT_STREQ(r.host, "/r/l");
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/abs", 1);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/b");
        EXPECT_STREQ(r.host, "/r/b");
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/loop", 1);
        EXPECT(r.rc == -FP_ELOOP);
    }
    {
        /* follow=1, missing final: stat state is reported, rc stays 0. */
        struct fp_stat st;
        int valid = -1, s_rc = 0;
        char h[FP_PATH_MAX], g[FP_PATH_MAX];
        int sp = -1;
        int rc = fp_translate_path_stat(FP_AT_FDCWD, "/a/zz9", 1, h, g, &sp,
                                        &st, &valid, &s_rc, ts);
        EXPECT(rc == 0);
        EXPECT(valid == 1);
        EXPECT(s_rc == -FP_ENOENT);
    }
    postset();
    ENDCASE();
}

static void t_mid_errors(void)
{
    CASE("mid-errors");
    preset();
    EXPECT(tx(FP_AT_FDCWD, "/t/x", 0).rc == -FP_ENOTDIR);
    EXPECT(tx(FP_AT_FDCWD, "/nope/x", 0).rc == -FP_ENOENT);
    EXPECT(tx(FP_AT_FDCWD, "/t/x", 1).rc == -FP_ENOTDIR);
    postset();
    ENDCASE();
}

static void t_dirfd(void)
{
    CASE("dirfd");
    preset();
    {
        /* fd 3 -> fake readlink -> /r/sub -> detranslated to /sub. */
        struct TRes r = tx(3, "x", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/sub/x");
        EXPECT_STREQ(r.host, "/r/sub/x");
    }
    {
        /* Absolute paths ignore dirfd. */
        struct TRes r = tx(3, "/a", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/a");
        EXPECT_STREQ(r.host, "/r/a");
    }
    {
        struct TRes r = tx(99, "x", 0);
        EXPECT(r.rc == -FP_ENOENT);
    }
    {
        /* A relative operand whose first component is "." or ".." is folded
         * lexically, so the descriptor itself must be a directory: a regular
         * file fd (or an O_PATH symlink fd) is ENOTDIR, as openat(2) says. */
        EXPECT(tx(4, "..", 0).rc == -FP_ENOTDIR);
        EXPECT(tx(4, ".", 0).rc == -FP_ENOTDIR);
        EXPECT(tx(4, "./x", 0).rc == -FP_ENOTDIR);
        EXPECT(tx(4, "../x", 0).rc == -FP_ENOTDIR);
        EXPECT(tx(5, "..", 0).rc == -FP_ENOTDIR);
        /* Invalid descriptor keeps EBADF, not the dead /proc entry's ENOENT. */
        EXPECT(tx(99, "..", 0).rc == -FP_EBADF);
    }
    {
        /* Directory dirfd positive controls: the validation must not disturb
         * legitimate "." / ".." folding. */
        struct TRes r = tx(3, ".", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/sub");
        EXPECT_STREQ(r.host, "/r/sub");
        r = tx(3, "./x", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/sub/x");
        EXPECT_STREQ(r.host, "/r/sub/x");
        r = tx(3, "..", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/");
        EXPECT_STREQ(r.host, "/r");
        r = tx(3, "../x", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/x");
        EXPECT_STREQ(r.host, "/r/x");
    }
    postset();
    ENDCASE();
}

static void t_l2s(void)
{
    CASE("l2s-flag");
    preset();
    {
        /* A followed link whose host target carries the -L shadow marker
         * sets l2s_hit: trap.c keys its stat/dents hardening off this bit,
         * so the shadow spelling never leaks into guest-visible results.
         * (guest_out itself is internal plumbing, not guest-visible.) */
        struct TRes r = tx(FP_AT_FDCWD, "/sh", 1);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.host, "/r/.fp.l2s.9");
        EXPECT(ts->l2s_hit == 1);
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/l", 1);
        EXPECT(r.rc == 0);
        EXPECT(ts->l2s_hit == 0);
    }
    postset();
    ENDCASE();
}

static void t_clean_fd(void)
{
    CASE("clean-fd");
    preset();
    {
        char h[FP_PATH_MAX], g[FP_PATH_MAX];
        int pfd = -2, pslot = -2;
        const char *base = 0;
        int rc = fp_translate_clean_fd(FP_AT_FDCWD, "/a/x", h, g, &pfd,
                                       &pslot, &base, ts);
        EXPECT(rc == 1);
        EXPECT_STREQ(g, "/a/x");
        EXPECT_STREQ(h, "/r/a/x");
        EXPECT(pfd > 0);
        EXPECT(pslot >= 0);
        EXPECT(base != 0 && fp_strcmp(base, "x") == 0);
        fp_fdcache_release(pslot);
        /* A second call reuses the cached pin. */
        int pfd2 = -2, pslot2 = -2;
        const char *base2 = 0;
        rc = fp_translate_clean_fd(FP_AT_FDCWD, "/a/x", h, g, &pfd2,
                                   &pslot2, &base2, ts);
        EXPECT(rc == 1);
        EXPECT(pfd2 == pfd);
        fp_fdcache_release(pslot2);
        /* Dropping the pin still leaves translation working. */
        fp_dircache_drop_fd("/a");
        pfd = -2;
        rc = fp_translate_clean_fd(FP_AT_FDCWD, "/a/x", h, g, &pfd, &pslot,
                                   &base, ts);
        EXPECT(rc == 1);
        EXPECT(pfd > 0);
        fp_fdcache_release(pslot);
    }
    {
        /* Unclean or unusable inputs decline without touching outputs. */
        char h[FP_PATH_MAX], g[FP_PATH_MAX];
        int pfd = -2, pslot = -2;
        const char *base = 0;
        EXPECT(fp_translate_clean_fd(FP_AT_FDCWD, "/a/../x", h, g, &pfd,
                                      &pslot, &base, ts) == 0);
        EXPECT(fp_translate_clean_fd(FP_AT_FDCWD, NULL, h, g, &pfd, &pslot,
                                      &base, ts) == 0);
        EXPECT(fp_translate_clean_fd(FP_AT_FDCWD, "", h, g, &pfd, &pslot,
                                      &base, ts) == 0);
        EXPECT(fp_translate_clean_fd(3, "x", h, g, &pfd, &pslot, &base,
                                      ts) == 0);
    }
    EXPECT(stub_unexpected() == 0);
    postset();
    ENDCASE();
}

static void t_bind_helpers(void)
{
    CASE("bind-helpers");
    preset();
    FpBind *b = g_cfg->binds;
    fp_strcpy(b[0].host, "/ro"); b[0].hlen = 3;
    fp_strcpy(b[0].guest, "/mnt"); b[0].glen = 4;
    b[0].ro = 1;
    fp_strcpy(b[1].host, "/rw"); b[1].hlen = 3;
    fp_strcpy(b[1].guest, "/mnt/rw"); b[1].glen = 7;
    b[1].ro = 0;
    g_cfg->nbinds = 2;

    EXPECT(fp_is_mountpoint("/") == 1);
    EXPECT(fp_is_mountpoint("/mnt") == 1);
    EXPECT(fp_is_mountpoint("/mnt/rw") == 1);
    EXPECT(fp_is_mountpoint("/mnt/x") == 0);
    EXPECT(fp_is_mountpoint("/mnt2") == 0);

    EXPECT(fp_host_is_ro_prefix("/ro") == 1);
    EXPECT(fp_host_is_ro_prefix("/ro/x") == 1);
    EXPECT(fp_host_is_ro_prefix("/rox") == 0);
    EXPECT(fp_host_is_ro_prefix("/rw/x") == 0);
    EXPECT(fp_host_is_ro_prefix("/") == 0);

    EXPECT(fp_guest_is_ro_bind("/mnt") == 1);
    EXPECT(fp_guest_is_ro_bind("/mnt/x") == 1);
    EXPECT(fp_guest_is_ro_bind("/mnt/rw") == 0);
    EXPECT(fp_guest_is_ro_bind("/mnt/rw/x") == 0);
    EXPECT(fp_guest_is_ro_bind("/mnt2") == 0);

    EXPECT(fp_guest_has_covering_bind("/mnt") == 1);
    EXPECT(fp_guest_has_covering_bind("/mnt/x") == 1);
    EXPECT(fp_guest_has_covering_bind("/mnt/rw/x") == 1);
    EXPECT(fp_guest_has_covering_bind("/mnt2") == 0);

    EXPECT(fp_is_virtual_bind_parent("/") == 0);
    EXPECT(fp_is_virtual_bind_parent("/mnt") == 1);
    EXPECT(fp_is_virtual_bind_parent("/mnt/rw") == 0);
    EXPECT(fp_is_virtual_bind_parent("/mnt2") == 0);
    postset();
    ENDCASE();
}

static void t_compat_shm(void)
{
    CASE("compat-shm");
    char host[FP_PATH_MAX];
    preset();
    g_cfg->android_compat = 1;
    fp_strcpy(g_cfg->shm_dir, "/s");
    EXPECT(fp_guest_to_host("/dev/shm/x", host) == 0);
    EXPECT_STREQ(host, "/s/x");
    EXPECT(fp_guest_to_host("/dev/shm", host) == 0);
    EXPECT_STREQ(host, "/s");
    g_cfg->android_compat = 0;
    EXPECT(fp_guest_to_host("/dev/shm/x", host) == 0);
    EXPECT_STREQ(host, "/r/dev/shm/x");
    postset();
    ENDCASE();
}

static void t_compat_guest(void)
{
    CASE("compat-guest");
    char out[FP_PATH_MAX];
    preset();
    fp_strcpy(g_cfg->shm_dir, "/s");
    EXPECT(fp_compat_guest_for_host("/proc/self/fd/3", out, sizeof(out)) != 0);
    EXPECT_STREQ(out, "/proc/self/fd/3");
    EXPECT(fp_compat_guest_for_host("/dev/pts/0", out, sizeof(out)) != 0);
    EXPECT_STREQ(out, "/dev/pts/0");
    EXPECT(fp_compat_guest_for_host("/apex/x", out, sizeof(out)) != 0);
    EXPECT(fp_compat_guest_for_host("/etc/x", out, sizeof(out)) == 0);
    EXPECT(fp_compat_guest_for_host("/s/abc", out, sizeof(out)) != 0);
    EXPECT_STREQ(out, "/dev/shm/abc");
    {
        char tiny[4];
        EXPECT(fp_compat_guest_for_host("/s/abc", tiny, sizeof(tiny)) == 0);
        EXPECT(fp_compat_guest_for_host("/proc/self/fd/3", tiny,
                                        sizeof(tiny)) == 0);
    }
    postset();
    ENDCASE();
}

static void t_compat_dev_whitelist(void)
{
    CASE("compat-dev-whitelist");
    preset();
    g_cfg->android_compat = 1;
    char host[FP_PATH_MAX];
    EXPECT(guest_dev_whitelist_host("/dev/null", host) == 1);
    EXPECT_STREQ(host, "/dev/null");
    EXPECT(guest_dev_whitelist_host("/dev/console", host) == 1);
    EXPECT_STREQ(host, "/dev/tty");
    EXPECT(guest_dev_whitelist_host("/dev/fd/3", host) == 1);
    EXPECT_STREQ(host, "/proc/self/fd/3");
    char longp[FP_PATH_MAX];
    fp_memcpy(longp, "/dev/fd/", 8);
    fp_memset(longp + 8, 'a', FP_PATH_MAX - 9);
    longp[FP_PATH_MAX - 1] = '\0';
    EXPECT(guest_dev_whitelist_host(longp, host) == -FP_ENAMETOOLONG);
    EXPECT(fp_guest_has_covering_bind("/dev/shm/x") == 0);
    postset();
    ENDCASE();
}

static void t_proc_special(void)
{
    CASE("proc-special");
    preset();
    fp_strcpy(g_state.guest_exe, "/bin/prog");
    {
        struct TRes r = tx(FP_AT_FDCWD, "/proc/self/exe", 0);
        EXPECT(r.rc == 0);
        EXPECT(r.special == FP_SPECIAL_PROC_EXE);
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/proc/self/exe", 1);
        EXPECT(r.rc == 0);
        EXPECT(r.special == FP_SPECIAL_NONE);
        EXPECT_STREQ(r.guest, "/bin/prog");
        EXPECT_STREQ(r.host, "/r/bin/prog");
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/proc/self/root", 0);
        EXPECT(r.rc == 0);
        EXPECT(r.special == FP_SPECIAL_PROC_ROOT);
    }
    {
        fp_cwd_set("/a");
        struct TRes r = tx(FP_AT_FDCWD, "/proc/self/cwd", 0);
        EXPECT(r.rc == 0);
        EXPECT(r.special == FP_SPECIAL_PROC_CWD);
    }
    {
        struct TRes r = tx(FP_AT_FDCWD, "/proc/self/fd/3", 0);
        EXPECT(r.rc == 0);
        EXPECT(r.special == FP_SPECIAL_PROC_FD);
        EXPECT_STREQ(r.host, "/proc/self/fd/3");
    }
    {
        /* A non-self pid is not special: ordinary missing path. */
        struct TRes r = tx(FP_AT_FDCWD, "/proc/123/root", 0);
        EXPECT(r.rc == -FP_ENOENT);
        EXPECT(r.special == FP_SPECIAL_NONE);
    }
    {
        /* /proc/<self>/root/<rest> re-enters the guest root. */
        struct TRes r = tx(FP_AT_FDCWD, "/proc/self/root/etc", 0);
        EXPECT(r.rc == 0);
        EXPECT_STREQ(r.guest, "/etc");
        EXPECT_STREQ(r.host, "/r/etc");
    }
    postset();
    ENDCASE();
}

static void t_proc_magic_scope(void)
{
    CASE("proc-magic-scope");
    char host[FP_PATH_MAX], guest[FP_PATH_MAX];
    int special = FP_SPECIAL_NONE;
    preset();
    fp_strcpy(g_state.guest_exe, "/bin/prog");
    fp_cwd_set("/");
    /* Direct BENEATH magic-link escapes are rejected in the walker. */
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/cwd", 1,
             host, guest, &special, 0U, ts, "/proc") == -FP_EXDEV);
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/exe", 1,
             host, guest, &special, 0U, ts, "/proc") == -FP_EXDEV);
    /* Escape-and-return must fail at the magic link, not at the final path. */
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD,
             "/proc/self/cwd/proc/self/status", 1,
             host, guest, &special, 0U, ts, "/proc") == -FP_EXDEV);
    /* No scope and a "/" scope keep the normal magic-link resolution. */
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/cwd", 1,
             host, guest, &special, 0U, ts, NULL) == 0);
    EXPECT_STREQ(guest, "/");
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/exe", 1,
             host, guest, &special, 0U, ts, "/") == 0);
    EXPECT_STREQ(guest, "/bin/prog");
    /* RESOLVE_IN_ROOT keeps its existing deferred/clamped behavior. */
    fp_cwd_set("/a");
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/cwd", 1,
             host, guest, &special, FP_XLATE_IN_ROOT, ts, "/proc") == 0);
    EXPECT_STREQ(guest, "/a");
    /* NO_MAGICLINKS still wins over the scope check. */
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/cwd", 1,
             host, guest, &special, FP_XLATE_NO_MAGICLINKS, ts, "/proc") == -FP_ELOOP);
    /* Target exactly equal to the scope is allowed (also with a
     * trailing-slash spelling of the scope). */
    fp_cwd_set("/proc");
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/cwd", 1,
             host, guest, &special, 0U, ts, "/proc") == 0);
    EXPECT_STREQ(guest, "/proc");
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/cwd", 1,
             host, guest, &special, 0U, ts, "/proc/") == 0);
    /* Sibling-prefix target is outside the scope. */
    fp_strcpy(g_state.guest_exe, "/procX/prog");
    EXPECT(fp_translate_path_scoped_ex(FP_AT_FDCWD, "/proc/self/exe", 1,
             host, guest, &special, 0U, ts, "/proc") == -FP_EXDEV);
    /* fd/N magic links share scope_magic_target; exercised at syscall
     * level by compat_matrix open2b fd codes (54-56). */
    postset();
    ENDCASE();
}

static char g_foreign_path[FP_PATH_MAX];

static void t_copy_scratch_scope(void)
{
    CASE("copy-scratch-scope");
    preset();
    FpScratch *foreign = fp_scratch_acquire();
    EXPECT(foreign != NULL);
    EXPECT(foreign != ts);
    uintptr_t a_ts = (uintptr_t)ts;
    uintptr_t a_fo = (uintptr_t)foreign;
    uintptr_t a_fp = (uintptr_t)g_foreign_path;
    uintptr_t lo = a_ts < a_fo ? a_ts : a_fo;
    if (a_fp < lo) lo = a_fp;
    uintptr_t e_ts = a_ts + sizeof(FpScratch);
    uintptr_t e_fo = a_fo + sizeof(FpScratch);
    uintptr_t e_fp = a_fp + sizeof(g_foreign_path);
    uintptr_t hi = e_ts > e_fo ? e_ts : e_fo;
    if (e_fp > hi) hi = e_fp;
    g_scratch_lo = lo;
    g_scratch_hi = hi;

    char h[FP_PATH_MAX], g[FP_PATH_MAX];
    int sp = -1;
    /* Another slot's live buffer is not the current slot: must go through
     * copy_from_guest, so an injected copy fault surfaces as -EFAULT. */
    fp_strcpy(foreign->scratch, "/a/x");
    stub_copy_from_guest_fail_range((uintptr_t)foreign->scratch,
                                    (uintptr_t)foreign->scratch + 5);
    int rc = fp_translate_path_stat(FP_AT_FDCWD, foreign->scratch, 0, h, g,
                                    &sp, NULL, NULL, NULL, ts);
    EXPECT(rc == -FP_EFAULT);
    EXPECT(stub_copy_from_guest_calls() > 0);
    stub_copy_from_guest_fail_range(0, 0);

    /* An address inside the old pool bounds but outside every current-slot
     * buffer must also take copy_from_guest, not a direct memcpy. */
    fp_memcpy(g_foreign_path, "/a/x", 5);
    int before = stub_copy_from_guest_calls();
    stub_copy_from_guest_fail_range((uintptr_t)g_foreign_path,
                                    (uintptr_t)g_foreign_path + 5);
    rc = fp_translate_path_stat(FP_AT_FDCWD, g_foreign_path, 0, h, g, &sp,
                                NULL, NULL, NULL, ts);
    EXPECT(rc == -FP_EFAULT);
    EXPECT(stub_copy_from_guest_calls() > before);
    stub_copy_from_guest_fail_range(0, 0);

    /* Positive control: a path staged in the current slot's valid buffer
     * still uses the fast memcpy (no copy_from_guest call at all). */
    fp_strcpy(ts->scratch, "/a/x");
    stub_copy_from_guest_fail_range((uintptr_t)ts->scratch,
                                    (uintptr_t)ts->scratch + 5);
    int before2 = stub_copy_from_guest_calls();
    rc = fp_translate_path_stat(FP_AT_FDCWD, ts->scratch, 0, h, g, &sp,
                                NULL, NULL, NULL, ts);
    EXPECT(rc == 0);
    EXPECT_STREQ(h, "/r/a/x");
    EXPECT(stub_copy_from_guest_calls() == before2);
    stub_copy_from_guest_fail_range(0, 0);

    fp_scratch_release(foreign);
    g_scratch_lo = g_scratch_hi = 0;
    postset();
    ENDCASE();
}

struct open_log_ent {
    int dirfd;
    char path[128];
};
static struct open_log_ent olog[32];
static int olog_n;
static fp_gate_t olog_base;

static long olog_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    if (nr == FP_NR_openat && olog_n < 32) {
        olog[olog_n].dirfd = (int)a0;
        snprintf(olog[olog_n].path, sizeof(olog[olog_n].path), "%s",
                 (const char *)a1);
        olog_n++;
    }
    return olog_base(a0, a1, a2, a3, a4, a5, nr);
}

static void t_dir_open_base(void)
{
    CASE("dir-open-base");
    preset();
    olog_n = 0;
    olog_base = g_fp_gate;
    g_fp_gate = olog_gate;

    /* Rootfs base is opened once at AT_FDCWD, then only the tail is walked. */
    long fd = verified_dir_open("/r/a/b");
    EXPECT(fd >= 0);
    if (fd >= 0) fp_sc1(FP_NR_close, fd);
    EXPECT(olog_n == 3);
    if (olog_n >= 3) {
        EXPECT(olog[0].dirfd == FP_AT_FDCWD);
        EXPECT_STREQ(olog[0].path, "/r");
        EXPECT_STREQ(olog[1].path, "a");
        EXPECT_STREQ(olog[2].path, "b");
    }

    /* Longest matching bind host wins over the rootfs base. */
    g_cfg->nbinds = 1;
    fp_strcpy(g_cfg->binds[0].host, "/r/a");
    g_cfg->binds[0].hlen = 4;
    fp_strcpy(g_cfg->binds[0].guest, "/x");
    g_cfg->binds[0].glen = 2;
    olog_n = 0;
    fd = verified_dir_open("/r/a/b");
    EXPECT(fd >= 0);
    if (fd >= 0) fp_sc1(FP_NR_close, fd);
    EXPECT(olog_n == 2);
    if (olog_n >= 2) {
        EXPECT(olog[0].dirfd == FP_AT_FDCWD);
        EXPECT_STREQ(olog[0].path, "/r/a");
        EXPECT_STREQ(olog[1].path, "b");
    }

    /* Component boundary: /r/a must not match /r/a2. */
    olog_n = 0;
    fd = verified_dir_open("/r/a2/b");
    EXPECT(fd < 0);
    EXPECT(olog_n >= 1);
    if (olog_n >= 1) {
        EXPECT(olog[0].dirfd == FP_AT_FDCWD);
        EXPECT_STREQ(olog[0].path, "/r");
    }

    /* File bind base fails O_DIRECTORY and the next candidate is tried. */
    fp_strcpy(g_cfg->binds[0].host, "/r/t");
    g_cfg->binds[0].hlen = 4;
    olog_n = 0;
    fd = verified_dir_open("/r/t");
    EXPECT(fd < 0);
    EXPECT(olog_n >= 2);
    if (olog_n >= 2) {
        EXPECT_STREQ(olog[0].path, "/r/t");
        EXPECT_STREQ(olog[1].path, "/r");
    }

    /* Defensive tail rejection: "." and ".." are refused (normalized host
     * paths never contain them). */
    olog_n = 0;
    EXPECT(verified_dir_open("/r/./a") == -FP_EINVAL);
    EXPECT(olog_n == 1);
    olog_n = 0;
    EXPECT(verified_dir_open("/r/a/../b") == -FP_EINVAL);
    EXPECT(olog_n == 2);

    /* Multiple separators are skipped as before. */
    fd = verified_dir_open("/r//a");
    EXPECT(fd >= 0);
    if (fd >= 0) fp_sc1(FP_NR_close, fd);

    g_fp_gate = olog_base;
    postset();
    ENDCASE();
}

static void t_dir_epoch_local(void)
{
    CASE("dir-epoch-local");
    preset();
    char host[FP_PATH_MAX];
    /* Force the local fallback epoch (runtime mapping unavailable). */
    g_dir_epoch_shm = NULL;
    g_dir_epoch_state = 3;
    dircache_store("/a", 2, "/r/a");
    EXPECT(dircache_lookup("/a", 2, host) == 0);

    /* The store was a no-op: no entry appears when shared mode returns. */
    g_dir_epoch_shm = &test_epoch_word;
    g_dir_epoch_state = 2;
    EXPECT(dircache_lookup("/a", 2, host) == 0);
    dircache_store("/a", 2, "/r/a");
    EXPECT(dircache_lookup("/a", 2, host) == 1);
    EXPECT_STREQ(host, "/r/a");

    /* Local mode: pins are disabled; the caller keeps ownership of the
     * borrowed verified fd (it must stay open). */
    g_dir_epoch_shm = NULL;
    g_dir_epoch_state = 3;
    int pslot = -5;
    EXPECT(fdcache_pin("/a", 2, "/r/a", 3, &pslot) == -1);
    EXPECT(pslot == -1);
    struct fp_stat st;
    EXPECT(fp_sc2(FP_NR_fstat, 3, (long)&st) == 0);

    /* Translation stays correct through the non-pinned path. */
    char h[FP_PATH_MAX], g[FP_PATH_MAX];
    int pfd = -2;
    const char *base = "sentinel";
    int rc = fp_translate_clean_fd(FP_AT_FDCWD, "/a/x", h, g, &pfd, &pslot,
                                   &base, ts);
    EXPECT(rc == 1);
    EXPECT_STREQ(h, "/r/a/x");
    EXPECT_STREQ(g, "/a/x");
    EXPECT(pfd == -1);
    EXPECT(pslot == -1);
    EXPECT(base == NULL);
    postset();
    ENDCASE();
}

int main(void)
{
    stubs_reset_cfg();
    t_compact();
    t_prefix_pop_pid();
    t_proc_escape();
    t_magiclink_flags();
    t_guest_to_host();
    t_detranslate();
    t_vroot();
    t_cwd();
    t_basic_errors();
    t_root();
    t_normalize();
    t_symlink();
    t_mid_errors();
    t_dirfd();
    t_l2s();
    t_clean_fd();
    t_dir_open_base();
    t_dir_epoch_local();
    t_bind_helpers();
    t_compat_shm();
    t_compat_dev_whitelist();
    t_compat_guest();
    t_proc_special();
    t_proc_magic_scope();
    t_copy_scratch_scope();
    SUMMARY("path");
}
