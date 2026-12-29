/* Logic-level unit tests for src/l2s.c.
 *
 * src/l2s.c is #included so the fd verdict cache, target/base/marker
 * classification, resolve-path helpers and the GC sweep are exercised
 * directly.  Link2symlink conversion itself (l2s_convert_and_link) is
 * driven through a fake syscall gate here only for the GC side; the
 * conversion syscall sequence and rollback paths need real host filesystem
 * behaviour and remain covered by the integration suites.
 */
#include "unit.h"
#include "stubs.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../src/l2s.c"

/* Guest->host mapping for the absolute-target resolve case. */
int fp_guest_to_host(const char *guest_path, char *host_out)
{
    if (!guest_path || strncmp(guest_path, "/g/", 3) != 0)
        return -1;
    int n = snprintf(host_out, FP_PATH_MAX, "/h/%s", guest_path + 3);
    if (n < 0 || n >= FP_PATH_MAX)
        return -1;
    return 0;
}

/* ---- fake directory / syscall gate for l2s_gc_for_target ---- */
#define L2S_DIR_MAX 16
struct L2sEntry {
    char name[64];
    unsigned char type;
    int has_target;
    char target[128];
};
static struct L2sEntry l2s_entries[L2S_DIR_MAX];
static int l2s_nentries;
static int l2s_marker_present;
static int l2s_open_fail;
static int l2s_getdents_fail;
static int l2s_bad_reclen;
static int l2s_served;
static int l2s_newfstatat_calls;
static int l2s_open_calls;
static int l2s_close_calls;
static int l2s_getdents_calls;
static int l2s_readlink_calls;
static int l2s_unlink_calls;
static char l2s_stat_path[256];
static char l2s_opened_path[256];
static char l2s_unlinked_path[256];

static void l2s_fs_reset(void)
{
    memset(l2s_entries, 0, sizeof(l2s_entries));
    l2s_nentries = 0;
    l2s_marker_present = 0;
    l2s_open_fail = 0;
    l2s_getdents_fail = 0;
    l2s_bad_reclen = 0;
    l2s_served = 0;
    l2s_newfstatat_calls = 0;
    l2s_open_calls = 0;
    l2s_close_calls = 0;
    l2s_getdents_calls = 0;
    l2s_readlink_calls = 0;
    l2s_unlink_calls = 0;
    l2s_stat_path[0] = '\0';
    l2s_opened_path[0] = '\0';
    l2s_unlinked_path[0] = '\0';
}

static void l2s_add_entry(const char *name, unsigned char type,
                          const char *target)
{
    struct L2sEntry *e = &l2s_entries[l2s_nentries++];
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->type = type;
    if (target) {
        e->has_target = 1;
        snprintf(e->target, sizeof(e->target), "%s", target);
    }
}

static long l2s_gc_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                        long nr)
{
    (void)a0;
    (void)a4;
    (void)a5;
    switch (nr) {
    case FP_NR_newfstatat:
        l2s_newfstatat_calls++;
        snprintf(l2s_stat_path, sizeof(l2s_stat_path), "%s", (const char *)a1);
        if (!l2s_marker_present)
            return -FP_ENOENT;
        memset((void *)a2, 0, sizeof(struct fp_stat));
        ((struct fp_stat *)a2)->st_mode = FP_S_IFREG | 0644;
        return 0;
    case FP_NR_openat:
        l2s_open_calls++;
        snprintf(l2s_opened_path, sizeof(l2s_opened_path), "%s",
                 (const char *)a1);
        return l2s_open_fail ? -FP_EACCES : 77;
    case FP_NR_getdents64: {
        l2s_getdents_calls++;
        if (l2s_getdents_fail)
            return -FP_EIO;
        if ((int)a0 != 77)
            return -FP_EBADF;
        if (l2s_served)
            return 0;
        l2s_served = 1;
        if (l2s_bad_reclen) {
            unsigned char *b = (unsigned char *)a1;
            memset(b, 0, 20);
            b[16] = 0; /* d_reclen = 0 */
            b[18] = 8; /* d_type = DT_REG */
            return 20;
        }
        unsigned char *b = (unsigned char *)a1;
        size_t cap = (size_t)a2;
        size_t off = 0;
        for (int i = 0; i < l2s_nentries; i++) {
            size_t nlen = strlen(l2s_entries[i].name);
            size_t rl = (19 + nlen + 1 + 7) & ~(size_t)7;
            if (off + rl > cap)
                return -FP_EINVAL;
            memset(b + off, 0, rl);
            struct fp_linux_dirent64 *de =
                (struct fp_linux_dirent64 *)(void *)(b + off);
            de->d_ino = (uint64_t)(i + 1);
            de->d_reclen = (unsigned short)rl;
            de->d_type = l2s_entries[i].type;
            memcpy(b + off + 19, l2s_entries[i].name, nlen + 1);
            off += rl;
        }
        return (long)off;
    }
    case FP_NR_readlinkat:
        l2s_readlink_calls++;
        if ((int)a0 != 77)
            return -FP_EBADF;
        for (int i = 0; i < l2s_nentries; i++) {
            if (!l2s_entries[i].has_target)
                continue;
            if (strcmp(l2s_entries[i].name, (const char *)a1) != 0)
                continue;
            size_t n = strlen(l2s_entries[i].target);
            if (n > (size_t)a3)
                n = (size_t)a3;
            memcpy((void *)a2, l2s_entries[i].target, n);
            return (long)n;
        }
        return -FP_ENOENT;
    case FP_NR_close:
        l2s_close_calls++;
        return 0;
    case FP_NR_unlinkat:
        l2s_unlink_calls++;
        snprintf(l2s_unlinked_path, sizeof(l2s_unlinked_path), "%s",
                 (const char *)a1);
        return 0;
    default:
        return -FP_ENOSYS;
    }
}

/* ---- fd verdict cache helpers ---- */
static void fd_arrays_fill(uint64_t v)
{
    for (uint32_t w = 0; w < FP_L2S_FD_WORDS; w++) {
        g_l2s_fd_known[w] = v;
        g_l2s_fd_is[w] = v;
    }
}

static int fd_bit(const uint64_t *a, long fd)
{
    if (fd < 0 || fd >= FP_L2S_FD_MAX)
        return -1;
    return (int)((a[fd >> 6] >> ((uint32_t)fd & 63U)) & 1ULL);
}

static int fd_cache_count(void)
{
    int n = 0;
    for (long fd = 0; fd < FP_L2S_FD_MAX; fd++)
        n += fd_bit(g_l2s_fd_known, fd);
    return n;
}

static void t_fd_clear_single(void)
{
    CASE("fd-clear-single");
    fd_arrays_fill(~0ULL);
    l2s_fd_clear(5);
    EXPECT(fd_bit(g_l2s_fd_known, 5) == 0);
    EXPECT(fd_bit(g_l2s_fd_is, 5) == 0);
    EXPECT(fd_bit(g_l2s_fd_known, 4) == 1);
    EXPECT(fd_bit(g_l2s_fd_known, 6) == 1);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX - 1);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear(63);
    l2s_fd_clear(64);
    EXPECT(fd_bit(g_l2s_fd_known, 62) == 1);
    EXPECT(fd_bit(g_l2s_fd_known, 63) == 0);
    EXPECT(fd_bit(g_l2s_fd_known, 64) == 0);
    EXPECT(fd_bit(g_l2s_fd_known, 65) == 1);
    EXPECT(fd_bit(g_l2s_fd_is, 63) == 0);
    EXPECT(fd_bit(g_l2s_fd_is, 64) == 0);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX - 2);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear(-1);
    l2s_fd_clear(FP_L2S_FD_MAX);
    l2s_fd_clear(FP_L2S_FD_MAX + 10);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX);

    l2s_fd_clear_all();
    EXPECT(fd_cache_count() == 0);
    for (uint32_t w = 0; w < FP_L2S_FD_WORDS; w++)
        EXPECT(g_l2s_fd_is[w] == 0ULL);
    ENDCASE();
}

static void t_fd_clear_range(void)
{
    CASE("fd-clear-range");
    fd_arrays_fill(~0ULL);
    l2s_fd_clear_range(60, 70);
    for (long fd = 0; fd < 128; fd++) {
        int want = (fd < 60 || fd > 70);
        EXPECT(fd_bit(g_l2s_fd_known, fd) == want);
        EXPECT(fd_bit(g_l2s_fd_is, fd) == want);
    }
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX - 11);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear_range(63, 64);
    EXPECT(fd_bit(g_l2s_fd_known, 62) == 1);
    EXPECT(fd_bit(g_l2s_fd_known, 63) == 0);
    EXPECT(fd_bit(g_l2s_fd_known, 64) == 0);
    EXPECT(fd_bit(g_l2s_fd_known, 65) == 1);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX - 2);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear_range(FP_L2S_FD_MAX - 1, FP_L2S_FD_MAX + 5);
    EXPECT(fd_bit(g_l2s_fd_known, FP_L2S_FD_MAX - 2) == 1);
    EXPECT(fd_bit(g_l2s_fd_known, FP_L2S_FD_MAX - 1) == 0);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX - 1);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear_range(FP_L2S_FD_MAX, FP_L2S_FD_MAX + 100);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear_range(200, 100);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear_range(0, 0);
    EXPECT(fd_bit(g_l2s_fd_known, 0) == 0);
    EXPECT(fd_bit(g_l2s_fd_is, 0) == 0);
    EXPECT(fd_bit(g_l2s_fd_known, 1) == 1);
    EXPECT(fd_cache_count() == FP_L2S_FD_MAX - 1);

    fd_arrays_fill(~0ULL);
    l2s_fd_clear_range(0, FP_L2S_FD_MAX - 1);
    EXPECT(fd_cache_count() == 0);
    ENDCASE();
}

static void t_local_base_markers(void)
{
    CASE("local-base-markers");
    EXPECT(l2s_local_base("./.fp.l2s.123.1") == 1);
    EXPECT(l2s_local_base("./.fp.l2s.1") == 1);
    EXPECT(l2s_local_base("./.fp.l2s.x.123.1") == 0);
    EXPECT(l2s_local_base("./.fp.l2s.123.1.x") == 0);
    EXPECT(l2s_local_base("./.fp.l2s.x") == 0);
    EXPECT(l2s_local_base("./.fp.l2s..x") == 0);
    EXPECT(l2s_local_base("./.fp.l2s.x.x") == 0);
    EXPECT(l2s_local_base("./.fp.l2s.123.1.xs") == 1);
    EXPECT(l2s_local_base("./.fp.l2s") == 0);
    EXPECT(l2s_local_base(".fp.l2s.1") == 0);
    EXPECT(l2s_local_base("/.fp.l2s.1") == 0);
    EXPECT(l2s_local_base("/g/.fp.l2s.1") == 0);
    EXPECT(l2s_local_base("x./.fp.l2s.1") == 0);
    EXPECT(l2s_local_base("./.fp.l2s.") == 1);
    EXPECT(l2s_local_base("") == 0);
    EXPECT(l2s_local_base(NULL) == 0);
    ENDCASE();

    CASE("rmdir-removable-names");
    EXPECT(l2s_rmdir_removable(".fp.l2s.123") == 1);
    EXPECT(l2s_rmdir_removable(".fp.l2s.") == 1);
    EXPECT(l2s_rmdir_removable(".fp.l2s.abc.def") == 1);
    EXPECT(l2s_rmdir_removable(".fp.l2s.x.123") == 0);
    EXPECT(l2s_rmdir_removable(".fp.l2s.123.x") == 0);
    EXPECT(l2s_rmdir_removable(".fp.l2s.x") == 0);
    EXPECT(l2s_rmdir_removable(".fp.l2s.x.") == 0);
    EXPECT(l2s_rmdir_removable(".fp.l2s") == 0);
    EXPECT(l2s_rmdir_removable("x.fp.l2s.1") == 0);
    EXPECT(l2s_rmdir_removable(".fp.l2s..x") == 0);
    EXPECT(l2s_rmdir_removable("other") == 0);
    EXPECT(l2s_rmdir_removable("") == 0);
    ENDCASE();
}

static void t_resolve_target(void)
{
    CASE("resolve-target");
    char out[FP_PATH_MAX];
    memset(out, 'Z', sizeof(out));

    EXPECT(l2s_resolve_target("/tmp/d/lnk", "./.fp.l2s.123.1", out) == 0);
    EXPECT(strcmp(out, "/tmp/d/./.fp.l2s.123.1") == 0);

    EXPECT(l2s_resolve_target("/lnk", "./.fp.l2s.1", out) == 0);
    EXPECT(strcmp(out, "/./.fp.l2s.1") == 0);

    EXPECT(l2s_resolve_target("/", "./.fp.l2s.1", out) == 0);
    EXPECT(strcmp(out, "/./.fp.l2s.1") == 0);

    EXPECT(l2s_resolve_target("lnk", "./.fp.l2s.1", out) == -1);
    EXPECT(l2s_resolve_target("/tmp/d/lnk", NULL, out) == -1);
    EXPECT(l2s_resolve_target("/tmp/d/lnk", "", out) == -1);
    EXPECT(l2s_resolve_target("/tmp/d/lnk", "./.fp.l2s", out) == -1);
    EXPECT(l2s_resolve_target("/tmp/d/lnk", "other", out) == -1);

    EXPECT(l2s_resolve_target("/tmp/d/lnk", "/g/work/.fp.l2s.55", out) == 0);
    EXPECT(strcmp(out, "/h/work/.fp.l2s.55") == 0);

    EXPECT(l2s_resolve_target("/tmp/d/lnk", "/g/work/file", out) == -1);
    EXPECT(l2s_resolve_target("/tmp/d/lnk", "/bad/.fp.l2s.55", out) == -1);
    EXPECT(l2s_resolve_target("/tmp/d/lnk", "/.fp.l2s.55", out) == -1);

    static char long_link[FP_PATH_MAX + 16];
    memset(long_link, 'a', sizeof(long_link));
    long_link[0] = '/';
    long_link[4080] = '/';
    long_link[4081] = 'l';
    long_link[4082] = '\0';
    EXPECT(l2s_resolve_target(long_link, "./.fp.l2s.123.1", out) == -1);
    ENDCASE();
}

static void gc_prep(void)
{
    l2s_fs_reset();
    g_fp_gate = l2s_gc_gate;
}

static void t_gc_sweep(void)
{
    static FpScratch s;
    memset(&s, 0, sizeof(s));

    CASE("gc-marker-pins-backing");
    gc_prep();
    l2s_marker_present = 1;
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_newfstatat_calls == 1);
    EXPECT(strcmp(l2s_stat_path, "/dir/.fp.l2s.123.1.x") == 0);
    EXPECT(l2s_open_calls == 0);
    EXPECT(l2s_readlink_calls == 0);
    EXPECT(l2s_unlink_calls == 0);
    ENDCASE();

    CASE("gc-live-symlink-pins-backing");
    gc_prep();
    l2s_add_entry(".", 4, NULL);
    l2s_add_entry("..", 4, NULL);
    l2s_add_entry("regular", 8, NULL);
    l2s_add_entry("other", 10, "./.fp.l2s.999.1");
    l2s_add_entry("keep", 10, "./.fp.l2s.123.1");
    l2s_add_entry("after", 10, "./.fp.l2s.123.1");
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_newfstatat_calls == 1);
    EXPECT(l2s_open_calls == 1);
    EXPECT(strcmp(l2s_opened_path, "/dir") == 0);
    EXPECT(l2s_getdents_calls == 1);
    EXPECT(l2s_readlink_calls == 2);
    EXPECT(l2s_close_calls == 1);
    EXPECT(l2s_unlink_calls == 0);
    ENDCASE();

    CASE("gc-unknown-type-symlink-pins");
    gc_prep();
    l2s_add_entry("unk", 0, "./.fp.l2s.123.1");
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_readlink_calls == 1);
    EXPECT(l2s_unlink_calls == 0);
    EXPECT(l2s_close_calls == 1);
    ENDCASE();

    CASE("gc-stale-backing-removed");
    gc_prep();
    l2s_add_entry("regular", 8, NULL);
    l2s_add_entry("other", 10, "./.fp.l2s.999.1");
    l2s_add_entry("unreadable", 10, NULL);
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_unlink_calls == 1);
    EXPECT(strcmp(l2s_unlinked_path, "/dir/.fp.l2s.123.1") == 0);
    EXPECT(l2s_close_calls == 1);
    ENDCASE();

    CASE("gc-empty-dir-removes-backing");
    gc_prep();
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_unlink_calls == 1);
    EXPECT(strcmp(l2s_unlinked_path, "/dir/.fp.l2s.123.1") == 0);
    ENDCASE();

    CASE("gc-root-link-host");
    gc_prep();
    l2s_gc_for_target(&s, "/link", "./.fp.l2s.123.1");
    EXPECT(l2s_open_calls == 1);
    EXPECT(strcmp(l2s_opened_path, "/") == 0);
    EXPECT(l2s_unlink_calls == 1);
    EXPECT(strstr(l2s_unlinked_path, ".fp.l2s.123.1") != NULL);
    ENDCASE();

    CASE("gc-after-unlink-marker-pins");
    gc_prep();
    l2s_marker_present = 1;
    snprintf(s.host1, sizeof(s.host1), "%s", "/dir/link");
    snprintf(s.host2, sizeof(s.host2), "%s", "./.fp.l2s.77.2");
    l2s_gc_after_unlink(&s);
    EXPECT(l2s_newfstatat_calls == 1);
    EXPECT(strcmp(l2s_stat_path, "/dir/.fp.l2s.77.2.x") == 0);
    EXPECT(l2s_open_calls == 0);
    EXPECT(l2s_unlink_calls == 0);
    ENDCASE();

    CASE("gc-nonlocal-and-malformed-targets");
    gc_prep();
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.x.123.1");
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1.x");
    l2s_gc_for_target(&s, "/dir/link", "/g/.fp.l2s.123.1");
    l2s_gc_for_target(&s, "link", "./.fp.l2s.123.1");
    l2s_gc_for_target(&s, "/dir/link", NULL);
    EXPECT(l2s_newfstatat_calls == 0);
    EXPECT(l2s_open_calls == 0);
    EXPECT(l2s_unlink_calls == 0);
    ENDCASE();

    CASE("gc-open-failure-keeps-backing");
    gc_prep();
    l2s_open_fail = 1;
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_open_calls == 1);
    EXPECT(l2s_unlink_calls == 0);
    EXPECT(l2s_close_calls == 0);
    ENDCASE();

    CASE("gc-getdents-error-keeps-backing");
    gc_prep();
    l2s_getdents_fail = 1;
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_getdents_calls == 1);
    EXPECT(l2s_unlink_calls == 0);
    EXPECT(l2s_close_calls == 1);
    ENDCASE();

    CASE("gc-malformed-dirent-keeps-backing");
    gc_prep();
    l2s_bad_reclen = 1;
    l2s_gc_for_target(&s, "/dir/link", "./.fp.l2s.123.1");
    EXPECT(l2s_getdents_calls >= 1);
    EXPECT(l2s_unlink_calls == 0);
    EXPECT(l2s_close_calls == 1);
    ENDCASE();

    CASE("gc-after-unlink-wrapper");
    gc_prep();
    snprintf(s.host1, sizeof(s.host1), "%s", "/dir/link");
    snprintf(s.host2, sizeof(s.host2), "%s", "./.fp.l2s.77.2");
    l2s_gc_after_unlink(&s);
    EXPECT(l2s_unlink_calls == 1);
    EXPECT(strcmp(l2s_unlinked_path, "/dir/.fp.l2s.77.2") == 0);
    ENDCASE();
}

int main(void)
{
    g_fp_gate = l2s_gc_gate;
    t_fd_clear_single();
    t_fd_clear_range();
    t_local_base_markers();
    t_resolve_target();
    t_gc_sweep();
    SUMMARY("l2s");
}
