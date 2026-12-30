/* Logic-level tests for src/sock_unix.c (abstract AF_UNIX names; #included
 * for statics; links stubs.c + nr_policy.c, minimal path/overlay doubles). */
#include "unit.h"
#include "stubs.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../src/sock_unix.c"

/* Path / RO / overlay functions referenced by the non-abstract branches. */
static const char *g_test_host = NULL;
static long g_test_bind_rc = 0;
static int g_test_dircache_inv = 0;

int fp_translate_path(int dirfd, const char *user_path, int follow_final,
                      char *host_out, char *guest_out, int *special_out,
                      FpScratch *s)
{
    (void)dirfd; (void)user_path; (void)follow_final; (void)special_out; (void)s;
    if (!g_test_host) return -FP_ENOSYS;
    fp_strcpy(host_out, g_test_host);
    if (guest_out) fp_strcpy(guest_out, "/sock");
    return 0;
}

void fp_dircache_invalidate(void) { g_test_dircache_inv++; }

static long test_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    if (nr == FP_NR_bind) return g_test_bind_rc;
    return -FP_ENOSYS;
}

int fp_detranslate_path(const char *host_path, char *guest_out)
{
    (void)host_path; (void)guest_out;
    return -FP_ENOENT;
}

int fp_overlay_clear_whiteout(const char *guest)
{
    (void)guest;
    return 0;
}

void guest_fd_forget(int fd) { (void)fd; }

int dac_override_eligible(const char *host, const char *guest)
{
    (void)host; (void)guest;
    return 0;
}
int dac_parent_widen(const char *host, char *parent, size_t cap,
                     uint32_t *orig, uint64_t *dev_out, uint64_t *ino_out)
{
    (void)host; (void)parent; (void)cap; (void)orig;
    (void)dev_out; (void)ino_out;
    return 0;
}
void dac_parent_restore_w(const char *parent, uint32_t orig, int w,
                          uint64_t dev, uint64_t ino)
{
    (void)parent; (void)orig; (void)w; (void)dev; (void)ino;
}

long ro_deny(const char *guest) { (void)guest; return 0; }
void ro_ino_add(long fd) { (void)fd; }
int fd_guest_ro(long fd, FpScratch *s) { (void)fd; (void)s; return 0; }

static void setup(void)
{
    stubs_reset_cfg();
    fp_strcpy(g_cfg->rootfs, "/r");
    g_cfg->rootfs_len = 2;
    g_cfg->isolate_abstract = 1;
}

static void make_abstract(struct fp_sockaddr_un *sa, const char *name,
                          long *addrlen)
{
    size_t n = strlen(name);
    memset(sa, 0, sizeof(*sa));
    sa->sun_family = FP_AF_UNIX;
    sa->sun_path[0] = '\0';
    memcpy(sa->sun_path + 1, name, n);
    *addrlen = (long)(2 + 1 + n);
}

int main(void)
{
    CASE("guest_abstract_name validates abstract sockaddrs");
    setup();
    struct fp_sockaddr_un sa;
    long alen = 0;
    size_t nlen = 0;
    make_abstract(&sa, "sock", &alen);
    EXPECT(guest_abstract_name(&sa, alen, &nlen) == 1);
    EXPECT(nlen == 4);
    EXPECT(guest_abstract_name(NULL, alen, &nlen) == 0);
    EXPECT(guest_abstract_name(&sa, 3, &nlen) == 0);
    sa.sun_family = 2; /* AF_INET */
    EXPECT(guest_abstract_name(&sa, alen, &nlen) == 0);
    make_abstract(&sa, "/path", &alen);
    sa.sun_path[0] = '/';
    EXPECT(guest_abstract_name(&sa, alen, &nlen) == 0);
    ENDCASE();

    CASE("prepare_abstract_addr tags and round-trips");
    setup();
    static FpScratch scratch;
    memset(&scratch, 0, sizeof(scratch));
    make_abstract(&sa, "report-1", &alen);
    struct fp_sockaddr_un kaddr;
    uint32_t klen = 0;
    EXPECT(prepare_abstract_addr(&sa, alen, &kaddr, &klen) == 1);
    EXPECT(klen == (uint32_t)(2 + 1 + FP_ABS_PREFIX_LEN + 8));
    EXPECT(kaddr.sun_family == FP_AF_UNIX);
    EXPECT(kaddr.sun_path[0] == '\0');
    EXPECT(memcmp(kaddr.sun_path + 1, ".fp-abs-", 8) == 0);
    EXPECT(kaddr.sun_path[1 + 16] == ':');
    EXPECT(memcmp(kaddr.sun_path + 1 + FP_ABS_PREFIX_LEN, "report-1", 8) == 0);
    char pref[FP_ABS_PREFIX_LEN + 1];
    abstract_prefix(pref);
    EXPECT(memcmp(kaddr.sun_path + 1, pref, FP_ABS_PREFIX_LEN) == 0);

    unix_sock_addr_to_guest(&kaddr, &klen, &scratch);
    EXPECT(klen == (uint32_t)alen);
    EXPECT(kaddr.sun_path[0] == '\0');
    EXPECT(memcmp(kaddr.sun_path + 1, "report-1", 8) == 0);
    ENDCASE();

    CASE("prepare_abstract_addr passes non-abstract through");
    setup();
    g_cfg->isolate_abstract = 0;
    make_abstract(&sa, "svc", &alen);
    klen = 0;
    EXPECT(prepare_abstract_addr(&sa, alen, &kaddr, &klen) == 0);
    g_cfg->isolate_abstract = 1;
    sa.sun_path[0] = '/';
    EXPECT(prepare_abstract_addr(&sa, alen, &kaddr, &klen) == 0);
    ENDCASE();

    CASE("oversized abstract name fails closed");
    setup();
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = FP_AF_UNIX;
    sa.sun_path[0] = '\0';
    long too_long = (long)(2 + 1 + FP_ABS_MAX_NAME + 1);
    klen = 0;
    EXPECT(prepare_abstract_addr(&sa, too_long, &kaddr, &klen) ==
           -FP_ENAMETOOLONG);
    long max_len = (long)(2 + 1 + FP_ABS_MAX_NAME);
    EXPECT(prepare_abstract_addr(&sa, max_len, &kaddr, &klen) == 1);
    EXPECT(klen == (uint32_t)(2 + 1 + FP_ABS_PREFIX_LEN + FP_ABS_MAX_NAME));
    ENDCASE();

    CASE("prefix depends on rootfs and binds");
    setup();
    make_abstract(&sa, "same", &alen);
    char tag_a[FP_ABS_PREFIX_LEN + 1];
    abstract_prefix(tag_a);
    g_cfg->nbinds = 1;
    fp_strcpy(g_cfg->binds[0].guest, "/data");
    fp_strcpy(g_cfg->binds[0].host, "/rdata");
    g_cfg->binds[0].ro = 0;
    char tag_b[FP_ABS_PREFIX_LEN + 1];
    abstract_prefix(tag_b);
    EXPECT(memcmp(tag_a, tag_b, FP_ABS_PREFIX_LEN) != 0);
    ENDCASE();

    CASE("bind invalidates dircache on success only");
    setup();
    g_cfg->isolate_abstract = 0;
    g_test_host = "/r/sock";
    g_test_bind_rc = 0;
    g_test_dircache_inv = 0;
    static FpScratch bsc;
    memset(&bsc, 0, sizeof(bsc));
    struct fp_sockaddr_un psa;
    memset(&psa, 0, sizeof(psa));
    psa.sun_family = FP_AF_UNIX;
    memcpy(psa.sun_path, "/sock", 6);
    long palen = 2 + 5 + 1;
    fp_gate_t saved_gate = g_fp_gate;
    g_fp_gate = test_gate;
    EXPECT(handle_unix_sock_addr(FP_NR_bind, 7, &psa, palen, &bsc) == 0);
    EXPECT(g_test_dircache_inv == 1);
    g_test_dircache_inv = 0;
    g_test_bind_rc = -FP_EADDRINUSE;
    EXPECT(handle_unix_sock_addr(FP_NR_bind, 7, &psa, palen, &bsc) ==
           -FP_EADDRINUSE);
    EXPECT(g_test_dircache_inv == 0);
    /* passthrough bind (no translation) also invalidates after success. */
    g_test_bind_rc = 0;
    g_test_dircache_inv = 0;
    EXPECT(handle_unix_sock_addr(FP_NR_bind, 7, &psa, 2, &bsc) == 0);
    EXPECT(g_test_dircache_inv == 1);
    g_fp_gate = saved_gate;
    g_test_host = NULL;
    ENDCASE();

    CASE("hashed leaf sidecar path layout");
    setup();
    fp_strcpy(g_cfg->unix_dir, "/tmp/.fp-ux-abc123");
    char adir[64];
    fp_strcpy(adir, "/tmp/.fp-ux-abc123/u0123456789a");
    char leaf[13];
    unix_leaf_name_new(unix_parent_hash("long-socket-basename"), leaf);
    EXPECT(leaf[0] == 'l');
    EXPECT(strlen(leaf) == 12);
    char side[128];
    EXPECT(unix_sidecar_path(adir, leaf, side, sizeof(side)) == 44);
    char expect_side[64];
    fp_strcpy(expect_side, "/tmp/.fp-ux-abc123/su0123456789a");
    fp_strcpy(expect_side + fp_strlen(expect_side), leaf);
    EXPECT(strcmp(side, expect_side) == 0);
    /* Fits only when the alias path would also fit sun_path. */
    memset(g_cfg->unix_dir, 'x', 82);
    g_cfg->unix_dir[0] = '/';
    g_cfg->unix_dir[82] = '\0';
    EXPECT(unix_sidecar_path(adir, leaf, side, sizeof(side)) ==
           -FP_ENAMETOOLONG);
    ENDCASE();

    SUMMARY("sock_unix");
}
