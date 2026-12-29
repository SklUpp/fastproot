/* Logic-level unit tests for src/sock_unix.c (abstract AF_UNIX names).
 *
 * src/sock_unix.c is #included so the static abstract-name parser, prefix
 * builder and guest-side reverse rewrite are exercised directly.  The test
 * links tests/unit/stubs.c for the shared globals/scratch helper and
 * src/nr_policy.c for the pure sockaddr length decisions, and supplies
 * minimal path/overlay/RO doubles because abstract names never reach them.
 */
#include "unit.h"
#include "stubs.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../src/sock_unix.c"

/* Path / RO / overlay functions referenced by the non-abstract branches. */
int fp_translate_path(int dirfd, const char *user_path, int follow_final,
                      char *host_out, char *guest_out, int *special_out,
                      FpScratch *s)
{
    (void)dirfd; (void)user_path; (void)follow_final;
    (void)host_out; (void)guest_out; (void)special_out; (void)s;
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

    SUMMARY("sock_unix");
}
