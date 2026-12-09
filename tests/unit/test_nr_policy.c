/* Unit tests for nr_policy.c: pure fail-closed, errno-class and sockaddr
 * rewrite decisions.  Modules are compiled in, not linked, matching the other
 * native unit tests. */
#include "unit.h"

#include <stddef.h>
#include <stdint.h>

#include "../../src/nr_policy.c"

static void t_fail_closed(void)
{
    CASE("policy-fail-closed");
    static const int expected[] = {
        FP_NR_landlock_create_ruleset, FP_NR_landlock_add_rule,
        FP_NR_landlock_restrict_self, FP_NR_memfd_secret,
        FP_NR_map_shadow_stack, FP_NR_statmount, FP_NR_listmount,
        FP_NR_fanotify_mark,
    };
    const char *label = (const char *)1;
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        label = NULL;
        EXPECT(fp_nr_fail_closed(expected[i], &label) == 1);
        EXPECT(label != NULL);
        if (label) EXPECT(label[0] != '\0');
    }

    label = (const char *)1;
    EXPECT(fp_nr_fail_closed(FP_NR_openat, &label) == 0);
    EXPECT(label == NULL);
    EXPECT(fp_nr_fail_closed(FP_NR_read, NULL) == 0);
    EXPECT(fp_nr_fail_closed(-1, NULL) == 0);
    EXPECT(fp_nr_fail_closed(0x7fffffff, NULL) == 0);
    EXPECT(fp_nr_fail_closed(65536, NULL) == 0);

    /* Historical alias rule: the lookup keys on the low 16 bits. */
    EXPECT(fp_nr_fail_closed((long)0x10000 | FP_NR_memfd_secret, NULL) == 1);
    ENDCASE();
}

static void t_errno_classes(void)
{
    CASE("policy-errno-classes");
    EXPECT(fp_errno_compat_retry(-FP_ENOENT) == 1);
    EXPECT(fp_errno_compat_retry(-FP_EACCES) == 1);
    EXPECT(fp_errno_compat_retry(-FP_EROFS) == 1);
    EXPECT(fp_errno_compat_retry(-FP_EPERM) == 0);
    EXPECT(fp_errno_compat_retry(-FP_EINVAL) == 0);
    EXPECT(fp_errno_compat_retry(-FP_EBADF) == 0);
    EXPECT(fp_errno_compat_retry(0) == 0);

    EXPECT(fp_errno_bind_parent_retry(-FP_ENOENT) == 1);
    EXPECT(fp_errno_bind_parent_retry(-FP_EACCES) == 0);
    EXPECT(fp_errno_bind_parent_retry(-FP_EROFS) == 0);
    EXPECT(fp_errno_bind_parent_retry(0) == 0);
    ENDCASE();
}

static struct fp_sockaddr_un sock(const char *path, uint16_t family)
{
    struct fp_sockaddr_un a;
    fp_memset(&a, 0, sizeof(a));
    a.sun_family = family;
    if (path) {
        size_t n = fp_strlen(path);
        if (n >= sizeof(a.sun_path)) n = sizeof(a.sun_path) - 1;
        fp_memcpy(a.sun_path, path, n);
    }
    return a;
}

static void t_sockaddr_guest(void)
{
    CASE("policy-sockaddr-guest");
    struct fp_sockaddr_un a = sock("/run/sock", FP_AF_UNIX);
    long cap = fp_sockaddr_guest_name_len(&a, 2 + 9 + 1);
    EXPECT(cap == 10);
    EXPECT(fp_sockaddr_guest_name_len(&a, 0) == -1);
    EXPECT(fp_sockaddr_guest_name_len(&a, 2) == -1);
    EXPECT(fp_sockaddr_guest_name_len(&a, -5) == -1);
    EXPECT(fp_sockaddr_guest_name_len(NULL, 10) == -1);

    struct fp_sockaddr_un abs = sock("", FP_AF_UNIX);
    EXPECT(fp_sockaddr_guest_name_len(&abs, 10) == -1);

    struct fp_sockaddr_un inet = sock("/run/sock", 2);
    EXPECT(fp_sockaddr_guest_name_len(&inet, 20) == -1);

    /* Copy bound: addrlen - 2, capped one below sun_path so a terminator fits.
     * addrlen 108 -> 106, addrlen 109/110+ -> 107. */
    EXPECT(fp_sockaddr_guest_name_len(&a, 108) == 106);
    EXPECT(fp_sockaddr_guest_name_len(&a, 109) == 107);
    EXPECT(fp_sockaddr_guest_name_len(&a, 4096) == 107);
    EXPECT(fp_sockaddr_guest_name_len(&a, 3) == 1);
    ENDCASE();
}

static void t_sockaddr_host(void)
{
    CASE("policy-sockaddr-host");
    struct fp_sockaddr_un a = sock("/host/sock", FP_AF_UNIX);
    /* klen = 2 + strlen + 1 */
    EXPECT(fp_sockaddr_host_name_len(&a, 2 + 10 + 1) == 10);
    EXPECT(fp_sockaddr_host_name_len(&a, 2) == -1);
    EXPECT(fp_sockaddr_host_name_len(&a, 1) == -1);
    EXPECT(fp_sockaddr_host_name_len(NULL, 20) == -1);

    struct fp_sockaddr_un abs = sock("", FP_AF_UNIX);
    EXPECT(fp_sockaddr_host_name_len(&abs, 20) == -1);
    struct fp_sockaddr_un inet = sock("/host/sock", 2);
    EXPECT(fp_sockaddr_host_name_len(&inet, 20) == -1);

    /* No NUL inside klen-2: report the bound, never read past it. */
    struct fp_sockaddr_un full;
    fp_memset(&full, 'x', sizeof(full));
    full.sun_family = FP_AF_UNIX;
    EXPECT(fp_sockaddr_host_name_len(&full, 5) == 3);
    EXPECT(fp_sockaddr_host_name_len(&full, 128) == 108);
    ENDCASE();
}

static void t_sockaddr_geometry(void)
{
    CASE("policy-sockaddr-geometry");
    EXPECT(fp_sockaddr_host_path_fits(0) == 1);
    EXPECT(fp_sockaddr_host_path_fits(107) == 1);
    EXPECT(fp_sockaddr_host_path_fits(108) == 0);
    EXPECT(fp_sockaddr_guest_path_fits(107) == 1);
    EXPECT(fp_sockaddr_guest_path_fits(108) == 0);

    EXPECT(fp_sockaddr_copy_len(8, 4) == 4);
    EXPECT(fp_sockaddr_copy_len(4, 8) == 4);
    EXPECT(fp_sockaddr_copy_len(0, 0) == 0);
    EXPECT(fp_sockaddr_copy_len(200, 300) == 128);
    EXPECT(fp_sockaddr_copy_len(200, 64) == 64);
    EXPECT(fp_sockaddr_copy_len(128, 128) == 128);
    ENDCASE();
}

int main(void)
{
    t_fail_closed();
    t_errno_classes();
    t_sockaddr_guest();
    t_sockaddr_host();
    t_sockaddr_geometry();
    SUMMARY("nr_policy");
}
