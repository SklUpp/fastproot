/* Runtime syscall availability probe.
 *
 * Android's app seccomp filter (and vendor LSM policy) makes the kernel
 * version a poor predictor of what a guest can call: a 6.8 kernel still
 * ENOSYSes fchmodat2 for an app uid, and a permissive host makes calls
 * available that the emulation layer would otherwise shadow.  Rather than
 * assume, attempt every nr the translation layer cares about with arguments
 * that cannot have side effects, through the gate so the existing SIGSYS
 * handler converts a seccomp trap into -ENOSYS.  No cache: measured once per
 * exec, before guest code runs.
 *
 * A negative result other than -ENOSYS/-EPERM counts as available: the nr
 * reached the kernel and rejected the deliberately invalid arguments.
 */
#include "fp_runtime.h"

uint32_t g_features;

struct fp_feat_probe {
    uint16_t nr;
    uint8_t bit;
    const char *name;
    long a0, a1, a2, a3, a4, a5;
};

/* Order matches the dump line; args are EFAULT/EINVAL/EBADF/ESRCH bait. */
static const struct fp_feat_probe g_probes[] = {
    { FP_NR_openat2,     FP_FEAT_OPENAT2, "openat2",     FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    { FP_NR_faccessat2,  FP_FEAT_FACCESSAT2, "faccessat2", FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    { FP_NR_fchmodat2,   FP_FEAT_FCHMODAT2, "fchmodat2",  FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    { FP_NR_statx,       FP_FEAT_STATX, "statx",          FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    { FP_NR_clone3,      FP_FEAT_CLONE3, "clone3",        0, 0, 0, 0, 0, 0 },
    { FP_NR_futex_waitv, FP_FEAT_FUTEX_WAITV, "futex_waitv", 0, 0, 0, 0, 0, 0 },
    { FP_NR_rseq,        FP_FEAT_RSEQ, "rseq",            0, 0, 0, 0, 0, 0 },
    { FP_NR_io_uring_setup, FP_FEAT_IO_URING_SETUP, "io_uring_setup", 0, 0, 0, 0, 0, 0 },
    { FP_NR_memfd_create, FP_FEAT_MEMFD_CREATE, "memfd_create", 0, 0, 0, 0, 0, 0 },
    { FP_NR_pidfd_open,  FP_FEAT_PIDFD_OPEN, "pidfd_open", -1, 0, 0, 0, 0, 0 },
    { FP_NR_memfd_secret, FP_FEAT_MEMFD_SECRET, "memfd_secret", 0xffffffffL, 0, 0, 0, 0, 0 },
    { FP_NR_statmount,   FP_FEAT_STATMOUNT, "statmount",  0, 0, 0, 0, 0, 0 },
    { FP_NR_listmount,   FP_FEAT_LISTMOUNT, "listmount",  0, 0, 0, 0, 0, 0 },
    /* size must be nonzero: 0 would be the version query, not an error. */
    { FP_NR_landlock_create_ruleset, FP_FEAT_LANDLOCK_CREATE_RULESET,
      "landlock_create_ruleset", 0, 8, 0, 0, 0, 0 },
    { FP_NR_landlock_add_rule, FP_FEAT_LANDLOCK_ADD_RULE, "landlock_add_rule", 0, 0, 0, 0, 0, 0 },
    { FP_NR_landlock_restrict_self, FP_FEAT_LANDLOCK_RESTRICT_SELF,
      "landlock_restrict_self", 0, 0, 0, 0, 0, 0 },
    { FP_NR_map_shadow_stack, FP_FEAT_MAP_SHADOW_STACK, "map_shadow_stack", 0, 0, 0, 0, 0, 0 },
};

#define FP_PROBE_COUNT (sizeof(g_probes) / sizeof(g_probes[0]))

void fp_features_probe(void) {
    uint32_t have = 0;
    for (size_t i = 0; i < FP_PROBE_COUNT; i++) {
        const struct fp_feat_probe *p = &g_probes[i];
        long r = fp_sc6(p->nr, p->a0, p->a1, p->a2, p->a3, p->a4, p->a5);
        if (r != -FP_ENOSYS && r != -FP_EPERM)
            have |= 1U << p->bit;
    }
    g_features = have;
}

/* One verbose line so a device probe and the tests can compare the table. */
void fp_features_dump(void) {
    char buf[512];
    size_t off = 0;
    int n = fp_snprintf(buf, sizeof(buf), "fastproot: features");
    if (n <= 0) return;
    off = (size_t)n;
    for (size_t i = 0; i < FP_PROBE_COUNT && off + 40 < sizeof(buf); i++) {
        n = fp_snprintf(buf + off, sizeof(buf) - off, " %s=%u",
                        g_probes[i].name, fp_have(g_probes[i].bit));
        if (n <= 0) break;
        off += (size_t)n;
    }
    if (off + 1 < sizeof(buf)) buf[off++] = '\n';
    fp_sc3(FP_NR_write, 2, (long)buf, (long)off);
}
