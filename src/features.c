/* Runtime syscall availability probe.
 *
 * Android's app seccomp filter (and vendor LSM policy) makes the kernel
 * version a poor predictor of what a guest can call: a 6.8 kernel still
 * ENOSYSes fchmodat2 for an app uid, and a permissive host makes calls
 * available that the emulation layer would otherwise shadow.  Rather than
 * assume, attempt every FEATURE_PROBE nr from the syscall registry with
 * arguments that cannot have side effects, through the gate so the existing
 * SIGSYS handler converts a seccomp trap into -ENOSYS.  No cache: measured
 * once per exec, before guest code runs.
 *
 * A negative result other than -ENOSYS/-EPERM counts as available: the nr
 * reached the kernel and rejected the deliberately invalid arguments.
 */
#include "fp_runtime.h"
#include "fp_nr_table.h"

uint32_t g_features;

/* Probe bait, indexed by FP_FEAT_*; the enum order is the registry's
 * FEATURE_PROBE order (pinned by tests/unit/test_registry.c). */
struct fp_feat_args {
    long a0, a1, a2, a3, a4, a5;
};
static const struct fp_feat_args g_feat_args[FP_FEAT_COUNT] = {
    [FP_FEAT_STATX] = { FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    [FP_FEAT_OPENAT2] = { FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    [FP_FEAT_FACCESSAT2] = { FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    [FP_FEAT_FCHMODAT2] = { FP_AT_FDCWD, 0, 0, 0, 0, 0 },
    [FP_FEAT_RSEQ] = { 0, 0, 0, 0, 0, 0 },
    [FP_FEAT_FUTEX_WAITV] = { 0, 0, 0, 0, 0, 0 },
    [FP_FEAT_ROBUST_LIST] = { -1, 0, 0, 0, 0, 0 },
    [FP_FEAT_CLONE3] = { 0, 0, 0, 0, 0, 0 },
    [FP_FEAT_IO_URING_SETUP] = { 0, 0, 0, 0, 0, 0 },
    /* size must be nonzero: 0 would be the version query, not an error. */
    [FP_FEAT_LANDLOCK_CREATE_RULESET] = { -1, 8, 0, 0, 0, 0 },
    [FP_FEAT_LANDLOCK_ADD_RULE] = { -1, 0, 0, 0, 0, 0 },
    [FP_FEAT_LANDLOCK_RESTRICT_SELF] = { -1, 0, 0, 0, 0, 0 },
    [FP_FEAT_MEMFD_SECRET] = { 0xffffffffL, 0, 0, 0, 0, 0 },
    [FP_FEAT_MAP_SHADOW_STACK] = { 0, 0, 0, 0, 0, 0 },
    [FP_FEAT_STATMOUNT] = { 0, 0, 0, 0, 0, 0 },
    [FP_FEAT_LISTMOUNT] = { 0, 0, 0, 0, 0, 0 },
    [FP_FEAT_MEMFD_CREATE] = { 0, 0, 0, 0, 0, 0 },
    [FP_FEAT_PIDFD_OPEN] = { -1, 0, 0, 0, 0, 0 },
};

static const FpNrDesc g_nr_table[] = { FP_NR_TABLE_ROWS };

/* The probe/dump loops pair registry order with the FP_FEAT_* numbering. */
#define FP_COUNT_FEAT(nr, name, tiers, enosys) \
    + (((tiers) & FP_TIER_FEATURE_PROBE) ? 1 : 0)
enum { FP_FEATURE_TABLE_COUNT = 0 FP_NR_TABLE(FP_COUNT_FEAT) };
#undef FP_COUNT_FEAT
_Static_assert(FP_FEATURE_TABLE_COUNT == FP_FEAT_COUNT,
               "FEATURE_PROBE rows must match FP_FEAT_COUNT");
_Static_assert(FP_FEAT_COUNT <= 32,
               "feature bits must fit the 32-bit feature mask");

void fp_features_probe(void) {
    uint32_t have = 0;
    uint32_t bit = 0;
    for (size_t i = 0; i < sizeof(g_nr_table) / sizeof(g_nr_table[0]); i++) {
        const FpNrDesc *d = &g_nr_table[i];
        if (!(d->tiers & FP_TIER_FEATURE_PROBE)) continue;
        if (bit >= FP_FEAT_COUNT) break; /* cannot happen; see static assert */
        const struct fp_feat_args *a = &g_feat_args[bit];
        long r = fp_sc6(d->nr, a->a0, a->a1, a->a2, a->a3, a->a4, a->a5);
        if (r != -FP_ENOSYS && r != -FP_EPERM)
            have |= 1U << bit;
        bit++;
    }
    g_features = have;
}

/* The measured table as one space-separated "name=0/1" line.  Single
 * formatter for both the verbose diagnostic and the --probe JSON so the two
 * can never disagree about order or spelling. */
int fp_features_format(char *buf, size_t size) {
    if (size == 0) return 0;
    size_t off = 0;
    uint32_t bit = 0;
    int first = 1;
    for (size_t i = 0; i < sizeof(g_nr_table) / sizeof(g_nr_table[0]); i++) {
        const FpNrDesc *d = &g_nr_table[i];
        if (!(d->tiers & FP_TIER_FEATURE_PROBE)) continue;
        if (bit >= FP_FEAT_COUNT) break;
        int n = fp_snprintf(buf + off, size - off, "%s%s=%u",
                            first ? "" : " ", d->name, fp_have(bit));
        if (n <= 0 || (size_t)n >= size - off) break;
        off += (size_t)n;
        first = 0;
        bit++;
    }
    return (int)off;
}

/* One verbose line so a device probe and the tests can compare the table. */
void fp_features_dump(void) {
    char body[512];
    char buf[560];
    int bl = fp_features_format(body, sizeof(body));
    if (bl <= 0) return;
    int n = fp_snprintf(buf, sizeof(buf), "fastproot: features %s\n", body);
    if (n <= 0) return;
    size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
    fp_sc3(FP_NR_write, 2, (long)buf, (long)len);
}
