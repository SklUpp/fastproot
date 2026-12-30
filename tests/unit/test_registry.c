/* Registry invariants for include/fp_nr_table.h: sets pinned to prior source
 * lists so a dropped/duplicated/mis-tiered row fails here. */
#include "unit.h"
#include "stubs.h"
#include "fp_config.h"
#include "fp_runtime.h"
#include "fp_nr_table.h"

#include <pthread.h>
#include <stddef.h>

/* The real svc-patch predicate is what the matrix case compares against, so
 * pull the module in the same way test_svc_patch does. */
#include "../../src/svc_patch.c"

static const FpNrDesc table[] = { FP_NR_TABLE_ROWS };
#define TABLE_N (sizeof(table) / sizeof(table[0]))

static const FpNrDesc *lookup(int nr)
{
    for (size_t i = 0; i < TABLE_N; i++)
        if (table[i].nr == nr)
            return &table[i];
    return 0;
}

/* Count rows that make it into the seccomp traced array for a config. */
static int traced_active(const FpNrDesc *d, int uname, int fake, int l2s,
                         int ov)
{
    /* Mirror install_seccomp(): conditional FAST_ALLOW rows are native
     * while their condition is off and forwarded to traced when on. */
    if (d->tiers & FP_TIER_FAST_ALLOW) {
        if ((d->tiers & FP_TIER_COND_FAKE_ID0) && fake) return 1;
        if ((d->tiers & FP_TIER_COND_UNAME) && uname) return 1;
        if ((d->tiers & FP_TIER_COND_L2S) && l2s) return 1;
        if ((d->tiers & FP_TIER_COND_OVERLAY) && ov) return 1;
        return 0;
    }
    if (!(d->tiers & FP_TIER_BPF_TRACED)) return 0;
    if ((d->tiers & FP_TIER_COND_UNAME) && !uname) return 0;
    if ((d->tiers & FP_TIER_COND_FAKE_ID0) && !fake) return 0;
    if ((d->tiers & FP_TIER_COND_L2S) && !l2s) return 0;
    if ((d->tiers & FP_TIER_COND_OVERLAY) && !ov) return 0;
    return 1;
}

static int count_tier(uint16_t bit)
{
    int n = 0;
    for (size_t i = 0; i < TABLE_N; i++)
        if (table[i].tiers & bit) n++;
    return n;
}

static int count_traced(int uname, int fake, int l2s, int ov)
{
    int n = 0;
    for (size_t i = 0; i < TABLE_N; i++)
        if (traced_active(&table[i], uname, fake, l2s, ov)) n++;
    return n;
}

/* Mirror install_seccomp()'s fast-allow set: rows that keep Tier-0 native
 * status under the same conditions (ioctl is skipped; close moves to traced
 * with --track-close). */
static int count_fast(int uname, int fake, int l2s, int ov, int track_close)
{
    int n = 0;
    for (size_t i = 0; i < TABLE_N; i++) {
        const FpNrDesc *d = &table[i];
        if (!(d->tiers & FP_TIER_FAST_ALLOW)) continue;
        if (d->nr == FP_NR_ioctl) continue;
        if (d->nr == FP_NR_close && track_close) continue;
        if (((d->tiers & FP_TIER_COND_FAKE_ID0) && fake) ||
            ((d->tiers & FP_TIER_COND_UNAME) && uname) ||
            ((d->tiers & FP_TIER_COND_L2S) && l2s) ||
            ((d->tiers & FP_TIER_COND_OVERLAY) && ov))
            continue;
        n++;
    }
    return n;
}

static void check_plain_set(const char *label, const int *exp, size_t n,
                            uint16_t bit)
{
    int bad = 0;
    for (size_t i = 0; i < n; i++) {
        const FpNrDesc *d = lookup(exp[i]);
        if (!d || !(d->tiers & bit)) {
            printf("  missing/wrong-tier %s for %d\n", label, exp[i]);
            bad++;
        }
    }
    int total = count_tier(bit);
    EXPECT(bad == 0);
    EXPECT(total == (int)n);
}

static void t_unique(void)
{
    CASE("registry-unique");
    int dup = 0;
    for (size_t i = 0; i < TABLE_N; i++) {
        EXPECT(table[i].name && table[i].name[0]);
        EXPECT(table[i].nr > 0);
        for (size_t j = i + 1; j < TABLE_N; j++)
            if (table[i].nr == table[j].nr) dup++;
    }
    EXPECT(dup == 0);
    EXPECT(TABLE_N == 126);
    ENDCASE();
}

static void t_fast(void)
{
    CASE("registry-fast");
    static const int exp[] = {
        FP_NR_read, FP_NR_write, FP_NR_futex, FP_NR_close, FP_NR_lseek,
        FP_NR_pread64, FP_NR_pwrite64, FP_NR_ppoll, FP_NR_epoll_pwait,
        FP_NR_clock_gettime, FP_NR_rt_sigreturn, FP_NR_getpid, FP_NR_gettid,
        FP_NR_ioctl, FP_NR_fstat, FP_NR_getuid, FP_NR_geteuid,
        FP_NR_getgid, FP_NR_getegid, FP_NR_getresuid, FP_NR_getresgid,
        FP_NR_getgroups,
    };
    check_plain_set("fast-allow", exp, sizeof(exp) / sizeof(exp[0]),
                    FP_TIER_FAST_ALLOW);
    ENDCASE();
}

static void t_traced(void)
{
    CASE("registry-traced");
    /* Conditional rows: uname follows compat_uname, the id rows fake_id0. */
    static const int base[] = {
        FP_NR_newfstatat, FP_NR_openat, FP_NR_statx, FP_NR_faccessat,
        FP_NR_readlinkat, FP_NR_getcwd, FP_NR_getdents64, FP_NR_mkdirat,
        FP_NR_unlinkat, FP_NR_renameat, FP_NR_renameat2, FP_NR_symlinkat,
        FP_NR_linkat, FP_NR_fchmod, FP_NR_fchmodat, FP_NR_fchmodat2, FP_NR_fchownat,
        FP_NR_utimensat, FP_NR_chdir, FP_NR_fchdir, FP_NR_chroot,
        FP_NR_execve, FP_NR_execveat, FP_NR_openat2, FP_NR_faccessat2,
        FP_NR_mknodat, FP_NR_truncate, FP_NR_ftruncate, FP_NR_statfs, FP_NR_getxattr,
        FP_NR_lgetxattr, FP_NR_setxattr, FP_NR_lsetxattr, FP_NR_fsetxattr, FP_NR_listxattr,
        FP_NR_llistxattr, FP_NR_removexattr, FP_NR_lremovexattr, FP_NR_fremovexattr,
        FP_NR_inotify_add_watch, FP_NR_bind, FP_NR_connect, FP_NR_sendmsg,
        FP_NR_accept, FP_NR_accept4, FP_NR_recvmsg, FP_NR_sendmmsg, FP_NR_recvmmsg,
        FP_NR_socket,
        FP_NR_getsockname, FP_NR_getpeername,
        FP_NR_rt_sigprocmask, FP_NR_rt_sigaction, FP_NR_brk, FP_NR_dup,
        FP_NR_dup3, FP_NR_close_range, FP_NR_rseq, FP_NR_futex_waitv,
        FP_NR_set_robust_list, FP_NR_get_robust_list, FP_NR_open_tree,
        FP_NR_clone3, FP_NR_io_uring_setup, FP_NR_io_uring_enter,
        FP_NR_io_uring_register, FP_NR_name_to_handle_at,
        FP_NR_open_by_handle_at, FP_NR_mount, FP_NR_umount2,
        FP_NR_pivot_root, FP_NR_move_mount, FP_NR_fsopen, FP_NR_fsconfig,
        FP_NR_fsmount, FP_NR_fspick, FP_NR_mount_setattr, FP_NR_unshare,
        FP_NR_setns, FP_NR_fanotify_mark, FP_NR_landlock_create_ruleset,
        FP_NR_landlock_add_rule, FP_NR_landlock_restrict_self,
        FP_NR_memfd_secret, FP_NR_map_shadow_stack, FP_NR_statmount,
        FP_NR_listmount, FP_NR_seccomp, FP_NR_fchown,
    };
    int emitted = 0;
    for (size_t i = 0; i < TABLE_N; i++) {
        if (!traced_active(&table[i], 0, 0, 0, 0)) continue;
        if (emitted < (int)(sizeof(base) / sizeof(base[0])))
            EXPECT(base[emitted] == table[i].nr);
        emitted++;
    }
    EXPECT(emitted == (int)(sizeof(base) / sizeof(base[0])));
    EXPECT(count_traced(0, 0, 0, 0) == 89);
    EXPECT(count_traced(1, 0, 0, 0) == 90);
    EXPECT(count_traced(0, 1, 0, 0) == 106);
    EXPECT(count_traced(1, 1, 0, 0) == 107);
    EXPECT(count_traced(0, 0, 1, 0) == 90);
    EXPECT(count_traced(1, 0, 1, 0) == 91);
    EXPECT(count_traced(0, 1, 1, 0) == 106);
    EXPECT(count_traced(1, 1, 1, 0) == 107);
    EXPECT(count_traced(0, 0, 0, 1) == 90);
    EXPECT(count_traced(1, 0, 0, 1) == 91);
    EXPECT(count_traced(0, 1, 0, 1) == 106);
    EXPECT(count_traced(1, 1, 0, 1) == 107);
    EXPECT(count_traced(0, 0, 1, 1) == 90);
    EXPECT(count_traced(1, 0, 1, 1) == 91);
    EXPECT(count_traced(0, 1, 1, 1) == 106);
    EXPECT(count_traced(1, 1, 1, 1) == 107);
    EXPECT(lookup(FP_NR_uname)->tiers & FP_TIER_COND_UNAME);
    EXPECT(lookup(FP_NR_setgroups)->tiers & FP_TIER_COND_FAKE_ID0);
    EXPECT(lookup(FP_NR_fstat)->tiers & FP_TIER_COND_L2S);
    EXPECT(lookup(FP_NR_fstat)->tiers & FP_TIER_COND_OVERLAY);
    EXPECT(count_tier(FP_TIER_COND_OVERLAY) == 1);
    ENDCASE();
}

/* Worst-case seccomp budget: every conditional row active plus
 * --track-close.  The deepest equality jump is the root node's jt:
 * gate_idx - (tree_start + 1) - 1 == 2*n_traced - 1, which must fit the
 * 8-bit BPF field (<= 255), and the whole program must fit b.insns[512]. */
static void t_bpf_budget(void)
{
    CASE("registry-bpf-budget");
    int n_traced = count_traced(1, 1, 1, 1) + (lookup(FP_NR_close)->tiers & FP_TIER_FAST_ALLOW ? 1 : 0);
    int n_fast = count_fast(1, 1, 1, 1, 1);
    int max_jt = 2 * n_traced - 1;
    int prog_len = 4 + (n_fast ? n_fast + 1 : 0) +
                   (6 + 6 + 1 + 1 + 5 + 8) + 2 + 2 * n_traced + 1 + 7;
    EXPECT(n_traced == 108);
    EXPECT(max_jt == 215);
    /* max_jt guideline <= 225, hard ceiling 235 (2*118-1 = 235). */
    EXPECT(max_jt <= 235);
    EXPECT(max_jt <= 255);
    EXPECT(prog_len <= 512);
    /* Equality jumps ride the 8-bit jt field (max 215/255); install_seccomp
     * fails loudly rather than emit a truncated jump. Revisit near 255. */
    EXPECT(255 - max_jt >= 19 * 2);
    ENDCASE();
}

/* Pinned pre-registry switch list: fchown is the only fake_id0-gated entry,
 * kept independent of FP_TIER_* on purpose. clone3 is BPF-traced only (svc-patched
 * clone3 reaches dispatch with uc == NULL and cannot fix up a fork child's stack). */
static const int svc_pre_refactor[] = {
    FP_NR_openat, FP_NR_socket, FP_NR_openat2, FP_NR_newfstatat,
    FP_NR_statx, FP_NR_faccessat, FP_NR_faccessat2, FP_NR_readlinkat,
    FP_NR_getdents64, FP_NR_mkdirat, FP_NR_unlinkat, FP_NR_renameat,
    FP_NR_renameat2, FP_NR_symlinkat, FP_NR_linkat, FP_NR_fchmodat,
    FP_NR_fchmodat2, FP_NR_fchownat, FP_NR_fchown, FP_NR_utimensat,
    FP_NR_chroot, FP_NR_statfs, FP_NR_getxattr, FP_NR_lgetxattr,
    FP_NR_setxattr, FP_NR_lsetxattr, FP_NR_fsetxattr, FP_NR_listxattr, FP_NR_llistxattr,
    FP_NR_removexattr, FP_NR_lremovexattr, FP_NR_fremovexattr, FP_NR_inotify_add_watch,
    FP_NR_chdir, FP_NR_fchdir, FP_NR_getcwd, FP_NR_rseq,
    FP_NR_set_robust_list, FP_NR_get_robust_list, FP_NR_futex_waitv,
    FP_NR_dup, FP_NR_dup3, FP_NR_sendmsg, FP_NR_sendto,
    FP_NR_recvmsg, FP_NR_sendmmsg, FP_NR_recvmmsg, FP_NR_recvfrom, FP_NR_accept, FP_NR_accept4,
    FP_NR_getsockname, FP_NR_getpeername, FP_NR_bind, FP_NR_connect,
    FP_NR_mknodat, FP_NR_truncate, FP_NR_ftruncate, FP_NR_brk, FP_NR_close_range,
    FP_NR_fstat, FP_NR_getuid, FP_NR_geteuid, FP_NR_getgid,
    FP_NR_getegid, FP_NR_getresuid, FP_NR_getresgid, FP_NR_getgroups,
    FP_NR_uname, FP_NR_rt_sigaction, FP_NR_rt_sigprocmask, FP_NR_prctl,
};

static void t_svc(void)
{
    CASE("registry-svc");
    check_plain_set("svc", svc_pre_refactor,
                    sizeof(svc_pre_refactor) / sizeof(svc_pre_refactor[0]),
                    FP_TIER_SVC);
    /* fchown/fstat/id rows are patched only with fake_id0; uname only
     * with compat_uname. */
    EXPECT(lookup(FP_NR_fchown)->tiers & FP_TIER_SVC_FAKE_ID0);
    EXPECT(lookup(FP_NR_fstat)->tiers & FP_TIER_SVC_FAKE_ID0);
    EXPECT(!(lookup(FP_NR_fstat)->tiers & FP_TIER_COND_UNAME));
    EXPECT(lookup(FP_NR_uname)->tiers & FP_TIER_SVC_UNAME);
    ENDCASE();
}

static void t_enosys(void)
{
    CASE("registry-enosys");
    static const int exp[] = {
        FP_NR_landlock_create_ruleset, FP_NR_landlock_add_rule,
        FP_NR_landlock_restrict_self, FP_NR_memfd_secret,
        FP_NR_map_shadow_stack, FP_NR_statmount, FP_NR_listmount,
        FP_NR_fanotify_mark,
    };
    check_plain_set("enosys", exp, sizeof(exp) / sizeof(exp[0]),
                    FP_TIER_ENOSYS);
    int labeled = 0;
    for (size_t i = 0; i < TABLE_N; i++) {
        const FpNrDesc *d = &table[i];
        if (d->tiers & FP_TIER_ENOSYS) {
            EXPECT(d->enosys != 0);
            EXPECT_STREQ(d->enosys, d->name);
            labeled++;
        } else {
            EXPECT(d->enosys == 0);
        }
    }
    EXPECT(labeled == 8);
    ENDCASE();
}

static void t_feature(void)
{
    CASE("registry-feature");
    static const char *const exp_names[] = {
        "statx", "fchmodat2", "openat2", "faccessat2", "rseq",
        "futex_waitv", "set_robust_list", "clone3", "io_uring_setup",
        "landlock_create_ruleset", "landlock_add_rule",
        "landlock_restrict_self", "memfd_secret", "map_shadow_stack",
        "statmount", "listmount", "memfd_create", "pidfd_open",
    };
    const size_t n = sizeof(exp_names) / sizeof(exp_names[0]);
    size_t idx = 0;
    for (size_t i = 0; i < TABLE_N; i++) {
        const FpNrDesc *d = &table[i];
        if (!(d->tiers & FP_TIER_FEATURE_PROBE)) continue;
        EXPECT(idx < n);
        if (idx < n) EXPECT_STREQ(d->name, exp_names[idx]);
        idx++;
    }
    EXPECT(idx == n);
    EXPECT((int)n == FP_FEAT_COUNT);
    ENDCASE();
}

static int in_pre_refactor(int nr)
{
    for (size_t i = 0; i < sizeof(svc_pre_refactor) / sizeof(svc_pre_refactor[0]); i++)
        if (svc_pre_refactor[i] == nr) return 1;
    return 0;
}

static void t_svc_matrix(void)
{
    CASE("registry-svc-matrix");
    int mismatches[2] = { 0, 0 };
    g_cfg->compat_uname = 1;
    for (int fake = 0; fake <= 1; fake++) {
        g_cfg->fake_id0 = fake;
        for (int nr = -1; nr <= 512; nr++) {
            int gated = nr == FP_NR_fchown || nr == FP_NR_fstat ||
                        nr == FP_NR_getuid || nr == FP_NR_geteuid ||
                        nr == FP_NR_getgid || nr == FP_NR_getegid ||
                        nr == FP_NR_getresuid || nr == FP_NR_getresgid ||
                        nr == FP_NR_getgroups;
            int want = in_pre_refactor(nr) && (fake || !gated);
            if (fp_svc_is_supported_nr(nr) != want) {
                if (mismatches[fake] == 0)
                    printf("  mismatch fake_id0=%d nr=%d (want %d)\n",
                           fake, nr, want);
                mismatches[fake]++;
            }
        }
        g_cfg->fake_id0 = 0;
    }
    int f0 = 0, f1 = 0;
    for (int nr = -1; nr <= 512; nr++) {
        g_cfg->fake_id0 = 0;
        f0 += fp_svc_is_supported_nr(nr) != 0;
        g_cfg->fake_id0 = 1;
        f1 += fp_svc_is_supported_nr(nr) != 0;
    }
    g_cfg->fake_id0 = 0;
    g_cfg->compat_uname = 0;
    EXPECT(f0 == 62);
    EXPECT(f1 == 71);
    EXPECT(mismatches[0] == 0);
    EXPECT(mismatches[1] == 0);
    ENDCASE();
}

static void t_enosys_bitmap(void)
{
    CASE("registry-enosys-bitmap");
    static const int exp[] = {
        FP_NR_landlock_create_ruleset, FP_NR_landlock_add_rule,
        FP_NR_landlock_restrict_self, FP_NR_memfd_secret,
        FP_NR_map_shadow_stack, FP_NR_statmount, FP_NR_listmount,
        FP_NR_fanotify_mark,
    };
    uint32_t bits[FP_NR_BITMAP_WORDS] = {0};
    for (size_t i = 0; i < TABLE_N; i++)
        if (table[i].tiers & FP_TIER_ENOSYS)
            fp_nr_bitmap_set(bits, (unsigned)table[i].nr);
    int set = 0;
    for (size_t w = 0; w < FP_NR_BITMAP_WORDS; w++)
        set += __builtin_popcount(bits[w]);
    EXPECT(set == 8);
    for (size_t i = 0; i < sizeof(exp) / sizeof(exp[0]); i++)
        EXPECT(fp_nr_bitmap_test(bits, (unsigned)exp[i]) == 1);
    /* Hot path: ordinary translated syscalls must miss without a row scan. */
    EXPECT(fp_nr_bitmap_test(bits, (unsigned)FP_NR_openat) == 0);
    EXPECT(fp_nr_bitmap_test(bits, (unsigned)FP_NR_newfstatat) == 0);
    EXPECT(fp_nr_bitmap_test(bits, (unsigned)FP_NR_read) == 0);
    EXPECT(fp_nr_bitmap_test(bits, 0xffffU) == 0);
    EXPECT(fp_nr_bitmap_test(bits, 65536U) == 0);
    ENDCASE();
}

static pthread_barrier_t g_stress_barrier;
static uint32_t g_stress_bits[FP_NR_BITMAP_WORDS];

static void *stress_fill(void *unused)
{
    (void)unused;
    pthread_barrier_wait(&g_stress_barrier);
    /* Every thread acts as a first-use builder for the same words. */
    for (int i = 0; i < 2000; i++)
        fp_nr_bitmap_fill(g_stress_bits, table, TABLE_N, FP_TIER_ENOSYS);
    return 0;
}

static void t_bitmap_threads(void)
{
    CASE("registry-bitmap-threads");
    static const int exp[] = {
        FP_NR_landlock_create_ruleset, FP_NR_landlock_add_rule,
        FP_NR_landlock_restrict_self, FP_NR_memfd_secret,
        FP_NR_map_shadow_stack, FP_NR_statmount, FP_NR_listmount,
        FP_NR_fanotify_mark,
    };
    memset(g_stress_bits, 0, sizeof(g_stress_bits));
    EXPECT(pthread_barrier_init(&g_stress_barrier, 0, 8) == 0);
    pthread_t th[8];
    int created = 0;
    for (int i = 0; i < 8; i++)
        if (pthread_create(&th[i], 0, stress_fill, 0) == 0) created++;
    EXPECT(created == 8);
    for (int i = 0; i < created; i++)
        pthread_join(th[i], 0);
    pthread_barrier_destroy(&g_stress_barrier);
    int set = 0;
    for (unsigned w = 0; w < FP_NR_BITMAP_WORDS; w++)
        set += __builtin_popcount(g_stress_bits[w]);
    /* A plain |= builder can lose one of these under the barrier race. */
    EXPECT(set == 8);
    for (size_t i = 0; i < sizeof(exp) / sizeof(exp[0]); i++)
        EXPECT(fp_nr_bitmap_test(g_stress_bits, (unsigned)exp[i]) == 1);
    EXPECT(fp_nr_bitmap_test(g_stress_bits, (unsigned)FP_NR_openat) == 0);
    ENDCASE();
}

int main(void)
{
    stubs_reset_cfg();
    t_unique();
    t_fast();
    t_traced();
    t_bpf_budget();
    t_svc();
    t_svc_matrix();
    t_enosys();
    t_enosys_bitmap();
    t_bitmap_threads();
    t_feature();
    SUMMARY("registry");
}
