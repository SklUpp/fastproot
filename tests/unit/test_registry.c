/* Registry invariants for include/fp_nr_table.h.
 *
 * The expected sets are pinned to the pre-registry source lists, so a row
 * that is dropped, duplicated, or given the wrong tier fails here instead of
 * silently changing the BPF program, svc patching, or the ENOSYS policy.
 */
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
static int traced_active(const FpNrDesc *d, int uname, int fake)
{
    if (!(d->tiers & FP_TIER_BPF_TRACED)) return 0;
    if ((d->tiers & FP_TIER_COND_UNAME) && !uname) return 0;
    if ((d->tiers & FP_TIER_COND_FAKE_ID0) && !fake) return 0;
    return 1;
}

static int count_tier(uint16_t bit)
{
    int n = 0;
    for (size_t i = 0; i < TABLE_N; i++)
        if (table[i].tiers & bit) n++;
    return n;
}

static int count_traced(int uname, int fake)
{
    int n = 0;
    for (size_t i = 0; i < TABLE_N; i++)
        if (traced_active(&table[i], uname, fake)) n++;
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
    EXPECT(TABLE_N == 119);
    ENDCASE();
}

static void t_fast(void)
{
    CASE("registry-fast");
    static const int exp[] = {
        FP_NR_read, FP_NR_write, FP_NR_futex, FP_NR_close, FP_NR_lseek,
        FP_NR_pread64, FP_NR_pwrite64, FP_NR_ppoll, FP_NR_epoll_pwait,
        FP_NR_clock_gettime, FP_NR_rt_sigreturn, FP_NR_getpid, FP_NR_gettid,
        FP_NR_ioctl,
    };
    check_plain_set("fast-allow", exp, sizeof(exp) / sizeof(exp[0]),
                    FP_TIER_FAST_ALLOW);
    ENDCASE();
}

static void t_traced(void)
{
    CASE("registry-traced");
    /* Traced order itself matters for the BPF layout: assert that filtering
     * the registry reproduces the recorded hot-first sequence. */
    static const int order[] = {
        FP_NR_newfstatat, FP_NR_openat, FP_NR_statx, FP_NR_faccessat,
        FP_NR_readlinkat, FP_NR_getcwd, FP_NR_getdents64, FP_NR_mkdirat,
        FP_NR_unlinkat, FP_NR_renameat, FP_NR_renameat2, FP_NR_symlinkat,
        FP_NR_linkat, FP_NR_fchmodat, FP_NR_fchmodat2, FP_NR_fchownat,
        FP_NR_utimensat, FP_NR_chdir, FP_NR_fchdir, FP_NR_chroot,
        FP_NR_execve, FP_NR_execveat, FP_NR_openat2, FP_NR_faccessat2,
        FP_NR_mknodat, FP_NR_truncate, FP_NR_statfs, FP_NR_getxattr,
        FP_NR_lgetxattr, FP_NR_setxattr, FP_NR_lsetxattr, FP_NR_listxattr,
        FP_NR_llistxattr, FP_NR_removexattr, FP_NR_lremovexattr,
        FP_NR_inotify_add_watch, FP_NR_bind, FP_NR_connect, FP_NR_sendmsg,
        FP_NR_accept, FP_NR_accept4, FP_NR_recvmsg, FP_NR_socket,
        FP_NR_recvfrom, FP_NR_getsockname, FP_NR_getpeername,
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
        FP_NR_listmount, FP_NR_uname, FP_NR_fstat, FP_NR_fchown,
        FP_NR_getuid, FP_NR_geteuid, FP_NR_getgid, FP_NR_getegid,
        FP_NR_getresuid, FP_NR_getresgid, FP_NR_getgroups, FP_NR_setuid,
        FP_NR_setgid, FP_NR_setreuid, FP_NR_setregid, FP_NR_setresuid,
        FP_NR_setresgid, FP_NR_setfsuid, FP_NR_setfsgid, FP_NR_setgroups,
    };
    /* Conditional rows: uname follows compat_uname, the id rows fake_id0. */
    static const int base[] = {
        FP_NR_newfstatat, FP_NR_openat, FP_NR_statx, FP_NR_faccessat,
        FP_NR_readlinkat, FP_NR_getcwd, FP_NR_getdents64, FP_NR_mkdirat,
        FP_NR_unlinkat, FP_NR_renameat, FP_NR_renameat2, FP_NR_symlinkat,
        FP_NR_linkat, FP_NR_fchmodat, FP_NR_fchmodat2, FP_NR_fchownat,
        FP_NR_utimensat, FP_NR_chdir, FP_NR_fchdir, FP_NR_chroot,
        FP_NR_execve, FP_NR_execveat, FP_NR_openat2, FP_NR_faccessat2,
        FP_NR_mknodat, FP_NR_truncate, FP_NR_statfs, FP_NR_getxattr,
        FP_NR_lgetxattr, FP_NR_setxattr, FP_NR_lsetxattr, FP_NR_listxattr,
        FP_NR_llistxattr, FP_NR_removexattr, FP_NR_lremovexattr,
        FP_NR_inotify_add_watch, FP_NR_bind, FP_NR_connect, FP_NR_sendmsg,
        FP_NR_accept, FP_NR_accept4, FP_NR_recvmsg, FP_NR_socket,
        FP_NR_recvfrom, FP_NR_getsockname, FP_NR_getpeername,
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
        FP_NR_listmount,
    };
    int emitted = 0;
    for (size_t i = 0; i < TABLE_N; i++) {
        if (!traced_active(&table[i], 0, 0)) continue;
        if (emitted < (int)(sizeof(base) / sizeof(base[0])))
            EXPECT(order[emitted] == table[i].nr);
        emitted++;
    }
    EXPECT(emitted == (int)(sizeof(base) / sizeof(base[0])));
    EXPECT(count_traced(0, 0) == 82);
    EXPECT(count_traced(1, 0) == 83);
    EXPECT(count_traced(0, 1) == 100);
    EXPECT(count_traced(1, 1) == 101);
    EXPECT(lookup(FP_NR_uname)->tiers & FP_TIER_COND_UNAME);
    EXPECT(lookup(FP_NR_setgroups)->tiers & FP_TIER_COND_FAKE_ID0);
    ENDCASE();
}

/* Literal copy of the pre-registry switch (git 19829c2:src/svc_patch.c):
 * fchown is the only entry gated on fake_id0, every other nr is always
 * supported.  Kept independent of FP_TIER_* on purpose. */
static const int svc_pre_refactor[] = {
    FP_NR_openat, FP_NR_socket, FP_NR_openat2, FP_NR_newfstatat,
    FP_NR_statx, FP_NR_faccessat, FP_NR_faccessat2, FP_NR_readlinkat,
    FP_NR_getdents64, FP_NR_mkdirat, FP_NR_unlinkat, FP_NR_renameat,
    FP_NR_renameat2, FP_NR_symlinkat, FP_NR_linkat, FP_NR_fchmodat,
    FP_NR_fchmodat2, FP_NR_fchownat, FP_NR_fchown, FP_NR_utimensat,
    FP_NR_chroot, FP_NR_statfs, FP_NR_getxattr, FP_NR_lgetxattr,
    FP_NR_setxattr, FP_NR_lsetxattr, FP_NR_listxattr, FP_NR_llistxattr,
    FP_NR_removexattr, FP_NR_lremovexattr, FP_NR_inotify_add_watch,
    FP_NR_chdir, FP_NR_fchdir, FP_NR_getcwd, FP_NR_rseq,
    FP_NR_set_robust_list, FP_NR_get_robust_list, FP_NR_futex_waitv,
    FP_NR_clone3, FP_NR_dup, FP_NR_dup3, FP_NR_sendmsg, FP_NR_sendto,
    FP_NR_recvmsg, FP_NR_recvfrom, FP_NR_accept, FP_NR_accept4,
    FP_NR_getsockname, FP_NR_getpeername, FP_NR_bind, FP_NR_connect,
    FP_NR_mknodat, FP_NR_truncate, FP_NR_brk, FP_NR_close_range,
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
    /* Only fchown is patched conditionally on the fake-id0 feature. */
    EXPECT(lookup(FP_NR_fchown)->tiers & FP_TIER_SVC_FAKE_ID0);
    EXPECT(!(lookup(FP_NR_fstat)->tiers & FP_TIER_SVC_FAKE_ID0));
    EXPECT(!(lookup(FP_NR_fstat)->tiers & FP_TIER_COND_UNAME));
    ENDCASE();
}

static void t_enosys(void)
{
    CASE("registry-enosys");
    static const int exp[] = {
        FP_NR_landlock_create_ruleset, FP_NR_landlock_add_rule,
        FP_NR_landlock_restrict_self, FP_NR_memfd_secret,
        FP_NR_map_shadow_stack, FP_NR_statmount, FP_NR_listmount,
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
    EXPECT(labeled == 7);
    ENDCASE();
}

static void t_feature(void)
{
    CASE("registry-feature");
    static const char *const exp_names[] = {
        "statx", "fchmodat2", "openat2", "faccessat2", "rseq",
        "futex_waitv", "clone3", "io_uring_setup",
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
    for (int fake = 0; fake <= 1; fake++) {
        g_cfg->fake_id0 = fake;
        for (int nr = -1; nr <= 512; nr++) {
            /* Independent oracle: the literal pre-refactor switch.  fchown
             * is the sole fake_id0-gated entry. */
            int want = in_pre_refactor(nr) && (fake || nr != FP_NR_fchown);
            if (fp_svc_is_supported_nr(nr) != want) {
                if (mismatches[fake] == 0)
                    printf("  mismatch fake_id0=%d nr=%d (want %d)\n",
                           fake, nr, want);
                mismatches[fake]++;
            }
        }
        g_cfg->fake_id0 = 0;
    }
    /* 67 entries with fake_id0, 66 without. */
    int f0 = 0, f1 = 0;
    for (int nr = -1; nr <= 512; nr++) {
        g_cfg->fake_id0 = 0;
        f0 += fp_svc_is_supported_nr(nr) != 0;
        g_cfg->fake_id0 = 1;
        f1 += fp_svc_is_supported_nr(nr) != 0;
    }
    g_cfg->fake_id0 = 0;
    EXPECT(f0 == 66);
    EXPECT(f1 == 67);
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
    };
    uint32_t bits[FP_NR_BITMAP_WORDS] = {0};
    for (size_t i = 0; i < TABLE_N; i++)
        if (table[i].tiers & FP_TIER_ENOSYS)
            fp_nr_bitmap_set(bits, (unsigned)table[i].nr);
    int set = 0;
    for (size_t w = 0; w < FP_NR_BITMAP_WORDS; w++)
        set += __builtin_popcount(bits[w]);
    EXPECT(set == 7);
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
    EXPECT(set == 7);
    for (size_t i = 0; i < sizeof(exp) / sizeof(exp[0]); i++)
        EXPECT(fp_nr_bitmap_test(g_stress_bits, (unsigned)exp[i]) == 1);
    EXPECT(fp_nr_bitmap_test(g_stress_bits, (unsigned)FP_NR_openat) == 0);
    ENDCASE();
}

static void t_path_args(void)
{
    CASE("registry-path-args");
    /* Structural invariants: a path mask only describes registers the
     * dispatcher can receive (a0..a3), and only on rows it actually traps.
     * Fast-allowed and fail-closed rows never reach the translator, so a
     * mask there would be unreachable metadata rather than a consumer. */
    for (size_t i = 0; i < TABLE_N; i++) {
        const FpNrDesc *d = &table[i];
        EXPECT((d->path_args & ~FP_NR_PATH_ARGS_MASK) == 0);
        if (d->path_args) {
            EXPECT((d->tiers & FP_TIER_BPF_TRACED) != 0);
            EXPECT((d->tiers & (FP_TIER_FAST_ALLOW | FP_TIER_ENOSYS)) == 0);
        }
        EXPECT(fp_nr_path_arg_count(d) ==
               __builtin_popcount((unsigned)d->path_args));
    }

    /* Pinned masks for the argument shapes the dispatcher distinguishes. */
    static const struct { int nr; uint8_t mask; unsigned count; } exp[] = {
        { FP_NR_openat, FP_NR_PATH_ARG(1), 1 },
        { FP_NR_newfstatat, FP_NR_PATH_ARG(1), 1 },
        { FP_NR_mkdirat, FP_NR_PATH_ARG(1), 1 },
        { FP_NR_symlinkat, FP_NR_PATH_ARG(2), 1 },
        { FP_NR_chdir, FP_NR_PATH_ARG(0), 1 },
        { FP_NR_execve, FP_NR_PATH_ARG(0), 1 },
        { FP_NR_execveat, FP_NR_PATH_ARG(1), 1 },
        { FP_NR_getxattr, FP_NR_PATH_ARG(0), 1 },
        { FP_NR_inotify_add_watch, FP_NR_PATH_ARG(1), 1 },
        { FP_NR_renameat, FP_NR_PATH_ARG(1) | FP_NR_PATH_ARG(3), 2 },
        { FP_NR_renameat2, FP_NR_PATH_ARG(1) | FP_NR_PATH_ARG(3), 2 },
        { FP_NR_linkat, FP_NR_PATH_ARG(1) | FP_NR_PATH_ARG(3), 2 },
        { FP_NR_mount, FP_NR_PATH_ARG(0) | FP_NR_PATH_ARG(1), 2 },
        { FP_NR_pivot_root, FP_NR_PATH_ARG(0) | FP_NR_PATH_ARG(1), 2 },
        { FP_NR_move_mount, FP_NR_PATH_ARG(1) | FP_NR_PATH_ARG(3), 2 },
    };
    for (size_t i = 0; i < sizeof(exp) / sizeof(exp[0]); i++) {
        const FpNrDesc *d = lookup(exp[i].nr);
        EXPECT(d && d->path_args == exp[i].mask);
        EXPECT(d && fp_nr_path_arg_count(d) == exp[i].count);
    }
    /* Non-path sockets and the fail-closed rows stay at zero. */
    EXPECT(lookup(FP_NR_socket)->path_args == 0);
    EXPECT(lookup(FP_NR_landlock_add_rule)->path_args == 0);
    ENDCASE();
}

int main(void)
{
    stubs_reset_cfg();
    t_unique();
    t_fast();
    t_traced();
    t_svc();
    t_svc_matrix();
    t_enosys();
    t_enosys_bitmap();
    t_bitmap_threads();
    t_feature();
    t_path_args();
    SUMMARY("registry");
}
