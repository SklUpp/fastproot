/* Single syscall registry.
 *
 * One row per syscall number the translation layer knows about.  Consumers
 * derive their views from this list instead of keeping private copies:
 *
 *   fastproot.c  - seccomp fast-allow and BPF-traced arrays
 *   svc_patch.c  - fp_svc_is_supported_nr()
 *   trap.c       - fail-closed ENOSYS policy and its diagnostics
 *   features.c   - runtime availability probe list
 *
 * Row order is significant for the BPF program: rows carrying
 * FP_TIER_BPF_TRACED are emitted in table order, so the hot-first order is
 * preserved by keeping the existing sequence.  Tier 0 rows come first only
 * so their relative order is preserved too.
 *
 * Each nr appears exactly once.  tests/unit/test_registry.c enforces that,
 * plus the tier/condition combinations.
 */
#ifndef FP_NR_TABLE_H
#define FP_NR_TABLE_H

#include "fp_sys.h"

/* Descriptive tiers. */
#define FP_TIER_FAST_ALLOW    (1U << 0) /* seccomp: always native, 0 ns */
#define FP_TIER_BPF_TRACED    (1U << 1) /* seccomp: route to the SIGSYS gate */
#define FP_TIER_SVC           (1U << 2) /* svc patching translates and relays */
#define FP_TIER_ENOSYS        (1U << 3) /* fail closed with ENOSYS + warning */
#define FP_TIER_FEATURE_PROBE (1U << 4) /* measured by fp_features_probe() */

/* Trap conditions.  These are not descriptive tiers: they gate whether
 * FP_TIER_BPF_TRACED applies for a given run. */
#define FP_TIER_COND_UNAME    (1U << 5) /* trap only with compat_uname */
#define FP_TIER_COND_FAKE_ID0 (1U << 6) /* trap only with fake_id0 */
/* SVC support that only exists with fake_id0 (fchown).  Separate from
 * FP_TIER_COND_FAKE_ID0: fstat/getuid are traced conditionally but patched
 * unconditionally. */
#define FP_TIER_SVC_FAKE_ID0  (1U << 7)

typedef struct {
    int nr;
    const char *name;
    uint16_t tiers;
    /* Bit i set: argument register i (a0..a3) carries a guest path pointer
     * that the dispatcher translates.  fp_nr_path_arg_count() is the shared
     * consumer so trap.c audits and the registry test agree on the meaning. */
    uint8_t path_args;
    /* Diagnostic label used by the fail-closed policy; NULL unless the row
     * carries FP_TIER_ENOSYS. */
    const char *enosys;
} FpNrDesc;

/* Path-argument mask bits.  Registers a4/a5 never carry paths on arm64, so a
 * row's mask must never set a bit outside this nibble. */
#define FP_NR_PATH_ARG(i)     (1U << (i))
#define FP_NR_PATH_ARGS_MASK  (FP_NR_PATH_ARG(0) | FP_NR_PATH_ARG(1) | \
                               FP_NR_PATH_ARG(2) | FP_NR_PATH_ARG(3))

/* Number of translated path arguments recorded for a row.  The dispatcher
 * policy lane calls this instead of re-deriving the mask; the unit test pins
 * it for the single- and multi-path callers. */
static inline unsigned fp_nr_path_arg_count(const FpNrDesc *d)
{
    return (unsigned)__builtin_popcount((unsigned)(d->path_args &
                                                  FP_NR_PATH_ARGS_MASK));
}

/* FP_NR_ENTRY(nr, name, tiers, path_args, enosys) */
#define FP_NR_TABLE(X)                                                       \
    /* Tier 0: hot syscalls that always run natively. */                     \
    X(FP_NR_read, "read", FP_TIER_FAST_ALLOW, 0, 0)                          \
    X(FP_NR_write, "write", FP_TIER_FAST_ALLOW, 0, 0)                        \
    X(FP_NR_futex, "futex", FP_TIER_FAST_ALLOW, 0, 0)                        \
    X(FP_NR_close, "close", FP_TIER_FAST_ALLOW, 0, 0)                        \
    X(FP_NR_lseek, "lseek", FP_TIER_FAST_ALLOW, 0, 0)                        \
    X(FP_NR_pread64, "pread64", FP_TIER_FAST_ALLOW, 0, 0)                    \
    X(FP_NR_pwrite64, "pwrite64", FP_TIER_FAST_ALLOW, 0, 0)                  \
    X(FP_NR_ppoll, "ppoll", FP_TIER_FAST_ALLOW, 0, 0)                        \
    X(FP_NR_epoll_pwait, "epoll_pwait", FP_TIER_FAST_ALLOW, 0, 0)            \
    X(FP_NR_clock_gettime, "clock_gettime", FP_TIER_FAST_ALLOW, 0, 0)        \
    X(FP_NR_rt_sigreturn, "rt_sigreturn", FP_TIER_FAST_ALLOW, 0, 0)          \
    X(FP_NR_getpid, "getpid", FP_TIER_FAST_ALLOW, 0, 0)                      \
    X(FP_NR_gettid, "gettid", FP_TIER_FAST_ALLOW, 0, 0)                      \
    X(FP_NR_ioctl, "ioctl", FP_TIER_FAST_ALLOW, 0, 0)                        \
    /* Traced syscalls, hottest first (BPF program order). */                \
    X(FP_NR_newfstatat, "newfstatat",                                        \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_openat, "openat", FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)  \
    X(FP_NR_statx, "statx",                                                  \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_FEATURE_PROBE, 1U << 1, 0)  \
    X(FP_NR_faccessat, "faccessat",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_readlinkat, "readlinkat",                                        \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_getcwd, "getcwd", FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)  \
    X(FP_NR_getdents64, "getdents64",                                        \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_mkdirat, "mkdirat",                                              \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_unlinkat, "unlinkat",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_renameat, "renameat",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, (1U << 1) | (1U << 3), 0)            \
    X(FP_NR_renameat2, "renameat2",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, (1U << 1) | (1U << 3), 0)            \
    X(FP_NR_symlinkat, "symlinkat",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 2, 0)                          \
    X(FP_NR_linkat, "linkat",                                                \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, (1U << 1) | (1U << 3), 0)            \
    X(FP_NR_fchmodat, "fchmodat",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_fchmodat2, "fchmodat2",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_FEATURE_PROBE, 1U << 1, 0)  \
    X(FP_NR_fchownat, "fchownat",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_utimensat, "utimensat",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_chdir, "chdir", FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)    \
    X(FP_NR_fchdir, "fchdir", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)        \
    X(FP_NR_chroot, "chroot", FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)  \
    X(FP_NR_execve, "execve", FP_TIER_BPF_TRACED, 1U << 0, 0)                \
    X(FP_NR_execveat, "execveat", FP_TIER_BPF_TRACED, 1U << 1, 0)            \
    X(FP_NR_openat2, "openat2",                                              \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_FEATURE_PROBE, 1U << 1, 0)  \
    X(FP_NR_faccessat2, "faccessat2",                                        \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_FEATURE_PROBE, 1U << 1, 0)  \
    X(FP_NR_mknodat, "mknodat",                                              \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_truncate, "truncate",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_statfs, "statfs", FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)  \
    X(FP_NR_getxattr, "getxattr",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_lgetxattr, "lgetxattr",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_setxattr, "setxattr",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_lsetxattr, "lsetxattr",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_listxattr, "listxattr",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_llistxattr, "llistxattr",                                        \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_removexattr, "removexattr",                                      \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_lremovexattr, "lremovexattr",                                    \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 0, 0)                          \
    X(FP_NR_inotify_add_watch, "inotify_add_watch",                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 1U << 1, 0)                          \
    X(FP_NR_bind, "bind", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)            \
    X(FP_NR_connect, "connect", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)      \
    X(FP_NR_sendmsg, "sendmsg", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)      \
    X(FP_NR_accept, "accept", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)        \
    X(FP_NR_accept4, "accept4", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)      \
    X(FP_NR_recvmsg, "recvmsg", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)      \
    X(FP_NR_socket, "socket", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)        \
    X(FP_NR_recvfrom, "recvfrom", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)    \
    X(FP_NR_getsockname, "getsockname",                                      \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_getpeername, "getpeername",                                      \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_rt_sigprocmask, "rt_sigprocmask",                                \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_rt_sigaction, "rt_sigaction",                                    \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_brk, "brk", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)              \
    X(FP_NR_dup, "dup", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)              \
    X(FP_NR_dup3, "dup3", FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)            \
    X(FP_NR_close_range, "close_range",                                      \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_rseq, "rseq",                                                    \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_FEATURE_PROBE, 0, 0)        \
    X(FP_NR_futex_waitv, "futex_waitv",                                      \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_FEATURE_PROBE, 0, 0)        \
    X(FP_NR_set_robust_list, "set_robust_list",                              \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_get_robust_list, "get_robust_list",                              \
      FP_TIER_BPF_TRACED | FP_TIER_SVC, 0, 0)                                \
    X(FP_NR_open_tree, "open_tree", FP_TIER_BPF_TRACED, 1U << 1, 0)          \
    X(FP_NR_clone3, "clone3",                                                \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_FEATURE_PROBE, 0, 0)        \
    X(FP_NR_io_uring_setup, "io_uring_setup",                                \
      FP_TIER_BPF_TRACED | FP_TIER_FEATURE_PROBE, 0, 0)                      \
    X(FP_NR_io_uring_enter, "io_uring_enter", FP_TIER_BPF_TRACED, 0, 0)      \
    X(FP_NR_io_uring_register, "io_uring_register",                          \
      FP_TIER_BPF_TRACED, 0, 0)                                              \
    X(FP_NR_name_to_handle_at, "name_to_handle_at",                          \
      FP_TIER_BPF_TRACED, 1U << 1, 0)                                        \
    X(FP_NR_open_by_handle_at, "open_by_handle_at",                          \
      FP_TIER_BPF_TRACED, 0, 0)                                              \
    X(FP_NR_mount, "mount", FP_TIER_BPF_TRACED, (1U << 0) | (1U << 1), 0)    \
    X(FP_NR_umount2, "umount2", FP_TIER_BPF_TRACED, 1U << 0, 0)              \
    X(FP_NR_pivot_root, "pivot_root",                                        \
      FP_TIER_BPF_TRACED, (1U << 0) | (1U << 1), 0)                          \
    X(FP_NR_move_mount, "move_mount",                                        \
      FP_TIER_BPF_TRACED, (1U << 1) | (1U << 3), 0)                          \
    X(FP_NR_fsopen, "fsopen", FP_TIER_BPF_TRACED, 0, 0)                      \
    X(FP_NR_fsconfig, "fsconfig", FP_TIER_BPF_TRACED, 0, 0)                  \
    X(FP_NR_fsmount, "fsmount", FP_TIER_BPF_TRACED, 0, 0)                    \
    X(FP_NR_fspick, "fspick", FP_TIER_BPF_TRACED, 1U << 1, 0)                \
    X(FP_NR_mount_setattr, "mount_setattr",                                  \
      FP_TIER_BPF_TRACED, 1U << 1, 0)                                        \
    X(FP_NR_unshare, "unshare", FP_TIER_BPF_TRACED, 0, 0)                    \
    X(FP_NR_setns, "setns", FP_TIER_BPF_TRACED, 0, 0)                        \
    X(FP_NR_fanotify_mark, "fanotify_mark", FP_TIER_BPF_TRACED, 0, 0)        \
    /* Fail-closed policy: trapped everywhere and answered with ENOSYS. */   \
    X(FP_NR_landlock_create_ruleset, "landlock_create_ruleset",              \
      FP_TIER_BPF_TRACED | FP_TIER_ENOSYS | FP_TIER_FEATURE_PROBE, 0,        \
      "landlock_create_ruleset")                                             \
    X(FP_NR_landlock_add_rule, "landlock_add_rule",                          \
      FP_TIER_BPF_TRACED | FP_TIER_ENOSYS | FP_TIER_FEATURE_PROBE, 0,        \
      "landlock_add_rule")                                                   \
    X(FP_NR_landlock_restrict_self, "landlock_restrict_self",                \
      FP_TIER_BPF_TRACED | FP_TIER_ENOSYS | FP_TIER_FEATURE_PROBE, 0,        \
      "landlock_restrict_self")                                              \
    X(FP_NR_memfd_secret, "memfd_secret",                                    \
      FP_TIER_BPF_TRACED | FP_TIER_ENOSYS | FP_TIER_FEATURE_PROBE, 0,        \
      "memfd_secret")                                                        \
    X(FP_NR_map_shadow_stack, "map_shadow_stack",                            \
      FP_TIER_BPF_TRACED | FP_TIER_ENOSYS | FP_TIER_FEATURE_PROBE, 0,        \
      "map_shadow_stack")                                                    \
    X(FP_NR_statmount, "statmount",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_ENOSYS | FP_TIER_FEATURE_PROBE, 0,        \
      "statmount")                                                           \
    X(FP_NR_listmount, "listmount",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_ENOSYS | FP_TIER_FEATURE_PROBE, 0,        \
      "listmount")                                                           \
    /* Conditional traps: only present when the matching feature is on. */   \
    X(FP_NR_uname, "uname",                                                  \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_UNAME, 0, 0)           \
    X(FP_NR_fstat, "fstat",                                                  \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_fchown, "fchown",                                                \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0 |             \
          FP_TIER_SVC_FAKE_ID0, 0, 0)                                        \
    X(FP_NR_getuid, "getuid",                                                \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_geteuid, "geteuid",                                              \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_getgid, "getgid",                                                \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_getegid, "getegid",                                              \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_getresuid, "getresuid",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_getresgid, "getresgid",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_getgroups, "getgroups",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_SVC | FP_TIER_COND_FAKE_ID0, 0, 0)        \
    X(FP_NR_setuid, "setuid",                                                \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setgid, "setgid",                                                \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setreuid, "setreuid",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setregid, "setregid",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setresuid, "setresuid",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setresgid, "setresgid",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setfsuid, "setfsuid",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setfsgid, "setfsgid",                                            \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    X(FP_NR_setgroups, "setgroups",                                          \
      FP_TIER_BPF_TRACED | FP_TIER_COND_FAKE_ID0, 0, 0)                      \
    /* Patch/probe only: no seccomp routing of their own. */                 \
    X(FP_NR_prctl, "prctl", FP_TIER_SVC, 0, 0)                               \
    X(FP_NR_sendto, "sendto", FP_TIER_SVC, 0, 0)                             \
    X(FP_NR_memfd_create, "memfd_create", FP_TIER_FEATURE_PROBE, 0, 0)       \
    X(FP_NR_pidfd_open, "pidfd_open", FP_TIER_FEATURE_PROBE, 0, 0)

#define FP_NR_ENTRY_ROW(nr, name, tiers, path_args, enosys) \
    { (nr), (name), (tiers), (path_args), (enosys) },

/* Define a file-scope table:
 *     static const FpNrDesc g_nr_table[] = { FP_NR_TABLE_ROWS }; */
#define FP_NR_TABLE_ROWS FP_NR_TABLE(FP_NR_ENTRY_ROW)

/* 512-bit membership bitmap for the hot path (a tier check must not walk the
 * registry on every syscall).  Callers own the storage and fill it once from
 * FP_NR_TABLE_ROWS; fp_nr_bitmap_test() is a single bounds check plus a
 * load/shift for every nr the kernel can issue. */
#define FP_NR_BITMAP_WORDS 16U /* 512 syscall numbers */

static inline void fp_nr_bitmap_set(uint32_t *map, unsigned nr)
{
    if (nr < FP_NR_BITMAP_WORDS * 32U)
        __atomic_fetch_or(&map[nr >> 5], 1U << (nr & 31U),
                          __ATOMIC_RELAXED);
}

static inline int fp_nr_bitmap_test(const uint32_t *map, unsigned nr)
{
    if (nr >= FP_NR_BITMAP_WORDS * 32U) return 0;
    /* Paired with the relaxed fetch_or writers: a late builder racing this
     * load must not be a data race (readiness ordering is acquire/release). */
    uint32_t word = __atomic_load_n(&map[nr >> 5], __ATOMIC_RELAXED);
    return (int)((word >> (nr & 31U)) & 1U);
}

/* Idempotent concurrent fill: several threads may race to populate the same
 * map on first use.  Plain |= is a read-modify-write and can drop a bit set
 * by a sibling (or overwrite it after readiness); fetch_or only ever sets
 * bits, so a late builder cannot undo another's work. */
static inline void fp_nr_bitmap_fill(uint32_t *map, const FpNrDesc *rows,
                                     size_t count, uint16_t tier)
{
    for (size_t i = 0; i < count; i++) {
        unsigned nr = (unsigned)rows[i].nr;
        if (!(rows[i].tiers & tier) || nr >= FP_NR_BITMAP_WORDS * 32U)
            continue;
        __atomic_fetch_or(&map[nr >> 5], 1U << (nr & 31U),
                          __ATOMIC_RELAXED);
    }
}

#endif /* FP_NR_TABLE_H */
