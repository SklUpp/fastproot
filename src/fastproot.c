#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include "fp_config.h"
#include "fp_sys.h"

static volatile sig_atomic_t g_child_pid = -1;
static void forward_signal(int sig) {
    pid_t p = (pid_t)g_child_pid;
    if (p > 0) kill(p, sig);
}
static void die(const char *msg) {
    fprintf(stderr, "fastproot: %s: %s\n", msg, strerror(errno));
    exit(127);
}

static void trim_trailing_slashes(char *s) {
    size_t n = strlen(s);
    while (n > 1 && s[n - 1] == '/') s[--n] = '\0';
}

static void normalize_path(const char *in, char *out, size_t out_sz) {
    char tmp[PATH_MAX];
    if (realpath(in, tmp) != NULL) {
        snprintf(out, out_sz, "%s", tmp);
    } else {
        snprintf(out, out_sz, "%s", in);
        trim_trailing_slashes(out);
    }
}

static void normalize_guest_path(const char *in, char *out, size_t out_sz) {
    if (in[0] != '/') {
        snprintf(out, out_sz, "/%s", in);
    } else {
        snprintf(out, out_sz, "%s", in);
    }
    trim_trailing_slashes(out);
}

static int cmp_bind_desc(const void *a, const void *b) {
    const FpBind *ba = (const FpBind *)a;
    const FpBind *bb = (const FpBind *)b;
    if (ba->glen != bb->glen)
        return (bb->glen > ba->glen) ? 1 : -1;
    return strcmp(ba->guest, bb->guest);
}

static void find_loader_and_preload(const char *cli_loader, const char *cli_preload,
                                    char *loader_out, size_t lsz,
                                    char *preload_out, size_t psz) {
    if (cli_loader && cli_loader[0] && access(cli_loader, X_OK) == 0) {
        normalize_path(cli_loader, loader_out, lsz);
    } else {
        const char *env = getenv("FASTPROOT_LOADER");
        if (env && env[0] && access(env, X_OK) == 0) {
            normalize_path(env, loader_out, lsz);
        } else {
            char self[PATH_MAX];
            ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
            if (n > 0) {
                self[n] = '\0';
                char *sl = strrchr(self, '/');
                if (sl) {
                    *sl = '\0';
                    static const char *const rels[] = {
                        "fastproot-loader",
                        "libfastproot_loader.so",
                        "../libexec/fastproot/fastproot-loader",
                    };
                    for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]); i++) {
                        snprintf(loader_out, lsz, "%s/%s", self, rels[i]);
                        if (access(loader_out, X_OK) == 0) {
                            normalize_path(loader_out, loader_out, lsz);
                            break;
                        }
                    }
                }
            }
        }
    }
    if (!loader_out[0]) {
        fprintf(stderr, "fastproot: cannot locate fastproot-loader or libfastproot_loader.so\n");
        exit(127);
    }

    if (cli_preload && cli_preload[0] && access(cli_preload, R_OK) == 0) {
        normalize_path(cli_preload, preload_out, psz);
        return;
    }
    const char *penv = getenv("FASTPROOT_PRELOAD");
    if (penv && penv[0] && access(penv, R_OK) == 0) {
        normalize_path(penv, preload_out, psz);
        return;
    }
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", loader_out);
    char *sl = strrchr(tmp, '/');
    if (sl) {
        *sl = '\0';
        snprintf(preload_out, psz, "%s/libfp_preload.so", tmp);
        if (access(preload_out, R_OK) == 0) return;
    }
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n > 0) {
        self[n] = '\0';
        char *ssl = strrchr(self, '/');
        if (ssl) {
            *ssl = '\0';
            snprintf(preload_out, psz, "%s/../libexec/fastproot/libfp_preload.so", self);
            if (access(preload_out, R_OK) == 0) {
                normalize_path(preload_out, preload_out, psz);
                return;
            }
        }
    }
    preload_out[0] = '\0';
}

/* Dynamic BPF builder so jump offsets stay exact */
typedef struct {
    struct sock_filter insns[512];
    size_t len;
} BpfBuilder;

static void bpf_emit(BpfBuilder *b, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
    if (b->len >= 512) {
        fprintf(stderr, "fastproot: BPF program overflow\n");
        exit(127);
    }
    b->insns[b->len++] = (struct sock_filter){ code, jt, jf, k };
}

static int install_seccomp(const FpConfig *cfg) {
    /* Top hot syscalls that ALWAYS go native (Tier 0, 0 ns) */
    static const int fast_allow[] = {
        FP_NR_read, FP_NR_write, FP_NR_futex, FP_NR_close, FP_NR_lseek,
        FP_NR_pread64, FP_NR_pwrite64, FP_NR_ppoll, FP_NR_epoll_pwait,
        FP_NR_clock_gettime, FP_NR_rt_sigreturn, FP_NR_getpid, FP_NR_gettid,
        FP_NR_ioctl
    };
    const int n_fast_allow = (int)(sizeof(fast_allow) / sizeof(fast_allow[0]));

    /* Traced syscalls ordered hottest-first */
    int traced[128];
    int n_traced = 0;

    #define ADD_NR(x) do { \
        if (n_traced >= (int)(sizeof(traced) / sizeof(traced[0]))) { \
            fprintf(stderr, "fastproot: traced syscall table overflow\n"); \
            return -1; \
        } \
        traced[n_traced++] = (x); \
    } while (0)
    ADD_NR(FP_NR_newfstatat);
    ADD_NR(FP_NR_openat);
    ADD_NR(FP_NR_statx);
    ADD_NR(FP_NR_faccessat);
    ADD_NR(FP_NR_readlinkat);
    ADD_NR(FP_NR_getcwd);
    ADD_NR(FP_NR_getdents64);
    ADD_NR(FP_NR_mkdirat);
    ADD_NR(FP_NR_unlinkat);
    ADD_NR(FP_NR_renameat);
    ADD_NR(FP_NR_renameat2);
    ADD_NR(FP_NR_symlinkat);
    ADD_NR(FP_NR_linkat);
    ADD_NR(FP_NR_fchmodat);
    ADD_NR(FP_NR_fchmodat2);
    ADD_NR(FP_NR_fchownat);
    ADD_NR(FP_NR_utimensat);
    ADD_NR(FP_NR_chdir);
    ADD_NR(FP_NR_fchdir);
    ADD_NR(FP_NR_chroot);
    ADD_NR(FP_NR_execve);
    ADD_NR(FP_NR_execveat);
    ADD_NR(FP_NR_openat2);
    ADD_NR(FP_NR_faccessat2);
    ADD_NR(FP_NR_mknodat);
    ADD_NR(FP_NR_truncate);
    ADD_NR(FP_NR_statfs);
    ADD_NR(FP_NR_getxattr);
    ADD_NR(FP_NR_lgetxattr);
    ADD_NR(FP_NR_setxattr);
    ADD_NR(FP_NR_lsetxattr);
    ADD_NR(FP_NR_listxattr);
    ADD_NR(FP_NR_llistxattr);
    ADD_NR(FP_NR_removexattr);
    ADD_NR(FP_NR_lremovexattr);
    ADD_NR(FP_NR_inotify_add_watch);
    ADD_NR(FP_NR_bind);
    ADD_NR(FP_NR_connect);
    ADD_NR(FP_NR_sendmsg);
    ADD_NR(FP_NR_accept);
    ADD_NR(FP_NR_accept4);
    ADD_NR(FP_NR_recvmsg);
    ADD_NR(FP_NR_socket);
    ADD_NR(FP_NR_recvfrom);
    ADD_NR(FP_NR_getsockname);
    ADD_NR(FP_NR_getpeername);
    ADD_NR(FP_NR_rt_sigprocmask);
    ADD_NR(FP_NR_rt_sigaction);
    ADD_NR(FP_NR_brk);
    ADD_NR(FP_NR_dup);
    ADD_NR(FP_NR_dup3);
    ADD_NR(FP_NR_close_range);
    ADD_NR(FP_NR_rseq);
    ADD_NR(FP_NR_futex_waitv);
    ADD_NR(FP_NR_set_robust_list);
    ADD_NR(FP_NR_get_robust_list);
    ADD_NR(FP_NR_open_tree);
    ADD_NR(FP_NR_clone3);
    ADD_NR(FP_NR_io_uring_setup);
    ADD_NR(FP_NR_io_uring_enter);
    ADD_NR(FP_NR_io_uring_register);
    ADD_NR(FP_NR_name_to_handle_at);
    ADD_NR(FP_NR_open_by_handle_at);
    ADD_NR(FP_NR_mount);
    ADD_NR(FP_NR_umount2);
    ADD_NR(FP_NR_pivot_root);
    ADD_NR(FP_NR_move_mount);
    ADD_NR(FP_NR_fsopen);
    ADD_NR(FP_NR_fsconfig);
    ADD_NR(FP_NR_fsmount);
    ADD_NR(FP_NR_fspick);
    ADD_NR(FP_NR_mount_setattr);
    ADD_NR(FP_NR_unshare);
    ADD_NR(FP_NR_setns);
    ADD_NR(FP_NR_fanotify_mark);
    /* Fail-closed policy nrs: trap them at any non-gate IP even without svc
     * patching, so a permissive host cannot answer them behind our back. */
    ADD_NR(FP_NR_landlock_create_ruleset);
    ADD_NR(FP_NR_landlock_add_rule);
    ADD_NR(FP_NR_landlock_restrict_self);
    ADD_NR(FP_NR_memfd_secret);
    ADD_NR(FP_NR_map_shadow_stack);
    ADD_NR(FP_NR_statmount);
    ADD_NR(FP_NR_listmount);

    if (cfg->compat_uname) {
        ADD_NR(FP_NR_uname);
    }
    if (cfg->fake_id0) {
        ADD_NR(FP_NR_fstat);
        ADD_NR(FP_NR_fchown);
        ADD_NR(FP_NR_getuid);
        ADD_NR(FP_NR_geteuid);
        ADD_NR(FP_NR_getgid);
        ADD_NR(FP_NR_getegid);
        ADD_NR(FP_NR_getresuid);
        ADD_NR(FP_NR_getresgid);
        ADD_NR(FP_NR_getgroups);
        ADD_NR(FP_NR_setuid);
        ADD_NR(FP_NR_setgid);
        ADD_NR(FP_NR_setreuid);
        ADD_NR(FP_NR_setregid);
        ADD_NR(FP_NR_setresuid);
        ADD_NR(FP_NR_setresgid);
        ADD_NR(FP_NR_setfsuid);
        ADD_NR(FP_NR_setfsgid);
        ADD_NR(FP_NR_setgroups);
    }
    #undef ADD_NR

    BpfBuilder b = {0};

    /* 0..2: Check arch == AUDIT_ARCH_AARCH64 */
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, arch));
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_AARCH64);
    bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | FP_ENOSYS);

    /* 3: Load syscall nr */
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, nr));

    int early_sendto_insns = 6;
    int early_clone_insns = 8;
    int early_fcntl_insns = 5;
    int prctl_insns = 6;
    /* Distance from the first fast_allow insn to ret_allow */
    int after_fast_to_allow = early_sendto_insns + early_clone_insns + early_fcntl_insns + n_traced + prctl_insns;
    if (after_fast_to_allow + n_fast_allow - 1 > 255) {
        fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
        return -1;
    }
    /* Hot native Tier 0 allow list (early exit in <=15 insns) */
    for (int i = 0; i < n_fast_allow; i++) {
        int rem = n_fast_allow - 1 - i;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(rem + after_fast_to_allow), 0, (uint32_t)fast_allow[i]);
    }

    /* Early sendto check (6 insns): if dest_addr == NULL, allow natively */
    {
        int to_allow = 1 + early_clone_insns + early_fcntl_insns + n_traced + prctl_insns;
        int to_gate = early_clone_insns + early_fcntl_insns + n_traced + prctl_insns + 1;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 5, FP_NR_sendto);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[4]) + 4);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[4]));
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_allow, 0, 0);
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_gate);
    }
    /* Early clone check (8 insns): trap fork/vfork (!(flags & CLONE_THREAD) &&
     * child_stack == 0, both words) so post-fork/vfork state is isolated.
     * clone() with CLONE_THREAD or any explicit stack stays native. */
    {
        int to_allow_from_js = 5 + early_fcntl_insns + n_traced + prctl_insns;
        int to_allow_from_hi = 3 + early_fcntl_insns + n_traced + prctl_insns;
        int to_allow_from_lo = 1 + early_fcntl_insns + n_traced + prctl_insns;
        int to_gate = early_fcntl_insns + n_traced + prctl_insns + 1;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 7, FP_NR_clone);                    /* 0 */
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[0]));     /* 1 */
        bpf_emit(&b, BPF_JMP | BPF_JSET | BPF_K, (uint8_t)to_allow_from_js, 0, FP_CLONE_THREAD); /* 2 */
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[1]) + 4); /* 3 */
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, (uint8_t)to_allow_from_hi, 0);       /* 4 */
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[1]));     /* 5 */
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, (uint8_t)to_allow_from_lo, 0);       /* 6 */
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_gate);                       /* 7 */
    }

    /* Early fcntl check (5 insns): only trap F_DUPFD / F_DUPFD_CLOEXEC to clear g_dirfd_safe/vdir */
    {
        int to_allow = n_traced + prctl_insns;
        int to_gate = n_traced + prctl_insns + 1;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 4, FP_NR_fcntl);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[1]));
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(to_gate + 2), 0, FP_F_DUPFD);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)(to_gate + 1), 0, FP_F_DUPFD_CLOEXEC);
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_allow);
    }
    for (int i = 0; i < n_traced; i++) {
        int rem_traced = n_traced - 1 - i;
        int to_gate = rem_traced + prctl_insns + 1;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_gate, 0, (uint32_t)traced[i]);
    }
    /* prctl block (6 insns): dumpable + virtualized PR_GET_SECCOMP / PR_SET_SECCOMP */
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 5, FP_NR_prctl);
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[0]));
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 4, 0, FP_PR_SET_DUMPABLE);
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 3, 0, FP_PR_GET_DUMPABLE);
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 2, 0, FP_PR_GET_SECCOMP);
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, FP_PR_SET_SECCOMP);

    /* ret_allow: */
    bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

    /* check_gate (7 insns) */
    uint32_t hi = (uint32_t)(cfg->gate_addr >> 32);
    uint32_t lo = (uint32_t)(cfg->gate_addr & 0xffffffffU);
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, instruction_pointer) + 4);
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 3, hi);
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, instruction_pointer));
    bpf_emit(&b, BPF_JMP | BPF_JGE | BPF_K, 0, 1, lo);
    bpf_emit(&b, BPF_JMP | BPF_JGE | BPF_K, 0, 1, lo + (uint32_t)cfg->page_size);
    bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP | cfg->trap_tag);
    bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    struct sock_fprog prog = {
        .len = (unsigned short)b.len,
        .filter = b.insns,
    };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
        return -1;
    return 0;
}

/* Parse strict decimal "uid" or "uid:gid"; gid defaults to uid. */
static int parse_id_spec(const char *s, uint32_t *uid, uint32_t *gid) {
    if (s[0] < '0' || s[0] > '9') return -1;
    char *end = NULL;
    errno = 0;
    unsigned long u = strtoul(s, &end, 10);
    if (end == s || errno == ERANGE || u > UINT32_MAX) return -1;
    unsigned long g = u;
    if (*end == ':') {
        const char *gs = end + 1;
        if (gs[0] < '0' || gs[0] > '9') return -1;
        errno = 0;
        g = strtoul(gs, &end, 10);
        if (end == gs || errno == ERANGE || g > UINT32_MAX) return -1;
    }
    if (*end != '\0') return -1;
    *uid = (uint32_t)u;
    *gid = (uint32_t)g;
    return 0;
}

static void usage(FILE *out) {
    fprintf(out,
        "Usage: fastproot [options] [--] [command [args...]]\n"
        "  -r, --rootfs=PATH          Guest rootfs directory (default /)\n"
        "  -b, --bind=HOST[:GUEST]    Bind host path into guest\n"
        "  -w, --pwd=PATH             Initial guest working directory (default /)\n"
        "  -0, --root-id              Emulate uid/gid 0\n"
        "  -i, --change-id=UID[:GID]  Emulate uid/gid (gid defaults to uid)\n"
        "  -k, --kernel-release=REL   Emulate uname -r\n"
        "  -L, --link2symlink         Emulate hardlinks via symlinks on EACCES/EPERM\n"
        "      --umask=MODE           Set guest initial umask (octal, e.g. 022)\n"
        "      --clean-env            Start guest with a sanitized environment\n"
        "      --distro=NAME          Use proot-distro guest NAME for defaults\n"
        "      --loader=PATH          Explicit fastproot-loader / libfastproot_loader.so path\n"
        "      --preload=PATH         Explicit libfp_preload.so path\n"
        "      --no-svc-patch         Disable binary svc #0 patching (SIGSYS-only)\n"
        "      --no-preload           Disable Tier A glibc LD_PRELOAD fastpath\n"
        "      --no-android-compat    Disable virtual /linkerconfig, /dev, /proc, resolv.conf stubs\n"
        "      --probe                Run Tier 1 runtime preflight check (JSON) and exit\n"
        "      --version              Print version and exit\n"
        "  -v, --verbose              Verbose logging\n"
        "  -h, --help                 Show this help\n");
}

int main(int argc, char **argv) {
    FpConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = FP_MAGIC;
    cfg.version = FP_VERSION;
    cfg.gate_addr = FP_GATE_ADDR;
    cfg.page_size = (uint64_t)sysconf(_SC_PAGESIZE);
    cfg.trap_tag = FP_TRAP_TAG;
    cfg.svc_patch = 1;
    cfg.use_preload = 1;
    cfg.android_compat = 1;
    cfg.real_uid = (uint32_t)getuid();
    cfg.real_gid = (uint32_t)getgid();
    struct rlimit rlim = {0, 0};
    if (getrlimit(RLIMIT_NOFILE, &rlim) == 0)
        cfg.rlim_nofile = (uint32_t)rlim.rlim_cur;
    strcpy(cfg.rootfs, "/");
    cfg.rootfs_len = 1;
    char init_cwd[PATH_MAX] = "/";
    char cli_loader[PATH_MAX] = "";
    char cli_preload[PATH_MAX] = "";
    const char *distro = NULL;
    int clean_env = 0;
    int have_rootfs = 0, have_pwd = 0, have_id = 0;
    int have_uname = 0, have_umask = 0;
    int do_probe = 0;
    int cmd_idx = argc;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--") == 0) {
            cmd_idx = i + 1;
            break;
        }
        if (arg[0] != '-') {
            cmd_idx = i;
            break;
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(arg, "--version") == 0) {
            printf("fastproot 0.1.0 (aarch64)\n");
            return 0;
        } else if (strcmp(arg, "--probe") == 0) {
            do_probe = 1;
        } else if (strncmp(arg, "--loader=", 9) == 0) {
            snprintf(cli_loader, sizeof(cli_loader), "%s", arg + 9);
        } else if (strncmp(arg, "--preload=", 10) == 0) {
            snprintf(cli_preload, sizeof(cli_preload), "%s", arg + 10);
        } else if (strcmp(arg, "-0") == 0 || strcmp(arg, "--root-id") == 0) {
            cfg.fake_id0 = 1;
            cfg.target_uid = 0;
            cfg.target_gid = 0;
            have_id = 1;
        } else if (strcmp(arg, "-i") == 0 || strcmp(arg, "--change-id") == 0 ||
                   strncmp(arg, "--change-id=", 12) == 0) {
            const char *val;
            if (arg[1] == 'i') {
                val = (++i < argc) ? argv[i] : NULL;
            } else if (arg[11] == '=') {
                val = arg + 12;
            } else {
                val = (++i < argc) ? argv[i] : NULL;
            }
            uint32_t uid = 0, gid = 0;
            if (!val || parse_id_spec(val, &uid, &gid) != 0) {
                fprintf(stderr, "fastproot: invalid id spec: %s\n", val ? val : "(missing)");
                usage(stderr);
                return 2;
            }
            cfg.fake_id0 = 1;
            cfg.target_uid = uid;
            cfg.target_gid = gid;
            have_id = 1;
        } else if (strcmp(arg, "-L") == 0 || strcmp(arg, "--link2symlink") == 0) {
            cfg.link2symlink = 1;
        } else if (strcmp(arg, "--no-svc-patch") == 0) {
            cfg.svc_patch = 0;
        } else if (strcmp(arg, "--no-preload") == 0) {
            cfg.use_preload = 0;
        } else if (strcmp(arg, "--no-android-compat") == 0) {
            cfg.android_compat = 0;
        } else if (strncmp(arg, "--umask=", 8) == 0) {
            const char *s = arg + 8;
            char *end = NULL;
            errno = 0;
            unsigned long m = strtoul(s, &end, 8);
            if (s[0] < '0' || s[0] > '7' || end == s || *end != '\0' ||
                errno == ERANGE || m > 0777) {
                fprintf(stderr, "fastproot: invalid umask: %s\n", s);
                return 2;
            }
            cfg.set_umask = 1;
            cfg.guest_umask = (uint32_t)m;
            have_umask = 1;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cfg.verbose = 1;
        } else if (strcmp(arg, "-r") == 0 || strncmp(arg, "--rootfs=", 9) == 0) {
            const char *val = (arg[1] == 'r') ? (++i < argc ? argv[i] : NULL) : arg + 9;
            if (!val) { usage(stderr); return 2; }
            normalize_path(val, cfg.rootfs, sizeof(cfg.rootfs));
            cfg.rootfs_len = (uint32_t)strlen(cfg.rootfs);
            have_rootfs = 1;
        } else if (strcmp(arg, "-w") == 0 || strncmp(arg, "--pwd=", 6) == 0) {
            const char *val = (arg[1] == 'w') ? (++i < argc ? argv[i] : NULL) : arg + 6;
            if (!val) { usage(stderr); return 2; }
            normalize_guest_path(val, init_cwd, sizeof(init_cwd));
            have_pwd = 1;
        } else if (strcmp(arg, "-k") == 0 || strncmp(arg, "--kernel-release=", 17) == 0) {
            const char *val = (arg[1] == 'k') ? (++i < argc ? argv[i] : NULL) : arg + 17;
            if (!val) { usage(stderr); return 2; }
            cfg.compat_uname = 1;
            snprintf(cfg.uts_release, sizeof(cfg.uts_release), "%s", val);
            have_uname = 1;
        } else if (strcmp(arg, "-b") == 0 || strncmp(arg, "--bind=", 7) == 0) {
            const char *val = (arg[1] == 'b') ? (++i < argc ? argv[i] : NULL) : arg + 7;
            if (!val) { usage(stderr); return 2; }
            if (cfg.nbinds >= FP_MAX_BINDS) {
                fprintf(stderr, "fastproot: too many binds\n");
                return 2;
            }
            const char *col = strchr(val, ':');
            char hraw[PATH_MAX], graw[PATH_MAX];
            if (col) {
                size_t hl = (size_t)(col - val);
                if (hl == 0 || hl >= sizeof(hraw)) { usage(stderr); return 2; }
                memcpy(hraw, val, hl);
                hraw[hl] = '\0';
                snprintf(graw, sizeof(graw), "%s", col + 1);
            } else {
                snprintf(hraw, sizeof(hraw), "%s", val);
                snprintf(graw, sizeof(graw), "%s", val);
            }
            FpBind *b = &cfg.binds[cfg.nbinds++];
            normalize_path(hraw, b->host, sizeof(b->host));
            normalize_guest_path(graw, b->guest, sizeof(b->guest));
            b->hlen = (uint32_t)strlen(b->host);
            b->glen = (uint32_t)strlen(b->guest);
        } else if (strcmp(arg, "--clean-env") == 0) {
            clean_env = 1;
        } else if (strcmp(arg, "--distro") == 0 || strncmp(arg, "--distro=", 9) == 0) {
            const char *val = (arg[8] == '=') ? arg + 9 : (++i < argc ? argv[i] : NULL);
            if (!val) {
                fprintf(stderr, "fastproot: --distro requires a name\n");
                return 2;
            }
            if (!val[0] || strchr(val, '/') || strcmp(val, ".") == 0 || strcmp(val, "..") == 0) {
                fprintf(stderr, "fastproot: invalid distro name: %s\n", val[0] ? val : "(empty)");
                return 2;
            }
            distro = val;
        } else {
            fprintf(stderr, "fastproot: unknown option: %s\n", arg);
            usage(stderr);
            return 2;
        }
    }

    if (distro) {
        if (!have_rootfs) {
            const char *prefix = getenv("PREFIX");
            if (!prefix || !prefix[0]) prefix = "/data/data/com.termux/files/usr";
            char path[PATH_MAX];
            int pn = snprintf(path, sizeof(path),
                     "%s/var/lib/proot-distro/installed-rootfs/%s", prefix, distro);
            if (pn < 0 || (size_t)pn >= sizeof(path)) {
                fprintf(stderr, "fastproot: distro rootfs path too long\n");
                return 2;
            }
            struct stat st;
            if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode) ||
                access(path, R_OK | X_OK) != 0) {
                fprintf(stderr,
                        "fastproot: distro '%s' not found (checked %s); "
                        "set PREFIX or pass -r manually\n", distro, path);
                return 2;
            }
            normalize_path(path, cfg.rootfs, sizeof(cfg.rootfs));
            cfg.rootfs_len = (uint32_t)strlen(cfg.rootfs);
        }
        if (!have_id) {
            cfg.fake_id0 = 1;
            cfg.target_uid = 0;
            cfg.target_gid = 0;
        }
        if (!have_uname) {
            cfg.compat_uname = 1;
            snprintf(cfg.uts_release, sizeof(cfg.uts_release), "%s", "6.6.0-fastproot");
        }
        if (!have_umask) {
            cfg.set_umask = 1;
            cfg.guest_umask = 022;
        }
        cfg.link2symlink = 1;
        clean_env = 1;
        if (!have_pwd)
            snprintf(init_cwd, sizeof(init_cwd), "%s", "/root");
    }

    if (cfg.nbinds > 1)
        qsort(cfg.binds, cfg.nbinds, sizeof(FpBind), cmp_bind_desc);

    find_loader_and_preload(cli_loader, cli_preload,
                            cfg.loader_path, sizeof(cfg.loader_path),
                            cfg.preload_path, sizeof(cfg.preload_path));
    if (!cfg.use_preload)
        cfg.preload_path[0] = '\0';

    if (do_probe) {
        void *gp = mmap((void *)cfg.gate_addr, (size_t)cfg.page_size,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        int gate_ok = (gp != MAP_FAILED);
        if (gate_ok) {
            if (mprotect(gp, (size_t)cfg.page_size, PROT_READ | PROT_EXEC) != 0)
                gate_ok = 0;
            munmap(gp, (size_t)cfg.page_size);
        }
        int seccomp_ok = 0;
        pid_t ppid = fork();
        if (ppid == 0) {
            _exit(install_seccomp(&cfg) == 0 ? 0 : 1);
        } else if (ppid > 0) {
            int pst = 1;
            waitpid(ppid, &pst, 0);
            seccomp_ok = WIFEXITED(pst) && WEXITSTATUS(pst) == 0;
        }
        int ok = gate_ok && seccomp_ok && cfg.loader_path[0] != '\0';
        printf("{\"ok\":%s,\"abi\":\"aarch64\",\"page_size\":%llu,\"loader\":\"%s\",\"preload\":\"%s\",\"gate_ok\":%s,\"seccomp_ok\":%s}\n",
               ok ? "true" : "false",
               (unsigned long long)cfg.page_size,
               cfg.loader_path,
               cfg.preload_path,
               gate_ok ? "true" : "false",
               seccomp_ok ? "true" : "false");
        return ok ? 0 : 1;
    }

    char rootfs_tmp[PATH_MAX];
    const char *tmp = getenv("FP_TMP_DIR");
    if (!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) tmp = getenv("PROOT_TMP_DIR");
    if (!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) tmp = getenv("TMPDIR");
    if ((!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) && strcmp(cfg.rootfs, "/") != 0) {
        snprintf(rootfs_tmp, sizeof(rootfs_tmp), "%s/tmp", cfg.rootfs);
        if (access(rootfs_tmp, W_OK | X_OK) == 0) tmp = rootfs_tmp;
    }
    if (!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) tmp = "/data/data/com.termux/files/usr/tmp";
    if (access(tmp, W_OK | X_OK) != 0) tmp = "/tmp";
    normalize_path(tmp, cfg.tmp_dir, sizeof(cfg.tmp_dir));

    if (cfg.android_compat) {
        snprintf(cfg.linkerconfig_file, sizeof(cfg.linkerconfig_file),
                 "%s/.fp-ldcfg-%d.txt", cfg.tmp_dir, (int)getpid());
        int lfd = open(cfg.linkerconfig_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (lfd >= 0) close(lfd);

        snprintf(cfg.resolv_file, sizeof(cfg.resolv_file),
                 "%s/.fp-resolv-%d.conf", cfg.tmp_dir, (int)getpid());
        int rfd = open(cfg.resolv_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (rfd >= 0) {
            int copied = 0;
            const char *fp_dns = getenv("FP_DNS");
            if (fp_dns && fp_dns[0]) {
                char dcopy[512];
                snprintf(dcopy, sizeof(dcopy), "%s", fp_dns);
                char *savep = NULL;
                for (char *tok = strtok_r(dcopy, " ,;\t\n", &savep); tok;
                     tok = strtok_r(NULL, " ,;\t\n", &savep)) {
                    char line[128];
                    int ln = snprintf(line, sizeof(line), "nameserver %s\n", tok);
                    if (ln > 0) { (void)write(rfd, line, (size_t)ln); copied = 1; }
                }
            }
            if (!copied) {
                const char *rc_env = getenv("FP_RESOLV_CONF");
                const char *src_path = (rc_env && rc_env[0]) ? rc_env
                                                             : "/data/data/com.termux/files/usr/etc/resolv.conf";
                int hfd = open(src_path, O_RDONLY);
                if (hfd >= 0) {
                    char rbuf[1024];
                    ssize_t rn = read(hfd, rbuf, sizeof(rbuf));
                    if (rn > 0) { (void)write(rfd, rbuf, (size_t)rn); copied = 1; }
                    close(hfd);
                }
            }
            if (!copied) {
                static const char rtxt[] = "nameserver 8.8.8.8\nnameserver 1.1.1.1\n";
                (void)write(rfd, rtxt, sizeof(rtxt) - 1);
            }
            close(rfd);
        }
        if (strcmp(cfg.rootfs, "/") != 0) {
            int user_bound_resolv = 0;
            for (uint32_t i = 0; i < cfg.nbinds; i++) {
                if (strcmp(cfg.binds[i].guest, "/etc/resolv.conf") == 0) {
                    user_bound_resolv = 1;
                    break;
                }
            }
            if (!user_bound_resolv) {
                char gr[PATH_MAX];
                snprintf(gr, sizeof(gr), "%s/etc/resolv.conf", cfg.rootfs);
                int gfd = open(gr, O_RDONLY);
                if (gfd < 0) {
                    cfg.resolv_override = 1;
                } else {
                    char gbuf[2048];
                    ssize_t gn = read(gfd, gbuf, sizeof(gbuf) - 1);
                    close(gfd);
                    if (gn <= 0) {
                        cfg.resolv_override = 1;
                    } else {
                        gbuf[gn] = '\0';
                        if (strstr(gbuf, "127.0.0.53") != NULL)
                            cfg.resolv_override = 1;
                    }
                }
            }
        }

        snprintf(cfg.shm_dir, sizeof(cfg.shm_dir),
                 "%s/.fp-shm-%d", cfg.tmp_dir, (int)getpid());
        (void)mkdir(cfg.shm_dir, 0777);
    }
    snprintf(cfg.cfg_file, sizeof(cfg.cfg_file), "%s/.fp-cfg-%d.bin", cfg.tmp_dir, (int)getpid());
    int cfd = open(cfg.cfg_file, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (cfd < 0) die("create cfg_file");
    if (write(cfd, &cfg, sizeof(cfg)) != (ssize_t)sizeof(cfg)) die("write cfg_file");
    struct sigaction sa_fwd, sa_ign;
    memset(&sa_fwd, 0, sizeof(sa_fwd));
    sa_fwd.sa_handler = forward_signal;
    sigemptyset(&sa_fwd.sa_mask);
    sa_fwd.sa_flags = SA_RESTART;
    sigaction(SIGTERM, &sa_fwd, NULL);
    sigaction(SIGINT, &sa_fwd, NULL);
    sigaction(SIGHUP, &sa_fwd, NULL);
    sigaction(SIGWINCH, &sa_fwd, NULL);
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigaction(SIGTTOU, &sa_ign, NULL);
    sigaction(SIGTTIN, &sa_ign, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        unlink(cfg.cfg_file);
        die("fork");
    }
    if (pid == 0) {
        struct sigaction sa_dfl;
        memset(&sa_dfl, 0, sizeof(sa_dfl));
        sa_dfl.sa_handler = SIG_DFL;
        sigemptyset(&sa_dfl.sa_mask);
        sigaction(SIGTERM, &sa_dfl, NULL);
        sigaction(SIGINT, &sa_dfl, NULL);
        sigaction(SIGHUP, &sa_dfl, NULL);
        sigaction(SIGWINCH, &sa_dfl, NULL);
        sigaction(SIGTTOU, &sa_dfl, NULL);
        sigaction(SIGTTIN, &sa_dfl, NULL);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        char fd_env[32], file_env[PATH_MAX + 16], cwd_env[PATH_MAX + 16];
        snprintf(fd_env, sizeof(fd_env), "%d", cfd);
        snprintf(file_env, sizeof(file_env), "%s", cfg.cfg_file);
        snprintf(cwd_env, sizeof(cwd_env), "%s", init_cwd);
        setenv("FP_CFG_FD", fd_env, 1);
        setenv("FP_CFG_FILE", file_env, 1);
        setenv("__FP_CWD", cwd_env, 1);
        extern char **environ;
        char *clean_envp[16];
        char envbuf[3 * PATH_MAX + 512];
        char **exec_envp = environ;
        if (clean_env) {
            size_t eoff = 0;
            int ec = 0;
            /* Allowlist only: host LD_*, PREFIX, TMPDIR etc. never leak in. */
#define FP_EADD(key, val) do { \
            int r_ = snprintf(envbuf + eoff, sizeof(envbuf) - eoff, \
                              "%s=%s", (key), (val)); \
            if (r_ > 0 && ec < (int)(sizeof(clean_envp) / sizeof(clean_envp[0])) - 1 && \
                eoff + (size_t)r_ < sizeof(envbuf)) { \
                clean_envp[ec++] = envbuf + eoff; \
                eoff += (size_t)r_ + 1; \
            } \
        } while (0)
            FP_EADD("FP_CFG_FD", fd_env);
            FP_EADD("FP_CFG_FILE", cfg.cfg_file);
            FP_EADD("__FP_CWD", init_cwd);
            FP_EADD("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
            FP_EADD("HOME", (cfg.fake_id0 && cfg.target_uid == 0) ? "/root" : "/");
            const char *term = getenv("TERM");
            FP_EADD("TERM", (term && term[0]) ? term : "xterm-256color");
            static const char *const keep[] = {"COLORTERM", "LANG", "LC_ALL", "TZ"};
            for (size_t k = 0; k < sizeof(keep) / sizeof(keep[0]); k++) {
                const char *v = getenv(keep[k]);
                if (v && v[0]) FP_EADD(keep[k], v);
            }
#undef FP_EADD
            clean_envp[ec] = NULL;
            exec_envp = clean_envp;
        }
        /* Set host cwd to best matching host dir of init_cwd */
        char host_cwd[PATH_MAX];
        if (strcmp(cfg.rootfs, "/") == 0)
            snprintf(host_cwd, sizeof(host_cwd), "%s", init_cwd);
        else if (strcmp(init_cwd, "/") == 0)
            snprintf(host_cwd, sizeof(host_cwd), "%s", cfg.rootfs);
        else
            snprintf(host_cwd, sizeof(host_cwd), "%s%s", cfg.rootfs, init_cwd);
        for (uint32_t i = 0; i < cfg.nbinds; i++) {
            size_t gl = cfg.binds[i].glen;
            if (strncmp(init_cwd, cfg.binds[i].guest, gl) == 0 &&
                (init_cwd[gl] == '\0' || init_cwd[gl] == '/')) {
                const char *rest = init_cwd + gl;
                snprintf(host_cwd, sizeof(host_cwd), "%s%s", cfg.binds[i].host, rest);
                break;
            }
        }
        (void)chdir(host_cwd);

        const char *default_cmd = "/bin/sh";
        if (cmd_idx >= argc && strcmp(cfg.rootfs, "/") == 0) {
            const char *prefix = getenv("PREFIX");
            const char *cands[3];
            int nc = 0;
            static char psh[PATH_MAX];
            cands[nc++] = "/bin/sh";
            if (prefix && prefix[0]) {
                int pn = snprintf(psh, sizeof(psh), "%s/bin/sh", prefix);
                if (pn > 0 && (size_t)pn < sizeof(psh)) cands[nc++] = psh;
            }
            cands[nc++] = "/system/bin/sh";
            for (int i = 0; i < nc; i++)
                if (access(cands[i], X_OK) == 0) { default_cmd = cands[i]; break; }
        }
        int guest_argc = (cmd_idx < argc) ? (argc - cmd_idx) : 1;
        char **guest_argv = calloc((size_t)guest_argc + 4, sizeof(char *));
        if (!guest_argv) _exit(126);

        const char *target = (cmd_idx < argc) ? argv[cmd_idx] : default_cmd;
        guest_argv[0] = cfg.loader_path;
        guest_argv[1] = (char *)target;
        if (cmd_idx < argc) {
            for (int j = 0; j < guest_argc; j++)
                guest_argv[2 + j] = argv[cmd_idx + j];
        } else {
            guest_argv[2] = (char *)default_cmd;
        }
        guest_argv[2 + guest_argc] = NULL;
        void *gp = mmap((void *)cfg.gate_addr, (size_t)cfg.page_size,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (gp == MAP_FAILED) {
            perror("fastproot: mmap gate");
            _exit(126);
        }
        static const uint32_t gate_insns[3] = {
            0xaa0603e8U, /* mov x8, x6 */
            0xd4000001U, /* svc #0 */
            0xd65f03c0U  /* ret */
        };
        memcpy(gp, gate_insns, sizeof(gate_insns));
        __builtin___clear_cache((char *)gp, (char *)gp + sizeof(gate_insns));
        if (mprotect(gp, (size_t)cfg.page_size, PROT_READ | PROT_EXEC) != 0) {
            perror("fastproot: mprotect gate");
            _exit(126);
        }
        fp_gate_t gate = (fp_gate_t)gp;

        if (cfg.set_umask)
            umask((mode_t)cfg.guest_umask);

        if (install_seccomp(&cfg) != 0) {
            _exit(126);
        }

        long er = gate((long)cfg.loader_path, (long)guest_argv, (long)exec_envp,
                       0, 0, 0, FP_NR_execve);
        (void)er;
        gate(127, 0, 0, 0, 0, 0, FP_NR_exit_group);
    }

    g_child_pid = pid;
    close(cfd);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    g_child_pid = -1;
    unlink(cfg.cfg_file);
    if (cfg.linkerconfig_file[0]) unlink(cfg.linkerconfig_file);
    if (cfg.resolv_file[0]) unlink(cfg.resolv_file);
    if (cfg.shm_dir[0]) {
        DIR *sd = opendir(cfg.shm_dir);
        if (sd) {
            struct dirent *de;
            while ((de = readdir(sd)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sp[PATH_MAX];
                snprintf(sp, sizeof(sp), "%s/%s", cfg.shm_dir, de->d_name);
                unlink(sp);
            }
            closedir(sd);
        }
        rmdir(cfg.shm_dir);
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
