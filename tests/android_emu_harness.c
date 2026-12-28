/* External seccomp profiles for fastproot tests (W4.1).
 *
 * Installs one of two host seccomp filters on itself, then execs a target
 * command.  Every descendant inherits the filter, so wrapping a test script
 * makes the whole fastproot/guest run look like:
 *
 *   --profile=android-zygote
 *     SECCOMP_RET_TRAP (data 0, i.e. no FP_TRAP_TAG) for openat2, faccessat2,
 *     fchmodat2, clone3, futex_waitv, rseq, io_uring_{setup,enter,register},
 *     landlock_{create_ruleset,add_rule,restrict_self}, statmount, listmount,
 *     map_shadow_stack, memfd_secret, pkey_alloc and mbind; EPERM for linkat;
 *     EACCES for socket(AF_NETLINK, *, NETLINK_AUDIT).  Mirrors an Android
 *     app-zygote policy where blocked syscalls trap instead of returning
 *     ENOSYS.
 *
 *   --profile=linux-4.4
 *     ENOSYS for statx, copy_file_range, openat2, faccessat2, fchmodat2,
 *     close_range, clone3, futex_waitv, rseq, pidfd_open, memfd_create,
 *     process_vm_readv and process_vm_writev.  Mirrors a 4.4 arm64 kernel
 *     (asm-generic syscall numbers; process_vm_* are 270/271 on aarch64).
 *
 * Usage: android_emu_harness --profile <name> <command> [args...]
 *        android_emu_harness --profile=<name> -- <command> [args...]
 *        android_emu_harness --list
 *
 * The zygote profile also disables glibc's per-thread rseq registration for
 * the wrapped glibc runtime (GLIBC_TUNABLES=glibc.pthread.rseq=0).  The
 * profile is meant to model bionic/zygote processes; host glibc would
 * otherwise be killed by its own startup rseq() before any test runs.  Guest
 * code is unaffected: a guest rseq syscall is still trapped (and answered
 * with ENOSYS by the loader's foreign-trap path).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#define MAX_INSNS 160

struct bpf_buf {
    struct sock_filter insns[MAX_INSNS];
    size_t n;
};

static void bpf_emit(struct bpf_buf *b, uint16_t code, uint8_t jt, uint8_t jf,
                     uint32_t k) {
    if (b->n >= MAX_INSNS) {
        fprintf(stderr, "android_emu_harness: BPF program too large\n");
        exit(2);
    }
    b->insns[b->n].code = code;
    b->insns[b->n].jt = jt;
    b->insns[b->n].jf = jf;
    b->insns[b->n].k = k;
    b->n++;
}

/* nr -> action.  All jumps are short fixed-skip pairs (jt=0/jf=1), so the
 * 8-bit BPF offsets can never overflow. */
struct rule {
    uint32_t nr;
    uint32_t action;
};

static void emit_rule(struct bpf_buf *b, const struct rule *r) {
    bpf_emit(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, r->nr);
    bpf_emit(b, BPF_RET | BPF_K, 0, 0, r->action);
}

static const struct rule zygote_trap[] = {
    { 437, SECCOMP_RET_TRAP }, /* openat2 */
    { 439, SECCOMP_RET_TRAP }, /* faccessat2 */
    { 452, SECCOMP_RET_TRAP }, /* fchmodat2 */
    { 435, SECCOMP_RET_TRAP }, /* clone3 */
    { 449, SECCOMP_RET_TRAP }, /* futex_waitv */
    { 293, SECCOMP_RET_TRAP }, /* rseq */
    { 425, SECCOMP_RET_TRAP }, /* io_uring_setup */
    { 426, SECCOMP_RET_TRAP }, /* io_uring_enter */
    { 427, SECCOMP_RET_TRAP }, /* io_uring_register */
    { 444, SECCOMP_RET_TRAP }, /* landlock_create_ruleset */
    { 445, SECCOMP_RET_TRAP }, /* landlock_add_rule */
    { 446, SECCOMP_RET_TRAP }, /* landlock_restrict_self */
    { 457, SECCOMP_RET_TRAP }, /* statmount */
    { 458, SECCOMP_RET_TRAP }, /* listmount */
    { 453, SECCOMP_RET_TRAP }, /* map_shadow_stack */
    { 447, SECCOMP_RET_TRAP }, /* memfd_secret */
    { 289, SECCOMP_RET_TRAP }, /* pkey_alloc */
    { 235, SECCOMP_RET_TRAP }, /* mbind */
    { 37,  SECCOMP_RET_ERRNO | EPERM }, /* linkat */
};

static const struct rule linux44_enosys[] = {
    { 291, SECCOMP_RET_ERRNO | ENOSYS }, /* statx */
    { 285, SECCOMP_RET_ERRNO | ENOSYS }, /* copy_file_range */
    { 437, SECCOMP_RET_ERRNO | ENOSYS }, /* openat2 */
    { 439, SECCOMP_RET_ERRNO | ENOSYS }, /* faccessat2 */
    { 452, SECCOMP_RET_ERRNO | ENOSYS }, /* fchmodat2 */
    { 436, SECCOMP_RET_ERRNO | ENOSYS }, /* close_range */
    { 435, SECCOMP_RET_ERRNO | ENOSYS }, /* clone3 */
    { 449, SECCOMP_RET_ERRNO | ENOSYS }, /* futex_waitv */
    { 293, SECCOMP_RET_ERRNO | ENOSYS }, /* rseq */
    { 434, SECCOMP_RET_ERRNO | ENOSYS }, /* pidfd_open */
    { 279, SECCOMP_RET_ERRNO | ENOSYS }, /* memfd_create */
    { 270, SECCOMP_RET_ERRNO | ENOSYS }, /* process_vm_readv */
    { 271, SECCOMP_RET_ERRNO | ENOSYS }, /* process_vm_writev */
};

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

static void build_filter(struct bpf_buf *b, const char *profile) {
    bpf_emit(b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
             (uint32_t)offsetof(struct seccomp_data, arch));
    bpf_emit(b, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_AARCH64);
#ifdef SECCOMP_RET_KILL_PROCESS
    bpf_emit(b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS);
#else
    bpf_emit(b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL);
#endif
    bpf_emit(b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
             (uint32_t)offsetof(struct seccomp_data, nr));

    if (strcmp(profile, "android-zygote") == 0) {
        for (size_t i = 0; i < ARRAY_LEN(zygote_trap); i++)
            emit_rule(b, &zygote_trap[i]);
        /* socket(AF_NETLINK, *, NETLINK_AUDIT=9) -> EACCES.  seccomp_data
         * args[] are little-endian u64; protocol is args[2]. */
        bpf_emit(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 198);
        bpf_emit(b, BPF_LD | BPF_W | BPF_ABS, 0, 0,
                 (uint32_t)(offsetof(struct seccomp_data, args) + 2 * 8));
        bpf_emit(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 9);
        bpf_emit(b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EACCES);
    } else if (strcmp(profile, "linux-4.4") == 0) {
        for (size_t i = 0; i < ARRAY_LEN(linux44_enosys); i++)
            emit_rule(b, &linux44_enosys[i]);
    } else {
        fprintf(stderr, "android_emu_harness: unknown profile '%s'\n", profile);
        exit(2);
    }
    bpf_emit(b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
}

static int install_profile(const char *profile) {
    struct bpf_buf *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    build_filter(b, profile);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("android_emu_harness: PR_SET_NO_NEW_PRIVS");
        return -1;
    }
    struct sock_fprog prog = {
        .len = (unsigned short)b->n,
        .filter = b->insns,
    };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        perror("android_emu_harness: PR_SET_SECCOMP");
        return -1;
    }
    /* The filter copies the program before returning; b is leaked on
     * purpose only until exec. */
    (void)b;
    return 0;
}

static const char *const profiles[] = { "android-zygote", "linux-4.4" };

static void usage(FILE *f) {
    fprintf(f, "usage: android_emu_harness --profile <name> [--] <command> [args...]\n");
    fprintf(f, "       android_emu_harness --list\n");
    fprintf(f, "profiles:");
    for (size_t i = 0; i < ARRAY_LEN(profiles); i++) fprintf(f, " %s", profiles[i]);
    fprintf(f, "\n");
}

int main(int argc, char **argv) {
    const char *profile = NULL;
    int i = 1;

    for (; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--profile") == 0) {
            if (++i >= argc) { usage(stderr); return 2; }
            profile = argv[i];
        } else if (strncmp(arg, "--profile=", 10) == 0) {
            profile = arg + 10;
        } else if (strcmp(arg, "--list") == 0) {
            for (size_t k = 0; k < ARRAY_LEN(profiles); k++)
                puts(profiles[k]);
            return 0;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(arg, "--") == 0) {
            i++;
            break;
        } else {
            break;
        }
    }
    if (!profile || i >= argc) {
        usage(stderr);
        return 2;
    }
    if (strcmp(profile, "android-zygote") != 0 &&
        strcmp(profile, "linux-4.4") != 0) {
        fprintf(stderr, "android_emu_harness: unknown profile '%s'\n", profile);
        usage(stderr);
        return 2;
    }

    /* Applied before exec so the wrapped command's dynamic loader sees it.
     * bionic ignores GLIBC_TUNABLES. */
    if (strcmp(profile, "android-zygote") == 0) {
        const char *t = getenv("GLIBC_TUNABLES");
        if (!t || !strstr(t, "glibc.pthread.rseq=0")) {
            char buf[4096];
            if (t && *t)
                snprintf(buf, sizeof(buf), "%s:glibc.pthread.rseq=0", t);
            else
                snprintf(buf, sizeof(buf), "glibc.pthread.rseq=0");
            setenv("GLIBC_TUNABLES", buf, 1);
        }
    }

    if (install_profile(profile) != 0) return 3;

    execvp(argv[i], &argv[i]);
    fprintf(stderr, "android_emu_harness: execvp %s: %s\n",
            argv[i], strerror(errno));
    return 127;
}
