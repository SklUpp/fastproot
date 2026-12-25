/* Canonical native arm64 syscall-availability probe (test oracle).
 *
 * Prints the same name=0/1 lines as the loader's `fastproot: features ...`
 * dump, measured directly against the kernel with a SIGSYS handler that
 * converts a seccomp/SIGSYS trap into -ENOSYS.  Build:
 *   clang --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *         -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *         -Wl,-e,_start tests/envs/features_probe.c -o features_probe
 * No libc: runs on the host (Android) and in any Linux arm64 guest.
 */
typedef unsigned long u64;
typedef long i64;

#define SYS_rt_sigaction 134
#define SYS_rt_sigreturn 139
#define SYS_write        64
#define SYS_exit_group   94
#define SIGSYS           31
#define SA_SIGINFO       4UL
#define SA_RESTORER      0x04000000UL
#define SA_NODEFER       0x40000000UL
#define AT_FDCWD         (-100)
#define ENOSYS           38
#define EPERM            1

struct ksa {
    u64 handler;
    u64 flags;
    u64 restorer;
    u64 mask;
};

struct ucontext {
    u64 uc_flags;
    u64 uc_link;
    struct { u64 sp; int flags; u64 size; } uc_stack;
    u64 uc_sigmask[16];
    u64 __pad;
    u64 fault_address;
    u64 regs[31];
    u64 sp;
    u64 pc;
    u64 pstate;
};

static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

/* The kernel has already advanced pc past the trapped svc; setting x0 makes
 * the retried register read look like a normal -ENOSYS return. */
static void sigsys_handler(int sig, void *info, void *uctx) {
    (void)sig; (void)info;
    ((struct ucontext *)uctx)->regs[0] = (u64)-ENOSYS;
}

__attribute__((naked)) static void sigreturn_restorer(void) {
    __asm__ volatile("mov x8, #139\n\tsvc #0\n");
}

struct probe {
    const char *name;
    long nr, a0, a1, a2, a3, a4, a5;
};

static const struct probe probes[] = {
    { "openat2",     437, AT_FDCWD, 0, 0, 0, 0, 0 },
    { "faccessat2",  439, AT_FDCWD, 0, 0, 0, 0, 0 },
    { "fchmodat2",   452, AT_FDCWD, 0, 0, 0, 0, 0 },
    { "statx",       291, AT_FDCWD, 0, 0, 0, 0, 0 },
    { "clone3",      435, 0, 0, 0, 0, 0, 0 },
    { "futex_waitv", 449, 0, 0, 0, 0, 0, 0 },
    { "set_robust_list", 99, -1, 0, 0, 0, 0, 0 },
    { "rseq",        293, 0, 0, 0, 0, 0, 0 },
    { "io_uring_setup", 425, 0, 0, 0, 0, 0, 0 },
    { "memfd_create", 279, 0, 0, 0, 0, 0, 0 },
    { "pidfd_open",  434, -1, 0, 0, 0, 0, 0 },
    { "memfd_secret", 447, 0xffffffffL, 0, 0, 0, 0, 0 },
    { "statmount",   457, 0, 0, 0, 0, 0, 0 },
    { "listmount",   458, 0, 0, 0, 0, 0, 0 },
    { "landlock_create_ruleset", 444, 0, 8, 0, 0, 0, 0 },
    { "landlock_add_rule", 445, 0, 0, 0, 0, 0, 0 },
    { "landlock_restrict_self", 446, 0, 0, 0, 0, 0, 0 },
    { "map_shadow_stack", 453, 0, 0, 0, 0, 0, 0 },
};

/* Fail-closed syscalls that have no feature bit: call them so verbose mode
 * emits the policy diagnostic, but keep them out of the feature oracle. */
static const struct probe policy_probes[] = {
    { "fanotify_mark", 263, -1, 0, 0, -1, 0, 0 },
};

static char out[1024];
static int outn;

static void put(const char *s) { while (*s) out[outn++] = *s++; }
static void pnum(long v) {
    char t[24]; int i = 0;
    unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
    if (v < 0) out[outn++] = '-';
    do { t[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) out[outn++] = t[--i];
}

void _start(void) {
    struct ksa sa;
    sa.handler = (u64)(unsigned long)&sigsys_handler;
    sa.flags = SA_SIGINFO | SA_NODEFER | SA_RESTORER;
    sa.restorer = (u64)(unsigned long)&sigreturn_restorer;
    sa.mask = 0;
    sc6(SYS_rt_sigaction, SIGSYS, (long)&sa, 0, 8, 0, 0);

    for (unsigned i = 0; i < sizeof(policy_probes) / sizeof(policy_probes[0]); i++) {
        const struct probe *p = &policy_probes[i];
        (void)sc6(p->nr, p->a0, p->a1, p->a2, p->a3, p->a4, p->a5);
    }

    put("fastproot: features");
    for (unsigned i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
        const struct probe *p = &probes[i];
        long r = sc6(p->nr, p->a0, p->a1, p->a2, p->a3, p->a4, p->a5);
        int have = (r != -ENOSYS && r != -EPERM);
        put(" "); put(p->name); put("=");
        pnum(have);
    }
    put("\n");
    sc6(SYS_write, 1, (long)out, outn, 0, 0, 0);
    sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
