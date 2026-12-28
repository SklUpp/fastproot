/* W1.7 regression probe (freestanding, raw svc like negative_runtime probes).
 *
 *   bit0 (exit 1): /proc/stat cpuN line count != sched_getaffinity(123) popcount
 *   bit1 (exit 2): /proc/self/environ unreadable/empty under guest seccomp
 *                  (page-boundary-adjacent guest string in the stack VMA)
 * Exit 0 = pass, else OR of failing bits (diagnostic code in stderr-free form).
 *
 * Build:
 *   clang --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *     -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *     -mno-outline-atomics -Wl,-e,_start tests/w1_fakeproc_probe.c -o w1_probe
 */
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned int u32;

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
static void ex(long c) { sc6(94, c, 0, 0, 0, 0, 0); for (;;) {} }

struct sf { u16 code; u8 jt; u8 jf; u32 k; };
struct sprog { u16 len; struct sf *filter; };

static char statbuf[16384];
static char envbuf[16384];

static int contains(const char *hay, long hn, const char *needle) {
    long nl = 0;
    while (needle[nl]) nl++;
    for (long i = 0; i + nl <= hn; i++) {
        long j = 0;
        while (j < nl && hay[i + j] == needle[j]) j++;
        if (j == nl) return 1;
    }
    return 0;
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");

void probe_main(long *stack);
void probe_main(long *stack) {
    /* Initial guest stack: argc, argv..., NULL, envp..., NULL, auxv */
    long argc = stack[0];
    char **argv = (char **)(stack + 1);
    char **envp = argv + argc + 1;
    char **env_end = envp;
    while (*env_end) env_end++;
    long *aux = (long *)(env_end + 1);
    long ps = 4096;
    for (; aux[0]; aux += 2)
        if (aux[0] == 6 /* AT_PAGESZ */) ps = aux[1];
    if (ps < 4096 || (ps & (ps - 1))) ps = 4096;

    long err = 0;

    /* ---- check 1: /proc/stat cpuN lines vs sched_getaffinity ---- */
    unsigned long mask[16];
    for (int i = 0; i < 16; i++) mask[i] = 0;
    long ar = sc6(123 /* sched_getaffinity */, 0, (long)sizeof(mask),
                  (long)mask, 0, 0, 0);
    long ncpu = 0;
    if (ar >= 0) {
        for (unsigned long i = 0; i < sizeof(mask); i++) {
            unsigned v = ((const unsigned char *)mask)[i];
            while (v) { ncpu += v & 1; v >>= 1; }
        }
    }
    long fd = sc6(56 /* openat */, -100, (long)"/proc/stat", 0, 0, 0, 0);
    if (fd < 0) {
        err |= 1;
    } else {
        long total = 0;
        for (;;) {
            long r = sc6(63 /* read */, fd, (long)(statbuf + total),
                         sizeof(statbuf) - 1 - total, 0, 0, 0);
            if (r < 0) { err |= 1; break; }
            if (r == 0) break;
            total += r;
            if (total >= (long)sizeof(statbuf) - 1) break;
        }
        sc6(57 /* close */, fd, 0, 0, 0, 0, 0);
        statbuf[total] = 0;
        long cpu_lines = 0;
        for (long i = 0; i < total; i++) {
            if (i != 0 && statbuf[i - 1] != '\n') continue;
            if (i + 3 < total && statbuf[i] == 'c' && statbuf[i + 1] == 'p' &&
                statbuf[i + 2] == 'u' && statbuf[i + 3] >= '0' &&
                statbuf[i + 3] <= '9')
                cpu_lines++;
        }
        if (ncpu <= 0 || cpu_lines != ncpu) err |= 1;
    }

    /* ---- check 2: /proc/self/environ under guest seccomp ---- */
    /* Is there a user env string whose NUL lies inside the top stack page
     * while a 256-byte read from its start crosses the page boundary?
     * (That is the boundary-adjacent read the 256-byte copy must clamp.) */
    int adj = 0;
    for (char **e = envp; *e; e++) {
        unsigned long a = (unsigned long)(*e);
        unsigned long off = a & (unsigned long)(ps - 1);
        unsigned long rem = (unsigned long)ps - off;
        if (rem < 256) {
            int nul_in_page = 0;
            for (unsigned long k = 0; k < rem; k++) {
                char c = (*e)[k];
                if (c == 0) { nul_in_page = 1; break; }
            }
            if (nul_in_page) { adj = 1; break; }
        }
    }
    /* Install an always-ALLOW guest seccomp filter: loader copy_in() then
     * uses the /proc/self/maps range check (all-or-nothing VMA coverage). */
    if (sc6(167 /* prctl */, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0) != 0) {
        err |= 2;
    } else {
        static struct sf filt[1] = { { 0x06, 0, 0, 0x7fff0000 } };
        struct sprog pr;
        pr.len = 1;
        pr.filter = filt;
        if (sc6(277 /* seccomp */, 1 /* SET_MODE_FILTER */, 0, (long)&pr, 0, 0, 0) < 0) {
            err |= 2;
        } else {
            fd = sc6(56, -100, (long)"/proc/self/environ", 0, 0, 0, 0);
            if (fd < 0) {
                err |= 2;
            } else {
                long total = 0;
                for (;;) {
                    long r = sc6(63, fd, (long)(envbuf + total),
                                 sizeof(envbuf) - 1 - total, 0, 0, 0);
                    if (r < 0) { err |= 2; break; }
                    if (r == 0) break;
                    total += r;
                    if (total >= (long)sizeof(envbuf) - 1) break;
                }
                sc6(57, fd, 0, 0, 0, 0, 0);
                envbuf[total] = 0;
                if (total <= 0 ||
                    (!contains(envbuf, total, "PATH=") &&
                     !contains(envbuf, total, "HOME=") &&
                     !contains(envbuf, total, "TERM=")) ||
                    contains(envbuf, total, "__FP_") ||
                    contains(envbuf, total, "FP_CFG_"))
                    err |= 2;
                /* adj is the trigger precondition; if it somehow was false
                 * the check above still ran, but flag via bit2 (exit >=4) so
                 * a vacuous RED/GREEN is visible. */
                if (!adj) err |= 4;
            }
        }
    }
    ex(err);
}
