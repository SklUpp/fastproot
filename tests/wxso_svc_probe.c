/* W6.5 svc-patch guard probe: under --wx-so-fallback a file-backed main ELF
 * (dynamic executable with PT_INTERP) must NOT be svc-patched, while the same
 * binary without --wx-so-fallback is patched normally.
 *
 * The probe carries one exact `mov x8, #56; svc #0` sequence in its own
 * .text, checks that the guest syscall still works (seccomp trap tier), and
 * inspects the instruction after the movz:
 *   unpatched -> 0xd4000001 (svc #0)
 *   patched   -> top 6 bits == 0x14000000 (b <relay>)
 *
 * Self-contained so it builds either against Alpine musl or a host glibc:
 *   $CC -O1 -Wall tests/wxso_svc_probe.c -o wxso_svc_probe
 *   clang --target=aarch64-linux-gnu -O1 -Wall -DWXSO_NO_CRT \
 *     -fPIE -pie -nostdlib -fno-stack-protector -Wl,-e,_start \
 *     -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
 *     -L<alpine-root>/lib -Wl,-l:libc.musl-aarch64.so.1 \
 *     tests/wxso_svc_probe.c -o wxso_svc_probe
 * Run: bin/fastproot --clean-env [--wx-so-fallback] -r <root> \
 *         -b <lib dir> /work/wxso_svc_probe <unpatched|patched>
 */
typedef unsigned long usize;
typedef long ssize;

extern ssize write(int fd, const void *buf, usize len);
extern int close(int fd);
extern void _exit(int code);

#define SVC_WORD 0xd4000001U

__asm__(
".text\n"
".balign 4\n"
".global fp_probe_svc_site\n"
".type fp_probe_svc_site,%function\n"
"fp_probe_svc_site:\n"
"  mov x8, #56\n"          /* openat */
"  svc #0\n"
"  ret\n"
".size fp_probe_svc_site, .-fp_probe_svc_site\n"
);
extern long fp_probe_svc_site(long a0, long a1, long a2, long a3);

static void out_str(const char *s) {
    usize n = 0;
    while (s[n]) n++;
    (void)write(2, s, n);
}

static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static int wxso_svc_main(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc < 2) {
        out_str("FAIL svcprobe need mode argument\n");
        return 2;
    }
    int want_patched;
    if (streq(argv[1], "patched"))
        want_patched = 1;
    else if (streq(argv[1], "unpatched"))
        want_patched = 0;
    else {
        out_str("FAIL svcprobe bad mode\n");
        return 2;
    }

    /* The svc site must stay usable on the selected tier (patched relay or
     * seccomp SIGSYS trap): openat("/") returns a valid descriptor. */
    long fd = fp_probe_svc_site(-100, (long)"/", 0, 0);
    if (fd < 0) {
        out_str("FAIL svcprobe openat via svc site\n");
        return 3;
    }
    close((int)fd);

    unsigned int w = *(volatile unsigned int *)((char *)fp_probe_svc_site + 4);
    if (want_patched) {
        if ((w & 0xfc000000U) != 0x14000000U) {
            out_str("FAIL svcprobe expected patched branch\n");
            return 4;
        }
        out_str("PASS svcprobe patched branch\n");
    } else {
        if (w != SVC_WORD) {
            out_str("FAIL svcprobe file-backed main was svc-patched\n");
            return 5;
        }
        out_str("PASS svcprobe unpatched svc under wx-so-fallback\n");
    }
    return 0;
}

#ifndef WXSO_NO_CRT
int main(int argc, char **argv, char **envp) {
    return wxso_svc_main(argc, argv, envp);
}
#else
extern int __libc_start_main(int (*main)(int, char **, char **), int argc,
                             char **argv, void (*init)(void),
                             void (*fini)(void), void (*ldso)(void));
static void init_stub(void) {}
static void fini_stub(void) {}

__asm__(
".global _start\n"
".type _start,%function\n"
"_start:\n"
" mov x29, #0\n"
" mov x30, #0\n"
" mov x0, sp\n"
" b start_c\n"
);
__attribute__((used)) void start_c(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    __libc_start_main(wxso_svc_main, argc, argv, init_stub, fini_stub, 0);
    _exit(127);
}
#endif
