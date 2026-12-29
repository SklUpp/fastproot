/* W6.5 probe: mmap(PROT_EXEC, fd) through the preload wrapper.
 * Build (musl guest, like w6_recheck_probe.c):
 *   clang -O2 -fPIE -pie -nostdlib -Wl,-e,_start \
 *     -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
 *     -L<alpine-root>/lib -Wl,-l:libc.musl-aarch64.so.1 \
 *     tests/wxso_probe.c -o wxso_probe
 * Run:  bin/fastproot --clean-env --wx-so-fallback -0 -k 6.6.0-fastproot \
 *         -r <root> /work/wxso_probe   (with /work/wxso.bin = "BC")
 * Also run without --wx-so-fallback: the wrapper forwards natively and
 * the content check must pass either way on a permissive host. */
typedef unsigned long usize;
typedef unsigned int u32;

extern int open(const char *path, int flags);
extern long write(int fd, const void *buf, usize len);
extern void *mmap(void *a, usize len, int prot, int flags, int fd, long off);
extern int munmap(void *a, usize len);
extern void _exit(int code);
extern int __libc_start_main(int (*main)(int, char **, char **), int argc,
                             char **argv, void (*init)(void),
                             void (*fini)(void), void (*ldso)(void));

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void putx(const char *s) { write(2, s, (usize)slen(s)); }

static int run_wxso(void) {
    int fd = open("/work/wxso.bin", 0);
    if (fd < 0) { putx("FAIL wxso open\n"); return 1; }
    unsigned char *p = mmap(0, 4096, 4 /*PROT_EXEC*/, 2 /*MAP_PRIVATE*/, fd, 0);
    if (p == (unsigned char *)-1) { putx("FAIL wxso mmap exec\n"); return 2; }
    if (p[0] != 0x42 || p[1] != 0x43) { putx("FAIL wxso content\n"); return 3; }
    if (munmap(p, 4096) != 0) { putx("FAIL wxso munmap\n"); return 4; }
    putx("PASS wxso mmap content\n");
    return 0;
}

static int probe_main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    return run_wxso();
}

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
    __libc_start_main(probe_main, argc, argv, init_stub, fini_stub, 0);
    _exit(127);
}
