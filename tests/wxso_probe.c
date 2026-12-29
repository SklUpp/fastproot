/* W6.5 probe: preload mmap(PROT_EXEC, fd) fallback under --wx-so-fallback
 * (ADR 0011).  The probe installs a guest seccomp filter that answers
 * EACCES for file-backed PROT_EXEC mmap, then checks:
 *   1. EOF tail: 8-byte aarch64 function (mov w0,#42; ret) mapped in a
 *      page; zero tail, I-cache coherent, callable -> 42.
 *   2. MAP_FIXED: pre-reserved PROT_NONE range is replaced at the exact
 *      address and callable.
 *   3. MAP_SHARED|PROT_EXEC is not substituted: honest EACCES.
 *
 * Self-contained (no libc headers) so the same source builds either as a
 * host dynamic binary or against an Alpine musl lib:
 *   $CC -O1 -Wall tests/wxso_probe.c -o wxso_probe
 *   clang --target=aarch64-linux-gnu -O1 -Wall -DWXSO_NO_CRT -fPIE -pie \
 *     -nostdlib -fno-stack-protector -Wl,-e,_start \
 *     -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
 *     -L<alpine-root>/lib -Wl,-l:libc.musl-aarch64.so.1 \
 *     tests/wxso_probe.c -o wxso_probe
 * Run: bin/fastproot --clean-env --wx-so-fallback -r <root> \
 *         -b <lib dir> /work/wxso_probe
 */
typedef unsigned long usize;
typedef long ssize;
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned int u32;

extern int open(const char *path, int flags, ...);
extern ssize write(int fd, const void *buf, usize len);
extern int close(int fd);
extern void *mmap(void *addr, usize len, int prot, int flags, int fd, long off);
extern int munmap(void *addr, usize len);
extern long syscall(long nr, ...);
extern int *__errno_location(void);
extern void _exit(int code);

#define ERRNO (*__errno_location())

#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_TRUNC 01000
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_SHARED 1
#define MAP_PRIVATE 2
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FAILED ((void *)-1)
#define EACCES 13

#define SYS_seccomp 277
#define SYS_prctl 167
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_FILTER_FLAG_NEW_LISTENER 8

struct wxso_sock_filter {
    u16 code;
    u8 jt;
    u8 jf;
    u32 k;
};
struct wxso_sock_fprog {
    unsigned short len;
    struct wxso_sock_filter *filter;
};

#define BPF_LD_W_ABS   0x20
#define BPF_JMP_JEQ_K  0x15
#define BPF_JMP_JGE_K  0x35
#define BPF_ALU_AND_K  0x54
#define BPF_RET_K      0x06
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define SECCOMP_RET_ERRNO 0x00050000U

/* mmap(222): if (prot & PROT_EXEC) && fd >= 0 -> ERRNO(EACCES). */
static struct wxso_sock_filter wxso_filter[] = {
    {BPF_LD_W_ABS, 0, 0, 0},                     /* A = nr */
    {BPF_JMP_JEQ_K, 0, 6, 222},                  /* nr == mmap ? next : allow */
    {BPF_LD_W_ABS, 0, 0, 32},                    /* A = prot low */
    {BPF_ALU_AND_K, 0, 0, 4},                    /* A &= PROT_EXEC */
    {BPF_JMP_JEQ_K, 3, 0, 0},                    /* !(prot & EXEC) ? allow */
    {BPF_LD_W_ABS, 0, 0, 48},                    /* A = fd low */
    {BPF_JMP_JGE_K, 1, 0, 0x80000000U},          /* fd < 0 ? allow */
    {BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | 13},   /* EACCES */
    {BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW},
};

static void out_str(const char *s) {
    usize n = 0;
    while (s[n]) n++;
    (void)write(2, s, n);
}

static int install_filter(void) {
    struct wxso_sock_fprog prog = {
        (unsigned short)(sizeof(wxso_filter) / sizeof(wxso_filter[0])),
        wxso_filter,
    };
    if (syscall(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        out_str("FAIL wxso no_new_privs\n");
        return -1;
    }
    /* NEW_LISTENER takes the unproxied install path so the filter also
     * covers the loader gate raw-sc path used by the preload wrapper.
     * Kernels before 5.0 reject the flag; fall back to the proxied
     * install and map 16 MiB (the proxy passes large mmap to guest). */
    long r = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                     SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog, 0, 0, 0);
    if (r >= 0) return 0;
    r = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog, 0, 0, 0);
    if (r < 0) {
        out_str("FAIL wxso seccomp install\n");
        return -1;
    }
    return 1; /* proxied: caller maps >= 16 MiB */
}

/* mov w0, #42 ; ret */
static const u8 wxso_code[8] = {
    0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6,
};

static int write_code_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize n = write(fd, wxso_code, sizeof(wxso_code));
    int r = close(fd);
    return n == (ssize)sizeof(wxso_code) && r == 0 ? 0 : -1;
}

static int wxso_main(int argc, char **argv, char **envp) {
    (void)argc; (void)argv; (void)envp;
    const char *path = "/work/wxso_func.bin";
    if (write_code_file(path) != 0) {
        out_str("FAIL wxso write file\n");
        return 10;
    }
    int proxied = install_filter();
    if (proxied < 0) return 11;
    usize maplen = proxied ? (16UL * 1024UL * 1024UL) : 4096UL;

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        out_str("FAIL wxso reopen\n");
        return 12;
    }

    /* 1. EOF tail + I-cache + execution. */
    u8 *p = mmap(0, maplen, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) {
        out_str("FAIL wxso eof mmap\n");
        return 20;
    }
    if (p[0] != 0x40 || p[1] != 0x05 || p[8] != 0 || p[maplen - 1] != 0) {
        out_str("FAIL wxso eof tail\n");
        return 21;
    }
    int (*fn)(void) = (int (*)(void))(void *)p;
    if (fn() != 42) {
        out_str("FAIL wxso icache call\n");
        return 22;
    }
    if (munmap(p, maplen) != 0) {
        out_str("FAIL wxso eof munmap\n");
        return 23;
    }

    /* 2. MAP_FIXED over a pre-reserved PROT_NONE range. */
    void *res = mmap(0, maplen, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (res == MAP_FAILED) {
        out_str("FAIL wxso reserve\n");
        return 30;
    }
    p = mmap(res, maplen, PROT_READ | PROT_EXEC,
             MAP_PRIVATE | MAP_FIXED, fd, 0);
    if (p == MAP_FAILED) {
        out_str("FAIL wxso fixed mmap\n");
        return 31;
    }
    fn = (int (*)(void))(void *)p;
    if (p != (u8 *)res || p[8] != 0 || fn() != 42) {
        out_str("FAIL wxso fixed result\n");
        return 32;
    }
    if (munmap(p, maplen) != 0) {
        out_str("FAIL wxso fixed munmap\n");
        return 33;
    }

    /* 3. MAP_SHARED|PROT_EXEC must not be substituted. */
    ERRNO = 0;
    p = mmap(0, maplen, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED || ERRNO != EACCES) {
        out_str("FAIL wxso shared substituted\n");
        return 40;
    }
    close(fd);
    out_str("PASS wxso mmap fallback eof/fixed/shared\n");
    return 0;
}

#ifndef WXSO_NO_CRT
int main(int argc, char **argv, char **envp) {
    return wxso_main(argc, argv, envp);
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
    char **envp = argv + argc + 1;
    __libc_start_main(wxso_main, argc, argv, init_stub, fini_stub, 0);
    (void)envp;
    _exit(127);
}
#endif
