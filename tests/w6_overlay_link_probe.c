/* Wave-2 overlay correction probes (freestanding, raw svc like other probes).
 * Build with:
 *   cc --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *      -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *      -mno-outline-atomics -Wl,-e,_start tests/w6_overlay_link_probe.c -o probe
 * Modes (argv[1]), run under --overlay=UPPER -r LOWER:
 *   otmp-open  - openat(lower_dir, ".", O_TMPFILE|O_RDWR, 0600) and write.
 *                Host check: upper/lower-dir materialized (copy-up parent).
 *   otmp-link  - otmp-open + linkat(tfd, "", ..., upper_dst, AT_EMPTY_PATH).
 *                Must not fail EROFS/EXDEV; succeeds where the host allows
 *                AT_EMPTY_PATH (CAP_DAC_READ_SEARCH, kernel < 6.9) or via the
 *                overlay materialization fallback.
 *   link-removed - open /removed/src, unlink it and a whiteouted lower
 *                destination /removed/dst, then linkat(srcfd, "",
 *                AT_EMPTY_PATH).  Must materialize DATA with mode 0640 at the
 *                destination, return EEXIST on a second link, keep the source
 *                removed, and allow a fresh destination.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                         : "memory");
    return x0;
}
static void ex(long c) { sc6(94, c, 0, 0, 0, 0, 0); for (;;) {} }

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_RDWR 2
#define O_CLOEXEC 02000000
#define O_DIRECTORY 040000
#define O_TMPFILE 020040000
#define AT_EMPTY_PATH 0x1000
#define EROFS 30
#define EXDEV 18
#define ENOENT 2
#define EEXIST 17

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static int eqs(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static int rd1(const char *p) {
    long fd = sc6(56, AT_FDCWD, (long)p, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return (int)fd;
    char c = 0;
    long n = sc6(63, fd, (long)&c, 1, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    return n == 1 ? (unsigned char)c : -1000 - (int)n;
}
static int read_all(const char *p, char *out, int cap) {
    long fd = sc6(56, AT_FDCWD, (long)p, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return (int)fd;
    long n = sc6(63, fd, (long)out, cap, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    return (int)n;
}
static int mode_of(const char *p) {
    unsigned char st[128];
    long r = sc6(79 /*newfstatat*/, AT_FDCWD, (long)p, (long)st, 0, 0, 0);
    if (r != 0) return (int)r;
    unsigned int m;
    __builtin_memcpy(&m, st + 16, 4);
    return (int)(m & 07777);
}
static long open_otmp(void) {
    long dfd = sc6(56, AT_FDCWD, (long)"/otdir",
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (dfd < 0) ex(2);
    long tfd = sc6(56, dfd, (long)".", O_TMPFILE | O_RDWR | O_CLOEXEC,
                   0600, 0, 0);
    sc6(57, dfd, 0, 0, 0, 0, 0);
    if (tfd < 0) ex(3);
    if (sc6(64, tfd, (long)"TMPDATA", 7, 0, 0, 0) != 7) ex(4);
    return tfd;
}
static void run_otmp_open(void) {
    long tfd = open_otmp();
    sc6(57, tfd, 0, 0, 0, 0, 0);
    if (rd1("/otdir/keep") != 'K') ex(5);
}
static void run_link_removed(void) {
    long sfd = sc6(56, AT_FDCWD, (long)"/removed/src",
                   O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (sfd < 0) ex(20);
    if (sc6(35 /*unlinkat*/, AT_FDCWD, (long)"/removed/src", 0, 0, 0, 0) != 0)
        ex(21);
    if (sc6(56, AT_FDCWD, (long)"/removed/src", O_RDONLY | O_CLOEXEC,
            0, 0, 0) != -ENOENT) ex(22);
    /* Whiteout an already-existing destination first: success must clear it. */
    if (sc6(35, AT_FDCWD, (long)"/removed/dst", 0, 0, 0, 0) != 0) ex(23);
    long rc = sc6(37 /*linkat*/, sfd, (long)"", AT_FDCWD,
                  (long)"/removed/dst", AT_EMPTY_PATH, 0);
    if (rc != 0) ex(24);
    char b[16];
    int n = read_all("/removed/dst", b, 16);
    if (n != 4 || b[0] != 'D' || b[1] != 'A' || b[2] != 'T' || b[3] != 'A')
        ex(25);
    if (mode_of("/removed/dst") != 0640) ex(26);
    rc = sc6(37, sfd, (long)"", AT_FDCWD,
             (long)"/removed/dst", AT_EMPTY_PATH, 0);
    if (rc != -EEXIST) ex(27);
    rc = sc6(37, sfd, (long)"", AT_FDCWD,
             (long)"/removed/other", AT_EMPTY_PATH, 0);
    if (rc != 0) ex(28);
    n = read_all("/removed/other", b, 16);
    if (n != 4 || b[0] != 'D' || b[3] != 'A') ex(29);
    if (mode_of("/removed/other") != 0640) ex(30);
    if (sc6(56, AT_FDCWD, (long)"/removed/src", O_RDONLY | O_CLOEXEC,
            0, 0, 0) != -ENOENT) ex(31);
    sc6(57, sfd, 0, 0, 0, 0, 0);
}
static void run_otmp_link(void) {
    long tfd = open_otmp();
    long rc = sc6(37 /*linkat*/, tfd, (long)"", AT_FDCWD,
                  (long)"/otdir/linked", AT_EMPTY_PATH, 0);
    if (rc == 0) {
        long fd = sc6(56, AT_FDCWD, (long)"/otdir/linked",
                      O_RDONLY | O_CLOEXEC, 0, 0, 0);
        if (fd < 0) ex(10);
        char b[8];
        long n = sc6(63, fd, (long)b, 7, 0, 0, 0);
        sc6(57, fd, 0, 0, 0, 0, 0);
        if (n != 7) ex(11);
        for (long i = 0; i < 7; i++)
            if (b[i] != "TMPDATA"[i]) ex(12);
    } else if (-rc == EROFS || -rc == EXDEV) {
        ex(13);
    }
    sc6(57, tfd, 0, 0, 0, 0, 0);
    if (rd1("/otdir/keep") != 'K') ex(14);
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");
void probe_main(long *sp);
void probe_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = argc > 1 ? argv[1] : "";
    if (eqs(mode, "otmp-open")) run_otmp_open();
    else if (eqs(mode, "otmp-link")) run_otmp_link();
    else if (eqs(mode, "link-removed")) run_link_removed();
    else ex(99);
    ex(0);
}
