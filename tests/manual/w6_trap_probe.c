/* Wave-6 trap regression probe (freestanding, raw svc like the other probes).
 * Build with:
 *   cc --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *      -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *      -mno-outline-atomics -Wl,-e,_start tests/manual/w6_trap_probe.c -o probe
 * Modes (argv[1]):
 *   l2s-nlink0  -L -0 + linkat EPERM: fstat on an open fd whose l2s backing
 *               was unlinked must report st_nlink == 0 (not the emulated 2).
 *   l2s-rename  -L -0 + linkat EPERM: rename replacing one of two -L names
 *               keeps the backing; replacing the second name GCs it (no
 *               orphan .fp.l2s.<pid>.<seq> left behind).
 *   recv-rem    recvmmsg with a timeout writes the remaining time back into
 *               the guest timespec (partial/first-datagram return and expiry).
 *   dac-0555    -0: create file/mkdir/rename/unlink inside a 0555 directory
 *               succeed and the directory mode is restored to 0555 each time.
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
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_EXCL 0200
#define O_TRUNC 01000
#define O_DIRECTORY 0200000
#define O_CLOEXEC 02000000
#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_newfstatat 79
#define SYS_fstat 80
#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_linkat 37
#define SYS_renameat 38
#define SYS_fchmodat 53
#define SYS_getpid 172
#define SYS_socketpair 199
#define SYS_recvmmsg 243
#define SYS_prctl 167
#define SYS_seccomp 277
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ERRNO 0x00050000U
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define MSG_WAITFORONE 0x10000L

struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; };
struct sock_fprog { u16 len; struct sock_filter *filter; };
struct iovec { void *base; unsigned long len; };
struct mmsghdr_x {
    void *name; int namelen; int pad0; struct iovec *iov; unsigned long iovlen;
    void *control; unsigned long controllen; int flags; int pad1;
    unsigned int msg_len; unsigned int pad2;
};

static unsigned char g_st[256];
static unsigned char g_io[256];
static char g_p[256];

static int eqs(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void scpy(char *d, const char *s) { while ((*d++ = *s++)) {} }
static void sapp(char *d, const char *s) { while (*d) d++; while ((*d++ = *s++)) {} }
static void scatnum(char *d, long v) {
    char t[24]; int i = 0;
    if (v < 0) { sapp(d, "-"); v = -v; }
    do { t[i++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (i) sapp(d, (char[]){ t[--i], 0 });
}
static u32 u32at(long off) {
    return (u32)g_st[off] | ((u32)g_st[off + 1] << 8) |
           ((u32)g_st[off + 2] << 16) | ((u32)g_st[off + 3] << 24);
}
static long stat_at(const char *p, u32 *mode, u32 *nlink) {
    long r = sc6(SYS_newfstatat, AT_FDCWD, (long)p, (long)g_st,
                 AT_SYMLINK_NOFOLLOW, 0, 0);
    if (r == 0) {
        if (mode) *mode = u32at(16);
        if (nlink) *nlink = u32at(20);
    }
    return r;
}
static long open_rd(const char *p) {
    return sc6(SYS_openat, AT_FDCWD, (long)p, O_RDONLY | O_CLOEXEC, 0, 0, 0);
}
static int read_eq(const char *p, const char *want, long wlen) {
    long fd = open_rd(p);
    if (fd < 0) return 0;
    long n = sc6(SYS_read, fd, (long)g_io, sizeof(g_io), 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (n != wlen) return 0;
    for (long i = 0; i < wlen; i++)
        if (g_io[i] != (unsigned char)want[i]) return 0;
    return 1;
}
static long make_file(const char *p, const char *data, long dlen) {
    long fd = sc6(SYS_openat, AT_FDCWD, (long)p,
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    if (fd < 0) return fd;
    long w = sc6(SYS_write, fd, (long)data, dlen, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    return w == dlen ? 0 : -1;
}
static void mkdir_ok(const char *p) {
    long r = sc6(SYS_mkdirat, AT_FDCWD, (long)p, 0755, 0, 0, 0);
    if (r < 0 && r != -17) ex(10);
}
static void install_linkat_eperm(void) {
    static struct sock_filter f[] = {
        { 0x20, 0, 0, 0 },                         /* ld nr */
        { 0x15, 0, 1, SYS_linkat },                /* jeq linkat */
        { 0x06, 0, 0, SECCOMP_RET_ERRNO | 1 },     /* EPERM */
        { 0x06, 0, 0, SECCOMP_RET_ALLOW },
    };
    static struct sock_fprog p = { 4, 0 };
    p.filter = f;
    if (sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0) != 0) ex(11);
    if (sc6(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&p, 0, 0, 0) != 0) ex(12);
}

/* Count existing local l2s backing files in dir by probing the deterministic
 * sequential name space (guest getdents hides them under -L). */
static int count_l2s_backings(const char *dir, long pid) {
    int n = 0;
    for (long seq = 0; seq <= 64; seq++) {
        scpy(g_p, dir);
        sapp(g_p, "/.fp.l2s.");
        scatnum(g_p, pid);
        sapp(g_p, ".");
        scatnum(g_p, seq);
        if (stat_at(g_p, 0, 0) == 0) n++;
    }
    return n;
}

/* ------------------------------------------------- W6-B3.1 l2s st_nlink==0 */
static void run_l2s_nlink0(void) {
    mkdir_ok("/work");
    mkdir_ok("/work/w6n");
    if (make_file("/work/w6n/a", "N0\n", 3) != 0) ex(20);
    if (make_file("/work/w6n/p", "PL\n", 3) != 0) ex(21);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w6n/a",
            AT_FDCWD, (long)"/work/w6n/b", 0, 0) != 0) ex(22);
    long fa = open_rd("/work/w6n/a");
    if (fa < 0) ex(23);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w6n/a", 0, 0, 0, 0) != 0) ex(24);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w6n/b", 0, 0, 0, 0) != 0) ex(25);
    /* Control: plain unlinked-open file also reports nlink 0. */
    long fp = open_rd("/work/w6n/p");
    if (fp < 0) ex(26);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w6n/p", 0, 0, 0, 0) != 0) ex(27);
    if (sc6(SYS_fstat, fp, (long)g_st, 0, 0, 0, 0) != 0 || u32at(20) != 0) ex(28);
    sc6(SYS_close, fp, 0, 0, 0, 0, 0);
    /* l2s backing fd: the old "< 2" rule rewrote nlink 0 to 2. */
    if (sc6(SYS_fstat, fa, (long)g_st, 0, 0, 0, 0) != 0) ex(29);
    if ((u32at(16) & 0170000U) != 0100000U) ex(30);
    if (u32at(20) != 0) ex(31);
    long n = sc6(SYS_read, fa, (long)g_io, 4, 0, 0, 0);
    sc6(SYS_close, fa, 0, 0, 0, 0, 0);
    if (n != 3 || g_io[0] != 'N') ex(32);
    ex(0);
}

/* --------------------------------------------- W6-B3.2 rename-over-l2s GC */
static void run_l2s_rename(void) {
    mkdir_ok("/work");
    mkdir_ok("/work/w6r");
    if (make_file("/work/w6r/a", "AA\n", 3) != 0) ex(40);
    if (make_file("/work/w6r/c", "CC\n", 3) != 0) ex(41);
    if (make_file("/work/w6r/d", "DD\n", 3) != 0) ex(42);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w6r/a",
            AT_FDCWD, (long)"/work/w6r/b", 0, 0) != 0) ex(43);
    long pid = sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    int before = count_l2s_backings("/work/w6r", pid);
    if (before != 1) ex(44);
    /* Replace a: b still references the backing, so it must survive. */
    if (sc6(SYS_renameat, AT_FDCWD, (long)"/work/w6r/c",
            AT_FDCWD, (long)"/work/w6r/a", 0, 0) != 0) ex(45);
    if (!read_eq("/work/w6r/a", "CC\n", 3)) ex(46);
    if (!read_eq("/work/w6r/b", "AA\n", 3)) ex(47);
    if (count_l2s_backings("/work/w6r", pid) != 1) ex(48);
    /* Replace b: last reference gone, rename-time GC must remove it. */
    if (sc6(SYS_renameat, AT_FDCWD, (long)"/work/w6r/d",
            AT_FDCWD, (long)"/work/w6r/b", 0, 0) != 0) ex(49);
    if (!read_eq("/work/w6r/b", "DD\n", 3)) ex(50);
    if (count_l2s_backings("/work/w6r", pid) != 0) ex(51);
    ex(0);
}

/* ------------------------------------------- W6-C1 recvmmsg timeout update */
static void run_recv_rem(void) {
    int sv[2];
    if (sc6(SYS_socketpair, 1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0,
            (long)sv, 0, 0) != 0) ex(60);
    char rb[16];
    struct iovec io = { rb, sizeof(rb) };
    struct mmsghdr_x m;
    for (unsigned long i = 0; i < sizeof(m); i++) ((char *)&m)[i] = 0;
    m.iov = &io;
    m.iovlen = 1;
    long ts[2];
    /* One queued datagram + WAITFORONE + 4s timeout: returns 1 immediately
     * and must write the remaining time (< 4s, not the original value). */
    if (sc6(SYS_write, sv[0], (long)"one", 3, 0, 0, 0) != 3) ex(61);
    ts[0] = 4;
    ts[1] = 500000000L;
    long r = sc6(SYS_recvmmsg, sv[1], (long)&m, 1, MSG_WAITFORONE,
                 (long)ts, 0);
    if (r != 1 || rb[0] != 'o' || rb[2] != 'e') ex(62);
    if (ts[0] == 4 && ts[1] == 500000000L) ex(63); /* not written back */
    if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000L ||
        ts[0] > 4 || (ts[0] == 4 && ts[1] > 500000000L)) ex(64);
    /* Empty queue with a 50ms timeout: expiry returns 0 and rem <= ~0. */
    ts[0] = 0;
    ts[1] = 50000000L;
    r = sc6(SYS_recvmmsg, sv[1], (long)&m, 1, 0, (long)ts, 0);
    if (r != 0) ex(65);
    if (ts[0] != 0 || ts[1] < 0 || ts[1] >= 40000000L) ex(66);
    sc6(SYS_close, sv[0], 0, 0, 0, 0, 0);
    sc6(SYS_close, sv[1], 0, 0, 0, 0, 0);
    ex(0);
}

/* ------------------------------------------------ W6-C1 dac 0555 directory */
static void check_mode_0555(void) {
    u32 mode = 0;
    if (stat_at("/work/w6d", &mode, 0) != 0) ex(70);
    if ((mode & 0777U) != 0555U) ex(71);
}
static void run_dac_0555(void) {
    mkdir_ok("/work");
    mkdir_ok("/work/w6d");
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w6d", 0555, 0, 0, 0) != 0) ex(72);
    /* create file in 0555 dir */
    long fd = sc6(SYS_openat, AT_FDCWD, (long)"/work/w6d/f1",
                  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644, 0, 0);
    if (fd < 0) ex(73);
    if (sc6(SYS_write, fd, (long)"D\n", 2, 0, 0, 0) != 2) ex(74);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    check_mode_0555();
    /* mkdir in 0555 dir */
    if (sc6(SYS_mkdirat, AT_FDCWD, (long)"/work/w6d/sub", 0755, 0, 0, 0) != 0) ex(75);
    check_mode_0555();
    /* rename within 0555 dir */
    if (sc6(SYS_renameat, AT_FDCWD, (long)"/work/w6d/f1",
            AT_FDCWD, (long)"/work/w6d/f2", 0, 0) != 0) ex(76);
    check_mode_0555();
    /* unlink in 0555 dir */
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w6d/f2", 0, 0, 0, 0) != 0) ex(77);
    check_mode_0555();
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w6d/sub", AT_REMOVEDIR, 0, 0, 0) != 0) ex(78);
    check_mode_0555();
    ex(0);
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");
void probe_main(long *sp);
void probe_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = argc > 1 ? argv[1] : "";
    if (eqs(mode, "l2s-nlink0")) run_l2s_nlink0();
    else if (eqs(mode, "l2s-rename")) run_l2s_rename();
    else if (eqs(mode, "recv-rem")) run_recv_rem();
    else if (eqs(mode, "dac-0555")) run_dac_0555();
    else ex(2);
    ex(0);
}
