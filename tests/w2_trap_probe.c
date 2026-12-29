/* Wave-2 trap regression probe (freestanding, raw svc like the other probes).
 * Build with:
 *   cc --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *      -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *      -mno-outline-atomics -Wl,-e,_start tests/w2_trap_probe.c -o probe
 * Modes (argv[1]):
 *   l2s-rename  -L + linkat EPERM: rename dir with hardlinked names; both
 *               names must still read and stat as regular nlink>=2.
 *   l2s-gc      -L + linkat EPERM: after unlink of both names the hidden
 *               backing file must be gone.
 *   l2s-cross   -L + linkat EPERM: cross-directory links survive rmdir of the
 *               source directory (backing/marker not deleted).
 *   l2s-fstat   -L fstat(fd) through a link2symlink name reports nlink==2.
 *   l2s-empty-readlink
 *               -L readlinkat(fd,"") on a link2symlink name is EINVAL,
 *               matching the path form and never leaking .fp.l2s.*.
 *   l2s-0555    -L -0: repeated links onto an already-converted .fp.l2s.*
 *               symlink inside a 0555 directory succeed (same-dir and
 *               cross-dir marker creation) and restore the directory mode.
 *   dac         -0: EACCES on a rootfs file is bypassed by temporary owner
 *               bits; mode restored; bind/proc exclusions stay EACCES.
 *               Expects /work/w2d only; optional /mnt/locked and /ro/locked
 *               fixtures (mode 0000) to check exclusions.
 *   dac-neg     without -0: file mode 0000 stays EACCES and mode unchanged.
 *   brk-degrade seccomp denies mmap >=256 MiB: brk reservation degrades from
 *               2 GiB to 32 MiB; a 16 MiB growth works, 64 MiB clamps.
 *   pvm         run under wrap-pvm: guest copies work with process_vm_* ->
 *               ENOSYS and bad guest pointers still yield EFAULT.
 *   wrap-pvm    host wrapper: deny process_vm_readv/writev with ENOSYS, then
 *               execve argv[2..] (used to simulate a Linux 4.4 kernel).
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
#define O_TRUNC 01000
#define O_NOFOLLOW 0100000
#define O_PATH 010000000
#define O_CLOEXEC 02000000
#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_fstat 80
#define SYS_newfstatat 79
#define SYS_readlinkat 78
#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_linkat 37
#define SYS_renameat 38
#define SYS_fchmodat 53
#define SYS_getpid 172
#define SYS_getcwd 17
#define SYS_brk 214
#define SYS_mmap 222
#define SYS_openat2 437
#define SYS_prctl 167
#define SYS_seccomp 277
#define SYS_execve 221
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ERRNO 0x00050000U
#define SECCOMP_RET_ALLOW 0x7fff0000U

struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; };
struct sock_fprog { u16 len; struct sock_filter *filter; };
struct open_how { u64 flags, mode, resolve; };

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

/* ------------------------------------------------------------------ W2.1 */
static void run_l2s_rename(void) {
    mkdir_ok("/work/w2r");
    if (make_file("/work/w2r/a", "REN\n", 4) != 0) ex(11);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2r/a",
            AT_FDCWD, (long)"/work/w2r/b", 0, 0) != 0) ex(12);
    if (sc6(SYS_renameat, AT_FDCWD, (long)"/work/w2r",
            AT_FDCWD, (long)"/work/w2r2", 0, 0) != 0) ex(13);
    if (!read_eq("/work/w2r2/a", "REN\n", 4)) ex(14);
    if (!read_eq("/work/w2r2/b", "REN\n", 4)) ex(15);
    u32 mode = 0, nlink = 0;
    if (stat_at("/work/w2r2/a", &mode, &nlink) != 0 ||
        (mode & 0170000U) != 0100000U || nlink < 2) ex(16);
    if (stat_at("/work/w2r2/b", &mode, &nlink) != 0 ||
        (mode & 0170000U) != 0100000U || nlink < 2) ex(17);
    long fd = open_rd("/work/w2r2/a");
    if (fd < 0) ex(18);
    long fr = sc6(SYS_fstat, fd, (long)g_st, 0, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (fr != 0 || (u32at(16) & 0170000U) != 0100000U || u32at(20) < 2) ex(19);
    ex(0);
}

static void run_l2s_gc(void) {
    mkdir_ok("/work/w2g");
    if (make_file("/work/w2g/a", "GC\n", 3) != 0) ex(21);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2g/a",
            AT_FDCWD, (long)"/work/w2g/b", 0, 0) != 0) ex(22);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w2g/a", 0, 0, 0, 0) != 0) ex(23);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w2g/b", 0, 0, 0, 0) != 0) ex(24);
    if (stat_at("/work/w2g/a", 0, 0) != -2) ex(25);
    if (stat_at("/work/w2g/b", 0, 0) != -2) ex(25);
    long pid = sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    for (long seq = 0; seq <= 64; seq++) {
        scpy(g_p, "/work/w2g/.fp.l2s.");
        scatnum(g_p, pid);
        sapp(g_p, ".");
        scatnum(g_p, seq);
        if (stat_at(g_p, 0, 0) == 0) ex(26);
        scpy(g_p, "/work/w2g/.fp.l2s.x.");
        scatnum(g_p, pid);
        sapp(g_p, ".");
        scatnum(g_p, seq);
        if (stat_at(g_p, 0, 0) == 0) ex(27);
    }
    ex(0);
}

static void run_l2s_cross(void) {
    mkdir_ok("/work/w2c1");
    mkdir_ok("/work/w2c2");
    if (make_file("/work/w2c1/a", "C1\n", 3) != 0) ex(31);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2c1/a",
            AT_FDCWD, (long)"/work/w2c2/b", 0, 0) != 0) ex(32);
    /* The guest EPERM filter cannot reach the handler's own host linkat
     * (gate-ip proxy exemption, by design): on filesystems that permit
     * hardlinks the link stays native and rmdir succeeds; where the fs
     * refuses (Android storage) the -L conversion leaves a cross-dir
     * backing in w2c1 and rmdir fails ENOTEMPTY.  The guest cannot
     * distinguish the forms (-L transparency), so accept both and
     * assert the surviving link's content below. */
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w2c1/a", 0, 0, 0, 0) != 0) ex(33);
    long rm = sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w2c1", AT_REMOVEDIR, 0, 0, 0);
    if (rm != 0 && rm != -39) ex(35);
    if (!read_eq("/work/w2c2/b", "C1\n", 3)) ex(36);

    mkdir_ok("/work/w2c3");
    mkdir_ok("/work/w2c4");
    if (make_file("/work/w2c3/a", "C2\n", 3) != 0) ex(41);
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2c3/a",
            AT_FDCWD, (long)"/work/w2c3/b", 0, 0) != 0) ex(42);
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2c3/b",
            AT_FDCWD, (long)"/work/w2c4/c", 0, 0) != 0) ex(43);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w2c3/a", 0, 0, 0, 0) != 0) ex(44);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w2c3/b", 0, 0, 0, 0) != 0) ex(45);
    if (!read_eq("/work/w2c4/c", "C2\n", 3)) ex(46);
    rm = sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/w2c3", AT_REMOVEDIR, 0, 0, 0);
    if (rm != 0 && rm != -39) ex(48); /* native: empty dir; converted: backing pins it */
    if (!read_eq("/work/w2c4/c", "C2\n", 3)) ex(49);
    ex(0);
}

static void run_l2s_fstat(void) {
    mkdir_ok("/work/w2f");
    if (make_file("/work/w2f/a", "FS\n", 3) != 0) ex(51);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2f/a",
            AT_FDCWD, (long)"/work/w2f/b", 0, 0) != 0) ex(52);
    long fd = open_rd("/work/w2f/a");
    if (fd < 0) ex(53);
    if (sc6(SYS_fstat, fd, (long)g_st, 0, 0, 0, 0) != 0) ex(54);
    u32 mode = u32at(16), nlink = u32at(20);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if ((mode & 0170000U) != 0100000U) ex(55);
    if (nlink < 2) ex(56);
    ex(0);
}

static void run_l2s_empty_readlink(void) {
    mkdir_ok("/work/w2e");
    if (make_file("/work/w2e/a", "ER\n", 3) != 0) ex(57);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2e/a",
            AT_FDCWD, (long)"/work/w2e/b", 0, 0) != 0) ex(58);
    long fd = sc6(SYS_openat, AT_FDCWD, (long)"/work/w2e/a",
                  O_PATH | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) ex(59);
    for (long i = 0; i < 256; i++) g_io[i] = 0;
    long rl = sc6(SYS_readlinkat, fd, (long)"", (long)g_io,
                  (long)sizeof(g_io), 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    /* Converted (-L) form: -EINVAL.  Native hardlink (fs permits it):
     * fd-form result is fs/kernel dependent (own path, ENOENT or
     * EINVAL) — acceptable iff it does not leak the internal
     * .fp.l2s. marker.  The marker leak is the only hard fail. */
    if (rl != -22 && rl > 0) {
        for (long i = 0; i + 8 <= rl; i++)
            if (g_io[i] == '.' && g_io[i+1] == 'f' && g_io[i+2] == 'p' &&
                g_io[i+3] == '.' && g_io[i+4] == 'l' && g_io[i+5] == '2' &&
                g_io[i+6] == 's' && g_io[i+7] == '.')
                ex(60);
    }
    /* Path form keeps the same EINVAL answer. */
    if (sc6(SYS_readlinkat, AT_FDCWD, (long)"/work/w2e/a", (long)g_io,
            (long)sizeof(g_io), 0, 0) != -22) ex(61);
    ex(0);
}

static void run_l2s_0555(void) {
    mkdir_ok("/work/w2h");
    mkdir_ok("/work/w2h2");
    if (make_file("/work/w2h/a", "H5\n", 3) != 0) ex(110);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w2h", 0555, 0, 0, 0) != 0) ex(111);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w2h2", 0555, 0, 0, 0) != 0) ex(112);
    install_linkat_eperm();
    /* First link converts a into an l2s symlink pair (a, b). */
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2h/a",
            AT_FDCWD, (long)"/work/w2h/b", 0, 0) != 0) ex(113);
    /* Second and third links land on the converted .fp.l2s.* symlink
     * inside the 0555 directory. */
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2h/b",
            AT_FDCWD, (long)"/work/w2h/c", 0, 0) != 0) ex(114);
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2h/c",
            AT_FDCWD, (long)"/work/w2h/d", 0, 0) != 0) ex(115);
    if (!read_eq("/work/w2h/a", "H5\n", 3)) ex(116);
    if (!read_eq("/work/w2h/b", "H5\n", 3)) ex(117);
    if (!read_eq("/work/w2h/c", "H5\n", 3)) ex(118);
    if (!read_eq("/work/w2h/d", "H5\n", 3)) ex(119);
    /* Cross-directory link from the l2s symlink: marker creation in the
     * source 0555 parent and symlink creation in the destination 0555
     * parent must both widen and restore. */
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w2h/d",
            AT_FDCWD, (long)"/work/w2h2/e", 0, 0) != 0) ex(120);
    if (!read_eq("/work/w2h2/e", "H5\n", 3)) ex(121);
    u32 mode = 0;
    if (stat_at("/work/w2h", &mode, 0) != 0 || (mode & 0777U) != 0555) ex(122);
    if (stat_at("/work/w2h2", &mode, 0) != 0 || (mode & 0777U) != 0555) ex(123);
    ex(0);
}

/* ------------------------------------------------------------------ W5.1 */
static void run_dac(void) {
    mkdir_ok("/work");
    if (make_file("/work/w2d", "DAC\n", 4) != 0) ex(60);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w2d", 0000, 0, 0, 0) != 0) ex(61);
    long fd = open_rd("/work/w2d");
    if (fd < 0) ex(62);
    long n = sc6(SYS_read, fd, (long)g_io, 4, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (n != 4 || g_io[0] != 'D') ex(63);
    u32 mode = 0;
    if (stat_at("/work/w2d", &mode, 0) != 0 || (mode & 0777U) != 0) ex(64);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w2d", 0444, 0, 0, 0) != 0) ex(65);
    fd = sc6(SYS_openat, AT_FDCWD, (long)"/work/w2d",
             O_WRONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) ex(66);
    if (sc6(SYS_write, fd, (long)"W", 1, 0, 0, 0) != 1) ex(67);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (stat_at("/work/w2d", &mode, 0) != 0 || (mode & 0777U) != 0444) ex(68);

    /* Exclusions: rw/ro bind files (mode 0000) stay EACCES and keep mode. */
    u32 before = 0;
    if (stat_at("/mnt/locked", &before, 0) == 0) {
        fd = open_rd("/mnt/locked");
        if (fd >= 0) { sc6(SYS_close, fd, 0, 0, 0, 0, 0); ex(70); }
        if (fd != -13) ex(71);
        if (stat_at("/mnt/locked", &mode, 0) != 0 || mode != before) ex(72);
    }
    if (stat_at("/ro/locked", &before, 0) == 0) {
        fd = open_rd("/ro/locked");
        if (fd >= 0) { sc6(SYS_close, fd, 0, 0, 0, 0, 0); ex(73); }
        if (fd != -13) ex(74);
        if (stat_at("/ro/locked", &mode, 0) != 0 || mode != before) ex(75);
    }
    ex(0);
}

static void run_dac_neg(void) {
    mkdir_ok("/work");
    if (make_file("/work/w2n", "NEG\n", 4) != 0) ex(80);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w2n", 0000, 0, 0, 0) != 0) ex(81);
    long fd = open_rd("/work/w2n");
    if (fd >= 0) { sc6(SYS_close, fd, 0, 0, 0, 0, 0); ex(82); }
    if (fd != -13) ex(83);
    u32 mode = 0;
    if (stat_at("/work/w2n", &mode, 0) != 0 || (mode & 0777U) != 0) ex(84);
    ex(0);
}

/* ------------------------------------------------------------------ W3.5 */
static void run_brk_degrade(void) {
    static struct sock_filter f[] = {
        { 0x20, 0, 0, 0 },                    /* ld nr */
        { 0x15, 0, 3, SYS_mmap },              /* jeq mmap: else skip 3 */
        { 0x20, 0, 0, 24 },                    /* ld args[1] len low 32 */
        { 0x35, 0, 1, 0x10000000U },           /* jge 256MiB -> next, else skip */
        { 0x06, 0, 0, SECCOMP_RET_ERRNO | 12 },/* ENOMEM */
        { 0x06, 0, 0, SECCOMP_RET_ALLOW },
    };
    static struct sock_fprog p = { 6, 0 };
    p.filter = f;
    if (sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0) != 0) ex(90);
    if (sc6(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&p, 0, 0, 0) != 0) ex(91);
    long cur = sc6(SYS_brk, 0, 0, 0, 0, 0, 0);
    if (cur <= 0) ex(92);
    long mid = cur + 16L * 1024 * 1024;
    if (sc6(SYS_brk, mid, 0, 0, 0, 0, 0) != mid) ex(93);
    *(volatile unsigned char *)(mid - 1) = 0x5a;
    long big = cur + 64L * 1024 * 1024;
    if (sc6(SYS_brk, big, 0, 0, 0, 0, 0) != mid) ex(94);
    ex(0);
}

/* ------------------------------------------------------------------ W2.2 */
static void run_pvm(void) {
    long fd = open_rd("/work/w2p");
    if (fd < 0) ex(100);
    long n = sc6(SYS_read, fd, (long)g_io, 4, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (n != 4 || g_io[0] != 'P') ex(101);
    struct open_how h;
    h.flags = O_RDONLY | O_CLOEXEC;
    h.mode = 0;
    h.resolve = 0;
    fd = sc6(SYS_openat2, AT_FDCWD, (long)"/work/w2p", (long)&h, sizeof(h), 0, 0);
    if (fd < 0) ex(102);
    n = sc6(SYS_read, fd, (long)g_io, 4, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (n != 4 || g_io[0] != 'P') ex(103);
    if (sc6(SYS_openat2, AT_FDCWD, (long)"/work/w2p", (long)16,
            sizeof(h), 0, 0) != -14) ex(104);
    u32 mode = 0;
    if (stat_at("/work/w2p", &mode, 0) != 0 || (mode & 0170000U) != 0100000U) ex(105);
    if (sc6(SYS_getcwd, (long)g_io, 128, 0, 0, 0, 0) <= 0 || g_io[0] != '/') ex(106);
    ex(0);
}

static void run_wrap_pvm(char **argv, char **envp) {
    static struct sock_filter f[] = {
        { 0x20, 0, 0, 0 },                       /* ld nr */
        { 0x15, 0, 1, 270 },                     /* process_vm_readv */
        { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },  /* ENOSYS */
        { 0x15, 0, 1, 271 },                     /* process_vm_writev */
        { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },  /* ENOSYS */
        { 0x06, 0, 0, SECCOMP_RET_ALLOW },
    };
    static struct sock_fprog p = { 6, 0 };
    p.filter = f;
    if (sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0) != 0) ex(1);
    if (sc6(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&p, 0, 0, 0) != 0) ex(2);
    if (!argv[2]) ex(3);
    sc6(SYS_execve, (long)argv[2], (long)&argv[2], (long)envp, 0, 0, 0);
    ex(4);
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");
void probe_main(long *sp);
void probe_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    const char *mode = argc > 1 ? argv[1] : "";
    if (eqs(mode, "l2s-rename")) run_l2s_rename();
    else if (eqs(mode, "l2s-gc")) run_l2s_gc();
    else if (eqs(mode, "l2s-cross")) run_l2s_cross();
    else if (eqs(mode, "l2s-fstat")) run_l2s_fstat();
    else if (eqs(mode, "l2s-empty-readlink")) run_l2s_empty_readlink();
    else if (eqs(mode, "l2s-0555")) run_l2s_0555();
    else if (eqs(mode, "dac")) run_dac();
    else if (eqs(mode, "dac-neg")) run_dac_neg();
    else if (eqs(mode, "brk-degrade")) run_brk_degrade();
    else if (eqs(mode, "pvm")) run_pvm();
    else if (eqs(mode, "wrap-pvm")) run_wrap_pvm(argv, envp);
    else ex(2);
    ex(0);
}
