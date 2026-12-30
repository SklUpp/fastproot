/* Phase 3 AF_UNIX regression probe (freestanding, raw svc).
 * argv[1]:
 *   bind-dircache  - stat ENOENT, bind, stat/connect/getsockname, unlink.
 *   long-bind      - 100-char basename under short guest dir (host path >108):
 *                    bind/getsockname/fork-connect/stat/unlink/rebind.
 *   long-bind-dac  - same in a 0555 parent under fake-id0 (dac widen retry). */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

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
static long slen(const char *s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}
static int eq(const char *a, const char *b) {
    long i = 0;
    while (a[i] && a[i] == b[i]) i++;
    return a[i] == b[i];
}
static void bzero(void *p, long n) {
    char *c = (char *)p;
    for (long i = 0; i < n; i++) c[i] = 0;
}

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define SYS_newfstatat 79
#define SYS_fchmodat 53
#define SYS_unlinkat 35
#define SYS_mkdirat 34
#define SYS_socket 198
#define SYS_bind 200
#define SYS_listen 201
#define SYS_connect 203
#define SYS_getsockname 204
#define SYS_getpeername 205
#define SYS_close 57
#define SYS_openat 56
#define SYS_nanosleep 101
#define SYS_clone 220
#define SYS_wait4 260
#define SYS_exit_group 94
#define AF_UNIX 1
#define SOCK_STREAM 1

struct sa {
    u16 fam;
    char path[108];
};

static long stat_mode(const char *p, u32 *mode) {
    unsigned char st[256];
    long r = sc6(SYS_newfstatat, AT_FDCWD, (long)p, (long)st,
                 AT_SYMLINK_NOFOLLOW, 0, 0);
    if (r == 0 && mode) {
        u32 m = 0;
        for (int i = 0; i < 4; i++) m |= (u32)st[16 + i] << (8 * i);
        *mode = m;
    }
    return r;
}
static void fill_sa(struct sa *a, const char *path, long n) {
    bzero(a, sizeof(*a));
    a->fam = AF_UNIX;
    for (long i = 0; i <= n; i++) a->path[i] = path[i];
}
static long new_socket(void) { return sc6(SYS_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0); }
static long bind_path(const char *path, long n, long *sock_out) {
    long fd = new_socket();
    if (fd < 0) return fd;
    struct sa a;
    fill_sa(&a, path, n);
    long r = sc6(SYS_bind, fd, (long)&a, 3 + n, 0, 0, 0);
    if (r == 0) {
        if (sock_out) *sock_out = fd;
        else sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    } else {
        sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    }
    return r;
}
static long connect_path(const char *path, long n) {
    long fd = new_socket();
    if (fd < 0) return fd;
    struct sa a;
    fill_sa(&a, path, n);
    long r = sc6(SYS_connect, fd, (long)&a, 3 + n, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    return r;
}
static long check_peer(long fd, const char *path, long n, long nr) {
    struct sa got;
    bzero(&got, sizeof(got));
    unsigned int gl = sizeof(got);
    long r = sc6(nr, fd, (long)&got, (long)&gl, 0, 0, 0);
    if (r != 0) return r;
    if (gl != (unsigned int)(3 + n)) return -100;
    for (long i = 0; i < n; i++)
        if (got.path[i] != path[i]) return -101;
    return 0;
}
static long check_getsockname(long fd, const char *path, long n) {
    return check_peer(fd, path, n, SYS_getsockname);
}
static long connect_and_peer_check(const char *path, long n) {
    long fd = new_socket();
    if (fd < 0) return fd;
    struct sa a;
    fill_sa(&a, path, n);
    long r = sc6(SYS_connect, fd, (long)&a, 3 + n, 0, 0, 0);
    if (r == 0) r = check_peer(fd, path, n, SYS_getpeername);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    return r;
}
static void make_long(char *buf, const char *dir, long blen) {
    long pl = slen(dir);
    for (long i = 0; i < pl; i++) buf[i] = dir[i];
    for (long i = 0; i < blen; i++) buf[pl + i] = (char)('a' + (i % 26));
    buf[pl + blen] = '\0';
}

static void run_bind_dircache(void) {
    const char *p = "/work/s1";
    u32 mode = 0;
    sc6(SYS_unlinkat, AT_FDCWD, (long)p, 0, 0, 0, 0);
    /* prime parent dir cache and a negative stat */
    if (stat_mode("/work", 0) != 0) ex(10);
    if (stat_mode(p, 0) != -2) ex(11);
    if (stat_mode(p, 0) != -2) ex(12);
    long fd = -1;
    if (bind_path(p, slen(p), &fd) != 0) ex(13);
    if (sc6(SYS_listen, fd, 4, 0, 0, 0, 0) != 0) ex(14);
    if (stat_mode(p, &mode) != 0) ex(15);
    if ((mode & 0170000U) != 0140000U) ex(16);
    if (connect_path(p, slen(p)) != 0) ex(17);
    if (check_getsockname(fd, p, slen(p)) != 0) ex(18);
    if (bind_path(p, slen(p), 0) != -98) ex(19);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)p, 0, 0, 0, 0) != 0) ex(20);
    if (stat_mode(p, 0) != -2) ex(21);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    ex(0);
}

static void run_long_bind(void) {
    char gp[108];
    make_long(gp, "/work/", 100);
    long n = slen(gp);
    if (n > 107) ex(30);
    sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0);
    u32 mode = 0;
    if (stat_mode(gp, 0) != -2) ex(31);
    long fd = -1;
    long r = bind_path(gp, n, &fd);
    if (r != 0) ex(32);
    if (sc6(SYS_listen, fd, 4, 0, 0, 0, 0) != 0) ex(33);
    if (bind_path(gp, n, 0) != -98) ex(34);
    if (check_getsockname(fd, gp, n) != 0) ex(35);
    if (stat_mode(gp, &mode) != 0) ex(36);
    if ((mode & 0170000U) != 0140000U) ex(37);
    /* Second process connects through the shared alias namespace. */
    long pid = sc6(SYS_clone, 17, 0, 0, 0, 0, 0);
    if (pid < 0) ex(38);
    if (pid == 0) {
        long cr = connect_and_peer_check(gp, n);
        ex(cr == 0 ? 0 : 39);
    }
    long st = 0;
    if (sc6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0) != pid || st != 0) ex(40);
    if (connect_and_peer_check(gp, n) != 0) ex(41);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0) != 0) ex(42);
    if (stat_mode(gp, 0) != -2) ex(43);
    if (check_getsockname(fd, gp, n) != 0) ex(47);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    /* Rebind the same long path after unlink must succeed. */
    fd = -1;
    if (bind_path(gp, n, &fd) != 0) ex(44);
    if (check_getsockname(fd, gp, n) != 0) ex(45);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0) != 0) ex(46);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    ex(0);
}

static void run_long_bind_dac(const char *d, const char *dir, u32 pmode,
                              long ec) {
    char gp[108];
    sc6(SYS_unlinkat, AT_FDCWD, (long)d, 0x200, 0, 0, 0);
    sc6(SYS_fchmodat, AT_FDCWD, (long)d, 0755, 0, 0, 0);
    if (sc6(SYS_mkdirat, AT_FDCWD, (long)d, 0755, 0, 0, 0) != 0 &&
        stat_mode(d, 0) != 0)
        ex(ec);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)d, pmode, 0, 0, 0) != 0) ex(ec + 1);
    make_long(gp, dir, 95);
    long n = slen(gp);
    if (n > 107) ex(ec + 2);
    long fd = -1;
    long r = bind_path(gp, n, &fd);
    if (r != 0) ex(ec + 3);
    u32 mode = 0;
    if (stat_mode(d, &mode) != 0) ex(ec + 4);
    if ((mode & 07777U) != pmode) ex(ec + 5);
    if (check_getsockname(fd, gp, n) != 0) ex(ec + 6);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)d, 0755, 0, 0, 0) != 0) ex(ec + 7);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0) != 0) ex(ec + 8);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    ex(0);
}

static void run_long_unlink_name(void) {
    char gp[108];
    make_long(gp, "/work/", 100);
    long n = slen(gp);
    if (n > 107) ex(80);
    sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0);
    long fd = -1;
    if (bind_path(gp, n, &fd) != 0) ex(81);
    if (check_getsockname(fd, gp, n) != 0) ex(82);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0) != 0) ex(83);
    /* Sidecar is kept past unlink, so readback still names the guest path. */
    if (check_getsockname(fd, gp, n) != 0) ex(84);
    long fd2 = -1;
    if (bind_path(gp, n, &fd2) != 0) ex(85);
    if (check_getsockname(fd2, gp, n) != 0) ex(86);
    if (check_getsockname(fd, gp, n) != 0) ex(87);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0) != 0) ex(88);
    if (check_getsockname(fd2, gp, n) != 0) ex(89);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    sc6(SYS_close, fd2, 0, 0, 0, 0, 0);
    ex(0);
}

/* Bind a long basename in one runtime and keep it alive until /work/p18done.
 * The second runtime has a fresh unix_dir (no sidecar), exercising F1's
 * fallthrough to the O_PATH pin fallback for connect. */
static void run_long_serve(void) {
    char gp[108];
    make_long(gp, "/work/", 75);
    long n = slen(gp);
    if (n > 107) ex(100);
    sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0);
    sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/p18ready", 0, 0, 0, 0);
    sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/p18done", 0, 0, 0, 0);
    long fd = -1;
    if (bind_path(gp, n, &fd) != 0) ex(101);
    if (sc6(SYS_listen, fd, 4, 0, 0, 0, 0) != 0) ex(102);
    long mfd = sc6(SYS_openat, AT_FDCWD, (long)"/work/p18ready", 0x241, 0644,
                   0, 0);
    if (mfd < 0) ex(103);
    sc6(SYS_close, mfd, 0, 0, 0, 0, 0);
    long ts[2] = {0, 20000000};
    int seen = 0;
    for (long i = 0; i < 500; i++) {
        if (stat_mode("/work/p18done", 0) == 0) {
            seen = 1;
            break;
        }
        sc6(SYS_nanosleep, (long)ts, 0, 0, 0, 0, 0);
    }
    if (!seen) ex(104);
    sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/p18done", 0, 0, 0, 0);
    sc6(SYS_unlinkat, AT_FDCWD, (long)"/work/p18ready", 0, 0, 0, 0);
    sc6(SYS_unlinkat, AT_FDCWD, (long)gp, 0, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    ex(0);
}

static void run_long_connect(void) {
    char gp[108];
    make_long(gp, "/work/", 75);
    long n = slen(gp);
    if (n > 107) ex(110);
    long r = connect_path(gp, n);
    if (r != 0) ex(111);
    ex(0);
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");
void probe_main(long *sp);
void probe_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = argc > 1 ? argv[1] : "";
    if (eq(mode, "bind-dircache")) run_bind_dircache();
    else if (eq(mode, "long-bind")) run_long_bind();
    else if (eq(mode, "long-bind-dac"))
        run_long_bind_dac("/work/p18d", "/work/p18d/", 0555, 50);
    else if (eq(mode, "long-bind-nosearch"))
        run_long_bind_dac("/work/p18n", "/work/p18n/", 0444, 70);
    else if (eq(mode, "long-bind-noread"))
        run_long_bind_dac("/work/p18r", "/work/p18r/", 0400, 140);
    else if (eq(mode, "long-unlink-name")) run_long_unlink_name();
    else if (eq(mode, "long-serve")) run_long_serve();
    else if (eq(mode, "long-connect")) run_long_connect();
    else ex(2);
    ex(0);
}
