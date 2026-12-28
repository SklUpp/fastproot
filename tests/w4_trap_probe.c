/* Wave-4 trap regression probe (freestanding, raw svc like the other probes).
 * Build with:
 *   cc --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *      -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *      -mno-outline-atomics -Wl,-e,_start tests/w4_trap_probe.c -o probe
 * Modes (argv[1]):
 *   l2s-empty   -L: an O_PATH|O_NOFOLLOW fd on a link2symlink name statted
 *               via AT_EMPTY_PATH (with and without AT_SYMLINK_NOFOLLOW,
 *               newfstatat and statx) reports the backing target's regular
 *               type/mode and nlink >= 2.
 *   l2s-fstat   -L (no -0): fstat(fd) on an open link2symlink name agrees
 *               with stat/lstat on st_nlink >= 2; a plain file keeps 1.
 *   dac-create  -0: symlinkat, linkat, mknodat and AF_UNIX bind inside a
 *               0555 parent succeed by temporarily widening it; the parent
 *               mode is restored to 0555 on success and error retries.
 *   envp-bound  execve with a concurrently toggled envp array: the envp
 *               copy loop must stay bounded by the counted envc_orig, so
 *               every attempt succeeds instead of returning -E2BIG.
 *   env-ok      exit target used by envp-bound.
 *   root-clean  guest / must not expose any loader .fp-* runtime files
 *               (verifies --upper/--overlay runtime-dir placement).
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
#define AT_EMPTY_PATH 0x1000
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_EXCL 0200
#define O_TRUNC 01000
#define O_NOFOLLOW 0100000
#define O_PATH 010000000
#define O_CLOEXEC 02000000
#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_newfstatat 79
#define SYS_fstat 80
#define SYS_mknodat 33
#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_symlinkat 36
#define SYS_linkat 37
#define SYS_fchmodat 53
#define SYS_bind 200
#define SYS_socket 198
#define SYS_getpid 172
#define SYS_statx 291
#define SYS_clone 220
#define SYS_execve 221
#define SYS_mmap 222
#define SYS_wait4 260
#define SYS_exit 94
#define SYS_getdents64 61
#define O_DIRECTORY 040000
#define S_IFDIR 0040000
#define SYS_prctl 167
#define SYS_seccomp 277
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ERRNO 0x00050000U
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define AF_UNIX 1
#define SOCK_STREAM 1

struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; };
struct sock_fprog { u16 len; struct sock_filter *filter; };
struct sockaddr_un_x { u16 sun_family; char sun_path[108]; };

#define S_IFREG 0100000
#define S_IFCHR 0020000
#define S_IFLNK 0120000

static unsigned char g_st[256];
static unsigned char g_stx[256];
static char **g_shared_envp;
static char g_env_ok_str[] = "A=1";
static char g_env_alt_str[] = "B=2";
static const char *g_self_path;
static volatile long g_toggle_stop, g_thread_started;
static unsigned char g_tstack[32768] __attribute__((aligned(16)));
static unsigned long g_tls[8] __attribute__((aligned(16)));
void env_toggle_entry(void) __attribute__((noinline, noreturn, used));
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
static u32 u32at(const unsigned char *b, long off) {
    return (u32)b[off] | ((u32)b[off + 1] << 8) |
           ((u32)b[off + 2] << 16) | ((u32)b[off + 3] << 24);
}
static u16 u16at(const unsigned char *b, long off) {
    return (u16)b[off] | ((u16)b[off + 1] << 8);
}
static long stat_at(const char *p, u32 *mode, u32 *nlink) {
    long r = sc6(SYS_newfstatat, AT_FDCWD, (long)p, (long)g_st,
                 AT_SYMLINK_NOFOLLOW, 0, 0);
    if (r == 0) {
        if (mode) *mode = u32at(g_st, 16);
        if (nlink) *nlink = u32at(g_st, 20);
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

/* ------------------------------------------------------------------ W4.1 */
static void run_l2s_empty(void) {
    mkdir_ok("/work");
    mkdir_ok("/work/w4e");
    if (make_file("/work/w4e/a", "EMPTY\n", 6) != 0) ex(20);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w4e/a", 0640, 0, 0, 0) != 0)
        ex(21);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w4e/a",
            AT_FDCWD, (long)"/work/w4e/b", 0, 0) != 0) ex(22);
    u32 base_mode = 0, base_nlink = 0;
    if (stat_at("/work/w4e/b", &base_mode, &base_nlink) != 0 ||
        (base_mode & 0170000U) != 0100000U ||
        (base_mode & 0777U) != 0640U || base_nlink < 2) ex(23);
    long fd = sc6(SYS_openat, AT_FDCWD, (long)"/work/w4e/a",
                  O_PATH | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) ex(24);
    /* fstatat AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW */
    if (sc6(SYS_newfstatat, fd, (long)"", (long)g_st,
            AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW, 0, 0) != 0) ex(25);
    if ((u32at(g_st, 16) & 0170000U) != 0100000U ||
        (u32at(g_st, 16) & 0777U) != 0640U) ex(26);
    /* fstatat AT_EMPTY_PATH without NOFOLLOW */
    for (long i = 0; i < 256; i++) g_st[i] = 0;
    if (sc6(SYS_newfstatat, fd, (long)"", (long)g_st,
            AT_EMPTY_PATH, 0, 0) != 0) ex(27);
    if ((u32at(g_st, 16) & 0170000U) != 0100000U ||
        (u32at(g_st, 16) & 0777U) != 0640U) ex(28);
    /* statx AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW and without */
    if (sc6(SYS_statx, fd, (long)"", AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW,
            0x7ff, (long)g_stx, 0) != 0) ex(29);
    if ((u16at(g_stx, 28) & 0170000U) != 0100000U ||
        (u16at(g_stx, 28) & 0777U) != 0640U) ex(30);
    for (long i = 0; i < 256; i++) g_stx[i] = 0;
    if (sc6(SYS_statx, fd, (long)"", AT_EMPTY_PATH,
            0x7ff, (long)g_stx, 0) != 0) ex(31);
    if ((u16at(g_stx, 28) & 0170000U) != 0100000U ||
        (u16at(g_stx, 28) & 0777U) != 0640U) ex(32);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (!read_eq("/work/w4e/a", "EMPTY\n", 6)) ex(33);
    ex(0);
}

/* ------------------------------------------------------------------ W4.5 */
static void run_root_clean(void) {
    long fd = sc6(SYS_openat, AT_FDCWD, (long)"/",
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) ex(81);
    for (;;) {
        long n = sc6(SYS_getdents64, fd, (long)g_io, sizeof(g_io), 0, 0, 0);
        if (n < 0) ex(82);
        if (n == 0) break;
        long off = 0;
        while (off + 19 <= n) {
            u16 reclen = u16at(g_io, off + 16);
            if (reclen < 19 || off + reclen > n) ex(83);
            const char *name = (const char *)(g_io + off + 19);
            if (name[0] == '.' && name[1] == 'f' && name[2] == 'p' &&
                name[3] == '-') {
                /* Diagnostic for CI-only placement regressions: name the
                 * leaked entry (rt vs ux) on stderr before exiting. */
                sc6(64, 2, (long)name, 24, 0, 0, 0);
                ex(84);
            }
            off += reclen;
        }
    }
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    ex(0);
}

/* ------------------------------------------------------------------ W4.4a */
void env_toggle_entry(void) {
    __atomic_store_n(&g_thread_started, 1L, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_toggle_stop, __ATOMIC_RELAXED)) {
        __atomic_store_n(&g_shared_envp[1], (char *)0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_shared_envp[1], g_env_alt_str, __ATOMIC_RELAXED);
    }
    sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
static long spawn_toggle_thread(void) {
    *(volatile long *)(g_tstack + sizeof(g_tstack) - 8) = 0;
    register long r8 __asm__("x8") = SYS_clone;
    register long x0 __asm__("x0") = 0x90f00;
    register long x1 __asm__("x1") = (long)(g_tstack + sizeof(g_tstack));
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = (long)&g_tls[0];
    register long x4 __asm__("x4") = 0;
    __asm__ __volatile__("svc #0\n\tcbnz x0, 1f\n\tldr x0,[sp,#-8]\n\tb env_toggle_entry\n\t1:\n\t"
                         : "+r"(x0)
                         : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                         : "memory");
    return x0;
}
static void run_envp_bound(void) {
    mkdir_ok("/work");
    mkdir_ok("/work/w4c");
    for (long i = 0; i < 25; i++) {
        char from[64], to[64];
        scpy(from, "/work/w4c/l");
        scatnum(from, i);
        if (i == 24) scpy(to, g_self_path);
        else { scpy(to, "l"); scatnum(to, i + 1); }
        sc6(SYS_symlinkat, (long)to, AT_FDCWD, (long)from, 0, 0, 0);
    }
    long sp = sc6(SYS_mmap, 0, 4096, 3, 0x21 /* MAP_SHARED|ANON */, -1, 0);
    if (sp <= 0) ex(69);
    g_shared_envp = (char **)sp;
    g_shared_envp[0] = g_env_ok_str;
    for (long i = 2; i < 65; i++) g_shared_envp[i] = g_env_alt_str;
    g_shared_envp[1] = 0;
    g_shared_envp[65] = 0;
    static char *eargv[3];
    eargv[0] = (char *)g_self_path;
    eargv[1] = (char *)"env-ok";
    eargv[2] = 0;
    __atomic_store_n(&g_toggle_stop, 0L, __ATOMIC_RELAXED);
    __atomic_store_n(&g_thread_started, 0L, __ATOMIC_RELEASE);
    long t = spawn_toggle_thread();
    if (t < 0) ex(77);
    long spin = 0;
    while (!__atomic_load_n(&g_thread_started, __ATOMIC_ACQUIRE)) {
        if (++spin > 1000000000L) ex(78);
    }
    for (int attempt = 0; attempt < 80; attempt++) {
        long pid = sc6(SYS_clone, 17, 0, 0, 0, 0, 0);
        if (pid < 0) ex(70);
        if (pid == 0) {
            long r = sc6(SYS_execve, (long)"/work/w4c/l0", (long)eargv,
                         (long)g_shared_envp, 0, 0, 0);
            ex(40 + (r < 0 ? -r : 0));
        }
        long st = 0;
        long w = sc6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0);
        if (w != pid) ex(71);
        if ((st & 0x7f) != 0) ex(72);
        long code = (st >> 8) & 0xff;
        if (code == 77) ex(77);
        if (code != 0) ex(73);
    }
    __atomic_store_n(&g_toggle_stop, 1L, __ATOMIC_RELEASE);
    ex(0);
}

/* ------------------------------------------------------------------ W4.3 */
static void check_dir_0555(const char *p) {
    u32 mode = 0;
    if (stat_at(p, &mode, 0) != 0) ex(60);
    if ((mode & 07777U) != 0555U) ex(61);
}
static long bind_unix(const char *path) {
    long fd = sc6(SYS_socket, AF_UNIX, SOCK_STREAM, 0, 0, 0, 0);
    if (fd < 0) return fd;
    struct sockaddr_un_x sa;
    for (long i = 0; i < (long)sizeof(sa); i++) ((char *)&sa)[i] = 0;
    sa.sun_family = AF_UNIX;
    long n = 0;
    while (path[n] && n < 107) { sa.sun_path[n] = path[n]; n++; }
    sa.sun_path[n] = 0;
    return sc6(SYS_bind, fd, (long)&sa, 2 + n + 1, 0, 0, 0);
}
static void run_dac_create(void) {
    mkdir_ok("/work");
    mkdir_ok("/work/w4d");
    mkdir_ok("/work/w4d_dir");
    if (make_file("/work/w4d/src", "SRC\n", 4) != 0) ex(62);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/work/w4d", 0555, 0, 0, 0) != 0)
        ex(63);
    /* symlinkat in 0555 parent */
    if (sc6(SYS_symlinkat, (long)"src", AT_FDCWD,
            (long)"/work/w4d/sym", 0, 0, 0) != 0) ex(64);
    check_dir_0555("/work/w4d");
    u32 mode = 0;
    if (stat_at("/work/w4d/sym", &mode, 0) != 0 ||
        (mode & 0170000U) != S_IFLNK) ex(65);
    /* linkat in 0555 parent (real hardlink succeeds after widen) */
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w4d/src",
            AT_FDCWD, (long)"/work/w4d/hard", 0, 0) != 0) ex(66);
    check_dir_0555("/work/w4d");
    /* mknodat regular file in 0555 parent */
    if (sc6(SYS_mknodat, AT_FDCWD, (long)"/work/w4d/node",
            S_IFREG | 0644, 0, 0, 0) != 0) ex(67);
    check_dir_0555("/work/w4d");
    /* AF_UNIX bind in 0555 parent */
    if (bind_unix("/work/w4d/sock") != 0) ex(68);
    check_dir_0555("/work/w4d");
    /* linkat error after widen (dir source -> EPERM) restores mode */
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w4d_dir",
            AT_FDCWD, (long)"/work/w4d/dirl", 0, 0) != -1) ex(69);
    check_dir_0555("/work/w4d");
    /* mknodat error after widen (char device -> EPERM w/o CAP_MKNOD) */
    if (sc6(SYS_mknodat, AT_FDCWD, (long)"/work/w4d/chr",
            S_IFCHR | 0600, 0x103, 0, 0) != -1) ex(70);
    check_dir_0555("/work/w4d");
    ex(0);
}

/* ------------------------------------------------------------------ W4.2 */
static void run_l2s_fstat(void) {
    mkdir_ok("/work");
    mkdir_ok("/work/w4f");
    if (make_file("/work/w4f/a", "FSTAT\n", 6) != 0) ex(40);
    if (make_file("/work/w4f/plain", "PLAIN\n", 6) != 0) ex(41);
    install_linkat_eperm();
    if (sc6(SYS_linkat, AT_FDCWD, (long)"/work/w4f/a",
            AT_FDCWD, (long)"/work/w4f/b", 0, 0) != 0) ex(42);
    u32 smode = 0, snlink = 0;
    if (stat_at("/work/w4f/a", &smode, &snlink) != 0 ||
        (smode & 0170000U) != 0100000U || snlink < 2) ex(43);
    long fd = open_rd("/work/w4f/a");
    if (fd < 0) ex(44);
    for (long i = 0; i < 256; i++) g_st[i] = 0;
    if (sc6(SYS_fstat, fd, (long)g_st, 0, 0, 0, 0) != 0) ex(45);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if ((u32at(g_st, 16) & 0170000U) != 0100000U ||
        u32at(g_st, 20) < 2) ex(46);
    long pfd = open_rd("/work/w4f/plain");
    if (pfd < 0) ex(47);
    for (long i = 0; i < 256; i++) g_st[i] = 0;
    if (sc6(SYS_fstat, pfd, (long)g_st, 0, 0, 0, 0) != 0) ex(48);
    sc6(SYS_close, pfd, 0, 0, 0, 0, 0);
    if ((u32at(g_st, 16) & 0170000U) != 0100000U ||
        u32at(g_st, 20) != 1) ex(49);
    ex(0);
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");
void probe_main(long *sp);
void probe_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = argc > 1 ? argv[1] : "";
    g_self_path = argc > 0 ? argv[0] : "/w4_trap_probe";
    if (eqs(mode, "l2s-empty")) run_l2s_empty();
    else if (eqs(mode, "l2s-fstat")) run_l2s_fstat();
    else if (eqs(mode, "dac-create")) run_dac_create();
    else if (eqs(mode, "envp-bound")) run_envp_bound();
    else if (eqs(mode, "env-ok")) ex(0);
    else if (eqs(mode, "root-clean")) run_root_clean();
    else ex(2);
    ex(0);
}
