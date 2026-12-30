/* Phase 8.2 differential oracle probe (freestanding, raw svc, aarch64).
 *
 * Emits deterministic key=value lines with semantic normalization:
 *   - no fds, pointers, inodes, mtimes, or paths are printed
 *   - errno results print as "errno:<n>" (positive errno values)
 *   - stat prints only file type, permission bits, and size
 *   - getdents entries are sorted by name and carry only d_type
 *   - auxv prints a fixed whitelist of stable numeric entries
 *
 * argv[1] is the fixture base dir ("/work" guest, "<root>/work" native).
 * argv[2] == "--native-sigsys" installs a SIGSYS handler (returns -ENOSYS)
 * so the native probe survives Android's seccomp RET_TRAP for openat2;
 * fastproot runs never pass the flag (its SIGSYS machinery must stay clear).
 */
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

static long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r8 __asm__("x8") = nr;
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

#define NR_openat        56
#define NR_close         57
#define NR_getdents64    61
#define NR_read          63
#define NR_write         64
#define NR_readlinkat    78
#define NR_newfstatat    79
#define NR_fstat         80
#define NR_exit_group    94
#define NR_rt_sigaction  134
#define NR_rt_sigprocmask 135
#define NR_getuid        174
#define NR_geteuid       175
#define NR_getgid        176
#define NR_getegid       177
#define NR_renameat2     276
#define NR_openat2       437

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_REMOVEDIR 0x200

#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_EXCL 0200
/* ARM64 kernel ABI (aarch64 asm/fcntl.h overrides asm-generic):
 * O_DIRECTORY=040000, O_NOFOLLOW=0100000 (asm-generic's 00200000/00400000
 * are not the aarch64 kernel values and are ignored). */
#define O_DIRECTORY 040000
#define O_NOFOLLOW 0100000
#define O_PATH 010000000

#define S_IFMT 0170000
#define S_IFIFO 0010000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFLNK 0120000

#define SIGSYS 31
#define SIGUSR1 10
#define SA_SIGINFO 4
#define SA_RESTART 0x10000000
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2

#define RENAME_NOREPLACE 1
#define RENAME_EXCHANGE 2
#define RESOLVE_NO_SYMLINKS 0x04
#define RESOLVE_BENEATH 0x08

struct ksa {
    void *handler;
    u64 flags;
    void *restorer;
    u64 mask;
};

struct open_how_k {
    u64 flags;
    u64 mode;
    u64 resolve;
};

static void wstr(const char *s) {
    long n = 0;
    while (s[n]) n++;
    if (n > 0) sc6(NR_write, 1, (long)s, n, 0, 0, 0);
}
static void wln(void) { sc6(NR_write, 1, (long)"\n", 1, 0, 0, 0); }
static void wnum(long v) {
    char buf[24];
    int n = 0;
    unsigned long u;
    if (v < 0) { wstr("-"); u = (unsigned long)(-(v + 1)) + 1UL; }
    else u = (unsigned long)v;
    if (u == 0) { wstr("0"); return; }
    while (u) { buf[n++] = (char)('0' + (u % 10)); u /= 10; }
    char rev[24];
    for (int i = 0; i < n; i++) rev[i] = buf[n - 1 - i];
    sc6(NR_write, 1, (long)rev, n, 0, 0, 0);
}
static void wkv(const char *k, long v) { wstr(k); wstr("="); wnum(v); wln(); }
static void wkv64(const char *k, u64 v) {
    wstr(k); wstr("="); wnum((long)v); wln();
}
/* wres: generic syscall outcome. Negative raw svc returns are -errno. */
static void wres(const char *k, long r) {
    wstr(k); wstr("=");
    if (r < 0) { wstr("errno:"); wnum(-r); }
    else wstr("ok");
    wln();
}
static void wval(const char *k, const char *v) { wstr(k); wstr("="); wstr(v); wln(); }
static void zero(void *p, unsigned long n) {
    u8 *b = (u8 *)p;
    for (unsigned long i = 0; i < n; i++) b[i] = 0;
}
static int streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void mkpath(char *out, const char *base, const char *rel) {
    long i = 0;
    while (base[i] && i < 240) { out[i] = base[i]; i++; }
    if (i > 0 && out[i - 1] != '/' && i < 240) out[i++] = '/';
    long j = 0;
    while (rel[j] && i < 250) out[i++] = rel[j++];
    out[i] = 0;
}

/* ---- native-only SIGSYS handler (openat2 on host seccomp RET_TRAP) ---- */
static long sigsys_handler(u64 sig, u64 info, u64 uc) {
    (void)sig; (void)info; (void)uc;
    /* Kernel sigcontext regs[0] sits at ucontext+176+8; pc already points
     * past the trapped svc instruction, so only x0 needs -ENOSYS. */
    *(u64 *)(uc + 176 + 8) = (u64)-38;
    return 0;
}

/* ---- stat (asm-generic aarch64: mode@16, size@48) ---- */
static void put_stat(const char *k, char *st) {
    u32 mode = *(u32 *)(st + 16);
    i64 size = *(i64 *)(st + 48);
    char kb[96];
    /* k + ".type" */
    long i = 0;
    while (k[i] && i < 60) { kb[i] = k[i]; i++; }
    const char *sfx = ".type";
    for (int j = 0; sfx[j]; j++) kb[i++] = sfx[j];
    kb[i] = 0;
    wkv(kb, (long)(mode & S_IFMT));
    i = 0;
    while (k[i] && i < 60) { kb[i] = k[i]; i++; }
    sfx = ".perm";
    for (int j = 0; sfx[j]; j++) kb[i++] = sfx[j];
    kb[i] = 0;
    wkv(kb, (long)(mode & 07777U));
    i = 0;
    while (k[i] && i < 60) { kb[i] = k[i]; i++; }
    sfx = ".size";
    for (int j = 0; sfx[j]; j++) kb[i++] = sfx[j];
    kb[i] = 0;
    wkv(kb, (long)size);
}

static void do_stat(const char *base, const char *rel, const char *key, int flags) {
    char path[300];
    __attribute__((aligned(16))) char st[160];
    mkpath(path, base, rel);
    zero(st, sizeof(st));
    long r = sc6(NR_newfstatat, AT_FDCWD, (long)path, (long)st, flags, 0, 0);
    if (r < 0) wres(key, r);
    else put_stat(key, st);
}

/* ---- getdents64: sorted names + d_type ---- */
static char dn_names[64][80];
static u8 dn_types[64];
static int dn_count;
static void dump_dents(const char *base, const char *rel, const char *key) {
    char path[300];
    char buf[2048];
    char kb[96];
    mkpath(path, base, rel);
    long fd = sc6(NR_openat, AT_FDCWD, (long)path,
                  O_RDONLY | O_DIRECTORY | 02000000, 0, 0, 0);
    if (fd < 0) { wres(key, fd); return; }
    int n = 0;
    for (;;) {
        long r = sc6(NR_getdents64, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (r < 0) { wres(key, r); sc6(NR_close, fd, 0, 0, 0, 0, 0); return; }
        if (r == 0) break;
        long off = 0;
        while (off < r) {
            u16 reclen = *(u16 *)(buf + off + 16);
            u8 dtype = *(u8 *)(buf + off + 18);
            const char *name = buf + off + 19;
            if (reclen < 20 || off + reclen > r) break;
            if (!(name[0] == '.' && (name[1] == 0 ||
                  (name[1] == '.' && name[2] == 0)))) {
                if (n < 64) {
                    int j = 0;
                    while (name[j] && j < 78) {
                        dn_names[n][j] = name[j];
                        j++;
                    }
                    dn_names[n][j] = 0;
                    dn_types[n] = dtype;
                    n++;
                }
            }
            off += reclen;
        }
    }
    sc6(NR_close, fd, 0, 0, 0, 0, 0);
    /* insertion sort by name */
    for (int i = 1; i < n; i++) {
        int j = i - 1;
        u8 t = dn_types[i];
        char tmp[80];
        int k = 0;
        while (dn_names[i][k]) { tmp[k] = dn_names[i][k]; k++; }
        tmp[k] = 0;
        while (j >= 0) {
            int c = 0;
            while (tmp[c] && tmp[c] == dn_names[j][c]) c++;
            if ((unsigned char)tmp[c] < (unsigned char)dn_names[j][c]) {
                int m = 0;
                while (dn_names[j][m]) { dn_names[j + 1][m] = dn_names[j][m]; m++; }
                dn_names[j + 1][m] = 0;
                dn_types[j + 1] = dn_types[j];
                j--;
            } else break;
        }
        int m = 0;
        while (tmp[m]) { dn_names[j + 1][m] = tmp[m]; m++; }
        dn_names[j + 1][m] = 0;
        dn_types[j + 1] = t;
    }
    dn_count = n;
    {
        long i = 0;
        while (key[i] && i < 80) { kb[i] = key[i]; i++; }
        const char *sfx = ".count";
        for (int q = 0; sfx[q]; q++) kb[i++] = sfx[q];
        kb[i] = 0;
        wkv(kb, n);
    }
    for (int i = 0; i < n; i++) {
        long p = 0;
        while (key[p] && p < 70) { kb[p] = key[p]; p++; }
        const char *sfx = ".entry";
        for (int q = 0; sfx[q]; q++) kb[p++] = sfx[q];
        kb[p++] = '=';
        const char *nm = dn_names[i];
        int q = 0;
        while (nm[q] && p < 90) { kb[p++] = nm[q++]; }
        kb[p++] = ':';
        int t = dn_types[i];
        char db[4];
        int dn = 0;
        if (t == 0) db[dn++] = '0';
        else { while (t) { db[dn++] = (char)('0' + (t % 10)); t /= 10; } }
        for (int x = dn - 1; x >= 0; x--) kb[p++] = db[x];
        kb[p] = 0;
        wstr(kb); wln();
    }
}

static void do_readlink(const char *base, const char *rel, const char *key) {
    char path[300];
    char buf[256];
    mkpath(path, base, rel);
    zero(buf, sizeof(buf));
    long r = sc6(NR_readlinkat, AT_FDCWD, (long)path, (long)buf, 255, 0, 0);
    if (r < 0) { wres(key, r); return; }
    buf[r] = 0;
    wval(key, buf);
}

/* open file and verify content (for renameat2 exchange test) */
static void read_small(const char *base, const char *rel, const char *key) {
    char path[300];
    char buf[16];
    mkpath(path, base, rel);
    long fd = sc6(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
    if (fd < 0) { wres(key, fd); return; }
    zero(buf, sizeof(buf));
    long r = sc6(NR_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
    sc6(NR_close, fd, 0, 0, 0, 0, 0);
    if (r < 0) { wres(key, r); return; }
    buf[r] = 0;
    wval(key, buf);
}

static void create_file(const char *base, const char *rel, char byte) {
    char path[300];
    mkpath(path, base, rel);
    long fd = sc6(NR_openat, AT_FDCWD, (long)path,
                  O_WRONLY | O_CREAT | O_EXCL, 0600, 0, 0);
    if (fd >= 0) {
        if (byte) sc6(NR_write, fd, (long)&byte, 1, 0, 0, 0);
        sc6(NR_close, fd, 0, 0, 0, 0, 0);
    }
}

static long do_openat2(const char *base, const char *rel, long dfd,
                       u64 flags, u64 mode, u64 resolve, long size,
                       int tail_byte, int tail_off) {
    char path[300];
    __attribute__((aligned(16))) char howbuf[64];
    zero(howbuf, sizeof(howbuf));
    struct open_how_k *h = (struct open_how_k *)howbuf;
    h->flags = flags;
    h->mode = mode;
    h->resolve = resolve;
    if (tail_off >= 0 && tail_off < (int)sizeof(howbuf))
        howbuf[tail_off] = (char)tail_byte;
    if (dfd == AT_FDCWD) mkpath(path, base, rel);
    else {
        long i = 0;
        while (rel[i] && i < 250) { path[i] = rel[i]; i++; }
        path[i] = 0;
    }
    return sc6(NR_openat2, dfd, (long)path, (long)howbuf, size, 0, 0);
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n\tb _start_c\n");
}
void _start_c(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    while (*envp) envp++;
    u64 *auxv = (u64 *)(envp + 1);
    char *base = (char *)"/work";
    int native_sigsys = 0;
    if (argc > 1 && argv[1]) base = argv[1];
    if (argc > 2 && argv[2] && streq(argv[2], "--native-sigsys")) native_sigsys = 1;

    /* --- ids --- */
    wkv("id.uid", sc6(NR_getuid, 0, 0, 0, 0, 0, 0));
    wkv("id.euid", sc6(NR_geteuid, 0, 0, 0, 0, 0, 0));
    wkv("id.gid", sc6(NR_getgid, 0, 0, 0, 0, 0, 0));
    wkv("id.egid", sc6(NR_getegid, 0, 0, 0, 0, 0, 0));

    /* --- auxv whitelist --- */
    {
        long pagesz = -1, hwcap = -1, clktck = -1, secure = -1, flags = -1;
        long auid = -1, aeuid = -1, agid = -1, aegid = -1;
        for (u64 *a = auxv; a[0] != 0; a += 2) {
            u64 t = a[0], v = a[1];
            if (t == 6) pagesz = (long)v;
            else if (t == 8) flags = (long)v;
            else if (t == 11) auid = (long)v;
            else if (t == 12) aeuid = (long)v;
            else if (t == 13) agid = (long)v;
            else if (t == 14) aegid = (long)v;
            else if (t == 16) hwcap = (long)v;
            else if (t == 17) clktck = (long)v;
            else if (t == 23) secure = (long)v;
        }
        wkv("auxv.pagesz", pagesz);
        wkv("auxv.hwcap", hwcap);
        wkv("auxv.clktck", clktck);
        wkv("auxv.secure", secure);
        wkv("auxv.flags", flags);
        wkv("auxv.uid", auid);
        wkv("auxv.euid", aeuid);
        wkv("auxv.gid", agid);
        wkv("auxv.egid", aegid);
    }

    /* --- sigaction (SIGUSR1 only; never SIGSYS) --- */
    {
        struct ksa old, sa, q;
        zero(&old, sizeof(old));
        long r = sc6(NR_rt_sigaction, SIGUSR1, 0, (long)&old, 8, 0, 0);
        wres("sigact.initial", r);
        long kind = 0;
        if (r == 0) {
            if (old.handler == (void *)0) kind = 0;
            else if (old.handler == (void *)1) kind = 1;
            else kind = 2;
        }
        wkv("sigact.initial.kind", kind);

        zero(&sa, sizeof(sa));
        sa.handler = (void *)0x1234;
        sa.flags = SA_RESTART;
        sa.mask = 1UL << (SIGUSR1 - 1);
        r = sc6(NR_rt_sigaction, SIGUSR1, (long)&sa, 0, 8, 0, 0);
        wres("sigact.install", r);

        zero(&q, sizeof(q));
        r = sc6(NR_rt_sigaction, SIGUSR1, 0, (long)&q, 8, 0, 0);
        wres("sigact.query", r);
        wkv("sigact.query.handler_match",
            (r == 0 && q.handler == (void *)0x1234) ? 1 : 0);
        wkv("sigact.query.flags", r == 0 ? (long)q.flags : -1);
        wkv("sigact.query.mask_usr1",
            r == 0 ? (long)((q.mask >> (SIGUSR1 - 1)) & 1ULL) : -1);

        r = sc6(NR_rt_sigaction, SIGUSR1, (long)&old, 0, 8, 0, 0);
        wres("sigact.restore", r);
        zero(&q, sizeof(q));
        r = sc6(NR_rt_sigaction, SIGUSR1, 0, (long)&q, 8, 0, 0);
        long after = 0;
        if (r == 0) {
            if (q.handler == (void *)0) after = 0;
            else if (q.handler == (void *)1) after = 1;
            else after = 2;
        }
        wkv("sigact.restored.kind", after);

        r = sc6(NR_rt_sigaction, SIGUSR1, 0, 0, 4, 0, 0);
        wres("sigact.badsize", r);
    }

    /* --- sigprocmask (only report the SIGUSR1 bit) --- */
    {
        u64 set = 1UL << (SIGUSR1 - 1);
        u64 oldm = 0, cur = 0;
        long r = sc6(NR_rt_sigprocmask, SIG_BLOCK, 0, (long)&oldm, 8, 0, 0);
        wres("sigmask.initial.query", r);
        wkv("sigmask.initial.usr1",
            r == 0 ? (long)((oldm >> (SIGUSR1 - 1)) & 1ULL) : -1);

        r = sc6(NR_rt_sigprocmask, SIG_BLOCK, (long)&set, (long)&oldm, 8, 0, 0);
        wres("sigmask.block", r);
        zero(&cur, sizeof(cur));
        r = sc6(NR_rt_sigprocmask, SIG_BLOCK, 0, (long)&cur, 8, 0, 0);
        wres("sigmask.block.query", r);
        wkv("sigmask.block.usr1",
            r == 0 ? (long)((cur >> (SIGUSR1 - 1)) & 1ULL) : -1);

        r = sc6(NR_rt_sigprocmask, SIG_SETMASK, (long)&oldm, 0, 8, 0, 0);
        wres("sigmask.restore", r);
        zero(&cur, sizeof(cur));
        r = sc6(NR_rt_sigprocmask, SIG_BLOCK, 0, (long)&cur, 8, 0, 0);
        wres("sigmask.restore.query", r);
        wkv("sigmask.restored.usr1",
            r == 0 ? (long)((cur >> (SIGUSR1 - 1)) & 1ULL) : -1);

        r = sc6(NR_rt_sigprocmask, 9, (long)&set, 0, 8, 0, 0);
        wres("sigmask.badhow", r);
        r = sc6(NR_rt_sigprocmask, SIG_BLOCK, (long)&set, 0, 4, 0, 0);
        wres("sigmask.badsize", r);
    }

    /* --- stat / lstat --- */
    do_stat(base, "reg", "stat.reg", 0);
    do_stat(base, "dir", "stat.dir", 0);
    do_stat(base, "sub", "stat.sub", 0);
    do_stat(base, "fifo", "stat.fifo", 0);
    do_stat(base, "noperm", "stat.noperm", 0);
    do_stat(base, "sym", "stat.sym", 0);
    do_stat(base, "sym", "lstat.sym", AT_SYMLINK_NOFOLLOW);
    do_stat(base, "dangling", "lstat.dangling", AT_SYMLINK_NOFOLLOW);
    do_stat(base, "dangling", "stat.dangling", 0);
    do_stat(base, "loop", "lstat.loop", AT_SYMLINK_NOFOLLOW);
    do_stat(base, "loop", "stat.loop", 0);
    do_stat(base, "missing", "stat.missing", 0);

    /* --- getdents64 sorted --- */
    dump_dents(base, "", "getdents.work");
    dump_dents(base, "sub", "getdents.sub");

    /* --- open/read errno matrix + fstat --- */
    {
        char path[300];
        char buf[32];
        mkpath(path, base, "reg");
        long fd = sc6(NR_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
        wres("open.reg", fd);
        if (fd >= 0) {
            zero(buf, sizeof(buf));
            long n = sc6(NR_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
            if (n < 0) wres("read.reg", n);
            else { buf[n] = 0; wval("read.reg.content", buf); }
            __attribute__((aligned(16))) char st[160];
            zero(st, sizeof(st));
            long fr = sc6(NR_fstat, fd, (long)st, 0, 0, 0, 0);
            if (fr < 0) wres("fstat.reg", fr);
            else put_stat("fstat.reg", st);
            sc6(NR_close, fd, 0, 0, 0, 0, 0);
        }
        wres("open.missing",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "missing"), path),
                 O_RDONLY, 0, 0, 0));
        wres("open.notdir",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "reg/x"), path),
                 O_RDONLY, 0, 0, 0));
        wres("open.dangling",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "dangling"), path),
                 O_RDONLY, 0, 0, 0));
        wres("open.loop",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "loop"), path),
                 O_RDONLY, 0, 0, 0));
        wres("open.sym.nofollow",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "sym"), path),
                 O_RDONLY | O_NOFOLLOW, 0, 0, 0));
        wres("open.dir.wronly",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "dir"), path),
                 O_WRONLY, 0, 0, 0));
        {
            long dfd = sc6(NR_openat, AT_FDCWD,
                           (long)(mkpath(path, base, "dir"), path),
                           O_RDONLY | O_DIRECTORY, 0, 0, 0);
            wres("open.dir.rdonly", dfd);
            if (dfd >= 0) sc6(NR_close, dfd, 0, 0, 0, 0, 0);
        }
        wres("open.noperm",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "noperm"), path),
                 O_RDONLY, 0, 0, 0));
        wres("open.creat.excl.existing",
             sc6(NR_openat, AT_FDCWD, (long)(mkpath(path, base, "reg"), path),
                 O_RDONLY | O_CREAT | O_EXCL, 0644, 0, 0));
        {
            long pfd = sc6(NR_openat, AT_FDCWD,
                           (long)(mkpath(path, base, "sym"), path),
                           O_PATH | O_NOFOLLOW, 0, 0, 0);
            wres("open.path.nofollow_sym", pfd);
            if (pfd >= 0) sc6(NR_close, pfd, 0, 0, 0, 0, 0);
        }

        /* mkdirat / unlinkat / rmdir errno matrix (no fixture mutation) */
        wres("mkdir.existing",
             sc6(34, AT_FDCWD, (long)(mkpath(path, base, "dir"), path),
                 0755, 0, 0, 0));
        wres("mkdir.notdir",
             sc6(34, AT_FDCWD, (long)(mkpath(path, base, "reg/x"), path),
                 0755, 0, 0, 0));
        wres("unlink.missing",
             sc6(35, AT_FDCWD, (long)(mkpath(path, base, "missing"), path),
                 0, 0, 0, 0));
        wres("unlink.dir",
             sc6(35, AT_FDCWD, (long)(mkpath(path, base, "dir"), path),
                 0, 0, 0, 0));
        wres("rmdir.nonempty",
             sc6(35, AT_FDCWD, (long)(mkpath(path, base, "sub"), path),
                 AT_REMOVEDIR, 0, 0, 0));
        wres("rmdir.file",
             sc6(35, AT_FDCWD, (long)(mkpath(path, base, "reg"), path),
                 AT_REMOVEDIR, 0, 0, 0));
        do_readlink(base, "reg", "readlink.reg");
        do_readlink(base, "missing", "readlink.missing");
        do_readlink(base, "sym", "readlink.sym");
        do_readlink(base, "dangling", "readlink.dangling");
        do_readlink(base, "loop", "readlink.loop");
    }

    /* --- openat2 --- */
    if (native_sigsys) {
        struct ksa sa, old;
        zero(&sa, sizeof(sa));
        zero(&old, sizeof(old));
        sa.handler = (void *)sigsys_handler;
        sa.flags = SA_SIGINFO;
        (void)sc6(NR_rt_sigaction, SIGSYS, (long)&sa, (long)&old, 8, 0, 0);
    }
    {
        long basic = do_openat2(base, "reg", AT_FDCWD, O_RDONLY, 0, 0,
                                24, 0, -1);
        wres("openat2.basic", basic);
        if (basic >= 0) sc6(NR_close, basic, 0, 0, 0, 0, 0);
        /* Unsupported only for -ENOSYS; other basic errors still leave the
         * validation cases comparable. */
        wkv("openat2.supported", basic == -38 ? 0 : 1);
        wres("openat2.nofollow_sym",
             do_openat2(base, "sym", AT_FDCWD, O_RDONLY | O_NOFOLLOW,
                        0, 0, 24, 0, -1));
        wres("openat2.no_symlinks",
             do_openat2(base, "sym", AT_FDCWD, O_RDONLY,
                        0, RESOLVE_NO_SYMLINKS, 24, 0, -1));
        wres("openat2.zero_tail",
             do_openat2(base, "reg", AT_FDCWD, O_RDONLY, 0, 0,
                        32, 0, -1));
        wres("openat2.nonzero_tail",
             do_openat2(base, "reg", AT_FDCWD, O_RDONLY, 0, 0,
                        32, 1, 24));
        wres("openat2.oversize",
             do_openat2(base, "reg", AT_FDCWD, O_RDONLY, 0, 0,
                        8192, 0, -1));
        wres("openat2.small",
             do_openat2(base, "reg", AT_FDCWD, O_RDONLY, 0, 0,
                        8, 0, -1));
        wres("openat2.mode_without_creat",
             do_openat2(base, "reg", AT_FDCWD, O_RDONLY, 0600, 0,
                        24, 0, -1));
        wres("openat2.bad_flags",
             do_openat2(base, "reg", AT_FDCWD, (1ULL << 32), 0, 0,
                        24, 0, -1));
        wres("openat2.bad_resolve",
             do_openat2(base, "reg", AT_FDCWD, O_RDONLY, 0, (1ULL << 32),
                        24, 0, -1));
        char dpath[300];
        long dfd = sc6(NR_openat, AT_FDCWD,
                       (long)(mkpath(dpath, base, ""), dpath),
                       O_RDONLY | O_DIRECTORY, 0, 0, 0);
        if (dfd < 0) wres("openat2.dirfd.open", dfd);
        else {
            long r = do_openat2(base, "reg", dfd, O_RDONLY, 0, 0,
                                24, 0, -1);
            wres("openat2.dirfd.reg", r);
            if (r >= 0) sc6(NR_close, r, 0, 0, 0, 0, 0);
            long b = do_openat2(base, "..", dfd, O_RDONLY, 0,
                                RESOLVE_BENEATH, 24, 0, -1);
            wres("openat2.beneath_escape", b);
            if (b >= 0) sc6(NR_close, b, 0, 0, 0, 0, 0);
            sc6(NR_close, dfd, 0, 0, 0, 0, 0);
        }
    }

    /* --- renameat2 (mutating scratch; runs last) --- */
    create_file(base, "scr_a", 0);
    create_file(base, "scr_b", 0);
    create_file(base, "scr_c", 'C');
    create_file(base, "scr_d", 'D');
    {
        char pa[300], pb[300], pc[300], pd[300];
        long r;
        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pa, base, "scr_a"), pa),
                AT_FDCWD, (long)(mkpath(pb, base, "scr_plain"), pb), 0, 0);
        wres("renameat2.plain", r);
        do_stat(base, "scr_a", "renameat2.plain.old", AT_SYMLINK_NOFOLLOW);
        do_stat(base, "scr_plain", "renameat2.plain.new", AT_SYMLINK_NOFOLLOW);

        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pa, base, "scr_b"), pa),
                AT_FDCWD, (long)(mkpath(pb, base, "reg"), pb),
                RENAME_NOREPLACE, 0);
        wres("renameat2.noreplace_existing", r);
        do_stat(base, "scr_b", "renameat2.noreplace_existing.src", AT_SYMLINK_NOFOLLOW);
        do_stat(base, "reg", "renameat2.noreplace_existing.dst", AT_SYMLINK_NOFOLLOW);

        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pa, base, "scr_b"), pa),
                AT_FDCWD, (long)(mkpath(pb, base, "scr_nr"), pb),
                RENAME_NOREPLACE, 0);
        wres("renameat2.noreplace_missing", r);
        do_stat(base, "scr_nr", "renameat2.noreplace_missing.new", AT_SYMLINK_NOFOLLOW);

        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pc, base, "scr_c"), pc),
                AT_FDCWD, (long)(mkpath(pd, base, "scr_d"), pd),
                RENAME_EXCHANGE, 0);
        wres("renameat2.exchange", r);
        read_small(base, "scr_c", "renameat2.exchange.c");
        read_small(base, "scr_d", "renameat2.exchange.d");

        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pc, base, "scr_c"), pc),
                AT_FDCWD, (long)(mkpath(pc, base, "scr_c"), pc), 0, 0);
        wres("renameat2.same", r);

        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pc, base, "scr_c"), pc),
                AT_FDCWD, (long)(mkpath(pb, base, "reg"), pb), 8, 0);
        wres("renameat2.invalid_flags", r);

        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pc, base, "scr_c"), pc),
                AT_FDCWD, (long)(mkpath(pd, base, "scr_d"), pd),
                RENAME_NOREPLACE | RENAME_EXCHANGE, 0);
        wres("renameat2.exchange_noreplace", r);

        r = sc6(NR_renameat2, AT_FDCWD, (long)(mkpath(pa, base, "missing"), pa),
                AT_FDCWD, (long)(mkpath(pb, base, "scr_x"), pb), 0, 0);
        wres("renameat2.missing_src", r);
    }

    sc6(NR_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
