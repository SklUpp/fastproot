/* Cross-process dircache / fdcache_pin isolation probe (freestanding aarch64).
 * Modes: evict <host-canary-dir> (default; parent caches /work/dir, child swaps
 * it for a host-canary symlink, parent must see guest /etc/passwd or ENOENT);
 * warm | race (child swaps dir, parent must observe NEW via shared epoch bump);
 * sib (fork+exec descendants rename dir/a->dir/b and bind/unlink dir/sock;
 * rename stale-pin check is the shared-epoch discriminator; bind/unlink are
 * visibility-only regression checks; warmer must observe fresh state);
 * sib-rename | sib-bind | sib-unlink (exec descendant mutations).
 * Fixtures evict: <root>/etc/passwd=GUESTCANARY, <root>/work/dir/passwd=ORIG,
 * <root>/work/c60/passwd=ORIG2, <canary-dir>/passwd=HOSTCANARY.
 * warm/race: <root>/work/dir/passwd=ORIG, /work exists.
 * sib: <root>/work/dir/a/x=XORIG.
 * Run: fastproot --clean-env -0 -k 6.6.0-fastproot -r <root> /w1_dircache_probe ... */
typedef unsigned long usize;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

static void putstr(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sc6(64, 1, (long)s, n, 0, 0, 0);
}

static int contains(const char *hay, const char *needle) {
    for (long i = 0; hay[i]; i++) {
        long j = 0;
        while (needle[j] && hay[i + j] == needle[j]) j++;
        if (!needle[j]) return 1;
    }
    return 0;
}

static long read_file(const char *path, char *buf, long cap) {
    long fd = sc6(56, -100, (long)path, 0, 0, 0, 0);
    if (fd < 0) return fd;
    long n = sc6(63, fd, (long)buf, cap - 1, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (n < 0) return n;
    buf[n] = '\0';
    return n;
}

/* FNV-1a("/work/dir") low 6 bits = 27; "/work/c60" hits the same fdcache slot
 * (FP_FD_CACHE_SZ=64), forcing fdcache_pin to reopen instead of returning the pin. */
static const char *coll_path = "/work/c60/passwd";
static const char *target_path = "/work/dir/passwd";
static const char *canary_dir = 0;

static int str_eq(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int write_file(const char *path, const char *data) {
    long fd = sc6(56, -100, (long)path, 1 | 0100 | 01000, 0644, 0, 0);
    if (fd < 0) return -1;
    long n = 0;
    while (data[n]) n++;
    long w = sc6(64, fd, (long)data, n, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    return w == n ? 0 : -1;
}

/* Warm-pin cross-process invalidation: parent pins /work/dir; fork child
 * swaps it; parent must see new contents through the shared epoch bump. */
static void warm_main(const char *tag) {
    char buf[128];
    long n = read_file(target_path, buf, sizeof(buf));
    if (n <= 0 || !contains(buf, "ORIG")) {
        putstr("FAIL w1-dircache: fixture /work/dir/passwd unreadable\n");
        sc6(94, 3, 0, 0, 0, 0, 0);
    }
    long dfd = sc6(56, -100, (long)"/work/dir", 040000, 0, 0, 0);
    if (dfd < 0) {
        putstr("FAIL w1-dircache: warm dir open failed\n");
        sc6(94, 20, 0, 0, 0, 0, 0);
    }
    char dbuf[256];
    if (sc6(61, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0) < 0) {
        putstr("FAIL w1-dircache: warm getdents64 failed\n");
        sc6(94, 21, 0, 0, 0, 0, 0);
    }
    sc6(57, dfd, 0, 0, 0, 0, 0);

    long pid = sc6(220, 17, 0, 0, 0, 0, 0);
    if (pid < 0) {
        putstr("FAIL w1-dircache: warm clone failed\n");
        sc6(94, 22, 0, 0, 0, 0, 0);
    }
    if (pid == 0) {
        if (sc6(38, -100, (long)"/work/dir", -100,
                (long)"/work/oldwork", 0, 0) != 0)
            sc6(94, 23, 0, 0, 0, 0, 0);
        if (sc6(34, -100, (long)"/work/dir", 0755, 0, 0, 0) != 0)
            sc6(94, 24, 0, 0, 0, 0, 0);
        if (write_file(target_path, "NEW\n") != 0)
            sc6(94, 25, 0, 0, 0, 0, 0);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    long status = 0;
    if (sc6(260, pid, (long)&status, 0, 0, 0, 0) != pid) {
        putstr("FAIL w1-dircache: warm wait4 failed\n");
        sc6(94, 26, 0, 0, 0, 0, 0);
    }
    if ((status & 0x7f) != 0 || ((status >> 8) & 0xff) != 0) {
        putstr("FAIL w1-dircache: warm child mutation failed\n");
        sc6(94, 27, 0, 0, 0, 0, 0);
    }

    n = read_file(target_path, buf, sizeof(buf));
    if (n > 0 && contains(buf, "NEW")) {
        if (str_eq(tag, "race"))
            putstr("PASS w1-dircache-race (warm pin sees new entry)\n");
        else
            putstr("PASS w1-dircache-warm (warm pin sees new entry)\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (n > 0 && contains(buf, "ORIG")) {
        putstr("FAIL w1-dircache: stale warm pin hid dir swap\n");
        sc6(94, 28, 0, 0, 0, 0, 0);
    }
    putstr("FAIL w1-dircache: warm read did not observe new entry\n");
    sc6(94, 29, 0, 0, 0, 0, 0);
}

static long slen(const char *s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}

static void bzero_(void *p, long n) {
    char *c = (char *)p;
    for (long i = 0; i < n; i++) c[i] = 0;
}

/* newfstatat mode bits (st_mode at offset 16 in fp_stat). */
static long stat_mode(const char *path, int follow) {
    unsigned char st[256];
    long r = sc6(79, -100, (long)path, (long)st, follow ? 0 : 0x100, 0, 0);
    if (r != 0) return r;
    unsigned int m = 0;
    for (int i = 0; i < 4; i++) m |= (unsigned int)st[16 + i] << (8 * i);
    return (long)m;
}

/* fork+exec a fresh guest image (reopens rt_dir epoch mapping per launch). */
static long sib_exec(const char *mode) {
    long pid = sc6(220, 17, 0, 0, 0, 0, 0);
    if (pid < 0) return -100;
    if (pid == 0) {
        char *argv[3];
        char *envp[1];
        argv[0] = (char *)"/w1_dircache_probe";
        argv[1] = (char *)mode;
        argv[2] = 0;
        envp[0] = 0;
        sc6(221, (long)"/w1_dircache_probe", (long)argv, (long)envp, 0, 0, 0);
        sc6(94, 99, 0, 0, 0, 0, 0);
    }
    long status = 0;
    if (sc6(260, pid, (long)&status, 0, 0, 0, 0) != pid) return -101;
    if ((status & 0x7f) != 0) return -102;
    long ec = (status >> 8) & 0xff;
    return ec ? -200 - ec : 0;
}

struct sun_path {
    u16 fam;
    char path[108];
};

static long sib_bind_sock(const char *path) {
    long fd = sc6(198, 1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0, 0, 0, 0);
    if (fd < 0) return fd;
    struct sun_path a;
    bzero_(&a, sizeof(a));
    a.fam = 1;
    long n = slen(path);
    if (n > 107) {
        sc6(57, fd, 0, 0, 0, 0, 0);
        return -93;
    }
    for (long i = 0; i <= n; i++) a.path[i] = path[i];
    long r = sc6(200, fd, (long)&a, 3 + n, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    return r;
}

/* Sibling exec modes: mutate /work/dir from a fresh guest image. */
static void sib_op_main(const char *mode) {
    if (str_eq(mode, "sib-rename")) {
        if (sc6(38, -100, (long)"/work/dir/a", -100, (long)"/work/dir/b",
                0, 0) != 0)
            sc6(94, 41, 0, 0, 0, 0, 0);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (str_eq(mode, "sib-bind")) {
        if (sib_bind_sock("/work/dir/sock") != 0)
            sc6(94, 42, 0, 0, 0, 0, 0);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (str_eq(mode, "sib-unlink")) {
        if (sc6(35, -100, (long)"/work/dir/sock", 0, 0, 0, 0) != 0)
            sc6(94, 43, 0, 0, 0, 0, 0);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    sc6(94, 44, 0, 0, 0, 0, 0);
}

static void sib_main(void) {
    char buf[128];
    /* Warm dircache + fdcache pin for /work/dir/a via its child entry. */
    long n = read_file("/work/dir/a/x", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, "XORIG")) {
        putstr("FAIL w1-dircache: fixture /work/dir/a/x unreadable\n");
        sc6(94, 50, 0, 0, 0, 0, 0);
    }
    long dfd = sc6(56, -100, (long)"/work/dir", 040000, 0, 0, 0);
    if (dfd < 0) {
        putstr("FAIL w1-dircache: sib dir open failed\n");
        sc6(94, 51, 0, 0, 0, 0, 0);
    }
    char dbuf[256];
    if (sc6(61, dfd, (long)dbuf, sizeof(dbuf), 0, 0, 0) < 0) {
        putstr("FAIL w1-dircache: sib getdents64 failed\n");
        sc6(94, 52, 0, 0, 0, 0, 0);
    }
    sc6(57, dfd, 0, 0, 0, 0, 0);
    if (stat_mode("/work/dir/b", 1) != -2) {
        putstr("FAIL w1-dircache: /work/dir/b unexpectedly exists\n");
        sc6(94, 53, 0, 0, 0, 0, 0);
    }
    if (stat_mode("/work/dir/sock", 0) != -2) {
        putstr("FAIL w1-dircache: /work/dir/sock unexpectedly exists\n");
        sc6(94, 54, 0, 0, 0, 0, 0);
    }

    /* Sibling exec descendant renames dir a -> b. Read stale /work/dir/a/x
     * FIRST, right after the exec returns, to stay within the 2 s dircache
     * TTL (same TTL reliance as evict mode); it is the shared-epoch check. */
    if (sib_exec("sib-rename") != 0) {
        putstr("FAIL w1-dircache: sibling exec rename failed\n");
        sc6(94, 55, 0, 0, 0, 0, 0);
    }
    n = read_file("/work/dir/a/x", buf, sizeof(buf));
    if (n > 0) {
        putstr("FAIL w1-dircache: stale warm pin resolved renamed dir a\n");
        sc6(94, 58, 0, 0, 0, 0, 0);
    }
    if (n != -2) {
        putstr("FAIL w1-dircache: old /work/dir/a/x gave unexpected error\n");
        sc6(94, 59, 0, 0, 0, 0, 0);
    }
    long m = stat_mode("/work/dir/b", 1);
    if (m < 0 || ((unsigned long)m & 0170000UL) != 0040000UL) {
        putstr("FAIL w1-dircache: renamed /work/dir/b not visible\n");
        sc6(94, 56, 0, 0, 0, 0, 0);
    }
    n = read_file("/work/dir/b/x", buf, sizeof(buf));
    if (n <= 0 || !contains(buf, "XORIG")) {
        putstr("FAIL w1-dircache: renamed /work/dir/b/x wrong content\n");
        sc6(94, 57, 0, 0, 0, 0, 0);
    }

    /* Visibility-only regression check (pinned parent inode stays kernel-live;
     * not a shared-epoch discriminator): sibling binds AF_UNIX socket. */
    if (sib_exec("sib-bind") != 0) {
        putstr("FAIL w1-dircache: sibling exec bind failed\n");
        sc6(94, 60, 0, 0, 0, 0, 0);
    }
    m = stat_mode("/work/dir/sock", 0);
    if (m < 0 || ((unsigned long)m & 0170000UL) != 0140000UL) {
        putstr("FAIL w1-dircache: bound /work/dir/sock not visible\n");
        sc6(94, 61, 0, 0, 0, 0, 0);
    }

    /* Visibility-only regression check (same reason as bind): sibling unlinks. */
    if (sib_exec("sib-unlink") != 0) {
        putstr("FAIL w1-dircache: sibling exec unlink failed\n");
        sc6(94, 62, 0, 0, 0, 0, 0);
    }
    if (stat_mode("/work/dir/sock", 0) != -2) {
        putstr("FAIL w1-dircache: unlinked /work/dir/sock still visible\n");
        sc6(94, 63, 0, 0, 0, 0, 0);
    }
    putstr("PASS w1-dircache-sib (sibling bind/rename/unlink visible)\n");
    sc6(94, 0, 0, 0, 0, 0, 0);
}
void probe_main(long *stack) {
    long argc = stack[0];
    char **argv = (char **)(stack + 1);
    if (argc >= 2 && str_eq(argv[1], "warm")) {
        warm_main("warm");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (argc >= 2 && str_eq(argv[1], "race")) {
        warm_main("race");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (argc >= 2 && str_eq(argv[1], "sib")) {
        sib_main();
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (argc >= 2 && str_eq(argv[1], "sib-rename")) {
        sib_op_main("sib-rename");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (argc >= 2 && str_eq(argv[1], "sib-bind")) {
        sib_op_main("sib-bind");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (argc >= 2 && str_eq(argv[1], "sib-unlink")) {
        sib_op_main("sib-unlink");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (argc < 2) {
        putstr("FAIL w1-dircache: missing canary dir argument\n");
        sc6(94, 2, 0, 0, 0, 0, 0);
    }
    canary_dir = argv[1];

    char buf[128];
    long n = read_file(target_path, buf, sizeof(buf));
    if (n <= 0 || !contains(buf, "ORIG")) {
        putstr("FAIL w1-dircache: fixture /work/dir/passwd unreadable\n");
        sc6(94, 3, 0, 0, 0, 0, 0);
    }
    n = read_file(coll_path, buf, sizeof(buf));
    if (n <= 0 || !contains(buf, "ORIG2")) {
        putstr("FAIL w1-dircache: fixture /work/c60/passwd unreadable\n");
        sc6(94, 4, 0, 0, 0, 0, 0);
    }

    long pid = sc6(220, 17, 0, 0, 0, 0, 0);
    if (pid < 0) {
        putstr("FAIL w1-dircache: clone failed\n");
        sc6(94, 5, 0, 0, 0, 0, 0);
    }
    if (pid == 0) {
        if (sc6(35, -100, (long)"/work/dir/passwd", 0, 0, 0, 0) != 0)
            sc6(94, 11, 0, 0, 0, 0, 0);
        if (sc6(35, -100, (long)"/work/dir", 0x200, 0, 0, 0) != 0)
            sc6(94, 12, 0, 0, 0, 0, 0);
        if (sc6(36, (long)canary_dir, -100, (long)"/work/dir", 0, 0, 0) != 0)
            sc6(94, 13, 0, 0, 0, 0, 0);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    long status = 0;
    if (sc6(260, pid, (long)&status, 0, 0, 0, 0) != pid) {
        putstr("FAIL w1-dircache: wait4 failed\n");
        sc6(94, 6, 0, 0, 0, 0, 0);
    }
    if ((status & 0x7f) != 0 || ((status >> 8) & 0xff) != 0) {
        putstr("FAIL w1-dircache: child mutation failed\n");
        sc6(94, 7, 0, 0, 0, 0, 0);
    }

    /* Parent resolves immediately (dircache TTL is 2 s). */
    n = read_file(target_path, buf, sizeof(buf));
    if (n == -2) {
        putstr("PASS w1-dircache (ENOENT after cross-process swap)\n");
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    if (n > 0) {
        if (contains(buf, "HOSTCANARY")) {
            putstr("FAIL w1-dircache: host canary leaked through stale cache\n");
            sc6(94, 10, 0, 0, 0, 0, 0);
        }
        if (contains(buf, "GUESTCANARY")) {
            putstr("PASS w1-dircache (guest /etc/passwd content)\n");
            sc6(94, 0, 0, 0, 0, 0, 0);
        }
    }
    putstr("FAIL w1-dircache: unexpected open result\n");
    sc6(94, 8, 0, 0, 0, 0, 0);
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");
