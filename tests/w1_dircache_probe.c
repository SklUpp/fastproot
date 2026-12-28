/* Wave 1 P0 probe: cross-process dircache / fdcache_pin isolation.
 *
 * Parent populates the clean-path fast caches for guest /work/dir (and
 * evicts its pin slot with a colliding guest directory, /work/c60, so the
 * next pin lookup is a cache miss).  A fork child then removes /work/dir
 * from the guest rootfs and replaces it with a symlink to a host canary
 * directory outside the rootfs.  The parent's next open of
 * /work/dir/passwd must resolve through the guest view: guest /etc/passwd
 * content or ENOENT, never the host canary file.
 *
 * Build (same flags as tests/negative_runtime.sh build_probe) and run:
 *   fastproot --clean-env -0 -k 6.6.0-fastproot -r <root> \
 *     /w1_dircache_probe <host-canary-dir>
 * Fixtures: <root>/etc/passwd (GUESTCANARY),
 *           <root>/work/dir/passwd (ORIG),
 *           <root>/work/c60/passwd (ORIG2),
 *           <canary-dir>/passwd (HOSTCANARY).
 */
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

/* FNV-1a of "/work/dir" has low 6 bits 27; "/work/c60" hashes to the same
 * fdcache slot (FP_FD_CACHE_SZ = 64), forcing fdcache_pin to reopen the
 * cached /work/dir host path instead of returning the old pin. */
static const char *coll_path = "/work/c60/passwd";
static const char *target_path = "/work/dir/passwd";
static const char *canary_dir = 0;

void probe_main(long *stack) {
    long argc = stack[0];
    char **argv = (char **)(stack + 1);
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

    /* fork-like child: clone(SIGCHLD) */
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
