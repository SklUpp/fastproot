/* Tier parity probe (raw-svc, no libc): deterministic key=value lines so
 * tier_parity.sh diffs tiers byte for byte; errors are err.<name>=<errno> lines. */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long u64;

static long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(r8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
static void ex(long c) { sc6(94, c, 0, 0, 0, 0, 0); for (;;) {} }
static void wstr(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sc6(64, 1, (long)s, n, 0, 0, 0);
}
static void wln(void) { sc6(64, 1, (long)"\n", 1, 0, 0, 0); }
static void wnum(long v) {
    char buf[24];
    int n = 0;
    unsigned long u;
    if (v < 0) { wstr("-"); u = (unsigned long)(-v); } else u = (unsigned long)v;
    if (u == 0) { wstr("0"); return; }
    while (u) { buf[n++] = (char)('0' + (u % 10)); u /= 10; }
    char rev[24];
    for (int i = 0; i < n; i++) rev[i] = buf[n - 1 - i];
    sc6(64, 1, (long)rev, n, 0, 0, 0);
}
static void wkv(const char *k, long v) { wstr(k); wstr("="); wnum(v); wln(); }

/* stat offsets (aarch64): mode@16 u32, nlink@20 u32, uid@24 u32, size@48 */
static void dump_stat(const char *pfx, char *b) {
    wstr(pfx); wstr(".mode="); wnum(*(u32 *)(b + 16)); wln();
    wstr(pfx); wstr(".nlink="); wnum(*(u32 *)(b + 20)); wln();
    wstr(pfx); wstr(".size="); wnum(*(long *)(b + 48)); wln();
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n\tb _start_c\n");
}
void _start_c(long *sp) {
    (void)sp;
    char buf[144];
    char xbuf[256];

    /* openat + read */
    long fd = sc6(56, -100, (long)"/work/data.txt", 0, 0, 0, 0);
    if (fd < 0) { wkv("err.open", fd); }
    else {
        char rb[16];
        long n = sc6(63, fd, (long)rb, sizeof(rb) - 1, 0, 0, 0);
        if (n < 0) wkv("err.read", n);
        else { rb[n] = 0; wstr("read.data="); wstr(rb); wln(); }
        /* fstat on the open fd */
        { long r = sc6(80, fd, (long)buf, 0, 0, 0, 0);
          if (r == 0) dump_stat("fstat", buf); else wkv("err.fstat", r); }
        /* dup3 -> 42, fstat the dup */
        if (sc6(24, fd, 42, 0, 0, 0, 0) == 42 &&
            sc6(80, 42, (long)buf, 0, 0, 0, 0) == 0) {
            wstr("dup.mode="); wnum(*(u32 *)(buf + 16)); wln();
        }
        sc6(57, 42, 0, 0, 0, 0, 0);
        sc6(57, fd, 0, 0, 0, 0, 0);
    }

    /* newfstatat (follow) + uid */
    { long r = sc6(79, -100, (long)"/work/data.txt", (long)buf, 0, 0, 0);
      if (r == 0) {
        dump_stat("stat", buf);
        wstr("stat.uid="); wnum(*(u32 *)(buf + 24)); wln();
      } else wkv("err.stat", r); }

    /* lstat symlink + readlink */
    { long r = sc6(79, -100, (long)"/work/link", (long)buf, 0x100, 0, 0);
      if (r == 0) {
        wstr("lstat.mode="); wnum(*(u32 *)(buf + 16)); wln();
        wstr("lstat.nlink="); wnum(*(u32 *)(buf + 20)); wln();
      } else wkv("err.lstat", r); }
    {
        char tb[64];
        long n = sc6(78, -100, (long)"/work/link", (long)tb, sizeof(tb) - 1, 0, 0);
        if (n > 0) { tb[n] = 0; wstr("link.target="); wstr(tb); wln(); }
        else wkv("err.readlink", n);
    }

    /* lstat hardlink pair member (link2symlink under -L) */
    { long r = sc6(79, -100, (long)"/work/h2", (long)buf, 0x100, 0, 0);
      if (r == 0) {
        wstr("h2.mode="); wnum(*(u32 *)(buf + 16)); wln();
        wstr("h2.nlink="); wnum(*(u32 *)(buf + 20)); wln();
      } else wkv("err.h2", r); }

    /* statx on /work (aarch64 nr 291; 332 is the x86_64 number) */
    for (int i = 0; i < 256; i++) xbuf[i] = 0;
    {
        long r = sc6(291, -100, (long)"/work", 0, 0x7ff, (long)xbuf, 0);
        if (r == 0) {
            wstr("statx.mode="); wnum(*(u16 *)(xbuf + 28)); wln();
            wstr("statx.nlink="); wnum(*(u32 *)(xbuf + 16)); wln();
            wstr("statx.size="); wnum(*(long *)(xbuf + 40)); wln();
        } else { wstr("statx.err="); wnum(r); wln(); }
    }

    /* getdents64 /work, names sorted in-probe (insertion sort) */
    {
        char db[8192];
        /* aarch64 O_DIRECTORY=040000 (16384), not x86 asm-generic 65536
         * (= O_DIRECT on arm64, rejected by modern kernels with EINVAL). */
        long dfd = sc6(56, -100, (long)"/work", 16384, 0, 0, 0);
        if (dfd < 0) wkv("err.dents.open", dfd);
        else {
            long n = sc6(61, dfd, (long)db, sizeof(db), 0, 0, 0);
            if (n < 0) wkv("err.dents", n);
            else {
                const char *names[64];
                int cnt = 0;
                long off = 0;
                while (off < n && cnt < 64) {
                    u16 reclen = *(u16 *)(db + off + 16);
                    const char *name = db + off + 19;
                    if (reclen == 0) break;
                    if (name[0] != '.' ||
                        (name[1] != 0 && !(name[1] == '.' && name[2] == 0)))
                        names[cnt++] = name;
                    off += reclen;
                }
                for (int i = 1; i < cnt; i++) {
                    const char *t = names[i];
                    int j = i - 1;
                    while (j >= 0) {
                        const char *a = names[j], *b = t;
                        int k = 0, cmp = 0;
                        while (a[k] && a[k] == b[k]) k++;
                        cmp = (unsigned char)a[k] - (unsigned char)b[k];
                        if (cmp <= 0) break;
                        names[j + 1] = names[j];
                        j--;
                    }
                    names[j + 1] = t;
                }
                wstr("dents=");
                for (int i = 0; i < cnt; i++) {
                    if (i) wstr(",");
                    wstr(names[i]);
                }
                wln();
            }
            sc6(57, dfd, 0, 0, 0, 0, 0);
        }
    }

    /* AF_UNIX socketpair byte */
    {
        int sv[2];
        sv[0] = sv[1] = -1;
        long r = sc6(199, 1, 1, 0, (long)sv, 0, 0);
        if (r != 0) {
            wkv("err.socketpair", r);
        } else {
            sc6(64, sv[0], (long)"h", 1, 0, 0, 0);
            char c = 0;
            long n = sc6(63, sv[1], (long)&c, 1, 0, 0, 0);
            wstr("unix="); wstr(n == 1 ? (c ? "h" : "?") : "?"); wln();
            sc6(57, sv[0], 0, 0, 0, 0, 0);
            sc6(57, sv[1], 0, 0, 0, 0, 0);
        }
    }

    /* creds: ids before/after setresuid (fake_id0 shapes both) */
    wkv("getuid", sc6(174, 0, 0, 0, 0, 0, 0));
    wkv("geteuid", sc6(175, 0, 0, 0, 0, 0, 0));
    {
        unsigned int ru[3] = {0, 0, 0};
        long r = sc6(148, (long)ru, (long)(ru + 1), (long)(ru + 2), 0, 0, 0);
        if (r == 0) {
            wstr("resuid="); wnum(ru[0]); wstr(","); wnum(ru[1]);
            wstr(","); wnum(ru[2]); wln();
        } else wkv("err.getresuid", r);
    }
    if (sc6(147, 1000, 1000, 1000, 0, 0, 0) == 0) {
        unsigned int ru[3] = {0, 0, 0};
        if (sc6(148, (long)ru, (long)(ru + 1), (long)(ru + 2), 0, 0, 0) == 0) {
            wstr("resuid.after="); wnum(ru[0]); wstr(","); wnum(ru[1]);
            wstr(","); wnum(ru[2]); wln();
        }
    } else {
        wstr("resuid.after.err="); wln();
    }

    /* merged overlay dir nlink */
    { long r = sc6(79, -100, (long)"/mgd", (long)buf, 0, 0, 0);
      if (r == 0) {
        wstr("mgd.nlink="); wnum(*(u32 *)(buf + 20)); wln();
      } else wkv("err.mgd", r); }

    /* ro bind: read + statfs ST_RDONLY */
    {
        long rfd = sc6(56, -100, (long)"/ro/f", 0, 0, 0, 0);
        if (rfd < 0) wkv("err.ro.open", rfd);
        else {
            char c = 0;
            sc6(63, rfd, (long)&c, 1, 0, 0, 0);
            wstr("ro.data="); wstr(c ? "x" : "?"); wln();
            sc6(57, rfd, 0, 0, 0, 0, 0);
        }
        char sfb[120];
        long r = sc6(43, (long)"/ro", (long)sfb, 0, 0, 0, 0);
        if (r == 0) {
            wstr("ro.rdonly="); wnum(*(unsigned long *)(sfb + 80) & 1UL); wln();
        } else wkv("err.ro.statfs", r);
    }

    ex(0);
}
