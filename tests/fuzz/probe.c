/* Freestanding raw-syscall guest probe for the fastproot path fuzzer.
 *
 * Build (see tests/fuzz_path.sh):
 *   clang -O2 -fno-builtin -fno-stack-protector -nostdlib -static -fPIE \
 *         -Wl,-pie -Wl,--no-dynamic-linker -o probe probe.c
 *
 * Modes:
 *   probe <op> <path1> [path2]      argv mode, dirfd = AT_FDCWD, id 0
 *   probe batch <casefile>          length-prefixed frames, one result line each
 *
 * Ops: open stat mkdir rename symlink dirfdopen.
 * Result line: "R <id> <op> <rc> <errno> <token>"
 *   rc is normalised: 0 on success, -1 on error; errno is positive.
 *   token identifies the opened content or metadata:
 *     h<16 hex FNV-1a>:<bytes read>  whole file (capped at 64 KiB)
 *     m<8 hex st_mode>               stat
 *     -                              no data (read error / non-data op)
 *
 * Frame layout (all ints little-endian):
 *   u32 payload_len | u8 op | u8 flags | u16 dfd_len | u32 id |
 *   dfd bytes | u32 p1_len | p1 bytes | u32 p2_len | p2 bytes
 * payload_len counts everything after itself. Paths are max 4095 bytes,
 * no NUL (the frame is binary, so control bytes and newlines are fine).
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define AT_FDCWD   (-100)
#define O_RDONLY   0
#define O_DIRECTORY 0x10000
#define O_PATH     0x200000
#define EINVAL     22

#define READ_CAP 65536
#define FNV_OFFSET 0xcbf29ce484222325ULL
#define FNV_PRIME  0x100000001b3ULL

static inline long sc6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static long sys_openat(long dfd, const char *p, long flags) {
    return sc6(56, dfd, (long)p, flags, 0, 0, 0);
}
static long sys_close(long fd) { return sc6(57, fd, 0, 0, 0, 0, 0); }
static long sys_read(long fd, void *b, long n) { return sc6(63, fd, (long)b, n, 0, 0, 0); }
static long sys_write(long fd, const void *b, long n) { return sc6(64, fd, (long)b, n, 0, 0, 0); }
static long sys_stat(long dfd, const char *p, void *st) {
    return sc6(79, dfd, (long)p, (long)st, 0, 0, 0);
}
static long sys_mkdirat(long dfd, const char *p, long mode) {
    return sc6(34, dfd, (long)p, mode, 0, 0, 0);
}
static long sys_renameat(long a, const char *p1, long b, const char *p2) {
    return sc6(38, a, (long)p1, b, (long)p2, 0, 0);
}
static long sys_symlinkat(const char *t, long dfd, const char *p) {
    return sc6(36, (long)t, dfd, (long)p, 0, 0, 0);
}
static long sys_fstat(long fd, void *st) { return sc6(80, fd, (long)st, 0, 0, 0, 0); }
static long sys_lseek(long fd, long off, long whence) {
    return sc6(62, fd, off, whence, 0, 0, 0);
}

static void die(void) { sc6(94, 0, 0, 0, 0, 0, 0); for (;;) {} }

#define MAXPATH 4096
static char path1[MAXPATH];
static char path2[MAXPATH];
static char dfdp[MAXPATH];
static unsigned char rbuf[4096];
static unsigned char inbuf[1 << 20];

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static int st_eq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static char *putnum(char *o, long v) {
    char t[24];
    int i = 0;
    unsigned long u;
    if (v < 0) { *o++ = '-'; u = (unsigned long)(-v); } else u = (unsigned long)v;
    do { t[i++] = '0' + (u % 10); u /= 10; } while (u);
    while (i) *o++ = t[--i];
    return o;
}

static char *puthexn(char *o, unsigned long long v, int digits) {
    static const char hx[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; i--) {
        *o++ = hx[(v >> (4 * i)) & 15];
    }
    return o;
}

#define TOK_NONE 0
#define TOK_HASH 1
#define TOK_MODE 2

/* Hash the head, the tail and the real size of the file, so two large files
 * that only differ after READ_CAP cannot collide.  Also caps work on
 * non-seekable or endless sources (the head is capped at READ_CAP). */
static int hash_fd(long fd, unsigned long long *hv, long *lv, long long *size_out) {
    unsigned long long h = FNV_OFFSET;
    long total = 0;
    unsigned char st[256];
    long long fsz = -1;

    if (sys_fstat(fd, st) == 0) {
        fsz = 0;
        for (int i = 7; i >= 0; i--) fsz = (fsz << 8) | st[48 + i];
    }
    for (;;) {
        long n = sys_read(fd, rbuf, (long)sizeof(rbuf));
        if (n < 0) return -1;
        if (n == 0) break;
        for (long i = 0; i < n; i++) {
            h ^= (unsigned long long)rbuf[i];
            h *= FNV_PRIME;
        }
        total += n;
        if (total >= READ_CAP) break;
    }
    if (fsz > READ_CAP) {
        if (sys_lseek(fd, (long)(fsz - READ_CAP), 0) >= 0) {
            long tail = 0;
            while (tail < READ_CAP) {
                long n = sys_read(fd, rbuf, (long)sizeof(rbuf));
                if (n <= 0) break;
                for (long i = 0; i < n; i++) {
                    h ^= (unsigned long long)rbuf[i];
                    h *= FNV_PRIME;
                }
                tail += n;
                total += n;
            }
        }
    }
    *hv = h;
    *lv = total;
    *size_out = fsz >= 0 ? fsz : total;
    return 0;
}

static u32 rd32(const unsigned char *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static u16 rd16(const unsigned char *p) { return (u16)(p[0] | ((u16)p[1] << 8)); }

/* One probe execution. Returns normalised rc/errno and a metadata token. */
static long run_one(int op, const char *dfdpath, const char *p1, const char *p2,
                    long *errno_out, int *tok, unsigned long long *hv, long *lv,
                    long long *sz) {
    int dfd = AT_FDCWD;
    int opened_dfd = 0;
    long r;
    *lv = 0;
    *hv = 0;
    *sz = 0;
    *tok = TOK_NONE;
    *errno_out = 0;

    if (dfdpath && dfdpath[0]) {
        long fd = sys_openat(AT_FDCWD, dfdpath, O_PATH | O_DIRECTORY);
        if (fd < 0) { *errno_out = -fd; return -1; }
        dfd = (int)fd;
        opened_dfd = 1;
    }

    switch (op) {
    case 0: { /* open + full hash */
        r = sys_openat(dfd, p1, O_RDONLY);
        if (r >= 0) {
            if (hash_fd(r, hv, lv, sz) == 0) *tok = TOK_HASH;
            sys_close(r);
            r = 0;
        }
        break;
    }
    case 1: { /* stat */
        unsigned char st[256];
        r = sys_stat(dfd, p1, st);
        if (r == 0) {
            /* aarch64 struct stat: st_mode at offset 16 */
            u32 mode = (u32)st[16] | ((u32)st[17] << 8) |
                       ((u32)st[18] << 16) | ((u32)st[19] << 24);
            *tok = TOK_MODE;
            *hv = mode;
            r = 0;
        }
        break;
    }
    case 2: /* mkdir */
        r = sys_mkdirat(dfd, p1, 0755);
        break;
    case 3: /* rename(old=p1,new=p2) */
        r = sys_renameat(dfd, p1, dfd, p2);
        break;
    case 4: /* symlink(target=p1, link=p2) */
        r = sys_symlinkat(p1, dfd, p2);
        break;
    case 5: { /* open p1 as O_PATH dirfd, open p2 relative to it */
        long fd = sys_openat(AT_FDCWD, p1, O_PATH | O_DIRECTORY);
        if (fd < 0) { r = fd; break; }
        r = sys_openat(fd, p2, O_RDONLY);
        if (r >= 0) {
            if (hash_fd(r, hv, lv, sz) == 0) *tok = TOK_HASH;
            sys_close(r);
            r = 0;
        }
        sys_close(fd);
        break;
    }
    default:
        if (opened_dfd) sys_close(dfd);
        *errno_out = EINVAL;
        return -1;
    }
    if (opened_dfd) sys_close(dfd);
    if (r < 0) { *errno_out = -r; return -1; }
    return 0;
}

static void emit(u32 id, int op, long rc, long err, int tok,
                 unsigned long long hv, long lv, long long sz) {
    char line[160];
    char *o = line;
    *o++ = 'R'; *o++ = ' ';
    o = putnum(o, id); *o++ = ' ';
    o = putnum(o, op); *o++ = ' ';
    o = putnum(o, rc); *o++ = ' ';
    o = putnum(o, err); *o++ = ' ';
    if (tok == TOK_HASH) {
        *o++ = 'h';
        o = puthexn(o, hv, 16);
        *o++ = ':';
        o = putnum(o, lv);
        *o++ = ':';
        o = putnum(o, (long)sz);
    } else if (tok == TOK_MODE) {
        *o++ = 'm';
        o = puthexn(o, hv, 8);
    } else {
        *o++ = '-';
    }
    *o++ = '\n';
    sys_write(1, line, o - line);
}

static int copy_path(char *dst, const unsigned char *src, u32 n) {
    if (n >= MAXPATH) return -1;
    for (u32 i = 0; i < n; i++) dst[i] = (char)src[i];
    dst[n] = 0;
    return 0;
}

static int op_from_name(const char *s) {
    if (st_eq(s, "open")) return 0;
    if (st_eq(s, "stat")) return 1;
    if (st_eq(s, "mkdir")) return 2;
    if (st_eq(s, "rename")) return 3;
    if (st_eq(s, "symlink")) return 4;
    if (st_eq(s, "dirfdopen")) return 5;
    return -1;
}

static int batch(const char *casefile) {
    long fd = sys_openat(AT_FDCWD, casefile, O_RDONLY);
    long total = 0;
    if (fd < 0) return 2;
    for (;;) {
        long n = sys_read(fd, inbuf + total, (long)sizeof(inbuf) - total);
        if (n < 0) { sys_close(fd); return 3; }
        if (n == 0) break;
        total += n;
        if (total >= (long)sizeof(inbuf)) break;
    }
    sys_close(fd);

    long i = 0;
    int bad = 0;
    while (i + 4 <= total) {
        u32 plen = rd32(inbuf + i);
        long end = i + 4 + (long)plen;
        if (end > total || plen < 8) { bad = 1; break; }
        const unsigned char *f = inbuf + i + 4;
        int op = f[0];
        u32 dfdlen = rd16(f + 2);
        u32 id = rd32(f + 4);
        long off = 8;
        if (off + (long)dfdlen + 4 > (long)plen) { bad = 1; break; }
        if (copy_path(dfdp, f + off, dfdlen) != 0) { bad = 1; break; }
        off += dfdlen;
        u32 l1 = rd32(f + off); off += 4;
        if (off + (long)l1 + 4 > (long)plen) { bad = 1; break; }
        if (copy_path(path1, f + off, l1) != 0) { bad = 1; break; }
        off += l1;
        u32 l2 = rd32(f + off); off += 4;
        if (off + (long)l2 > (long)plen) { bad = 1; break; }
        if (copy_path(path2, f + off, l2) != 0) { bad = 1; break; }
        off += l2;

        long err = 0, lv = 0;
        unsigned long long hv = 0;
        long long sz = 0;
        int tok = TOK_NONE;
        long rc = run_one(op, dfdp, path1, path2, &err, &tok, &hv, &lv, &sz);
        emit(id, op, rc, err, tok, hv, lv, sz);
        i = end;
    }
    return bad ? 4 : 0;
}

void fp_start(long *sp);

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "    mov x0, sp\n"
    "    bl fp_start\n"
    "    mov x0, #0\n"
    "    mov x8, #94\n"
    "    svc #0\n"
    ".size _start, .-_start\n");

void fp_start(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    if (argc < 3) {
        const char *u = "usage: probe <op> <p1> [p2] | probe batch <casefile>\n";
        sys_write(2, u, slen(u));
        die();
    }
    if (st_eq(argv[1], "batch")) {
        int r = batch(argv[2]);
        sc6(94, r, 0, 0, 0, 0, 0);
        for (;;) {}
    }
    int op = op_from_name(argv[1]);
    if (op < 0) {
        const char *u = "probe: bad op\n";
        sys_write(2, u, slen(u));
        die();
    }
    path1[0] = path2[0] = dfdp[0] = 0;
    for (long i = 0; argv[2][i] && i < MAXPATH - 1; i++) path1[i] = argv[2][i];
    path1[MAXPATH - 1] = 0;
    if (argc > 3) for (long i = 0; argv[3][i] && i < MAXPATH - 1; i++) path2[i] = argv[3][i];
    path2[MAXPATH - 1] = 0;
    long err = 0, lv = 0;
    unsigned long long hv = 0;
    long long sz = 0;
    int tok = TOK_NONE;
    long rc = run_one(op, "", path1, path2, &err, &tok, &hv, &lv, &sz);
    emit(0, op, rc, err, tok, hv, lv, sz);
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
