/* Freestanding raw-syscall probe for the fastproot argument fuzzer.
 *
 * Build (see tests/fuzz_args.sh):
 *   clang -O2 -fno-builtin -fno-stack-protector -nostdlib -static -fPIE \
 *         -Wl,-pie -Wl,--no-dynamic-linker -Wl,-z,noexecstack \
 *         -o args_probe args_probe.c
 *
 * Modes:
 *   args_probe batch <casefile>   one case per text line, id comes from the line
 *   args_probe case "<line>"      run exactly one case
 *
 * Case line (9 space-separated tokens, no spaces inside a token):
 *   <id> <op> <dfd1> <p1> <dfd2> <p2> <flags> <mode> <mask>
 * Ops and the tokens they use:
 *   openat     dfd1 p1 flags mode      openat(dfd1, p1, flags, mode)
 *   renameat2  dfd1 p1 dfd2 p2 flags   renameat2(dfd1, p1, dfd2, p2, flags)
 *   statx      dfd1 p1 flags mask      statx(dfd1, p1, flags, mask, 256B buf)
 *   symlinkat  p1=target dfd2 p2       symlinkat(target, dfd2, p2)
 * A dfd token of "-" is AT_FDCWD; any other dfd token is opened as
 * O_PATH|O_DIRECTORY, falling back to O_PATH for a non-directory (the syscall
 * then sees a regular-file dirfd).  A path token of "@" is the empty string
 * (statx AT_EMPTY_PATH).
 *
 * Output: one result line and two state lines per case, plus one tested-call
 * line for statx:
 *   R <id> <op> <rc> <errno> <extra>
 *     rc is 0 on success, -1 on error; errno is positive.
 *     extra is the returned stx_mask (8 hex digits) for a successful statx,
 *     otherwise "-".
 *   T <id> <mask> <mode> <size> <ino>       (statx only)
 *     The tested statx call's returned fields, not a follow-up stat:
 *     8 hex mask, 4 hex mode (type + permissions), decimal size, 16 hex ino.
 *     "- - - -" on error.  Statx cases run in guest and native on the very
 *     same tree, so ino is comparable and catches link-vs-target mixups.
 *   S <id> <slot> <rc> <errno> <mode> <size> <hash> <link>
 *     slot is 1 for the primary path, 2 for the rename destination, "n/a"
 *     when the op has no second path.  The state is read back with
 *     statx(AT_SYMLINK_NOFOLLOW): mode is 4 hex digits (type + permissions),
 *     size decimal, hash "h<16 hex>:<bytes>" for regular files (FNV-1a over
 *     the first 64 KiB) and link "x<hex target>" for symlinks; "-" otherwise.
 *
 * The output is path-free so the same transcript can be compared between a
 * native run and a guest run on a bind-mounted copy of an identical tree.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define NR_openat      56
#define NR_close       57
#define NR_lseek       62
#define NR_read        63
#define NR_write       64
#define NR_readlinkat  78
#define NR_symlinkat   36
#define NR_renameat2   276
#define NR_statx       291
#define NR_exit        94

#define AT_FDCWD             (-100)
#define AT_SYMLINK_NOFOLLOW  0x100
#define AT_EMPTY_PATH        0x1000
#define O_RDONLY             0
/* Android arm64 remaps these from the mainline asm-generic values; the
 * kernel really gives O_DIRECTORY 040000 and O_NOFOLLOW 0100000 (see
 * include/fp_sys.h and aarch64-linux-android/asm/fcntl.h). */
#define O_NOFOLLOW           0x8000
#define O_PATH               0x200000
#define O_DIRECTORY          0x4000
#define STATX_BASIC_STATS    0x7ff

#define S_IFMT   0170000
#define S_IFLNK  0120000
#define S_IFREG  0100000

#define EINVAL   22
#define ENOTDIR  20
#define READ_CAP 65536
#define MAXPATH  4096
#define MAXTOK   9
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

static long sys_openat(long dfd, const char *p, long flags, long mode) {
    return sc6(NR_openat, dfd, (long)p, flags, mode, 0, 0);
}
static long sys_close(long fd) { return sc6(NR_close, fd, 0, 0, 0, 0, 0); }
static long sys_read(long fd, void *b, long n) {
    return sc6(NR_read, fd, (long)b, n, 0, 0, 0);
}
static long sys_write(long fd, const void *b, long n) {
    return sc6(NR_write, fd, (long)b, n, 0, 0, 0);
}
static long sys_readlinkat(long dfd, const char *p, void *b, long n) {
    return sc6(NR_readlinkat, dfd, (long)p, (long)b, n, 0, 0);
}
static long sys_symlinkat(const char *t, long dfd, const char *p) {
    return sc6(NR_symlinkat, (long)t, dfd, (long)p, 0, 0, 0);
}
static long sys_renameat2(long a, const char *p1, long b, const char *p2, long fl) {
    return sc6(NR_renameat2, a, (long)p1, b, (long)p2, fl, 0);
}
static long sys_statx(long dfd, const char *p, long fl, long mask, void *buf) {
    return sc6(NR_statx, dfd, (long)p, fl, mask, (long)buf, 0);
}

static void die(int code) {
    sc6(NR_exit, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

static char tok[MAXTOK][MAXPATH];
static unsigned char stxbuf[256] __attribute__((aligned(8)));
static void *const stx = stxbuf;
static char linebuf[9000];
static char casebuf[16384];
static unsigned char inbuf[(1 << 20) - 1];
static unsigned char iobuf[4096];
static unsigned char linkbuf[4096];

static long slen(const char *s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}
static int st_eq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static void wr(const char *b, long n) {
    while (n > 0) {
        long r = sys_write(1, b, n);
        if (r <= 0) return;
        b += r;
        n -= r;
    }
}

static char *putnum(char *o, long v) {
    char t[24];
    int i = 0;
    unsigned long u;
    if (v < 0) { *o++ = '-'; u = (unsigned long)(-v); } else u = (unsigned long)v;
    do { t[i++] = '0' + (int)(u % 10); u /= 10; } while (u);
    while (i) *o++ = t[--i];
    return o;
}

static char *puthexn(char *o, unsigned long long v, int digits) {
    static const char hx[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; i--) *o++ = hx[(v >> (4 * i)) & 15];
    return o;
}

static long parsenum(const char *s) {
    long v = 0;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return v;
}

static u32 rd32(const unsigned char *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static u16 rd16(const unsigned char *p) { return (u16)(p[0] | ((u16)p[1] << 8)); }
static u64 rd64(const unsigned char *p) {
    u64 v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* statx layout: stx_mask@0 (u32), stx_mode@28 (u16), stx_size@40 (u64). */
static u32 stx_mask(void) { return rd32(stxbuf + 0); }
static u32 stx_mode(void) { return rd16(stxbuf + 28); }
static u64 stx_size(void) { return rd64(stxbuf + 40); }
static u64 stx_ino(void) { return rd64(stxbuf + 32); }

/* A dfd operand is a directory when possible; when the path names a regular
 * file the O_DIRECTORY open fails ENOTDIR, so retry with plain O_PATH and
 * hand the syscall a real non-directory dirfd (expected ENOTDIR outcomes). */
static long open_dirfd(const char *p) {
    long fd = sys_openat(AT_FDCWD, p, O_PATH | O_DIRECTORY, 0);
    if (fd >= 0 || fd != -ENOTDIR) return fd;
    return sys_openat(AT_FDCWD, p, O_PATH, 0);
}

static void hash_path(long dfd, const char *p, unsigned long long *hv, long *lv) {
    long fd = sys_openat(dfd, p, O_RDONLY | O_NOFOLLOW, 0);
    unsigned long long h = FNV_OFFSET;
    long total = 0;
    if (fd < 0) { *hv = 0; *lv = -1; return; }
    for (;;) {
        long n = sys_read(fd, iobuf, (long)sizeof(iobuf));
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            h ^= (unsigned long long)iobuf[i];
            h *= FNV_PRIME;
        }
        total += n;
        if (total >= READ_CAP) break;
    }
    sys_close(fd);
    *hv = h;
    *lv = total;
}

static void emit_state(int id, int slot, long dfd, const char *path, int has) {
    char *o = linebuf;
    *o++ = 'S'; *o++ = ' ';
    o = putnum(o, id); *o++ = ' ';
    if (!has) {
        const char *t = "n/a\n";
        for (long i = 0; t[i]; i++) *o++ = t[i];
        wr(linebuf, o - linebuf);
        return;
    }
    o = putnum(o, slot);
    long fl = AT_SYMLINK_NOFOLLOW;
    if (!path[0]) fl |= AT_EMPTY_PATH;
    long r = sys_statx(dfd, path, fl, STATX_BASIC_STATS, stx);
    if (r < 0) {
        *o++ = ' '; o = putnum(o, -1);
        *o++ = ' '; o = putnum(o, -r);
        const char *t = " - - - -";
        for (long i = 0; t[i]; i++) *o++ = t[i];
        *o++ = '\n';
        wr(linebuf, o - linebuf);
        return;
    }
    u32 mode = stx_mode();
    u64 size = stx_size();
    *o++ = ' '; o = putnum(o, 0);
    *o++ = ' '; o = putnum(o, 0);
    *o++ = ' '; o = puthexn(o, mode, 4);
    *o++ = ' '; o = putnum(o, (long)size);
    if ((mode & S_IFMT) == S_IFREG) {
        unsigned long long hv;
        long lv;
        hash_path(dfd, path, &hv, &lv);
        if (lv >= 0) {
            *o++ = ' '; *o++ = 'h';
            o = puthexn(o, hv, 16);
            *o++ = ':'; o = putnum(o, lv);
        } else {
            *o++ = ' '; *o++ = '-';
        }
    } else {
        *o++ = ' '; *o++ = '-';
    }
    if ((mode & S_IFMT) == S_IFLNK) {
        long n = sys_readlinkat(dfd, path, linkbuf, (long)sizeof(linkbuf) - 1);
        if (n >= 0) {
            *o++ = ' '; *o++ = 'x';
            for (long i = 0; i < n; i++) o = puthexn(o, linkbuf[i], 2);
        } else {
            *o++ = ' '; *o++ = '-';
        }
    } else {
        *o++ = ' '; *o++ = '-';
    }
    *o++ = '\n';
    wr(linebuf, o - linebuf);
}

static void emit_result(int id, int op, long rc, long err, u32 extra, int have_extra) {
    char *o = linebuf;
    *o++ = 'R'; *o++ = ' ';
    o = putnum(o, id); *o++ = ' ';
    o = putnum(o, op); *o++ = ' ';
    o = putnum(o, rc); *o++ = ' ';
    o = putnum(o, err); *o++ = ' ';
    if (have_extra) o = puthexn(o, extra, 8);
    else *o++ = '-';
    *o++ = '\n';
    wr(linebuf, o - linebuf);
}

/* The tested statx return itself: mask, type+mode, size and ino.  Emitted for
 * every statx case, including failures, so a follow/no-follow translation
 * mistake cannot hide behind the no-follow state line. */
static void emit_stat(int id, int ok, u32 mask, u32 mode, u64 size, u64 ino) {
    char *o = linebuf;
    *o++ = 'T'; *o++ = ' ';
    o = putnum(o, id); *o++ = ' ';
    if (!ok) {
        const char *t = "- - - -\n";
        for (long i = 0; t[i]; i++) *o++ = t[i];
        wr(linebuf, o - linebuf);
        return;
    }
    o = puthexn(o, mask, 8); *o++ = ' ';
    o = puthexn(o, mode, 4); *o++ = ' ';
    o = putnum(o, (long)size); *o++ = ' ';
    o = puthexn(o, ino, 16); *o++ = '\n';
    wr(linebuf, o - linebuf);
}

static int op_id(const char *s) {
    if (st_eq(s, "openat")) return 0;
    if (st_eq(s, "renameat2")) return 1;
    if (st_eq(s, "statx")) return 2;
    if (st_eq(s, "symlinkat")) return 3;
    return -1;
}

static void run_case(int id) {
    int op = op_id(tok[1]);
    long flags = parsenum(tok[6]);
    long mode = parsenum(tok[7]);
    long mask = parsenum(tok[8]);
    long rc = 0, err = 0;
    u32 extra = 0, s_mask = 0, s_mode = 0;
    u64 s_size = 0, s_ino = 0;
    int have_extra = 0, stat_ok = 0, ok = 1, have1 = 1, have2 = 1;
    long d1 = AT_FDCWD, d2 = AT_FDCWD;
    int own1 = 0, own2 = 0;

    if (op < 0) {
        rc = -1;
        err = EINVAL;
        ok = 0;
        have1 = have2 = 0;
    } else {
        if (op != 3 && !st_eq(tok[2], "-")) {
            long fd = open_dirfd(tok[2]);
            if (fd < 0) { rc = -1; err = -fd; ok = 0; have1 = 0; }
            else { d1 = fd; own1 = 1; }
        }
        if (ok && (op == 1 || op == 3) && !st_eq(tok[4], "-")) {
            long fd = open_dirfd(tok[4]);
            if (fd < 0) { rc = -1; err = -fd; ok = 0; have2 = 0; }
            else { d2 = fd; own2 = 1; }
        }
        /* The second operand is only meaningful if the first dirfd opened. */
        if (!ok && op == 1) have2 = 0;
        if (ok) {
            switch (op) {
            case 0: {
                long fd = sys_openat(d1, tok[3], flags, mode);
                if (fd < 0) { rc = -1; err = -fd; }
                else sys_close(fd);
                break;
            }
            case 1: {
                long r = sys_renameat2(d1, tok[3], d2, tok[5], flags);
                if (r < 0) { rc = -1; err = -r; }
                break;
            }
            case 2: {
                long r = sys_statx(d1, tok[3], flags, mask, stx);
                if (r < 0) { rc = -1; err = -r; }
                else {
                    s_mask = stx_mask();
                    s_mode = stx_mode();
                    s_size = stx_size();
                    s_ino = stx_ino();
                    extra = s_mask;
                    stat_ok = 1;
                    have_extra = 1;
                }
                break;
            }
            default: {
                long r = sys_symlinkat(tok[3], d2, tok[5]);
                if (r < 0) { rc = -1; err = -r; }
                break;
            }
            }
        }
    }
    emit_result(id, op < 0 ? -1 : op, rc, err, extra, have_extra);
    if (op == 2) emit_stat(id, stat_ok, s_mask, s_mode, s_size, s_ino);
    switch (op) {
    case 0:
        emit_state(id, 1, d1, tok[3], have1);
        emit_state(id, 2, 0, 0, 0);
        break;
    case 1:
        emit_state(id, 1, d1, tok[3], have1);
        emit_state(id, 2, d2, tok[5], have2);
        break;
    case 2:
        emit_state(id, 1, d1, tok[3], have1);
        emit_state(id, 2, 0, 0, 0);
        break;
    case 3:
        emit_state(id, 1, d2, tok[5], have2);
        emit_state(id, 2, 0, 0, 0);
        break;
    default:
        emit_state(id, 1, 0, 0, 0);
        emit_state(id, 2, 0, 0, 0);
        break;
    }
    if (own1) sys_close(d1);
    if (own2) sys_close(d2);
}

/* Split a mutable line into exactly 8 tokens; "@" path tokens become "". */
static int parse_line(char *s) {
    int n = 0;
    char *p = s;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (n >= MAXTOK) return -1;
        long i = 0;
        while (*p && *p != ' ' && *p != '\t') {
            if (i < MAXPATH - 1) tok[n][i++] = *p;
            p++;
        }
        tok[n][i] = 0;
        n++;
    }
    if (n != MAXTOK) return -1;
    for (int k = 3; k <= 5; k++)
        if (st_eq(tok[k], "@")) tok[k][0] = 0;
    return 0;
}

static int batch(const char *file) {
    long fd = sys_openat(AT_FDCWD, file, O_RDONLY, 0);
    long total = 0;
    if (fd < 0) return 3;
    for (;;) {
        long n = sys_read(fd, inbuf + total, (long)sizeof(inbuf) - total);
        if (n < 0) { sys_close(fd); return 3; }
        if (n == 0) break;
        total += n;
        if (total >= (long)sizeof(inbuf)) break;
    }
    sys_close(fd);
    inbuf[total] = 0;

    int bad = 0;
    long i = 0;
    while (i < total) {
        long start = i;
        while (i < total && inbuf[i] != '\n') i++;
        long len = i - start;
        if (i < total) i++;
        if (len == 0) continue;
        inbuf[start + len] = 0;
        if (parse_line((char *)inbuf + start) == 0) run_case((int)parsenum(tok[0]));
        else bad = 1;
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
    static const char usage[] =
        "usage: args_probe batch <casefile> | args_probe case '<line>'\n";
    if (argc >= 3 && st_eq(argv[1], "batch")) die(batch(argv[2]));
    if (argc >= 3 && st_eq(argv[1], "case")) {
        long i = 0;
        while (argv[2][i] && i < (long)sizeof(casebuf) - 1) {
            casebuf[i] = argv[2][i];
            i++;
        }
        casebuf[i] = 0;
        if (parse_line(casebuf) != 0) die(2);
        run_case((int)parsenum(tok[0]));
        die(0);
    }
    wr(usage, slen(usage));
    die(2);
}
