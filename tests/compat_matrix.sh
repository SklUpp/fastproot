#!/usr/bin/env bash
# Compatibility matrix for newer runtimes:
#   - ftruncate() on an fd opened through a read-only bind must return EROFS
#   - getcwd() after rmdir(cwd) must return ENOENT
#   - openat2 RESOLVE_BENEATH / RESOLVE_IN_ROOT scoped resolution
#   - memfd_create() + execveat(AT_EMPTY_PATH) executes a sealed-in-RAM ELF
#
# Usage: tests/compat_matrix.sh [fastproot-binary]
# Exit: 0 pass, 1 assertion failed, 2 setup missing
set -u

ROOT_DIR=$(cd -- "$(dirname -- "$0")/.." && pwd)
FP=${1:-${FP:-$ROOT_DIR/bin/fastproot}}
CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
[ -x "$FP" ] || { echo "compat_matrix: missing fastproot: $FP" >&2; exit 2; }
[ -n "$CC" ] || { echo "compat_matrix: no C compiler" >&2; exit 2; }

TMPBASE=${TMPDIR:-${PREFIX:-/tmp}/tmp}
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
TD=$(mktemp -d "$TMPBASE/fp-compat.XXXXXX") || exit 2
trap 'chmod -R u+rwX "$TD" 2>/dev/null; rm -rf "$TD"' EXIT INT TERM
mkdir -p "$TD/tmp"
export FP_TMP_DIR="$TD/tmp"
mkdir -p "$TD/root/work/sub" "$TD/root/dev/shm" "$TD/root/proc" "$TD/rohost" "$TD/movedhost" "$TD/root/locked"
LONGDIR=$(printf '%*s' 95 '' | tr ' ' a)
mkdir -p "$TD/root/work/$LONGDIR" "$TD/bindhost/sub"
printf 'locked\n' > "$TD/root/locked/file"
chmod 0555 "$TD/root/locked"
printf 'data\n' > "$TD/rohost/ro.txt"
printf 'data\n' > "$TD/root/work/sub/file"
printf 'bound\n' > "$TD/bindhost/file"
printf 'bound-sub\n' > "$TD/bindhost/sub/file"
ln -s sub/file "$TD/root/work/link"
ln -s /sub/file "$TD/root/work/abslink"
ln -s /proc/self/fd/0 "$TD/root/work/proclink"

cat > "$TD/payload.c" <<'EOF'
static inline long sc(long n, long a, long b, long c) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}
void _start(void) {
    sc(64, 1, (long)"MEMFD_OK\n", 9);
    sc(94, 0, 0, 0);
    for (;;) {}
}
EOF

cat > "$TD/probe.c" <<'EOF'
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
struct how { unsigned long long flags, mode, resolve; };
static char buf[4096];
static char fail_b[2];
static long app(char *o, long n, const char *s) {
    while (*s && n < 255) o[n++] = *s++;
    return n;
}
static long appnum(char *o, long n, long v) {
    char r[24];
    int m = 0;
    if (v == 0) r[m++] = '0';
    while (v > 0) { r[m++] = (char)('0' + v % 10); v /= 10; }
    while (m > 0) o[n++] = r[--m];
    return n;
}
static long open2b(long dfd, const char *p, unsigned resolve) {
    struct how h;
    h.flags = 0; h.mode = 0; h.resolve = resolve;
    return sc6(437, dfd, (long)p, (long)&h, sizeof(h), 0, 0);
}
static struct how hb, he, hi, hs, ho, hbs, hir;
static char *argv[2];
static char *envp[2];
static void wr(const char *s, long n) { sc6(64, 1, (long)s, n, 0, 0, 0); }
static int has_sub(const char *b, long n, const char *needle) {
    for (long i = 0; i < n; i++) {
        long j = 0;
        while (needle[j]) {
            if (i + j >= n || b[i + j] != needle[j]) break;
            j++;
        }
        if (!needle[j]) return 1;
    }
    return 0;
}
static void fail(long c) {
    fail_b[0] = (char)('0' + c % 10);
    fail_b[1] = '\n';
    wr("FAIL ", 5);
    wr(fail_b, 2);
    sc6(94, c, 0, 0, 0, 0, 0);
    for (;;) {}
}
void _start(void) {
    /* removed cwd */
    if (sc6(34, -100, (long)"/work/gone", 0755, 0, 0, 0) < 0) fail(1);
    if (sc6(49, (long)"/work/gone", 0, 0, 0, 0, 0) < 0) fail(2);
    if (sc6(35, -100, (long)"/work/gone", 0x200, 0, 0, 0) < 0) fail(3);
    if (sc6(17, (long)buf, sizeof(buf), 0, 0, 0, 0) != -2) fail(4);
    /* ftruncate through a read-only bind */
    long fd = sc6(56, -100, (long)"/work/ro/ro.txt", 0, 0, 0, 0);
    if (fd < 0) fail(5);
    if (sc6(46, fd, 1, 0, 0, 0, 0) != -30) fail(6);
    sc6(57, fd, 0, 0, 0, 0, 0);
    /* openat2 scoping */
    long d = sc6(56, -100, (long)"/work", 0x200000 | 0x4000, 0, 0, 0); /* O_PATH|O_DIRECTORY (aarch64) */
    if (d < 0) fail(7);
    hb.flags = 0; hb.mode = 0; hb.resolve = 0x08;
    long f1 = sc6(437, d, (long)"sub/file", (long)&hb, sizeof(hb), 0, 0);
    if (f1 < 0) fail(8);
    sc6(57, f1, 0, 0, 0, 0, 0);
    he.flags = 0; he.mode = 0; he.resolve = 0x08;
    if (sc6(437, d, (long)"../sub/file", (long)&he, sizeof(he), 0, 0) != -18) fail(9);
    hi.flags = 0; hi.mode = 0; hi.resolve = 0x10;
    long f2 = sc6(437, d, (long)"/sub/file", (long)&hi, sizeof(hi), 0, 0);
    if (f2 < 0) fail(10);
    sc6(57, f2, 0, 0, 0, 0, 0);
    hs.flags = 0; hs.mode = 0; hs.resolve = 0x04;
    if (sc6(437, d, (long)"link", (long)&hs, sizeof(hs), 0, 0) != -40) fail(17);
    ho.flags = 0; ho.mode = 0; ho.resolve = 0x04;
    long f3 = sc6(437, d, (long)"sub/file", (long)&ho, sizeof(ho), 0, 0);
    if (f3 < 0) fail(18);
    sc6(57, f3, 0, 0, 0, 0, 0);
    hb.flags = 0; hb.mode = 0; hb.resolve = 0x08;
    long abs_b = sc6(437, d, (long)"abslink", (long)&hb, sizeof(hb), 0, 0);
    if (abs_b >= 0 || abs_b != -18) { if (abs_b >= 0) sc6(57, abs_b, 0, 0, 0, 0, 0); fail(36); }
    hi.flags = 0; hi.mode = 0; hi.resolve = 0x10;
    long abs_i = sc6(437, d, (long)"abslink", (long)&hi, sizeof(hi), 0, 0);
    if (abs_i < 0) fail(37);
    sc6(57, abs_i, 0, 0, 0, 0, 0);
    /* synthesized /proc/self/status and guest-path /proc/self/maps */
    long sfd = sc6(56, -100, (long)"/proc/self/status", 0, 0, 0, 0);
    if (sfd < 0) fail(19);
    long sn = sc6(63, sfd, (long)buf, sizeof(buf), 0, 0, 0);
    sc6(57, sfd, 0, 0, 0, 0, 0);
    if (sn <= 0 || !has_sub(buf, sn, "Name:\tprobe")) fail(20);
    long mfd2 = sc6(56, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
    if (mfd2 < 0) fail(21);
    long mn = sc6(63, mfd2, (long)buf, sizeof(buf) - 1, 0, 0, 0);
    sc6(57, mfd2, 0, 0, 0, 0, 0);
    if (mn <= 0) fail(22);
    buf[mn] = '\0';
    if (!has_sub(buf, mn, " /work/probe")) fail(23);
    /* openat2 NO_XDEV: same fs succeeds, crossing into the /proc bind fails */
    long nx = sc6(56, -100, (long)"/work/sub/file", 0, 0, 0, 0);
    if (nx < 0) fail(24);
    sc6(57, nx, 0, 0, 0, 0, 0);
    struct how hx = {0, 0, 0x01};
    long xok = sc6(437, -100, (long)"/work/sub/file", (long)&hx, sizeof(hx), 0, 0);
    if (xok < 0) fail(25);
    sc6(57, xok, 0, 0, 0, 0, 0);
    long xcross = sc6(437, -100, (long)"/proc/self/status", (long)&hx, sizeof(hx), 0, 0);
    if (xcross >= 0) { sc6(57, xcross, 0, 0, 0, 0, 0); fail(26); }
    if (xcross != -18) fail(27);
    /* Same host FS bind: /work/bind shares st_dev with the rootfs, but is
     * still a bind mount boundary for RESOLVE_NO_XDEV. */
    long xbind = sc6(437, -100, (long)"/work/bind/file", (long)&hx, sizeof(hx), 0, 0);
    if (xbind >= 0) { sc6(57, xbind, 0, 0, 0, 0, 0); fail(28); }
    if (xbind != -18) fail(29);
    long bfd = sc6(56, -100, (long)"/work/bind", 0x200000 | 0x4000, 0, 0, 0); /* O_PATH|O_DIRECTORY */
    if (bfd < 0) fail(30);
    long xok_bind = sc6(437, bfd, (long)"file", (long)&hx, sizeof(hx), 0, 0);
    if (xok_bind < 0) fail(31);
    sc6(57, xok_bind, 0, 0, 0, 0, 0);
    hbs.flags = 0; hbs.mode = 0; hbs.resolve = 0x09; /* BENEATH|NO_XDEV */
    hir.flags = 0; hir.mode = 0; hir.resolve = 0x11; /* IN_ROOT|NO_XDEV */
    long xbeneath = sc6(437, bfd, (long)"file", (long)&hbs, sizeof(hbs), 0, 0);
    if (xbeneath < 0) fail(34);
    sc6(57, xbeneath, 0, 0, 0, 0, 0);
    long xinroot = sc6(437, bfd, (long)"file", (long)&hir, sizeof(hir), 0, 0);
    if (xinroot < 0) fail(35);
    sc6(57, xinroot, 0, 0, 0, 0, 0);
    long xup = sc6(437, bfd, (long)"..", (long)&hx, sizeof(hx), 0, 0);
    if (xup >= 0) { sc6(57, xup, 0, 0, 0, 0, 0); fail(32); }
    if (xup != -18) fail(33);
    sc6(57, bfd, 0, 0, 0, 0, 0);
    /* openat2 NO_MAGICLINKS: both a direct /proc/self path and a symlink
     * whose target is a magic link must be ELOOP, not followed. */
    struct how hml = {0, 0, 0x02};
    if (sc6(437, -100, (long)"/work/proclink", (long)&hml, sizeof(hml), 0, 0) != -40) fail(38);
    if (sc6(437, -100, (long)"/proc/self/status", (long)&hml, sizeof(hml), 0, 0) != -40) fail(39);
    struct how hns = {0, 0, 0x04};
    if (sc6(437, -100, (long)"/proc/self/status", (long)&hns, sizeof(hns), 0, 0) != -40) fail(46);
    /* RESOLVE_CACHED is accepted and forwarded to the final host lookup. */
    struct how hcache = {0, 0, 0x20};
    long cf = sc6(437, -100, (long)"/work/sub/file", (long)&hcache, sizeof(hcache), 0, 0);
    if (cf < 0) fail(40);
    sc6(57, cf, 0, 0, 0, 0, 0);
    /* openat2 how validation: bad size is EINVAL, bad pointer is EFAULT,
     * and a larger how (future fields) is accepted after copying 24 bytes. */
    struct how hok = {0, 0, 0};
    if (sc6(437, -100, (long)"/work/sub/file", (long)&hok, 8, 0, 0) != -22) fail(41);
    if (sc6(437, -100, (long)"/work/sub/file", 0, sizeof(hok), 0, 0) != -14) fail(42);
    long big = sc6(437, -100, (long)"/work/sub/file", (long)&hok, sizeof(hok) + 16, 0, 0);
    if (big < 0) fail(43);
    sc6(57, big, 0, 0, 0, 0, 0);
    hok.mode = 0644; /* mode without O_CREAT/O_TMPFILE */
    if (sc6(437, -100, (long)"/work/sub/file", (long)&hok, sizeof(hok), 0, 0) != -22) fail(44);
    hok.mode = 0; hok.flags = 1ULL << 40; /* flags openat would truncate */
    if (sc6(437, -100, (long)"/work/sub/file", (long)&hok, sizeof(hok), 0, 0) != -22) fail(45);
    /* openat2 RESOLVE_BENEATH magic links: /proc/{self,thread-self,pid}/
     * {cwd,exe,fd/N} must not escape the dirfd scope, even when subsequent
     * components return inside it.  RESOLVE_NO_MAGICLINKS still yields
     * ELOOP; RESOLVE_IN_ROOT and an unscoped open keep their behavior. */
    if (sc6(49, (long)"/", 0, 0, 0, 0, 0) != 0) fail(47);
    long mpfd = sc6(56, -100, (long)"/proc", 0x200000 | 0x4000, 0, 0, 0);
    if (mpfd < 0) fail(48);
    long mrfd = sc6(56, -100, (long)"/", 0x200000 | 0x4000, 0, 0, 0);
    if (mrfd < 0) fail(49);
    long mpid = sc6(172, 0, 0, 0, 0, 0, 0);
    if (mpid <= 0) fail(50);
    {
        char p[256];
        long n, r;
        n = app(p, 0, "self/cwd/proc/self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(51);
        n = app(p, 0, "thread-self/cwd/proc/self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(52);
        n = 0; n = appnum(p, n, mpid);
        n = app(p, n, "/cwd/proc/self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(53);
        n = app(p, 0, "self/fd/"); n = appnum(p, n, mrfd);
        n = app(p, n, "/proc/self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(54);
        n = app(p, 0, "thread-self/fd/"); n = appnum(p, n, mrfd);
        n = app(p, n, "/proc/self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(55);
        n = 0; n = appnum(p, n, mpid);
        n = app(p, n, "/fd/"); n = appnum(p, n, mrfd);
        n = app(p, n, "/proc/self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(56);
        n = app(p, 0, "self/cwd"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(57);
        n = app(p, 0, "thread-self/cwd"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(58);
        n = 0; n = appnum(p, n, mpid);
        n = app(p, n, "/cwd"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(59);
        n = app(p, 0, "self/fd/"); n = appnum(p, n, mrfd); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(60);
        n = app(p, 0, "self/exe"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(61);
        n = app(p, 0, "thread-self/exe"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(62);
        n = 0; n = appnum(p, n, mpid);
        n = app(p, n, "/exe"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r >= 0) sc6(57, r, 0, 0, 0, 0, 0);
        if (r != -18) fail(63);
        n = app(p, 0, "self/cwd"); p[n] = 0;
        if (open2b(mpfd, p, 0x0a) != -40) fail(64);
        n = app(p, 0, "self/cwd/proc/self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x10);
        if (r < 0) fail(65);
        sc6(57, r, 0, 0, 0, 0, 0);
        n = app(p, 0, "self/cwd"); p[n] = 0;
        r = open2b(mpfd, p, 0);
        if (r < 0) fail(66);
        sc6(57, r, 0, 0, 0, 0, 0);
        n = app(p, 0, "self/status"); p[n] = 0;
        r = open2b(mpfd, p, 0x08);
        if (r < 0) fail(67);
        sc6(57, r, 0, 0, 0, 0, 0);
    }
    sc6(57, mrfd, 0, 0, 0, 0, 0);
    sc6(57, mpfd, 0, 0, 0, 0, 0);
    /* memfd + execveat(AT_EMPTY_PATH): copy the whole ELF, not one 4K chunk */
    long pfd = sc6(56, -100, (long)"/work/payload", 0, 0, 0, 0);
    if (pfd < 0) fail(11);
    long mfd = sc6(279, (long)"payload", 0, 0, 0, 0, 0);
    if (mfd < 0) fail(13);
    long total = 0;
    for (;;) {
        long n = sc6(63, pfd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n < 0) fail(14);
        if (n == 0) break;
        if (sc6(64, mfd, (long)buf, n, 0, 0, 0) != n) fail(15);
        total += n;
    }
    if (total <= 0) fail(12);
    sc6(57, pfd, 0, 0, 0, 0, 0);
    argv[0] = "payload"; argv[1] = 0;
    envp[0] = "PATH=/bin"; envp[1] = 0;
    sc6(281, mfd, (long)"", (long)argv, (long)envp, 0x1000, 0);
    fail(16);
}
EOF

cat > "$TD/scm.c" <<'EOF'
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
struct iov { void *base; unsigned long len; };
struct msghdr {
    void *name; int namelen; int pad;
    struct iov *iov; unsigned long iovlen;
    void *control; unsigned long controllen; int flags; int pad2;
};
static int sv[2];
static char rx_byte;
static char cbuf[64];
static struct iov iov;
static struct msghdr msg;
static int status;
static int child_exec(void) {
    sc6(57, sv[0], 0, 0, 0, 0, 0);
    rx_byte = 0;
    for (int i = 0; i < 64; i++) cbuf[i] = 0;
    iov.base = &rx_byte; iov.len = 1;
    msg.name = 0; msg.namelen = 0; msg.pad = 0;
    msg.iov = &iov; msg.iovlen = 1;
    msg.control = cbuf; msg.controllen = sizeof(cbuf);
    msg.flags = 0; msg.pad2 = 0;
    long r = sc6(212, sv[1], (long)&msg, 0, 0, 0, 0);
    if (r <= 0) return r == 0 ? 100 : (int)(-r);
    int fd = -1;
    /* SCM_RIGHTS control message: len=20, level=SOL_SOCKET, type=1, fd */
    if (cbuf[8] == 1 && cbuf[9] == 0 && cbuf[10] == 0 && cbuf[11] == 0 &&
        cbuf[12] == 1 && cbuf[13] == 0 && cbuf[14] == 0 && cbuf[15] == 0) {
        for (int i = 0; i < 4; i++)
            ((char *)&fd)[i] = cbuf[16 + i];
    }
    long tr = fd >= 0 ? sc6(46, fd, 1, 0, 0, 0, 0) : -1;
    return tr == -30 ? 0 : 42;
}
void _start(void) {
    if (sc6(199, 1, 1, 0, (long)sv, 0, 0) < 0) sc6(94, 51, 0, 0, 0, 0, 0);
    long pid = sc6(220, 17, 0, 0, 0, 0, 0);
    if (pid < 0) sc6(94, 52, 0, 0, 0, 0, 0);
    if (pid == 0) sc6(94, child_exec(), 0, 0, 0, 0, 0);
    sc6(57, sv[1], 0, 0, 0, 0, 0);
    long fd = sc6(56, -100, (long)"/work/ro/ro.txt", 0, 0, 0, 0);
    if (fd < 0) sc6(94, 53, 0, 0, 0, 0, 0);
    /* Rename through the writable alias so the fd no longer resolves via RO. */
    if (sc6(276, -100, (long)"/work/rw/ro.txt", -100,
            (long)"/work/moved/moved.txt", 0, 0) < 0)
        sc6(94, 54, 0, 0, 0, 0, 0);
    for (int i = 0; i < 64; i++) cbuf[i] = 0;
    *(unsigned long *)(cbuf + 0) = 20;
    *(int *)(cbuf + 8) = 1;
    *(int *)(cbuf + 12) = 1;
    *(int *)(cbuf + 16) = (int)fd;
    char byte = 'x';
    iov.base = &byte; iov.len = 1;
    msg.name = 0; msg.namelen = 0; msg.pad = 0;
    msg.iov = &iov; msg.iovlen = 1;
    msg.control = cbuf; msg.controllen = 20;
    msg.flags = 0; msg.pad2 = 0;
    if (sc6(211, sv[0], (long)&msg, 0, 0, 0, 0) < 0) sc6(94, 55, 0, 0, 0, 0, 0);
    long w = sc6(260, pid, (long)&status, 0, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (w != pid) sc6(94, 56, 0, 0, 0, 0, 0);
    int code = (status >> 8) & 0xff;
    sc6(94, code, 0, 0, 0, 0, 0);
}
EOF


cat > "$TD/devprobe.c" <<'EOF'
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
static char buf[4096];
static int has(const char *b, long n, const char *w) {
    for (long i = 0; i < n; i++) {
        long j = 0;
        while (w[j]) { if (i + j >= n || b[i + j] != w[j]) break; j++; }
        if (!w[j]) return 1;
    }
    return 0;
}
static int has_name(long fd, const char *w) {
    sc6(62, fd, 0, 0, 0, 0, 0);
    int found = 0;
    for (;;) {
        long n = sc6(61, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n <= 0) break;
        for (long o = 0; o + 19 < n;) {
            long rl = *(unsigned short *)(buf + o + 16);
            if (rl < 20 || o + rl > n) break;
            if (has(buf + o + 19, rl - 19, w) && buf[o + 19 + 0] == w[0]) {
                long k = 0; while (w[k] && buf[o + 19 + k] == w[k]) k++;
                if (!w[k] && buf[o + 19 + k] == 0) found = 1;
            }
            o += rl;
        }
    }
    return found;
}
void _start(void) {
    long fd = sc6(56, -100, (long)"/dev", 040000, 0, 0, 0);
    if (fd < 0) sc6(94, 2, 0, 0, 0, 0, 0);
    if (!has_name(fd, "null")) sc6(94, 3, 0, 0, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    long fd2 = sc6(56, -100, (long)"/dev", 040000, 0, 0, 0);
    if (fd2 < 0) sc6(94, 2, 0, 0, 0, 0, 0);
    if (!has_name(fd2, "urandom")) sc6(94, 4, 0, 0, 0, 0, 0);
    sc6(57, fd2, 0, 0, 0, 0, 0);
    long n = sc6(56, -100, (long)"/dev/null", 2, 0, 0, 0);
    if (n < 0) sc6(94, 5, 0, 0, 0, 0, 0);
    sc6(57, n, 0, 0, 0, 0, 0);
    /* Shell redirections commonly O_CREAT|O_TRUNC /dev/null; with a rootfs
     * /dev directory present this must still target the host device, not
     * create a regular file in the rootfs. */
    long cn = sc6(56, -100, (long)"/dev/null", 0x241, 0644, 0, 0);
    if (cn < 0) sc6(94, 7, 0, 0, 0, 0, 0);
    if (sc6(64, cn, (long)"x", 1, 0, 0, 0) != 1) sc6(94, 8, 0, 0, 0, 0, 0);
    sc6(57, cn, 0, 0, 0, 0, 0);
    if (sc6(56, -100, (long)"/dev/no-such-device", 0, 0, 0, 0) >= 0) sc6(94, 6, 0, 0, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
}
EOF

cat > "$TD/absprobe.c" <<'EOF'
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
struct sa { unsigned short fam; char path[108]; };
void _start(void) {
    struct sa a;
    a.fam = 1;
    a.path[0] = 0;
    const char *nm = "fp_abs_guard";
    for (int i = 0; nm[i]; i++) a.path[1 + i] = nm[i];
    long fd = sc6(198, 1, 1, 0, 0, 0, 0);
    if (fd < 0) sc6(94, 2, 0, 0, 0, 0, 0);
    long r = sc6(200, fd, (long)&a, 3 + 12, 0, 0, 0);
    if (r < 0) sc6(94, 3, 0, 0, 0, 0, 0);
    struct sa got;
    unsigned int gl = sizeof(got);
    if (sc6(204, fd, (long)&got, (long)&gl, 0, 0, 0) < 0) sc6(94, 4, 0, 0, 0, 0, 0);
    if (gl != 3 + 12 || got.path[0] != 0) sc6(94, 5, 0, 0, 0, 0, 0);
    for (int i = 0; i < 12; i++) if (got.path[1 + i] != nm[i]) sc6(94, 6, 0, 0, 0, 0, 0);
    if (sc6(201, fd, 1, 0, 0, 0, 0) < 0) sc6(94, 9, 0, 0, 0, 0, 0);
    long cf = sc6(198, 1, 1, 0, 0, 0, 0);
    if (cf < 0) sc6(94, 7, 0, 0, 0, 0, 0);
    long cr = sc6(203, cf, (long)&a, 3 + 12, 0, 0, 0);
    if (cr < 0) sc6(94, 20 + (int)(-cr), 0, 0, 0, 0, 0);
    sc6(57, cf, 0, 0, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    /* Autobind on an unbound AF_UNIX datagram socket must produce a tagged
     * guest-visible auto-* name (not an untagged host autobind name). */
    struct sa sink;
    sink.fam = 1;
    sink.path[0] = 0;
    const char *sn = "fp_abs_sink";
    for (int i = 0; sn[i]; i++) sink.path[1 + i] = sn[i];
    long sk = sc6(198, 1, 2, 0, 0, 0, 0);
    long snd = sc6(198, 1, 2, 0, 0, 0, 0);
    if (sk < 0 || snd < 0) sc6(94, 21, 0, 0, 0, 0, 0);
    if (sc6(200, sk, (long)&sink, 3 + 10, 0, 0, 0) < 0) sc6(94, 22, 0, 0, 0, 0, 0);
    char one = 'x';
    if (sc6(206, snd, (long)&one, 1, 0, (long)&sink, 3 + 10) != 1) sc6(94, 23, 0, 0, 0, 0, 0);
    struct sa auto_got;
    unsigned int agl = sizeof(auto_got);
    if (sc6(204, snd, (long)&auto_got, (long)&agl, 0, 0, 0) < 0) sc6(94, 24, 0, 0, 0, 0, 0);
    if (agl <= 3 || auto_got.path[0] != 0) sc6(94, 25, 0, 0, 0, 0, 0);
    if (auto_got.path[1] != 'a' || auto_got.path[2] != 'u' ||
        auto_got.path[3] != 't' || auto_got.path[4] != 'o' ||
        auto_got.path[5] != '-') sc6(94, 26, 0, 0, 0, 0, 0);
    long snd2 = sc6(198, 1, 2, 0, 0, 0, 0);
    if (snd2 < 0) sc6(94, 27, 0, 0, 0, 0, 0);
    if (sc6(206, snd2, (long)&one, 1, 0, (long)&auto_got, (long)agl) != 1) sc6(94, 28, 0, 0, 0, 0, 0);
    sc6(57, snd2, 0, 0, 0, 0, 0);
    sc6(57, snd, 0, 0, 0, 0, 0);
    sc6(57, sk, 0, 0, 0, 0, 0);

    /* recvmsg with a small guest name buffer must report the full translated
     * guest address length, never a truncated tagged host prefix. */
    struct sa rsa;
    rsa.fam = 1;
    rsa.path[0] = 0;
    const char *rn = "fp_abs_recv";
    for (int i = 0; rn[i]; i++) rsa.path[1 + i] = rn[i];
    long rsrv = sc6(198, 1, 2, 0, 0, 0, 0);
    long rcli = sc6(198, 1, 2, 0, 0, 0, 0);
    if (rsrv < 0 || rcli < 0) sc6(94, 31, 0, 0, 0, 0, 0);
    if (sc6(200, rsrv, (long)&rsa, 3 + 11, 0, 0, 0) < 0) sc6(94, 32, 0, 0, 0, 0, 0);
    struct sa csa;
    csa.fam = 1;
    csa.path[0] = 0;
    const char *cn = "fp_abs_from";
    for (int i = 0; cn[i]; i++) csa.path[1 + i] = cn[i];
    if (sc6(200, rcli, (long)&csa, 3 + 11, 0, 0, 0) < 0) sc6(94, 33, 0, 0, 0, 0, 0);
    if (sc6(206, rcli, (long)&one, 1, 0, (long)&rsa, 3 + 11) != 1) sc6(94, 34, 0, 0, 0, 0, 0);
    struct { void *base; unsigned long len; } iov = { &one, 1 };
    struct { void *name; unsigned int namelen; unsigned int pad0; void *iov; unsigned long iovlen; void *ctl; unsigned long ctllen; int flags; int pad1; } msg;
    char small[4] = {0, 0, 0, 0};
    msg.name = small;
    msg.namelen = 4;
    msg.pad0 = 0;
    msg.iov = &iov;
    msg.iovlen = 1;
    msg.ctl = 0;
    msg.ctllen = 0;
    msg.flags = 0;
    msg.pad1 = 0;
    if (sc6(212, rsrv, (long)&msg, 0, 0, 0, 0) < 0) sc6(94, 35, 0, 0, 0, 0, 0);
    if (msg.namelen != 3 + 11) sc6(94, 36, 0, 0, 0, 0, 0);
    if (small[0] != 1 || small[1] != 0 || small[2] != 0 || small[3] != 'f')
        sc6(94, 37, 0, 0, 0, 0, 0);
    sc6(57, rcli, 0, 0, 0, 0, 0);
    sc6(57, rsrv, 0, 0, 0, 0, 0);

    /* Explicit family-only bind(addrlen == 2) is Linux's autobind request;
     * under isolation it must receive a tagged guest-visible abstract name. */
    long ab = sc6(198, 1, 2, 0, 0, 0, 0);
    if (ab < 0) sc6(94, 41, 0, 0, 0, 0, 0);
    a.fam = 1;
    if (sc6(200, ab, (long)&a, 2, 0, 0, 0) < 0) sc6(94, 42, 0, 0, 0, 0, 0);
    unsigned int abl = sizeof(got);
    got.path[0] = 7;
    if (sc6(204, ab, (long)&got, (long)&abl, 0, 0, 0) < 0) sc6(94, 43, 0, 0, 0, 0, 0);
    if (abl <= 3 || got.path[0] != 0) sc6(94, 44, 0, 0, 0, 0, 0);
    if (got.path[1] != 'a' || got.path[2] != 'u' || got.path[3] != 't' ||
        got.path[4] != 'o' || got.path[5] != '-') sc6(94, 45, 0, 0, 0, 0, 0);
    sc6(57, ab, 0, 0, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
}
EOF

cat > "$TD/snapprobe.c" <<'EOF'
static inline long sc(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}
void _start(void) {
    long f = sc(56, -100, (long)"/work/snapfile", 0x241, 0644);
    if (f < 0) sc(94, 1, 0, 0, 0);
    sc(64, f, (long)"snap\n", 5, 0);
    sc(57, f, 0, 0, 0);
    sc(94, 0, 0, 0, 0);
}
EOF

cat > "$TD/shmprobe.c" <<'EOF'
static inline long sc(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}
void _start(void) {
    long f = sc(56, -100, (long)"/dev/shm/shmleak", 0x241, 0600);
    if (f < 0) sc(94, 1, 0, 0, 0);
    if (sc(64, f, (long)"shm\n", 4, 0) != 4) sc(94, 2, 0, 0, 0);
    sc(57, f, 0, 0, 0);
    sc(94, 0, 0, 0, 0);
}
EOF

cat > "$TD/ovprobe.c" <<'EOF'
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
static void die(void) { sc6(94, 1, 0, 0, 0, 0, 0); }
static void put(const char *p, const char *data, long flags) {
    long f = sc6(56, -100, (long)p, flags, 0644, 0, 0);
    if (f < 0) die();
    long n = 0; while (data[n]) n++;
    if (sc6(64, f, (long)data, n, 0, 0, 0) != n) die();
    sc6(57, f, 0, 0, 0, 0, 0);
}
void _start(void) {
    put("/work/newfile", "n\n", 0x241);              /* A */
    put("/work/sub/file", "x", 0x201);               /* M (copy-up) */
    if (sc6(35, -100, (long)"/work/todelete", 0, 0, 0, 0) < 0) die(); /* D */
    if (sc6(35, -100, (long)"/od/child", 0, 0, 0, 0) < 0) die();
    if (sc6(35, -100, (long)"/od", 0x200, 0, 0, 0) < 0) die();         /* rmdir */
    if (sc6(34, -100, (long)"/od", 0755, 0, 0, 0) < 0) die();         /* mkdirat */
    put("/od/newchild", "c\n", 0x241);               /* A under opaque */
    sc6(94, 0, 0, 0, 0, 0, 0);
}
EOF

cat > "$TD/longsock.c" <<'EOF'
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
struct sa { unsigned short fam; char path[108]; };
static const char gp[] = "/work/@LONGDIR@/s";
static void fail(long code) { sc6(94, code, 0, 0, 0, 0, 0); }
void _start(void) {
    struct sa a;
    a.fam = 1;
    unsigned int n = 0;
    while (gp[n]) { a.path[n] = gp[n]; n++; }
    a.path[n] = 0;
    if (n <= 90) fail(1);
    long fd = sc6(198, 1, 1, 0, 0, 0, 0);
    if (fd < 0) fail(2);
    long r = sc6(200, fd, (long)&a, 3 + n, 0, 0, 0);
    if (r < 0) fail(10 + (int)(-r > 20 ? 20 : -r));
    struct sa got;
    unsigned int gl = sizeof(got);
    if (sc6(204, fd, (long)&got, (long)&gl, 0, 0, 0) < 0) fail(3);
    if (gl != 3 + n) fail(4);
    for (unsigned int i = 0; i < n; i++) if (got.path[i] != gp[i]) fail(5);
    if (sc6(201, fd, 4, 0, 0, 0, 0) < 0) fail(6);
    /* Connect from a second process after bind: the short alias must remain
     * valid without any inherited /proc/self/fd pin. */
    long pid = sc6(220, 17, 0, 0, 0, 0, 0);
    if (pid < 0) fail(7);
    if (pid == 0) {
        long cf = sc6(198, 1, 1, 0, 0, 0, 0);
        if (cf < 0) fail(8);
        long cr = sc6(203, cf, (long)&a, 3 + n, 0, 0, 0);
        if (cr < 0) fail(30 + (int)(-cr > 20 ? 20 : -cr));
        sc6(57, cf, 0, 0, 0, 0, 0);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    long st = 0;
    long w = sc6(260, pid, (long)&st, 0, 0, 0, 0);
    if (w != pid || st != 0) fail(9);
    sc6(57, fd, 0, 0, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
}
EOF
sed -i "s|@LONGDIR@|$LONGDIR|g" "$TD/longsock.c"

cat > "$TD/rawclone.c" <<'EOF'
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
static void out(const char *s, long n) { sc6(64, 1, (long)s, n, 0, 0, 0); }
void _start(void) {
    long stack = sc6(222, 0, 65536, 3, 0x22, -1, 0);
    if (stack < 0) sc6(94, 1, 0, 0, 0, 0, 0);
    long r = sc6(220, 0x100 | 0x4000 | 17, (stack + 65536) & ~15L, 0, 0, 0, 0);
    if (r < 0) sc6(94, 2, 0, 0, 0, 0, 0);
    if (r == 0) { out("CHILD_OK\n", 9); sc6(94, 0, 0, 0, 0, 0, 0); }
    long st = 0;
    if (sc6(260, r, (long)&st, 0, 0, 0, 0) != r || st != 0) sc6(94, 3, 0, 0, 0, 0, 0);
    out("PARENT_OK\n", 10);
    sc6(94, 0, 0, 0, 0, 0, 0);
}
EOF

CFLAGS="-O2 -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker"
$CC $CFLAGS "$TD/payload.c" -o "$TD/root/work/payload" || exit 2
$CC $CFLAGS "$TD/probe.c" -o "$TD/root/work/probe" || exit 2
$CC $CFLAGS "$TD/scm.c" -o "$TD/root/work/scm" || exit 2
$CC $CFLAGS "$TD/devprobe.c" -o "$TD/root/work/devprobe" || exit 2
$CC $CFLAGS "$TD/absprobe.c" -o "$TD/root/work/absprobe" || exit 2
$CC $CFLAGS "$TD/snapprobe.c" -o "$TD/root/work/snapprobe" || exit 2
$CC $CFLAGS "$TD/ovprobe.c" -o "$TD/root/work/ovprobe" || exit 2
$CC $CFLAGS "$TD/shmprobe.c" -o "$TD/root/work/shmprobe" || exit 2
$CC $CFLAGS "$TD/longsock.c" -o "$TD/root/work/longsock" || exit 2
$CC $CFLAGS "$TD/rawclone.c" -o "$TD/root/work/rawclone" || exit 2
out=$("$FP" -r "$TD/root" -b /dev -b /proc \
        -b "$TD/rohost:/work/ro:ro" -b "$TD/bindhost:/work/bind" \
        -w /work /work/probe 2>"$TD/probe.err")
rc=$?
if [ "$rc" -ne 0 ] || [ "$out" != "MEMFD_OK" ]; then
    cat "$TD/probe.err" >&2
    echo "compat_matrix: failed (rc=$rc): $out" >&2
    exit 1
fi
scm_out=$("$FP" -r "$TD/root" -b /dev -b /proc \
        -b "$TD/rohost:/work/ro:ro" -b "$TD/rohost:/work/rw" \
        -b "$TD/movedhost:/work/moved" -w /work \
        /work/scm 2>"$TD/scm.err")
scm_rc=$?
if [ "$scm_rc" -ne 0 ]; then
    cat "$TD/scm.err" >&2
    echo "compat_matrix: SCM_RIGHTS RO probe failed (rc=$scm_rc): $scm_out" >&2
    exit 1
fi

dev_out=$("$FP" -r "$TD/root" -w /work /work/devprobe 2>"$TD/devprobe.err")
dev_rc=$?
if [ "$dev_rc" -ne 0 ] || [ -e "$TD/root/dev/null" ]; then
    cat "$TD/devprobe.err" >&2
    echo "compat_matrix: dev whitelist probe failed (rc=$dev_rc)" >&2
    exit 1
fi
abs_out=$("$FP" --isolate-abstract-sockets -r "$TD/root" -b /dev -b /proc -w /work /work/absprobe 2>"$TD/absprobe.err")
abs_rc=$?
if [ "$abs_rc" -ne 0 ]; then
    cat "$TD/absprobe.err" >&2
    echo "compat_matrix: isolated abstract socket probe failed (rc=$abs_rc)" >&2
    exit 1
fi
snap_out=$("$FP" --ephemeral --diff -r "$TD/root" -w /work /work/snapprobe 2>"$TD/snapprobe.err")
snap_rc=$?
if [ "$snap_rc" -ne 0 ] || [ "$snap_out" != "A work/snapfile" ] || [ -e "$TD/root/work/snapfile" ]; then
    cat "$TD/snapprobe.err" >&2
    echo "compat_matrix: ephemeral snapshot probe failed (rc=$snap_rc out=$snap_out)" >&2
    exit 1
fi
mkdir -p "$TD/upper"
upper_rc=0
"$FP" --upper="$TD/upper" -r "$TD/root" -w /work /work/snapprobe 2>"$TD/upper.err" || upper_rc=$?
if [ "$upper_rc" -ne 0 ] || [ ! -f "$TD/upper/work/snapfile" ]; then
    cat "$TD/upper.err" >&2
    echo "compat_matrix: upper snapshot probe failed (rc=$upper_rc)" >&2
    exit 1
fi
mkdir -p "$TD/root/od"
printf 'gone\n' > "$TD/root/work/todelete"
printf 'child\n' > "$TD/root/od/child"
ov_out=$("$FP" --overlay --ephemeral --diff -r "$TD/root" -w /work /work/ovprobe 2>"$TD/ovprobe.err")
ov_rc=$?
ov_ok=1
for want in "A work/newfile" "M work/sub/file" "D work/todelete" "D od/child" "A od/newchild"; do
    printf '%s\n' "$ov_out" | grep -Fxq "$want" || ov_ok=0
done
case "$ov_out" in *".fp-wh"*) ov_ok=0 ;; esac
if printf '%s\n' "$ov_out" | grep -Fxq "D locked"; then ov_ok=0; fi
if printf '%s\n' "$ov_out" | grep -Fxq "D work/sub/file"; then ov_ok=0; fi
if printf '%s\n' "$ov_out" | grep -Fxq "M locked"; then ov_ok=0; fi
if [ "$ov_rc" -ne 0 ] || [ "$ov_ok" != 1 ] ||
   [ ! -f "$TD/root/work/todelete" ] || [ -e "$TD/root/work/newfile" ] ||
   [ "$(cat "$TD/root/work/sub/file")" != "data" ]; then
    cat "$TD/ovprobe.err" >&2
    echo "compat_matrix: ephemeral overlay --diff probe failed (rc=$ov_rc out=$ov_out)" >&2
    exit 1
fi
mkdir -p "$TD/ovupper"
ov2_out=$("$FP" --overlay="$TD/ovupper" --diff -r "$TD/root" -w /work /work/ovprobe 2>"$TD/ovprobe2.err")
ov2_rc=$?
ov2_ok=1
for want in "A work/newfile" "M work/sub/file" "D work/todelete" "D od/child" "A od/newchild"; do
    printf '%s\n' "$ov2_out" | grep -Fxq "$want" || ov2_ok=0
done
if [ "$ov2_rc" -ne 0 ] || [ "$ov2_ok" != 1 ]; then
    cat "$TD/ovprobe2.err" >&2
    echo "compat_matrix: persistent overlay --diff probe failed (rc=$ov2_rc out=$ov2_out)" >&2
    exit 1
fi
shm_out=$("$FP" --ephemeral --diff -r "$TD/root" -w /work /work/shmprobe 2>"$TD/shmprobe.err")
shm_rc=$?
if [ "$shm_rc" -ne 0 ] || [ -n "$shm_out" ] ||
   [ -e "$TD/root/dev/shm/shmleak" ]; then
    cat "$TD/shmprobe.err" >&2
    echo "compat_matrix: shm snapshot probe failed (rc=$shm_rc out=$shm_out)" >&2
    exit 1
fi
mkdir -p "$TD/hostdev/shm"
"$FP" --ephemeral -r "$TD/root" -b "$TD/hostdev:/dev" -w /work /work/shmprobe \
    >/dev/null 2>"$TD/shmbind.err" || {
    cat "$TD/shmbind.err" >&2
    echo "compat_matrix: explicit /dev bind shm probe failed" >&2
    exit 1
}
if [ ! -f "$TD/hostdev/shm/shmleak" ]; then
    echo "compat_matrix: explicit /dev bind did not take precedence for /dev/shm" >&2
    exit 1
fi
noc_out=$("$FP" --no-android-compat --ephemeral --diff -r "$TD/root" -w /work /work/shmprobe 2>"$TD/nocompat.err")
noc_rc=$?
if [ "$noc_rc" -ne 0 ] || [ "$noc_out" != "A dev/shm/shmleak" ] ||
   [ -e "$TD/root/dev/shm/shmleak" ]; then
    cat "$TD/nocompat.err" >&2
    echo "compat_matrix: --no-android-compat shm snapshot failed (rc=$noc_rc out=$noc_out)" >&2
    exit 1
fi
ln -s "$TD/root" "$TD/upper-link"
overlap_rc=0
"$FP" --upper="$TD/upper-link/new" -r "$TD/root" -w /work /work/snapprobe >/dev/null 2>&1 || overlap_rc=$?
if [ "$overlap_rc" -ne 2 ] || [ -e "$TD/root/new" ]; then
    echo "compat_matrix: overlapping --upper was not rejected (rc=$overlap_rc)" >&2
    exit 1
fi
rel_rc=0
( cd "$TD" && "$FP" --upper=root/relnew -r root -w /work /work/snapprobe >/dev/null 2>&1 ) || rel_rc=$?
if [ "$rel_rc" -ne 2 ] || [ -e "$TD/root/relnew" ]; then
    echo "compat_matrix: relative-rootfs overlapping --upper was not rejected (rc=$rel_rc)" >&2
    exit 1
fi
long_rc=0
"$FP" -r "$TD/root" -w /work /work/longsock 2>"$TD/longsock.err" || long_rc=$?
if [ "$long_rc" -ne 0 ]; then
    cat "$TD/longsock.err" >&2
    echo "compat_matrix: long pathname AF_UNIX probe failed (rc=$long_rc)" >&2
    exit 1
fi
clone_out=$("$FP" -r "$TD/root" -b /dev -b /proc -w /work /work/rawclone 2>"$TD/rawclone.err")
clone_rc=$?
if [ "$clone_rc" -ne 0 ] || ! printf '%s\n' "$clone_out" | grep -qx CHILD_OK ||
   ! printf '%s\n' "$clone_out" | grep -qx PARENT_OK; then
    cat "$TD/rawclone.err" >&2
    echo "compat_matrix: explicit-stack clone probe failed (rc=$clone_rc): $clone_out" >&2
    exit 1
fi
if ls "$TD/tmp"/.fp-ux-* >/dev/null 2>&1; then
    echo "compat_matrix: private AF_UNIX alias directory was not cleaned up" >&2
    exit 1
fi
echo "COMPAT_MATRIX_OK"
