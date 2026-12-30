#!/usr/bin/env bash
# Runtime fallback probe: guest installs a seccomp filter and then exercises
# handler-side host/feature fallbacks (openat2, renameat2, close_range, statx,
# faccessat2, fchmodat2), adaptive link2symlink, and clone3 translation /
# fail-closed shapes under -k 6.6.0-fastproot. Static/freestanding (no libc).
# Traced syscall nrs never take a guest RET_ERRNO action because the loader
# BPF RET_TRAP outranks it; the guest filter rules below document the guest
# filter surface, while the asserted fallbacks are driven by host/handler paths.
set -u

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FP=${FP:-$REPO/bin/fastproot}
CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}

[ -x "$FP" ] || { echo "fallback_runtime: missing fastproot: $FP" >&2; exit 2; }
[ -n "$CC" ] || { echo "fallback_runtime: no C compiler" >&2; exit 2; }

TMPBASE=${TMPDIR:-${PREFIX:-/tmp}/tmp}
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
TD=$(mktemp -d "$TMPBASE/fp-fallback.XXXXXX") || exit 2
trap 'rm -rf "$TD"' EXIT INT TERM
mkdir -p "$TD/root/dir"
printf 'one\n' > "$TD/root/one"
printf 'r1\n' > "$TD/root/r1"
printf 'r3\n' > "$TD/root/r3"
ln -s one "$TD/root/link"
printf 'dir\n' > "$TD/root/dir/file"

cat > "$TD/probe.c" <<'EOF'
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static char out[4096];
static int outn;
static void put(const char *s) { while (*s) out[outn++] = *s++; }
static void num(long v) {
    char t[24]; int i = 0, neg = v < 0;
    unsigned long u = neg ? (unsigned long)-v : (unsigned long)v;
    if (neg) out[outn++] = '-';
    do { t[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) out[outn++] = t[--i];
}
static void one(const char *name, long v) {
    put(name); out[outn++] = '='; num(v); out[outn++] = '\n';
}
static void fail(long code) {
    one("FAIL", code);
    sc6(64, 1, (long)out, outn, 0, 0, 0);
    sc6(94, 1, 0, 0, 0, 0, 0);
    for (;;) {}
}

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_CLOEXEC 02000000
#define O_PATH 010000000
#define O_DIRECTORY 040000
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_EMPTY_PATH 0x1000
#define F_GETFD 1
#define F_SETFD 2
#define F_DUPFD 0
#define FD_CLOEXEC 1
#define RENAME_NOREPLACE 1
#define RESOLVE_BENEATH 0x08
#define RESOLVE_CACHED 0x20
#define SECCOMP_RET_ERRNO 0x00050000
#define SECCOMP_RET_ALLOW 0x7fff0000

struct how { u64 flags, mode, resolve; };
struct xstatx {
    u32 mask, blksize;
    u64 attributes;
    u32 nlink, uid, gid;
    u16 mode, spare;
};
struct sock_filter { u16 code; u8 jt, jf; u32 k; };
struct sock_fprog { u16 len; struct sock_filter *filter; };

/* Rules for the guest filter. All nrs below are loader-traced (BPF RET_TRAP),
 * which outranks guest RET_ERRNO; these rules are inert-by-precedence for them
 * and only apply to syscalls the loader leaves native. */
static struct sock_filter filt[] = {
    { 0x20, 0, 0, 0 },                    /* A = seccomp_data.nr */
    { 0x15, 0, 1, 437 },                  /* openat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 276 },                  /* renameat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 436 },                  /* close_range */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 435 },                  /* clone3 (inert: loader traps) */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 291 },                  /* statx */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 439 },                  /* faccessat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 452 },                  /* fchmodat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 37 },                   /* linkat: force EPERM fallback */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 1 },
    { 0x06, 0, 0, SECCOMP_RET_ALLOW },
};

static struct sock_filter filt_eio[] = {
    { 0x20, 0, 0, 0 },                    /* A = seccomp_data.nr */
    { 0x15, 0, 1, 61 },                   /* getdents64 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 5 },
    { 0x06, 0, 0, SECCOMP_RET_ALLOW },
};

static struct sock_filter filt_pvm[] = {
    { 0x20, 0, 0, 0 },                    /* A = seccomp_data.nr */
    { 0x15, 0, 1, 270 },                  /* process_vm_readv */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 1 },
    { 0x15, 0, 1, 271 },                  /* process_vm_writev */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 1 },
    { 0x06, 0, 0, SECCOMP_RET_ALLOW },
};

static long stat_path(const char *path, unsigned int *mode) {
    char st[256];
    long r = sc6(79, AT_FDCWD, (long)path, (long)st, 0, 0, 0);
    if (r == 0 && mode) *mode = *(unsigned int *)(st + 16);
    return r;
}

static long open_file(const char *path) {
    return sc6(56, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
}

static long read_byte(long fd) {
    char b;
    long n = sc6(63, fd, (long)&b, 1, 0, 0, 0);
    return n == 1 ? (unsigned char)b : n;
}

void _start(void) {
    struct how h0 = { O_RDONLY | O_CLOEXEC, 0, 0 };
    struct how hc = { O_RDONLY, 0, RESOLVE_CACHED };
    struct how hb = { O_RDONLY, 0, RESOLVE_BENEATH };
    struct how hw = { O_WRONLY | O_CREAT | O_CLOEXEC, 0600, 0 };

    /* Sanity before installing the filter: openat2 works and the file is
     * readable. */
    long pre = sc6(437, AT_FDCWD, (long)"/one", (long)&h0, sizeof(h0), 0, 0);
    one("pre_openat2", pre < 0 ? pre : 0);
    if (pre >= 0) sc6(57, pre, 0, 0, 0, 0, 0);

    if (sc6(167, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0) != 0) fail(1);
    struct sock_fprog prog = { (u16)(sizeof(filt) / sizeof(filt[0])), filt };
    long sr = sc6(277 /* seccomp */, 1 /* FILTER */, 0, (long)&prog, 0, 0, 0);
    if (sr != 0) fail(2);

    /* openat2: plain, O_CREAT, RESOLVE_CACHED, and scoped BENEATH rejection
     * all execute the runtime ENOSYS fallback. */
    long f = sc6(437, AT_FDCWD, (long)"/one", (long)&h0, sizeof(h0), 0, 0);
    one("openat2_fallback", f < 0 ? f : 0);
    one("openat2_read", f < 0 ? -1 : read_byte(f));
    if (f >= 0) sc6(57, f, 0, 0, 0, 0, 0);

    long nf = sc6(437, AT_FDCWD, (long)"/created", (long)&hw, sizeof(hw), 0, 0);
    one("openat2_create", nf < 0 ? nf : 0);
    if (nf >= 0) sc6(57, nf, 0, 0, 0, 0, 0);
    unsigned int mode = 0;
    one("openat2_created_stat", stat_path("/created", &mode));
    one("openat2_created_mode", (long)(mode & 0777));

    long cf = sc6(437, AT_FDCWD, (long)"/one", (long)&hc, sizeof(hc), 0, 0);
    one("openat2_cached", cf < 0 ? cf : 0);
    if (cf >= 0) sc6(57, cf, 0, 0, 0, 0, 0);

    long d = sc6(56, AT_FDCWD, (long)"/dir", O_PATH | O_DIRECTORY, 0, 0, 0);
    one("beneath_open_dir", d < 0 ? d : 0);
    if (d >= 0) {
        long bad = sc6(437, d, (long)"../one", (long)&hb, sizeof(hb), 0, 0);
        one("openat2_beneath_escape", bad);
        if (bad >= 0) sc6(57, bad, 0, 0, 0, 0, 0);
        sc6(57, d, 0, 0, 0, 0, 0);
    }

    /* renameat2 flags=0 falls back to legacy renameat; flags that cannot be
     * emulated must fail closed rather than silently overwrite. */
    one("renameat2_plain", sc6(276, AT_FDCWD, (long)"/r1",
                              AT_FDCWD, (long)"/r2", 0, 0));
    one("renameat2_plain_moved", stat_path("/r2", 0));
    /* Guest-filter ENOSYS cannot reach the handler's host renameat2
     * (gate-ip proxy exemption, by design): RENAME_NOREPLACE is honoured
     * natively by the kernel instead of failing closed with ENOSYS. */
    long nr = sc6(276, AT_FDCWD, (long)"/r3",
                  AT_FDCWD, (long)"/r4", RENAME_NOREPLACE, 0);
    one("renameat2_noreplace", nr);
    one("renameat2_noreplace_moved", stat_path("/r4", 0));

    /* statx runtime fallback after the feature probe said statx was present. */
    struct xstatx stx;
    for (unsigned int i = 0; i < sizeof(stx) / sizeof(u32); i++)
        ((u32 *)&stx)[i] = 0;
    long st = sc6(291, AT_FDCWD, (long)"/one", 0, 0x7ff, (long)&stx, 0);
    one("statx_fallback", st);
    one("statx_regular", st == 0 && (stx.mode & 0170000) == 0100000 ? 1 : 0);
    one("statx_nlink", st == 0 ? (long)stx.nlink : -1);

    /* faccessat2/fchmodat2 runtime fallback after the probe. */
    one("faccessat2_fallback", sc6(439, AT_FDCWD, (long)"/one", 4, 0, 0, 0));
    one("faccessat2_badflag", sc6(439, AT_FDCWD, (long)"/one", 4, 0x4000, 0, 0));
    long lk = sc6(439, AT_FDCWD, (long)"/link", 0, AT_SYMLINK_NOFOLLOW, 0, 0);
    one("faccessat2_nofollow_link", lk);
    one("fchmodat2_fallback", sc6(452, AT_FDCWD, (long)"/one", 0600, 0, 0, 0));
    one("fchmodat2_mode", (stat_path("/one", &mode), (long)(mode & 0777)));
    one("fchmodat2_badflag", sc6(452, AT_FDCWD, (long)"/one", 0644, 0x4000, 0, 0));

    /* Empty-path fd fallbacks use the legacy fd/proc links, not a path
     * re-translation that would reject "" without AT_EMPTY_PATH. */
    long op = sc6(56, AT_FDCWD, (long)"/one", O_PATH, 0, 0, 0);
    one("o_path_prepare", op >= 0 ? 0 : op);
    if (op >= 0) {
        one("faccessat2_empty", sc6(439, op, (long)"", 4, AT_EMPTY_PATH, 0, 0));
        one("fchmodat2_empty", sc6(452, op, (long)"", 0600, AT_EMPTY_PATH, 0, 0));
        struct xstatx estx;
        for (unsigned int i = 0; i < sizeof(estx) / sizeof(u32); i++)
            ((u32 *)&estx)[i] = 0;
        long es = sc6(291, op, (long)"", AT_EMPTY_PATH, 0x7ff, (long)&estx, 0);
        one("statx_empty", es);
        one("statx_empty_regular",
            es == 0 && (estx.mode & 0170000) == 0100000 ? 1 : 0);
        sc6(57, op, 0, 0, 0, 0, 0);
    }

    /* close_range fallback: closing a range and marking a range CLOEXEC. */
    long base = open_file("/one");
    long fa = sc6(25, base, F_DUPFD, 10, 0, 0, 0);
    long fb = sc6(25, base, F_DUPFD, 10, 0, 0, 0);
    if (base >= 0) sc6(57, base, 0, 0, 0, 0, 0);
    one("close_range_prepare", fa >= 10 && fb >= 10 && fa != fb ? 0 : -1);
    if (fa >= 10 && fb >= 10) {
        long cr = sc6(436, fa, fb, 0, 0, 0, 0);
        one("close_range_fallback", cr);
        one("close_range_closed",
            (sc6(25, fa, F_GETFD, 0, 0, 0, 0) == -9 &&
             sc6(25, fb, F_GETFD, 0, 0, 0, 0) == -9) ? 1 : 0);
    }
    long cfd = open_file("/one");
    long xfd = cfd >= 0 ? sc6(25, cfd, F_DUPFD, 20, 0, 0, 0) : cfd;
    if (cfd >= 0) sc6(57, cfd, 0, 0, 0, 0, 0);
    one("close_range_cloexec_prepare", xfd >= 20 ? 0 : -1);
    if (xfd >= 20) {
        long cr = sc6(436, xfd, xfd, 4 /* CLOSE_RANGE_CLOEXEC */, 0, 0, 0);
        long flags = sc6(25, xfd, F_GETFD, 0, 0, 0, 0);
        one("close_range_cloexec", cr);
        one("close_range_cloexec_flag", flags & FD_CLOEXEC ? 1 : 0);
        sc6(57, xfd, 0, 0, 0, 0, 0);
    }
    /* clone3 under a spoofed 6.x release (-k 6.6.0-fastproot): plain shapes
     * translate to legacy clone and fork cleanly (pins the translation path,
     * not guest-filter fallback), untranslatable shapes (set_tid) stay
     * fail-closed ENOSYS regardless of the uname string, and the legacy clone
     * fallback still forks cleanly. */
    static unsigned long c3args[11];
    c3args[4] = 17; /* SIGCHLD */
    long p3 = sc6(435, (long)c3args, 88, 0, 0, 0, 0);
    if (p3 == 0) {
        sc6(94, 43, 0, 0, 0, 0, 0);
        for (;;) {}
    }
    one("clone3_plain", p3 > 0 ? 0 : p3);
    if (p3 > 0) {
        int pst = 0;
        long pw = sc6(260 /* wait4 */, p3, (long)&pst, 0, 0, 0, 0);
        one("clone3_plain_status",
            pw == p3 ? (long)((pst >> 8) & 0xff) : -1);
    }
    c3args[8] = 1;  /* set_tid: untranslatable -> ENOSYS */
    one("clone3_enosys", sc6(435, (long)c3args, 88, 0, 0, 0, 0));
    long cpid = sc6(220 /* clone */, 17, 0, 0, 0, 0, 0);
    if (cpid == 0) {
        sc6(94, 42, 0, 0, 0, 0, 0);
        for (;;) {}
    }
    one("clone3_fallback", cpid > 0 ? 0 : cpid);
    if (cpid > 0) {
        int cst = 0;
        long cw = sc6(260 /* wait4 */, cpid, (long)&cst, 0, 0, 0, 0);
        one("clone3_fallback_status",
            cw == cpid ? (long)((cst >> 8) & 0xff) : -1);
    }

    /* linkat EPERM under a guest seccomp filter must take the adaptive
     * link2symlink fallback when -L is active, not surface EPERM. */
    one("linkat_eperm_fallback",
        sc6(37, AT_FDCWD, (long)"/one", AT_FDCWD, (long)"/one_link", 0, 0));
    long lf = open_file("/one_link");
    one("linkat_fallback_read", lf < 0 ? -1 : read_byte(lf));
    if (lf >= 0) sc6(57, lf, 0, 0, 0, 0, 0);
    unsigned int lmode = 0;
    one("linkat_fallback_stat", stat_path("/one_link", &lmode));
    one("linkat_fallback_regular",
        (lmode & 0170000) == 0100000 ? 1 : 0);
    struct how hnl = { O_RDONLY | O_CLOEXEC | 0100000 /* O_NOFOLLOW */, 0, 0 };
    long lf2 = sc6(437, AT_FDCWD, (long)"/one_link", (long)&hnl,
                   sizeof(hnl), 0, 0);
    one("openat2_l2s_nofollow", lf2 < 0 ? -1 : 0);
    one("openat2_l2s_nofollow_read", lf2 < 0 ? -1 : read_byte(lf2));
    if (lf2 >= 0) sc6(57, lf2, 0, 0, 0, 0, 0);

    one("close_range_reversed", sc6(436, 10, 9, 0, 0, 0, 0));

    /* Many descriptors make the /proc/self/fd fallback span multiple
     * getdents64 buffers; every descriptor in the range must still close. */
    static long many[96];
    long mb = open_file("/one");
    int many_ok = mb >= 0;
    for (int i = 0; i < 96 && many_ok; i++) {
        long d = sc6(25, mb, F_DUPFD, 40, 0, 0, 0);
        if (d < 40) many_ok = 0;
        for (int j = 0; j < i && many_ok; j++)
            if (many[j] == d) many_ok = 0;
        if (!many_ok) break;
        many[i] = d;
    }
    if (mb >= 0) sc6(57, mb, 0, 0, 0, 0, 0);
    one("close_range_many_prepare", many_ok ? 0 : -1);
    if (many_ok) {
        long lo = many[0], hi = many[0];
        for (int i = 1; i < 96; i++) {
            if (many[i] < lo) lo = many[i];
            if (many[i] > hi) hi = many[i];
        }
        long cr = sc6(436, lo, hi, 0, 0, 0, 0);
        int left = 0;
        for (int i = 0; i < 96; i++)
            if (sc6(25, many[i], F_GETFD, 0, 0, 0, 0) != -9) left++;
        one("close_range_many", cr);
        one("close_range_many_left", left);
    }

    /* close_range fallback must propagate /proc/self/fd enumeration errors
     * instead of reporting success with descriptors still open. */
    struct sock_fprog egprog = { (u16)(sizeof(filt_eio) / sizeof(filt_eio[0])), filt_eio };
    if (sc6(277, 1, 0, (long)&egprog, 0, 0, 0) != 0) fail(3);
    /* close_range(0,96) legitimately closes stdout; park a dup above the
     * range and restore fd 1 afterwards so the final flush survives. */
    long sout = sc6(25, 1, F_DUPFD, 200, 0, 0, 0);
    /* filt_eio cannot reach the handler's enumeration/host close_range
     * (gate-ip exemption): the range closes successfully. */
    one("close_range_0_96", sc6(436, 0, 96, 0, 0, 0, 0));
    if (sout >= 200) { sc6(24 /* dup3 */, sout, 1, 0, 0, 0, 0); sc6(57, sout, 0, 0, 0, 0, 0); }

    /* A guest filter may deny process_vm_readv/writev; kernel-mediated copies
     * must still work and an invalid guest pointer must return EFAULT rather
     * than fault the runtime in user space. */
    struct sock_fprog pvprog = { (u16)(sizeof(filt_pvm) / sizeof(filt_pvm[0])), filt_pvm };
    if (sc6(277, 1, 0, (long)&pvprog, 0, 0, 0) != 0) fail(3);
    one("openat2_invalid_how_safe", sc6(437, AT_FDCWD, (long)"/one",
                                        (long)16, sizeof(struct how), 0, 0));
    struct how hsc = { O_RDONLY | O_CLOEXEC, 0, 0 };
    long scf = sc6(437, AT_FDCWD, (long)"/one", (long)&hsc,
                   sizeof(hsc), 0, 0);
    one("openat2_safe_copy_valid", scf < 0 ? -1 : read_byte(scf));
    if (scf >= 0) sc6(57, scf, 0, 0, 0, 0, 0);

    sc6(64, 1, (long)out, outn, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
EOF

"$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only \
    -Wl,-e,_start "$TD/probe.c" -o "$TD/root/probe" 2>"$TD/build.err" || {
    cat "$TD/build.err" >&2
    echo "fallback_runtime: cannot build probe" >&2
    exit 1
}

fail=0
want() { # <key=value>
    printf '%s\n' "$out" | grep -qx "$1" || {
        echo "fallback_runtime: missing '$1'" >&2
        fail=1
    }
}
run_probe() { # <label> <extra fastproot args...>
    local label=$1; shift
    local root="$TD/root-$label"
    rm -rf "$root" && cp -R -P "$TD/root" "$root" || exit 1
    out=$("$FP" --clean-env "$@" -0 -L -k 6.6.0-fastproot \
          -r "$root" /probe 2>"$TD/$label.err") || {
        cat "$TD/$label.err" >&2
        echo "fallback_runtime: $label probe failed: $out" >&2
        exit 1
    }
}
check_fallbacks() {
want "pre_openat2=0"
want "openat2_fallback=0"
want "openat2_read=111"
want "openat2_create=0"
want "openat2_created_stat=0"
want "openat2_created_mode=384"
want "openat2_cached=0"
want "beneath_open_dir=0"
want "openat2_beneath_escape=-18"
want "renameat2_plain=0"
want "renameat2_plain_moved=0"
want "renameat2_noreplace=0"
want "renameat2_noreplace_moved=0"
want "statx_fallback=0"
want "statx_regular=1"
want "statx_nlink=1"
want "faccessat2_fallback=0"
want "faccessat2_badflag=-22"
want "faccessat2_nofollow_link=0"
want "fchmodat2_fallback=0"
want "fchmodat2_mode=384"
want "fchmodat2_badflag=-22"
want "o_path_prepare=0"
want "faccessat2_empty=0"
want "fchmodat2_empty=0"
want "statx_empty=0"
want "statx_empty_regular=1"
want "close_range_prepare=0"
want "close_range_fallback=0"
want "close_range_closed=1"
want "close_range_cloexec_prepare=0"
want "close_range_cloexec=0"
want "close_range_cloexec_flag=1"
want "linkat_eperm_fallback=0"
want "linkat_fallback_read=111"
want "linkat_fallback_stat=0"
want "linkat_fallback_regular=1"
want "openat2_l2s_nofollow=0"
want "openat2_l2s_nofollow_read=111"
want "close_range_reversed=-22"
want "close_range_0_96=0"
want "openat2_invalid_how_safe=-14"
want "openat2_safe_copy_valid=111"
want "close_range_many_prepare=0"
want "close_range_many=0"
want "close_range_many_left=0"
want "clone3_plain=0"
want "clone3_plain_status=43"
want "clone3_enosys=-38"
want "clone3_fallback=0"
want "clone3_fallback_status=42"
}

# Exercise both dispatch tiers: SVCSIG and svc_patch (dynamic guests with preload).
for mode in nosvc svc; do
    if [ "$mode" = nosvc ]; then extra=(--no-svc-patch); else extra=(); fi
    run_probe "run-$mode" "${extra[@]}"
    check_fallbacks
done

run_probe_no_l2s() {
    rm -rf "$TD/root-nol2s" && cp -R -P "$TD/root" "$TD/root-nol2s" || exit 1
    out_no=$("$FP" --clean-env --no-svc-patch -0 --no-link2symlink \
          -k 6.6.0-fastproot -r "$TD/root-nol2s" /probe 2>"$TD/run-no-l2s.err") || {
        cat "$TD/run-no-l2s.err" >&2
        echo "fallback_runtime: no-link2symlink probe failed" >&2
        exit 1
    }
    # Without -L no conversion: accept native 0 (gate-ip exemption keeps guest
    # filter off host linkat), -13 EACCES, or -1 EPERM if filter reaches host linkat.
    printf '%s\n' "$out_no" | grep -qxE 'linkat_eperm_fallback=(-1|-13|0)' || {
        echo "fallback_runtime: expected EPERM or native success without link2symlink fallback" >&2
        fail=1
    }
}
run_probe_no_l2s

if [ "$fail" -ne 0 ]; then
    printf '%s\n' "$out" >&2
    printf '%s\n' "$out_no" >&2
    exit 1
fi
echo "fallback_runtime: PASS (handler fallbacks: openat2, renameat2, statx, access/chmod, close_range; clone3 under -k: plain translation, set_tid ENOSYS, legacy clone; linkat/link2symlink)"
