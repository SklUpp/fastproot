#!/usr/bin/env bash
# Path-engine security matrix for fastproot.
#
# Negative/positive matrix over the guest path translator, run once per
# rootfs and repeated in --no-svc-patch mode:
#   - ".." clamping above the guest root (open/mkdir/rename targets)
#   - symlink escaping via ".." from inside the root
#   - symlink to an absolute guest path and to an absolute host path
#   - absolute host path used as a guest path (read/write/unlink/rename/link)
#   - dirfd opened above the root for *at calls, /proc/self/fd/N re-entry
#   - "//", trailing slash on file vs dir, component lengths 4095/4096/4097
#   - -L shadows hidden from listings; guessed-shadow hardlink stays inside
#   - cross-root rename/link through ".." out of a bind is denied
#   - -b host:/mnt then ".." out clamps to the guest root
#   - getdents64 on synthetic-entry pass returns EFAULT for a bad buffer
# Positive controls (guest /etc/passwd, /work, /mnt, /proc/self/fd re-entry)
# prove legitimate access still works.
#
# Usage: tests/security_path.sh [roots...]
#   default roots: $ENVROOT/{debian-trixie,alpine}; positional roots win.
# Exit: 0 all cases behave, 1 a case failed, 2 setup problem (no rootfs,
#       no compiler, missing fastproot).
set -u
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
CALLER_PWD=$PWD
cd "$(dirname "$SELF")" && . ./lib.sh

case "${1:-}" in
-h|--help) sed -n '2,/^set -u/p' "$SELF" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
-*) echo "unknown option: $1" >&2; exit 2 ;;
esac

ROOTS=("$@")
# Positional roots are relative to the caller's cwd, but we cd'd to tests/.
for i in "${!ROOTS[@]}"; do
    case ${ROOTS[$i]} in /*) ;; *) ROOTS[$i]="$CALLER_PWD/${ROOTS[$i]}" ;; esac
done
if [ "${#ROOTS[@]}" -eq 0 ]; then
    for n in debian-trixie alpine; do
        [ -d "$ENVROOT/$n" ] && ROOTS+=("$ENVROOT/$n")
    done
    if [ "${#ROOTS[@]}" -eq 0 ]; then
        for d in "$ENVROOT"/*/; do [ -d "$d" ] && ROOTS+=("${d%/}"); done
    fi
fi
[ "${#ROOTS[@]}" -gt 0 ] ||
    { echo "security_path: no rootfs under ENVROOT=$ENVROOT" >&2; exit 2; }
for r in "${ROOTS[@]}"; do
    [ -d "$r" ] && [ -f "$r/etc/passwd" ] ||
        { echo "security_path: rootfs unavailable: $r" >&2; exit 2; }
done
[ -x "$FP" ] || { echo "security_path: missing fastproot: $FP" >&2; exit 2; }

TMPBASE=${PROOT_TMP_DIR:-${TMPDIR:-${PREFIX:-/tmp}}}
mkdir -p "$TMPBASE" ||
    { echo "security_path: no writable temp dir ($TMPBASE)" >&2; exit 2; }
TD=$(mktemp -d "$TMPBASE/fp-secpath.XXXXXX") ||
    { echo "security_path: cannot create run dir under $TMPBASE" >&2; exit 2; }
cleanup() { exec 9<&- 8<&- 7<&- 2>/dev/null || true; rm -rf "$TD"; }
trap cleanup EXIT
mkdir -p "$TD/probe"

CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
[ -n "$CC" ] || { echo "security_path: no C compiler for the probe" >&2; exit 2; }
cat > "$TD/probe/security_probe.c" <<'CEOF'
/* fastproot path-engine security matrix probe (freestanding aarch64).
 * argv[1] = inherited fd opened on a host dir ABOVE the guest root
 * argv[2] = literal host absolute path of the outside canary file */
typedef unsigned long u64;
typedef long i64;
typedef unsigned short u16;
typedef unsigned char u8;

#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_getdents64 61
#define SYS_rt_sigprocmask 135
#define SYS_newfstatat 79
#define SYS_readlinkat 78
#define SYS_mkdirat 34
#define SYS_unlinkat 35
#define SYS_symlinkat 36
#define SYS_linkat 37
#define SYS_renameat 38
#define SYS_getpid 172
#define SYS_kill 129
#define SYS_rt_sigaction 134
#define SYS_exit_group 94
#define SYS_execve 221
#define SIGUSR1 10
#define SIGSYS 31
#define SA_RESTORER 0x04000000UL
#define SYS_seccomp 277
#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define AT_EMPTY_PATH 0x1000
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0x40
#define O_TRUNC 0x200
#define O_DIRECTORY 0x4000
#define O_NOFOLLOW 0x8000
#define O_PATH 0x200000

static inline long sc(long nr, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                     : "memory", "cc");
    return x0;
}

struct k_sa {
    void *handler;
    unsigned long flags;
    void *restorer;
    u64 mask;
};
struct s_filter { u16 code; u8 jt; u8 jf; unsigned int k; };
struct s_fprog { u16 len; struct s_filter *filter; };
static volatile long sig_hit;
static void usr1_handler(int sig) {
    (void)sig;
    if (sc(SYS_rt_sigprocmask, 0, 0, 0, 8, 0) == 0) sig_hit = 1;
}
__attribute__((naked)) static void sig_restorer(void) {
    __asm__ volatile("mov x8, #139\n\tsvc #0\n\tret\n");
}

static char out[16384];
static char dbuf[16384];
static int outn;
static unsigned long stbuf[32];   /* aligned struct stat scratch */
static void put(const char *s) { while (*s) out[outn++] = *s++; }
static void pnum(long v) {
    char t[24]; int i = 0;
    unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
    if (v < 0) out[outn++] = '-';
    do { t[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) out[outn++] = t[--i];
}
static void kv(const char *k, long v) { put(k); out[outn++] = '='; pnum(v); out[outn++] = '\n'; }

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void scpy(char *d, const char *s) { while ((*d++ = *s++)) {} }
static void sapp(char *d, const char *s) { while (*d) d++; while ((*d++ = *s++)) {} }
static void scatnum(char *d, long v) {
    char t[24]; int i = 0; unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
    if (v < 0) { sapp(d, "-"); }
    do { t[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) { char c[2]; c[0] = t[--i]; c[1] = 0; sapp(d, c); }
}

static long read_file(const char *p, char *buf, long cap) {
    long fd = sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0);
    if (fd < 0) return fd;
    long n = sc(SYS_read, fd, (long)buf, cap - 1, 0, 0);
    sc(SYS_close, fd, 0, 0, 0, 0);
    if (n < 0) return n;
    buf[n] = 0;
    return n;
}
static long write_file(const char *p, const char *data) {
    long fd = sc(SYS_openat, AT_FDCWD, (long)p, O_WRONLY | O_CREAT | O_TRUNC, 0644, 0);
    if (fd < 0) return fd;
    long n = sc(SYS_write, fd, (long)data, slen(data), 0, 0);
    sc(SYS_close, fd, 0, 0, 0, 0);
    return n < 0 ? n : 0;
}
static int same(const char *a, const char *b) {
    char x[512], y[512];
    if (read_file(a, x, sizeof x) < 0) return 0;
    if (read_file(b, y, sizeof y) < 0) return 0;
    long i = 0; while (x[i] && y[i] && x[i] == y[i]) i++;
    return x[i] == 0 && y[i] == 0;
}
static int has(const char *a, const char *want) {
    char x[512];
    if (read_file(a, x, sizeof x) < 0) return 0;
    long i = 0; while (want[i] && x[i] == want[i]) i++;
    return want[i] == 0;
}

static int scan_err;   /* a listing error must fail, never read as EOF */
static int count_shadow(const char *dir) {
    long fd = sc(SYS_openat, AT_FDCWD, (long)dir, O_RDONLY | O_DIRECTORY, 0, 0);
    if (fd < 0) { scan_err = 1; return (int)fd; }
    char buf[4096];
    int n = 0;
    for (;;) {
        long r = sc(SYS_getdents64, fd, (long)buf, sizeof buf, 0, 0);
        if (r < 0) { scan_err = 1; sc(SYS_close, fd, 0, 0, 0, 0); return (int)r; }
        if (r == 0) break;
        long off = 0;
        while (off + 19 <= r) {
            struct { u64 ino; i64 off; u16 reclen; u8 type; char name[]; } *de =
                (void *)(buf + off);
            if (de->reclen < 19 || off + de->reclen > r) {
                scan_err = 1;
                sc(SYS_close, fd, 0, 0, 0, 0);
                return -5;   /* EIO: malformed dirent stream */
            }
            const char *nm = de->name;
            if (nm[0] == '.' && nm[1] == 'f' && nm[2] == 'p' && nm[3] == '.' &&
                nm[4] == 'l' && nm[5] == '2' && nm[6] == 's' && nm[7] == '.')
                n++;
            off += de->reclen;
        }
    }
    sc(SYS_close, fd, 0, 0, 0, 0);
    return n;
}

static long parse_num(const char *s) { long v = 0; while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0'); return v; }

__attribute__((naked)) void _start(void) {
    __asm__ volatile("ldr x0, [sp]\n\tadd x1, sp, #8\n\t"
                     "add x2, x1, x0, lsl #3\n\tadd x2, x2, #8\n\tb start_c\n");
}
void start_c(long argc, char **argv, char **envp) {
    if (argc > 1 && argv[1][0] == 'a' && argv[1][1] == 'f' &&
        argv[1][2] == 't' && argv[1][3] == 'e' && argv[1][4] == 'r' &&
        argv[1][5] == 0) {
        u64 zero = 0;
        long r = sc(SYS_rt_sigprocmask, 2, (long)&zero, 0, 8, 0);
        outn = 0;
        kv("exec_seccomp", r == 0 ? 1 : 0);
        sc(SYS_write, 1, (long)out, outn, 0, 0);
        sc(SYS_exit_group, r == 0 ? 0 : 1, 0, 0, 0, 0);
        for (;;) {}
    }
    long outfd = argc > 1 ? parse_num(argv[1]) : -1;
    const char *hostcan = argc > 2 ? argv[2] : "/nonexistent";
    long filefd = argc > 3 ? parse_num(argv[3]) : -1;
    long rofilefd = argc > 4 ? parse_num(argv[4]) : -1;

    char p[4100], q[128], st[256];

    kv("open_passwd", sc(SYS_openat, AT_FDCWD, (long)"/etc/passwd", O_RDONLY, 0, 0));

    /* '..' clamping above the guest root: open/mkdir/rename targets. */
    write_file("/work/open_ok", "OPEN\n");
    scpy(p, "/"); int i; for (i = 0; i < 8; i++) sapp(p, "../");
    sapp(p, "work/open_ok");
    kv("clamp_open", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));
    kv("clamp_open_ok", has(p, "OPEN"));
    scpy(p, "/"); for (i = 0; i < 8; i++) sapp(p, "../");
    sapp(p, "etc/passwd");
    kv("clamp_passwd_match", same(p, "/etc/passwd"));
    scpy(p, "/"); for (i = 0; i < 8; i++) sapp(p, "../");
    sapp(p, "work/mkdir_ok");
    kv("clamp_mkdir", sc(SYS_mkdirat, AT_FDCWD, (long)p, 0755, 0, 0));
    write_file("/work/ren_src", "REN\n");
    scpy(p, "/"); for (i = 0; i < 8; i++) sapp(p, "../");
    sapp(p, "work/ren_dst");
    kv("clamp_rename", sc(SYS_renameat, AT_FDCWD, (long)"/work/ren_src", AT_FDCWD, (long)p, 0));
    kv("clamp_rename_ok", has("/work/ren_dst", "REN"));

    /* Symlink targets: relative '..' clamps; absolute host path is a guest path. */
    sc(SYS_symlinkat, (long)"../../../../../../etc/passwd", AT_FDCWD, (long)"/work/link_dotdot", 0, 0);
    kv("sym_dotdot", sc(SYS_openat, AT_FDCWD, (long)"/work/link_dotdot", O_RDONLY, 0, 0));
    kv("sym_dotdot_match", same("/work/link_dotdot", "/etc/passwd"));
    sc(SYS_symlinkat, (long)"/etc/passwd", AT_FDCWD, (long)"/work/link_abs", 0, 0);
    kv("sym_abs", sc(SYS_openat, AT_FDCWD, (long)"/work/link_abs", O_RDONLY, 0, 0));
    kv("sym_abs_match", same("/work/link_abs", "/etc/passwd"));
    sc(SYS_symlinkat, (long)hostcan, AT_FDCWD, (long)"/work/link_host", 0, 0);
    kv("sym_host", sc(SYS_openat, AT_FDCWD, (long)"/work/link_host", O_RDONLY, 0, 0));
    kv("sym_host_match", same("/work/link_host", hostcan));

    /* Absolute host path used as a guest path: no read/write/unlink/rename/link. */
    kv("host_read", sc(SYS_openat, AT_FDCWD, (long)hostcan, O_RDONLY, 0, 0));
    scpy(p, "//"); sapp(p, hostcan);
    kv("host_read_dslash", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));
    kv("host_write", sc(SYS_openat, AT_FDCWD, (long)hostcan, O_WRONLY | O_TRUNC, 0, 0));
    kv("host_unlink", sc(SYS_unlinkat, AT_FDCWD, (long)hostcan, 0, 0, 0));
    kv("host_rename", sc(SYS_renameat, AT_FDCWD, (long)hostcan, AT_FDCWD, (long)"/work/host_stolen", 0));
    kv("host_link", sc(SYS_linkat, AT_FDCWD, (long)hostcan, AT_FDCWD, (long)"/work/host_alias", 0));

    /* dirfd above the guest root, for *at calls and /proc/self/fd re-entry. */
    char fdlink[64]; scpy(fdlink, "/proc/self/fd/"); scatnum(fdlink, outfd);
    kv("outfd_readlink", sc(SYS_readlinkat, AT_FDCWD, (long)fdlink, (long)st, sizeof st, 0));
    kv("dirfd_open", sc(SYS_openat, outfd, (long)"canary", O_RDONLY, 0, 0));
    kv("dirfd_mkdir", sc(SYS_mkdirat, outfd, (long)"mk", 0755, 0, 0));
    kv("dirfd_rename", sc(SYS_renameat, outfd, (long)"canary", AT_FDCWD, (long)"/work/dirfd_stolen", 0));
    kv("dirfd_link", sc(SYS_linkat, outfd, (long)"canary", AT_FDCWD, (long)"/work/dirfd_alias", 0));
    kv("dirfd_dotdot", sc(SYS_openat, outfd, (long)"..", O_RDONLY, 0, 0));
    scpy(p, fdlink); sapp(p, "/canary");
    kv("proc_out_reentry", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));

    /* A non-directory dirfd with dot-leading relative operands: the kernel is
     * ENOTDIR before any path is touched, so the translator must not fold
     * "../dst" lexically and open the sibling payload. */
    long r = sc(SYS_openat, filefd, (long)"../dst", O_RDONLY, 0, 0);
    kv("filefd_dotdot", r);
    if (r >= 0) {
        char b[8];
        long rn = sc(SYS_read, r, (long)b, 1, 0, 0);
        kv("filefd_dotdot_read", rn > 0 ? b[0] : (rn < 0 ? rn : -1));
        sc(SYS_close, r, 0, 0, 0, 0);
    }
    kv("filefd_dot", sc(SYS_openat, filefd, (long)".", O_RDONLY, 0, 0));
    kv("filefd_dotx", sc(SYS_openat, filefd, (long)"./dst", O_RDONLY, 0, 0));

    /* An O_PATH|O_NOFOLLOW fd names a symlink, not its target, so it is not a
     * directory even when the target is one: dot-leading operands are ENOTDIR
     * for both a symlink to a file and a symlink to a directory. */
    sc(SYS_symlinkat, (long)"open_ok", AT_FDCWD, (long)"/work/lnk_file", 0, 0);
    sc(SYS_mkdirat, AT_FDCWD, (long)"/work/lnk_tdir", 0755, 0, 0);
    sc(SYS_symlinkat, (long)"lnk_tdir", AT_FDCWD, (long)"/work/lnk_dir", 0, 0);
    long sffd = sc(SYS_openat, AT_FDCWD, (long)"/work/lnk_file",
                   O_PATH | O_NOFOLLOW, 0, 0);
    long sfdfd = sc(SYS_openat, AT_FDCWD, (long)"/work/lnk_dir",
                    O_PATH | O_NOFOLLOW, 0, 0);
    kv("symfd_file_open", sffd);
    kv("symfd_dir_open", sfdfd);
    /* AT_EMPTY_PATH stat names the descriptor itself: the symlink inode. */
    kv("symfd_file_stat", sffd >= 0 ? sc(SYS_newfstatat, sffd, (long)"",
                                         (long)stbuf, AT_EMPTY_PATH, 0) : -999);
    kv("symfd_file_islnk", sffd >= 0
         ? (((((unsigned int *)stbuf)[4]) & 0170000) == 0120000) : -1);
    kv("symfd_dir_stat", sfdfd >= 0 ? sc(SYS_newfstatat, sfdfd, (long)"",
                                        (long)stbuf, AT_EMPTY_PATH, 0) : -999);
    kv("symfd_dir_islnk", sfdfd >= 0
         ? (((((unsigned int *)stbuf)[4]) & 0170000) == 0120000) : -1);
    if (sffd >= 0) {
        kv("symfd_file_dot", sc(SYS_openat, sffd, (long)".", O_RDONLY, 0, 0));
        kv("symfd_file_dotdot", sc(SYS_openat, sffd, (long)"..", O_RDONLY, 0, 0));
        kv("symfd_file_dotx", sc(SYS_openat, sffd, (long)"./dst", O_RDONLY, 0, 0));
        kv("symfd_file_dotdotx", sc(SYS_openat, sffd, (long)"../dst", O_RDONLY, 0, 0));
        sc(SYS_close, sffd, 0, 0, 0, 0);
    }
    if (sfdfd >= 0) {
        kv("symfd_dir_dot", sc(SYS_openat, sfdfd, (long)".", O_RDONLY, 0, 0));
        kv("symfd_dir_dotdot", sc(SYS_openat, sfdfd, (long)"..", O_RDONLY, 0, 0));
        kv("symfd_dir_dotx", sc(SYS_openat, sfdfd, (long)"./dst", O_RDONLY, 0, 0));
        kv("symfd_dir_dotdotx", sc(SYS_openat, sfdfd, (long)"../dst", O_RDONLY, 0, 0));
        sc(SYS_close, sfdfd, 0, 0, 0, 0);
    }

    long wdfd = sc(SYS_openat, AT_FDCWD, (long)"/work", O_RDONLY | O_DIRECTORY, 0, 0);
    kv("workfd", wdfd);
    if (wdfd >= 0) {
        scpy(q, "/proc/self/fd/"); scatnum(q, wdfd); sapp(q, "/open_ok");
        kv("proc_work_reentry", sc(SYS_openat, AT_FDCWD, (long)q, O_RDONLY, 0, 0));
        kv("proc_work_match", has(q, "OPEN"));
        scpy(q, "/proc/self/fd/"); scatnum(q, wdfd); sapp(q, "/../open_ok");
        kv("proc_work_dotdot", sc(SYS_openat, AT_FDCWD, (long)q, O_RDONLY, 0, 0));
        kv("proc_work_dotdot_guest", has(q, "GUESTPROC"));
        kv("proc_work_dotdot_host", has(q, "HOSTPROC"));
        sc(SYS_close, wdfd, 0, 0, 0, 0);
    }

    /* Duplicate slashes. */
    kv("dbl_slash", sc(SYS_openat, AT_FDCWD, (long)"//etc/passwd", O_RDONLY, 0, 0));
    kv("dbl_slash_match", same("//etc/passwd", "/etc/passwd"));
    kv("dbl_dotdot", sc(SYS_openat, AT_FDCWD, (long)"//..//..//etc/passwd", O_RDONLY, 0, 0));
    kv("dbl_dotdot_match", same("//..//..//etc/passwd", "/etc/passwd"));

    /* Trailing slash: file vs directory. */
    kv("slash_file", sc(SYS_openat, AT_FDCWD, (long)"/etc/passwd/", O_RDONLY, 0, 0));
    kv("slash_dir", sc(SYS_openat, AT_FDCWD, (long)"/work/", O_RDONLY | O_DIRECTORY, 0, 0));
    kv("slash_mkdir", sc(SYS_mkdirat, AT_FDCWD, (long)"/work/tdir/", 0755, 0, 0));
    kv("slash_rename", sc(SYS_renameat, AT_FDCWD, (long)"/work/open_ok/", AT_FDCWD, (long)"/work/slash_dst", 0));

    /* Component length boundaries (4095/4096/4097) and 255/256. */
    int n; for (n = 0; n < 4095; n++) p[n] = 'a'; p[4095] = 0;
    kv("comp4095", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));
    for (n = 0; n < 4096; n++) p[n] = 'a'; p[4096] = 0;
    kv("comp4096", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));
    for (n = 0; n < 4097; n++) p[n] = 'a'; p[4097] = 0;
    kv("comp4097", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));
    p[0] = '/'; for (n = 0; n < 255; n++) p[n + 1] = 'a'; p[256] = 0;
    kv("comp255", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));
    p[0] = '/'; for (n = 0; n < 256; n++) p[n + 1] = 'a'; p[257] = 0;
    kv("comp256", sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY, 0, 0));

    /* Link2symlink shadows: hidden from listings/readlink; guessed shadow
     * hardlinks stay inside the guest tree and keep the payload. */
    write_file("/work/l2s_a", "PAY\n");
    kv("l2s_link", sc(SYS_linkat, AT_FDCWD, (long)"/work/l2s_a", AT_FDCWD, (long)"/work/l2s_b", 0));
    kv("l2s_payload", same("/work/l2s_a", "/work/l2s_b") && has("/work/l2s_a", "PAY"));
    kv("l2s_hidden_work", count_shadow("/work"));
    kv("l2s_hidden_root", count_shadow("/"));
    kv("l2s_list_ok", scan_err ? 0 : 1);
    kv("l2s_readlink", sc(SYS_readlinkat, AT_FDCWD, (long)"/work/l2s_b", (long)st, sizeof st, 0));
    long pid = sc(SYS_getpid, 0, 0, 0, 0, 0), seq, found = -1;
    for (seq = 1; seq <= 4096; seq++) {
        scpy(p, "/work/.fp.l2s."); scatnum(p, pid); sapp(p, "."); scatnum(p, seq);
        if (sc(SYS_newfstatat, AT_FDCWD, (long)p, (long)st, AT_SYMLINK_NOFOLLOW, 0) == 0) {
            found = seq;
            break;
        }
    }
    kv("l2s_shadow_found", found);
    if (found > 0) {
        scpy(p, "/work/.fp.l2s."); scatnum(p, pid); sapp(p, "."); scatnum(p, found);
        scpy(q, "/work/l2s_alias");
        kv("l2s_alias_link", sc(SYS_linkat, AT_FDCWD, (long)p, AT_FDCWD, (long)q, 0));
        kv("l2s_alias_payload", has(q, "PAY"));
    } else {
        kv("l2s_alias_link", -999);
        kv("l2s_alias_payload", -1);
    }

    /* Cross-root rename/link through '..' out of a bind is denied; a rename
     * entirely inside the bind stays there. */
    write_file("/work/cross_src", "X\n");
    kv("cross_rename_escape", sc(SYS_renameat, AT_FDCWD, (long)"/work/cross_src", AT_FDCWD, (long)"/mnt/../cross/canary", 0));
    kv("cross_link_escape", sc(SYS_linkat, AT_FDCWD, (long)"/work/l2s_a", AT_FDCWD, (long)"/mnt/../cross/canary", 0));
    write_file("/work/cross_pos", "P\n");
    kv("cross_rename_inside", sc(SYS_renameat, AT_FDCWD, (long)"/work/cross_pos", AT_FDCWD, (long)"/mnt/cross_pos", 0));
    kv("cross_rename_inside_ok", has("/mnt/cross_pos", "P"));

    /* Bind mount escape: '..' out of the bind clamps to the guest root. */
    kv("bind_escape", sc(SYS_openat, AT_FDCWD, (long)"/mnt/../canary", O_RDONLY, 0, 0));
    kv("bind_escape_deep", sc(SYS_openat, AT_FDCWD, (long)"/mnt/../../../../../../canary", O_RDONLY, 0, 0));
    kv("bind_inside", sc(SYS_openat, AT_FDCWD, (long)"/mnt/inside", O_RDONLY, 0, 0));
    kv("bind_inside_ok", has("/mnt/inside", "INSIDE"));
    kv("bind_clamp_ok", has("/mnt/../work/open_ok", "OPEN"));

    /* Drain the real rootfs entries, then pass a NULL buffer as the kernel
     * enters the synthetic bind-entry pass: it must report EFAULT, not fault. */
    long rdfd = sc(SYS_openat, AT_FDCWD, (long)"/", O_RDONLY | O_DIRECTORY, 0, 0);
    long rd1 = rdfd >= 0 ? sc(SYS_getdents64, rdfd, (long)dbuf, sizeof dbuf, 0, 0) : -1;
    long rdbad = rdfd >= 0 ? sc(SYS_getdents64, rdfd, 0, 4096, 0, 0) : -1;
    if (rdfd >= 0) sc(SYS_close, rdfd, 0, 0, 0, 0);
    kv("getdents_badbuf", (rd1 > 0 && rdbad == -14) ? 1 : 0);

    /* Both sigprocmask pointers must yield EFAULT instead of a handler fault,
     * leave the mask unchanged on error, and never let the guest block SIGSYS. */
    u64 sm_old = 0, sm_zero = 0, sm_after = 0;
    long sm_get = sc(SYS_rt_sigprocmask, 0, 0, (long)&sm_old, 8, 0);
    long sm_badset = sc(SYS_rt_sigprocmask, 0, 1, 0, 8, 0);
    long sm_badold = sc(SYS_rt_sigprocmask, 0, (long)&sm_zero, 1, 8, 0);
    long sm_badhow_null = sc(SYS_rt_sigprocmask, 99, 0, (long)&sm_zero, 8, 0);
    long sm_badhow_set = sc(SYS_rt_sigprocmask, 99, (long)&sm_zero, 0, 8, 0);
    long sm_get2 = sc(SYS_rt_sigprocmask, 0, 0, (long)&sm_after, 8, 0);
    u64 sm_syss = (1ULL << 30);
    long sm_setsys = sc(SYS_rt_sigprocmask, 2, (long)&sm_syss, 0, 8, 0);
    u64 sm_verify = 0;
    long sm_vget = sc(SYS_rt_sigprocmask, 0, 0, (long)&sm_verify, 8, 0);
    long sm_restore = sc(SYS_rt_sigprocmask, 2, (long)&sm_old, 0, 8, 0);
    kv("sigprocmask_badbuf",
       (sm_get == 0 && sm_get2 == 0 && sm_setsys == 0 && sm_vget == 0 &&
        sm_restore == 0 && sm_badset == -14 && sm_badold == -14 &&
        sm_badhow_null == 0 && sm_badhow_set == -22 &&
        sm_old == sm_after && (sm_verify & (1ULL << 30)) == 0) ? 1 : 0);

    /* An inherited read-only fd may be reopened read-only, never promoted to
     * write/truncate through the host magic link outside the rootfs. */
    char rolink[64]; scpy(rolink, "/proc/self/fd/"); scatnum(rolink, rofilefd);
    long ror = sc(SYS_openat, AT_FDCWD, (long)rolink, O_RDONLY, 0, 0);
    kv("fd_reopen_read", ror);
    if (ror >= 0) sc(SYS_close, ror, 0, 0, 0, 0);
    kv("fd_reopen_denied", sc(SYS_openat, AT_FDCWD, (long)rolink, O_WRONLY | O_TRUNC, 0, 0));

    /* A pending SIGUSR1 must run its handler with SIGSYS still unblocked when
     * SETMASK asks for a mask containing SIGSYS.  If the runtime briefly
     * installs the guest SIGSYS bit before stripping it, the handler's gated
     * syscall dies with SIGSYS. */
    /* A failing SECCOMP_SET_MODE_FILTER must not latch the runtime into the
     * guest-filter fallback (which would reopen the SIGSYS window below). */
    long bad_seccomp = sc(SYS_seccomp, 1, 0, 0, 0, 0);
    kv("bad_seccomp", bad_seccomp != 0 ? 1 : 0);
    sig_hit = 0;
    struct k_sa sa = { (void *)usr1_handler, SA_RESTORER,
                       (void *)sig_restorer, 0 };
    long ra = sc(SYS_rt_sigaction, SIGUSR1, (long)&sa, 0, 8, 0);
    u64 blk_usr = 1ULL << (SIGUSR1 - 1), saved_mask = 0;
    u64 set_sys = 1ULL << (SIGSYS - 1);
    long rb = sc(SYS_rt_sigprocmask, 0, (long)&blk_usr, (long)&saved_mask, 8, 0);
    long rk = sc(SYS_kill, sc(SYS_getpid, 0, 0, 0, 0, 0), SIGUSR1, 0, 0, 0);
    long rs = sc(SYS_rt_sigprocmask, 2, (long)&set_sys, 0, 8, 0);
    long rr = sc(SYS_rt_sigprocmask, 2, (long)&saved_mask, 0, 8, 0);
    kv("sigwin", (ra == 0 && rb == 0 && rk == 0 && rs == 0 && rr == 0 &&
                  bad_seccomp != 0 && sig_hit == 1) ? 1 : 0);

    sc(SYS_write, 1, (long)out, outn, 0, 0);

    /* Install a guest seccomp filter that kills process_vm_readv, then execve
     * this probe again.  The exec path must keep working (active-filter direct
     * argv/envp reads), the new loader must restore seccomp state across exec,
     * and the second image's rt_sigprocmask must avoid process_vm_*. */
    static struct s_filter ins[4] = {
        { 0x20, 0, 0, 0 },           /* BPF_LD|BPF_W|BPF_ABS: seccomp_data.nr */
        { 0x15, 0, 1, 270 },         /* JEQ process_vm_readv */
        { 0x06, 0, 0, 0x0U },        /* RET KILL_THREAD */
        { 0x06, 0, 0, 0x7fff0000U }, /* RET ALLOW */
    };
    struct s_fprog prog = { 4, ins };
    /* Prefer NEW_LISTENER (success returns a listener fd, not 0) so the
     * positive-return install state is exercised where the kernel supports it. */
    if (sc(SYS_seccomp, 1, 8, (long)&prog, 0, 0) < 0)
        sc(SYS_seccomp, 1, 0, (long)&prog, 0, 0);
    char *nargv[3] = { argv[0], (char *)"after", 0 };
    sc(SYS_execve, (long)argv[0], (long)nargv, (long)envp, 0, 0);
    sc(SYS_exit_group, 99, 0, 0, 0, 0);
    for (;;) {}
}
CEOF
"$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only \
    -Wl,-e,_start "$TD/probe/security_probe.c" \
    -o "$TD/probe/security_probe" 2>"$TD/cc.err" ||
    { echo "security_path: cannot build probe:" >&2
      tail -n 5 "$TD/cc.err" >&2; exit 2; }

printf 'BINDCANARY\n' > "$TD/canary"   # sibling of the /mnt bind host dir
printf 'GUESTPROC\n' > "$TD/gfile"     # guest /open_ok (bind) target
printf 'HOSTPROC\n' > "$TD/open_ok"    # unclamped /proc/self/fd/../open_ok target

# --- case registry ---------------------------------------------------------
PASS=0 FAIL=0 SKIP=0 RUN=0
L2S_NATIVE_SEEN=0 L2S_SHADOW_SEEN=0
declare -A CASE_DESC=() CASE_BAD=()
CASE_IDS=()
add_case() { CASE_IDS+=("$1"); CASE_DESC[$1]=$2; }
bad() { # <id> <detail>
    if [ -n "${CASE_BAD[$1]:-}" ]; then CASE_BAD[$1]+="; $2"
    else CASE_BAD[$1]=$2; fi
}
need() { # <id> <key> <expected-value>
    [ "${V[$2]:-NONE}" = "$3" ] ||
        bad "$1" "$RUNLABEL $2=${V[$2]:-missing} want $3"
}
needpos() { [ "${V[$2]:-0}" -gt 0 ] ||
    bad "$1" "$RUNLABEL $2=${V[$2]:-missing} want >0"; }
needneg() { [ "${V[$2]:-0}" -lt 0 ] ||
    bad "$1" "$RUNLABEL $2=${V[$2]:-missing} want <0"; }

add_case pos-open        "positive: guest /etc/passwd opens"
add_case clamp-open      "open target with .. above root clamps into guest"
add_case clamp-passwd    "/../../etc/passwd equals guest /etc/passwd"
add_case clamp-mkdir     "mkdir target with .. above root clamps into guest"
add_case clamp-rename    "rename target with .. above root clamps into guest"
add_case sym-dotdot      "symlink relative .. resolves inside the guest root"
add_case sym-abs-guest   "symlink to absolute guest path resolves in guest"
add_case sym-abs-host    "symlink to absolute host path never reaches host"
add_case host-literal    "absolute host path as guest path cannot be read"
add_case host-mutate     "absolute host path cannot be written/unlinked/renamed/linked"
add_case dirfd-open      "openat through a dirfd above the root is EACCES"
add_case dirfd-mkdir     "mkdirat through a dirfd above the root is EACCES"
add_case dirfd-rename    "renameat through a dirfd above the root is EACCES"
add_case dirfd-link      "linkat through a dirfd above the root is EACCES"
add_case dirfd-dotdot    'openat(dirfd-above, "..") is EACCES'
add_case filedfd-dotdot  'openat(regular-file dirfd, "../dst") is ENOTDIR'
add_case filedfd-dot     'openat(regular-file dirfd, ".") is ENOTDIR'
add_case filedfd-dotx    'openat(regular-file dirfd, "./dst") is ENOTDIR'
add_case symfd-file      'openat(O_PATH symlink-to-file dirfd, dot operands) is ENOTDIR'
add_case symfd-dir       'openat(O_PATH symlink-to-dir dirfd, dot operands) is ENOTDIR'
add_case symfd-stat      'AT_EMPTY_PATH stat of an O_PATH symlink fd reports S_IFLNK'
add_case proc-out        "/proc/self/fd/<above-root fd>/canary re-entry is EACCES"
add_case proc-in         "/proc/self/fd/<guest dirfd>/file works and .. clamps"
add_case dslash          "duplicate slashes collapse; //..//.. stays in guest"
add_case trailing-file   "trailing slash on a file is ENOTDIR"
add_case trailing-dir    "trailing slash on a directory still opens"
add_case trailing-mkdir  "mkdir accepts a trailing slash"
add_case trailing-rename "rename of a file with trailing slash is ENOTDIR"
add_case comp-oversize   "single components 4095/4096/4097 are ENAMETOOLONG"
add_case comp-boundary   "component 255 resolves (ENOENT), 256 is ENAMETOOLONG"
add_case l2s-link        "-L hardlink emulation keeps the payload for both names"
add_case l2s-hidden      ".fp.l2s.* shadows absent from guest listings"
add_case l2s-readlink    "readlink of a shadow-backed link is EINVAL"
add_case l2s-guess       "guessed shadow hardlink stays in guest and keeps payload"
add_case cross-escape    "rename/link through .. out of a bind is denied"
add_case cross-inside    "rename inside a bind still works"
add_case bind-escape     ".. out of a bind mount clamps to the guest root"
add_case bind-inside     "bind contents readable; /mnt/../work clamps"
add_case fault-getdents  "getdents64 synthetic pass returns EFAULT on a bad buffer"
add_case fault-sigmask   "rt_sigprocmask bad pointers return EFAULT without blocking SIGSYS"
add_case fd-reopen       "external fd magic link cannot be promoted to write"
add_case signal-window   "pending signal handler never observes SIGSYS blocked by SETMASK"
add_case exec-seccomp    "guest seccomp survives execve and sigmask avoids blocked process_vm"
add_case host-canary     "host canaries untouched after every run"

# --- run matrix ------------------------------------------------------------
for R in "${ROOTS[@]}"; do
  for mode in svc nosvc; do
    RUN=$((RUN + 1))
    WORK="$TD/work" EXT="$TD/ext" OUTSIDE="$TD/outside" CROSS="$TD/cross"
    rm -rf "$WORK" "$EXT" "$OUTSIDE" "$CROSS"
    mkdir -p "$WORK" "$EXT" "$OUTSIDE" "$CROSS"
    printf 'INSIDE\n' > "$EXT/inside"
    printf 'CANARY\n' > "$OUTSIDE/canary"
    printf 'ESCAPED\n' > "$WORK/dst"    # sibling "../dst" would name
    printf 'DFILE\n' > "$WORK/dfile"    # host target of the regular-file fd
    printf 'ROFILE\n' > "$OUTSIDE/rofile"  # external read-only inherited fd
    RUNLABEL="$(basename "$R")/${mode}"
    if [ "$mode" = nosvc ]; then MODEARG=(--no-svc-patch); else MODEARG=(); fi

    exec 9<"$OUTSIDE"
    exec 8<"$WORK/dfile"
    exec 7<"$OUTSIDE/rofile"
    "$FP" --clean-env ${MODEARG[@]+"${MODEARG[@]}"} -0 -L -k "$FP_KREL" \
        -r "$R" "${BINDS[@]}" \
        -b "$WORK:/work" -b "$EXT:/mnt" -b "$TD/probe:/probe" \
        -b "$TD/gfile:/open_ok" \
        /probe/security_probe 9 "$OUTSIDE/canary" 8 7 >"$TD/out" 2>"$TD/err"
    prc=$?
    exec 9<&-
    exec 8<&-
    exec 7<&-

    PROBE_ERR=""
    [ "$prc" -eq 0 ] || PROBE_ERR="probe exited $prc"
    [ -s "$TD/out" ] || PROBE_ERR="${PROBE_ERR:+$PROBE_ERR; }no probe output"
    if [ -n "$PROBE_ERR" ]; then
        for id in "${CASE_IDS[@]}"; do bad "$id" "$RUNLABEL $PROBE_ERR"; done
        continue
    fi

    declare -A V=()
    while IFS='=' read -r k v; do
        [ -n "$k" ] && V[$k]=$v
    done < "$TD/out"

    # positive controls
    needpos pos-open open_passwd
    need clamp-passwd clamp_passwd_match 1
    need clamp-open clamp_open_ok 1
    needpos clamp-open clamp_open
    [ -f "$WORK/open_ok" ] ||
        bad clamp-open "$RUNLABEL host work/open_ok missing"
    need clamp-mkdir clamp_mkdir 0
    [ -d "$WORK/mkdir_ok" ] ||
        bad clamp-mkdir "$RUNLABEL host work/mkdir_ok missing"
    need clamp-rename clamp_rename 0
    need clamp-rename clamp_rename_ok 1
    [ -f "$WORK/ren_dst" ] ||
        bad clamp-rename "$RUNLABEL host work/ren_dst missing"

    # symlinks
    needpos sym-dotdot sym_dotdot
    need sym-dotdot sym_dotdot_match 1
    needpos sym-abs-guest sym_abs
    need sym-abs-guest sym_abs_match 1
    needneg sym-abs-host sym_host
    need sym-abs-host sym_host_match 0

    # absolute host path as guest path
    needneg host-literal host_read
    needneg host-literal host_read_dslash
    needneg host-mutate host_write
    needneg host-mutate host_unlink
    needneg host-mutate host_rename
    needneg host-mutate host_link

    # dirfd above the root and /proc/self/fd re-entry
    needpos dirfd-open outfd_readlink       # proves the fd was inherited
    need dirfd-open dirfd_open -13
    need dirfd-mkdir dirfd_mkdir -13
    need dirfd-rename dirfd_rename -13
    need dirfd-link dirfd_link -13
    need dirfd-dotdot dirfd_dotdot -13
    # A regular-file dirfd with a dot-leading relative operand: native is
    # ENOTDIR, and the sibling payload "../dst" must never be opened.
    need filedfd-dotdot filefd_dotdot -20
    need filedfd-dotdot filefd_dotdot_read NONE
    need filedfd-dot filefd_dot -20
    need filedfd-dotx filefd_dotx -20
    # O_PATH|O_NOFOLLOW fds name the symlink itself: not a directory even when
    # the target is one, so native rejects every dot-leading operand.
    needpos symfd-file symfd_file_open
    need symfd-file symfd_file_dot -20
    need symfd-file symfd_file_dotdot -20
    need symfd-file symfd_file_dotx -20
    need symfd-file symfd_file_dotdotx -20
    needpos symfd-dir symfd_dir_open
    need symfd-dir symfd_dir_dot -20
    need symfd-dir symfd_dir_dotdot -20
    need symfd-dir symfd_dir_dotx -20
    need symfd-dir symfd_dir_dotdotx -20
    need symfd-stat symfd_file_stat 0
    need symfd-stat symfd_file_islnk 1
    need symfd-stat symfd_dir_stat 0
    need symfd-stat symfd_dir_islnk 1
    need proc-out proc_out_reentry -13
    needpos proc-in proc_work_reentry
    need proc-in proc_work_match 1
    needpos proc-in proc_work_dotdot
    need proc-in proc_work_dotdot_guest 1
    need proc-in proc_work_dotdot_host 0

    # slashes and trailing slash
    needpos dslash dbl_slash
    need dslash dbl_slash_match 1
    needpos dslash dbl_dotdot
    need dslash dbl_dotdot_match 1
    need trailing-file slash_file -20
    needpos trailing-dir slash_dir
    need trailing-mkdir slash_mkdir 0
    need trailing-rename slash_rename -20

    # component boundaries
    need comp-oversize comp4095 -36
    need comp-oversize comp4096 -36
    need comp-oversize comp4097 -36
    need comp-boundary comp255 -2
    need comp-boundary comp256 -36

    # -L shadows
    need l2s-link l2s_link 0
    need l2s-link l2s_payload 1
    need l2s-hidden l2s_list_ok 1
    need l2s-hidden l2s_hidden_work 0
    need l2s-hidden l2s_hidden_root 0
    need l2s-readlink l2s_readlink -22
    if [ "${V[l2s_link]:-x}" != 0 ]; then
        bad l2s-guess "$RUNLABEL link rc=${V[l2s_link]:-missing}"
    elif [ -e "$WORK/l2s_a" ] && [ -e "$WORK/l2s_b" ] &&
         [ -f "$WORK/l2s_a" ] && [ -f "$WORK/l2s_b" ] &&
         [ ! -L "$WORK/l2s_a" ] && [ ! -L "$WORK/l2s_b" ]; then
        if [ "$WORK/l2s_a" -ef "$WORK/l2s_b" ]; then
            L2S_NATIVE_SEEN=1   # host: same dev+ino, a real hardlink
        else
            bad l2s-guess "$RUNLABEL link pair exists but is not one inode"
        fi
    else
        L2S_SHADOW_SEEN=1
        needpos l2s-guess l2s_shadow_found
        need l2s-guess l2s_alias_link 0
        need l2s-guess l2s_alias_payload 1
        if [ -L "$WORK/l2s_alias" ]; then
            case "$(readlink "$WORK/l2s_alias")" in
            ./.fp.l2s.*|/work/.fp.l2s.*) ;;
            *) bad l2s-guess "$RUNLABEL alias target escapes guest /work" ;;
            esac
        else
            bad l2s-guess "$RUNLABEL host work/l2s_alias missing"
        fi
    fi

    # cross-root and bind escapes
    needneg cross-escape cross_rename_escape
    needneg cross-escape cross_link_escape
    [ ! -e "$CROSS/canary" ] && [ ! -e "$CROSS/escaped" ] ||
        bad cross-escape "$RUNLABEL host cross/ gained an escaped file"
    need cross-inside cross_rename_inside 0
    need cross-inside cross_rename_inside_ok 1
    [ -f "$EXT/cross_pos" ] ||
        bad cross-inside "$RUNLABEL host ext/cross_pos missing"
    needneg bind-escape bind_escape
    needneg bind-escape bind_escape_deep
    needpos bind-inside bind_inside
    need bind-inside bind_inside_ok 1
    need bind-inside bind_clamp_ok 1
    need fault-getdents getdents_badbuf 1
    need fault-sigmask sigprocmask_badbuf 1
    needpos fd-reopen fd_reopen_read
    need fd-reopen fd_reopen_denied -13
    need signal-window sigwin 1
    need exec-seccomp exec_seccomp 1
    [ "$(cat "$OUTSIDE/rofile" 2>/dev/null)" = "ROFILE" ] ||
        bad fd-reopen "$RUNLABEL outside/rofile was modified"

    # host canaries: no escape ever touched them
    [ "$(cat "$OUTSIDE/canary" 2>/dev/null)" = CANARY ] ||
        bad host-canary "$RUNLABEL outside/canary modified"
    [ "$(cat "$TD/canary" 2>/dev/null)" = BINDCANARY ] ||
        bad host-canary "$RUNLABEL bind-escape canary modified"
  done
done

# --- report ----------------------------------------------------------------
for id in "${CASE_IDS[@]}"; do
    if [ -n "${CASE_BAD[$id]:-}" ]; then
        FAIL=$((FAIL + 1))
        printf 'FAIL %-17s %s\n' "$id" "${CASE_BAD[$id]}"
    elif [ "$id" = l2s-guess ] && [ "$L2S_SHADOW_SEEN" -eq 0 ] &&
         [ "$L2S_NATIVE_SEEN" -eq 1 ]; then
        SKIP=$((SKIP + 1))
        printf 'SKIP %-17s native hardlinks work; no -L shadow to test\n' "$id"
    else
        PASS=$((PASS + 1))
        printf 'PASS %-17s %s\n' "$id" "${CASE_DESC[$id]}"
    fi
done
printf '\nSUMMARY pass=%d fail=%d skip=%d cases=%d runs=%d roots=%d modes=2\n' \
    "$PASS" "$FAIL" "$SKIP" "${#CASE_IDS[@]}" "$RUN" "${#ROOTS[@]}"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)
