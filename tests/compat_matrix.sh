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
trap 'rm -rf "$TD"' EXIT INT TERM
mkdir -p "$TD/root/work/sub" "$TD/root/dev" "$TD/root/proc" "$TD/rohost"
printf 'data\n' > "$TD/rohost/ro.txt"
printf 'data\n' > "$TD/root/work/sub/file"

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
static void wr(const char *s, long n) { sc6(64, 1, (long)s, n, 0, 0, 0); }
static void mark(char c) { char b[3] = {'#', c, '\n'}; sc6(64, 2, (long)b, 3, 0, 0, 0); }
static void fail(long c) {
    char b[2] = {(char)('0' + c % 10), '\n'};
    wr("FAIL ", 5);
    wr(b, 2);
    sc6(94, c, 0, 0, 0, 0, 0);
    for (;;) {}
}
void _start(void) {
    char buf[4096];
    mark('0');
    /* removed cwd */
    if (sc6(34, -100, (long)"/work/gone", 0755, 0, 0, 0) < 0) fail(1);
    if (sc6(49, (long)"/work/gone", 0, 0, 0, 0, 0) < 0) fail(2);
    if (sc6(35, -100, (long)"/work/gone", 0x200, 0, 0, 0) < 0) fail(3);
    if (sc6(17, (long)buf, sizeof(buf), 0, 0, 0, 0) != -2) fail(4);
    mark('1');
    /* ftruncate through a read-only bind */
    long fd = sc6(56, -100, (long)"/work/ro/ro.txt", 0, 0, 0, 0);
    if (fd < 0) fail(5);
    if (sc6(46, fd, 1, 0, 0, 0, 0) != -30) fail(6);
    sc6(57, fd, 0, 0, 0, 0, 0);
    mark('2');
    /* openat2 scoping */
    long d = sc6(56, -100, (long)"/work", 0x200000 | 0x10000, 0, 0, 0);
    if (d < 0) fail(7);
    struct how hb = {0, 0, 0x08};
    long f1 = sc6(437, d, (long)"sub/file", (long)&hb, sizeof(hb), 0, 0);
    if (f1 < 0) fail(8);
    sc6(57, f1, 0, 0, 0, 0, 0);
    struct how he = {0, 0, 0x08};
    if (sc6(437, d, (long)"../sub/file", (long)&he, sizeof(he), 0, 0) != -18) fail(9);
    struct how hi = {0, 0, 0x10};
    long f2 = sc6(437, d, (long)"/sub/file", (long)&hi, sizeof(hi), 0, 0);
    if (f2 < 0) fail(10);
    sc6(57, f2, 0, 0, 0, 0, 0);
    mark('3');
    /* memfd + execveat(AT_EMPTY_PATH) */
    long pfd = sc6(56, -100, (long)"/work/payload", 0, 0, 0, 0);
    if (pfd < 0) fail(11);
    mark('4');
    long n = sc6(63, pfd, (long)buf, sizeof(buf), 0, 0, 0);
    if (n <= 0) fail(12);
    mark('5');
    sc6(57, pfd, 0, 0, 0, 0, 0);
    mark('6');
    long mfd = sc6(279, (long)"payload", 0, 0, 0, 0, 0);
    if (mfd < 0) fail(13);
    mark('7');
    if (sc6(64, mfd, (long)buf, n, 0, 0, 0) != n) fail(14);
    mark('8');
    char *argv[2] = {"payload", 0};
    char *envp[3] = {"PATH=/bin", "FASTPROOT_DEBUG=1", 0};
    mark('9');
    sc6(281, mfd, (long)"", (long)argv, (long)envp, 0x1000, 0);
    fail(15);
}
EOF

cat > "$TD/execat.c" <<'EOF'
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
void _start(void) {
    long fd = sc6(56, -100, (long)"/work/payload", 0, 0, 0, 0);
    if (fd < 0) sc6(94, 20, 0, 0, 0, 0, 0);
    char *argv[2] = {"payload", 0};
    char *envp[3] = {"PATH=/bin", "FASTPROOT_DEBUG=1", 0};
    sc6(281, fd, 0, (long)argv, (long)envp, 0x1000, 0);
    sc6(94, 21, 0, 0, 0, 0, 0);
    for (;;) {}
}
EOF

CFLAGS="-O2 -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker"
$CC $CFLAGS "$TD/payload.c" -o "$TD/root/work/payload" || exit 2
$CC $CFLAGS "$TD/probe.c" -o "$TD/root/work/probe" || exit 2
$CC $CFLAGS "$TD/execat.c" -o "$TD/root/work/execat" || exit 2
direct=$("$FP" -r "$TD/root" -w /work /work/payload 2>"$TD/direct.err"); drc=$?
fdout=$(FASTPROOT_DEBUG=1 "$FP" -r "$TD/root" -w /work /work/execat 2>"$TD/execat.err"); frc=$?
echo "compat_matrix: direct rc=$drc out=${direct:-<empty>}; fd-exec rc=$frc out=${fdout:-<empty>}" >&2
[ "$drc" -eq 0 ] && [ "$direct" = MEMFD_OK ] || { cat "$TD/direct.err" >&2; echo "compat_matrix: direct payload failed" >&2; exit 1; }
[ "$frc" -eq 0 ] && [ "$fdout" = MEMFD_OK ] || { cat "$TD/execat.err" >&2; echo "compat_matrix: fd execveat failed" >&2; exit 1; }
out=$("$FP" -r "$TD/root" -b /dev -b /proc \
        -b "$TD/rohost:/work/ro:ro" -w /work /work/probe 2>"$TD/probe.err")
rc=$?
if [ "$rc" -ne 0 ] || [ "$out" != "MEMFD_OK" ]; then
    cat "$TD/probe.err" >&2
    echo "compat_matrix: failed (rc=$rc): $out" >&2
    exit 1
fi
echo "COMPAT_MATRIX_OK"
