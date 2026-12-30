#!/usr/bin/env bash
# Headless QEMU aarch64 smoke on two kernel variants; console must show
# FP_QEMU_PASS and no FP_QEMU_FAIL.
#   KERNEL_44   Linux 4.4 arm64 Image, 4 KiB, CONFIG_CROSS_MEMORY_ATTACH=n (no pvm)
#   KERNEL_612  Linux 6.12 arm64 Image, 16 KiB (CONFIG_ARM64_16K_PAGES=y)
# Env: ALPINE_TARBALL, FP_BIN, LOADER_BIN, PRELOAD_BIN, CC, QEMU_BIN,
#      QEMU_TIMEOUT (per boot, 300), QEMU_MT_REPS (3), WORK_DIR.
# Usage: KERNEL_44=... KERNEL_612=... scripts/ci-qemu-test.sh
# Exit: 0 both boots passed, 1 a run failed, 2 setup problem.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd) || exit 2
FP_BIN=${FP_BIN:-$ROOT/bin/fastproot}
LOADER_BIN=${LOADER_BIN:-$ROOT/bin/fastproot-loader}
PRELOAD_BIN=${PRELOAD_BIN:-$ROOT/bin/libfp_preload.so}
CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
QEMU_BIN=${QEMU_BIN:-qemu-system-aarch64}
# QEMU_TIMEOUT is per boot; 300s covers TCG headroom for ~60-120s of guest checks.
QEMU_TIMEOUT=${QEMU_TIMEOUT:-300}
QEMU_MT_REPS=${QEMU_MT_REPS:-3}
ALPINE_TARBALL=${ALPINE_TARBALL:-}
ALPINE_URL=https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.3-aarch64.tar.gz

fail() { echo "ci-qemu-test: FAIL: $*" >&2; exit 1; }
note() { echo "ci-qemu-test: $*"; }
case $QEMU_MT_REPS in
    ''|*[!0-9]*) fail "QEMU_MT_REPS must be a positive integer: $QEMU_MT_REPS" ;;
esac
[ "$QEMU_MT_REPS" -ge 1 ] || fail "QEMU_MT_REPS must be >= 1: $QEMU_MT_REPS"

[ -n "${KERNEL_44:-}" ] || fail "KERNEL_44 not set (Linux 4.4 LTS 4K Image)"
[ -n "${KERNEL_612:-}" ] || fail "KERNEL_612 not set (Linux 6.12 LTS 16K Image)"
[ -r "$KERNEL_44" ] || fail "KERNEL_44 unreadable: $KERNEL_44"
[ -r "$KERNEL_612" ] || fail "KERNEL_612 unreadable: $KERNEL_612"
[ -x "$FP_BIN" ] || fail "missing launcher: $FP_BIN (run make first)"
[ -x "$LOADER_BIN" ] || fail "missing loader: $LOADER_BIN (run make first)"
[ -e "$PRELOAD_BIN" ] || fail "missing preload: $PRELOAD_BIN (run make first)"
[ -n "$CC" ] || fail "no C compiler (set CC)"
command -v "$QEMU_BIN" >/dev/null 2>&1 || fail "missing $QEMU_BIN"
command -v cpio >/dev/null 2>&1 || fail "missing cpio"
command -v timeout >/dev/null 2>&1 || fail "missing timeout"
command -v gzip >/dev/null 2>&1 || fail "missing gzip"

TMPBASE=${WORK_DIR:-${TMPDIR:-}}
if [ -z "$TMPBASE" ]; then
    if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ]; then
        TMPBASE=$PREFIX/tmp
    else
        TMPBASE=/tmp
    fi
fi
WORK=$(mktemp -d "$TMPBASE/fp-qemu.XXXXXX") || fail "cannot create work dir"
trap 'rm -rf "$WORK"' EXIT INT TERM

if [ -z "$ALPINE_TARBALL" ]; then
    ALPINE_TARBALL="$WORK/alpine-minirootfs.tar.gz"
    command -v curl >/dev/null 2>&1 || fail "missing curl for Alpine download"
    note "fetching $ALPINE_URL"
    curl -fsSL -o "$ALPINE_TARBALL" "$ALPINE_URL" ||
        fail "cannot download Alpine minirootfs"
fi
[ -r "$ALPINE_TARBALL" ] || fail "ALPINE_TARBALL unreadable: $ALPINE_TARBALL"

check_kernel() { # <label> <path> <expected-pages>
    local label=$1 kernel=$2 pages=$3 desc
    if command -v file >/dev/null 2>&1; then
        desc=$(file -b "$kernel" 2>/dev/null || true)
        note "$label kernel: $desc"
        case $desc in
        *"Linux kernel"*) ;;
        *) fail "$label kernel is not an arm64 Linux Image: $desc" ;;
        esac
        case $desc in
        *"4K pages"*)
            [ "$pages" = 4 ] || fail "$label kernel reports 4K pages, need ${pages}K" ;;
        *"16K pages"*)
            [ "$pages" = 16 ] || fail "$label kernel reports 16K pages, need ${pages}K" ;;
        esac
    fi
}

# Build the initramfs.

INITROOT="$WORK/root"
mkdir -p "$INITROOT/bin" "$INITROOT/libexec/fastproot" "$INITROOT/opt" \
    || fail "cannot create initramfs tree"
tar -xzf "$ALPINE_TARBALL" -C "$INITROOT" --exclude='./dev/*' --exclude='dev/*' ||
    fail "cannot extract Alpine"
cp "$FP_BIN" "$INITROOT/bin/fastproot" || fail "cannot install fastproot"
chmod 755 "$INITROOT/bin/fastproot"
cp "$LOADER_BIN" "$INITROOT/libexec/fastproot/fastproot-loader" ||
    fail "cannot install loader"
cp "$PRELOAD_BIN" "$INITROOT/libexec/fastproot/libfp_preload.so" ||
    fail "cannot install preload"
chmod 755 "$INITROOT/libexec/fastproot/fastproot-loader"

# bin/fastproot is a host-cc binary: copy its host ld-linux/libc closure into the initramfs.
copy_host_runtime() { # <binary>
    local bin=$1 ldd_out libfile dest
    if command -v ldd >/dev/null 2>&1; then
        ldd_out=$(ldd "$bin" 2>&1 || true)
        case $ldd_out in
        *"not a dynamic executable"* | *"statically linked"*)
            note "$(basename "$bin") is static; no host runtime libraries to copy"
            return 0
            ;;
        esac
        while IFS= read -r libfile; do
            [ -r "$libfile" ] || fail "ldd reported unreadable library: $libfile"
            dest="$INITROOT$libfile"
            mkdir -p "$(dirname "$dest")" || fail "cannot create $(dirname "$dest")"
            cp -L "$libfile" "$dest" || fail "cannot copy host library $libfile"
            note "initramfs host runtime: $libfile"
        done < <(printf '%s\n' "$ldd_out" | awk '
            { for (i = 1; i <= NF; i++) if ($i ~ /^\//) { print $i; break } }')
        case $ldd_out in
        */*) ;;
        *) note "ldd produced no library paths for $(basename "$bin"); if it is dynamic, copy the host ld-linux and libc manually" ;;
        esac
    else
        note "ldd not found; assuming $(basename "$bin") is static (if dynamic, copy host ld-linux and libc into the initramfs)"
    fi
}
copy_host_runtime "$FP_BIN"

cat > "$WORK/guest.c" <<'EOF'
typedef long i64;
static i64 sc6(i64 n, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}
void _start(void) {
    char b[64];
    i64 fd = sc6(56, -100, (i64)"/etc/alpine-release", 0, 0, 0, 0);
    i64 n = fd >= 0 ? sc6(63, fd, (i64)b, sizeof(b), 0, 0, 0) : fd;
    if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
    if (n > 0) {
        sc6(64, 1, (i64)"QEMU_GUEST_OK\n", 14, 0, 0, 0);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    sc6(64, 1, (i64)"QEMU_GUEST_FAIL\n", 16, 0, 0, 0);
    sc6(94, 1, 0, 0, 0, 0, 0);
    for (;;) {}
}
EOF
"$CC" -O2 -nostdlib -static -fno-pie -Wl,-e,_start \
    -Wl,-z,max-page-size=16384 -o "$INITROOT/opt/fp-qemu-guest" \
    "$WORK/guest.c" || fail "cannot build guest probe"

# Additional static probes: w2_trap_probe (pvm wrap fallback), neg_clr (flush hole).
probe_target=()
case $(basename "$CC") in
*clang*) probe_target=(--target=aarch64-linux-gnu) ;;
esac
build_probe() { # <name> <src> [extra link args...]
    local name=$1 src=$2
    shift 2
    "$CC" ${probe_target[@]+"${probe_target[@]}"} -O1 -static -nostdlib \
        -ffreestanding -fno-stack-protector -fno-builtin \
        -mgeneral-regs-only -mno-outline-atomics -Wl,-e,_start \
        "$@" -o "$INITROOT/opt/$name" "$src" ||
        fail "cannot build probe $name"
    chmod 755 "$INITROOT/opt/$name"
}
build_probe w2_trap_probe "$ROOT/tests/w2_trap_probe.c" \
    -Wl,-z,max-page-size=16384
# BTI guest probe: -mbranch-protection=bti adds AARCH64_FEATURE_1_BTI and
# bti landing pads so an indirect call through a function pointer is a real
# BTI exercise.  fastproot's own binaries stay -mbranch-protection=none.
build_probe bti_probe "$ROOT/tests/bti_probe.c" \
    -mbranch-protection=bti -Wl,-z,max-page-size=16384
cat > "$WORK/neg_clr.ld" <<'LDEOF'
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); far PT_LOAD FLAGS(4); }
SECTIONS {
 . = 0x200000;
 .text : { *(.text*) *(.rodata*) } :text
 .data : { *(.data*) *(.sdata*) } :data
 .bss : { *(.bss*) *(COMMON) } :data
 . = 0x300000;
 .farro : { *(.farro) } :far
 /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.ARM.exidx*) }
}
LDEOF
build_probe neg_clr "$ROOT/tests/neg_clr.c" -Wl,-T,"$WORK/neg_clr.ld"

# Freestanding guest-seccomp ENOSYS probe for openat2/renameat2/statx/faccessat2/
# fchmodat2/close_range/pvm fallbacks, including bad-pointer EFAULT handling.
cat > "$WORK/fallback_probe.c" <<'EOF'
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}
static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void wstr(const char *s) { sc6(64, 1, (long)s, slen(s), 0, 0, 0); }
static void fail(long c) {
    wstr("FALLBACK_FAIL\n");
    sc6(94, c, 0, 0, 0, 0, 0);
    for (;;) {}
}

struct how { u64 flags, mode, resolve; };
struct sock_filter { u16 code; u8 jt, jf; u32 k; };
struct sock_fprog { u16 len; struct sock_filter *filter; };

#define SECCOMP_RET_ERRNO 0x00050000
#define SECCOMP_RET_ALLOW 0x7fff0000
static struct sock_filter g_filt[] = {
    { 0x20, 0, 0, 0 },                    /* A = seccomp_data.nr */
    { 0x15, 0, 1, 437 },                  /* openat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 276 },                  /* renameat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 436 },                  /* close_range */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 291 },                  /* statx */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 439 },                  /* faccessat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 452 },                  /* fchmodat2 */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 270 },                  /* process_vm_readv */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x15, 0, 1, 271 },                  /* process_vm_writev */
    { 0x06, 0, 0, SECCOMP_RET_ERRNO | 38 },
    { 0x06, 0, 0, SECCOMP_RET_ALLOW },
};

#define AT_FDCWD (-100)
#define O_RDONLY 0
#define O_WRONLY 1
#define O_CREAT 0100
#define O_TRUNC 01000
#define O_CLOEXEC 02000000

void _start(void) {
    if (sc6(167, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0) != 0) fail(1);
    struct sock_fprog prog = { (u16)(sizeof(g_filt) / sizeof(g_filt[0])), g_filt };
    if (sc6(277, 1 /* SECCOMP_SET_MODE_FILTER */, 0, (long)&prog, 0, 0, 0) != 0)
        fail(2);

    struct how h = { O_RDONLY | O_CLOEXEC, 0, 0 };
    long fd = sc6(437, AT_FDCWD, (long)"/work/w2p", (long)&h, sizeof(h), 0, 0);
    if (fd < 0) fail(3);
    char b = 0;
    if (sc6(63, fd, (long)&b, 1, 0, 0, 0) != 1 || b != 'P') fail(4);
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (sc6(437, AT_FDCWD, (long)"/work/w2p", 16, sizeof(h), 0, 0) != -14)
        fail(5);

    struct how hw = { O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0 };
    fd = sc6(437, AT_FDCWD, (long)"/work/fb_one", (long)&hw, sizeof(hw), 0, 0);
    if (fd < 0) fail(6);
    if (sc6(64, fd, (long)"a", 1, 0, 0, 0) != 1) fail(7);
    sc6(57, fd, 0, 0, 0, 0, 0);

    unsigned char st[256];
    for (int i = 0; i < 256; i++) st[i] = 0;
    if (sc6(291, AT_FDCWD, (long)"/work/fb_one", 0, 0x7ff, (long)st, 0) != 0)
        fail(8);
    if ((*(u16 *)(st + 28) & 0170000U) != 0100000U) fail(9);

    if (sc6(439, AT_FDCWD, (long)"/work/fb_one", 4, 0, 0, 0) != 0) fail(10);
    if (sc6(452, AT_FDCWD, (long)"/work/fb_one", 0600, 0, 0, 0) != 0) fail(11);
    if (sc6(79, AT_FDCWD, (long)"/work/fb_one", (long)st, 0, 0, 0) != 0) fail(12);
    if ((*(u32 *)(st + 16) & 07777U) != 0600U) fail(13);

    fd = sc6(56, AT_FDCWD, (long)"/work/fb_r1",
             O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    if (fd < 0) fail(14);
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (sc6(276, AT_FDCWD, (long)"/work/fb_r1",
            AT_FDCWD, (long)"/work/fb_r2", 0, 0) != 0) fail(15);
    if (sc6(79, AT_FDCWD, (long)"/work/fb_r2", (long)st, 0, 0, 0) != 0) fail(16);
    if (sc6(79, AT_FDCWD, (long)"/work/fb_r1", (long)st, 0, 0, 0) != -2) fail(17);

    fd = sc6(56, AT_FDCWD, (long)"/etc/alpine-release", O_RDONLY, 0, 0, 0);
    if (fd < 0) fail(18);
    long fa = sc6(25, fd, 0 /* F_DUPFD */, 40, 0, 0, 0);
    long fb = sc6(25, fd, 0, 40, 0, 0, 0);
    if (fa < 40 || fb < 40 || fa == fb) fail(19);
    if (sc6(436, fa, fb, 0, 0, 0, 0) != 0) fail(20);
    if (sc6(25, fa, 1 /* F_GETFD */, 0, 0, 0, 0) != -9) fail(21);
    if (sc6(25, fb, 1, 0, 0, 0, 0) != -9) fail(22);
    sc6(57, fd, 0, 0, 0, 0, 0);

    wstr("FALLBACK_OK\n");
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
EOF
build_probe fallback_probe "$WORK/fallback_probe.c" -Wl,-z,max-page-size=16384

# Dynamic musl probes link Alpine libc so preload/svc-patch run on a real kernel.
[ -e "$INITROOT/lib/libc.musl-aarch64.so.1" ] ||
    fail "Alpine minirootfs lacks lib/libc.musl-aarch64.so.1"
build_dyn_probe() { # <name> <src> [extra link args...]
    local name=$1 src=$2
    shift 2
    "$CC" ${probe_target[@]+"${probe_target[@]}"} -O2 -fPIE -pie -nostdlib \
        -mgeneral-regs-only -mno-outline-atomics -fno-builtin \
        -fno-stack-protector -Wl,-e,_start \
        -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
        -Wl,-z,max-page-size=16384 \
        -o "$INITROOT/opt/$name" "$src" "$@" \
        -L"$INITROOT/lib" -Wl,-l:libc.musl-aarch64.so.1 ||
        fail "cannot build dynamic probe $name"
    chmod 755 "$INITROOT/opt/$name"
}
build_dyn_probe w6_shm_probe "$ROOT/tests/w6_shm_probe.c" -lgcc
build_dyn_probe w6_shm_recheck2 "$ROOT/tests/w6_shm_recheck2.c" -lgcc
# Optional dynamic musl BTI probe: Alpine's libc is not BTI-built, but the
# probe object carries the BTI property.  Guarded: a toolchain that rejects
# -mbranch-protection=bti leaves the static bti_probe as the sole BTI check.
if "$CC" ${probe_target[@]+"${probe_target[@]}"} -O2 -fPIE -pie -nostdlib \
    -mgeneral-regs-only -mno-outline-atomics -fno-builtin \
    -fno-stack-protector -mbranch-protection=bti -Wl,-e,_start \
    -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
    -Wl,-z,max-page-size=16384 \
    -o "$INITROOT/opt/bti_probe_dyn" "$ROOT/tests/bti_probe.c" -lgcc \
    -L"$INITROOT/lib" -Wl,-l:libc.musl-aarch64.so.1 2>/dev/null; then
    chmod 755 "$INITROOT/opt/bti_probe_dyn"
else
    rm -f "$INITROOT/opt/bti_probe_dyn"
    note "toolchain rejects -mbranch-protection=bti for dynamic probe; static BTI probe only"
fi

# Rootfs fixture for the -r, pvm, neg_clr, fallback and overlay checks.
mkdir -p "$INITROOT/rootfs/etc" "$INITROOT/rootfs/opt" "$INITROOT/rootfs/work" ||
    fail "cannot create initramfs rootfs fixture"
printf '3.21.3\n' > "$INITROOT/rootfs/etc/alpine-release" ||
    fail "cannot write rootfs alpine-release"
printf 'PVM\n' > "$INITROOT/rootfs/work/w2p" ||
    fail "cannot write rootfs w2p fixture"
cp "$INITROOT/opt/fp-qemu-guest" "$INITROOT/rootfs/opt/fp-qemu-guest" ||
    fail "cannot install rootfs guest"
cp "$INITROOT/opt/w2_trap_probe" "$INITROOT/rootfs/opt/w2_trap_probe" ||
    fail "cannot install rootfs w2 probe"
# Lower tree for the --overlay smoke (must stay untouched by guest writes).
mkdir -p "$INITROOT/rootfs/ovl/dir/sub" ||
    fail "cannot create rootfs overlay fixture"
printf 'LOWER_A\n' > "$INITROOT/rootfs/ovl/fileA" ||
    fail "cannot write rootfs ovl fileA"
printf 'LOWER_B\n' > "$INITROOT/rootfs/ovl/dir/sub/fileB" ||
    fail "cannot write rootfs ovl fileB"
printf 'LOWER_DEL\n' > "$INITROOT/rootfs/ovl/delme" ||
    fail "cannot write rootfs ovl delme"
printf 'LOWER_REC\n' > "$INITROOT/rootfs/ovl/recme" ||
    fail "cannot write rootfs ovl recme"
cp "$INITROOT/opt/neg_clr" "$INITROOT/rootfs/opt/neg_clr" ||
    fail "cannot install rootfs neg_clr"
cp "$INITROOT/opt/fallback_probe" "$INITROOT/rootfs/opt/fallback_probe" ||
    fail "cannot install rootfs fallback_probe"
cp "$INITROOT/opt/w6_shm_probe" "$INITROOT/rootfs/opt/w6_shm_probe" ||
    fail "cannot install rootfs w6_shm_probe"
cp "$INITROOT/opt/w6_shm_recheck2" "$INITROOT/rootfs/opt/w6_shm_recheck2" ||
    fail "cannot install rootfs w6_shm_recheck2"
chmod 755 "$INITROOT/rootfs/opt/fp-qemu-guest" \
    "$INITROOT/rootfs/opt/w2_trap_probe" "$INITROOT/rootfs/opt/neg_clr" \
    "$INITROOT/rootfs/opt/fallback_probe" \
    "$INITROOT/rootfs/opt/w6_shm_probe" \
    "$INITROOT/rootfs/opt/w6_shm_recheck2"

cat > "$INITROOT/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null || true
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /tmp /dev/shm
# tmpfs /tmp guarantees MAP_SHARED support for the --probe dir_epoch file
# (dir_epoch=shm is asserted below) before any temp files are created.
mount -t tmpfs -o mode=1777 tmpfs /tmp 2>/dev/null || true
mount -t tmpfs -o mode=1777 tmpfs /dev/shm 2>/dev/null || true
mkdir -p /tmp/shm
if ( : > /dev/shm/.wtest ) 2>/dev/null; then
    rm -f /dev/shm/.wtest
    shm_bind=/dev/shm
else
    shm_bind=/tmp/shm
fi
echo "FP_QEMU_SHM_DIR $shm_bind"
echo "FP_QEMU_BOOT $(uname -r)"
fail=0
/bin/fastproot --probe >/tmp/probe.json 2>/tmp/probe.err
rc=$?
cat /tmp/probe.json
echo
if [ "$rc" -eq 0 ] && grep -q '"ok":true' /tmp/probe.json; then
    echo "FP_QEMU_PASS probe"
else
    echo "FP_QEMU_CHECK_FAIL probe rc=$rc"
    cat /tmp/probe.err
    fail=1
fi
de=$(sed -n 's/.*"dir_epoch":"\([^"]*\)".*/\1/p' /tmp/probe.json 2>/dev/null)
echo "FP_QEMU_DIR_EPOCH got=${de:-missing} want=shm"
if [ "$de" = "shm" ]; then
    echo "FP_QEMU_PASS dir_epoch"
else
    echo "FP_QEMU_CHECK_FAIL dir_epoch got=${de:-missing} want=shm"
    fail=1
fi
check_guest() { # <label> <command...>
    guest_label=$1
    shift
    guest_out=$("$@" 2>"/tmp/$guest_label.err")
    guest_rc=$?
    echo "FP_QEMU_GUEST $guest_label out=$guest_out rc=$guest_rc"
    if [ "$guest_rc" -eq 0 ] && [ "$guest_out" = "QEMU_GUEST_OK" ]; then
        echo "FP_QEMU_PASS $guest_label"
    else
        echo "FP_QEMU_CHECK_FAIL guest $guest_label rc=$guest_rc"
        cat "/tmp/$guest_label.err"
        fail=1
    fi
}
check_cmd() { # <label> <expected-output> <command...>
    cmd_label=$1
    cmd_want=$2
    shift 2
    cmd_out=$("$@" 2>"/tmp/$cmd_label.err")
    cmd_rc=$?
    echo "FP_QEMU_CMD $cmd_label out=$cmd_out rc=$cmd_rc"
    if [ "$cmd_rc" -eq 0 ] && [ "$cmd_out" = "$cmd_want" ]; then
        echo "FP_QEMU_PASS $cmd_label"
    else
        echo "FP_QEMU_CHECK_FAIL $cmd_label rc=$cmd_rc out=$cmd_out"
        cat "/tmp/$cmd_label.err"
        fail=1
    fi
}
check_contains() { # <label> <fixed-output-needle> <command...>
    has_label=$1
    has_want=$2
    shift 2
    has_out=$("$@" 2>"/tmp/$has_label.err")
    has_rc=$?
    echo "FP_QEMU_CMD $has_label out=$has_out rc=$has_rc"
    if [ "$has_rc" -eq 0 ] && printf '%s\n' "$has_out" | grep -qF "$has_want"; then
        echo "FP_QEMU_PASS $has_label"
    else
        echo "FP_QEMU_CHECK_FAIL $has_label rc=$has_rc want=$has_want"
        cat "/tmp/$has_label.err"
        fail=1
    fi
}
check_guest guest /bin/fastproot --clean-env /opt/fp-qemu-guest
check_guest rootfs /bin/fastproot --clean-env -r /rootfs /opt/fp-qemu-guest
/opt/w2_trap_probe wrap-pvm /bin/fastproot --clean-env -0 \
    -k 6.6.0-fastproot -r /rootfs /opt/w2_trap_probe pvm \
    >/tmp/pvm.out 2>/tmp/pvm.err
rc=$?
if [ "$rc" -eq 0 ]; then
    echo "FP_QEMU_PASS pvm"
else
    echo "FP_QEMU_CHECK_FAIL pvm rc=$rc"
    cat /tmp/pvm.err
    fail=1
fi
/bin/fastproot --clean-env -r /rootfs /opt/neg_clr \
    >/tmp/neg_clr.out 2>/tmp/neg_clr.err
rc=$?
if [ "$rc" -eq 0 ]; then
    echo "FP_QEMU_PASS neg_clr"
else
    echo "FP_QEMU_CHECK_FAIL neg_clr rc=$rc"
    cat /tmp/neg_clr.err
    fail=1
fi
# Runtime ENOSYS fallbacks (openat2/renameat2/statx/faccessat2/fchmodat2/
# close_range) with process_vm_* denied.  fallback_probe is static (no
# interpreter, so Tier A preload is not applicable): the default run uses
# the combined path (svc-patch where sites exist + SIGSYS fallback), and
# --no-svc-patch forces/asserts the SIGSYS tier for the same checks.
check_cmd fallback FALLBACK_OK /bin/fastproot --clean-env -r /rootfs /opt/fallback_probe
check_cmd fallback_nosvc FALLBACK_OK /bin/fastproot --clean-env --no-svc-patch -r /rootfs /opt/fallback_probe
# Dynamic Alpine userland.  /bin/sh is Alpine's dynamically linked busybox
# (PT_INTERP /lib/ld-musl-aarch64.so.1); dynbin /sbin/apk (a separate
# multi-library dynamic C binary) independently proves dynamic loading.
# The SIGSYS Tier C filter always remains, so no run is single-tier; engage
# the targeted tiers explicitly with the same chained-exec workload:
#   dynsh_nosvc     --no-svc-patch: Tier A preload asserted by LD_PRELOAD
#                   visible after a chained exec (loader injects
#                   /.fp/libfp_preload.so), SIGSYS tier active.
#   dynsh_nopreload --no-preload: same workload must show LD_PRELOAD absent,
#                   and Tier B svc-patch engagement is asserted by fewer
#                   SIGSYS trap lines than dynsh_nosvc (--diag=json writes
#                   {"fastproot":"trap",...} lines to FASTPROOT_DIAG_FILE; no
#                   per-run patched-site counter exists in the diag output).
rm -f /tmp/diag_nosvc /tmp/diag_nopreload
check_cmd dynsh QEMU_GUEST_OK /bin/fastproot --clean-env -r / /bin/sh -c 'echo QEMU_GUEST_OK'
check_cmd dynsh_nosvc "QEMU_GUEST_OK:/.fp/libfp_preload.so" \
    /usr/bin/env FASTPROOT_DIAG_FILE=/tmp/diag_nosvc \
    /bin/fastproot --clean-env --diag=json --no-svc-patch -r / \
    /bin/sh -c 'exec /bin/sh -c "echo QEMU_GUEST_OK:\$LD_PRELOAD"'
check_cmd dynsh_nopreload "QEMU_GUEST_OK:" \
    /usr/bin/env FASTPROOT_DIAG_FILE=/tmp/diag_nopreload \
    /bin/fastproot --clean-env --diag=json --no-preload -r / \
    /bin/sh -c 'exec /bin/sh -c "echo QEMU_GUEST_OK:\$LD_PRELOAD"'
check_contains dynbin apk-tools /bin/fastproot --clean-env -r / /sbin/apk --version
# BTI: 6.x kernels with -cpu max expose HWCAP2_BTI (bit 17 of AT_HWCAP2) and
# support PROT_BTI mappings; the probe runs natively and through fastproot in
# default/--no-svc-patch/--wx-so-fallback modes.  Linux 4.4 predates BTI, so
# that profile prints SKIP instead of failing.  fastproot's own binaries are
# built -mbranch-protection=none (KERNELS.md / LIMITATIONS.md policy).
case $(uname -r) in
6.*)
    bti_hw=$(/opt/bti_probe 2>/tmp/bti_hw.err)
    bti_rc=$?
    echo "FP_QEMU_BTI hw rc=$bti_rc"
    printf '%s\n' "$bti_hw"
    if [ "$bti_rc" -eq 0 ] &&
        printf '%s\n' "$bti_hw" | grep -qF 'HWCAP2_BTI=1' &&
        printf '%s\n' "$bti_hw" | grep -qF 'QEMU_BTI_OK'; then
        echo "FP_QEMU_PASS bti_hw"
    else
        echo "FP_QEMU_CHECK_FAIL bti_hw rc=$bti_rc"
        cat /tmp/bti_hw.err
        fail=1
        bti_fail=1
    fi
    : "${bti_fail:=0}"
    for bti_bin in bti_probe bti_probe_dyn; do
        [ -x "/opt/$bti_bin" ] || continue
        for bti_mode in default nosvc wx; do
            case $bti_mode in
            default) bti_extra=; bti_root= ;;
            nosvc) bti_extra=--no-svc-patch; bti_root= ;;
            wx) bti_extra=--wx-so-fallback; bti_root= ;;
            esac
            case $bti_bin in
            bti_probe_dyn) bti_root='-r /'; bti_binds='' ;;
            *) bti_binds='-b /proc' ;;
            esac
            bti_out=$(/bin/fastproot --clean-env $bti_extra $bti_root \
                $bti_binds "/opt/$bti_bin" \
                2>"/tmp/bti_${bti_bin}_${bti_mode}.err")
            bti_rc=$?
            echo "FP_QEMU_BTI $bti_bin $bti_mode rc=$bti_rc"
            if [ "$bti_rc" -eq 0 ] &&
                printf '%s\n' "$bti_out" | grep -qF 'QEMU_BTI_OK' &&
                printf '%s\n' "$bti_out" | grep -qF 'HWCAP2_BTI=1'; then
                echo "FP_QEMU_PASS bti_${bti_bin}_${bti_mode}"
            else
                echo "FP_QEMU_CHECK_FAIL bti_${bti_bin}_${bti_mode} rc=$bti_rc out=$bti_out"
                cat "/tmp/bti_${bti_bin}_${bti_mode}.err"
                bti_fail=1
                fail=1
            fi
        done
    done
    if [ "$bti_fail" -eq 0 ]; then
        echo "FP_QEMU_BTI_PASS $(uname -r)"
    else
        echo "FP_QEMU_BTI_FAIL $(uname -r)"
    fi
    ;;
*)
    echo "FP_QEMU_BTI_SKIP kernel=$(uname -r)"
    ;;
esac
trap_nosvc=0
[ -f /tmp/diag_nosvc ] && trap_nosvc=$(wc -l < /tmp/diag_nosvc | tr -d ' ')
trap_nopreload=0
[ -f /tmp/diag_nopreload ] && trap_nopreload=$(wc -l < /tmp/diag_nopreload | tr -d ' ')
echo "FP_QEMU_TRAP_COUNTS nosvc=$trap_nosvc nopreload=$trap_nopreload"
if [ "$trap_nosvc" -gt 0 ] && [ "$trap_nopreload" -lt "$trap_nosvc" ]; then
    echo "FP_QEMU_PASS svc_patch_engagement"
else
    echo "FP_QEMU_CHECK_FAIL svc_patch_engagement nosvc=$trap_nosvc nopreload=$trap_nopreload"
    fail=1
fi
# Compact --overlay smoke: create, lower copy-up/append, delete+recreate,
# lower-directory rename; host-side assertions check lower/upper/whiteout.
rm -rf /tmp/upper
mkdir -p /tmp/upper
check_cmd overlay QEMU_OVL_OK /bin/fastproot --clean-env -r /rootfs \
    --overlay=/tmp/upper -b /bin:/bin -b /usr:/usr -b /lib:/lib \
    /bin/busybox sh -c 'set -e
echo NEW > /ovl/newfile
grep -q "^NEW$" /ovl/newfile
echo MOD >> /ovl/fileA
grep -q "^MOD$" /ovl/fileA
rm /ovl/delme
[ ! -e /ovl/delme ]
rm /ovl/recme
[ ! -e /ovl/recme ]
echo RE > /ovl/recme
grep -q "^RE$" /ovl/recme
mv /ovl/dir /ovl/dir2
[ ! -e /ovl/dir ]
grep -q "^LOWER_B$" /ovl/dir2/sub/fileB
echo QEMU_OVL_OK'
ov_bad=0
[ "$(cat /rootfs/ovl/fileA 2>/dev/null)" = "LOWER_A" ] || { echo "FP_QEMU_OVL lower_fileA"; ov_bad=1; }
[ "$(cat /rootfs/ovl/delme 2>/dev/null)" = "LOWER_DEL" ] || { echo "FP_QEMU_OVL lower_delme"; ov_bad=1; }
[ "$(cat /rootfs/ovl/recme 2>/dev/null)" = "LOWER_REC" ] || { echo "FP_QEMU_OVL lower_recme"; ov_bad=1; }
[ "$(cat /rootfs/ovl/dir/sub/fileB 2>/dev/null)" = "LOWER_B" ] || { echo "FP_QEMU_OVL lower_dir"; ov_bad=1; }
[ ! -e /rootfs/ovl/dir2 ] || { echo "FP_QEMU_OVL lower_dir2"; ov_bad=1; }
[ "$(cat /tmp/upper/ovl/newfile 2>/dev/null)" = "NEW" ] || { echo "FP_QEMU_OVL upper_newfile"; ov_bad=1; }
grep -qx "LOWER_A" /tmp/upper/ovl/fileA 2>/dev/null || { echo "FP_QEMU_OVL upper_fileA_base"; ov_bad=1; }
grep -qx "MOD" /tmp/upper/ovl/fileA 2>/dev/null || { echo "FP_QEMU_OVL upper_fileA_mod"; ov_bad=1; }
[ "$(cat /tmp/upper/ovl/recme 2>/dev/null)" = "RE" ] || { echo "FP_QEMU_OVL upper_recme"; ov_bad=1; }
[ -f /tmp/upper/.fp-wh/ovl/delme.wh ] || { echo "FP_QEMU_OVL whiteout_delme"; ov_bad=1; }
[ ! -e /tmp/upper/ovl/delme ] || { echo "FP_QEMU_OVL upper_delme"; ov_bad=1; }
if [ "$ov_bad" -eq 0 ]; then
    echo "FP_QEMU_PASS overlay_host"
else
    echo "FP_QEMU_CHECK_FAIL overlay_host"
    fail=1
fi
# W6 SysV SHM dynamic probes (mt stress, X11 RMID-while-attached, recreate).
w6_binds="-b /dev -b /proc -b /lib"
if [ "$shm_bind" != "/dev/shm" ]; then
    w6_binds="$w6_binds -b $shm_bind:/dev/shm"
fi
mt_reps=__QEMU_MT_REPS__
mt_rep=1
while [ "$mt_rep" -le "$mt_reps" ]; do
    check_contains "mt_rep_$mt_rep" "PASS w6-shm mt-stress" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_probe mt
    mt_rep=$((mt_rep + 1))
done
check_contains w6_x11 "PASS w6-shm x11-rmid-attach" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_probe x11
check_contains w6_pg "PASS w6-shm pg-nattch" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_probe pg
check_contains w6_rmid "PASS w6-shm2 rmid-race" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_recheck2 rmid
check_contains w6_fork "PASS w6-shm2 fork-lock" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_recheck2 fork
check_contains w6_set "PASS w6-shm2 set-bad-id" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_recheck2 set
check_contains w6_uid "PASS w6-shm2 uid-virtual-creds" /bin/fastproot --clean-env -0 -r /rootfs $w6_binds /opt/w6_shm_recheck2 uid
check_contains w6_deleted "PASS w6-shm2 deleted-reuse" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_recheck2 deleted
check_contains w6_xdeleted "PASS w6-shm2 xproc-deleted-reuse" /bin/fastproot --clean-env -r /rootfs $w6_binds /opt/w6_shm_recheck2 xdeleted
shm_leak=0
for f in "$shm_bind"/.fp-sysv-*; do
    [ -e "$f" ] || continue
    echo "FP_QEMU_SHM_LEAK $f"
    shm_leak=1
done
if [ "$shm_leak" -eq 0 ]; then
    echo "FP_QEMU_PASS shm_clean"
else
    echo "FP_QEMU_CHECK_FAIL shm_clean"
    fail=1
fi
if [ "$fail" -eq 0 ]; then
    echo "FP_QEMU_PASS $(uname -r)"
else
    echo "FP_QEMU_FAIL $(uname -r)"
fi
poweroff -f
EOF
# Substitute host-side QEMU_MT_REPS into the init script.
sed "s/__QEMU_MT_REPS__/$QEMU_MT_REPS/" "$INITROOT/init" > "$INITROOT/init.new" &&
    mv "$INITROOT/init.new" "$INITROOT/init" ||
    fail "cannot substitute QEMU_MT_REPS into init"
chmod 755 "$INITROOT/init"

INITRAMFS="$WORK/initramfs.cpio.gz"
( cd "$INITROOT" && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -9 ) \
    > "$INITRAMFS" || fail "cannot build initramfs"
[ -s "$INITRAMFS" ] || fail "empty initramfs"

# Boot each kernel.

run_kernel() { # <label> <kernel>
    local label=$1 kernel=$2 log rc cpu
    log="$WORK/qemu-$label.log"
    # 6.12 defconfig needs max CPU features; 4.4 keeps cortex-a53.
    cpu=cortex-a53
    case "$label" in 6.12*) cpu=max ;; esac
    note "booting Linux $label"
    if timeout "$QEMU_TIMEOUT" "$QEMU_BIN" \
        -M virt -cpu "$cpu" -m 1024 -smp 1 \
        -kernel "$kernel" -initrd "$INITRAMFS" \
        -append "console=ttyAMA0 rdinit=/init panic=-1" \
        -nographic -no-reboot -monitor none \
        >"$log" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    bti_marker=FP_QEMU_BTI_SKIP
    case "$label" in 6.12*) bti_marker=FP_QEMU_BTI_PASS ;; esac
    if [ "$rc" -ne 0 ] || grep -q 'FP_QEMU_FAIL' "$log" ||
        ! grep -q 'FP_QEMU_PASS' "$log" ||
        ! grep -q "$bti_marker" "$log"; then
        echo "----- $log (tail) -----" >&2
        tail -n 80 "$log" >&2 || true
        echo "-----------------------" >&2
        fail "Linux $label: qemu rc=$rc, marker missing or failed"
    fi
    grep -E 'FP_QEMU_BOOT|FP_QEMU_PASS|FP_QEMU_BTI' "$log" || true
    note "Linux $label: PASS"
}

check_kernel 4.4 "$KERNEL_44" 4
check_kernel 6.12-16k "$KERNEL_612" 16
run_kernel 4.4 "$KERNEL_44"
run_kernel 6.12-16k "$KERNEL_612"
note "PASS (Linux 4.4 4K + Linux 6.12 16K)"
