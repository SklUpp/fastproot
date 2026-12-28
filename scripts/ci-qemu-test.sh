#!/usr/bin/env bash
# W4.2: headless QEMU aarch64 smoke for fastproot on two kernel variants.
#
# Expected kernel artifacts (env-overridable paths):
#   KERNEL_44   Linux 4.4 LTS arm64 Image, 4 KiB pages, built without
#               CONFIG_CROSS_MEMORY_ATTACH (process_vm_readv/writev absent).
#               Reference: linux-4.4.302.tar.xz from kernel.org, defconfig
#               with CONFIG_CROSS_MEMORY_ATTACH=n (or absent symbol).
#   KERNEL_612  Linux 6.12 LTS arm64 Image, 16 KiB pages
#               (CONFIG_ARM64_16K_PAGES=y, CONFIG_ARM64_4K_PAGES unset).
#
# A minimal initramfs is assembled from an Alpine minirootfs plus
# bin/fastproot, the loader/preload, and a static guest probe.  The QEMU
# console log must contain FP_QEMU_PASS and must not contain FP_QEMU_FAIL.
#
# Environment overrides:
#   KERNEL_44, KERNEL_612     required kernel Image paths
#   ALPINE_TARBALL            path to alpine-minirootfs-*-aarch64.tar.gz
#                             (default: downloads the pinned 3.21.3 tarball)
#   FP_BIN, LOADER_BIN, PRELOAD_BIN  fastproot artifacts (default bin/*)
#   CC                        C compiler for the guest probe (default clang)
#   QEMU_BIN                  qemu-system-aarch64
#   QEMU_TIMEOUT              seconds per boot (default 180)
#   WORK_DIR                  scratch dir (default mktemp -d)
#
# Usage: KERNEL_44=... KERNEL_612=... scripts/ci-qemu-test.sh
# Exit: 0 both boots passed, 1 a run failed, 2 setup problem.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd) || exit 2
FP_BIN=${FP_BIN:-$ROOT/bin/fastproot}
LOADER_BIN=${LOADER_BIN:-$ROOT/bin/fastproot-loader}
PRELOAD_BIN=${PRELOAD_BIN:-$ROOT/bin/libfp_preload.so}
CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
QEMU_BIN=${QEMU_BIN:-qemu-system-aarch64}
QEMU_TIMEOUT=${QEMU_TIMEOUT:-180}
ALPINE_TARBALL=${ALPINE_TARBALL:-}
ALPINE_URL=https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.3-aarch64.tar.gz

fail() { echo "ci-qemu-test: FAIL: $*" >&2; exit 1; }
note() { echo "ci-qemu-test: $*"; }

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

# --- build the initramfs ---------------------------------------------------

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

cat > "$INITROOT/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null || true
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
echo "FP_QEMU_BOOT $(uname -r)"
fail=0
/bin/fastproot --probe >/tmp/probe.json 2>/tmp/probe.err
rc=$?
cat /tmp/probe.json
echo
if [ "$rc" -ne 0 ] || ! grep -q '"ok":true' /tmp/probe.json; then
    echo "FP_QEMU_CHECK_FAIL probe rc=$rc"
    cat /tmp/probe.err
    fail=1
fi
out=$(/bin/fastproot --clean-env /opt/fp-qemu-guest 2>/tmp/guest.err)
rc=$?
echo "FP_QEMU_GUEST out=$out rc=$rc"
if [ "$rc" -ne 0 ] || [ "$out" != "QEMU_GUEST_OK" ]; then
    echo "FP_QEMU_CHECK_FAIL guest rc=$rc"
    cat /tmp/guest.err
    fail=1
fi
if [ "$fail" -eq 0 ]; then
    echo "FP_QEMU_PASS $(uname -r)"
else
    echo "FP_QEMU_FAIL $(uname -r)"
fi
poweroff -f
EOF
chmod 755 "$INITROOT/init"

INITRAMFS="$WORK/initramfs.cpio.gz"
( cd "$INITROOT" && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -9 ) \
    > "$INITRAMFS" || fail "cannot build initramfs"
[ -s "$INITRAMFS" ] || fail "empty initramfs"

# --- boot each kernel ------------------------------------------------------

run_kernel() { # <label> <kernel>
    local label=$1 kernel=$2 log rc
    log="$WORK/qemu-$label.log"
    note "booting Linux $label"
    if timeout "$QEMU_TIMEOUT" "$QEMU_BIN" \
        -M virt -cpu cortex-a53 -m 1024 -smp 1 \
        -kernel "$kernel" -initrd "$INITRAMFS" \
        -append "console=ttyAMA0 rdinit=/init panic=-1" \
        -nographic -no-reboot -monitor none \
        >"$log" 2>&1; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -ne 0 ] || grep -q 'FP_QEMU_FAIL' "$log" ||
        ! grep -q 'FP_QEMU_PASS' "$log"; then
        echo "----- $log (tail) -----" >&2
        tail -n 80 "$log" >&2 || true
        echo "-----------------------" >&2
        fail "Linux $label: qemu rc=$rc, marker missing or failed"
    fi
    grep -E 'FP_QEMU_BOOT|FP_QEMU_PASS' "$log" || true
    note "Linux $label: PASS"
}

check_kernel 4.4 "$KERNEL_44" 4
check_kernel 6.12-16k "$KERNEL_612" 16
run_kernel 4.4 "$KERNEL_44"
run_kernel 6.12-16k "$KERNEL_612"
note "PASS (Linux 4.4 4K + Linux 6.12 16K)"
