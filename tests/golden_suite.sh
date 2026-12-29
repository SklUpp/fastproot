#!/usr/bin/env bash
set -euo pipefail
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FP="${FP:-$ROOT_DIR/bin/fastproot}"
# Shared environment roots (tests/envs/prepare_envs.sh, tests/ENVIRONMENTS.md).
ENVROOT="${ENVROOT:-$ROOT_DIR/tests/envs/roots}"
ALPINE_ROOTFS="$ENVROOT/alpine"
DEB_ROOTFS="$ENVROOT/debian-trixie"

# Host shared libraries must be reachable when guest binaries are dynamically
# linked; on Termux they live at /system, on glibc hosts at /lib + PREFIX.
LIBBINDS=()
for p in /lib /lib64 /system /apex; do [ -d "$p" ] && LIBBINDS+=(-b "$p"); done
[ -d "$PREFIX" ] && LIBBINDS+=(-b "$PREFIX:$PREFIX")
BINDS=(-b /dev -b /proc "${LIBBINDS[@]}")
ZEROBINDS=(-b /dev "${LIBBINDS[@]}")

# Copy a prepared rootfs without device nodes (non-root cannot mknod; /dev is bound).
fp_copy_root() {
    rm -rf "$2"
    mkdir -p "$2" || return 1
    ( cd "$1" && tar -cf - --exclude='./dev' . ) | ( cd "$2" && tar -xf - ) || return 1
    mkdir -p "$2/dev" || return 1
}
RUN_BENCH="${FP_BENCH:-1}"

alpine_ready() {
  [ -f "$ALPINE_ROOTFS/etc/alpine-release" ] && [ -x "$ALPINE_ROOTFS/bin/busybox" ] &&
    { [ -x "$ALPINE_ROOTFS/bin/sh" ] || [ -L "$ALPINE_ROOTFS/bin/sh" ]; }
}
debian_ready() {
  [ -f "$DEB_ROOTFS/etc/debian_version" ] &&
    { [ -x "$DEB_ROOTFS/bin/sh" ] || [ -L "$DEB_ROOTFS/bin/sh" ] ||
      [ -x "$DEB_ROOTFS/usr/bin/sh" ] || [ -L "$DEB_ROOTFS/usr/bin/sh" ]; }
}

if [ ! -x "$FP" ]; then
  make -C "$ROOT_DIR"
fi

TMPBASE="${TMPDIR:-${PREFIX:-/tmp}/tmp}"
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE="${HOME:-/tmp}"
TD=$(mktemp -d "$TMPBASE/fp-golden.XXXXXX")
HM=""
DEB_SOURCES_BAK=""
DEB_APT_TOUCHED=0
cleanup() {
  set +e
  if [ "$DEB_APT_TOUCHED" = 1 ]; then
    if [ -n "$DEB_SOURCES_BAK" ] && [ -f "$DEB_SOURCES_BAK" ]; then
      cp -p "$DEB_SOURCES_BAK" "$DEB_ROOTFS/etc/apt/sources.list"
    else
      rm -f "$DEB_ROOTFS/etc/apt/sources.list"
    fi
  fi
  rm -rf "$TD" "${HM:-}"
}
trap 'echo "golden failed at line $LINENO (rc $?)" >&2' ERR
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

pass() { printf "  [PASS] %s\n" "$1"; }
fail() { printf "  [FAIL] %s\n" "$1" >&2; exit 1; }

echo "=== [1/6] Static ELF, Shebangs, NULL envp, & Path Edge Cases ==="
mkdir -p "$TD/root/work" "$TD/root/tmp" "$TD/root/proc" "$TD/root/dev" \
         "$TD/root/system" "$TD/root/apex" "$TD/root/data/data/com.termux/files/usr" \
         "$TD/root/opt/sub" "$TD/bind_opt" "$TD/bind_sub"
echo "FROM_OPT" > "$TD/bind_opt/tag.txt"
echo "FROM_SUB" > "$TD/bind_sub/tag.txt"
echo "ROOT_ETC" > "$TD/root/etc_file"
. "$(dirname "$0")/golden_fragments/golden_static.inc"
. "$(dirname "$0")/golden_fragments/golden_mt.inc"
. "$(dirname "$0")/golden_fragments/golden_distro.inc"
. "$(dirname "$0")/golden_fragments/golden_workloads.inc"
echo "GOLDEN_SUITE_PASSED"
