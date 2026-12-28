#!/usr/bin/env bash
# W4.2 (nightly/release): run the cross-built bionic bin/fastproot --probe
# against an extracted Android /system/bin/linker64 + libc.so.
#
# The bionic dynamic linker is invoked explicitly to run the launcher and
# the launcher is told where its companion loader/preload live, so nothing
# needs to be installed under /system on the runner.  Bionic's linker64 has
# no --library-path option (usage: linker64 PROGRAM [ARGS...]); its library
# search path comes from LD_LIBRARY_PATH, so that is how the extracted
# libc.so directory is supplied:
#
#   LD_LIBRARY_PATH="$FP_GSI_LIBDIR" "$FP_GSI_LINKER64" "$FP_BIN" \
#       --loader="$LOADER_BIN" --preload="$PRELOAD_BIN" --probe
#
# Environment:
#   FP_GSI_LINKER64  path to the extracted linker64 (required)
#   FP_GSI_LIBC      path to the extracted libc.so; its directory is passed
#                    to --library-path (required)
#   FP_BIN           bionic fastproot launcher (default bin/fastproot)
#   LOADER_BIN       bionic fastproot-loader (default bin/fastproot-loader)
#   PRELOAD_BIN      libfp_preload.so (default bin/libfp_preload.so)
#
# Prints FP_BIONIC_PASS on success.  Exit: 0 pass, 1 probe failed, 2 setup.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd) || exit 2
FP_BIN=${FP_BIN:-$ROOT/bin/fastproot}
LOADER_BIN=${LOADER_BIN:-$ROOT/bin/fastproot-loader}
PRELOAD_BIN=${PRELOAD_BIN:-$ROOT/bin/libfp_preload.so}

fail() { echo "ci-bionic-probe: FAIL: $*" >&2; exit 1; }
note() { echo "ci-bionic-probe: $*"; }

[ -n "${FP_GSI_LINKER64:-}" ] || fail "FP_GSI_LINKER64 not set"
[ -n "${FP_GSI_LIBC:-}" ] || fail "FP_GSI_LIBC not set"
[ -x "$FP_GSI_LINKER64" ] || fail "linker64 not executable: $FP_GSI_LINKER64"
[ -r "$FP_GSI_LIBC" ] || fail "libc.so unreadable: $FP_GSI_LIBC"
[ -x "$FP_BIN" ] || fail "missing bionic launcher: $FP_BIN (run make android-jnilibs)"
[ -r "$LOADER_BIN" ] || fail "missing bionic loader: $LOADER_BIN"
[ -r "$PRELOAD_BIN" ] || fail "missing bionic preload: $PRELOAD_BIN"

LIBDIR=$(dirname -- "$FP_GSI_LIBC")
TMPBASE=${TMPDIR:-}
if [ -z "$TMPBASE" ] || [ ! -d "$TMPBASE" ] || [ ! -w "$TMPBASE" ]; then
    TMPBASE=${PREFIX:-/tmp}/tmp
fi
if [ ! -d "$TMPBASE" ] || [ ! -w "$TMPBASE" ]; then TMPBASE=/tmp; fi
WORK=$(mktemp -d "$TMPBASE/fp-bionic.XXXXXX") || fail "mktemp"
trap 'rm -rf "$WORK"' EXIT INT TERM
ERR="$WORK/stderr.txt"

note "linker=$FP_GSI_LINKER64 libdir=$LIBDIR bin=$FP_BIN"
if out=$(LD_LIBRARY_PATH="$LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$FP_GSI_LINKER64" "$FP_BIN" \
    --loader="$LOADER_BIN" --preload="$PRELOAD_BIN" --probe \
    2>"$ERR"); then
    :
else
    rc=$?
    cat "$ERR" >&2 2>/dev/null || true
    fail "bionic probe exited $rc"
fi
if [ -s "$ERR" ]; then cat "$ERR" >&2; fi
echo "$out"
case $out in
*'"ok":true'*) ;;
*) fail "probe JSON missing ok:true: $out" ;;
esac
case $out in
*'"abi":"aarch64"'*) ;;
*) fail "probe JSON missing abi aarch64: $out" ;;
esac
echo "FP_BIONIC_PASS"
