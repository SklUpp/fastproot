#!/usr/bin/env bash
# D3: differential parity across the three interception tiers.
# One raw-svc probe exercises openat/stat/lstat/fstat/statx/
# getdents64/readlink/dup3/AF_UNIX/setresuid under -0 + --overlay +
# :ro bind + -L, and prints deterministic key=value lines.  The
# default (Tier A+B+C), --no-preload (B+C) and --no-preload
# --no-svc-patch (C only) runs must produce byte-identical output
# and exit codes.  Exit 77 = skip (missing clang/binary).
set -uo pipefail
if [ -z "${PREFIX:-}" ]; then
  if [ -d /data/data/com.termux/files/usr ]; then
    PREFIX=/data/data/com.termux/files/usr
  else
    PREFIX=/usr
  fi
fi
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FP="${FP:-$ROOT_DIR/bin/fastproot}"
CC="${CC:-clang}"
command -v "$CC" >/dev/null 2>&1 || { echo "tier_parity: SKIP no clang"; exit 77; }
if [ ! -x "$FP" ] || [ ! -x "$ROOT_DIR/bin/fastproot-loader" ]; then
  make -C "$ROOT_DIR" bin/fastproot bin/fastproot-loader >/dev/null 2>&1 ||
    { echo "tier_parity: SKIP build failed"; exit 77; }
fi

TMPBASE="${TMPDIR:-${PREFIX:-/tmp}/tmp}"
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
TD=$(mktemp -d "$TMPBASE/fp-tierpar.XXXXXX")
fail() { echo "tier_parity: FAIL $*"; echo "tier_parity: workdir kept at $TD"; trap - EXIT; exit 1; }
cleanup_ok() { rm -rf "$TD"; }
trap cleanup_ok EXIT

ROOT="$TD/root"
UPPER="$TD/upper"
ROHOST="$TD/rohost"
mkdir -p "$ROOT/work" "$ROOT/mgd" "$UPPER/mgd" "$ROHOST"
printf 'hello' > "$ROOT/work/data.txt"
ln -s data.txt "$ROOT/work/link"
printf 'hard' > "$ROOT/work/h1"
# Real hardlink exercises the -L lstat conversion; some Android
# storage stacks refuse link(2) outright -- fall back to a copy so
# the parity comparison still covers the path (err line if absent).
ln "$ROOT/work/h1" "$ROOT/work/h2" 2>/dev/null ||
  cp "$ROOT/work/h1" "$ROOT/work/h2"
printf 'x' > "$ROHOST/f"

"$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
  -fno-stack-protector -fno-builtin -mgeneral-regs-only \
  -mno-outline-atomics -Wl,-e,_start \
  "$ROOT_DIR/tests/tier_parity_probe.c" -o "$ROOT/work/tierpar_probe" ||
  { echo "tier_parity: SKIP probe build failed"; exit 77; }

run_mode() {
  local out="$1"; shift
  "$FP" --clean-env -0 -L -k 6.6.0-fastproot --overlay="$UPPER" \
    -b "$ROHOST:/ro:ro" -r "$ROOT" "$@" /work/tierpar_probe \
    >"$out" 2>"$out.err"
  echo $?
}

rc1=$(run_mode "$TD/out.default")
rc2=$(run_mode "$TD/out.nopreload" --no-preload)
rc3=$(run_mode "$TD/out.tierc" --no-preload --no-svc-patch)

[ "$rc1" -eq 0 ] || fail "default run rc=$rc1"
[ "$rc2" -eq "$rc1" ] || fail "--no-preload rc=$rc2 != default rc=$rc1"
[ "$rc3" -eq "$rc1" ] || fail "tier-C rc=$rc3 != default rc=$rc1"
diff -u "$TD/out.default" "$TD/out.nopreload" >/dev/null ||
  fail "--no-preload output differs from default"
diff -u "$TD/out.default" "$TD/out.tierc" >/dev/null ||
  fail "tier-C output differs from default"

echo "TIER_PARITY_SUMMARY pass"
