#!/usr/bin/env bash
# D3: differential parity across interception tiers. Raw-svc probe exercises
# openat/stat/lstat/fstat/statx/getdents64/readlink/dup3/AF_UNIX/setresuid under
# -0 + --overlay + :ro bind + -L; Tier A+B+C, --no-preload, --no-svc-patch outputs
# must be byte-identical. Exit 77 = skip (missing clang/binary).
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
# Real hardlink exercises -L lstat conversion; Android storage may refuse link(2)
# -> fall back to copy.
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

# Anti-vacuous: a probe that silently fails statx/getdents still yields
# identical tier outputs. Require real success lines in every tier.
for out in "$TD/out.default" "$TD/out.nopreload" "$TD/out.tierc"; do
  if grep -qE '^(err\.|.*\.err=)' "$out"; then
    fail "$(basename "$out") has error lines: $(grep -E '^(err\.|.*\.err=)' "$out" | tr '\n' ' ')"
  fi
  grep -qE '^statx\.mode=[1-9][0-9]*$' "$out" ||
    fail "$(basename "$out") missing non-zero statx.mode= (statx vacuous)"
  grep -qE '^dents=.+' "$out" ||
    fail "$(basename "$out") missing non-empty dents= (getdents vacuous)"
done

echo "TIER_PARITY_SUMMARY pass"
