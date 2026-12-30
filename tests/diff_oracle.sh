#!/usr/bin/env bash
# Phase 8.2 differential oracle: run the freestanding raw-svc probe
# (tests/diff_oracle_probe.c) natively and under fastproot on identical
# fixture trees, then diff canonical key=value output.
#
# Configs (no -0; real credentials). This probe is a static freestanding ELF
# with no PT_INTERP, so the loader's Tier A LD_PRELOAD path is unreachable
# (loader.c preload_abi requires an ELF interpreter): Tier A is NOT exercised
# by this oracle. Reached paths:
#   default           Tier B svc patch (Tier C fallback if patch unavailable)
#   --no-preload      same guest path as default for this static binary (Tier B)
#   --no-preload --no-svc-patch   Tier C (SIGSYS dispatch only)
# Dynamic-glibc Tier A parity is a documented coverage limitation, not tested.
#
# Documented exceptions (each is a key prefix removed from BOTH outputs
# only when the stated condition holds; printed on every run):
#   ^openat2\.  when native openat2.supported=0
#       The probe sets supported=0 only when basic openat2 returned -ENOSYS
#       (-38); any other result sets supported=1 so validation cases still
#       compare. Host kernel 5.4 has no openat2 and Android's seccomp filter
#       RET_TRAPs nr 437 (SIGSYS); the native probe returns -ENOSYS via a
#       handler, while fastproot's soft dispatch validates open_how and
#       emulates via openat, so its results intentionally differ there.
#   (No other exceptions: uid/gid, auxv whitelist, stat, getdents64,
#    open/stat/readlink/mkdir/unlink/renameat2 errors, and sigaction/
#    sigprocmask must match byte-for-byte.)
#
# --selftest runs native vs fastproot -0 (fake-id0) and exits 0 only when
# the oracle detects the injected uid/auxv divergence (non-vacuity check).
#
# Exit: 0 parity/selftest pass; 1 mismatch/self-test failure; 77 skip.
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
FP_KREL="${FP_KREL:-6.6.0-fastproot}"
MODE=parity
case "${1:-}" in
  "") ;;
  --selftest) MODE=selftest ;;
  *) echo "diff_oracle: usage: $0 [--selftest]" >&2; exit 2 ;;
esac

command -v "$CC" >/dev/null 2>&1 || { echo "diff_oracle: SKIP no clang"; exit 77; }
if [ ! -x "$FP" ] || [ ! -x "$ROOT_DIR/bin/fastproot-loader" ]; then
  make -C "$ROOT_DIR" bin/fastproot bin/fastproot-loader >/dev/null 2>&1 ||
    { echo "diff_oracle: SKIP build failed"; exit 77; }
fi

TMPBASE="${TMPDIR:-${PREFIX:-/tmp}/tmp}"
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
TD=$(mktemp -d "$TMPBASE/fp-difforacle.XXXXXX") || {
  echo "diff_oracle: SKIP mktemp failed"; exit 77;
}
# shellcheck disable=SC2329
cleanup() {
  chmod -R u+rwX "$TD" 2>/dev/null || :
  rm -rf "$TD"
}
trap cleanup EXIT INT TERM

cc_probe() {
  "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only \
    -mno-outline-atomics -Wl,-e,_start \
    "$ROOT_DIR/tests/diff_oracle_probe.c" -o "$TD/probe"
}
cc_probe || { echo "diff_oracle: SKIP probe build failed"; exit 77; }

make_fixture() {
  local root="$1/root"
  mkdir -p "$root/work/dir" "$root/work/sub" || return 1
  printf 'hello' > "$root/work/reg" || return 1
  chmod 640 "$root/work/reg" || return 1
  printf 'secret' > "$root/work/noperm" || return 1
  chmod 000 "$root/work/noperm" || return 1
  printf 'x' > "$root/work/sub/child" || return 1
  chmod 600 "$root/work/sub/child" || return 1
  chmod 750 "$root/work/dir" || return 1
  chmod 755 "$root/work/sub" || return 1
  chmod 755 "$root/work" || return 1
  ln -s reg "$root/work/sym" || return 1
  ln -s nope "$root/work/dangling" || return 1
  ln -s loop "$root/work/loop" || return 1
  mkfifo "$root/work/fifo" || return 1
  chmod 640 "$root/work/fifo" || return 1
  cp "$TD/probe" "$root/probe" || return 1
  chmod 755 "$root/probe" || return 1
}

# filter_exceptions <native.raw> <in> <out>
# Applies documented exceptions to a sorted copy of <in>.
filter_exceptions() {
  local natraw="$1" in="$2" out="$3"
  local -a exc=()
  if grep -qx 'openat2\.supported=0' "$natraw" 2>/dev/null; then
    exc+=('^openat2\.')
  fi
  if [ "${#exc[@]}" -eq 0 ]; then
    LC_ALL=C sort "$in" > "$out"
  else
    local pat
    pat="$(IFS='|'; echo "${exc[*]}")"
    LC_ALL=C sort "$in" | grep -Ev "$pat" > "$out" || true
  fi
  printf '%s\n' "${exc[@]:-<none>}"
}

run_native() {
  local dir="$1" out="$2"
  timeout 15 "$dir/root/probe" "$dir/root/work" --native-sigsys \
    > "$out" 2> "$out.err"
}
run_fp() {
  local dir="$1" out="$2"; shift 2
  timeout 15 "$FP" --clean-env "$@" -k "$FP_KREL" -r "$dir/root" /probe /work \
    > "$out" 2> "$out.err"
}

compare_case() {
  local label="$1" dir="$2"
  shift 2
  local -a fp_extra=("$@")
  local nat="$dir/native.raw" fpv="$dir/fp.raw"
  make_fixture "$dir/n" || return 1
  make_fixture "$dir/f" || return 1
  run_native "$dir/n" "$nat"
  local rcn=$?
  run_fp "$dir/f" "$fpv" "${fp_extra[@]}"
  local rcf=$?
  if [ "$rcn" -ne 0 ]; then
    echo "$label: FAIL native probe rc=$rcn"
    cat "$dir/native.raw.err" >&2 2>/dev/null || true
    return 1
  fi
  if [ "$rcf" -ne 0 ]; then
    echo "$label: FAIL fastproot rc=$rcf"
    cat "$dir/fp.raw.err" >&2 2>/dev/null || true
    return 1
  fi
  if ! grep -q '^id\.uid=' "$nat" || ! grep -q '^getdents\.work\.count=' "$nat"; then
    echo "$label: FAIL native probe emitted incomplete output"
    return 1
  fi
  local excs
  excs="$(filter_exceptions "$nat" "$nat" "$dir/native.norm")"
  filter_exceptions "$nat" "$fpv" "$dir/fp.norm" >/dev/null
  echo "$label: exceptions=${excs//$'\n'/,}"
  if diff -u "$dir/native.norm" "$dir/fp.norm" > "$dir/diff.txt"; then
    echo "$label: PARITY"
    return 0
  fi
  echo "$label: MISMATCH"
  cat "$dir/diff.txt"
  return 1
}

exit_rc=0
if [ "$MODE" = parity ]; then
  declare -a CFG_LABELS=("default" "no-preload" "tier-c")
  declare -a CFG_ARGS=("" "--no-preload" "--no-preload --no-svc-patch")
  total=${#CFG_LABELS[@]}
  for ((i = 0; i < total; i++)); do
    label="${CFG_LABELS[$i]}"
    dir="$TD/$label"
    # shellcheck disable=SC2206
    extra=(${CFG_ARGS[$i]})
    if ! compare_case "$label" "$dir" "${extra[@]}"; then
      exit_rc=1
    fi
  done
  if [ "$exit_rc" -eq 0 ]; then
    echo "DIFF_ORACLE_SUMMARY pass configs=$total"
  else
    echo "DIFF_ORACLE_SUMMARY fail workdir_was=$TD (cleaned)"
  fi
  exit "$exit_rc"
fi

# --selftest: fake-id0 must diverge on uid/auxv keys, proving oracle works.
dir="$TD/selftest"
make_fixture "$dir/n" || { echo "diff_oracle: FAIL selftest fixture"; exit 1; }
make_fixture "$dir/f" || { echo "diff_oracle: FAIL selftest fixture"; exit 1; }
run_native "$dir/n" "$dir/native.raw"
rcn=$?
if [ "$rcn" -ne 0 ]; then
  echo "DIFF_ORACLE_SELFTEST fail native rc=$rcn"
  exit 1
fi
if grep -qx 'id\.uid=0' "$dir/native.raw"; then
  echo "DIFF_ORACLE_SELFTEST skip native-uid0"
  exit 77
fi
run_fp "$dir/f" "$dir/fp.raw" -0
rcf=$?
if [ "$rcf" -ne 0 ]; then
  echo "DIFF_ORACLE_SELFTEST fail fastproot -0 rc=$rcf"
  cat "$dir/fp.raw.err" >&2
  exit 1
fi
filter_exceptions "$dir/native.raw" "$dir/native.raw" "$dir/native.norm" >/dev/null
filter_exceptions "$dir/native.raw" "$dir/fp.raw" "$dir/fp.norm" >/dev/null
diff -u "$dir/native.norm" "$dir/fp.norm" > "$dir/diff.txt"
drc=$?
if [ "$drc" -ne 0 ] &&
   grep -Eq '^[-+](id\.(uid|euid|gid|egid)|auxv\.(uid|euid|gid|egid))=' \
     "$dir/diff.txt"; then
  echo "DIFF_ORACLE_SELFTEST pass uid-divergence-detected"
  exit 0
fi
echo "DIFF_ORACLE_SELFTEST fail oracle-vacuous"
cat "$dir/diff.txt"
exit 1
