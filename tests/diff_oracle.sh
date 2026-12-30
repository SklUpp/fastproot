#!/usr/bin/env bash
# Differential oracle: run probes natively and under fastproot on identical
# fixture trees, then diff canonical key=value output.
#
# Phase 1 -- static freestanding raw-svc probe (tests/diff_oracle_probe.c).
# No PT_INTERP, so loader.c preload_abi (requires an ELF interpreter) never
# enables Tier A for it; this phase covers Tier B svc patch and Tier C SIGSYS
# dispatch. Configs (no -0; real credentials):
#   default           Tier B svc patch (Tier C fallback if patch unavailable)
#   --no-preload      same guest path as default for this static binary (Tier B)
#   --no-preload --no-svc-patch   Tier C (SIGSYS dispatch only)
#
# Phase 2 -- dynamic hosted-libc PLT probe (tests/diff_oracle_dyn_probe.c).
# Built with the host C compiler so its interpreter is ld-linux-aarch64 /
# ld-musl-aarch64 (or a Termux cross-build for a glibc rootfs); the loader
# therefore injects libfp_preload.so and libc wrappers go through the Tier A
# PLT path (getcwd/openat/statx/readlink/... plus sockets, renameat2,
# fchmodat, faccessat). Runs without -0 and with --no-link2symlink so
# hardlink results reflect the host kernel rather than guest emulation:
#   native (clean env, direct) / dyn-tier-a (default) / dyn-no-preload /
#   dyn-tier-c (--no-preload --no-svc-patch)
# Each FP run must match native byte-for-byte. Anti-vacuous: raw dyn-tier-a
# output must carry meta.preload_present=1, native/no-preload/tier-c must
# carry meta.preload_present=0, and every run must end with meta.done=1.
#
# Dynamic phase prerequisites (if unmet, an explicit SKIP line is printed and
# the static phase alone decides the exit code):
#   * glibc/musl host: the probe is dynamically linked with an ld-linux-aarch64
#     or ld-musl-aarch64 interpreter; host /lib /lib64 /usr/lib /usr/lib64 are
#     bound into a temporary fixture rootfs.
#   * Android/bionic host (Termux): a glibc dev rootfs under ENVROOT (default
#     tests/envs/roots) with usr/include/stdio.h, the aarch64-linux-gnu
#     multiarch headers, crt1.o and libc.so.6 (e.g. debian-upgrade or
#     ubuntu-questing) is cross-built with host clang
#     (--target=aarch64-linux-gnu --sysroot) and bound into that rootfs.
#   * otherwise: SKIP dyn phase (Tier A not covered in this environment).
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
#   (No other static exceptions: uid/gid, auxv whitelist, stat, getdents64,
#    open/stat/readlink/mkdir/unlink/renameat2 errors, and sigaction/
#    sigprocmask must match byte-for-byte.)
#   Dynamic phase: no exceptions. meta.preload_present is asserted on the raw
#   outputs and only that single marker line is stripped before diffing.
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

# ---------------------------------------------------------------------------
# Dynamic phase: hosted-libc PLT probe (Tier A LD_PRELOAD coverage).  See the
# header comment for the modes, prerequisites and anti-vacuous assertions.
# Returns 0 pass, 1 fail, 77 skip.
# ---------------------------------------------------------------------------
DYN_DIR="$TD/dyn"
DYN_MODE=""
DYN_ROOT=""
DYN_NATIVE_PROBE=""
DYN_GUEST_PROBE=""
DYN_LIB_BINDS=()

dyn_cc() {
  local out="$1"; shift
  "$CC" -O1 -U_FORTIFY_SOURCE -Wall -Wextra "$@" \
    "$ROOT_DIR/tests/diff_oracle_dyn_probe.c" -o "$out"
}

dyn_interp() {
  local f="$1" s="" tool
  # llvm-readelf covers hosts without GNU binutils; ldd is a last resort and
  # cannot resolve foreign-ABI binaries (e.g. a glibc guest probe on bionic).
  for tool in readelf llvm-readelf; do
    if command -v "$tool" >/dev/null 2>&1; then
      s="$("$tool" -l "$f" 2>/dev/null |
        sed -n 's/.*program interpreter: \(.*\)\]/\1/p' | head -n1)"
      [ -n "$s" ] && break
    fi
  done
  if [ -z "$s" ] && command -v ldd >/dev/null 2>&1; then
    s="$(ldd "$f" 2>/dev/null |
      sed -n 's/^[[:space:]]*\(\/[^[:space:]]*ld-[^[:space:]]*\).*/\1/p' |
      head -n1)"
  fi
  printf '%s' "$s"
}

dyn_has_interp() {
  local f="$1"
  if command -v readelf >/dev/null 2>&1; then
    readelf -l "$f" 2>/dev/null | grep -q 'INTERP'
    return $?
  fi
  [ -n "$(dyn_interp "$f")" ]
}

dyn_is_preload_interp() {
  case "$1" in
    *ld-linux-aarch64*|*ld-musl-aarch64*) return 0 ;;
    *) return 1 ;;
  esac
}

dyn_preload_of() {
  sed -n 's/^meta\.preload_present=//p' "$1" | head -n1
}

# Build the guest probe for the current host.  Sets DYN_MODE, DYN_ROOT,
# DYN_GUEST_PROBE, DYN_LIB_BINDS.  Returns 1 (skip) with a reason on stdout.
dyn_prepare() {
  mkdir -p "$DYN_DIR" || return 1
  DYN_NATIVE_PROBE="$DYN_DIR/probe.host"
  if ! dyn_cc "$DYN_NATIVE_PROBE" 2> "$DYN_DIR/host.cc.err"; then
    echo "diff_oracle: SKIP dyn phase (host probe build failed)"
    sed -n '1,15p' "$DYN_DIR/host.cc.err" >&2
    return 1
  fi
  if ! dyn_has_interp "$DYN_NATIVE_PROBE"; then
    echo "diff_oracle: SKIP dyn phase (host probe has no PT_INTERP)"
    return 1
  fi

  local host_triple
  host_triple="$("$CC" -dumpmachine 2>/dev/null || true)"
  case "$host_triple" in
    aarch64*-linux-gnu*|aarch64*-linux-musl*|arm64*-linux-gnu*|arm64*-linux-musl*)
      DYN_MODE=host ;;
    *)
      DYN_MODE=sysroot ;;
  esac

  if [ "$DYN_MODE" = host ]; then
    local interp
    interp="$(dyn_interp "$DYN_NATIVE_PROBE")"
    if ! dyn_is_preload_interp "$interp"; then
      echo "diff_oracle: SKIP dyn phase (host interp '$interp' is not ld-linux-aarch64/ld-musl-aarch64)"
      return 1
    fi
    DYN_GUEST_PROBE="$DYN_NATIVE_PROBE"
    DYN_LIB_BINDS=()
    local p
    for p in /lib /lib64 /usr/lib /usr/lib64; do
      [ -d "$p" ] && DYN_LIB_BINDS+=(-b "$p")
    done
    echo "dyn-probe: kind=host interp=$interp compiler=$CC"
    return 0
  fi

  # Android/bionic host (or non-glibc host): cross-build against a glibc dev
  # rootfs from ENVROOT.
  local enr="${ENVROOT:-$ROOT_DIR/tests/envs/roots}" r inc
  if [ ! -d "$enr" ]; then
    echo "diff_oracle: SKIP dyn phase (no ENVROOT rootfs dir at $enr)"
    return 1
  fi
  local -a cands=()
  while IFS= read -r r; do
    [ -n "$r" ] && cands+=("$r")
  done < <(LC_ALL=C find "$enr" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | LC_ALL=C sort)
  if [ "${#cands[@]}" -eq 0 ]; then
    echo "diff_oracle: SKIP dyn phase (no rootfs under $enr)"
    return 1
  fi
  local -a tried=()
  for r in "${cands[@]}"; do
    if [ ! -e "$r/lib/ld-linux-aarch64.so.1" ] &&
       [ ! -e "$r/lib64/ld-linux-aarch64.so.1" ]; then
      continue
    fi
    if [ ! -f "$r/usr/include/stdio.h" ]; then
      continue
    fi
    if [ ! -e "$r/lib/aarch64-linux-gnu/libc.so.6" ] &&
       [ ! -e "$r/usr/lib/aarch64-linux-gnu/libc.so.6" ]; then
      continue
    fi
    inc="$r/usr/include/aarch64-linux-gnu"
    if [ ! -f "$inc/sys/socket.h" ] && [ ! -f "$r/usr/include/sys/socket.h" ]; then
      continue
    fi
    tried+=("$(basename "$r")")
    local -a ccargs=(--target=aarch64-linux-gnu --sysroot="$r")
    [ -d "$inc" ] && ccargs+=(-isystem "$inc")
    if dyn_cc "$DYN_DIR/probe.guest" "${ccargs[@]}" \
         2> "$DYN_DIR/sysroot.cc.err"; then
      local ginterp
      ginterp="$(dyn_interp "$DYN_DIR/probe.guest")"
      if ! dyn_is_preload_interp "$ginterp"; then
        echo "diff_oracle: SKIP dyn phase (guest probe interp '$ginterp' not preload-eligible)"
        return 1
      fi
      DYN_ROOT="$r"
      DYN_GUEST_PROBE="$DYN_DIR/probe.guest"
      DYN_NATIVE_PROBE="$DYN_DIR/probe.host"
      echo "dyn-probe: kind=sysroot root=$(basename "$r") interp=$ginterp compiler=$CC"
      return 0
    fi
  done
  echo "diff_oracle: SKIP dyn phase (no usable glibc dev rootfs under $enr; tried: ${tried[*]:-none})"
  if [ -s "$DYN_DIR/sysroot.cc.err" ]; then
    sed -n '1,5p' "$DYN_DIR/sysroot.cc.err" >&2
  fi
  return 1
}

# Run one fastproot tier for the dynamic probe.
dyn_fp_run() {
  local label="$1" out="$2"; shift 2
  if [ "$DYN_MODE" = host ]; then
    local root="$DYN_DIR/root.$label"
    mkdir -p "$root/work" || return 1
    cp -f "$DYN_GUEST_PROBE" "$root/probe" || return 1
    chmod 755 "$root/probe" || return 1
    timeout 15 "$FP" --clean-env --no-link2symlink "$@" -k "$FP_KREL" \
      -r "$root" "${DYN_LIB_BINDS[@]}" -w /work /probe \
      > "$out" 2> "$out.err"
  else
    local work="$DYN_DIR/work.$label"
    mkdir -p "$work" || return 1
    timeout 15 "$FP" --clean-env --no-link2symlink "$@" -k "$FP_KREL" \
      -r "$DYN_ROOT" -b "$DYN_GUEST_PROBE:/probe:ro" \
      -b "$work:/work" -w /work /probe \
      > "$out" 2> "$out.err"
  fi
}

dyn_phase() {
  if ! dyn_prepare; then
    return 77
  fi
  local failed=0
  local nat="$DYN_DIR/native.raw"
  mkdir -p "$DYN_DIR/work.native" || return 1
  if ! ( cd "$DYN_DIR/work.native" &&
         env -u LD_PRELOAD -u LD_LIBRARY_PATH timeout 15 \
           "$DYN_NATIVE_PROBE" > "$nat" 2> "$DYN_DIR/native.err" ); then
    echo "dyn-native: FAIL probe rc!=0"
    sed -n '1,5p' "$DYN_DIR/native.err" >&2
    return 1
  fi
  if ! grep -qx 'meta.done=1' "$nat"; then
    echo "dyn-native: FAIL incomplete probe output (no meta.done=1)"
    return 1
  fi
  if [ "$(dyn_preload_of "$nat")" != "0" ]; then
    echo "dyn-native: FAIL expected meta.preload_present=0 got '$(dyn_preload_of "$nat")'"
    return 1
  fi
  grep -v '^meta\.preload_present=' "$nat" | LC_ALL=C sort \
    > "$DYN_DIR/native.norm"

  local -a labels=(tier-a no-preload tier-c)
  local -a margs=("" "--no-preload" "--no-preload --no-svc-patch")
  local -a expect=(1 0 0)
  local i label out got
  for i in 0 1 2; do
    label="${labels[$i]}"
    out="$DYN_DIR/$label.raw"
    # shellcheck disable=SC2086
    if ! dyn_fp_run "$label" "$out" ${margs[$i]}; then
      echo "dyn-$label: FAIL fastproot rc!=0"
      sed -n '1,5p' "$out.err" >&2 2>/dev/null || true
      failed=1
      continue
    fi
    if ! grep -qx 'meta.done=1' "$out"; then
      echo "dyn-$label: FAIL incomplete probe output (no meta.done=1)"
      sed -n '1,5p' "$out.err" >&2 2>/dev/null || true
      failed=1
      continue
    fi
    got="$(dyn_preload_of "$out")"
    if [ "$got" != "${expect[$i]}" ]; then
      echo "dyn-$label: FAIL anti-vacuous meta.preload_present expected ${expect[$i]} got '$got'"
      failed=1
      continue
    fi
    # The loader injects LD_PRELOAD and libc then prints a warning to stderr
    # if libfp_preload.so fails to map, continuing on the real libc (Tier B/C)
    # while meta.preload_present still reads 1.  Require a clean tier-a load.
    if [ "$i" -eq 0 ] && grep -q 'libfp_preload\.so' "$out.err" 2>/dev/null; then
      echo "dyn-$label: FAIL libfp_preload.so load error on stderr"
      sed -n '1,5p' "$out.err" >&2
      failed=1
      continue
    fi
    grep -v '^meta\.preload_present=' "$out" | LC_ALL=C sort \
      > "$DYN_DIR/$label.norm"
    if diff -u "$DYN_DIR/native.norm" "$DYN_DIR/$label.norm" \
         > "$DYN_DIR/$label.diff"; then
      echo "dyn-$label: PARITY (preload_present=$got)"
    else
      echo "dyn-$label: MISMATCH"
      cat "$DYN_DIR/$label.diff"
      failed=1
    fi
  done
  return "$failed"
}

exit_rc=0
dyn_state=skip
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
  dyn_rc=0
  dyn_phase || dyn_rc=$?
  case "$dyn_rc" in
    0) dyn_state=pass ;;
    77) dyn_state=skip ;;
    *) exit_rc=1; dyn_state=fail ;;
  esac
  if [ "$exit_rc" -eq 0 ]; then
    echo "DIFF_ORACLE_SUMMARY pass configs=$total dyn=$dyn_state"
  else
    echo "DIFF_ORACLE_SUMMARY fail configs=$total dyn=$dyn_state workdir_was=$TD (cleaned)"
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
