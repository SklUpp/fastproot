#!/usr/bin/env bash
# Self-tests for the path fuzzer: checkout-independent oracle/repro checks
# plus a CI-like run with no PREFIX/TMPDIR where the default roots must come
# from ENVROOT.  Usage: tests/fuzz/selftest.sh [rootfs-parent]
# Exit 0 only when every check passes.
set -u
cd "$(dirname "$0")/.." && . ./lib.sh

PARENT=${1:-${ENVROOT:-}}
if [ "${1:-}" = "" ] && [ ! -d "$PARENT" ]; then
    for cand in "${FP_FUZZ_ROOTBASE:-}" \
                /data/data/com.termux/files/home/tmp/fastproot/tests/envs/roots; do
        [ -d "$cand" ] && { PARENT=$cand; break; }
    done
fi
[ -d "$PARENT" ] || { echo "missing ENVROOT: $PARENT" >&2; exit 2; }
ROOT=""
for cand in debian-trixie alpine ubuntu-questing; do
    [ -d "$PARENT/$cand" ] && { ROOT="$PARENT/$cand"; break; }
done
[ -n "$ROOT" ] || { echo "no rootfs under $PARENT (need debian-trixie, alpine or ubuntu-questing)" >&2; exit 2; }

FUZZDIR="$FPROOT_REPO/tests/fuzz"
if [ -n "${PROOT_TMP_DIR:-}" ]; then TMPB=$PROOT_TMP_DIR
elif [ -n "${TMPDIR:-}" ]; then TMPB=$TMPDIR
elif [ -n "${PREFIX:-}" ]; then TMPB=$PREFIX/tmp
else TMPB=/tmp; fi
WORK=$(mktemp -d "$TMPB/fpselftest.XXXXXX") || exit 2
trap 'rm -rf "$WORK"' EXIT
FAIL=0
note() { printf '%s %s\n' "$1" "$2"; }
bad() { FAIL=1; note FAIL "$*"; }

CC=${CC:-clang}
command -v "$CC" >/dev/null 2>&1 || CC=cc
"$CC" -O2 -fno-builtin -fno-stack-protector -nostdlib -static -fPIE \
    -Wl,-pie -Wl,--no-dynamic-linker -Wl,-z,noexecstack \
    -o "$WORK/probe" "$FUZZDIR/probe.c" || { echo "probe build failed" >&2; exit 2; }

echo "== internal oracle/repro selftest =="
python3 "$FUZZDIR/fuzzlib.py" selftest --workdir "$WORK/internal" \
    --rootfs "$ROOT" --fastproot "$FP" --probe "$WORK/probe" \
    --hostout "$WORK/hostout" --repro-dir "$WORK/repro" || FAIL=1

echo "== negative: empty ENVROOT must be a hard failure =="
EMPTY=$(mktemp -d "$WORK/empty.XXXXXX")
ENVROOT="$EMPTY" PATH="$PATH" FP="$FP" FP_KREL="$FP_KREL" \
    bash "$FPROOT_REPO/tests/fuzz_path.sh" --cases 1 --runs 1 \
    >"$WORK/empty.log" 2>&1
ERC=$?
if [ "$ERC" -ne 0 ] && ! grep -q '^PASS' "$WORK/empty.log" \
   && grep -q 'no rootfs found' "$WORK/empty.log"; then
    note PASS "empty ENVROOT exits $ERC without PASS"
else
    bad "empty ENVROOT produced exit=$ERC (expected nonzero, no PASS)"
    tail -10 "$WORK/empty.log"
fi

echo "== negative: --runs 0 must be rejected =="
ENVROOT="$PARENT" PATH="$PATH" FP="$FP" FP_KREL="$FP_KREL" \
    bash "$FPROOT_REPO/tests/fuzz_path.sh" --cases 1 --runs 0 \
    >"$WORK/runs0.log" 2>&1
R0=$?
if [ "$R0" -eq 2 ] && ! grep -q '^PASS' "$WORK/runs0.log" \
   && grep -q 'positive integer' "$WORK/runs0.log"; then
    note PASS "--runs 0 exits 2 without PASS"
else
    bad "--runs 0 produced exit=$R0 (expected 2)"
    tail -5 "$WORK/runs0.log"
fi

echo "== CI-like run: no PREFIX/TMPDIR, roots from ENVROOT =="
ENVM="$WORK/envroot"
mkdir -p "$ENVM"
for d in "$PARENT"/*/; do
    [ -d "$d" ] && ln -s "${d%/}" "$ENVM/$(basename "$d")"
done
if ! grep -q '\$PREFIX\|${PREFIX' "$FPROOT_REPO/tests/fuzz_path.sh"; then
    note PASS "fuzz_path.sh does not reference PREFIX"
else
    bad "fuzz_path.sh still references PREFIX"
fi
# PROOT_TMP_DIR stands in for the CI runner's writable /tmp; PREFIX and
# TMPDIR are both unset to reproduce the lib.sh default path.
if env -u PREFIX -u TMPDIR PROOT_TMP_DIR="$WORK/tmp" ENVROOT="$ENVM" \
       PATH="$PATH" FP="$FP" FP_KREL="$FP_KREL" \
       bash "$FPROOT_REPO/tests/fuzz_path.sh" --cases 5 --runs 1 \
       >"$WORK/ci.log" 2>&1; then
    # Mirror fuzz_path.sh selection: the two canonical roots when present,
    # otherwise every rootfs under ENVROOT.
    exp=""
    for cand in debian-trixie alpine; do
        [ -d "$ENVM/$cand" ] && exp="$exp $cand"
    done
    [ -z "$exp" ] && for d in "$ENVM"/*/; do exp="$exp $(basename "$d")"; done
    missing=""
    for name in $exp; do
        grep -q "$name" "$WORK/ci.log" || missing="$missing $name"
    done
    if [ -z "$missing" ]; then
        note PASS "ENVROOT-selected default roots ran without PREFIX/TMPDIR"
    else
        bad "ENVROOT default roots not selected:$missing"
        tail -20 "$WORK/ci.log"
    fi
else
    bad "CI-like run failed"
    tail -30 "$WORK/ci.log"
fi

if [ "$FAIL" -ne 0 ]; then
    echo "SELFTEST FAIL"
    exit 1
fi
echo "SELFTEST PASS"
exit 0
