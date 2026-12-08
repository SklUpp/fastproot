#!/bin/sh
# fastproot native unit tests: logic-level coverage of svc_patch.c and
# path.c plus header invariants. No Termux, Android, rootfs, or privileges
# needed; aarch64 only (path.c executes `mrs cntvct_el0`).
#
# Usage: bash tests/unit/run.sh [CC]
# Exit: 0 all pass, 1 failure, 3 wrong architecture.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
TMPBASE=${TMPDIR:-}
if [ -z "$TMPBASE" ]; then
    if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ]; then TMPBASE=$PREFIX/tmp; else TMPBASE=/tmp; fi
fi
OUT=$(mktemp -d "$TMPBASE/fp-unit.XXXXXX") || exit 1
trap 'rm -rf "$OUT"' EXIT INT TERM

case $(uname -m) in
aarch64 | arm64) ;;
*)
    echo "SKIP: unit tests require aarch64 (native mrs), uname -m=$(uname -m)"
    exit 3
    ;;
esac

CC=${1:-${CC:-cc}}
CFLAGS="-std=gnu11 -O1 -g -Wall -Wextra -Wno-unused-parameter -I$ROOT/include -I$ROOT/tests/unit"

fail=0
run_one() {
    name=$1
    shift
    bin=$OUT/$name
    if ! $CC $CFLAGS -o "$bin" "$@" >"$OUT/$name.build.log" 2>&1; then
        echo "=== $name: BUILD FAILED ==="
        cat "$OUT/$name.build.log"
        fail=1
        return
    fi
    if "$bin" >"$OUT/$name.log" 2>&1; then
        echo "=== $name: PASS (exit 0) ==="
    else
        echo "=== $name: FAIL (exit $?) ==="
        fail=1
    fi
    grep -E "^(PASS|FAIL|SUMMARY)" "$OUT/$name.log" || tail -5 "$OUT/$name.log"
}

run_one test_svc_patch "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_svc_patch.c"
run_one test_path "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_path.c"
run_one test_abi "$ROOT/tests/unit/test_abi.c"

if [ "$fail" -eq 0 ]; then
    echo "UNIT SUMMARY: all test binaries passed"
else
    echo "UNIT SUMMARY: FAILURES present"
fi
exit $fail
