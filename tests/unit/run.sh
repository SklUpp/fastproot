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
if [ -n "${UNIT_OUT:-}" ]; then
    OUT=$UNIT_OUT
    mkdir -p "$OUT" || exit 1
else
    OUT=$(mktemp -d "$TMPBASE/fp-unit.XXXXXX") || exit 1
    trap 'rm -rf "$OUT"' EXIT INT TERM
fi

case $(uname -m) in
aarch64 | arm64) ;;
*)
    echo "SKIP: unit tests require aarch64 (native mrs), uname -m=$(uname -m)"
    exit 3
    ;;
esac

CC=${1:-${CC:-cc}}
CFLAGS="-std=gnu11 -O1 -g -Wall -Wextra -Wno-unused-parameter ${UNIT_CFLAGS:-} -I$ROOT/include -I$ROOT/tests/unit"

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
    grep -E "^(PASS|FAIL|SUMMARY)|runtime error|Sanitizer|ERROR:" "$OUT/$name.log" || tail -5 "$OUT/$name.log"
}

run_one test_svc_patch "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_svc_patch.c"
run_one test_path "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_path.c"
run_one test_registry "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_registry.c"
run_one test_nr_policy "$ROOT/tests/unit/test_nr_policy.c"
run_one test_abi "$ROOT/tests/unit/test_abi.c"
run_one test_sigframe "$ROOT/tests/unit/test_sigframe.c"
run_one test_cred "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_cred.c"
run_one test_ro_bind "$ROOT/tests/unit/test_ro_bind.c"
run_one test_vdir "$ROOT/tests/unit/test_vdir.c"
run_one test_overlay "$ROOT/tests/unit/test_overlay.c"
# Split-module smoke coverage (scratch pool, AF_UNIX abstract names,
# /proc synthesis) so the sanitizer and coverage jobs exercise them too.
run_one test_scratch "$ROOT/tests/unit/test_scratch.c"
run_one test_l2s "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_l2s.c"
run_one test_dac "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_dac.c"
run_one test_sock_unix "$ROOT/tests/unit/stubs.c" "$ROOT/src/nr_policy.c" "$ROOT/tests/unit/test_sock_unix.c"
run_one test_fake_proc "$ROOT/tests/unit/stubs.c" "$ROOT/tests/unit/test_fake_proc.c"

# Source-level registry wiring that a compiled test cannot see: every SVC row
# must have a dispatcher case, and the ENOSYS policy must be table-driven.
registry_shell() {
    hdr=$ROOT/include/fp_nr_table.h
    trap_src=$ROOT/src/trap.c
    policy_src=$ROOT/src/nr_policy.c
    bad=0
    svc=$(awk '
        { buf = buf " " $0 }
        END {
            n = split(buf, part, /X\(/)
            for (i = 2; i <= n; i++) {
                split(part[i], f, ",")
                nr = f[1]
                gsub(/[^A-Za-z0-9_]/, "", nr)
                if (f[3] ~ /FP_TIER_SVC/) print nr
            }
        }' "$hdr")
    count=$(printf '%s\n' $svc | grep -c .)
    if [ "$count" -ne 71 ]; then
        echo "  FAIL registry-wiring: expected 71 SVC rows, got $count"
        bad=1
    fi
    for n in $svc; do
        grep -q "case $n:" "$trap_src" || {
            echo "  FAIL registry-wiring: $n is SVC but has no dispatcher case"
            bad=1
        }
    done
    body() { # <file> <start-pattern>: function text with comments stripped
        awk -v pat="$2" 'index($0, pat) { inb = 1 }
                         inb { print }
                         inb && /^}/ { exit }' "$1" |
            sed -e 's@/\*.*\*/@@g' -e 's@^[[:space:]]*\*.*$@@'
    }
    policy_body=$(body "$policy_src" 'int fp_nr_fail_closed')
    build_body=$(body "$policy_src" 'static void enosys_build_bits')
    if ! printf '%s\n' "$policy_body" | grep -q fp_nr_bitmap_test; then
        echo "  FAIL registry-wiring: fp_nr_fail_closed has no bitmap fast path"
        bad=1
    fi
    if printf '%s\n' "$policy_body" | grep -q FP_TIER_ENOSYS; then
        echo "  FAIL registry-wiring: fp_nr_fail_closed still walks FP_TIER_ENOSYS"
        bad=1
    fi
    if ! printf '%s\n' "$build_body" | grep -q FP_TIER_ENOSYS; then
        echo "  FAIL registry-wiring: enosys_build_bits does not read the registry"
        bad=1
    fi
    if printf '%s\n' "$policy_body" | grep -q 'for ('; then
        echo "  FAIL registry-wiring: fp_nr_fail_closed still walks rows"
        bad=1
    fi
    if grep -q 'g_enosys_policy\[' "$trap_src"; then
        echo "  FAIL registry-wiring: private ENOSYS array still present"
        bad=1
    fi
    for f in src/launcher_bpf.c src/features.c; do
        grep -q FP_TIER_ "$ROOT/$f" || {
            echo "  FAIL registry-wiring: $f does not consume the registry"
            bad=1
        }
    done
    if [ "$bad" -ne 0 ]; then
        echo "=== registry-wiring: FAIL ==="
        fail=1
    else
        echo "=== registry-wiring: PASS ($count SVC rows have dispatch cases) ==="
    fi
}
registry_shell

# Freestanding artifact invariants: bin/fastproot-loader must have no dynamic
# undefined symbols or NEEDED libraries; bin/libfp_preload.so may reference
# only the weak hooks declared in include/fp_preload_internal.h
# (__errno_location, malloc, __chk_fail) plus `environ` (src/preload.c).
# FP/NEON: the Makefile's -mgeneral-regs-only flags are the primary
# enforcement; this scan catches attribute-emitting flag regressions by
# looking for Tag_FP/Tag_Advanced_SIMD/NEON/SIMD in readelf -n -A output
# (AArch64 FP/SIMD live in build attributes, not GNU property notes).
# Missing artifacts or readelf fail closed so the check cannot silently skip.
freestanding_check() {
    loader=$ROOT/bin/fastproot-loader
    preload=$ROOT/bin/libfp_preload.so
    if [ ! -f "$loader" ] || [ ! -f "$preload" ]; then
        echo "  FAIL freestanding: bin/fastproot-loader or bin/libfp_preload.so missing (run 'make all' first)"
        echo "=== freestanding-artifacts: FAIL ==="
        fail=1
        return
    fi
    if ! command -v readelf >/dev/null 2>&1; then
        echo "  FAIL freestanding: readelf not found"
        echo "=== freestanding-artifacts: FAIL ==="
        fail=1
        return
    fi
    bad=0
    loader_und=$(readelf --dyn-syms -W "$loader" |
        awk '$7 == "UND" && $1 != "0:" { print $8 }' | sed 's/@.*$//' | sort -u)
    if [ -n "$loader_und" ]; then
        echo "  FAIL freestanding: fastproot-loader has undefined symbols:"
        printf '%s\n' "$loader_und" | sed 's/^/    /'
        bad=1
    fi
    if readelf -d -W "$loader" 2>/dev/null | grep -q '(NEEDED)'; then
        echo "  FAIL freestanding: fastproot-loader has DT_NEEDED entries"
        bad=1
    fi
    expected_preload='__chk_fail
__errno_location
environ
malloc'
    preload_und=$(readelf --dyn-syms -W "$preload" |
        awk '$7 == "UND" && $1 != "0:" { print $8 }' | sed 's/@.*$//' | sort -u)
    if [ "$preload_und" != "$expected_preload" ]; then
        echo "  FAIL freestanding: libfp_preload.so undefined symbol allowlist mismatch"
        echo "    expected: $(printf '%s' "$expected_preload" | tr '\n' ' ')"
        echo "    actual:   $(printf '%s' "$preload_und" | tr '\n' ' ')"
        bad=1
    fi
    for f in "$loader" "$preload"; do
        notes=$(readelf -n -A -W "$f" 2>/dev/null || true)
        if printf '%s\n' "$notes" | grep -E 'Tag_FP|Tag_Advanced_SIMD|NEON|SIMD'; then
            echo "  FAIL freestanding: $(basename "$f") has FP/SIMD attributes or notes"
            bad=1
        fi
    done
    if [ "$bad" -ne 0 ]; then
        echo "=== freestanding-artifacts: FAIL ==="
        fail=1
    else
        echo "=== freestanding-artifacts: PASS (loader und=none, preload und=__chk_fail __errno_location environ malloc; no FP/SIMD attributes or notes) ==="
    fi
}
freestanding_check

if [ "$fail" -eq 0 ]; then
    echo "UNIT SUMMARY: all test binaries passed"
else
    echo "UNIT SUMMARY: FAILURES present"
fi
exit $fail
