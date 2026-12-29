#!/usr/bin/env bash
# Manual probes for the launcher slice of W2.3/W3.2/W3.3/W3.5/W5.3.
# Set FP_ROOT (and optionally FP_SH) to include guest-visible probes.
set -u

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
FP=${FP:-$REPO/bin/fastproot}

fail() { echo "w2_fast_probe: FAIL: $*" >&2; exit 1; }

case $(uname -m) in
aarch64 | arm64) ;;
*) echo "w2_fast_probe: SKIP: aarch64 only"; exit 77 ;;
esac
[ -x "$FP" ] || fail "missing $FP (run make first)"

"$FP" --help | grep -q -- '--wx-so-fallback' ||
    fail "--help lacks --wx-so-fallback"
sed 's/\\-/-/g' "$REPO/contrib/fastproot.1" |
    grep -q -- '--wx-so-fallback' ||
    fail "man page lacks --wx-so-fallback"

out=$("$FP" --probe 2>/dev/null) || fail "--probe failed"
case $out in
*'"ok":true'*) ;;
*) fail "--probe not ok: $out" ;;
esac

rc=0
( ulimit -s 64; exec "$FP" --version ) >/dev/null 2>&1 || rc=$?
[ "$rc" -eq 126 ] || fail "ulimit -s 64 rc=$rc want 126"

"$FP" --probe --wx-so-fallback >/dev/null 2>&1 ||
    fail "--wx-so-fallback rejected"

ROOT=${FP_ROOT:-}
if [ -n "$ROOT" ] && [ -d "$ROOT" ]; then
    SH=${FP_SH:-/bin/sh}
    TMPBASE=${TMPDIR:-${PREFIX:-/tmp}/tmp}
    [ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
    TD=$(mktemp -d "$TMPBASE/fp-w2fast.XXXXXX") || fail "mktemp"
    trap 'rm -rf "$TD"' EXIT

    got=$("$FP" --clean-env --fake-proc-stat=off -k 6.6.0-fastproot \
        -r "$ROOT" "$SH" -c 'cat /proc/sys/kernel/osrelease' 2>/dev/null) ||
        fail "osrelease probe failed"
    [ "$got" = "6.6.0-fastproot" ] ||
        fail "osrelease got '$got'"

    mkdir -p "$TD/tmp/.fp-ux-stale" "$TD/tmp/.fp-ux-fresh" || fail "mkdir"
    touch -t 202001010000 "$TD/tmp/.fp-ux-stale" || fail "touch"
    FP_TMP_DIR="$TD/tmp" "$FP" --clean-env -r "$ROOT" "$SH" -c true \
        >/dev/null 2>&1 || fail "prune probe launch failed"
    [ ! -e "$TD/tmp/.fp-ux-stale" ] || fail "stale .fp-ux-* not pruned"
    [ -d "$TD/tmp/.fp-ux-fresh" ] || fail "fresh .fp-ux-* was pruned"
    echo "w2_fast_probe: rootfs probes passed"
else
    echo "w2_fast_probe: SKIP rootfs probes (set FP_ROOT and FP_SH)"
fi

echo "w2_fast_probe: PASS"
