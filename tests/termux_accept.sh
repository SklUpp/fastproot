#!/usr/bin/env bash
# On-device acceptance for a real Termux install.  Runs the commands a user
# would type, then prints a PASS/FAIL verdict suitable for pasting in a report.
# Usage: tests/termux_accept.sh [path-to-fastproot]
set -u

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
FP="${1:-$PREFIX/bin/fastproot}"
fail=0
ok()   { printf '  [PASS] %s\n' "$1"; }
bad()  { printf '  [FAIL] %s\n' "$1" >&2; fail=1; }
skip() { printf '  [SKIP] %s\n' "$1"; }

[ -x "$FP" ] || { echo "termux_accept: $FP is missing (make install)" >&2; exit 2; }
echo "== version =="
ver=$("$FP" --version 2>&1) || bad "--version failed"
case $ver in fastproot\ *) ok "$ver" ;; *) bad "unexpected version: $ver" ;; esac

echo "== probe =="
probe=$("$FP" --probe 2>&1) || bad "--probe exited nonzero"
if command -v jq >/dev/null 2>&1; then
    printf '%s\n' "$probe" | jq -e '.ok and .abi == "aarch64" and .gate_ok
        and .seccomp_ok and .dir_epoch == "shm"
        and (.svc.nrs > 0) and (.cache.limit > 0)' >/dev/null &&
        ok "probe JSON" || bad "probe JSON: $probe"
else
    skip "probe JSON (jq not installed)"
fi

echo "== host-info bridge =="
got=$("$FP" --clean-env /system/bin/sh -c '/system/bin/cat /proc/loadavg' 2>&1) ||
    bad "guest /proc/loadavg read failed: $got"
case $got in
    0.00\ 0.00\ 0.00\ 1/*) ok "/proc/loadavg synthesized" ;;
    *) bad "unexpected /proc/loadavg: $got" ;;
esac
got=$("$FP" --clean-env /system/bin/sh -c '/system/bin/cat /proc/uptime' 2>&1) ||
    bad "guest /proc/uptime read failed: $got"
case $got in
    *.00\ 0.00) ok "/proc/uptime synthesized" ;;
    *) bad "unexpected /proc/uptime: $got" ;;
esac

echo "== guest exec =="
out=$("$FP" --clean-env /system/bin/sh -c 'echo TERMUX_OK' 2>&1)
[ "$out" = "TERMUX_OK" ] && ok "guest shell" || bad "guest shell: $out"

if [ "$fail" -eq 0 ]; then echo "TERMUX_ACCEPT_PASSED"; else echo "TERMUX_ACCEPT_FAILED"; fi
exit "$fail"
