#!/usr/bin/env bash
# Android/bionic golden cases adapted from the termux/proot test corpus.
# These use the host Android binaries as the guest (read-only commands); they
# are skipped on non-Android CI hosts.  Ideas only; no proot code copied.
set -euo pipefail
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
FP=${FP:-$ROOT_DIR/bin/fastproot}
BINDS=(-b /dev -b /proc -b /sys)
for p in /system /apex /vendor /data; do [ -d "$p" ] && BINDS+=(-b "$p"); done
run() { "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r / "${BINDS[@]}" /system/bin/sh -c "$1"; }
pass=0 fail=0
ok() { pass=$((pass+1)); echo "PASS $1"; }
bad() { fail=$((fail+1)); echo "FAIL $1: $2"; }

if [ ! -x /system/bin/sh ]; then
    echo "SKIP: /system/bin/sh is not available on this host"
    exit 0
fi

out=$(run 'echo bionic-ok') && [ "$out" = bionic-ok ] && ok bionic_exec || bad bionic_exec "$out"

out=$(run 'printf "%s\n" "$0"; cat /proc/self/cmdline | tr "\0" "\n" | head -n1')
case $out in *"/system/bin/sh"*) ok proc_cmdline ;; *) bad proc_cmdline "$out" ;; esac

out=$(run 'export FP_ANDROID_CORPUS=1; /system/bin/sh -c "cat /proc/self/environ" | tr "\0" "\n" | grep -qx "FP_ANDROID_CORPUS=1" && echo found')
[ "$out" = found ] && ok proc_environ || bad proc_environ "$out"

out=$(run '/system/bin/sh -c "exit 7"; echo $?')
[ "$out" = 7 ] && ok wait_status || bad wait_status "$out"

out=$(run '/system/bin/sh -c "echo child" & wait $!; echo done')
case $out in *done*) ok clone_wait ;; *) bad clone_wait "$out" ;; esac

out=$(run 'grep -q " / " /proc/self/mounts && echo mounted')
[ "$out" = mounted ] && ok proc_mounts || bad proc_mounts "$out"

out=$(run 'cd /system && pwd')
[ "$out" = /system ] && ok cwd || bad cwd "$out"

printf 'SUMMARY pass=%d fail=%d\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
