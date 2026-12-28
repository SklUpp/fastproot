#!/usr/bin/env bash
# Syscall dispatch cost: native vs fastproot variants (ns/call, lower is better).
# Usage: tests/microbench.sh [rootfs]
set -u
STARTDIR=$PWD
cd "$(dirname "$0")" && . ./lib.sh
R=${1:-$ENVROOT/debian-trixie}
case $R in /*) ;; *) R="$STARTDIR/$R" ;; esac
TD=$(mktemp -d "${TMPDIR:-/tmp}/fpbench.XXXXXX")
trap 'rm -rf "$TD"' EXIT
clang -O2 -fno-builtin -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker \
    -o "$TD/bench" "$PWD/syscall_bench.c" || exit 2

run() { printf '%-22s ' "$1"; shift; "$@" 2>/dev/null | tr '\n' ' '; echo; }
printf '%-22s ' native; "$TD/bench" | tr '\n' ' '; echo
for mode in plain admin nosvc; do
    case $mode in
        plain) run fastproot-plain "$FP" -r "$R" "${BINDS[@]}" -b "$TD" "$TD/bench" ;;
        admin) run fastproot-admin "$FP" --clean-env -0 -L -r "$R" "${BINDS[@]}" -b "$TD" "$TD/bench" ;;
        nosvc) run fastproot-nosvc "$FP" --no-svc-patch -r "$R" "${BINDS[@]}" -b "$TD" "$TD/bench" ;;
    esac
done
