#!/usr/bin/env bash
# Shared helpers for the fastproot environment test suites.
# Sourced, never executed: tests/{tools_matrix,chains,perf_matrix,run_all}.sh
# shellcheck shell=bash

FPROOT_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FP="${FP:-$FPROOT_REPO/bin/fastproot}"
ENVROOT="${ENVROOT:-$FPROOT_REPO/tests/envs/roots}"
PROOT="${PROOT:-$(command -v proot || true)}"
if [ -z "${PREFIX:-}" ]; then
    PROOT_TMP_DIR="${PROOT_TMP_DIR:-${TMPDIR:-/tmp}}"
else
    PROOT_TMP_DIR="${PROOT_TMP_DIR:-$PREFIX/tmp}"
fi

FP_KREL="${FP_KREL:-6.6.0-fastproot}"
FP_PASS=0 FP_FAIL=0 FP_SKIP=0
FP_FAILED_NAMES=()

BINDS=(-b /dev -b /proc -b /sys)
for p in /system /apex /vendor; do [ -d "$p" ] && BINDS+=(-b "$p"); done

# Guest command runner. Usage: fp_guest <root> [fastproot args...] <guest cmd...>
fp_guest() {
    local root=$1; shift
    "$FP" --clean-env -0 -L -k "$FP_KREL" -r "$root" "${BINDS[@]}" "$@"
}

# Run a shell snippet in the guest with a distro-like PATH.
# Usage: fp_sh <root> <script> [positional args...]
fp_sh() {
    local root=$1 script=$2; shift 2
    fp_guest "$root" /bin/sh -c \
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; $script" "$@"
}

fp_distro() { # <root>
    if [ -f "$1/etc/alpine-release" ]; then echo alpine
    elif [ -f "$1/etc/debian_version" ]; then echo debian
    else echo unknown; fi
}

# Load `have <bin>` checks for one root without spawning a process per query.
fp_load_bins() {
    local root=$1 line
    declare -gA HAVE=()
    while IFS=' ' read -r line; do
        [ -n "$line" ] && HAVE[$line]=1
    done < <(fp_sh "$root" '
        for b in gcc g++ make ar ld curl wget openssl rsync ssh ssh-keygen vim vim.tiny vi \
                 file strace ps free uptime df sort sed awk gawk find grep tar gzip xz zstd \
                 sqlite3 lua5.4 lua perl git python3 pip3 dpkg apt-get apk diff xargs tee \
                 flock timeout unshare base64 dd column mktemp addgroup adduser getent \
                 groupdel userdel; do
            command -v "$b" >/dev/null 2>&1 && printf "%s\n" "$b"
        done' 2>/dev/null)
}

have() { # has every listed binary
    local b
    for b in "$@"; do [ -n "${HAVE[$b]:-}" ] || return 1; done
}

check() { # check <name> <cmd...>  (cmd runs on the host; must print nothing on success)
    local name=$1; shift
    local out
    if out=$("$@" 2>&1); then
        FP_PASS=$((FP_PASS + 1))
        printf 'PASS %s\n' "$name"
    else
        FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$name")
        printf 'FAIL %-30s %s\n' "$name" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi
}

check_eq() { # check_eq <name> <expected> <cmd...>
    local name=$1 want=$2; shift 2
    local out
    if out=$("$@" 2>&1) && [ "$out" = "$want" ]; then
        FP_PASS=$((FP_PASS + 1)); printf 'PASS %s\n' "$name"
    else
        FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$name")
        printf 'FAIL %-30s want=%s got=%s\n' "$name" "$want" "$(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi
}

skip() { FP_SKIP=$((FP_SKIP + 1)); printf 'SKIP %-30s %s\n' "$1" "${2:-}"; }

fp_summary() {
    printf '\nSUMMARY pass=%d fail=%d skip=%d\n' "$FP_PASS" "$FP_FAIL" "$FP_SKIP"
    if [ "$FP_FAIL" -ne 0 ]; then
        printf 'failed: %s\n' "${FP_FAILED_NAMES[*]}"
        return 1
    fi
    return 0
}

# Network gate: NET=1 only if the host reaches a public host quickly.
# Copy a prepared rootfs without device nodes (non-root hosts cannot mknod;
# the guest binds /dev anyway). tar keeps ownership/modes for real files.
fp_copy_root() { # <src> <dst>
    rm -rf "$2"
    mkdir -p "$2" || return 1
    ( cd "$1" && tar -cf - --exclude='./dev' . ) | ( cd "$2" && tar -xf - ) || return 1
    mkdir -p "$2/dev" || return 1
}

fp_net_probe() {
    NET=0
    [ "${FP_OFFLINE:-0}" = 1 ] && return 0
    if command -v curl >/dev/null 2>&1; then
        curl -sS --max-time 6 -o /dev/null https://example.com 2>/dev/null && NET=1
    else
        ping -c1 -W2 example.com >/dev/null 2>&1 && NET=1
    fi
    return 0
}
