#!/usr/bin/env bash
# Shared helpers for the fastproot environment test suites.
# Sourced, never executed: tests/{tools_matrix,chains,perf_matrix,run_all}.sh
# shellcheck shell=bash

FPROOT_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FP="${FP:-$FPROOT_REPO/bin/fastproot}"
ENVROOT="${ENVROOT:-$FPROOT_REPO/tests/envs/roots}"
PROOT="${PROOT:-$(command -v proot || true)}"
if [ -z "${PROOT_TMP_DIR:-}" ]; then
    if [ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ] && [ -w "$TMPDIR" ]; then
        PROOT_TMP_DIR="$TMPDIR"
    elif [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ] && [ -w "$PREFIX/tmp" ]; then
        PROOT_TMP_DIR="$PREFIX/tmp"
    else
        PROOT_TMP_DIR=/tmp
    fi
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

fp_os_field() { # <root> <key>
    local f="$1/etc/os-release"
    [ -f "$f" ] || return 1
    sed -n "s/^$2=//p" "$f" | head -n1 | tr -d '"'
}

fp_distro() { # <root>: package-independent OS identity
    local id
    id=$(fp_os_field "$1" ID 2>/dev/null) || true
    if [ -n "$id" ]; then echo "$id"; return; fi
    if [ -f "$1/etc/alpine-release" ]; then echo alpine
    elif [ -f "$1/etc/debian_version" ]; then echo debian
    else echo unknown; fi
}

fp_pkg() { # <root>: first available package manager, or none
    local r=$1 p d
    for p in apt-get apk pacman dnf zypper xbps-install; do
        for d in usr/bin bin usr/sbin sbin; do
            [ -x "$r/$d/$p" ] && { echo "$p"; return; }
        done
    done
    echo none
}

fp_libc() { # <root>: glibc | musl | bionic | unknown
    local r=$1 f
    for f in "$r"/lib/ld-musl-* "$r"/lib64/ld-musl-* "$r"/usr/lib/ld-musl-*; do
        [ -e "$f" ] && { echo musl; return; }
    done
    for f in "$r"/lib/ld-linux-* "$r"/lib64/ld-linux-* "$r"/usr/lib/ld-linux-*; do
        [ -e "$f" ] && { echo glibc; return; }
    done
    if [ -e "$r/system/bin/linker64" ]; then echo bionic
    else echo unknown; fi
}

fp_roots_manifest() { # managed names, from prepare_envs.sh; empty if unavailable
    local p="$FPROOT_REPO/tests/envs/prepare_envs.sh"
    [ -x "$p" ] && "$p" --list 2>/dev/null || true
}

fp_default_roots() { # all managed roots that currently exist; fallback: any valid root
    local n d found=0
    while IFS= read -r n; do
        [ -n "$n" ] || continue
        d="$ENVROOT/$n"
        if [ -d "$d" ]; then printf '%s\n' "$d"; found=1; fi
    done < <(fp_roots_manifest)
    [ "$found" = 1 ] && return 0
    for d in "$ENVROOT"/*/; do
        [ -d "$d" ] || continue
        [ -f "${d}etc/os-release" ] || [ -f "${d}etc/alpine-release" ] || continue
        printf '%s\n' "${d%/}"
    done
}


# Load `have <bin>` checks for one root without spawning a process per query.
fp_load_bins() {
    local root=$1 line
    declare -gA HAVE=()
    while IFS=' ' read -r line; do
        [ -n "$line" ] && HAVE[$line]=1
    done < <(fp_sh "$root" '
        for b in cc c++ gcc g++ clang clang19 clang++ make ar ld lld cmake ninja meson pkg-config \
                 autoconf automake libtool bison flex gdb ldd patchelf \
                 curl wget openssl rsync ssh ssh-keygen vim vim.tiny vi \
                 file strace ps free uptime df sort sed awk gawk find grep tar gzip xz zstd \
                 sqlite3 lua5.4 lua perl git python3 pip3 node npm npx go cargo rustc \
                 javac java ruby php php83 php8 php8.3 \
                 dpkg dpkg-deb apt-get apk pacman dnf rpm zypper xbps-install xbps-query \
                 diff xargs tee flock timeout unshare base64 dd column mktemp cmp \
                 addgroup adduser getent groupdel userdel busybox dash bash zsh tmux screen; do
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
    local out ok=1
    if out=$("$@" 2>&1); then
        # Some tools emit a leading blank/warning separator; compare content.
        out=${out#"${out%%[![:space:]]*}"}
    else
        ok=0
    fi
    if [ "$ok" = 1 ] && [ "$out" = "$want" ]; then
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

fp_move_aside() { # <dest> <base-prefix>: atomic collision-safe sibling path
    local dest=$1 base=$2 i=0 cand
    while :; do
        cand="$base.$(date +%s).$$.$i"
        if mv -T -- "$dest" "$cand" 2>/dev/null; then
            printf '%s\n' "$cand"
            return 0
        fi
        [ -e "$cand" ] || [ -L "$cand" ] || return 1
        i=$((i + 1))
        [ "$i" -lt 1000 ] || return 1
    done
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
