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


# ---------------------------------------------------------------- PR-0 helpers

# Create a private run directory and detect the C compiler.
# Usage: fp_suite_init <td-prefix>
# Sets TD and CC and installs a cleanup trap for EXIT/INT/TERM. Callers
# with divergent traps or exit codes keep their own checks; returns 1 if
# mktemp fails, 2 if no C compiler is available.
fp_suite_init() { # <td-prefix>
    local prefix=${1:?fp_suite_init: missing run-dir prefix}
    TD=$(mktemp -d "$PROOT_TMP_DIR/$prefix.XXXXXX") || return 1
    trap 'rm -rf "$TD"' EXIT INT TERM
    CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
    [ -n "$CC" ] || return 2
}

# Fail-fast helpers matching negative_runtime.sh's output format.
# FP_FAIL_TAG/FP_OK_TAG may be overridden by a suite before calling them.
FP_FAIL_TAG="${FP_FAIL_TAG:-negative_runtime}"
FP_OK_TAG="${FP_OK_TAG:-neg}"

fp_fail() { echo "$FP_FAIL_TAG: FAIL: $*" >&2; exit 1; }
fp_ok() { echo "$FP_OK_TAG: ok $*"; }

# fp_expect_rc <label> <expected-rc> <command...>
fp_expect_rc() {
    local label=$1 want=$2; shift 2
    # Restore the caller's errexit state afterwards: a bare `set -e` here
    # used to turn errexit on globally after the first case, aborting
    # later cases silently.
    local had_e=0
    case $- in *e*) had_e=1 ;; esac
    set +e
    "$@" >"$TD/out.txt" 2>"$TD/err.txt"
    local rc=$?
    [ "$had_e" = 1 ] && set -e
    if [ "$rc" -ne "$want" ]; then
        echo "$FP_FAIL_TAG: FAIL $label: rc=$rc want=$want" >&2
        sed 's/^/  stderr: /' "$TD/err.txt" >&2
        exit 1
    fi
    fp_ok "$label"
}

# Build a freestanding aarch64 probe from source into $TD/<name>.
build_probe() { # <name> <c-source-file>
    "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -mgeneral-regs-only \
        -mno-outline-atomics \
        -Wl,-e,_start "$2" -o "$TD/$1" ||
        fp_fail "cannot build probe $1"
}

# Build negative_runtime's shared fixture trees under <TD>.
# Sets globals ROOT, LOWER, UPPER, LOWER_HASH_BEFORE, RO_HASH_BEFORE.
# Requires hash_of (defined by negative_runtime.sh / fragments aggregator).
make_neg_fixtures() { # <TD>
    local td=$1
    ROOT="$td/root"; LOWER="$td/lowerroot"; UPPER="$td/upper"
    mkdir -p "$ROOT/etc" "$ROOT/work" "$ROOT/dev" \
             "$LOWER/etc/sub" "$LOWER/loweronly/sub" "$UPPER"
    printf 'base\n' > "$ROOT/etc/alpine-release"
    printf 'base\n' > "$LOWER/etc/alpine-release"
    printf 'lower\n' > "$LOWER/etc/ovtest"
    printf 'wsrc\n' > "$LOWER/etc/wsrc"
    printf 'wdest\n' > "$LOWER/etc/wdest"
    printf 'detranslated\n' > "$LOWER/loweronly/sub/file.txt"
    printf 'guestnull\n' > "$ROOT/dev/null"
    printf 'guestzero\n' > "$ROOT/dev/zero"
    printf 'w\n' > "$ROOT/work/w.txt"
    mkdir -p "$td/rohost"
    i=0
    while [ "$i" -lt 1100 ]; do
        printf 'x' > "$td/rohost/$(printf 'f%04d' "$i")"
        i=$((i + 1))
    done
    LOWER_HASH_BEFORE=$(hash_of "$LOWER/etc/ovtest")
    RO_HASH_BEFORE=$(hash_of "$td/rohost/f0000")
}

# Host shared libraries needed by dynamically linked guest binaries,
# matching LIBBINDS in golden_suite.sh/run_tests.sh (golden's PREFIX
# default is used when PREFIX is unset).
FP_LIBBINDS=()
for _p in /lib /lib64 /system /apex; do
    [ -d "$_p" ] && FP_LIBBINDS+=(-b "$_p")
done
_pfx="${PREFIX:-/data/data/com.termux/files/usr}"
[ -d "$_pfx" ] && FP_LIBBINDS+=(-b "$_pfx:$_pfx")
unset _p _pfx

# Build the golden_suite.sh root skeleton under <TD>.
make_golden_root_skeleton() { # <TD>
    local td=$1
    mkdir -p "$td/root/work" "$td/root/tmp" "$td/root/proc" "$td/root/dev" \
             "$td/root/system" "$td/root/apex" "$td/root/data/data/com.termux/files/usr" \
             "$td/root/opt/sub" "$td/bind_opt" "$td/bind_sub"
    echo "FROM_OPT" > "$td/bind_opt/tag.txt"
    echo "FROM_SUB" > "$td/bind_sub/tag.txt"
    echo "ROOT_ETC" > "$td/root/etc_file"
}
