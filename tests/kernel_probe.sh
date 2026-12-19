#!/usr/bin/env bash
# Kernel / page-size / syscall-surface probe for fastproot.
# Runs the freestanding tests/envs/kernel_probe.c natively and inside each
# available guest root, one process per probe so a seccomp SIGSYS kills only
# that probe. Expected runtime: < 60 s.
#
# Usage: bash tests/kernel_probe.sh [--no-build] [--help]
#   --no-build  never compile; use FPK_BUILD/kernel_probe (required).
#   FP=/path/to/fastproot  FPK_REPO=...  FPK_BUILD=...  FPK_ENVS="debian-trixie alpine"
# Output is plain text suitable for pasting into KERNELS.md.
set -u

REPO=${FPK_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
FP=${FP:-$REPO/bin/fastproot}
ROOTS=${FPK_ROOTS:-$REPO/tests/envs/roots}
SRC=$REPO/tests/envs/kernel_probe.c

KREL=${FPK_KREL:-6.6.0-fastproot}
ENVS=${FPK_ENVS:-"debian-trixie alpine"}
HOST_TMP=${TMPDIR:-${PREFIX:-/tmp}/tmp}
[ -d "$HOST_TMP" ] || HOST_TMP=/tmp

usage() {
    cat <<'USAGE'
Usage: bash tests/kernel_probe.sh [--no-build] [--help]
  --no-build  never compile; requires FPK_BUILD to point at a directory
              containing a prebuilt kernel_probe binary.
  --help      print this help.
Environment: FP, FPK_REPO, FPK_ROOTS, FPK_BUILD, FPK_KREL, FPK_ENVS.
  FPK_BUILD unset: probe is built once in a private mktemp dir (removed on exit).
USAGE
}

NOBUILD=0
while [ $# -gt 0 ]; do
    case "$1" in
        --no-build) NOBUILD=1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "kernel_probe: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done
if [ "$NOBUILD" = 1 ] && [ -z "${FPK_BUILD:-}" ]; then
    echo "kernel_probe: --no-build requires FPK_BUILD=/dir/containing/kernel_probe." >&2
    echo "kernel_probe: build once with 'bash tests/kernel_probe.sh', or drop --no-build." >&2
    exit 1
fi

# Build in a private temp dir so a read-only checkout works and concurrent
# runs cannot race on the probe binary. FPK_BUILD keeps an explicit override.
BUILD=
BUILD_AUTO=
trap 'if [ -n "${BUILD_AUTO:-}" ]; then rm -rf "$BUILD"; fi' EXIT
if [ -n "${FPK_BUILD:-}" ]; then
    BUILD=$FPK_BUILD
else
    TMPBASE=${TMPDIR:-${PREFIX:-/tmp}/tmp}
    [ -d "$TMPBASE" ] || TMPBASE=${TMPDIR:-/tmp}
    BUILD=$(mktemp -d "$TMPBASE/fp-kernel-probe.XXXXXX" 2>/dev/null) ||
        BUILD=$(mktemp -d "${TMPDIR:-/tmp}/fp-kernel-probe.XXXXXX") || {
            echo "kernel_probe: cannot create temp build dir" >&2; exit 1; }
    BUILD_AUTO=1
fi
PROBE=$BUILD/kernel_probe

# Bound and deprioritize every probe; a bad syscall must not hang the suite.
if command -v timeout >/dev/null 2>&1; then TO=(timeout 10); else TO=(); fi
if command -v nice >/dev/null 2>&1 && nice -n 10 true >/dev/null 2>&1; then
    NICE=(nice -n 10)
else
    NICE=()
fi

PROBES="uname auxv openat2 statx faccessat2 fchmodat2 clone3 futex_waitv rseq \
memfd_create memfd_exec pidfd_open io_uring_setup landlock map_shadow_stack \
netlink_audit_socket proc_uptime dev_shm hardlink otmpfile odirect"

build_probe() { # $1 = 1 for --no-build
    if [ "${1:-0}" = 1 ]; then
        if [ -x "$PROBE" ]; then return 0; fi
        echo "kernel_probe: --no-build set but '$PROBE' is not executable." >&2
        echo "kernel_probe: set FPK_BUILD=/dir/containing/kernel_probe (build once with" >&2
        echo "kernel_probe: 'bash tests/kernel_probe.sh'), or drop --no-build." >&2
        return 1
    fi
    mkdir -p "$BUILD" || return 1
    if [ -x "$PROBE" ] && [ "$PROBE" -nt "$SRC" ]; then return 0; fi
    local cc
    cc=$(command -v clang || command -v gcc || command -v cc || true)
    if [ -z "$cc" ]; then echo "kernel_probe: no C compiler, using prebuilt $PROBE" >&2
        [ -x "$PROBE" ] && return 0; return 1; fi
    echo "# building $PROBE" >&2
    "$cc" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -mgeneral-regs-only \
        -Wl,-e,_start "$SRC" -o "$PROBE" 2>/dev/null ||
    "$cc" -O1 -static -nostdlib -ffreestanding -fno-stack-protector -fno-builtin \
        -Wl,-e,_start "$SRC" -o "$PROBE" || return 1
    chmod 755 "$PROBE"
}

sig_name() { # $1 = wait status >128
    local n=$(( $1 - 128 ))
    case $n in
        31) echo "SIGSYS(seccomp)" ;; 11) echo "SIGSEGV" ;; 4) echo "SIGILL" ;;
        5) echo "SIGTRAP" ;; 9) echo "SIGKILL" ;; *) echo "signal-$n" ;;
    esac
}

# guest_cmd <root> <cmd...>
guest_cmd() {
    local root=$1; shift
    "${NICE[@]}" "${TO[@]}" "$FP" --clean-env -0 -L -k "$KREL" -r "$root" \
        -b /dev -b /proc -b /sys -b "$BUILD:/fp_probe" \
        "$@" </dev/null
}

# for_each_probe <env> <dir> native|guest [root]
for_each_probe() {
    local env=$1 dir=$2 mode=$3 root=${4:-} p out rc
    for p in $PROBES; do
        if [ "$mode" = native ]; then
            out=$("${NICE[@]}" "${TO[@]}" "$PROBE" "$dir" "$p" 2>&1); rc=$?
        else
            out=$(guest_cmd "$root" /fp_probe/kernel_probe "$dir" "$p" 2>&1); rc=$?
        fi
        if [ $rc -gt 128 ]; then
            printf '%-24s %s rc=%d (%s) %s\n' "$p" "$env" "$rc" "$(sig_name "$rc")" "$out"
        else
            printf '%-24s %s rc=%d %s\n' "$p" "$env" "$rc" "$out"
        fi
    done
}

env_header() { # <env> <root or empty>
    local env=$1 root=${2:-} r
    echo
    echo "### $env"
    if [ -z "$root" ]; then
        r=$(uname -r 2>/dev/null); echo "uname_r:   $r"
        echo "uname_m:   $(uname -m 2>/dev/null)"
        echo "getconf_pagesize: $(getconf PAGESIZE 2>/dev/null || echo unknown)"
    else
        r=$(guest_cmd "$root" /bin/sh -c 'uname -r; uname -m; getconf PAGESIZE 2>/dev/null || echo unknown' 2>/dev/null)
        printf '%s\n' "$r" | sed -n '1s/^/uname_r:   /p;2s/^/uname_m:   /p;3s/^/getconf_pagesize: /p'
    fi
}

main() {
    local arch
    arch=$(uname -m 2>/dev/null || echo unknown)
    echo "# fastproot kernel probe"
    echo "# host: $(uname -srm 2>/dev/null)"
    echo "# probe: $PROBE (built in $BUILD)"
    echo "# date: $(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null)"

    case "$arch" in
        aarch64|arm64) ;;
        *) echo; echo "### native ($arch) (SKIP: probe is arm64-only)"
           echo; echo "### guests (SKIP: fastproot and probe are arm64-only)"
           return 0 ;;
    esac

    build_probe "$NOBUILD" || { echo "kernel_probe: build failed" >&2; exit 1; }
    [ -x "$PROBE" ] || { echo "kernel_probe: missing $PROBE" >&2; exit 1; }

    env_header "native ($arch)"
    for_each_probe native "$HOST_TMP" native

    for root in $ENVS; do
        [ -d "$ROOTS/$root" ] || { echo; echo "### $root (SKIP: missing $ROOTS/$root)"; continue; }
        [ -x "$FP" ] || { echo; echo "### $root (SKIP: missing $FP)"; continue; }
        env_header "$root" "$ROOTS/$root"
        for_each_probe "$root" /tmp guest "$ROOTS/$root"
    done
}

main
