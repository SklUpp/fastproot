#!/usr/bin/env bash
# W4.1: run fastproot's test suites under two external host seccomp profiles.
#
#   android-zygote  SECCOMP_RET_TRAP (no FP_TRAP_TAG) on the new-syscall set,
#                   EPERM on linkat, EACCES on NETLINK_AUDIT sockets.
#   linux-4.4       ENOSYS for statx, copy_file_range, openat2, faccessat2,
#                   fchmodat2, close_range, clone3, futex_waitv, rseq,
#                   pidfd_open, memfd_create, process_vm_readv/writev.
#
# Both profiles are installed by tests/android_emu_harness.c on top of the
# fastproot launcher and loader (through FP/LOADER wrapper scripts), so the
# launcher, the loader, and every guest descendant run under the profile
# while the host bash/coreutils that drive the suites stay outside it.  (An
# Ubuntu glibc test shell itself calls rseq/faccessat2, which a zygote
# SECCOMP_RET_TRAP profile is not meant for.)
#
# Usage: tests/ci_android_44.sh
# Environment: FP, LOADER, CC, ENVROOT, TMPDIR, PROOT_TMP_DIR (defaults:
#              repo bin/, clang, tests/envs/roots, writable temp dir).
# Exit: 0 all suites passed, 1 a suite failed, 2 setup problem.
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd) || exit 2
abs_path() {
    local p=$1
    case $p in
    /*) printf '%s\n' "$p" ;;
    *) printf '%s\n' "$PWD/$p" ;;
    esac
}
REAL_FP=$(abs_path "${FP:-$ROOT/bin/fastproot}")
REAL_LOADER=$(abs_path "${LOADER:-$ROOT/bin/fastproot-loader}")
CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
[ -x "$REAL_FP" ] || { echo "ci_android_44: missing fastproot: $REAL_FP" >&2; exit 2; }
[ -x "$REAL_LOADER" ] || { echo "ci_android_44: missing loader: $REAL_LOADER" >&2; exit 2; }
[ -n "$CC" ] || { echo "ci_android_44: no C compiler" >&2; exit 2; }
[ -f "$ROOT/tests/android_emu_harness.c" ] ||
    { echo "ci_android_44: missing tests/android_emu_harness.c" >&2; exit 2; }

TMPBASE=${TMPDIR:-}
if [ -z "$TMPBASE" ] || [ ! -d "$TMPBASE" ] || [ ! -w "$TMPBASE" ]; then
    TMPBASE=${PREFIX:-/tmp}/tmp
fi
if [ ! -d "$TMPBASE" ] || [ ! -w "$TMPBASE" ]; then TMPBASE=/tmp; fi
TD=$(mktemp -d "$TMPBASE/fp-android44.XXXXXX") || exit 2
trap 'rm -rf "$TD"' EXIT INT TERM

HARNESS="$TD/android_emu_harness"
"$CC" -O2 -Wall -Wextra -Werror -o "$HARNESS" \
    "$ROOT/tests/android_emu_harness.c" ||
    { echo "ci_android_44: cannot build android_emu_harness" >&2; exit 2; }

quote_sh() {
    local s=$1
    s=${s//\'/\'\\\'\'}
    printf "'%s'" "$s"
}

make_wrapper() { # <out> <profile> <target>
    local out=$1 profile=$2 target=$3
    {
        printf '#!/bin/sh\nexec %s --profile=%s %s "$@"\n' \
            "$(quote_sh "$HARNESS")" "$profile" "$(quote_sh "$target")"
    } > "$out" || return 1
    chmod 755 "$out"
}

export CC
export TMPDIR="$TMPBASE"
export PROOT_TMP_DIR="${PROOT_TMP_DIR:-$TMPBASE}"
export ENVROOT="${ENVROOT:-$ROOT/tests/envs/roots}"

fail=0

run_suite() { # <profile> <suite.sh>
    local profile=$1 suite=$2
    echo "ci_android_44: [$profile] tests/$suite"
    if bash "$ROOT/tests/$suite"; then
        echo "ci_android_44: [$profile] PASS $suite"
    else
        local rc=$?
        echo "ci_android_44: [$profile] FAIL $suite (rc=$rc)" >&2
        fail=$((fail + 1))
    fi
}

for profile in android-zygote linux-4.4; do
    P="$TD/$profile"
    mkdir -p "$P" || exit 2
    make_wrapper "$P/fastproot" "$profile" "$REAL_FP" || exit 2
    make_wrapper "$P/fastproot-loader" "$profile" "$REAL_LOADER" || exit 2
    export FP="$P/fastproot" LOADER="$P/fastproot-loader"

    run_suite "$profile" probe_test.sh
    run_suite "$profile" negative_runtime.sh
    # tests/compat_matrix.sh has no skip knob for its memfd_create +
    # execveat(AT_EMPTY_PATH) case, and memfd_create is ENOSYS under the
    # linux-4.4 profile.  Run it under the zygote profile only; the 4.4
    # profile still exercises the other fallbacks through the other suites.
    if [ "$profile" = android-zygote ]; then
        run_suite "$profile" compat_matrix.sh
    else
        echo "ci_android_44: [linux-4.4] SKIP compat_matrix.sh (no memfd skip knob; memfd_create=ENOSYS)"
    fi
    run_suite "$profile" security_path.sh
    run_suite "$profile" overlay_fuzz.sh
done

if [ "$fail" -ne 0 ]; then
    echo "ci_android_44: FAIL ($fail suite run(s) failed)" >&2
    exit 1
fi
echo "ci_android_44: PASS"
