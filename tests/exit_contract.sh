#!/usr/bin/env bash
# Exit-code and signal contract through the fastproot loader.
# Usage: tests/exit_contract.sh [-h] [rootfs...]
#   default roots: every prepared dir under $ENVROOT
#
# Pins guest exit codes, signal deaths (shell sees 128+sig and no code runs
# after the signal), `--` handling, env(1) exit propagation, stderr/stdout
# separation, and rc 127 for a missing guest binary.
#
# Exit: 0 all checks pass, 1 invariant broken, 2 missing prerequisite.
set -u
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
CALLER_PWD=$PWD
cd "$(dirname "$SELF")" && . ./lib.sh

usage() { sed -n '2,10p' "$SELF" | sed 's/^# \{0,1\}//'; }

ROOTS=()
while [ $# -gt 0 ]; do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --) shift; while [ $# -gt 0 ]; do ROOTS+=("$1"); shift; done ;;
        -*) printf 'unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
        *) ROOTS+=("$1"); shift ;;
    esac
done
if [ "${#ROOTS[@]}" -eq 0 ]; then
    for d in "$ENVROOT"/*/; do
        [ -d "$d" ] || continue
        d=${d%/}
        [ -e "$d/bin/sh" ] || [ -L "$d/bin/sh" ] || continue
        ROOTS+=("$d")
    done
fi

for i in "${!ROOTS[@]}"; do
    case ${ROOTS[$i]} in /*) ;; *) ROOTS[$i]="$CALLER_PWD/${ROOTS[$i]}" ;; esac
done

[ -x "$FP" ] || { printf 'prerequisite: fastproot not executable: %s\n' "$FP" >&2; exit 2; }
[ "${#ROOTS[@]}" -gt 0 ] || { printf 'prerequisite: no prepared rootfs under %s\n' "$ENVROOT" >&2; exit 2; }
for d in "${ROOTS[@]}"; do
    [ -d "$d" ] && { [ -e "$d/bin/sh" ] || [ -L "$d/bin/sh" ]; } || {
        printf 'prerequisite: %s is not a prepared rootfs (no /bin/sh)\n' "$d" >&2; exit 2; }
done

TMPBASE=${TMPDIR:-${PREFIX:+$PREFIX/tmp}}
[ -n "${TMPBASE:-}" ] && [ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || {
    printf 'prerequisite: no writable temp dir (TMPDIR/PREFIX/tmp)\n' >&2; exit 2; }
WORK=$(mktemp -d "$TMPBASE/fp-exit.XXXXXX") || {
    printf 'prerequisite: mktemp -d failed under %s\n' "$TMPBASE" >&2; exit 2; }
NEG_DIR=""
cleanup() { [ -n "${NEG_DIR:-}" ] && rm -rf "$NEG_DIR"; [ -n "${WORK:-}" ] && rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
OUT="$WORK/out" ERR="$WORK/err"
export FP_TMP_DIR="$WORK/tmp" PROOT_TMP_DIR="$WORK/tmp"
mkdir -p "$FP_TMP_DIR"

RC=0
run_guest() { # <root> [guest cmd...]
    local root=$1; shift
    : >"$OUT"; : >"$ERR"
    fp_guest "$root" "$@" >"$OUT" 2>"$ERR"
    RC=$?
}

ok()  { FP_PASS=$((FP_PASS + 1)); printf 'PASS %s\n' "$1"; }
bad() { FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$1"); printf 'FAIL %-26s %s\n' "$1" "$2"; }
expect_rc()   { [ "$RC" -eq "$2" ] && ok "$1" || bad "$1" "rc=$RC want=$2"; }
expect_out()  { local g; g=$(cat "$OUT"); [ "$g" = "$2" ] && ok "$1" || bad "$1" "stdout=[$g] want=[$2]"; }
expect_out_empty() { [ -s "$OUT" ] && bad "$1" "stdout=[$(head -c 120 "$OUT")]" || ok "$1"; }
expect_err_nonempty() { [ -s "$ERR" ] && ok "$1" || bad "$1" "stderr empty"; }
expect_err_has() { grep -qF -- "$2" "$ERR" && ok "$1" || bad "$1" "stderr=[$(head -c 160 "$ERR")] want~[$2]"; }
expect_err() { local g; g=$(cat "$ERR"); [ "$g" = "$2" ] && ok "$1" || bad "$1" "stderr=[$g] want=[$2]"; }

# ---- per-root contract ----------------------------------------------------
run_root() { # <root>
    local R=$1 tag L
    tag="$(fp_distro "$R")/${R##*/}"

    printf '\n===== %s (%s) =====\n' "$R" "$tag"

    # 1. Explicit guest exit codes pass through unchanged.
    local c
    for c in 0 1 42 125 126 127 200 255; do
        L="$tag/exit.$c"
        run_guest "$R" /bin/sh -c "exit $c"
        expect_rc "$L" "$c"
        expect_out_empty "$L/stdout"
    done

    # 2. Signal deaths: fastproot normalizes WIFSIGNALED to 128+sig, and the
    #    guest must not continue past the signal (no AFTER on stdout).
    local spec sig want
    for spec in TERM:143 KILL:137 SEGV:139 PIPE:141 INT:130; do
        sig=${spec%%:*} want=${spec##*:}
        L="$tag/sig.$sig"
        run_guest "$R" /bin/sh -c "kill -$sig \$\$; printf 'AFTER\n'"
        expect_rc "$L" "$want"
        expect_out_empty "$L/no-after"
    done

    # 3. Guest-side wait status for a signaled child (128+sig in the guest).
    L="$tag/wait.sigterm"
    run_guest "$R" /bin/sh -c \
        'sleep 30 & p=$!; kill -TERM $p; wait $p; printf "WAITRC:%s\n" "$?"'
    expect_rc "$L" 0
    expect_out "$L/rc" "WAITRC:143"

    # 4. `--` changes parsing for a binary literally named like an option.
    #    The ELF lives in a per-run unique dir under the guest /tmp, bound
    #    over /usr/local/bin (on the clean PATH) only for these two runs; no
    #    fixed guest path is written, so concurrent runs cannot race.
    local optsrc="" optdir=""
    for optsrc in "$R/bin/bash" "$R/usr/bin/bash" "$R/bin/dash"; do
        [ -f "$optsrc" ] && break; optsrc=""
    done
    if [ -n "$optsrc" ] && [ -d "$R/tmp" ]; then
        optdir=$(mktemp -d "$R/tmp/fp-exit-opt.XXXXXX") || optdir=""
        if [ -n "$optdir" ]; then
            NEG_DIR=$optdir
            cp -L "$optsrc" "$optdir/-r" && chmod 755 "$optdir/-r" || {
                rm -rf "$optdir"; optdir=""; NEG_DIR=""; }
        fi
    fi
    if [ -n "$optdir" ]; then
        L="$tag/dashdash.optionlike"
        run_guest "$R" -b "$optdir:/usr/local/bin" -- -r -c 'printf "RAN\n"'
        expect_rc "$L" 0
        expect_out "$L/ran" "RAN"

        L="$tag/dashdash.optionlike.neg"
        run_guest "$R" -b "$optdir:/usr/local/bin" -r
        expect_rc "$L" 2
        expect_out_empty "$L/no-run"
        [ -s "$ERR" ] && ok "$L/no-usage" || bad "$L/no-usage" "expected usage on stderr"
        rm -rf "$optdir"; NEG_DIR=""
    else
        skip "$tag/dashdash.optionlike" "no ELF runner or writable guest /tmp"
    fi

    # Option-shaped args after `--` are guest data, including a second `--`.
    L="$tag/dashdash.literal"
    run_guest "$R" -- /bin/sh -c 'printf "D:%s|%s\n" "$1" "$2"' sh -- -n
    expect_rc "$L" 0
    expect_out "$L/args" "D:--|-n"

    # 5. env(1) propagation: `env sh -c 'exit 7'` keeps exit 7.
    if [ -e "$R/usr/bin/env" ] || [ -L "$R/usr/bin/env" ]; then
        L="$tag/env.exit7"
        run_guest "$R" /usr/bin/env sh -c 'exit 7'
        expect_rc "$L" 7
        expect_out_empty "$L/stdout"
    else
        skip "$tag/env.exit7" "no /usr/bin/env"
    fi

    # 6. Guest streams stay separate.
    L="$tag/streams"
    run_guest "$R" /bin/sh -c 'printf OUT; printf ERR >&2; exit 0'
    expect_rc "$L" 0
    expect_out "$L/stdout" "OUT"
    expect_err "$L/stderr" "ERR"

    # 7. Missing guest binary: rc 127, diagnostic on stderr only.
    L="$tag/missing"
    run_guest "$R" /__fastproot_no_such_binary__
    expect_rc "$L" 127
    expect_out_empty "$L/stdout"
    expect_err_nonempty "$L/stderr"
    expect_err_has "$L/diag" "cannot execute"
}

for R in "${ROOTS[@]}"; do
    run_root "$R"
done

fp_summary
