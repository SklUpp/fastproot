#!/usr/bin/env bash
# Deterministic argument-dimension fuzzer for the fastproot syscall ABI.
#
# tests/fuzz/args_probe.c is a freestanding raw-syscall probe: for one op it
# prints the normalised result (rc, errno) and the resulting filesystem state
# (type + mode, size, content hash, symlink target) for the paths involved.
#
# This driver generates deterministic argument combinations for
#   openat      access flags + creation mode
#   renameat2   RENAME_* flag bits
#   statx       request mask + flags
#   symlinkat   link target bytes
# with AT_FDCWD / directory / symlinked directory / non-directory / missing
# dirfd variants.  The same batch runs in the guest on a host tree bind-mounted
# at its own absolute path, and natively on a second, identically seeded tree.
# Any divergence in outcome is a violation.  Two runs with the same seed must
# produce identical transcripts.
#
# Usage: tests/fuzz_args.sh [--seed N] [--cases N] [--runs N]
#                           [--timeout SECS] [--keep] [roots...]
#   default roots: $ENVROOT/{debian-trixie,alpine} when present, else every
#   rootfs directory under $ENVROOT.  Explicit positional roots win.
#   --timeout is the per-case deadline used when a chunk has to be bisected.
# Exit status: 0 all pass, 1 mismatch/hang/abnormal, 2 setup problem
# (including zero cases or a missing rootfs).
set -u
cd "$(dirname "$0")" && . ./lib.sh

SEED=424242
NCASES=500
RUNS=2
CASETIMEOUT=5
CHUNK=25
KEEP=${FP_ARGS_KEEP:-0}
ROOTS=()
while [ $# -gt 0 ]; do
    case "$1" in
    --seed) SEED=$2; shift 2 ;;
    --seed=*) SEED=${1#*=}; shift ;;
    --cases) NCASES=$2; shift 2 ;;
    --cases=*) NCASES=${1#*=}; shift ;;
    --runs) RUNS=$2; shift 2 ;;
    --runs=*) RUNS=${1#*=}; shift ;;
    --timeout) CASETIMEOUT=$2; shift 2 ;;
    --timeout=*) CASETIMEOUT=${1#*=}; shift ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) ROOTS+=("$1"); shift ;;
    esac
done

positive_int() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1 ]
}
nonneg_int() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    return 0
}
for v in "cases:$NCASES" "runs:$RUNS" "timeout:$CASETIMEOUT"; do
    if ! positive_int "${v#*:}"; then
        echo "--${v%%:*} must be a positive integer (got '${v#*:}')" >&2
        exit 2
    fi
done
if ! nonneg_int "$SEED"; then
    echo "--seed must be a non-negative integer (got '$SEED')" >&2
    exit 2
fi

if [ "${#ROOTS[@]}" -eq 0 ]; then
    if [ -n "${ENVROOT:-}" ] && [ -d "$ENVROOT" ]; then
        for n in debian-trixie alpine; do
            [ -d "$ENVROOT/$n" ] && ROOTS+=("$ENVROOT/$n")
        done
        if [ "${#ROOTS[@]}" -eq 0 ]; then
            for d in "$ENVROOT"/*/; do [ -d "$d" ] && ROOTS+=("${d%/}"); done
        fi
        if [ "${#ROOTS[@]}" -eq 0 ] && [ -f "$ENVROOT/etc/passwd" ]; then
            ROOTS=("$ENVROOT")
        fi
    else
        for n in debian-trixie alpine; do
            d="$FPROOT_REPO/tests/envs/roots/$n"
            [ -d "$d" ] && ROOTS+=("$d")
        done
    fi
fi
if [ "${#ROOTS[@]}" -eq 0 ]; then
    echo "no rootfs found under ENVROOT=${ENVROOT:-<unset>}" >&2
    exit 2
fi
for r in "${ROOTS[@]}"; do
    [ -d "$r" ] || { echo "missing rootfs: $r" >&2; exit 2; }
done
[ -x "$FP" ] || { echo "missing fastproot: $FP" >&2; exit 2; }

# Deterministic fixture permissions independent of the caller's umask.
umask 022

FUZZDIR="$FPROOT_REPO/tests/fuzz"
TMPBASE=${PROOT_TMP_DIR:-${TMPDIR:-${PREFIX:+$PREFIX/tmp}}}
[ -n "$TMPBASE" ] || TMPBASE=/tmp
mkdir -p "$TMPBASE" 2>/dev/null || true
BASE=$(mktemp -d "$TMPBASE/fp-args.${SEED}.XXXXXX") || {
    echo "cannot create run directory under $TMPBASE" >&2; exit 2; }

cleanup() {
    if [ "$KEEP" -eq 1 ]; then
        printf 'artifacts kept under %s\n' "$BASE"
    else
        rm -rf "$BASE"
    fi
}
trap cleanup EXIT
trap 'KEEP=1; exit 130' INT TERM

PROBE="$BASE/args_probe"
CC=${CC:-clang}
command -v "$CC" >/dev/null 2>&1 || CC=cc
"$CC" -O2 -fno-builtin -fno-stack-protector -nostdlib -static -fPIE \
    -Wl,-pie -Wl,--no-dynamic-linker -Wl,-z,noexecstack \
    -o "$PROBE" "$FUZZDIR/args_probe.c" || {
    echo "args_probe build failed" >&2; exit 2; }
chmod 755 "$PROBE"

TMO=""
command -v timeout >/dev/null 2>&1 && TMO=timeout
CHUNK_TIMEOUT=$((CASETIMEOUT * 2))

# ---------------------------------------------------------------- generation
SPECS="$BASE/specs.txt"
TEMPLATE="$BASE/template"

RSTATE=$((SEED & 0x7fffffff))
rnd() { RSTATE=$(( (RSTATE * 1103515245 + 12345) & 0x7fffffff )); }
# The LCG has weak low bits (the state low bits just increment), so index off
# the high half; otherwise power-of-two case/pool sizes alias worst-case.
rnd_pick() { rnd; RV=$((RSTATE >> 8)); }
pick() { # <array-name> -> __P
    local -n __a=$1
    rnd_pick
    __P=${__a[$((RV % ${#__a[@]}))]}
}

DFD_NAMES=(fdcwd dir symdir file missing emptydir)
declare -A DFD_COUNT=() OP_COUNT=()
choose_dfd() { # <case-dir> -> __D, __DK
    local cd=$1 k
    rnd_pick
    k=$((RV % 6))
    case $k in
    0) __D="-" ;;
    1) __D="$cd/d" ;;
    2) __D="$cd/dl" ;;
    3) __D="$cd/f" ;;
    4) __D="$cd/miss" ;;
    5) __D="$cd/emptydir" ;;
    esac
    __DK=${DFD_NAMES[$k]}
    DFD_COUNT[$__DK]=$(( ${DFD_COUNT[$__DK]:-0} + 1 ))
}
pick_path() { # <dfd> <abs-array-name> <rel-array-name> -> __P
    local d=$1
    local -n __abs=$2 __rel=$3
    rnd_pick
    if [ "$d" = "-" ]; then
        __P=${__abs[$((RV % ${#__abs[@]}))]}
    else
        __P=${__rel[$((RV % ${#__rel[@]}))]}
    fi
}

# Flag/mode/mask pools.  Values are decimal syscall arguments on purpose.
OPEN_FLAGS=(0 1 2 65 193 577 1090 16384 32768 49152 2097152 2129920
            2113536 524288 514 4096 4210688 2048 65536 131072)
OPEN_MODES=(420 384 511 448 0 256 416)
REN_FLAGS=(0 1 2 4 3)
STATX_FLAGS=(0 256 2048 2304 4096)
STATX_MASKS=(0 1 2 4 512 1023 2047 4095 32 2147483648)
SYM_TARGETS=(f d ../f ../dst target /etc/passwd / a/b . .. @)

gen_specs() {
    local out=$1 i cd op f m mk tg lk sflags d1 d2 p1 p2
    : >"$out"
    for ((i = 0; i < NCASES; i++)); do
        cd="c$i"
        rnd_pick
        op=$((RV % 4))
        case $op in
        0) # openat: flags + mode
            local -a A_P=("$cd/f" "$cd/d" "$cd/l" "$cd/dl" "$cd/miss" \
                          "$cd/new" "$cd/d/inner" "$cd/emptydir" "$cd/dst")
            local -a R_P=(inner ../f ../dst . .. new miss x sub ../d/inner)
            OP_COUNT[openat]=$(( ${OP_COUNT[openat]:-0} + 1 ))
            pick OPEN_FLAGS; f=$__P
            pick OPEN_MODES; m=$__P
            choose_dfd "$cd"; d1=$__D
            pick_path "$d1" A_P R_P; p1=$__P
            printf 'openat %s %s - - %s %s 0\n' "$d1" "$p1" "$f" "$m"
            ;;
        1) # renameat2: flag bits
            local -a A_RS=("$cd/f" "$cd/dst" "$cd/d" "$cd/l" "$cd/dl" \
                           "$cd/new" "$cd/miss" "$cd/d/inner" "$cd/emptydir")
            local -a R_RS=(inner ../f ../dst new miss dl)
            local -a A_RD=("$cd/new" "$cd/dst" "$cd/f" "$cd/d2" "$cd/d" \
                           "$cd/emptydir" "$cd/l2" "$cd/d/new" "$cd/miss")
            local -a R_RD=(new2 ../new3 inner2 l3 ../dst2)
            OP_COUNT[renameat2]=$(( ${OP_COUNT[renameat2]:-0} + 1 ))
            pick REN_FLAGS; f=$__P
            choose_dfd "$cd"; d1=$__D
            pick_path "$d1" A_RS R_RS; p1=$__P
            choose_dfd "$cd"; d2=$__D
            pick_path "$d2" A_RD R_RD; p2=$__P
            printf 'renameat2 %s %s %s %s %s 0 0\n' \
                "$d1" "$p1" "$d2" "$p2" "$f"
            ;;
        2) # statx: mask + flags
            local -a A_S=("$cd/f" "$cd/d" "$cd/l" "$cd/dl" "$cd/miss" \
                          "$cd/d/inner" "$cd/emptydir" "$cd/dst")
            local -a R_S=(inner ../f ../dst . .. dl miss)
            local -a A_EMPTY=("$cd/d" "$cd/dl")
            OP_COUNT[statx]=$(( ${OP_COUNT[statx]:-0} + 1 ))
            pick STATX_MASKS; mk=$__P
            pick STATX_FLAGS; sflags=$__P
            if (( sflags & 0x1000 )); then
                # AT_EMPTY_PATH with AT_FDCWD would stat the caller's cwd,
                # which differs between the native and guest processes.
                p1="@"
                pick A_EMPTY; d1=$__P
            else
                choose_dfd "$cd"; d1=$__D
                pick_path "$d1" A_S R_S; p1=$__P
            fi
            printf 'statx %s %s - - %s 0 %s\n' "$d1" "$p1" "$sflags" "$mk"
            ;;
        3) # symlinkat: target bytes
            local -a A_L=("$cd/newlink" "$cd/l2" "$cd/l" "$cd/f" "$cd/d/l3" \
                          "$cd/miss/l3" "$cd/dl" "$cd/emptydir/nl")
            local -a R_L=(newlink l2 l f d/l3 miss/l3 ../l2b)
            OP_COUNT[symlinkat]=$(( ${OP_COUNT[symlinkat]:-0} + 1 ))
            pick SYM_TARGETS; tg=$__P
            choose_dfd "$cd"; d2=$__D
            pick_path "$d2" A_L R_L; lk=$__P
            printf 'symlinkat - %s %s %s 0 0 0\n' "$tg" "$d2" "$lk"
            ;;
        esac >>"$out"
    done
}

make_template() {
    local i d dirs=()
    for ((i = 0; i < NCASES; i++)); do
        d="$TEMPLATE/c$i"
        dirs+=("$d" "$d/d" "$d/emptydir")
    done
    mkdir -p "${dirs[@]}" || return 1
    for ((i = 0; i < NCASES; i++)); do
        d="$TEMPLATE/c$i"
        printf 'F %s %d\n' "$SEED" "$i" >"$d/f" || return 1
        printf 'D %s %d\n' "$SEED" "$i" >"$d/dst" || return 1
        printf 'I %s %d\n' "$SEED" "$i" >"$d/d/inner" || return 1
        ln -s f "$d/l" || return 1
        ln -s d "$d/dl" || return 1
    done
}

gen_specs "$SPECS"
make_template || { echo "fixture setup failed" >&2; exit 2; }

# ------------------------------------------------------------------ execution
FAILED=0
declare -a FAIL_MSGS=()
fail() { FAILED=1; FAIL_MSGS+=("$*"); printf 'VIOLATION %s\n' "$*"; }

abs_line() { # <tree> <spec-line>
    printf '%s\n' "$2" | awk -v b="$1" -v OFS=' ' '
        {
            for (i = 2; i <= 5; i++)
                if ($i ~ /^c[0-9]+\//) $i = b "/" $i
            print
        }'
}

make_chunk() { # <specs> <tree> <lo> <hi> <out>
    awk -v b="$2" -v lo="$3" -v hi="$4" -v OFS=' ' '
        NR > lo && NR <= hi {
            for (i = 2; i <= 5; i++)
                if ($i ~ /^c[0-9]+\//) $i = b "/" $i
            print
        }' "$1" >"$5"
}

run_chunk() { # <side> <chunk> <out> <err> -> RS_RC
    local side=$1 chunk=$2 out=$3 err=$4
    local -a cmd
    if [ "$side" = native ]; then
        cmd=("$PROBE" batch "$chunk")
    else
        cmd=("$FP" --clean-env -0 -L -k "$FP_KREL" -r "$ROOT" "${BINDS[@]}" \
             -b "$GUEST:$GUEST" "$GUEST/args_probe" batch "$chunk")
    fi
    if [ -n "$TMO" ]; then
        timeout -k 1 "$CHUNK_TIMEOUT" "${cmd[@]}" >"$out" 2>"$err"
    else
        "${cmd[@]}" >"$out" 2>"$err"
    fi
    RS_RC=$?
}

run_single() { # <side> <absolute-case-line> <out> <err> -> RS_RC
    local side=$1 line=$2 out=$3 err=$4
    local -a cmd
    if [ "$side" = native ]; then
        cmd=("$PROBE" case "$line")
    else
        cmd=("$FP" --clean-env -0 -L -k "$FP_KREL" -r "$ROOT" "${BINDS[@]}" \
             -b "$GUEST:$GUEST" "$GUEST/args_probe" case "$line")
    fi
    if [ -n "$TMO" ]; then
        timeout -k 1 "$CASETIMEOUT" "${cmd[@]}" >"$out" 2>"$err"
    else
        "${cmd[@]}" >"$out" 2>"$err"
    fi
    RS_RC=$?
}

dump_repro() { # <id>
    local id=$1 line absn absg
    line=$(sed -n "$((id + 1))p" "$SPECS")
    absn=$(abs_line "$NATIVE" "$line")
    absg=$(abs_line "$GUEST" "$line")
    KEEP=1
    {
        printf 'CASE %d\n' "$id"
        printf 'SPEC %s\n' "$line"
        printf 'ENV SEED=%s NCASES=%s ROOT=%s FP=%s PROBE=%s BINDS=%s\n' \
            "$SEED" "$NCASES" "$ROOT" "$FP" "$PROBE" "${BINDS[*]}"
        printf 'ARGV_NATIVE %q case %q\n' "$PROBE" "$absn"
        printf 'ARGV_GUEST %q --clean-env -0 -L -k %q -r %q %s -b %q %q case %q\n' \
            "$FP" "$FP_KREL" "$ROOT" "${BINDS[*]}" "$GUEST" \
            "$GUEST/args_probe" "$absg"
    } >"$BASE/repro_case$id.txt"
    sed -n '1,6p' "$BASE/repro_case$id.txt"
}

identify_hang() { # <side> <lo> <hi>
    local side=$1 lo=$2 hi=$3 id line abs out err
    out="$BASE/hang.$side.out"
    err="$BASE/hang.$side.err"
    for ((id = lo; id < hi; id++)); do
        line=$(sed -n "$((id + 1))p" "$SPECS")
        if [ "$side" = native ]; then
            abs=$(abs_line "$NATIVE" "$line")
        else
            abs=$(abs_line "$GUEST" "$line")
        fi
        run_single "$side" "$abs" "$out" "$err"
        if [ "$RS_RC" -eq 124 ] || [ "$RS_RC" -eq 137 ]; then
            fail "HANG case=$id side=$side (per-case ${CASETIMEOUT}s)"
            dump_repro "$id"
            return 0
        fi
    done
    fail "chunk timeout side=$side but no single case exceeded ${CASETIMEOUT}s"
    return 1
}

report_mismatch() { # <id> <native-block> <guest-block>
    local id=$1 nl=$2 gl=$3 line absn absg
    line=$(sed -n "$((id + 1))p" "$SPECS")
    absn=$(abs_line "$NATIVE" "$line")
    absg=$(abs_line "$GUEST" "$line")
    KEEP=1
    fail "case=$id native/guest divergence"
    {
        printf 'CASE %d\n' "$id"
        printf 'SPEC %s\n' "$line"
        printf 'ENV SEED=%s NCASES=%s ROOT=%s FP=%s PROBE=%s BINDS=%s\n' \
            "$SEED" "$NCASES" "$ROOT" "$FP" "$PROBE" "${BINDS[*]}"
        printf 'ARGV_NATIVE %q case %q\n' "$PROBE" "$absn"
        printf 'ARGV_GUEST %q --clean-env -0 -L -k %q -r %q %s -b %q %q case %q\n' \
            "$FP" "$FP_KREL" "$ROOT" "${BINDS[*]}" "$GUEST" \
            "$GUEST/args_probe" "$absg"
        printf -- '--- native ---\n%s\n--- guest ---\n%s\n' "$nl" "$gl"
    } >"$BASE/repro_case$id.txt"
    printf 'NATIVE:\n%s\nGUEST:\n%s\n' "$nl" "$gl"
    sed -n '1,5p' "$BASE/repro_case$id.txt"
}

run_root() { # <root>
    ROOT=$1
    local distro run k lo hi nchunks cpout
    distro=$(fp_distro "$ROOT")
    printf '\n===== %s (%s) seed=%s cases=%s runs=%s =====\n' \
        "${ROOT##*/}" "$distro" "$SEED" "$NCASES" "$RUNS"
    for ((run = 1; run <= RUNS; run++)); do
        local RD="$BASE/$distro/run$run"
        NATIVE="$RD/native"
        GUEST="$RD/guest"
        rm -rf "$RD"
        mkdir -p "$NATIVE" "$GUEST" || return 1
        cp -R "$TEMPLATE/." "$NATIVE/" || return 1
        cp -R "$TEMPLATE/." "$GUEST/" || return 1
        cp "$PROBE" "$GUEST/args_probe" || return 1
        chmod 755 "$GUEST/args_probe"
        : >"$RD/native.out"
        : >"$RD/guest.out"
        nchunks=$(( (NCASES + CHUNK - 1) / CHUNK ))
        local stop=0
        for ((k = 0; k < nchunks && stop == 0; k++)); do
            lo=$((k * CHUNK))
            hi=$((lo + CHUNK))
            [ "$hi" -gt "$NCASES" ] && hi=$NCASES
            make_chunk "$SPECS" "$NATIVE" "$lo" "$hi" "$NATIVE/chunk$k.txt"
            make_chunk "$SPECS" "$GUEST" "$lo" "$hi" "$GUEST/chunk$k.txt"
            local side out err rc
            for side in native guest; do
                if [ "$side" = native ]; then
                    out="$RD/native.chunk$k.out"; err="$RD/native.chunk$k.err"
                    run_chunk native "$NATIVE/chunk$k.txt" "$out" "$err"
                else
                    out="$RD/guest.chunk$k.out"; err="$RD/guest.chunk$k.err"
                    run_chunk guest "$GUEST/chunk$k.txt" "$out" "$err"
                fi
                rc=$RS_RC
                if [ "$rc" -eq 0 ]; then
                    if [ "$side" = native ]; then cat "$out" >>"$RD/native.out"
                    else cat "$out" >>"$RD/guest.out"; fi
                elif [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
                    stop=1
                    identify_hang "$side" "$lo" "$hi"
                    break
                else
                    stop=1
                    KEEP=1
                    fail "abnormal exit=$rc side=$side chunk=$k"
                    tail -n 5 "$err" 2>/dev/null
                    break
                fi
            done
        done

        if [ "$stop" -eq 0 ]; then
            if cmp -s "$RD/native.out" "$RD/guest.out"; then
                printf '  run%d: %d cases match (native == guest)\n' \
                    "$run" "$NCASES"
            else
                local id nblk gblk found=0
                for ((id = 0; id < NCASES; id++)); do
                    nblk=$(awk -v id="$id" '$2 == id' "$RD/native.out")
                    gblk=$(awk -v id="$id" '$2 == id' "$RD/guest.out")
                    if [ "$nblk" != "$gblk" ]; then
                        report_mismatch "$id" "$nblk" "$gblk"
                        found=1
                        break
                    fi
                done
                [ "$found" -eq 0 ] && fail "transcripts differ but no case block differs"
            fi
        fi
        cp "$SPECS" "$RD/specs.txt"
        if [ "$run" -gt 1 ] && [ "$stop" -eq 0 ]; then
            local prev="$BASE/$distro/run$((run - 1))"
            if cmp -s "$prev/guest.out" "$RD/guest.out" &&
               cmp -s "$prev/native.out" "$RD/native.out"; then
                printf '  determinism: run1 == run%s\n' "$run"
            else
                fail "nondeterministic transcripts between run$((run - 1)) and run$run (seed $SEED)"
                KEEP=1
            fi
        fi
    done
}

START=$(date +%s)
for r in "${ROOTS[@]}"; do
    [ "$FAILED" -eq 1 ] && break
    run_root "$r" || { echo "run_root failed for $r" >&2; exit 2; }
done
ELAPSED=$(( $(date +%s) - START ))

printf '\n===== fuzz_args coverage =====\n'
printf 'ops:'
for k in "${!OP_COUNT[@]}"; do printf ' %s=%d' "$k" "${OP_COUNT[$k]}"; done
printf '\n'
printf 'dirfd variants:'
for k in "${!DFD_COUNT[@]}"; do printf ' %s=%d' "$k" "${DFD_COUNT[$k]}"; done
printf '\n'

printf '\n===== fuzz_args summary =====\n'
if [ "$FAILED" -ne 0 ]; then
    printf 'FAIL seed=%s cases=%s runs=%s roots=%s elapsed=%ss\n' \
        "$SEED" "$NCASES" "$RUNS" "${#ROOTS[@]}" "$ELAPSED"
    printf 'violations=%d\n' "${#FAIL_MSGS[@]}"
    printf '%s\n' "${FAIL_MSGS[@]}" | sort | uniq -c | sort -rn | head -20
    exit 1
fi
printf 'PASS seed=%s cases=%s runs=%s roots=%s elapsed=%ss\n' \
    "$SEED" "$NCASES" "$RUNS" "${#ROOTS[@]}" "$ELAPSED"
exit 0
