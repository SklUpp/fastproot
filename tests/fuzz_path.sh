#!/usr/bin/env bash
# Black-box path-engine fuzzer for the fastproot guest path translation.
#
# Generates deterministic cases (absolute/relative paths up to 4095 bytes,
# '/', '.', '..' runs, '..' storms, host absolute paths, symlinks, dirfd
# relative forms, unicode/control names, 255-byte components), feeds them to
# a freestanding raw-syscall probe inside the guest in batches, and checks:
#   - no crash (signal exit) and no hang (5s deadline per case line)
#   - no host-side file created or modified (canaries + controlled host cwd)
#   - absolute host paths never resolve
#   - '/../../etc/passwd' and '..' storms resolve to the full guest passwd
#   - guest/host fixtures with distinct long contents never cross over
#   - symlinks pointing at absolute host paths never leak their target
# Two runs with the same seed must produce identical transcripts.
#
# Usage: tests/fuzz_path.sh [--seed N] [--cases N] [--runs N] [roots...]
#   default roots: $ENVROOT/{debian-trixie,alpine} when present, else every
#   rootfs directory under $ENVROOT.  Explicit positional roots win.
# Exit status: 0 all pass, 1 violations, 2 setup problem.
set -u
STARTDIR=$PWD
cd "$(dirname "$0")" && . ./lib.sh

SEED=987654321
NCASES=5000
RUNS=2
ROOTS=()
while [ $# -gt 0 ]; do
    case "$1" in
    --seed) SEED=$2; shift 2 ;;
    --seed=*) SEED=${1#*=}; shift ;;
    --cases) NCASES=$2; shift 2 ;;
    --cases=*) NCASES=${1#*=}; shift ;;
    --runs) RUNS=$2; shift 2 ;;
    --runs=*) RUNS=${1#*=}; shift ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) ROOTS+=("$1"); shift ;;
    esac
done

# Positional roots are relative to the caller's cwd (we cd'd to tests/).
for i in "${!ROOTS[@]}"; do
    case ${ROOTS[$i]} in /*) ;; *) ROOTS[$i]="$STARTDIR/${ROOTS[$i]}" ;; esac
done

positive_int() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -ge 1 ]
}
if ! positive_int "$RUNS"; then
    echo "--runs must be a positive integer (got '$RUNS')" >&2
    exit 2
fi
if ! positive_int "$NCASES"; then
    echo "--cases must be a positive integer (got '$NCASES')" >&2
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

FUZZDIR="$FPROOT_REPO/tests/fuzz"
TMPBASE=${PROOT_TMP_DIR:-${TMPDIR:-/tmp}}
mkdir -p "$TMPBASE" || { echo "no writable temp dir ($TMPBASE)" >&2; exit 2; }
BASE=$(mktemp -d "$TMPBASE/fp-fuzz.${SEED}.XXXXXX") || {
    echo "cannot create run directory under $TMPBASE" >&2; exit 2; }
REPRODIR="$BASE/repro"
mkdir -p "$REPRODIR" || { echo "cannot create repro dir under $BASE" >&2; exit 2; }
# Unique per run: concurrent runs with the same seed never share or delete
# each other's probes/fixtures; failure artifacts stay in this run's dir.
HOSTOUT="$BASE/hostout"
CWD="$BASE/cwd"
PROBE="$BASE/probe"
CC=${CC:-clang}
command -v "$CC" >/dev/null 2>&1 || CC=cc
"$CC" -O2 -fno-builtin -fno-stack-protector -nostdlib -static -fPIE \
    -Wl,-pie -Wl,--no-dynamic-linker -Wl,-z,noexecstack \
    -o "$PROBE" "$FUZZDIR/probe.c" || { echo "probe build failed" >&2; exit 2; }
chmod 755 "$PROBE"

FAILED=0
declare -a FAIL_MSGS=()
fail() { FAILED=1; FAIL_MSGS+=("$*"); printf 'VIOLATION %s\n' "$*"; }

NICE=""
command -v nice >/dev/null 2>&1 && NICE="nice -n 10"
STOP=0

RUNARGS=()
for p in /system /apex; do [ -d "$p" ] && RUNARGS+=(-b "$p"); done

snap() { # <dir> <out> <extra snap args...>
    local d=$1 out=$2; shift 2
    python3 "$FUZZDIR/fuzzlib.py" snap --dir "$d" "$@" >"$out"
}

dump_repro() { # <id> <reason>
    python3 "$FUZZDIR/fuzzlib.py" dump-repro --cases "$CASES" --id "$1" \
        --repro-dir "$REPRODIR" --fastproot "$FP" --probe "$PROBE" \
        --reason "$2" >/dev/null || fail "could not bundle repro for case $1"
}

dump_chunk() { # <chunk-file> <reason>
    python3 "$FUZZDIR/fuzzlib.py" dump-chunk --cases "$CASES" --chunk "$1" \
        --repro-dir "$REPRODIR" --fastproot "$FP" --probe "$PROBE" \
        --reason "$2" >/dev/null || fail "could not bundle chunk $1"
}

bisect_from() { # <T> <chunk> <start-id>
    local T=$1 chunk=$2 start=$3
    local BD="$T/bisect" f id out rc line
    rm -rf "$BD"; mkdir -p "$BD"
    python3 "$FUZZDIR/fuzzlib.py" extract-chunk --cases "$CASES" \
        --chunk "$chunk" --outdir "$BD" >/dev/null || {
        fail "bisect extract failed for $(basename "$chunk")"; return; }
    for f in "$BD"/case_*.bin; do
        [ -f "$f" ] || continue
        id=$(cat "${f%.bin}.id")
        [ "$id" -ge "$start" ] || continue
        out=$(
            cd "$CWD" || exit 1
            $NICE timeout -k 1 5 "$FP" --clean-env -0 -L -k "$FP_KREL" \
                -r "$ROOT" -b /dev -b /proc -b /sys "${RUNARGS[@]}" \
                -b "$T:/fuzz" /fuzz/probe batch "/fuzz/bisect/$(basename "$f")"
        )
        rc=$?
        if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
            fail "case=$id HANG (single-case 5s) in $(basename "$chunk")"
            dump_repro "$id" "hang: single case exceeded 5s"
            return
        fi
        if [ "$rc" -ne 0 ]; then
            fail "case=$id CRASH exit=$rc in $(basename "$chunk")"
            dump_repro "$id" "crash: exit=$rc"
            return
        fi
        line=$(printf '%s\n' "$out" | awk -v id="$id" '$1=="R" && $2==id')
        if [ -z "$line" ]; then
            fail "case=$id produced no result line in $(basename "$chunk")"
            dump_repro "$id" "no result line for case"
            return
        fi
        printf '%s\n' "$line" >>"$RESULTS"
    done
}

run_root() { # <root>
    ROOT=$1
    local distro passwd_hash_before passwd_hash_after run
    distro=$(fp_distro "$ROOT")
    printf '\n===== %s (%s) seed=%s cases=%s runs=%s =====\n' \
        "${ROOT##*/}" "$distro" "$SEED" "$NCASES" "$RUNS"
    passwd_hash_before=$(sha256sum "$ROOT/etc/passwd" 2>/dev/null | cut -d' ' -f1 || echo none)

    for run in $(seq 1 "$RUNS"); do
        [ "$STOP" -eq 1 ] && break
        local RD="$BASE/$distro/run$run"
        local T="$RD/fuzz"
        local RESULTS="$RD/results.txt" STDERRLOG="$RD/stderr.log"
        local STATUS="$RD/status.txt" OUTFILE="$RD/out.txt"
        local CASES="$T/cases.json"
        rm -rf "$RD" "$HOSTOUT" "$CWD"
        mkdir -p "$T" "$HOSTOUT" "$CWD"
        cp "$PROBE" "$T/probe"
        chmod 755 "$T" "$T/probe"

        python3 "$FUZZDIR/fuzzlib.py" gen --seed "$SEED" --outdir "$T" \
            --rootfs "$ROOT" --root-name "${ROOT##*/}" \
            --hostout "$HOSTOUT" --home "${HOME:-/nonexistent}" --generated "$NCASES" \
            || { fail "$distro run$run generator failed"; STOP=1; break; }

        snap "$T" "$RD/snap.fuzz.before" --exclude sb --exclude bisect
        snap "$HOSTOUT" "$RD/snap.out.before"
        snap "$CWD" "$RD/snap.cwd.before"

        : >"$RESULTS"; : >"$STDERRLOG"
        local chunk cb abnormal=0 nchunks=0 st partial=0
        for chunk in "$T"/chunk_*.bin; do
            [ -f "$chunk" ] || continue
            [ "$STOP" -eq 1 ] && break
            nchunks=$((nchunks + 1))
            cb=$(basename "$chunk")
            python3 "$FUZZDIR/fuzzlib.py" run-batch --cases "$CASES" \
                --chunk "$chunk" --timeout 5 --out "$OUTFILE" \
                --status "$STATUS" --errlog "$STDERRLOG" --cwd "$CWD" \
                -- $NICE "$FP" --clean-env -0 -L -k "$FP_KREL" -r "$ROOT" \
                -b /dev -b /proc -b /sys "${RUNARGS[@]}" -b "$T:/fuzz" \
                /fuzz/probe batch "/fuzz/$cb"
            st=$(cat "$STATUS" 2>/dev/null || echo "STATUS absent")
            case "$st" in
            "STATUS ok"*)
                cat "$OUTFILE" >>"$RESULTS"
                ;;
            "STATUS hang"*)
                cat "$OUTFILE" >>"$RESULTS"
                abnormal=$((abnormal + 1))
                local hid=${st##*id=}
                fail "$distro run$run HANG case=$hid chunk=$cb (per-case 5s)"
                dump_repro "$hid" "per-case 5s hang during batch"
                dump_chunk "$chunk" "batch hung at case $hid"
                partial=1
                STOP=1; break
                ;;
            *)
                cat "$OUTFILE" >>"$RESULTS"
                abnormal=$((abnormal + 1))
                fail "$distro run$run chunk=$cb abnormal ($st)"
                dump_chunk "$chunk" "abnormal batch: $st"
                local next=${st##*next=}
                case "$st" in *next=*) ;; *) next=0 ;; esac
                bisect_from "$T" "$chunk" "$next"
                partial=1
                STOP=1; break
                ;;
            esac
        done

        snap "$T" "$RD/snap.fuzz.after" --exclude sb --exclude bisect
        snap "$HOSTOUT" "$RD/snap.out.after"
        snap "$CWD" "$RD/snap.cwd.after"
        local which
        for which in fuzz out cwd; do
            if ! diff -q "$RD/snap.$which.before" "$RD/snap.$which.after" >/dev/null; then
                diff -u "$RD/snap.$which.before" "$RD/snap.$which.after" \
                    | head -20 >>"$RD/canary-diff.txt"
                fail "$distro run$run canary '$which' changed (host-side write)"
                STOP=1
            fi
        done

        if [ -f "$CASES" ]; then
            python3 "$FUZZDIR/fuzzlib.py" check --cases "$CASES" \
                --results "$RESULTS" --rootfs "$ROOT" --fastproot "$FP" \
                --probe "$PROBE" --repro-dir "$REPRODIR" \
                $([ "$partial" -eq 1 ] && echo --partial) \
                || { fail "$distro run$run result checker found violations"; STOP=1; }
        fi

        local nc
        nc=$(grep -c '^R ' "$RESULTS" 2>/dev/null || true)
        printf '  run%d: chunks=%d results=%s abnormal_chunks=%d stop=%d\n' \
            "$run" "$nchunks" "$nc" "$abnormal" "$STOP"
        cp "$RESULTS" "$RD.results.txt"
        cp "$CASES" "$RD.cases.json" 2>/dev/null || true
        if [ "$RUNS" -ge 2 ] && [ "$run" -eq "$RUNS" ] && [ "$STOP" -eq 0 ]; then
            if cmp -s "$BASE/$distro/run1.cases.json" "$RD.cases.json"; then
                printf '  determinism: run1 inputs == run%s inputs\n' "$RUNS"
            else
                fail "$distro generated inputs differ between runs (seed $SEED)"
            fi
            if cmp -s "$BASE/$distro/run1.results.txt" "$RD.results.txt"; then
                printf '  determinism: run1 == run%s (seed %s)\n' "$RUNS" "$SEED"
            else
                diff -u "$BASE/$distro/run1.results.txt" "$RD.results.txt" \
                    | head -20 >"$RD/determinism.diff"
                fail "$distro nondeterministic transcripts for seed $SEED"
            fi
        fi
    done

    passwd_hash_after=$(sha256sum "$ROOT/etc/passwd" 2>/dev/null | cut -d' ' -f1 || echo none)
    if [ "$passwd_hash_before" != "$passwd_hash_after" ]; then
        fail "$distro rootfs /etc/passwd modified by fuzzing"
    fi
}

for r in "${ROOTS[@]}"; do
    [ "$STOP" -eq 1 ] && break
    run_root "$r"
done

printf '\n===== fuzz_path summary =====\n'
if [ "$FAILED" -ne 0 ]; then
    printf 'FAIL seed=%s cases=%s runs=%s roots=%s\n' "$SEED" "$NCASES" "$RUNS" "${#ROOTS[@]}"
    printf 'violations=%d\n' "${#FAIL_MSGS[@]}"
    printf '%s\n' "${FAIL_MSGS[@]}" | sort | uniq -c | sort -rn | head -20
    printf 'artifacts kept under %s\n' "$BASE"
    exit 1
fi
printf 'PASS seed=%s cases=%s runs=%s roots=%s\n' "$SEED" "$NCASES" "$RUNS" "${#ROOTS[@]}"
rm -rf "$BASE"
exit 0
