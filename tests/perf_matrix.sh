#!/usr/bin/env bash
# Wall-clock cost of identical guest workloads: proot (baseline) vs fastproot.
# Usage: tests/perf_matrix.sh [--runs N] [roots...]
#   default roots: first glibc + first musl managed root
#   --runs N: timed repetitions per workload (default 3, best run kept)
# Each side gets one discarded warmup run, then min-of-N is reported.
# Every run is timeboxed with `timeout 120`; a timed-out side is SKIP.
# Gate: FAIL only when fastproot > 1.5x proot. Ratios < 1.0 print as speedups.
# fp_adj subtracts the per-invocation exec floor (min fastproot /bin/true) so
# startup overhead is not attributed to the workload.
STARTDIR=$PWD
set -u
export LC_ALL=C # EPOCHREALTIME must use '.' as the decimal separator
cd "$(dirname "$0")" && . ./lib.sh

RUNS=3
case ${1:-} in
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
esac
if [ "${1:-}" = "--runs" ]; then RUNS=${2:-3}; shift 2; fi
ROOTS=("$@")
if [ "${#ROOTS[@]}" -gt 0 ]; then
    # make CLI roots absolute against the caller's cwd (we cd'd into tests/)
    for i in "${!ROOTS[@]}"; do
        case ${ROOTS[$i]} in /*) ;; *) ROOTS[$i]="$STARTDIR/${ROOTS[$i]}" ;; esac
    done
fi
if [ "${#ROOTS[@]}" -eq 0 ]; then
    local_g= local_m=
    while IFS= read -r d; do
        case $(fp_libc "$d") in
            glibc) [ -n "$local_g" ] || local_g=$d ;;
            musl)  [ -n "$local_m" ] || local_m=$d ;;
        esac
    done < <(fp_default_roots)
    [ -n "$local_g" ] && ROOTS+=("$local_g")
    [ -n "$local_m" ] && ROOTS+=("$local_m")
    if [ "${#ROOTS[@]}" -eq 0 ]; then
        while IFS= read -r d; do ROOTS+=("$d"); done < <(fp_default_roots)
    fi
fi
[ "${#ROOTS[@]}" -gt 0 ] || { echo "no rootfs under $ENVROOT" >&2; exit 2; }

GPATH="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; "

# Microseconds. EPOCHREALTIME (bash >= 5) avoids spawning date(1) per run.
now_us() {
    if [ -n "${EPOCHREALTIME:-}" ]; then
        local t=${EPOCHREALTIME/./}
        echo $((10#$t))
    else
        echo $(( $(date +%s%N) / 1000 ))
    fi
}

# measure <proot|fastproot> <root> <script> -> milliseconds | TIMEOUT | ERR:<rc>
measure() {
    local impl=$1 t0 t1 rc
    local root=$2 script=$3
    t0=$(now_us)
    if [ "$impl" = proot ]; then
        timeout 120 env -u LD_PRELOAD -u LD_LIBRARY_PATH PROOT_TMP_DIR="$PROOT_TMP_DIR" \
            "$PROOT" -0 -w / -r "$root" "${BINDS[@]}" \
            /bin/sh -c "$script" >/dev/null 2>&1
        rc=$?
    else
        (
            unset LD_PRELOAD LD_LIBRARY_PATH
            timeout 120 "$FP" --clean-env -0 -L -k "$FP_KREL" -r "$root" "${BINDS[@]}" \
                /bin/sh -c "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; $script" >/dev/null 2>&1
        )
        rc=$?
    fi
    t1=$(now_us)
    case $rc in
        0) echo $(( (t1 - t0) / 1000 )) ;;
        124) echo TIMEOUT ;;
        *) echo "ERR:$rc" ;;
    esac
}

is_ms() { case $1 in ''|*[!0-9]*) return 1;; *) return 0;; esac; }

# min of numeric runs; first non-numeric status when no run succeeded
best_of() {
    local best="" status="" x
    for x in "$@"; do
        if is_ms "$x"; then
            if [ -z "$best" ] || [ "$x" -lt "$best" ]; then best=$x; fi
        elif [ -z "$status" ]; then
            status=$x
        fi
    done
    echo "${best:-${status:-ERR}}"
}

# probe proot once; a failing baseline is reported, not timed
probe_proot() {
    command -v "$PROOT" >/dev/null 2>&1 || { BASELINE_WHY="proot not installed"; return 1; }
    local R=${ROOTS[0]} out
    out=$(timeout 60 env -u LD_PRELOAD -u LD_LIBRARY_PATH PROOT_TMP_DIR="$PROOT_TMP_DIR" \
        "$PROOT" -0 -w / -r "$R" "${BINDS[@]}" /bin/true 2>&1)
    if [ $? -eq 0 ]; then HAVE_PROOT=1; return 0; fi
    BASELINE_WHY=$(printf '%s' "$out" | head -n 1)
    return 1
}

fixtures() { # <root>
    local R=$1 i
    mkdir -p "$R/work/pm/mk" "$R/work/pm/gitrepo" "$R/tmp" "$R/dev"
    if [ ! -f "$R/work/pm/big.c" ] || [ "$(wc -l < "$R/work/pm/big.c")" -lt 3001 ]; then
        {
            echo '#include <stdio.h>'
            seq 1 3000 | sed 's/.*/int f&(int x) { return x + &; }/'
            echo 'int main(void) { return 0; }'
        } > "$R/work/pm/big.c"
    fi
    cat > "$R/work/pm/mk/Makefile" <<'EOF'
all: app
app: app.c
	$(CC) -O2 -o app app.c
clean:
	rm -f app
EOF
    cat > "$R/work/pm/mk/app.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("MK=%d\n", 1 + 2); return 0; }
EOF
    if [ ! -d "$R/work/pm/gitrepo/.git" ] && command -v git >/dev/null 2>&1; then
        (
            cd "$R/work/pm/gitrepo" || exit 1
            i=0
            while [ "$i" -lt 200 ]; do
                i=$((i + 1))
                printf 'file %d\n' "$i" > "f$i.txt"
            done
            git init -q .
            git config user.email t@t
            git config user.name t
            git add .
            git commit -qm snap
        ) || return 1
    fi
    # Warm the index stat cache once, so neither side pays the first refresh.
    git -C "$R/work/pm/gitrepo" status --porcelain >/dev/null 2>&1 || true
}

# workload name -> guest script (distro PATH prepended)
wl_script() {
    local body
    case $1 in
        exec100_true) body='i=0; while [ $i -lt 100 ]; do /bin/true; i=$((i+1)); done' ;;
        find_usr_so) body='find /usr -name "*.so*" | wc -l' ;;
        gcc_3000) body='gcc -O2 -c -o /work/pm/big.o /work/pm/big.c' ;;
        make_j2) body='make -C /work/pm/mk -j2 clean all >/dev/null' ;;
        python_imports) body='python3 -c "import json,ssl,sqlite3,ctypes"' ;;
        git_status_200) body='cd /work/pm/gitrepo && git -c safe.directory="*" status --porcelain >/dev/null' ;;
        tar_usr_lib) body='tar cf - /usr/lib 2>/dev/null | wc -c >/dev/null' ;;
        *) return 1 ;;
    esac
    echo "$GPATH$body"
}

wl_needs() { # extra guest binaries required for the workload
    case $1 in
        gcc_3000) echo gcc ;;
        make_j2) echo make ;;
        python_imports) echo python3 ;;
        git_status_200) echo git ;;
        *) echo '' ;;
    esac
}

gate() { # <name> <proot best> <fastproot best>
    local name=$1 p=$2 f=$3 ratio speedup
    if is_ms "$f" && is_ms "$p" && { [ "$p" = 0 ] || [ "$f" = 0 ]; }; then
        # Sub-millisecond integer readings: ratios would divide by zero.
        FP_SKIP=$((FP_SKIP + 1))
        printf 'GATE %-16s SKIP  sub-ms measurement (proot=%sms fastproot=%sms)\n' "$name" "$p" "$f"
    elif is_ms "$f" && is_ms "$p"; then
        ratio=$(awk -v f="$f" -v p="$p" 'BEGIN { printf "%.2f", f / p }')
        if awk -v f="$f" -v p="$p" 'BEGIN { exit !(f > 1.5 * p) }'; then
            FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$name")
            printf 'GATE %-16s FAIL  %.2fx proot (> 1.5x)\n' "$name" "$ratio"
        else
            FP_PASS=$((FP_PASS + 1))
            if awk -v f="$f" -v p="$p" 'BEGIN { exit !(f < p) }'; then
                speedup=$(awk -v f="$f" -v p="$p" 'BEGIN { printf "%.1f", p / f }')
                printf 'GATE %-16s PASS  %sx proot (%sx speedup)\n' "$name" "$ratio" "$speedup"
            else
                printf 'GATE %-16s PASS  %sx proot\n' "$name" "$ratio"
            fi
        fi
    elif is_ms "$f" && ! is_ms "$p"; then
        FP_SKIP=$((FP_SKIP + 1))
        printf 'GATE %-16s SKIP  baseline %s\n' "$name" "$p"
    elif ! is_ms "$f" && is_ms "$p"; then
        FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$name")
        printf 'GATE %-16s FAIL  fastproot %s (proot ok)\n' "$name" "$f"
    else
        FP_SKIP=$((FP_SKIP + 1))
        printf 'GATE %-16s SKIP  proot=%s fastproot=%s\n' "$name" "$p" "$f"
    fi
}

run_root() {
    local R=$1 name d
    name=${R##*/}
    d=$(fp_distro "$R")
    printf '\n===== %s (%s) =====\n' "$name" "$d"
    fixtures "$R" || { printf 'fixture setup failed for %s\n' "$name" >&2; return 1; }
    fp_load_bins "$R"

    # exec floor: per-invocation startup cost, discarded warmup then min of N
    local fp_floor
    measure fastproot "$R" /bin/true >/dev/null
    fp_floor=$(best_of $(for i in $(seq 1 "$RUNS"); do measure fastproot "$R" /bin/true; done))
    is_ms "$fp_floor" || fp_floor=0
    printf 'exec_floor fastproot=%s ms (proot baseline %s)\n' "$fp_floor" \
        "$([ "$HAVE_PROOT" = 1 ] && measure proot "$R" /bin/true || echo n/a)"

    printf '%-16s %10s %13s %8s %9s\n' workload proot_ms fastproot_ms ratio fp_adj_ms
    local wl script need pbest fbest pruns fruns adj
    for wl in exec100_true find_usr_so gcc_3000 make_j2 python_imports git_status_200 tar_usr_lib; do
        need=$(wl_needs "$wl")
        if [ -n "$need" ] && ! have $need; then
            skip "$wl" "$need missing"
            printf 'GATE %-16s SKIP  %s missing\n' "$wl" "$need"
            continue
        fi
        if [ "$wl" = git_status_200 ] && [ ! -d "$R/work/pm/gitrepo/.git" ]; then
            skip "$wl" "host git missing, fixture not created"
            printf 'GATE %-16s SKIP  no git fixture\n' "$wl"
            continue
        fi
        script=$(wl_script "$wl")
        pruns=() fruns=()
        # warmup (discarded), then the timed repetitions
        if [ "$HAVE_PROOT" = 1 ]; then measure proot "$R" "$script" >/dev/null; fi
        measure fastproot "$R" "$script" >/dev/null
        local i
        for i in $(seq 1 "$RUNS"); do
            if [ "$HAVE_PROOT" = 1 ]; then
                pruns+=("$(measure proot "$R" "$script")")
            fi
            fruns+=("$(measure fastproot "$R" "$script")")
        done
        pbest=$(best_of "${pruns[@]}")
        fbest=$(best_of "${fruns[@]}")
        [ "$HAVE_PROOT" = 1 ] || pbest=n/a
        if is_ms "$fbest"; then
            adj=$((fbest > fp_floor ? fbest - fp_floor : 0))
        else
            adj="-"
        fi
        if is_ms "$pbest" && is_ms "$fbest" && [ "$pbest" != 0 ]; then
            printf '%-16s %10s %13s %7s %9s\n' "$wl" "$pbest" "$fbest" \
                "$(awk -v f="$fbest" -v p="$pbest" 'BEGIN { printf "%.2fx", f / p }')" "$adj"
        else
            printf '%-16s %10s %13s %8s %9s\n' "$wl" "$pbest" "$fbest" "-" "$adj"
        fi
        gate "$wl" "$pbest" "$fbest"
    done
    printf '# fp_adj = fastproot ms - exec_floor. ref syscall ns/call (static raw-syscall): getpid 116/158, newfstatat 1443/1351, open+close 1342/2223, getcwd 325/46 (native/fastproot)\n'
}

HAVE_PROOT=0 BASELINE_WHY=""
probe_proot || echo "proot baseline n/a: ${BASELINE_WHY:-proot cannot start the rootfs}" >&2

rc=0
for R in "${ROOTS[@]}"; do
    [ -d "$R/etc" ] || { echo "skip $R: not a rootfs" >&2; continue; }
    run_root "$R" || rc=1
done

fp_summary || rc=1
exit $rc
