#!/usr/bin/env bash
# Performance budget gate: loader startup and trapped-syscall cost.
#
# Budgets are ~4-5x the baseline measured on the reference device (aarch64,
# Android 5.4 kernel, Termux clang) so ordinary jitter does not trip the gate;
# a regression large enough to matter still does.  Override with
#   FP_PERF_VERSION_MS=<ms>    FP_PERF_TRUE_MS=<ms>
#   FP_PERF_SYSCALL_NS=<ns/call>
#   FP_PERF_RUNS=<n>          FP_PERF_ROOT=<rootfs>
#
# Baseline (min of 10, 2026-12-09):
#   fastproot --version ~79 ms    -> 400 ms budget
#   fastproot /bin/true ~103 ms   -> 600 ms budget
#   openat+close in guest ~4.8 us/call -> 40 us/call budget
# A missing compiler or rootfs is SKIP (exit 0) with a notice: this gate only
# fails when a measurable run is clearly above budget.
#
# Usage: tests/perf_gate.sh
# Exit: 0 pass or skip, 1 budget exceeded / guest startup failed, 2 no binary.
set -u
export LC_ALL=C # EPOCHREALTIME must use '.' as the decimal separator

REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
FP=${FP:-$REPO/bin/fastproot}
ROOTBASE=${FP_PERF_ROOTS:-$REPO/tests/envs/roots}
ROOT=${FP_PERF_ROOT:-}
STARTUP_VERSION_BUDGET_MS=${FP_PERF_VERSION_MS:-${FP_PERF_STARTUP_MS:-400}}
STARTUP_TRUE_BUDGET_MS=${FP_PERF_TRUE_MS:-${FP_PERF_STARTUP_MS:-600}}
SYSCALL_BUDGET_NS=${FP_PERF_SYSCALL_NS:-40000}
P99_BUDGET_NS=${FP_PERF_P99_NS:-$((SYSCALL_BUDGET_NS * 4))}
RUNS=${FP_PERF_RUNS:-5}
KREL=${FP_KREL:-6.6.0-fastproot}

[ -x "$FP" ] || { echo "perf_gate: no $FP (run make)" >&2; exit 2; }

TMPBASE=${TMPDIR:-}
if [ -z "$TMPBASE" ]; then
    if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ]; then TMPBASE=$PREFIX/tmp; else TMPBASE=/tmp; fi
fi
TD=$(mktemp -d "$TMPBASE/fp-perf.XXXXXX") || exit 2
trap 'rm -rf "$TD"' EXIT INT TERM

now_us() {
    if [ -n "${EPOCHREALTIME:-}" ]; then
        local t=${EPOCHREALTIME/./}
        echo $((10#$t))
    else
        echo $(( $(date +%s%N) / 1000 ))
    fi
}

fail=0

# Minimum wall time of RUNS successful runs, in whole milliseconds.
best_ms() {
    local label=$1 best="" i t
    shift
    for i in $(seq 1 "$RUNS"); do
        t=$(measure_ms "$@") || {
            echo "perf_gate: FAIL: $label did not exit 0" >&2
            return 1
        }
        if [ -z "$best" ] || [ "$t" -lt "$best" ]; then best=$t; fi
    done
    echo "$best"
}

measure_ms() {
    local t0 t1
    t0=$(now_us)
    "$@" >/dev/null 2>&1 || return 1
    t1=$(now_us)
    echo $(( (t1 - t0 + 999) / 1000 ))
}

check_budget() { # <label> <value> <budget> <unit>
    local label=$1 value=$2 budget=$3 unit=$4
    if [ -z "$value" ]; then
        echo "perf_gate: $label: SKIP (not measured)"
        return
    fi
    if [ "$value" -gt "$budget" ]; then
        echo "perf_gate: FAIL: $label ${value}${unit} > ${budget}${unit} budget"
        fail=1
    else
        echo "perf_gate: PASS: $label ${value}${unit} (budget ${budget}${unit})"
    fi
}

# --- startup -------------------------------------------------------------

v=$(best_ms "fastproot --version" "$FP" --version) || fail=1
check_budget "startup --version" "$v" "$STARTUP_VERSION_BUDGET_MS" "ms"

if [ -z "$ROOT" ]; then
    for n in debian-trixie alpine; do
        if [ -x "$ROOTBASE/$n/bin/true" ]; then ROOT=$ROOTBASE/$n; break; fi
    done
fi
if [ -z "$ROOT" ]; then
    for d in "$ROOTBASE"/*/; do
        if [ -x "$d/bin/true" ]; then ROOT=${d%/}; break; fi
    done
fi

BINDS=()
for p in /dev /proc /sys; do [ -d "$p" ] && BINDS+=(-b "$p"); done

if [ -z "$ROOT" ] || [ ! -x "$ROOT/bin/true" ]; then
    echo "perf_gate: no rootfs under $ROOTBASE; skipping guest startup and syscall budget"
    [ "$fail" -eq 0 ] && echo "perf_gate: PASS/SKIP"
    exit "$fail"
fi

guest() {
    env -u LD_PRELOAD -u LD_LIBRARY_PATH \
        "$FP" --clean-env -0 -L -k "$KREL" -r "$ROOT" "${BINDS[@]}" "$@"
}

v=$(best_ms "fastproot /bin/true" guest /bin/true) || fail=1
check_budget "startup /bin/true" "$v" "$STARTUP_TRUE_BUDGET_MS" "ms"

# --- trapped syscall microbudget ----------------------------------------

CC_BIN=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
if [ -z "$CC_BIN" ]; then
    echo "perf_gate: no C compiler; skipping syscall microbudget"
    [ "$fail" -eq 0 ] && echo "perf_gate: PASS/SKIP"
    exit "$fail"
fi

cat > "$TD/bench.c" <<'EOF'
/* openat+close loop, raw syscalls, no libc.  Prints ns per iteration. */
static inline long sc6(long nr, long a, long b, long c, long d, long e, long f)
{
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}
static long ts(void)
{
    struct { long s, ns; } t;
    sc6(113, 1, (long)&t, 0, 0, 0, 0);
    return t.s * 1000000000L + t.ns;
}
static void put(const char *s)
{
    long n = 0;
    while (s[n]) n++;
    sc6(64, 1, (long)s, n, 0, 0, 0);
}
static void num(long v)
{
    char b[32];
    int i = 31;
    b[i] = 0;
    if (!v) b[--i] = '0';
    while (v > 0) { b[--i] = (char)('0' + v % 10); v /= 10; }
    put(b + i);
}
static const char path[] = "/etc/passwd";
static void die(long code)
{
    sc6(94, code, 0, 0, 0, 0, 0);
    for (;;) {}
}
static long once(void)
{
    long fd = sc6(56, -100, (long)path, 0, 0, 0, 0);
    if (fd < 0) return fd;
    long r = sc6(57, fd, 0, 0, 0, 0, 0);
    return r == 0 ? 0 : r;
}
#define SAMPLES 2000
static long samples[SAMPLES];
static void sort(long *v, long n)
{
    for (long i = 1; i < n; i++) {
        long x = v[i], j = i;
        while (j > 0 && v[j - 1] > x) { v[j] = v[j - 1]; j--; }
        v[j] = x;
    }
}
void _start(void)
{
    /* A failed open/close is not a measurement: refuse to report a number. */
    if (once() != 0) die(1);
    for (long i = 0; i < 2000; i++)
        if (once() != 0) die(2);
    long t0 = ts();
    for (long i = 0; i < SAMPLES; i++) {
        if (once() != 0) die(2);
        samples[i] = ts();
    }
    long t1 = ts();
    long total = (t1 - t0) / SAMPLES;
    long prev = t0;
    for (long i = 0; i < SAMPLES; i++) {
        long cur = samples[i];
        samples[i] = cur - prev;
        prev = cur;
    }
    sort(samples, SAMPLES);
    num(total);
    put(" p50=");
    num(samples[SAMPLES / 2]);
    put(" p99=");
    num(samples[SAMPLES * 99 / 100]);
    put("\n");
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
EOF

if ! "$CC_BIN" -O2 -fno-builtin -nostdlib -static -fPIE -Wl,-pie \
        -Wl,--no-dynamic-linker -o "$TD/bench" "$TD/bench.c" 2>"$TD/cc.log"; then
    echo "perf_gate: cannot build microbench; skipping syscall microbudget"
    sed -n '1,3p' "$TD/cc.log" >&2
    [ "$fail" -eq 0 ] && echo "perf_gate: PASS/SKIP"
    exit "$fail"
fi

best_ns=""
best_p50=""
best_p99=""
for i in $(seq 1 "$RUNS"); do
    rc=0
    out=$(guest -b "$TD" "$TD/bench" 2>/dev/null) || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "perf_gate: FAIL: benchmark open failed (exit $rc)" >&2
        fail=1
        break
    fi
    avg=${out%% *}
    case $avg in
        '' | *[!0-9]*) continue ;;
    esac
    p50=$(printf '%s' "$out" | sed -n 's/.*p50=\([0-9][0-9]*\).*/\1/p')
    p99=$(printf '%s' "$out" | sed -n 's/.*p99=\([0-9][0-9]*\).*/\1/p')
    if [ -z "$best_ns" ] || [ "$avg" -lt "$best_ns" ]; then best_ns=$avg; best_p50=$p50; best_p99=$p99; fi
done
if [ "$fail" -ne 0 ]; then
    :
elif [ -z "$best_ns" ]; then
    echo "perf_gate: FAIL: syscall microbench produced no measurement" >&2
    fail=1
else
    check_budget "openat+close" "$best_ns" "$SYSCALL_BUDGET_NS" " ns/call"
    if [ -n "$best_p50" ]; then
        check_budget "openat p50" "$best_p50" "$SYSCALL_BUDGET_NS" " ns"
        check_budget "openat p99" "$best_p99" "$P99_BUDGET_NS" " ns"
    fi
fi

if [ "$fail" -eq 0 ]; then
    echo "perf_gate: PASS"
else
    echo "perf_gate: FAIL"
fi
exit "$fail"
