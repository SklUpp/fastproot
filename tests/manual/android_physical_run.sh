#!/usr/bin/env bash
# Device-side manual runner for docs/how-to/android-physical-checklist.md P1-P6.
# Manual-only: NOT part of CI; run on the physical Android/Termux host.
# Usage: bash tests/manual/android_physical_run.sh --root PATH [--out FILE]
#   --root PATH  guest rootfs directory (required)
#   --out FILE   report file (default stdout; "-" also means stdout)
# Env: FP (default <repo>/bin/fastproot), CC (default clang/gcc/cc).
# Failures are recorded in the report and never abort the run.
set -u

usage() {
    echo "Usage: bash tests/manual/android_physical_run.sh --root PATH [--out FILE]"
    echo "  --root PATH  guest rootfs directory (required)"
    echo "  --out FILE   report file (default stdout)"
    echo "Env: FP=/path/to/fastproot, CC=compiler"
}

ROOT=
OUT=-
while [ $# -gt 0 ]; do
    case $1 in
        --root)
            [ $# -ge 2 ] || { echo "android_physical_run: --root needs a value" >&2; exit 2; }
            ROOT=$2
            shift 2
            ;;
        --root=*)
            ROOT=${1#*=}
            shift
            ;;
        --out)
            [ $# -ge 2 ] || { echo "android_physical_run: --out needs a value" >&2; exit 2; }
            OUT=$2
            shift 2
            ;;
        --out=*)
            OUT=${1#*=}
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            echo "android_physical_run: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done
[ -n "$ROOT" ] || { echo "android_physical_run: --root PATH is required" >&2; exit 2; }
[ -d "$ROOT" ] || { echo "android_physical_run: rootfs not found: $ROOT" >&2; exit 2; }
[ -n "$OUT" ] || { echo "android_physical_run: --out must not be empty" >&2; exit 2; }
ROOT=$(CDPATH= cd -- "$ROOT" && pwd) || exit 2
ROOT_PARENT=$(dirname -- "$ROOT")
ROOT_NAME=$(basename -- "$ROOT")

REPO=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 2
FP=${FP:-$REPO/bin/fastproot}
CC_BIN=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}

TMPBASE=${TMPDIR:-${PREFIX:-/tmp}/tmp}
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=${TMPDIR:-/tmp}
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
TD=$(mktemp -d "$TMPBASE/fp-physrun.XXXXXX") || {
    echo "android_physical_run: cannot create temp dir in $TMPBASE" >&2
    exit 2
}
REPORT=$TD/report.txt
cleanup() { rm -rf "$TD"; }
trap cleanup EXIT
: > "$REPORT"

TO=()
if command -v timeout >/dev/null 2>&1; then TO=(timeout 30); fi
TO_LONG=()
if command -v timeout >/dev/null 2>&1; then TO_LONG=(timeout 240); fi

FAILS=0
log() { printf '%s\n' "$*" >> "$REPORT"; }
section() { printf '\n===== %s =====\n' "$*" >> "$REPORT"; }
result() { # <section> <OK|FAIL|SKIP|INFO> [note]
    printf 'RESULT %s: %s%s\n' "$1" "$2" "${3:+ ($3)}" >> "$REPORT"
    if [ "$2" = FAIL ]; then FAILS=$((FAILS + 1)); fi
    return 0
}
run_cap() { # <command...>: run with timeout, record stdout/stderr and rc
    local rc
    printf '\n$ %s\n' "$*" >> "$REPORT"
    "${TO[@]+"${TO[@]}"}" "$@" >> "$REPORT" 2>&1
    rc=$?
    printf '[rc=%d]\n' "$rc" >> "$REPORT"
    return 0
}

# Host-side helper for P4 (mmap PROT_EXEC) and P5 (auxv/PROT_BTI). Needs only
# bionic/libc, so it builds with the device cc when one is available.
cat > "$TD/phys_probe.c" <<'CEOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef AT_HWCAP2
#define AT_HWCAP2 26
#endif
#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif

static int do_mmap(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("open %s: errno=%d\n", path, errno);
        return 1;
    }
    if (ftruncate(fd, 4096) != 0) {
        printf("ftruncate: errno=%d\n", errno);
        close(fd);
        return 1;
    }
    errno = 0;
    void *p = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) {
        printf("mmap_prot_exec rc=-1 errno=%d (%s)\n", errno, strerror(errno));
    } else {
        printf("mmap_prot_exec rc=0\n");
        munmap(p, 4096);
    }
    errno = 0;
    void *w = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (w == MAP_FAILED) {
        printf("mmap_prot_wx rc=-1 errno=%d (%s)\n", errno, strerror(errno));
    } else {
        printf("mmap_prot_wx rc=0\n");
        munmap(w, 4096);
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "mmap") == 0) return do_mmap(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "auxv") == 0) {
        unsigned long h1 = getauxval(AT_HWCAP);
        unsigned long h2 = getauxval(AT_HWCAP2);
        printf("AT_HWCAP=0x%lx AT_HWCAP2=0x%lx HWCAP2_BTI=%d\n",
               h1, h2, !!(h2 & (1UL << 17)));
        return 0;
    }
    errno = 0;
    void *b = mmap(NULL, 16384, PROT_READ | PROT_EXEC | PROT_BTI,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (b == MAP_FAILED) {
        printf("mmap_prot_bti rc=-1 errno=%d (%s)\n", errno, strerror(errno));
    } else {
        printf("mmap_prot_bti rc=0\n");
        munmap(b, 16384);
    }
    return 0;
}
CEOF
HAVE_PHYS_PROBE=0
if [ -n "$CC_BIN" ]; then
    if "$CC_BIN" -O2 -Wall -o "$TD/phys_probe" "$TD/phys_probe.c" \
        2>"$TD/phys_probe.err"; then
        HAVE_PHYS_PROBE=1
    fi
fi

HAVE_FP=0
[ -x "$FP" ] && HAVE_FP=1

# Parse od -An -tx8 /proc/self/auxv output into AT_HWCAP/AT_HWCAP2/BTI lines.
parse_auxv() {
    awk '
        { for (i = 1; i <= NF; i++) tok[++n] = $i }
        function hexval(h,   i, c, v) {
            v = 0
            h = tolower(h)
            for (i = 1; i <= length(h); i++) {
                c = substr(h, i, 1)
                v = v * 16 + index("0123456789abcdef", c) - 1
            }
            return v
        }
        END {
            for (i = 1; i + 1 <= n; i += 2) {
                t = tok[i]
                gsub(/^0+/, "", t)
                if (t == "10") h1 = tok[i + 1]
                if (t == "1a") h2 = tok[i + 1]
            }
            if (h1 == "") h1 = "0"
            if (h2 == "") h2 = "0"
            low = h2
            if (length(low) > 8) low = substr(low, length(low) - 7)
            bti = int(hexval(low) / 131072) % 2
            printf "AT_HWCAP=0x%s AT_HWCAP2=0x%s HWCAP2_BTI=%d\n", h1, h2, bti
        }'
}

section "P1. Базовые параметры и kernel_probe.sh"
run_cap uname -a
run_cap uname -r
if command -v getconf >/dev/null 2>&1; then
    run_cap getconf PAGESIZE
else
    log "getconf: not found"
fi
if command -v getprop >/dev/null 2>&1; then
    for prop in ro.build.version.release ro.build.version.sdk \
        ro.product.device ro.build.version.security_patch; do
        val=$(getprop "$prop" 2>/dev/null || true)
        log "getprop $prop=${val:-<unset>}"
    done
else
    log "getprop: not found (non-Android host?)"
fi
if command -v getenforce >/dev/null 2>&1; then
    run_cap getenforce
else
    log "getenforce: not found"
fi
if [ "$HAVE_FP" -eq 1 ]; then
    run_cap "$FP" --version
    run_cap "$FP" --probe
    run_cap "$FP" --doctor -r "$ROOT"
else
    log "missing fastproot: $FP (run make all or set FP)"
fi
KP_OUT=$TD/kernel_probe.out
printf '\n$ FPK_ROOTS=%s FPK_ENVS=%s FP=%s bash tests/kernel_probe.sh\n' \
    "$ROOT_PARENT" "$ROOT_NAME" "$FP" >> "$REPORT"
FPK_ROOTS=$ROOT_PARENT FPK_ENVS=$ROOT_NAME FP=$FP \
    "${TO_LONG[@]+"${TO_LONG[@]}"}" bash "$REPO/tests/kernel_probe.sh" \
    >"$KP_OUT" 2>&1
kp_rc=$?
printf '[rc=%d]\n' "$kp_rc" >> "$REPORT"
cat "$KP_OUT" >> "$REPORT"
if [ "$HAVE_FP" -eq 0 ]; then
    result P1 FAIL "fastproot missing: $FP"
elif [ "$kp_rc" -ne 0 ]; then
    result P1 FAIL "kernel_probe rc=$kp_rc"
else
    result P1 OK "metadata + kernel_probe"
fi

section "P2. Zygote/seccomp: openat2, clone3, futex_waitv"
if [ -s "$KP_OUT" ]; then
    p2=$(grep -E '^(openat2|clone3|futex_waitv)[[:space:]]' "$KP_OUT" || true)
    if [ -n "$p2" ]; then
        printf '%s\n' "$p2" >> "$REPORT"
        result P2 OK "lines extracted from kernel_probe"
    else
        log "no openat2/clone3/futex_waitv lines in kernel_probe output"
        result P2 SKIP "kernel_probe lines missing"
    fi
else
    result P2 SKIP "kernel_probe output empty"
fi

section "P3. /proc/uptime и --fake-proc-stat"
run_cap sh -c 'head -c 64 /proc/uptime 2>&1 || cat /proc/uptime 2>&1; echo'
if [ "$HAVE_FP" -eq 1 ]; then
    run_cap "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" -b /proc \
        /bin/sh -c 'cat /proc/uptime; cat /proc/loadavg; head -n 3 /proc/stat'
    run_cap "$FP" --clean-env -0 -L -k 6.6.0-fastproot --fake-proc-stat=off \
        -r "$ROOT" -b /proc /bin/sh -c 'cat /proc/uptime'
    result P3 INFO "compare native errno, default synth, --fake-proc-stat=off"
else
    result P3 SKIP "fastproot missing"
fi

section "P4. noexec и анонимная копия образа"
if [ "$HAVE_PHYS_PROBE" -eq 1 ]; then
    run_cap "$TD/phys_probe" mmap "$TD/execfile"
elif [ -n "$CC_BIN" ]; then
    log "host probe build failed:"
    sed -n '1,10p' "$TD/phys_probe.err" >> "$REPORT"
    log "mmap(PROT_EXEC) probe SKIPPED"
else
    log "no C compiler: mmap(PROT_EXEC) probe SKIPPED"
fi
if [ "$HAVE_FP" -eq 1 ]; then
    run_cap "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" \
        /bin/sh -c 'echo ok'
    run_cap "$FP" --probe --wx-so-fallback
    run_cap "$FP" --clean-env -0 -L -k 6.6.0-fastproot --wx-so-fallback \
        -r "$ROOT" /bin/sh -c 'echo wx_ok'
    "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" \
        -b /proc /bin/sh -c 'sleep 5' >/dev/null 2>&1 &
    gpid=$!
    sleep 1
    if [ -r "/proc/$gpid/maps" ]; then
        printf '\n$ grep r-xp /proc/%s/maps (live guest)\n' "$gpid" >> "$REPORT"
        awk '$2 ~ /^r-xp/ { print }' "/proc/$gpid/maps" 2>/dev/null |
            head -n 40 >> "$REPORT"
        anon=$(awk '$2 ~ /^r-xp/ && $6 == "" { n++ } END { print n + 0 }' \
            "/proc/$gpid/maps" 2>/dev/null)
        fileb=$(awk '$2 ~ /^r-xp/ && $6 != "" { n++ } END { print n + 0 }' \
            "/proc/$gpid/maps" 2>/dev/null)
        log "r-xp mappings: anonymous=$anon file_backed=$fileb"
    else
        log "cannot read /proc/$gpid/maps"
    fi
    kill "$gpid" 2>/dev/null || true
    wait "$gpid" 2>/dev/null || true
    result P4 INFO "see mmap probe, maps and --wx-so-fallback smoke above"
else
    result P4 SKIP "fastproot missing"
fi

section "P5. BTI: AT_HWCAP2 bit 17 и гость с BTI landing pads"
if [ -r /proc/cpuinfo ]; then
    feat=$(grep -m1 '^Features' /proc/cpuinfo 2>/dev/null || true)
    log "cpuinfo $feat"
    case "$feat" in
        *bti*) log "cpuinfo bti=yes" ;;
        *) log "cpuinfo bti=no" ;;
    esac
fi
if [ "$HAVE_PHYS_PROBE" -eq 1 ]; then
    run_cap "$TD/phys_probe" auxv
    run_cap "$TD/phys_probe" protbti
else
    log "host auxv/PROT_BTI probe SKIPPED (no compiler or build failure)"
fi
HAVE_BTI_GUEST=0
if [ -n "$CC_BIN" ] && [ -f "$REPO/tests/bti_probe.c" ]; then
    if "$CC_BIN" --target=aarch64-linux-gnu -O1 -static -nostdlib \
        -ffreestanding -fno-stack-protector -fno-builtin \
        -mgeneral-regs-only -mno-outline-atomics -mbranch-protection=bti \
        -Wl,-e,_start "$REPO/tests/bti_probe.c" \
        -o "$TD/bti_probe" 2>"$TD/bti_cc.err" ||
        "$CC_BIN" -O1 -static -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -mgeneral-regs-only \
        -mno-outline-atomics -mbranch-protection=bti \
        -Wl,-e,_start "$REPO/tests/bti_probe.c" \
        -o "$TD/bti_probe" 2>>"$TD/bti_cc.err"; then
        HAVE_BTI_GUEST=1
    else
        log "guest BTI ELF build failed:"
        sed -n '1,10p' "$TD/bti_cc.err" >> "$REPORT"
    fi
fi
if [ "$HAVE_BTI_GUEST" -eq 1 ]; then
    if command -v readelf >/dev/null 2>&1; then
        printf '\n$ readelf -n bti_probe (BTI property)\n' >> "$REPORT"
        readelf -n "$TD/bti_probe" 2>&1 | grep -i 'bti' >> "$REPORT" ||
            log "readelf: no BTI property"
    else
        log "readelf not found: BTI property check SKIPPED"
    fi
    if [ "$HAVE_FP" -eq 1 ]; then
        run_cap "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" \
            -b "$TD:/tmp/fp-phys" -b /proc /tmp/fp-phys/bti_probe
    else
        log "fastproot missing: guest BTI ELF run SKIPPED"
    fi
else
    log "guest BTI ELF probe SKIPPED"
fi
if [ "$HAVE_FP" -eq 1 ]; then
    aux_raw=$("${TO[@]+"${TO[@]}"}" "$FP" --clean-env -0 -L \
        -k 6.6.0-fastproot -r "$ROOT" -b /proc /bin/sh -c \
        'od -An -tx8 /proc/self/auxv 2>/dev/null || hexdump -v -e "8/8 \"%016x\n\"" /proc/self/auxv 2>/dev/null' \
        2>/dev/null || true)
    if [ -n "$aux_raw" ]; then
        aux_parsed=$(printf '%s\n' "$aux_raw" | parse_auxv)
        log "guest auxv: $aux_parsed"
    else
        log "guest auxv: od/hexdump unavailable (SKIP)"
    fi
    if [ -r "$ROOT/proc/cpuinfo" ]; then
        gfeat=$(grep -m1 '^Features' "$ROOT/proc/cpuinfo" 2>/dev/null || true)
        log "guest rootfs /proc/cpuinfo $gfeat"
    fi
fi
result P5 INFO "see auxv/cpuinfo/guest bti probe above"

section "P6. 16 KiB: PT_LOAD p_align >= 0x4000"
if command -v getconf >/dev/null 2>&1; then
    run_cap getconf PAGESIZE
fi
check_align() { # <file>
    local file=$1 out al n=0 bad=0
    [ -e "$file" ] || { log "p_align: missing $file (SKIP)"; return 0; }
    out=$(readelf -lW "$file" 2>&1) || { log "readelf failed: $file"; return 0; }
    printf '\n$ readelf -lW %s (PT_LOAD)\n' "$file" >> "$REPORT"
    while IFS= read -r al; do
        [ -n "$al" ] || continue
        case "$al" in
            0x* | [0-9]*) ;;
            *) continue ;;
        esac
        n=$((n + 1))
        printf '  PT_LOAD p_align=%s\n' "$al" >> "$REPORT"
        if [ $((al)) -lt $((0x4000)) ]; then bad=$((bad + 1)); fi
    done < <(printf '%s\n' "$out" | awk '$1 == "LOAD" { print $NF }')
    printf '  %s: PT_LOAD=%d below_0x4000=%d\n' "$file" "$n" "$bad" >> "$REPORT"
}
if command -v readelf >/dev/null 2>&1; then
    check_align "$FP"
    check_align "$REPO/bin/fastproot-loader"
    check_align "$REPO/bin/libfp_preload.so"
    check_align "$ROOT/bin/sh"
else
    log "readelf not found: p_align check SKIPPED"
fi
if [ "$HAVE_FP" -eq 1 ]; then
    run_cap "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" \
        /bin/sh -c 'uname -r; getconf PAGESIZE 2>/dev/null || true'
    for guest_bin in /bin/busybox /usr/bin/apt-get; do
        if [ -x "$ROOT$guest_bin" ]; then
            run_cap "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" \
                "$guest_bin" --version
        fi
    done
fi
result P6 INFO "compare p_align values above; 16 KiB needs >= 0x4000"

section "ИТОГ"
printf 'FAILED checks: %d\n' "$FAILS" >> "$REPORT"

if [ "$OUT" = "-" ]; then
    cat "$REPORT"
else
    mkdir -p -- "$(dirname -- "$OUT")" 2>/dev/null || true
    if cp -- "$REPORT" "$OUT"; then
        printf 'android_physical_run: report written to %s\n' "$OUT"
    else
        printf 'android_physical_run: cannot write %s\n' "$OUT" >&2
        exit 1
    fi
fi
exit 0
