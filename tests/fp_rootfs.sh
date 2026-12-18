#!/usr/bin/env bash
# fp-rootfs launch profile matrix:
#   default, --isolated, --minimal, --shared-tmp/--shared-home precedence,
#   mutual-exclusion error, and native --ephemeral --diff delegation.
set -u

ROOT_DIR=$(cd -- "$(dirname -- "$0")/.." && pwd)
FP=${FP:-$ROOT_DIR/bin/fastproot}
SCRIPT="$ROOT_DIR/scripts/fp-rootfs"
CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
[ -x "$FP" ] || { echo "fp_rootfs: missing fastproot: $FP" >&2; exit 2; }
[ -f "$SCRIPT" ] || { echo "fp_rootfs: missing wrapper: $SCRIPT" >&2; exit 2; }
[ -n "$CC" ] || { echo "fp_rootfs: no C compiler" >&2; exit 2; }

FP_PASS=0
TMPBASE=${TMPDIR:-${PREFIX:-/tmp}/tmp}
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
TD=$(mktemp -d "$TMPBASE/fp-rootfs.XXXXXX") || exit 2
trap 'rm -rf "$TD"' EXIT INT TERM
mkdir -p "$TD/roots/demo/etc" "$TD/roots/demo/tmp" "$TD/roots/demo/root" \
         "$TD/roots/demo/bin" "$TD/home" "$TD/tmp" "$TD/fp-tmp"
printf 'ID=demo\n' > "$TD/roots/demo/etc/os-release"
printf 'marker\n' > "$TD/tmp/fp-profile-marker"
printf 'marker\n' > "$TD/home/fp-profile-marker"

cat > "$TD/guest.c" <<'EOF'
static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
static unsigned long slen(const char *s) {
    unsigned long n = 0;
    while (s[n]) n++;
    return n;
}
static void put(const char *s) { sc6(64, 1, (long)s, (long)slen(s), 0, 0, 0); }
static int exists(const char *p) {
    long fd = sc6(56, -100, (long)p, 0, 0, 0, 0);
    if (fd < 0) return 0;
    sc6(57, fd, 0, 0, 0, 0, 0);
    return 1;
}
void _start(void) {
    put(exists("/tmp/fp-profile-marker") ? "TMP=yes\n" : "TMP=no\n");
    put(exists("/root/fp-profile-marker") ? "HOME=yes\n" : "HOME=no\n");
    put(exists("/linkerconfig/ld.config.txt") ? "LINKER=yes\n" : "LINKER=no\n");
    put(exists("/system") ? "SYSTEM=yes\n" : "SYSTEM=no\n");
    sc6(94, 0, 0, 0, 0, 0, 0);
}
EOF
"$CC" -O2 -fno-builtin -nostdlib -static -fno-pie "$TD/guest.c" -o "$TD/roots/demo/guest" || {
    echo "fp_rootfs: failed to build guest fixture" >&2
    exit 2
}

run_fp_rootfs() {
    env FP="$FP" FP_ROOTFS_DIR="$TD/roots" FP_TMP_DIR="$TD/fp-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
}

check_profile() {
    local label=$1 want_tmp=$2 want_home=$3 want_linker=$4 want_system=$5
    shift 5
    local out expected
    if ! out=$(run_fp_rootfs run demo "$@" /guest 2>"$TD/$label.err"); then
        cat "$TD/$label.err" >&2
        echo "fp_rootfs: profile '$label' failed" >&2
        exit 1
    fi
    expected=$(printf 'TMP=%s\nHOME=%s\nLINKER=%s\nSYSTEM=%s' \
        "$want_tmp" "$want_home" "$want_linker" "$want_system")
    if [ "$out" != "$expected" ]; then
        printf 'fp_rootfs: profile %s mismatch\nwant:\n%s\ngot:\n%s\n' \
            "$label" "$expected" "$out" >&2
        exit 1
    fi
    FP_PASS=$((FP_PASS + 1))
    printf 'PASS %s\n' "$label"
}

default_system=no
[ -d /system ] && default_system=yes
check_profile default no no yes "$default_system"
check_profile isolated no no yes no --isolated
check_profile isolated_shared_tmp yes no yes no --isolated --shared-tmp
check_profile isolated_shared_home no yes yes no --isolated --shared-home
check_profile termux_home no yes yes "$default_system" --termux-home
check_profile minimal no no no no --minimal
check_profile minimal_shared_tmp yes no no no --minimal --shared-tmp

if run_fp_rootfs run demo --isolated --minimal /guest >"$TD/conflict.out" 2>"$TD/conflict.err"; then
    echo "fp_rootfs: --isolated --minimal unexpectedly succeeded" >&2
    exit 1
fi
if ! grep -q 'mutually exclusive' "$TD/conflict.err"; then
    cat "$TD/conflict.err" >&2
    echo "fp_rootfs: missing mutual-exclusion diagnostic" >&2
    exit 1
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS profile_conflict\n'

if ! out=$(run_fp_rootfs run demo --ephemeral --diff /guest 2>"$TD/ephemeral.err"); then
    cat "$TD/ephemeral.err" >&2
    echo "fp_rootfs: ephemeral launch failed" >&2
    exit 1
fi
if ! printf '%s\n' "$out" | grep -q '^TMP=no$'; then
    printf 'fp_rootfs: ephemeral output unexpected: %s\n' "$out" >&2
    exit 1
fi
if find "$TD/fp-tmp" -maxdepth 1 -name '.fp-ephemeral-*' -print -quit | grep -q .; then
    echo "fp_rootfs: ephemeral snapshot was not removed" >&2
    exit 1
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS ephemeral_diff\n'

printf '\nFP_ROOTFS_SUMMARY pass=%d fail=0\n' "$FP_PASS"
