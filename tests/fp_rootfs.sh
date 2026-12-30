#!/usr/bin/env bash
# fp-rootfs launch profile/lifecycle matrix: profiles, precedence, --ephemeral
# --diff delegation, install/backup/restore/remove cleanup and collisions.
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
cleanup_test_dir() {
    chmod -R u+rwX "$TD" 2>/dev/null || :
    rm -rf "$TD"
}
trap cleanup_test_dir EXIT INT TERM
mkdir -p "$TD/roots/demo/etc" "$TD/roots/demo/tmp" "$TD/roots/demo/root" \
         "$TD/roots/demo/bin" "$TD/home" "$TD/tmp" "$TD/fp-tmp"
printf 'ID=demo\n' > "$TD/roots/demo/etc/os-release"
printf 'marker\n' > "$TD/tmp/fp-profile-marker"
printf 'unreadable\n' > "$TD/roots/demo/unreadable"
chmod 0110 "$TD/roots/demo/unreadable"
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

lifecycle_fail() {
    echo "fp_rootfs: $*" >&2
    exit 1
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

# Snapshot fidelity: preserve hardlink identity, mode, symlink target, FIFO; --diff must not report deletions.
mkdir -p "$TD/roots/demo/snapdir"
printf 'hard\n' > "$TD/roots/demo/snapdir/hard_a"
hardlink_fixture=1
if ! ln "$TD/roots/demo/snapdir/hard_a" "$TD/roots/demo/snapdir/hard_b" 2>/dev/null; then
    hardlink_fixture=0
    rm -f "$TD/roots/demo/snapdir/hard_b"
fi
printf 'mode\n' > "$TD/roots/demo/snapdir/mode"
chmod 0444 "$TD/roots/demo/snapdir/mode"
ln -s hard_a "$TD/roots/demo/snapdir/link" || exit 2
mkfifo "$TD/roots/demo/snapdir/fifo" || exit 2
if ! run_fp_rootfs run demo --upper="$TD/upper-fidelity" /guest >"$TD/upper-fid.out" 2>"$TD/upper-fid.err"; then
    cat "$TD/upper-fid.err" >&2
    lifecycle_fail "snapshot fidelity launch failed"
fi
upper="$TD/upper-fidelity"
[ -f "$upper/snapdir/hard_a" ] || lifecycle_fail "snapshot file missing"
if [ "$hardlink_fixture" = 1 ]; then
    [ -f "$upper/snapdir/hard_b" ] || lifecycle_fail "hardlink files missing from snapshot"
    [ "$(stat -c %i "$upper/snapdir/hard_a")" = "$(stat -c %i "$upper/snapdir/hard_b")" ] ||
        lifecycle_fail "hardlink identity was not preserved in snapshot"
fi
[ "$(stat -c %a "$upper/snapdir/mode")" = 444 ] || lifecycle_fail "read-only mode was not preserved"
[ -f "$upper/unreadable" ] || lifecycle_fail "unreadable rootfs entry was not preserved"
[ "$(stat -c %a "$upper/unreadable")" = 110 ] || lifecycle_fail "unreadable entry mode was not preserved"
[ "$(readlink "$upper/snapdir/link")" = hard_a ] || lifecycle_fail "relative symlink was not preserved"
[ -p "$upper/snapdir/fifo" ] || lifecycle_fail "FIFO was not preserved in snapshot"
if ! diff_out=$(run_fp_rootfs run demo --ephemeral --diff /guest 2>"$TD/ephemeral-fid.err"); then
    cat "$TD/ephemeral-fid.err" >&2
    lifecycle_fail "ephemeral snapshot fidelity launch failed"
fi
if printf '%s\n' "$diff_out" | grep -Eq '^[AMD] '; then
    printf 'fp_rootfs: --diff reported untouched snapshot nodes:\n%s\n' "$diff_out" >&2
    lifecycle_fail "spurious snapshot diff entry"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS snapshot_fidelity\n'


run_lifecycle() {
    env FP="$FP" FP_ROOTFS_DIR="$TD/life-roots" FP_TMP_DIR="$TD/life-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
}

stage="$TD/life-stage"
mkdir -p "$stage/etc" || exit 2
printf 'ID=lifecycle\n' > "$stage/etc/os-release"
ln -s etc "$stage/etc-link" || exit 2
ln -s /etc "$stage/abs-link" || exit 2
tar -czf "$TD/life.tar.gz" -C "$stage" . || exit 2
rm -rf "$stage"

if ! run_lifecycle install life "file://$TD/life.tar.gz" >"$TD/install.out" 2>"$TD/install.err"; then
    cat "$TD/install.err" >&2
    lifecycle_fail "install from local archive failed"
fi
[ -f "$TD/life-roots/life/etc/os-release" ] || lifecycle_fail "installed rootfs is missing os-release"
[ "$(stat -c '%a' "$TD/life-roots/life/tmp")" = 1777 ] ||
    lifecycle_fail "installed rootfs tmp mode is not 1777"
if ! run_lifecycle list | grep -q '^life[[:space:]]'; then
    lifecycle_fail "installed rootfs not listed"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_install\n'

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -- "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -- "$1" | awk '{print $NF}'
    else
        echo "fp_rootfs: no SHA-256 tool" >&2
        exit 2
    fi
}
life_hash=$(sha256_of "$TD/life.tar.gz") || exit 2
if ! run_lifecycle install verified "file://$TD/life.tar.gz" --sha256 "$life_hash" \
    >"$TD/sha-ok.out" 2>"$TD/sha-ok.err"; then
    cat "$TD/sha-ok.err" >&2
    lifecycle_fail "install with correct --sha256 failed"
fi
[ -f "$TD/life-roots/verified/etc/os-release" ] ||
    lifecycle_fail "verified install is missing os-release"
if find "$TD/life-roots" -maxdepth 1 \( -name '.install.*' -o -name '.download.*' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "verified install leaked temporary files"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_sha256_ok\n'

bad_hash=0000000000000000000000000000000000000000000000000000000000000000
if run_lifecycle install badsha "file://$TD/life.tar.gz" --sha256 "$bad_hash" \
    >"$TD/sha-bad.out" 2>"$TD/sha-bad.err"; then
    lifecycle_fail "install accepted archive with wrong --sha256"
fi
if [ -e "$TD/life-roots/badsha" ] || [ -L "$TD/life-roots/badsha" ]; then
    lifecycle_fail "wrong --sha256 still created rootfs contents"
fi
if ! grep -q 'SHA-256 mismatch' "$TD/sha-bad.err" ||
    ! grep -q "$bad_hash" "$TD/sha-bad.err"; then
    cat "$TD/sha-bad.err" >&2
    lifecycle_fail "missing SHA-256 mismatch diagnostic"
fi
if find "$TD/life-roots" -maxdepth 1 \( -name '.install.*' -o -name '.download.*' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "wrong --sha256 leaked temporary files"
fi
if [ -d "$TD/life-roots/.cache/downloads" ] &&
   find "$TD/life-roots/.cache/downloads" -maxdepth 1 \
       \( -name '.dl.*' -o -name '.side.*' \) -print -quit | grep -q .; then
    lifecycle_fail "wrong --sha256 leaked cache temporary files"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_sha256_mismatch\n'

nonhex_hash=$(printf '%064d' 0 | tr '0' 'z')
for malformed_hash in abcd "$nonhex_hash"; do
    if run_lifecycle install malformed "file://$TD/does-not-exist.tar.gz" \
        --sha256 "$malformed_hash" \
        >"$TD/sha-malformed.out" 2>"$TD/sha-malformed.err"; then
        lifecycle_fail "install accepted malformed --sha256: $malformed_hash"
    fi
    if ! grep -q 'invalid --sha256' "$TD/sha-malformed.err"; then
        cat "$TD/sha-malformed.err" >&2
        lifecycle_fail "missing malformed --sha256 diagnostic"
    fi
    if [ -e "$TD/life-roots/malformed" ]; then
        lifecycle_fail "malformed --sha256 created rootfs contents"
    fi
    if find "$TD/life-roots" -maxdepth 1 \
        \( -name '.install.*' -o -name '.download.*' -o -name '.lock.malformed' \) \
        -print -quit | grep -q .; then
        lifecycle_fail "malformed --sha256 leaked temporary files"
    fi
done
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_sha256_malformed\n'

sha256_text() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        printf '%s' "$1" | shasum -a 256 | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
    else
        echo "fp_rootfs: no SHA-256 tool" >&2
        exit 2
    fi
}

curl_shim="$TD/curl-shim"
mkdir -p "$curl_shim" || exit 2
cat > "$curl_shim/curl" <<'SHIM'
#!/bin/sh
printf '%s\n' "$*" >> "$SHIM_CURL_LOG"
out=''
url=''
prev=''
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then out=$arg; fi
    prev=$arg
    url=$arg
done
if [ -n "${SHIM_CURL_OK_URL:-}" ] && [ "$url" = "$SHIM_CURL_OK_URL" ] &&
   [ -n "${SHIM_CURL_OK_SRC:-}" ]; then
    cp -- "$SHIM_CURL_OK_SRC" "$out" || exit 1
    exit 0
fi
exit 1
SHIM
chmod +x "$curl_shim/curl" || exit 2
cache_curl_log="$TD/cache-curl.log"
: > "$cache_curl_log"
run_lifecycle_nocurl() {
    env PATH="$curl_shim:$PATH" SHIM_CURL_LOG="$cache_curl_log" \
        FP="$FP" FP_ROOTFS_DIR="$TD/life-roots" FP_TMP_DIR="$TD/life-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
}

cp "$TD/life.tar.gz" "$TD/cache-src.tar.gz" || exit 2
cache_url="file://$TD/cache-src.tar.gz"
cache_key=$(sha256_text "$cache_url")
cache_dir="$TD/life-roots/.cache/downloads"
cache_entry="$cache_dir/$cache_key.tarball"
cache_meta="$cache_dir/$cache_key.sha256"
if ! run_lifecycle install cache1 "$cache_url" >"$TD/cache1.out" 2>"$TD/cache1.err"; then
    cat "$TD/cache1.err" >&2
    lifecycle_fail "initial cached install failed"
fi
[ -f "$cache_entry" ] || lifecycle_fail "install did not publish cache entry"
[ -f "$cache_meta" ] || lifecycle_fail "install did not publish cache metadata"
[ "$(head -n1 "$cache_meta")" = "$(sha256_of "$TD/cache-src.tar.gz")" ] ||
    lifecycle_fail "cache metadata does not match archive hash"
rm -f "$TD/cache-src.tar.gz" || exit 2
: > "$cache_curl_log"
if ! run_lifecycle_nocurl install cache2 "$cache_url" \
    >"$TD/cache2.out" 2>"$TD/cache2.err"; then
    cat "$TD/cache2.err" >&2
    lifecycle_fail "cache hit install failed without source"
fi
[ -f "$TD/life-roots/cache2/etc/os-release" ] ||
    lifecycle_fail "cache hit install is missing os-release"
if [ -s "$cache_curl_log" ]; then
    cat "$cache_curl_log" >&2
    lifecycle_fail "cache hit invoked curl"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_cache_hit\n'

: > "$cache_curl_log"
if ! run_lifecycle_nocurl install cache3 "$cache_url" --offline \
    >"$TD/cache-offline-warm.out" 2>"$TD/cache-offline-warm.err"; then
    cat "$TD/cache-offline-warm.err" >&2
    lifecycle_fail "offline install with warm cache failed"
fi
[ -f "$TD/life-roots/cache3/etc/os-release" ] ||
    lifecycle_fail "offline warm install is missing os-release"
if [ -s "$cache_curl_log" ]; then
    cat "$cache_curl_log" >&2
    lifecycle_fail "offline warm install invoked curl"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_cache_offline_warm\n'

: > "$cache_curl_log"
if env PATH="$curl_shim:$PATH" SHIM_CURL_LOG="$cache_curl_log" \
    FP="$FP" FP_ROOTFS_DIR="$TD/life-roots" FP_TMP_DIR="$TD/life-tmp" \
    FP_ROOTFS_CACHE_DIR="$TD/empty-cache" \
    HOME="$TD/home" TMPDIR="$TD/tmp" \
    bash "$SCRIPT" install cache-offline-cold "file://$TD/never-downloaded.tar.gz" --offline \
    >"$TD/cache-offline-cold.out" 2>"$TD/cache-offline-cold.err"; then
    lifecycle_fail "offline install with empty cache succeeded"
fi
if ! grep -qi 'offline\|not cached' "$TD/cache-offline-cold.err"; then
    cat "$TD/cache-offline-cold.err" >&2
    lifecycle_fail "missing offline cache-miss diagnostic"
fi
if [ -e "$TD/life-roots/cache-offline-cold" ] || [ -L "$TD/life-roots/cache-offline-cold" ]; then
    lifecycle_fail "offline cache miss created rootfs"
fi
if [ -s "$cache_curl_log" ]; then
    cat "$cache_curl_log" >&2
    lifecycle_fail "offline cache miss invoked curl"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_cache_offline_cold\n'

printf 'X' | dd of="$cache_entry" bs=1 seek=0 conv=notrunc 2>/dev/null || exit 2
: > "$cache_curl_log"
if run_lifecycle_nocurl install cache-corrupt "$cache_url" \
    >"$TD/cache-corrupt.out" 2>"$TD/cache-corrupt.err"; then
    lifecycle_fail "install accepted corrupted cache entry"
fi
if ! grep -qi 'mismatch' "$TD/cache-corrupt.err"; then
    cat "$TD/cache-corrupt.err" >&2
    lifecycle_fail "missing corrupt-cache mismatch diagnostic"
fi
if [ -e "$TD/life-roots/cache-corrupt" ] || [ -L "$TD/life-roots/cache-corrupt" ]; then
    lifecycle_fail "corrupted cache entry was extracted"
fi
if [ -s "$cache_curl_log" ]; then
    cat "$cache_curl_log" >&2
    lifecycle_fail "corrupted cache entry silently triggered download"
fi
if find "$cache_dir" -maxdepth 1 \( -name '.dl.*' -o -name '.side.*' \) -print -quit | grep -q .; then
    lifecycle_fail "cache operations leaked temporary files"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_cache_corrupt\n'

wrong_key=1111111111111111111111111111111111111111111111111111111111111111
cp "$TD/life.tar.gz" "$cache_dir/$wrong_key.tarball" || exit 2
printf '%s\n' "$life_hash" > "$cache_dir/$wrong_key.sha256" || exit 2
: > "$cache_curl_log"
if run_lifecycle_nocurl install cache-badsha "file://$TD/never-downloaded.tar.gz" \
    --sha256 "$wrong_key" >"$TD/cache-badsha.out" 2>"$TD/cache-badsha.err"; then
    lifecycle_fail "install accepted cache entry with mismatched --sha256"
fi
if ! grep -qi 'mismatch' "$TD/cache-badsha.err"; then
    cat "$TD/cache-badsha.err" >&2
    lifecycle_fail "missing cache --sha256 mismatch diagnostic"
fi
if [ -e "$TD/life-roots/cache-badsha" ] || [ -L "$TD/life-roots/cache-badsha" ]; then
    lifecycle_fail "cache entry with mismatched --sha256 was extracted"
fi
if [ -s "$cache_curl_log" ]; then
    cat "$cache_curl_log" >&2
    lifecycle_fail "mismatched cache --sha256 triggered download"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_cache_sha256_mismatch\n'

: > "$cache_curl_log"
if run_lifecycle_nocurl install cache-dlfail "file://$TD/missing-download.tar.gz" \
    >"$TD/cache-dlfail.out" 2>"$TD/cache-dlfail.err"; then
    lifecycle_fail "failing download unexpectedly succeeded"
fi
if ! grep -q 'download failed' "$TD/cache-dlfail.err"; then
    cat "$TD/cache-dlfail.err" >&2
    lifecycle_fail "missing failing-download diagnostic"
fi
if [ -e "$TD/life-roots/cache-dlfail" ] || [ -L "$TD/life-roots/cache-dlfail" ]; then
    lifecycle_fail "failed download created rootfs"
fi
if find "$cache_dir" -maxdepth 1 \( -name '.dl.*' -o -name '.side.*' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "failed download leaked cache temporary files"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_cache_download_fail\n'

fb_primary="https://example.invalid/cache-fallback.tar.gz"
fb_fallback="https://github.com/termux/proot-distro/releases/download/v4.29.0/cache-fallback-aarch64-pd-v4.29.0.tar.xz"
fb_primary_key=$(sha256_text "$fb_primary")
fb_fallback_key=$(sha256_text "$fb_fallback")
: > "$cache_curl_log"
if ! env PATH="$curl_shim:$PATH" SHIM_CURL_LOG="$cache_curl_log" \
    SHIM_CURL_OK_URL="$fb_fallback" SHIM_CURL_OK_SRC="$TD/life.tar.gz" \
    FP="$FP" FP_ROOTFS_DIR="$TD/life-roots" FP_TMP_DIR="$TD/life-tmp" \
    HOME="$TD/home" TMPDIR="$TD/tmp" \
    bash "$SCRIPT" install cache-fallback "$fb_primary" \
    >"$TD/cache-fb.out" 2>"$TD/cache-fb.err"; then
    cat "$TD/cache-fb.err" >&2
    lifecycle_fail "fallback download install failed"
fi
[ -f "$TD/life-roots/cache-fallback/etc/os-release" ] ||
    lifecycle_fail "fallback download install is missing os-release"
if [ -e "$cache_dir/$fb_primary_key.tarball" ] ||
   [ -e "$cache_dir/$fb_primary_key.sha256" ]; then
    lifecycle_fail "fallback download published under primary URL key"
fi
[ -f "$cache_dir/$fb_fallback_key.tarball" ] ||
    lifecycle_fail "fallback download did not publish under fallback URL key"
[ -f "$cache_dir/$fb_fallback_key.sha256" ] ||
    lifecycle_fail "fallback download did not publish fallback sidecar"
[ "$(head -n1 "$cache_dir/$fb_fallback_key.sha256")" = "$life_hash" ] ||
    lifecycle_fail "fallback sidecar hash does not match archive"
: > "$cache_curl_log"
if ! run_lifecycle_nocurl install cache-fallback "$fb_primary" --force \
    >"$TD/cache-fb2.out" 2>"$TD/cache-fb2.err"; then
    cat "$TD/cache-fb2.err" >&2
    lifecycle_fail "fallback cache hit install failed"
fi
[ -f "$TD/life-roots/cache-fallback/etc/os-release" ] ||
    lifecycle_fail "fallback cache hit install is missing os-release"
if [ -s "$cache_curl_log" ]; then
    cat "$cache_curl_log" >&2
    lifecycle_fail "fallback cache hit invoked curl"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_cache_fallback_key\n'

alpine_pin=ead8a4b37867bd19e7417dd078748e2312c0aea364403d96758d63ea8ff261ea
debian_pin=3834a11cbc6496935760bdc20cca7e2c25724d0cd8f5e4926da8fd5ca1857918
alpine_pin_url="https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.3-aarch64.tar.gz"
debian_pin_url="https://github.com/termux/proot-distro/releases/download/v4.29.0/debian-trixie-aarch64-pd-v4.29.0.tar.xz"
run_pinned_shim() {
    local roots=$1 src=$2 ok_url=$3
    shift 3
    env PATH="$curl_shim:$PATH" SHIM_CURL_LOG="$cache_curl_log" \
        SHIM_CURL_OK_URL="$ok_url" SHIM_CURL_OK_SRC="$src" \
        FP="$FP" FP_ROOTFS_DIR="$roots" FP_TMP_DIR="$TD/life-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
}

pin_roots="$TD/pin-roots"
: > "$cache_curl_log"
if run_pinned_shim "$pin_roots" "$TD/life.tar.gz" "$alpine_pin_url" \
    install alpine >"$TD/pin.alpine.out" 2>"$TD/pin.alpine.err"; then
    lifecycle_fail "install accepted tampered archive for builtin-pinned alpine URL"
fi
if ! grep -q 'SHA-256 mismatch' "$TD/pin.alpine.err" ||
   ! grep -q "$alpine_pin" "$TD/pin.alpine.err"; then
    cat "$TD/pin.alpine.err" >&2
    lifecycle_fail "missing builtin pin mismatch diagnostic for alpine"
fi
[ ! -e "$pin_roots/alpine" ] && [ ! -L "$pin_roots/alpine" ] ||
    lifecycle_fail "builtin pin mismatch created rootfs"
if find "$pin_roots" -maxdepth 1 \( -name '.install.*' -o -name '.download.*' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "builtin pin mismatch leaked temporary files"
fi
if [ -d "$pin_roots/.cache/downloads" ] &&
   find "$pin_roots/.cache/downloads" -maxdepth 1 \
       \( -name '.dl.*' -o -name '.side.*' \) -print -quit | grep -q .; then
    lifecycle_fail "builtin pin mismatch leaked cache temporary files"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_builtin_pin_alpine\n'

pin_roots2="$TD/pin-roots2"
: > "$cache_curl_log"
if run_pinned_shim "$pin_roots2" "$TD/life.tar.gz" "$debian_pin_url" \
    install debian >"$TD/pin.debian.out" 2>"$TD/pin.debian.err"; then
    lifecycle_fail "install accepted tampered archive for builtin-pinned debian URL"
fi
if ! grep -q 'SHA-256 mismatch' "$TD/pin.debian.err" ||
   ! grep -q "$debian_pin" "$TD/pin.debian.err"; then
    cat "$TD/pin.debian.err" >&2
    lifecycle_fail "missing builtin pin mismatch diagnostic for debian"
fi
[ ! -e "$pin_roots2/debian" ] && [ ! -L "$pin_roots2/debian" ] ||
    lifecycle_fail "builtin pin mismatch created debian rootfs"
if find "$pin_roots2" -maxdepth 1 \( -name '.install.*' -o -name '.download.*' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "debian builtin pin mismatch leaked temporary files"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_builtin_pin_debian\n'

hatch_roots="$TD/hatch-roots"
: > "$cache_curl_log"
if ! env PATH="$curl_shim:$PATH" SHIM_CURL_LOG="$cache_curl_log" \
    SHIM_CURL_OK_URL="$alpine_pin_url" SHIM_CURL_OK_SRC="$TD/life.tar.gz" \
    FP_ROOTFS_NO_BUILTIN_SHA256=1 \
    FP="$FP" FP_ROOTFS_DIR="$hatch_roots" FP_TMP_DIR="$TD/life-tmp" \
    HOME="$TD/home" TMPDIR="$TD/tmp" \
    bash "$SCRIPT" install alpine >"$TD/hatch.out" 2>"$TD/hatch.err"; then
    cat "$TD/hatch.err" >&2
    lifecycle_fail "FP_ROOTFS_NO_BUILTIN_SHA256=1 did not bypass builtin pin"
fi
[ -f "$hatch_roots/alpine/etc/os-release" ] ||
    lifecycle_fail "escape-hatch install is missing os-release"
hatch_key=$(sha256_text "$alpine_pin_url")
[ -f "$hatch_roots/.cache/downloads/$hatch_key.tarball" ] ||
    lifecycle_fail "escape-hatch install did not use URL-keyed cache"
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_builtin_pin_escape_hatch\n'

explicit_roots="$TD/explicit-roots"
: > "$cache_curl_log"
if ! run_pinned_shim "$explicit_roots" "$TD/life.tar.gz" "$alpine_pin_url" \
    install alpine --sha256 "$life_hash" >"$TD/pin.explicit.out" 2>"$TD/pin.explicit.err"; then
    cat "$TD/pin.explicit.err" >&2
    lifecycle_fail "explicit --sha256 did not override builtin pin"
fi
[ -f "$explicit_roots/alpine/etc/os-release" ] ||
    lifecycle_fail "explicit-pin install is missing os-release"
[ -f "$explicit_roots/.cache/downloads/$life_hash.tarball" ] ||
    lifecycle_fail "explicit --sha256 did not key the cache by its hash"
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_builtin_pin_explicit_precedence\n'

arch_pin=08d74365213e647c558e561b0a2a7afb6fa3dfe345a1994c62ccac5af1a1cdc6
arch_fb_url="https://github.com/termux/proot-distro/releases/download/v4.29.0/archlinux-aarch64-pd-v4.29.0.tar.xz"
tamper_roots="$TD/tamper-fb-roots"
tamper_dir="$tamper_roots/.cache/downloads"
mkdir -p "$tamper_dir" || exit 2
tamper_key=$(sha256_text "$arch_fb_url")
cp "$TD/life.tar.gz" "$tamper_dir/$tamper_key.tarball" || exit 2
printf '%s\n' "$life_hash" > "$tamper_dir/$tamper_key.sha256" || exit 2
if env PATH="$curl_shim:$PATH" SHIM_CURL_LOG="$cache_curl_log" \
    FP_PD_VER=v4.30.1 FP="$FP" FP_ROOTFS_DIR="$tamper_roots" \
    FP_TMP_DIR="$TD/life-tmp" HOME="$TD/home" TMPDIR="$TD/tmp" \
    bash "$SCRIPT" install archlinux --offline \
    >"$TD/tamper-fb.out" 2>"$TD/tamper-fb.err"; then
    lifecycle_fail "install accepted tampered URL-keyed cache for pinned v4.29.0 fallback"
fi
if ! grep -qi 'mismatch' "$TD/tamper-fb.err"; then
    cat "$TD/tamper-fb.err" >&2
    lifecycle_fail "missing mismatch diagnostic for tampered pinned fallback cache"
fi
[ ! -e "$tamper_roots/archlinux" ] && [ ! -L "$tamper_roots/archlinux" ] ||
    lifecycle_fail "tampered pinned fallback cache entry was extracted"
if find "$tamper_roots" -maxdepth 1 \( -name '.install.*' -o -name '.download.*' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "tampered pinned fallback cache leaked temporary files"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_builtin_pin_tampered_fallback_cache\n'

ubuntu_pin=5ab35b90cd9a9f180656261ba400a135c4c01c2da4b74522118342f985c2d328
ubuntu_fb_url="https://github.com/termux/proot-distro/releases/download/v4.29.0/ubuntu-questing-aarch64-pd-v4.29.0.tar.xz"
ubuntu_roots="$TD/ubuntu-fb-roots"
: > "$cache_curl_log"
if ! run_pinned_shim "$ubuntu_roots" "$TD/life.tar.gz" "$ubuntu_fb_url" \
    install ubuntu >"$TD/ubuntu-fb1.out" 2>"$TD/ubuntu-fb1.err"; then
    cat "$TD/ubuntu-fb1.err" >&2
    lifecycle_fail "ubuntu fallback install failed"
fi
[ -f "$ubuntu_roots/ubuntu/etc/os-release" ] ||
    lifecycle_fail "ubuntu fallback install is missing os-release"
ubuntu_fb_key=$(sha256_text "$ubuntu_fb_url")
[ -f "$ubuntu_roots/.cache/downloads/$ubuntu_fb_key.tarball" ] ||
    lifecycle_fail "ubuntu fallback download was not published under its URL key"
[ ! -e "$ubuntu_roots/.cache/downloads/$ubuntu_pin.tarball" ] ||
    lifecycle_fail "ubuntu fallback download was published under the primary pin key"
: > "$cache_curl_log"
if ! run_pinned_shim "$ubuntu_roots" "$TD/life.tar.gz" "$ubuntu_fb_url" \
    install ubuntu --force --offline \
    >"$TD/ubuntu-fb2.out" 2>"$TD/ubuntu-fb2.err"; then
    cat "$TD/ubuntu-fb2.err" >&2
    lifecycle_fail "offline repeat install did not reuse fallback URL cache entry"
fi
[ -f "$ubuntu_roots/ubuntu/etc/os-release" ] ||
    lifecycle_fail "ubuntu offline repeat install is missing os-release"
if [ -s "$cache_curl_log" ]; then
    cat "$cache_curl_log" >&2
    lifecycle_fail "ubuntu offline repeat install invoked curl"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_builtin_pin_fallback_cache_reuse\n'

printf 'dev-only\n' > "$TD/life-roots/life/dev/marker"
mkdir -p "$TD/life-roots/life/proc" "$TD/life-roots/life/sys"
printf 'proc-only\n' > "$TD/life-roots/life/proc/marker"
printf 'sys-only\n' > "$TD/life-roots/life/sys/marker"
if ! run_lifecycle backup life "$TD/life-backup.tar.gz" >"$TD/backup.out" 2>"$TD/backup.err"; then
    cat "$TD/backup.err" >&2
    lifecycle_fail "backup failed"
fi
if tar -tzf "$TD/life-backup.tar.gz" | grep -Eq '^\./(dev|proc|sys)(/|$)'; then
    lifecycle_fail "backup included excluded virtual directories"
fi
if ! tar -tzf "$TD/life-backup.tar.gz" | grep -qx './etc/os-release'; then
    lifecycle_fail "backup missed rootfs payload"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_backup\n'

# Lock release must quarantine atomically (mv -T then rm the trash), never rm
# the predictable .lock path directly: observe via PATH mv/rm shims.
quarantine_shim="$TD/quarantine-shim"
mkdir -p "$quarantine_shim" || exit 2
real_mv=$(type -P mv)
real_rm=$(type -P rm)
cat > "$quarantine_shim/mv" <<'SHIM'
#!/bin/sh
{ printf 'mv'; printf ' %s' "$@"; printf '\n'; } >> "$SHIM_LOG"
exec "$SHIM_REAL_MV" "$@"
SHIM
cat > "$quarantine_shim/rm" <<'SHIM'
#!/bin/sh
{ printf 'rm'; printf ' %s' "$@"; printf '\n'; } >> "$SHIM_LOG"
exec "$SHIM_REAL_RM" "$@"
SHIM
chmod +x "$quarantine_shim/mv" "$quarantine_shim/rm" || exit 2
quarantine_log="$TD/quarantine.log"
quarantine_lock="$TD/life-roots/.lock.life"
quarantine_bash=$(type -P bash)
[ -n "$quarantine_bash" ] || quarantine_bash=bash
if ! env PATH="$quarantine_shim:$PATH" SHIM_LOG="$quarantine_log" \
    SHIM_REAL_MV="$real_mv" SHIM_REAL_RM="$real_rm" \
    FP="$FP" FP_ROOTFS_DIR="$TD/life-roots" FP_TMP_DIR="$TD/fp-tmp" \
    HOME="$TD/home" TMPDIR="$TD/tmp" \
    "$quarantine_bash" "$SCRIPT" backup life "$TD/quarantine-backup.tar.gz" \
    >"$TD/quarantine.out" 2>"$TD/quarantine.err"; then
    cat "$TD/quarantine.err" >&2
    lifecycle_fail "quarantine backup failed"
fi
quarantine_no_target=0
case "$("$real_mv" --help 2>/dev/null || :)" in
    *--no-target-directory*) quarantine_no_target=1 ;;
esac
if [ "$quarantine_no_target" = 1 ]; then
    mv_line=$(grep -n -F -- "mv -T -- $quarantine_lock " "$quarantine_log" |
        head -1 | cut -d: -f1)
    rm_line=$(grep -n -F -- "rm -rf -- $quarantine_lock.release." "$quarantine_log" |
        head -1 | cut -d: -f1)
    [ -n "$mv_line" ] ||
        lifecycle_fail "lock release did not quarantine lock with mv -T"
    [ -n "$rm_line" ] ||
        lifecycle_fail "lock release did not remove quarantined trash"
    [ "$mv_line" -lt "$rm_line" ] ||
        lifecycle_fail "lock release removed the lock before quarantining"
    if grep -Fqx -- "rm -rf -- $quarantine_lock" "$quarantine_log"; then
        lifecycle_fail "lock release removed the predictable lock path directly"
    fi
fi
[ ! -e "$quarantine_lock" ] ||
    lifecycle_fail "lock release left the mutation lock behind"
FP_PASS=$((FP_PASS + 1))
printf 'PASS lock_release_quarantine\n'

printf 'changed\n' > "$TD/life-roots/life/etc/changed"
if ! run_lifecycle restore life "$TD/life-backup.tar.gz" >"$TD/restore.out" 2>"$TD/restore.err"; then
    cat "$TD/restore.err" >&2
    lifecycle_fail "restore failed"
fi
[ ! -e "$TD/life-roots/life/etc/changed" ] || lifecycle_fail "restore left changed file"
[ "$(readlink "$TD/life-roots/life/etc-link")" = etc ] || lifecycle_fail "restore lost relative symlink"
[ "$(readlink "$TD/life-roots/life/abs-link")" = /etc ] || lifecycle_fail "restore lost absolute symlink"
if find "$TD/life-roots" -maxdepth 1 -name '.restore.*' -print -quit | grep -q .; then
    lifecycle_fail "restore left staging directory"
fi
first_old=$(find "$TD/life-roots" -maxdepth 1 -name 'life.old.*' -type d -print -quit)
[ -n "$first_old" ] || lifecycle_fail "restore did not keep previous rootfs"
printf 'changed2\n' > "$TD/life-roots/life/etc/changed2"
if ! run_lifecycle restore life "$TD/life-backup.tar.gz" >/dev/null 2>"$TD/restore2.err"; then
    cat "$TD/restore2.err" >&2
    lifecycle_fail "second restore failed"
fi
old_count=$(find "$TD/life-roots" -maxdepth 1 -name 'life.old.*' -type d | wc -l | tr -d ' ')
[ "$old_count" -ge 2 ] || lifecycle_fail "second restore collided with previous backup dir"
[ -f "$first_old/etc/os-release" ] || lifecycle_fail "previous rootfs was nested instead of kept aside"
if [ -e "$first_old/life" ]; then
    lifecycle_fail "collision nested rootfs inside previous backup dir"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_restore\n'

# Failed restore must remove its staging dir; don't rely on trap-referenced locals.
mkdir -p "$TD/bad-stage/etc"
printf 'not-a-rootfs\n' > "$TD/bad-stage/etc/other"
tar -czf "$TD/bad.tar.gz" -C "$TD/bad-stage" .
rm -rf "$TD/bad-stage"
if run_lifecycle restore life "$TD/bad.tar.gz" >"$TD/badrestore.out" 2>"$TD/badrestore.err"; then
    lifecycle_fail "restore accepted archive without a rootfs marker"
fi
if find "$TD/life-roots" -maxdepth 1 -name '.restore.*' -print -quit | grep -q .; then
    lifecycle_fail "failed restore leaked staging directory"
fi
if run_lifecycle install bad "file://$TD/bad.tar.gz" >"$TD/badinstall.out" 2>"$TD/badinstall.err"; then
    lifecycle_fail "install accepted archive without a rootfs marker"
fi
if find "$TD/life-roots" -maxdepth 1 \( -name '.install.*' -o -name '.download.*' \) -print -quit | grep -q .; then
    lifecycle_fail "failed install leaked temporary files"
fi
mkdir -p "$TD/unsafe-stage/etc"
printf 'ID=unsafe\n' > "$TD/unsafe-stage/etc/os-release"
tar -czf "$TD/unsafe.tar.gz" --transform='s|^\./|../|' -C "$TD/unsafe-stage" . || exit 2
if run_lifecycle install unsafe "file://$TD/unsafe.tar.gz" >"$TD/unsafe.out" 2>"$TD/unsafe.err"; then
    lifecycle_fail "install accepted archive with .. member path"
fi
if ! grep -q 'unsafe paths' "$TD/unsafe.err"; then
    cat "$TD/unsafe.err" >&2
    lifecycle_fail "install missing unsafe-path diagnostic"
fi
mkdir -p "$TD/sym-stage" "$TD/sym-outside"
ln -s "$TD/sym-outside" "$TD/sym-stage/payload" || exit 2
printf 'would-escape\n' > "$TD/sym-stage/payload/file"
(cd "$TD/sym-stage" && tar -czf "$TD/sym.tar.gz" payload payload/file) || exit 2
rm -f "$TD/sym-outside/file"
if run_lifecycle restore life "$TD/sym.tar.gz" >"$TD/sym.out" 2>"$TD/sym.err"; then
    lifecycle_fail "restore accepted archive with symlink traversal"
fi
if [ -e "$TD/sym-outside/file" ]; then
    lifecycle_fail "restore extracted through an archive-created symlink"
fi
if ! grep -q 'unsafe paths' "$TD/sym.err"; then
    cat "$TD/sym.err" >&2
    lifecycle_fail "missing symlink-traversal diagnostic"
fi
mkdir -p "$TD/name-stage"
ln -s ../outside "$TD/name-stage/a -> b" || exit 2
tar -czf "$TD/name.tar.gz" -C "$TD/name-stage" . || exit 2
if run_lifecycle restore life "$TD/name.tar.gz" >"$TD/name.out" 2>"$TD/name.err"; then
    lifecycle_fail "restore accepted symlink name with ambiguous delimiter"
fi
if ! grep -q 'unsafe paths' "$TD/name.err"; then
    cat "$TD/name.err" >&2
    lifecycle_fail "missing ambiguous-link diagnostic"
fi
mkdir -p "$TD/overlap-stage/dir"
ln -s ../outside "$TD/overlap-stage/link" || exit 2
printf 'payload\n' > "$TD/overlap-stage/dir/payload"
(cd "$TD/overlap-stage" && tar -czf "$TD/overlap.tar.gz" \
    --transform='s|^link$|x ->|' \
    --transform='s|^dir$|x ->|' \
    --transform='s|^dir/|x ->/|' link dir) || exit 2
if run_lifecycle restore life "$TD/overlap.tar.gz" >"$TD/overlap.out" 2>"$TD/overlap.err"; then
    lifecycle_fail "restore accepted overlapping-delimiter symlink traversal"
fi
if ! grep -q 'unsafe paths' "$TD/overlap.err"; then
    cat "$TD/overlap.err" >&2
    lifecycle_fail "missing overlapping-delimiter diagnostic"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_failure_cleanup\n'

if ! run_lifecycle remove life --yes >"$TD/remove.out" 2>"$TD/remove.err"; then
    cat "$TD/remove.err" >&2
    lifecycle_fail "remove failed"
fi
[ ! -e "$TD/life-roots/life" ] || lifecycle_fail "remove left rootfs in place"
if ! find "$TD/life-roots" -maxdepth 1 -name '.removed.life.*' -type d -print -quit | grep -q .; then
    lifecycle_fail "remove did not move rootfs aside"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_remove\n'

# Same-name mutations serialize; concurrent commits must not nest staging trees or leave locks.
race_roots="$TD/race-roots"
run_race() {
    env FP="$FP" FP_ROOTFS_DIR="$race_roots" FP_TMP_DIR="$TD/fp-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
}
race_pids=()
for i in 1 2 3; do
    run_race install race "file://$TD/life.tar.gz" --force \
        >"$TD/race-install-$i.out" 2>"$TD/race-install-$i.err" &
    race_pids+=("$!")
done
race_rc=0
for p in "${race_pids[@]}"; do wait "$p" || race_rc=1; done
if [ "$race_rc" -ne 0 ]; then
    for i in 1 2 3; do cat "$TD/race-install-$i.err" >&2; done
    lifecycle_fail "concurrent forced installs failed"
fi
[ -f "$race_roots/race/etc/os-release" ] ||
    lifecycle_fail "concurrent install left no rootfs"
if find "$race_roots" -maxdepth 2 \
    \( -name '.install.*' -o -name '.download.*' -o -name '.lock.race' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "concurrent install left staging, nesting, or lock artifacts"
fi

if ! run_race backup race "$TD/race-backup.tar.gz" >/dev/null 2>"$TD/race-backup.err"; then
    cat "$TD/race-backup.err" >&2
    lifecycle_fail "race backup failed"
fi
race_pids=()
for i in 1 2 3; do
    run_race restore race "$TD/race-backup.tar.gz" \
        >"$TD/race-restore-$i.out" 2>"$TD/race-restore-$i.err" &
    race_pids+=("$!")
done
race_rc=0
for p in "${race_pids[@]}"; do wait "$p" || race_rc=1; done
if [ "$race_rc" -ne 0 ]; then
    for i in 1 2 3; do cat "$TD/race-restore-$i.err" >&2; done
    lifecycle_fail "concurrent restores failed"
fi
[ -f "$race_roots/race/etc/os-release" ] ||
    lifecycle_fail "concurrent restore left no rootfs"
if find "$race_roots" -maxdepth 2 \
    \( -name '.restore.*' -o -name '.lock.race' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "concurrent restore left staging, nesting, or lock artifacts"
fi

printf 'keep\n' > "$race_roots/race/keep-marker"
if run_race install race "file://$TD/life.tar.gz" \
    >"$TD/race-noforce.out" 2>"$TD/race-noforce.err"; then
    lifecycle_fail "install without --force replaced an existing rootfs"
fi
[ -f "$race_roots/race/keep-marker" ] ||
    lifecycle_fail "failed non-forced install modified the existing rootfs"
if find "$race_roots" -maxdepth 2 \
    \( -name '.install.*' -o -name '.download.*' -o -name '.lock.race' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "rejected non-forced install left staging or lock artifacts"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_concurrency\n'

# Restrictive umask must not mask archive permissions; preserve read-only files and fail cleanly.
run_perm() {
    local mask=$1
    shift
    (
        umask "$mask"
        env FP="$FP" FP_ROOTFS_DIR="$TD/perm-roots" FP_TMP_DIR="$TD/fp-tmp" \
            HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
    )
}
tree_modes() {
    (cd "$1" && find . -mindepth 1 -printf '%m %p\n' | LC_ALL=C sort)
}
check_mode() {
    local path=$1 want=$2 got
    got=$(stat -c '%a' -- "$path" 2>/dev/null) ||
        lifecycle_fail "missing permission fixture: $path"
    [ "$got" = "$want" ] ||
        lifecycle_fail "mode $got != $want for $path"
}

perm_stage="$TD/perm-stage"
mkdir -p "$perm_stage/etc" "$perm_stage/ro-dir" "$perm_stage/writable-dir" || exit 2
printf 'ID=perm\n' > "$perm_stage/etc/os-release"
printf 'read-only\n' > "$perm_stage/ro-file"
printf 'inside\n' > "$perm_stage/ro-dir/inside"
printf 'private\n' > "$perm_stage/private"
printf 'run\n' > "$perm_stage/writable-dir/run"
chmod 0755 "$perm_stage" "$perm_stage/etc" "$perm_stage/writable-dir" \
    "$perm_stage/writable-dir/run" || exit 2
chmod 0644 "$perm_stage/etc/os-release" || exit 2
chmod 0400 "$perm_stage/ro-file" || exit 2
chmod 0444 "$perm_stage/ro-dir/inside" || exit 2
chmod 0600 "$perm_stage/private" || exit 2
chmod 0555 "$perm_stage/ro-dir" || exit 2
tar -czf "$TD/perm.tar.gz" -C "$perm_stage" . || exit 2
chmod -R u+rwX "$perm_stage"
rm -rf "$perm_stage"

if ! run_perm 077 install perm "file://$TD/perm.tar.gz" \
    >"$TD/perm-install.out" 2>"$TD/perm-install.err"; then
    cat "$TD/perm-install.err" >&2
    lifecycle_fail "restrictive-umask install failed"
fi
check_mode "$TD/perm-roots/perm/etc" 755
check_mode "$TD/perm-roots/perm/etc/os-release" 644
check_mode "$TD/perm-roots/perm/ro-file" 400
check_mode "$TD/perm-roots/perm/private" 600
check_mode "$TD/perm-roots/perm/ro-dir" 555
check_mode "$TD/perm-roots/perm/ro-dir/inside" 444
check_mode "$TD/perm-roots/perm/writable-dir" 755
check_mode "$TD/perm-roots/perm/writable-dir/run" 755
install_modes=$(tree_modes "$TD/perm-roots/perm") ||
    lifecycle_fail "cannot snapshot installed modes"

if ! run_perm 077 backup perm "$TD/perm-backup.tar.gz" \
    >"$TD/perm-backup.out" 2>"$TD/perm-backup.err"; then
    cat "$TD/perm-backup.err" >&2
    lifecycle_fail "restrictive-umask backup failed"
fi
printf 'changed\n' > "$TD/perm-roots/perm/changed"
if ! run_perm 077 restore perm "$TD/perm-backup.tar.gz" \
    >"$TD/perm-restore.out" 2>"$TD/perm-restore.err"; then
    cat "$TD/perm-restore.err" >&2
    lifecycle_fail "restrictive-umask restore failed"
fi
[ ! -e "$TD/perm-roots/perm/changed" ] ||
    lifecycle_fail "restore left changed file in permission fixture"
restore_modes=$(tree_modes "$TD/perm-roots/perm") ||
    lifecycle_fail "cannot snapshot restored modes"
if [ "$install_modes" != "$restore_modes" ]; then
    printf 'install modes:\n%s\nrestore modes:\n%s\n' \
        "$install_modes" "$restore_modes" >&2
    lifecycle_fail "restore under umask 077 changed permissions"
fi

printf 'changed2\n' > "$TD/perm-roots/perm/changed2"
if ! run_perm 022 restore perm "$TD/perm-backup.tar.gz" \
    >"$TD/perm-restore22.out" 2>"$TD/perm-restore22.err"; then
    cat "$TD/perm-restore22.err" >&2
    lifecycle_fail "restore under umask 022 failed"
fi
restore_modes=$(tree_modes "$TD/perm-roots/perm") ||
    lifecycle_fail "cannot snapshot restored modes under umask 022"
if [ "$install_modes" != "$restore_modes" ]; then
    printf 'install modes:\n%s\nrestore 022 modes:\n%s\n' \
        "$install_modes" "$restore_modes" >&2
    lifecycle_fail "restore under umask 022 changed permissions"
fi

badperm_stage="$TD/badperm-stage"
mkdir -p "$badperm_stage/ro-dir" || exit 2
printf 'x\n' > "$badperm_stage/ro-dir/inside"
chmod 0444 "$badperm_stage/ro-dir/inside" || exit 2
chmod 0555 "$badperm_stage/ro-dir" "$badperm_stage" || exit 2
tar -czf "$TD/badperm.tar.gz" -C "$badperm_stage" . || exit 2
chmod -R u+rwX "$badperm_stage"
rm -rf "$badperm_stage"
if run_perm 077 install badperm "file://$TD/badperm.tar.gz" \
    >"$TD/badperm-install.out" 2>"$TD/badperm-install.err"; then
    lifecycle_fail "restrictive-umask install accepted archive without a rootfs"
fi
if find "$TD/perm-roots" -maxdepth 1 \
    \( -name '.install.*' -o -name '.download.*' -o -name '.lock.badperm' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "failed restrictive-umask install leaked staging or lock"
fi
if run_perm 077 restore perm "$TD/badperm.tar.gz" \
    >"$TD/badperm-restore.out" 2>"$TD/badperm-restore.err"; then
    lifecycle_fail "restrictive-umask restore accepted archive without a rootfs"
fi
if find "$TD/perm-roots" -maxdepth 1 \
    \( -name '.restore.*' -o -name '.lock.perm' \) \
    -print -quit | grep -q .; then
    lifecycle_fail "failed restrictive-umask restore leaked staging or lock"
fi
[ -f "$TD/perm-roots/perm/etc/os-release" ] ||
    lifecycle_fail "failed restrictive-umask restore removed existing rootfs"
FP_PASS=$((FP_PASS + 1))
printf 'PASS lifecycle_umask_modes\n'

fmt_stage="$TD/fmt-stage"
mkdir -p "$fmt_stage/etc" "$fmt_stage/tmp" || exit 2
printf 'ID=fmt\n' > "$fmt_stage/etc/os-release"
tar -cf "$TD/fmt.tar" -C "$fmt_stage" . || exit 2
rm -rf "$fmt_stage"
if ! run_perm 077 install fmt-raw "file://$TD/fmt.tar" \
    >"$TD/fmt-install-raw.out" 2>"$TD/fmt-install-raw.err"; then
    cat "$TD/fmt-install-raw.err" >&2
    lifecycle_fail "install failed for raw .tar"
fi
[ -f "$TD/perm-roots/fmt-raw/etc/os-release" ] ||
    lifecycle_fail "install for raw .tar produced no rootfs"
FP_PASS=$((FP_PASS + 1))
printf 'PASS archive_format_tar\n'
for fmt in bz2 zst; do
    case $fmt in
        bz2) comp=bzip2; comp_args=(-c) ;;
        zst) comp=zstd; comp_args=(-q -c) ;;
    esac
    command -v "$comp" >/dev/null 2>&1 || continue
    "$comp" "${comp_args[@]}" "$TD/fmt.tar" > "$TD/fmt.tar.$fmt" 2>/dev/null || continue
    name="fmt-$fmt"
    if ! run_perm 077 install "$name" "file://$TD/fmt.tar.$fmt" \
        >"$TD/fmt-install-$fmt.out" 2>"$TD/fmt-install-$fmt.err"; then
        cat "$TD/fmt-install-$fmt.err" >&2
        lifecycle_fail "install failed for .tar.$fmt"
    fi
    [ -f "$TD/perm-roots/$name/etc/os-release" ] ||
        lifecycle_fail "install for .tar.$fmt produced no rootfs"
    if ! run_perm 077 backup "$name" "$TD/fmt-backup-$fmt.tar.$fmt" \
        >"$TD/fmt-backup-$fmt.out" 2>"$TD/fmt-backup-$fmt.err"; then
        cat "$TD/fmt-backup-$fmt.err" >&2
        lifecycle_fail "backup failed for .tar.$fmt"
    fi
    "$comp" -dc "$TD/fmt-backup-$fmt.tar.$fmt" >/dev/null 2>&1 ||
        lifecycle_fail "backup for .tar.$fmt is not valid $fmt data"
    printf 'changed\n' > "$TD/perm-roots/$name/changed"
    if ! run_perm 077 restore "$name" "$TD/fmt-backup-$fmt.tar.$fmt" \
        >"$TD/fmt-restore-$fmt.out" 2>"$TD/fmt-restore-$fmt.err"; then
        cat "$TD/fmt-restore-$fmt.err" >&2
        lifecycle_fail "restore failed for .tar.$fmt"
    fi
    [ ! -e "$TD/perm-roots/$name/changed" ] ||
        lifecycle_fail "restore for .tar.$fmt left changed file"
    FP_PASS=$((FP_PASS + 1))
    printf 'PASS archive_format_%s\n' "$fmt"
done

mkdir -p "$TD/rename-roots/alpha/etc" "$TD/rename-roots/occupied/etc" || exit 2
printf 'ID=alpha\n' > "$TD/rename-roots/alpha/etc/os-release"
printf 'ID=occupied\n' > "$TD/rename-roots/occupied/etc/os-release"
run_rename() {
    env FP="$FP" FP_ROOTFS_DIR="$TD/rename-roots" FP_TMP_DIR="$TD/fp-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
}
if run_rename rename alpha occupied >"$TD/rename-collision.out" 2>"$TD/rename-collision.err"; then
    lifecycle_fail "rename accepted an existing destination"
fi
[ -d "$TD/rename-roots/alpha" ] && [ -d "$TD/rename-roots/occupied" ] ||
    lifecycle_fail "failed rename changed the rootfs tree"
if ! run_rename rename alpha gamma >"$TD/rename-ok.out" 2>"$TD/rename-ok.err"; then
    cat "$TD/rename-ok.err" >&2
    lifecycle_fail "rename failed"
fi
[ -d "$TD/rename-roots/gamma" ] && [ ! -e "$TD/rename-roots/alpha" ] ||
    lifecycle_fail "rename did not move the rootfs"
if find "$TD/rename-roots" -maxdepth 1 -name '.lock.*' -print -quit | grep -q .; then
    lifecycle_fail "rename leaked a mutation lock"
fi
FP_PASS=$((FP_PASS + 1))
printf 'PASS rename\n'

mkdir -p "$TD/copy-roots/box/work" "$TD/copy-src/sub" || exit 2
printf 'hello\n' > "$TD/copy-src/a.txt"
printf 'nested\n' > "$TD/copy-src/sub/b.txt"
run_copy() {
    env FP="$FP" FP_ROOTFS_DIR="$TD/copy-roots" FP_TMP_DIR="$TD/fp-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" "$@"
}
if ! run_copy copy "$TD/copy-src/a.txt" box:/work/a.txt >"$TD/copy-ok.out" 2>"$TD/copy-ok.err"; then
    cat "$TD/copy-ok.err" >&2
    lifecycle_fail "copy into rootfs failed"
fi
[ "$(cat "$TD/copy-roots/box/work/a.txt")" = hello ] ||
    lifecycle_fail "copy into rootfs produced wrong data"
if ! run_copy sync "$TD/copy-src" box:/work/tree >"$TD/sync-ok.out" 2>"$TD/sync-ok.err"; then
    cat "$TD/sync-ok.err" >&2
    lifecycle_fail "sync into rootfs failed"
fi
[ "$(cat "$TD/copy-roots/box/work/tree/sub/b.txt" 2>/dev/null)" = nested ] ||
    lifecycle_fail "sync into rootfs produced wrong data (target tree)"
# Dotfiles/hidden dirs survive sync (dotglob required; nullglob alone drops them).
mkdir -p "$TD/copy-src/.hidden-dir" || exit 2
printf 'secret\n' > "$TD/copy-src/.hidden-file"
printf 'nested-hidden\n' > "$TD/copy-src/.hidden-dir/.cfg"
run_copy sync "$TD/copy-src" box:/work/tree >"$TD/sync-dot.out" 2>"$TD/sync-dot.err" ||
    lifecycle_fail "sync with dotfiles failed"
[ "$(cat "$TD/copy-roots/box/work/tree/.hidden-file" 2>/dev/null)" = secret ] ||
    lifecycle_fail "sync dropped a top-level dotfile"
[ "$(cat "$TD/copy-roots/box/work/tree/.hidden-dir/.cfg" 2>/dev/null)" = nested-hidden ] ||
    lifecycle_fail "sync dropped a nested dotfile directory"
if run_copy copy box:/../etc/passwd "$TD/copy-pwn" \
    >"$TD/copy-escape.out" 2>"$TD/copy-escape.err"; then
    lifecycle_fail "copy accepted an escaping container path"
fi
# Symlink escape through nonexistent parent must be refused (realpath -m resolves it).
ln -s "$TD" "$TD/copy-roots/box/work/esc" ||
    lifecycle_fail "cannot create escape symlink fixture"
if run_copy copy box:/work/esc/pwn "$TD/copy-pwn2" \
    >"$TD/copy-escape2.out" 2>"$TD/copy-escape2.err"; then
    lifecycle_fail "copy accepted a symlink escape via a missing parent dir"
fi
if run_copy copy box:/work/esc/newdir/file "$TD/copy-pwn3" \
    >"$TD/copy-escape3.out" 2>"$TD/copy-escape3.err"; then
    lifecycle_fail "copy accepted a symlink escape creating new dirs"
fi
# Hostile destination symlinks (even outside tree) are removed/replaced, never followed.
mkdir -p "$TD/sync-outside" "$TD/copy-src/linkdir" || exit 2
printf 'outside\n' > "$TD/sync-outside/sentinel"
printf 'inside\n' > "$TD/copy-src/linkdir/new.txt"
printf 'file\n' > "$TD/copy-src/linkfile"
ln -s "$TD/sync-outside" "$TD/copy-roots/box/work/tree/linkdir" ||
    lifecycle_fail "cannot create hostile directory symlink"
ln -s "$TD/sync-outside" "$TD/copy-roots/box/work/tree/linkfile" ||
    lifecycle_fail "cannot create hostile file symlink"
run_copy sync "$TD/copy-src" box:/work/tree >"$TD/sync-sym.out" 2>"$TD/sync-sym.err" ||
    lifecycle_fail "sync over hostile symlinks failed"
if [ -n "$(find "$TD/sync-outside" -mindepth 1 ! -name sentinel -print -quit)" ]; then
    lifecycle_fail "sync followed a destination symlink out of tree"
fi
[ "$(cat "$TD/sync-outside/sentinel")" = outside ] ||
    lifecycle_fail "sync mutated external symlink target"
[ -d "$TD/copy-roots/box/work/tree/linkdir" ] &&
    [ ! -L "$TD/copy-roots/box/work/tree/linkdir" ] ||
    lifecycle_fail "sync did not replace directory symlink"
[ "$(cat "$TD/copy-roots/box/work/tree/linkdir/new.txt" 2>/dev/null)" = inside ] ||
    lifecycle_fail "sync did not populate replaced directory"
[ -f "$TD/copy-roots/box/work/tree/linkfile" ] &&
    [ ! -L "$TD/copy-roots/box/work/tree/linkfile" ] &&
    [ "$(cat "$TD/copy-roots/box/work/tree/linkfile" 2>/dev/null)" = file ] ||
    lifecycle_fail "sync did not replace file symlink with regular file"
printf 'changed\n' > "$TD/copy-roots/box/work/tree/sub/b.txt"
run_copy sync --checksum "$TD/copy-src" box:/work/tree >"$TD/sync2.out" 2>"$TD/sync2.err" ||
    lifecycle_fail "checksum sync failed"
[ "$(cat "$TD/copy-roots/box/work/tree/sub/b.txt")" = nested ] ||
    lifecycle_fail "checksum sync did not restore content"
if ! run_copy ps >"$TD/ps.out" 2>"$TD/ps.err"; then
    lifecycle_fail "ps failed"
fi
grep -q 'no active sessions' "$TD/ps.out" ||
    lifecycle_fail "ps output unexpected: $(cat "$TD/ps.out")"
# ps matches rootfs path as whole argv word ("de" must not match ".../demo").
mkdir -p "$TD/copy-roots/de" || exit 2
mkdir -p "$TD/copy-roots/demo" || exit 2
cat > "$TD/sleeper.c" <<'EOF'
static volatile unsigned long sink;
void _start(void) { for (;;) sink++; }
EOF
"$CC" -O0 -fno-builtin -nostdlib -static -fno-pie "$TD/sleeper.c" \
    -o "$TD/copy-roots/demo/sleeper" || {
    echo "fp_rootfs: failed to build sleeper fixture" >&2
    exit 2
}
env FP="$FP" FP_ROOTFS_DIR="$TD/copy-roots" FP_TMP_DIR="$TD/fp-tmp" \
    HOME="$TD/home" TMPDIR="$TD/tmp" \
    "$FP" --clean-env -r "$TD/copy-roots/demo" /sleeper >/dev/null 2>&1 &
FAKE_PID=$!
DISOWN_OK=0
for _i in 1 2 3 4 5 6 7 8 9 10; do
    run_copy ps >"$TD/ps2.out" 2>"$TD/ps2.err" || break
    grep -q ' demo ' "$TD/ps2.out" && { DISOWN_OK=1; break; }
    sleep 0.2
done
kill "$FAKE_PID" 2>/dev/null || :
pkill -f "$TD/copy-roots/demo /sleeper" 2>/dev/null || :
wait "$FAKE_PID" 2>/dev/null || :
[ "$DISOWN_OK" = 1 ] || lifecycle_fail "ps did not list the demo session: $(cat "$TD/ps2.out" 2>/dev/null)"
grep -q ' de ' "$TD/ps2.out" &&
    lifecycle_fail "ps substring-matched root 'de' for demo session: $(cat "$TD/ps2.out")"
FP_PASS=$((FP_PASS + 1))
printf 'PASS copy_sync_ps\n'

# kill reads only rootfs flag value (-r/--rootfs), never bind values or guest argv.
mkdir -p "$TD/kill-outside" "$TD/roots2/demo" \
         "$TD/distro-prefix/var/lib/proot-distro" \
         "$TD/other-prefix/var/lib/proot-distro/installed-rootfs/demo" || exit 2
ln -s "$TD/roots" "$TD/distro-prefix/var/lib/proot-distro/installed-rootfs" ||
    lifecycle_fail "cannot create distro prefix fixture"
cat > "$TD/fakeproc.c" <<'EOF'
static inline long sc2(long nr, long a0, long a1) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}
void _start(void) {
    long ts[2] = {60, 0};
    for (;;) sc2(101, (long)ts, 0);
}
EOF
"$CC" -O2 -fno-builtin -nostdlib -static -fno-pie "$TD/fakeproc.c" \
    -o "$TD/fastproot-fake" || {
    echo "fp_rootfs: failed to build fake fastproot fixture" >&2
    exit 2
}
FAKE_PREFIX="$TD/distro-prefix"
FAKE_PID=''
stop_fake() {
    [ -n "${FAKE_PID:-}" ] || return 0
    kill -KILL "$FAKE_PID" 2>/dev/null || :
    wait "$FAKE_PID" 2>/dev/null || :
    FAKE_PID=''
}
spawn_fake() {
    local cwd=$1 prev_dir saved_prefix='' had_prefix=0
    shift
    prev_dir=$PWD
    if [ "${PREFIX+x}" = x ]; then
        had_prefix=1
        saved_prefix=$PREFIX
    fi
    cd "$cwd" || return 1
    if [ -n "${FAKE_PREFIX:-}" ]; then
        PREFIX="$FAKE_PREFIX" "$TD/fastproot-fake" "$@" >/dev/null 2>&1 &
    else
        unset PREFIX
        "$TD/fastproot-fake" "$@" >/dev/null 2>&1 &
    fi
    FAKE_PID=$!
    if [ "$had_prefix" = 1 ]; then
        PREFIX=$saved_prefix
        export PREFIX
    fi
    cd "$prev_dir" || return 1
    local i=0
    local -a fargv=()
    while [ "$i" -lt 100 ]; do
        fargv=()
        mapfile -d '' -t fargv 2>/dev/null < "/proc/$FAKE_PID/cmdline" || :
        if [ "${fargv[0]:-}" = "$TD/fastproot-fake" ] &&
           [ "${#fargv[@]}" -gt 0 ]; then
            return 0
        fi
        sleep 0.05
        i=$((i + 1))
    done
    stop_fake
    return 1
}
KILL_SCRIPT_CWD=''
run_fp_rootfs_kill() {
    if [ -n "$KILL_SCRIPT_CWD" ]; then
        ( cd "$KILL_SCRIPT_CWD" || exit 1
          run_fp_rootfs "$@" )
    else
        run_fp_rootfs "$@"
    fi
}
expect_kill_refused() {
    local label=$1 cwd=$2 rc=0 err=''
    shift 2
    spawn_fake "$cwd" "$@" || lifecycle_fail "$label: fake fastproot did not start"
    err=$(run_fp_rootfs_kill kill "$FAKE_PID" TERM 2>&1 >/dev/null) || rc=$?
    if [ "$rc" -eq 0 ]; then
        stop_fake
        lifecycle_fail "$label: kill accepted a non-matching rootfs flag"
    fi
    case $err in
        *"refusing to signal process outside"*) ;;
        *) stop_fake; lifecycle_fail "$label: unexpected kill error: $err" ;;
    esac
    [ -d "/proc/$FAKE_PID" ] ||
        { stop_fake; lifecycle_fail "$label: refused kill still terminated process"; }
    stop_fake
}
expect_killed() {
    local label=$1 cwd=$2 out='' rc=0
    shift 2
    spawn_fake "$cwd" "$@" || lifecycle_fail "$label: fake fastproot did not start"
    out=$(run_fp_rootfs_kill kill "$FAKE_PID" TERM 2>"$TD/kill.err") || rc=$?
    if [ "$rc" -ne 0 ]; then
        stop_fake
        lifecycle_fail "$label: kill refused: $(cat "$TD/kill.err" 2>/dev/null)"
    fi
    [ "$out" = "signalled $FAKE_PID with TERM" ] ||
        { stop_fake; lifecycle_fail "$label: unexpected kill output: $out"; }
    wait "$FAKE_PID" 2>/dev/null || :
    if [ -d "/proc/$FAKE_PID" ]; then
        stop_fake
        lifecycle_fail "$label: signalled process is still running"
    fi
    FAKE_PID=''
}

# False positives: root path in -b value, guest argv, overridden -r, or after terminator.
expect_kill_refused "kill bind value under rootdir" "$TD" \
    -b "$TD/roots/demo/bin" -r "$TD/kill-outside" /bin/true
expect_kill_refused "kill guest arg under rootdir" "$TD" \
    -r "$TD/kill-outside" /bin/echo "$TD/roots/demo/etc/os-release"
expect_kill_refused "kill overridden -r value" "$TD" \
    -r "$TD/roots/demo" -r "$TD/kill-outside" /bin/true
expect_kill_refused "kill flags after --" "$TD" \
    -r "$TD/kill-outside" -- /bin/true -r "$TD/roots/demo"
expect_kill_refused "kill rootfs flag after command" "$TD" \
    -r "$TD/kill-outside" /bin/true --rootfs="$TD/roots/demo"
expect_kill_refused "kill sibling prefix rootdir" "$TD" \
    -r "$TD/roots2/demo" /bin/true
# Forms fastproot's C parser rejects, plus incomplete flags.
expect_kill_refused "kill -r= inline form" "$TD" \
    -r="$TD/roots/demo" /bin/true
expect_kill_refused "kill combined short flag" "$TD" \
    -0L -r "$TD/roots/demo" /bin/true
expect_kill_refused "kill attached -k value" "$TD" \
    -k6.6.0 -r "$TD/roots/demo" /bin/true
expect_kill_refused "kill attached -b value" "$TD" \
    -b/dev -r "$TD/roots/demo" /bin/true
expect_kill_refused "kill trailing -r missing value" "$TD" \
    -r "$TD/roots/demo" -r
expect_kill_refused "kill --distro explicit outside -r" "$TD" \
    --distro demo -r "$TD/kill-outside" /bin/true
expect_kill_refused "kill explicit outside -r before --distro" "$TD" \
    -r "$TD/kill-outside" --distro demo /bin/true
expect_kill_refused "kill --distro invalid name" "$TD" \
    --distro demo/../demo /bin/true

# Legitimate: -r separate/--rootfs=, --distro default, trailing slash, wrapper flags, relative -r, C-parser inline flags.
expect_killed "kill -r separate value" "$TD" \
    -r "$TD/roots/demo" /bin/true
expect_killed "kill --rootfs= value" "$TD" \
    --rootfs="$TD/roots/demo" /bin/true
expect_killed "kill -r trailing slash" "$TD" \
    -r "$TD/roots/demo/" /bin/true
expect_killed "kill wrapper-style flags" "$TD" \
    -0 -L --clean-env -b /dev -b /proc -b /sys -r "$TD/roots/demo" /bin/true
expect_killed "kill --distro default rootfs" "$TD" \
    --distro demo /bin/true
expect_killed "kill --distro= default rootfs" "$TD" \
    --distro=demo /bin/true
FAKE_PREFIX="$TD/other-prefix"
expect_kill_refused "kill --distro outside target prefix" "$TD" \
    --distro demo /bin/true
FAKE_PREFIX=''
expect_kill_refused "kill --distro missing target PREFIX" "$TD" \
    --distro demo /bin/true
expect_killed "kill -r ignores missing target PREFIX" "$TD" \
    -r "$TD/roots/demo" /bin/true
FAKE_PREFIX="$TD/distro-prefix"
expect_killed "kill value flags before -r" "$TD" \
    -i 0:0 -w /tmp -r "$TD/roots/demo" /bin/true
expect_killed "kill relative -r resolved from process cwd" "$TD/roots" \
    -r demo /bin/true
expect_killed "kill recognized C flags" "$TD" \
    -0 --root-id -L --link2symlink --no-link2symlink --no-svc-patch \
    --no-preload --no-android-compat --wx-so-fallback \
    --isolate-abstract-sockets --share-abstract-sockets --track-close \
    --ephemeral --diff -v --verbose --kill-on-exit --no-kill-on-exit \
    --sysvipc --no-sysvipc --ashmem-memfd --shared-tmp -p --clean-env \
    --probe --doctor --loader=/x --preload=/x --change-id=0:0 --overlay= \
    --upper=/x --umask=022 --pwd=/ --cwd=/ --kernel-release=6.6 --bind=/dev \
    --diag=json --fake-proc-stat=off -i 0:0 -w /tmp -k 6.6.0 -b /dev \
    -r "$TD/roots/demo" /bin/true

# Bare --overlay resolves relative dir against target process cwd, not fp-rootfs's.
mkdir -p "$TD/overlay-script-cwd/only-script" \
         "$TD/overlay-target-cwd/only-target" || exit 2
KILL_SCRIPT_CWD="$TD/overlay-script-cwd"
expect_kill_refused "kill overlay dir only in script cwd" "$TD/overlay-target-cwd" \
    --overlay only-script -r "$TD/roots/demo" /bin/true
expect_killed "kill overlay dir only in target cwd" "$TD/overlay-target-cwd" \
    --overlay only-target -r "$TD/roots/demo" /bin/true
KILL_SCRIPT_CWD=''
FP_PASS=$((FP_PASS + 1))
printf 'PASS kill_flag_parsing\n'

# ps identifies sessions via rootfs flag value, not whole-word argv: -b/guest/overridden -r must not match.
PS_ROOTS="$TD/ps-roots"
PS_PREFIX="$TD/ps-prefix"
mkdir -p "$PS_ROOTS/demo/etc" "$PS_ROOTS/de" "$TD/ps-roots2/demo" \
         "$TD/ps-outside" "$PS_PREFIX/var/lib/proot-distro" \
         "$TD/ps-other-prefix/var/lib/proot-distro/installed-rootfs/demo" || exit 2
ln -s "$PS_ROOTS" "$PS_PREFIX/var/lib/proot-distro/installed-rootfs" ||
    lifecycle_fail "cannot create ps distro prefix fixture"
FAKE_PREFIX="$PS_PREFIX"
run_ps() {
    env FP="$FP" FP_ROOTFS_DIR="$PS_ROOTS" FP_TMP_DIR="$TD/fp-tmp" \
        HOME="$TD/home" TMPDIR="$TD/tmp" bash "$SCRIPT" ps "$@"
}
expect_ps_listed() {
    local label=$1 want=$2 cwd=$3 out='' rc=0
    shift 3
    spawn_fake "$cwd" "$@" || lifecycle_fail "$label: fake fastproot did not start"
    out=$(run_ps 2>"$TD/ps.err") || rc=$?
    if [ "$rc" -ne 0 ]; then
        stop_fake
        lifecycle_fail "$label: ps failed: $(cat "$TD/ps.err" 2>/dev/null)"
    fi
    printf '%s\n' "$out" | grep -q "^$FAKE_PID $want " ||
        { stop_fake; lifecycle_fail "$label: ps missing '$FAKE_PID $want': $out"; }
    stop_fake
}
expect_ps_absent() {
    local label=$1 cwd=$2 out='' rc=0
    shift 2
    spawn_fake "$cwd" "$@" || lifecycle_fail "$label: fake fastproot did not start"
    out=$(run_ps 2>"$TD/ps.err") || rc=$?
    if [ "$rc" -ne 0 ]; then
        stop_fake
        lifecycle_fail "$label: ps failed: $(cat "$TD/ps.err" 2>/dev/null)"
    fi
    printf '%s\n' "$out" | grep -q "^$FAKE_PID " &&
        { stop_fake; lifecycle_fail "$label: ps falsely listed $FAKE_PID: $out"; }
    stop_fake
}
expect_ps_listed "ps -r inside" demo "$TD" -r "$PS_ROOTS/demo" /bin/true
expect_ps_listed "ps --rootfs= inside" demo "$TD" --rootfs="$PS_ROOTS/demo" /bin/true
expect_ps_listed "ps -r trailing slash" demo "$TD" -r "$PS_ROOTS/demo/" /bin/true
expect_ps_listed "ps relative -r" demo "$PS_ROOTS" -r demo /bin/true
expect_ps_listed "ps wrapper flags before -r" demo "$TD" \
    -0 -L --clean-env -b /dev -b /proc -r "$PS_ROOTS/demo" /bin/true
expect_ps_listed "ps --distro default rootfs" demo "$TD" --distro demo /bin/true
expect_ps_listed "ps --distro= default rootfs" demo "$TD" --distro=demo /bin/true
expect_ps_absent "ps -b value under rootdir" "$TD" \
    -b "$PS_ROOTS/demo" -r "$TD/ps-outside" /bin/true
expect_ps_absent "ps guest arg under rootdir" "$TD" \
    -r "$TD/ps-outside" /bin/echo "$PS_ROOTS/demo"
expect_ps_absent "ps -r outside rootdir" "$TD" \
    -r "$TD/ps-outside" /bin/true
expect_ps_absent "ps overridden -r value" "$TD" \
    -r "$PS_ROOTS/demo" -r "$TD/ps-outside" /bin/true
expect_ps_absent "ps -r after --" "$TD" \
    -r "$TD/ps-outside" -- /bin/true -r "$PS_ROOTS/demo"
expect_ps_absent "ps -r after command" "$TD" \
    -r "$TD/ps-outside" /bin/true --rootfs="$PS_ROOTS/demo"
expect_ps_absent "ps sibling rootdir" "$TD" \
    -r "$TD/ps-roots2/demo" /bin/true
FAKE_PREFIX="$TD/ps-other-prefix"
expect_ps_absent "ps --distro outside target prefix" "$TD" \
    --distro demo /bin/true
FAKE_PREFIX="$TD/ps-prefix-missing"
expect_ps_absent "ps --distro missing target prefix" "$TD" \
    --distro demo /bin/true
FAKE_PREFIX="$PS_PREFIX"
spawn_fake "$TD" -r "$PS_ROOTS/demo" /bin/true ||
    lifecycle_fail "ps filter: fake fastproot did not start"
out=$(run_ps demo 2>"$TD/ps.err") || lifecycle_fail "ps filter demo failed"
printf '%s\n' "$out" | grep -q "^$FAKE_PID demo " ||
    { stop_fake; lifecycle_fail "ps filter demo missing session: $out"; }
out=$(run_ps de 2>"$TD/ps.err") || lifecycle_fail "ps filter de failed"
printf '%s\n' "$out" | grep -q "^$FAKE_PID " &&
    { stop_fake; lifecycle_fail "ps filter de matched demo session: $out"; }
stop_fake
FP_PASS=$((FP_PASS + 1))
printf 'PASS ps_flag_parsing\n'

printf '\nFP_ROOTFS_SUMMARY pass=%d fail=0\n' "$FP_PASS"
