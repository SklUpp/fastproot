#!/usr/bin/env bash
# Launch-ABI gate + `--probe` JSON contract: --probe prints one JSON line with
# legacy fields, cfg_abi, tiers{bpf,preload,svc} and loader feature table;
# ABI mismatches reject with status 126 and loud diagnostic; FP_CFG_FILE fallback works.
#
# Self-contained: builds a tiny payload writer against include/fp_config.h.
# Exit 0 = PASS, 1 = FAIL, 77 = SKIP (no compiler / not aarch64).
set -u

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FP=${FP:-$REPO/bin/fastproot}
LOADER=${LOADER:-$REPO/bin/fastproot-loader}
CC=${CC:-cc}

fail() { echo "probe_test: FAIL: $*" >&2; exit 1; }
note() { echo "probe_test: $*"; }

case $(uname -m) in
aarch64 | arm64) ;;
*) note "SKIP: aarch64 only (uname -m=$(uname -m))"; exit 77 ;;
esac
command -v "$CC" >/dev/null 2>&1 || { note "SKIP: no C compiler ($CC)"; exit 77; }
[ -x "$FP" ] || fail "missing $FP (run make first)"
[ -x "$LOADER" ] || fail "missing $LOADER (run make first)"

if [ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ] && [ -w "$TMPDIR" ]; then
    TMPBASE=$TMPDIR
elif [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ] && [ -w "$PREFIX/tmp" ]; then
    TMPBASE=$PREFIX/tmp
else
    TMPBASE=/tmp
fi
TD=$(mktemp -d "$TMPBASE/fp-probe.XXXXXX") || fail "mktemp"
trap 'rm -rf "$TD"' EXIT
PROBE_TMP="$TD/probe-tmp"
mkdir -p "$PROBE_TMP" || fail "mkdir probe tmp"
no_probe_rt_leftover() { # <label>
    local left
    left=$(ls -A "$PROBE_TMP" 2>/dev/null |
           grep -E '^\.fp-probe-(rt-|chmod-)' || true)
    [ -z "$left" ] || fail "$1 left probe artifacts behind: $left"
}

ABI=$(sed -n 's/^#define[[:space:]][[:space:]]*FP_LAUNCH_ABI[[:space:]][[:space:]]*\([0-9][0-9]*\)U\{0,1\}.*/\1/p' \
    "$REPO/include/fp_config.h")
[ -n "$ABI" ] || fail "cannot read FP_LAUNCH_ABI from fp_config.h"

cat >"$TD/mkcfg.c" <<'CEOF'
#include "fp_config.h"
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *mode = argv[2];
    FpCfgHeader h = {
        .magic = FP_CFG_HDR_MAGIC,
        .abi = FP_LAUNCH_ABI,
        .version = FP_VERSION,
        .size = (uint32_t)FP_CFG_PAYLOAD_SIZE_FOR(0),
    };
    FpConfig c;
    memset(&c, 0, sizeof(c));
    c.magic = FP_MAGIC;
    c.version = FP_VERSION;
    c.gate_addr = FP_GATE_ADDR;
    c.page_size = 4096;
    c.trap_tag = FP_TRAP_TAG;

    if (strcmp(mode, "bad_header_abi") == 0) h.abi++;
    else if (strcmp(mode, "bad_header_version") == 0) h.version++;
    else if (strcmp(mode, "bad_header_size") == 0) h.size--;
    else if (strcmp(mode, "bad_header_magic") == 0) h.magic++;
    else if (strcmp(mode, "bad_config_magic") == 0) c.magic++;
    else if (strcmp(mode, "short_header") != 0 &&
             strcmp(mode, "short_config") != 0 &&
             strcmp(mode, "valid") != 0) return 2;

    int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return 3;
    if (strcmp(mode, "short_header") == 0) {
        if (write(fd, &h, 8) != 8) return 4;
        close(fd);
        return 0;
    }
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h)) return 4;
    ssize_t n = (strcmp(mode, "short_config") == 0)
                    ? (ssize_t)(FP_CFG_FIXED_SIZE / 2)
                    : (ssize_t)FP_CFG_FIXED_SIZE;
    if (write(fd, &c, (size_t)n) != n) return 4;
    close(fd);
    return 0;
}
CEOF

"$CC" -std=gnu11 -I"$REPO/include" -o "$TD/mkcfg" "$TD/mkcfg.c" ||
    fail "cannot build payload writer"
mk() { "$TD/mkcfg" "$TD/$1.bin" "$2" || fail "mkcfg $1 $2"; }
mk valid valid
mk bad_header_abi bad_header_abi
mk bad_header_version bad_header_version
mk bad_header_size bad_header_size
mk bad_header_magic bad_header_magic
mk bad_config_magic bad_config_magic
mk short_header short_header
mk short_config short_config

# --- 1. --probe: one-line JSON, legacy fields intact, new fields sane --------
out=$(FP_TMP_DIR="$PROBE_TMP" "$FP" --probe 2>"$TD/probe.err")
rc=$?
[ "$rc" -eq 0 ] || fail "probe rc=$rc: $(cat "$TD/probe.err")"
case $out in
*$'\n'*) fail "probe output is not a single line" ;;
esac
no_probe_rt_leftover "--probe"

has() { case $out in *"$1"*) ;; *) fail "probe JSON missing $1: $out" ;; esac; }
has '"ok":true'
has '"abi":"aarch64"'
has '"cfg_abi":'"$ABI"
has '"page_size":'
has '"loader":"'
has '"preload":"'
has '"gate_ok":'
has '"seccomp_ok":'
has '"link2symlink":1'
printf '%s\n' "$out" |
    grep -Eq '"tiers":\{"bpf":[01],"preload":[01],"svc":[01]\}' ||
    fail "malformed tiers object: $out"
printf '%s\n' "$out" |
    grep -Eq '"svc":\{"nrs":[1-9][0-9]*,"cache_gen":[1-9][0-9]*\}' ||
    fail "malformed svc metrics: $out"
printf '%s\n' "$out" |
    grep -Eq '"cache":\{"hits":[0-9]+,"misses":[0-9]+,"evictions":[0-9]+,"files":[0-9]+,"limit":[1-9][0-9]*\}' ||
    fail "malformed svc cache metrics: $out"
# Additive dir_epoch field: loader reports shm|local, launcher JSON mirrors it.
printf '%s\n' "$out" |
    grep -Eq '"dir_epoch":"(shm|local)"' ||
    fail "probe JSON lacks dir_epoch field: $out"
# Additive launcher-direct probes: rlimits (soft; -1=infinity, -2=unavailable),
# gate RX, tmp chmod round-trip, upper symlink, TCGETS2, NETLINK_AUDIT.
printf '%s\n' "$out" |
    grep -Eq '"rlimit_as":(-2|-1|[0-9]+)(,|\})' ||
    fail "probe JSON lacks numeric rlimit_as: $out"
printf '%s\n' "$out" |
    grep -Eq '"rlimit_nofile":(-2|-1|[0-9]+)(,|\})' ||
    fail "probe JSON lacks numeric rlimit_nofile: $out"
printf '%s\n' "$out" |
    grep -Eq '"gate_ok":true.*"prot_exec":true(,|\})' ||
    fail "probe JSON lacks prot_exec matching gate_ok: $out"
[ "$(printf '%s\n' "$out" | grep -Eo '"chmod_tmp":"[a-z]+"' || true)" = \
  '"chmod_tmp":"ok"' ] ||
    fail "probe JSON chmod_tmp not ok: $out"
[ "$(printf '%s\n' "$out" | grep -Eo '"symlink_upper":"[a-z/]+"' || true)" = \
  '"symlink_upper":"n/a"' ] ||
    fail "probe JSON symlink_upper not n/a without upper: $out"
printf '%s\n' "$out" |
    grep -Eq '"tcgets2":"(native|enosys|eacces|fail:[0-9]+)"(,|\})' ||
    fail "probe JSON lacks tcgets2 status: $out"
printf '%s\n' "$out" |
    grep -Eq '"netlink_audit":"(ok|eperm|enosys|fail:[0-9]+)"(,|\})' ||
    fail "probe JSON lacks netlink_audit status: $out"
# Additive kernel-release shim fields: default-off reports compat_uname=0 and
# an empty release; -k opts in and reports the escaped uts_release string.
printf '%s\n' "$out" |
    grep -Eq '"compat_uname":0,"kernel_release":""(,|\})' ||
    fail "probe JSON default lacks compat_uname=0/kernel_release empty: $out"
out_krel=$(FP_TMP_DIR="$PROBE_TMP" "$FP" --probe -k 6.6.0-test \
    2>"$TD/probe-krel.err") ||
    fail "probe -k rc=$?: $(cat "$TD/probe-krel.err")"
no_probe_rt_leftover "--probe -k"
printf '%s\n' "$out_krel" |
    grep -Eq '"compat_uname":1,"kernel_release":"6\.6\.0-test"(,|\})' ||
    fail "probe JSON -k lacks compat_uname=1/kernel_release: $out_krel"
out_krelq=$(FP_TMP_DIR="$PROBE_TMP" "$FP" --probe -k '6.6.0-"q"' \
    2>"$TD/probe-krelq.err") ||
    fail "probe -k quoted rc=$?: $(cat "$TD/probe-krelq.err")"
no_probe_rt_leftover "--probe -k quoted"
printf '%s\n' "$out_krelq" |
    grep -Fq '"compat_uname":1,"kernel_release":"6.6.0-\"q\""' ||
    fail "probe JSON kernel_release is not JSON-escaped: $out_krelq"
# Overlay upper is wired into probe cfg without materializing anything:
# symlink round-trip runs in the existing upper dir and leaves no artifact.
mkdir -p "$TD/upper" || fail "mkdir probe upper"
out_ov=$(FP_TMP_DIR="$PROBE_TMP" "$FP" --probe --overlay="$TD/upper" \
    2>"$TD/probe-ov.err") ||
    fail "probe --overlay rc=$?: $(cat "$TD/probe-ov.err")"
no_probe_rt_leftover "--probe --overlay"
[ "$(printf '%s\n' "$out_ov" | grep -Eo '"symlink_upper":"[a-z/]+"' || true)" = \
  '"symlink_upper":"ok"' ] ||
    fail "probe --overlay symlink_upper not ok: $out_ov"
[ -z "$(ls -A "$TD/upper" 2>/dev/null | grep '^\.fp-probe-link-' || true)" ] ||
    fail "probe --overlay left symlink artifact in upper"
# A nonexistent overlay path is probed as-is and never created as a side effect.
out_ov_missing=$(FP_TMP_DIR="$PROBE_TMP" "$FP" --probe \
    --overlay="$TD/overlay-missing" 2>"$TD/probe-ovm.err") ||
    fail "probe --overlay missing rc=$?: $(cat "$TD/probe-ovm.err")"
no_probe_rt_leftover "--probe --overlay missing"
[ ! -e "$TD/overlay-missing" ] ||
    fail "probe --overlay created the missing upper directory"
[ "$(printf '%s\n' "$out_ov_missing" |
     grep -Eo '"symlink_upper":"[a-z/]+"' || true)" = '"symlink_upper":"fail"' ] ||
    fail "probe --overlay missing symlink_upper not fail: $out_ov_missing"
# Missing parent (canonicalize fails) must still report fail, not n/a.
out_ov_mp=$(FP_TMP_DIR="$PROBE_TMP" "$FP" --probe \
    --overlay="$TD/no-parent/upper" 2>"$TD/probe-ovmp.err") ||
    fail "probe --overlay missing-parent rc=$?: $(cat "$TD/probe-ovmp.err")"
no_probe_rt_leftover "--probe --overlay missing-parent"
[ ! -e "$TD/no-parent" ] ||
    fail "probe --overlay missing-parent created parent directory"
[ "$(printf '%s\n' "$out_ov_mp" |
     grep -Eo '"symlink_upper":"[a-z/]+"' || true)" = '"symlink_upper":"fail"' ] ||
    fail "probe --overlay missing-parent symlink_upper not fail: $out_ov_mp"
out_nol2s=$(FP_TMP_DIR="$PROBE_TMP" "$FP" --probe --no-link2symlink 2>"$TD/probe-nol2s.err") ||
    fail "probe --no-link2symlink rc=$?: $(cat "$TD/probe-nol2s.err")"
no_probe_rt_leftover "--probe --no-link2symlink"
case $out_nol2s in
*'"link2symlink":0'*) ;;
*) fail "--no-link2symlink not reflected in probe JSON: $out_nol2s" ;;
esac

feats=${out#*\"features\":\"}
feats=${feats%%\"*}
[ -n "$feats" ] || fail "features string is empty: $out"
bad=$(printf '%s\n' "$feats" | tr ' ' '\n' |
      grep -vE '^[a-z_][a-z0-9_]*=[01]$' || true)
[ -z "$bad" ] || fail "malformed feature tokens: $bad"
exp=$(grep -c 'FP_TIER_FEATURE_PROBE' "$REPO/include/fp_nr_table.h")
exp=$((exp - 1)) # drop the FP_TIER_FEATURE_PROBE #define line
got=$(printf '%s\n' "$feats" | tr ' ' '\n' | grep -c .)
[ "$got" -eq "$exp" ] || fail "features has $got tokens, registry probes $exp"

# --- 2. Launch ABI mismatches: rc 126, loud, no crash ------------------------
expect_reject() { # <desc> <expected-stderr-substring> <env...> -- <file>
    local desc=$1 want=$2
    shift 2
    local rc
    "$@" >/dev/null 2>"$TD/e"; rc=$?
    [ "$rc" -eq 126 ] || fail "$desc: rc=$rc (want 126): $(cat "$TD/e")"
    grep -q '^fastproot: launch config rejected:' "$TD/e" ||
        fail "$desc: no diagnostic: $(cat "$TD/e")"
    grep -q "$want" "$TD/e" || fail "$desc: diagnostic lacks '$want': $(cat "$TD/e")"
    note "rejected: $desc"
}

expect_reject "env ABI mismatch" "__FP_ABI=" \
    env -i __FP_ABI=$((ABI + 1)) FP_CFG_FD=3 "$LOADER" 3<"$TD/valid.bin"
expect_reject "env ABI non-decimal" "is not a decimal ABI" \
    env -i __FP_ABI="${ABI}x" FP_CFG_FD=3 "$LOADER" 3<"$TD/valid.bin"
expect_reject "env ABI missing" "__FP_ABI is missing" \
    env -i FP_CFG_FD=3 "$LOADER" 3<"$TD/valid.bin"
expect_reject "header ABI mismatch" "header ABI" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 "$LOADER" 3<"$TD/bad_header_abi.bin"
expect_reject "header version mismatch" "header version" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 "$LOADER" 3<"$TD/bad_header_version.bin"
expect_reject "header size mismatch" "header size" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 "$LOADER" 3<"$TD/bad_header_size.bin"
expect_reject "header magic mismatch" "bad header magic" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 "$LOADER" 3<"$TD/bad_header_magic.bin"
expect_reject "truncated header" "truncated" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 "$LOADER" 3<"$TD/short_header.bin"
expect_reject "truncated config" "truncated" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 "$LOADER" 3<"$TD/short_config.bin"

# --- 3. FP_CFG_FILE fallback keeps working with the versioned payload --------
env -i __FP_ABI="$ABI" FP_CFG_FILE="$TD/valid.bin" __FP_PROBE=1 \
    "$LOADER" >"$TD/file.out" 2>"$TD/file.err" ||
    fail "FP_CFG_FILE fallback rejected a valid payload: $(cat "$TD/file.err")"
direct=$(head -n 1 "$TD/file.out")
[ -n "$direct" ] || fail "FP_CFG_FILE probe printed no feature table"
bad=$(printf '%s\n' "$direct" | tr ' ' '\n' |
      grep -vE '^[a-z_][a-z0-9_]*=[01]$' || true)
[ -z "$bad" ] || fail "FP_CFG_FILE feature table malformed: $bad"
stats_line=$(sed -n '2p' "$TD/file.out")
case $stats_line in
*dir_epoch=shm* | *dir_epoch=local*) ;;
*) fail "loader probe stats line lacks dir_epoch=: '$stats_line'" ;;
esac
names_probe=$(printf '%s\n' "$feats" | tr ' ' '\n' | cut -d= -f1 | sort)
names_file=$(printf '%s\n' "$direct" | tr ' ' '\n' | cut -d= -f1 | sort)
[ "$names_probe" = "$names_file" ] ||
    fail "--probe features disagree with loader measurement"

expect_reject "file fallback with bad header" "header ABI" \
    env -i __FP_ABI="$ABI" FP_CFG_FILE="$TD/bad_header_abi.bin" __FP_PROBE=1 "$LOADER"
expect_reject "file fallback truncated" "truncated" \
    env -i __FP_ABI="$ABI" FP_CFG_FILE="$TD/short_config.bin" __FP_PROBE=1 "$LOADER"

# Malformed full-size FD payload rejected; valid FP_CFG_FILE must not mask mismatch.
expect_reject "malformed FD with valid file available" "header ABI" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 FP_CFG_FILE="$TD/valid.bin" \
    "$LOADER" 3<"$TD/bad_header_abi.bin"
expect_reject "bad-magic FD with valid file available" "bad config magic" \
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 FP_CFG_FILE="$TD/valid.bin" \
    "$LOADER" 3<"$TD/bad_config_magic.bin"

# A *short* FD payload stays fallback-eligible: the valid file completes it.
for short in short_header short_config; do
    env -i __FP_ABI="$ABI" FP_CFG_FD=3 FP_CFG_FILE="$TD/valid.bin" \
        __FP_PROBE=1 "$LOADER" 3<"$TD/$short.bin" \
        >"$TD/$short.fb.out" 2>"$TD/$short.fb.err" ||
        fail "$short FD did not fall back to a valid FP_CFG_FILE: $(cat "$TD/$short.fb.err")"
    [ -s "$TD/$short.fb.out" ] ||
        fail "$short FD fallback produced no feature table"
done

# --- 4. Launcher/probe argv shape -------------------------------------------
# Probe child execs loader as [loader, "probe", NULL]; argc==2 must enter probe mode.
env -i __FP_ABI="$ABI" FP_CFG_FILE="$TD/valid.bin" __FP_PROBE=1 \
    "$LOADER" probe >"$TD/argv.out" 2>"$TD/argv.err" ||
    fail "loader rejected the launcher's 2-word probe argv: $(cat "$TD/argv.err")"
[ -s "$TD/argv.out" ] || fail "2-word probe argv produced no feature table"

# --- 5. Inherited __FP_PROBE must not hijack a normal launch -----------------
SH=/bin/sh
[ -x "$SH" ] || SH=/system/bin/sh
if [ -x "$SH" ]; then
    out=$(env __FP_PROBE=1 "$FP" "$SH" -c 'echo NORMAL_RUN_OK' 2>"$TD/hijack.err")
    rc=$?
    [ "$rc" -eq 0 ] || fail "__FP_PROBE=1 broke a normal launch (rc=$rc): $(cat "$TD/hijack.err")"
    [ "$out" = "NORMAL_RUN_OK" ] ||
        fail "inherited __FP_PROBE hijacked the launch: '$out'"
else
    note "SKIP inherited __FP_PROBE launch test (no /bin/sh or /system/bin/sh)"
fi

# --- 6. --doctor reads dir_epoch from the loader probe ----------------------
mkdir -p "$TD/droot/bin" "$TD/droot/etc"
printf '#!/bin/sh\n' >"$TD/droot/bin/sh"
chmod +x "$TD/droot/bin/sh"
printf 'ID=probe\n' >"$TD/droot/etc/os-release"
if FP_TMP_DIR="$PROBE_TMP" "$FP" --doctor -r "$TD/droot" >"$TD/doctor.out" 2>"$TD/doctor.err"; then
    grep -Eq '^dir-epoch: (shm|local)$' "$TD/doctor.out" ||
        fail "doctor does not report real dir_epoch: $(cat "$TD/doctor.out")"
    for item in rlimit-as rlimit-nofile prot-exec chmod-tmp symlink-upper \
                tcgets2 netlink-audit; do
        grep -Eq "^${item}[[:space:]]+(ok|warn)[[:space:]]" "$TD/doctor.out" ||
            fail "doctor missing optional item $item: $(cat "$TD/doctor.out")"
    done
    grep -Eq '^chmod-tmp[[:space:]]+ok[[:space:]]' "$TD/doctor.out" ||
        fail "doctor chmod-tmp not ok: $(cat "$TD/doctor.out")"
    grep -Eq '^prot-exec[[:space:]]+ok[[:space:]]' "$TD/doctor.out" ||
        fail "doctor prot-exec not ok: $(cat "$TD/doctor.out")"
    grep -Eq '^symlink-upper[[:space:]]+(ok[[:space:]]+n/a|warn)' \
        "$TD/doctor.out" ||
        fail "doctor symlink-upper unexpected: $(cat "$TD/doctor.out")"
    if grep -q 'unavailable (loader-private state)' "$TD/doctor.out"; then
        fail "doctor still prints the dir_epoch stub"
    fi
    no_probe_rt_leftover "--doctor"
else
    fail "doctor failed on minimal rootfs: $(cat "$TD/doctor.err")"
fi
# Doctor with an existing overlay upper probes symlink_upper there and still
# validates the user rootfs baseline.
mkdir -p "$TD/dupper" || fail "mkdir doctor upper"
if FP_TMP_DIR="$PROBE_TMP" "$FP" --doctor -r "$TD/droot" \
    --overlay="$TD/dupper" >"$TD/doctor-ov.out" 2>"$TD/doctor-ov.err"; then
    grep -Eq '^symlink-upper[[:space:]]+ok[[:space:]]' "$TD/doctor-ov.out" ||
        fail "doctor --overlay symlink-upper not ok: $(cat "$TD/doctor-ov.out")"
    grep -Eq '^guest-shell[[:space:]]+ok[[:space:]]' "$TD/doctor-ov.out" ||
        fail "doctor --overlay lost rootfs baseline: $(cat "$TD/doctor-ov.out")"
    [ -z "$(ls -A "$TD/dupper" 2>/dev/null | grep '^\.fp-probe-link-' || true)" ] ||
        fail "doctor --overlay left symlink artifact in upper"
    no_probe_rt_leftover "--doctor --overlay"
else
    fail "doctor failed with overlay upper: $(cat "$TD/doctor-ov.err")"
fi

echo "probe_test: PASS (probe JSON shape, dir_epoch, svc metrics, parent probes, $exp features, ABI mismatch rejection, file fallback, doctor)"
