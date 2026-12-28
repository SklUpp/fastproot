#!/usr/bin/env bash
# Concurrency safety of the svc-patch disk cache (src/svc_patch.c).
# Usage: tests/parallel_cache.sh [-h] [--rounds N] [--workers N] [rootfs]
#   default root: $ENVROOT/alpine
#
# Each round copies a guest binary into a writable rootfs, drops every
# .fp-svc-* cache entry, then starts N guests at once on a shared release
# gate. A correct cache writer (per-pid .tmp + O_EXCL + renameat) leaves
# one valid .fp-svc-* file, no .tmp.* stragglers, and identical stdout.
#
# Exit: 0 all rounds pass, 1 invariant broken, 2 missing prerequisite.
set -u
SELF=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
CALLER_PWD=$PWD
cd "$(dirname "$SELF")" && . ./lib.sh

ROUNDS=${FP_CACHE_ROUNDS:-3}
WORKERS=${FP_CACHE_WORKERS:-8}
ROOT=""

usage() { sed -n '2,11p' "$SELF" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --rounds) ROUNDS=${2:-}; shift 2 || { usage >&2; exit 2; } ;;
        --workers) WORKERS=${2:-}; shift 2 || { usage >&2; exit 2; } ;;
        --) shift; [ $# -gt 0 ] && { ROOT=$1; shift; }; break ;;
        -*) printf 'unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
        *) ROOT=$1; shift ;;
    esac
done
[ -n "$ROOT" ] || ROOT="$ENVROOT/alpine"
case $ROOT in /*) ;; *) ROOT="$CALLER_PWD/$ROOT" ;; esac

case $ROUNDS in ''|*[!0-9]*|0) printf 'invalid --rounds: %s\n' "$ROUNDS" >&2; exit 2 ;; esac
case $WORKERS in ''|*[!0-9]*|0) printf 'invalid --workers: %s\n' "$WORKERS" >&2; exit 2 ;; esac

# ---- prerequisites (2 = environment cannot host the test) -----------------
[ -x "$FP" ] || { printf 'prerequisite: fastproot not executable: %s\n' "$FP" >&2; exit 2; }
[ -d "$ROOT" ] || { printf 'prerequisite: missing rootfs: %s\n' "$ROOT" >&2; exit 2; }
[ -e "$ROOT/bin/sh" ] || [ -L "$ROOT/bin/sh" ] || {
    printf 'prerequisite: %s is not a prepared rootfs (no /bin/sh)\n' "$ROOT" >&2; exit 2; }
[ -d "$ROOT/tmp" ] || { printf 'prerequisite: rootfs has no writable /tmp: %s\n' "$ROOT" >&2; exit 2; }

RUNNER="" MODE=exec
for cand in "$ROOT/bin/bash" "$ROOT/usr/bin/bash" "$ROOT/bin/dash" "$ROOT/bin/busybox"; do
    if [ -f "$cand" ]; then RUNNER=$cand; break; fi
done
[ -n "$RUNNER" ] || { printf 'prerequisite: no guest runner binary under %s\n' "$ROOT" >&2; exit 2; }
case ${RUNNER##*/} in busybox) MODE=busybox ;; esac

for tool in od wc cp chmod mkdir mktemp mkfifo; do
    command -v "$tool" >/dev/null 2>&1 || {
        printf 'prerequisite: host tool missing: %s\n' "$tool" >&2; exit 2; }
done

TMPBASE=${TMPDIR:-${PREFIX:+$PREFIX/tmp}}
[ -n "${TMPBASE:-}" ] && [ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || {
    printf 'prerequisite: no writable temp dir (TMPDIR/PREFIX/tmp)\n' >&2; exit 2; }

WORK=$(mktemp -d "$TMPBASE/fp-parcache.XXXXXX") || {
    printf 'prerequisite: mktemp -d failed under %s\n' "$TMPBASE" >&2; exit 2; }
COPYDIR=$(mktemp -d "$ROOT/tmp/fp-parcache.XXXXXX") || {
    printf 'prerequisite: rootfs /tmp is not writable: %s\n' "$ROOT" >&2
    rm -rf "$WORK"; exit 2; }

cleanup() { [ -n "${COPYDIR:-}" ] && rm -rf "$COPYDIR"; [ -n "${WORK:-}" ] && rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

CACHE="$WORK/cache"
mkdir -p "$CACHE"
# The start gate is a hard prerequisite: without FIFOs the workers cannot be
# proven to start together, so refuse to run rather than produce a false PASS.
FIFO_PROBE="$WORK/.fifo-probe"
mkfifo "$FIFO_PROBE" 2>/dev/null || {
    printf 'prerequisite: cannot create a FIFO under %s\n' "$WORK" >&2; exit 2; }
rm -f "$FIFO_PROBE"

# Keep the cache out of the shared host/proot tmp dir for the whole run.
export FP_TMP_DIR="$CACHE" PROOT_TMP_DIR="$CACHE"

ok()   { FP_PASS=$((FP_PASS + 1)); printf 'PASS %s\n' "$1"; }
bad()  { FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$1"); printf 'FAIL %-24s %s\n' "$1" "$2"; }

# ---- cache header contract (parsed from src/svc_patch.c) ------------------
# Layout (FpSvcCacheHdr): magic[8] count[4] flags[4] capacity[4] gen[4];
# payload is count * 8 bytes of svc offsets. Parsing the defines keeps the
# suite valid across deliberate format/version bumps instead of pinning one
# build.
SVCSRC="$FPROOT_REPO/src/svc_patch.c"
[ -r "$SVCSRC" ] || { printf 'prerequisite: cannot read %s\n' "$SVCSRC" >&2; exit 2; }
magic_hex=$(sed -n 's/.*#define[[:space:]]\{1,\}SVC_CACHE_MAGIC[[:space:]]\{1,\}\(0x[0-9a-fA-F]\{1,\}\).*/\1/p' "$SVCSRC" | head -n1)
CACHE_CAPACITY=$(sed -n 's/.*#define[[:space:]]\{1,\}FP_SVC_MAX_SITES[[:space:]]\{1,\}\([0-9]\{1,\}\).*/\1/p' "$FPROOT_REPO/include/fp_limits.h" | head -n1)
CACHE_GEN=$(sed -n 's/.*#define[[:space:]]\{1,\}FP_SVC_CACHE_GEN[[:space:]]\{1,\}\([0-9]\{1,\}\)U\{0,1\}.*/\1/p' "$SVCSRC" | head -n1)
[ -n "$magic_hex" ] && [ -n "$CACHE_CAPACITY" ] && [ -n "$CACHE_GEN" ] || {
    printf 'prerequisite: cannot parse cache defines in %s\n' "$SVCSRC" >&2; exit 2; }
magic_val=$((magic_hex))
CACHE_MAGIC=""
for ((b = 0; b < 8; b++)); do
    CACHE_MAGIC="$CACHE_MAGIC$(printf '%02x' $(((magic_val >> (8 * b)) & 0xff))) "
done
CACHE_MAGIC=${CACHE_MAGIC% }
# fake_id0(1) | compat_uname(2) | FP_VERSION<<8; fp_guest passes -0 -k.
# Derived from fp_config.h: a hard-coded 771 silently rotted at every
# FP_VERSION bump.
REPO=$(CDPATH= cd -- "$(dirname -- "$SELF")/.." && pwd)
FP_VERSION=$(sed -n 's/^#define FP_VERSION[[:space:]][[:space:]]*\([0-9][0-9]*\).*/\1/p' "$REPO/include/fp_config.h" | head -n 1)
case $FP_VERSION in
    ''|*[!0-9]*) printf 'prerequisite: cannot parse FP_VERSION from fp_config.h\n' >&2; exit 2 ;;
esac
CACHE_FLAGS=$((1 | 2 | (FP_VERSION << 8)))

validate_cache() { # <file>; sets CACHE_ERR
    local f=$1 magic count flags cap gen size
    CACHE_ERR=""
    magic=$(od -An -tx1 -N8 "$f" 2>/dev/null | tr -s ' ' | sed 's/^ //; s/ $//')
    [ "$magic" = "$CACHE_MAGIC" ] || { CACHE_ERR="bad magic [$magic]"; return 1; }
    count=$(od -An -tu4 -j8 -N4 "$f" 2>/dev/null | tr -d ' ')
    flags=$(od -An -tu4 -j12 -N4 "$f" 2>/dev/null | tr -d ' ')
    cap=$(od -An -tu4 -j16 -N4 "$f" 2>/dev/null | tr -d ' ')
    gen=$(od -An -tu4 -j20 -N4 "$f" 2>/dev/null | tr -d ' ')
    size=$(wc -c <"$f" 2>/dev/null | tr -d ' ')
    case $count in ''|*[!0-9]*) CACHE_ERR="unreadable count"; return 1 ;; esac
    case $cap in ''|*[!0-9]*) CACHE_ERR="unreadable capacity"; return 1 ;; esac
    case $gen in ''|*[!0-9]*) CACHE_ERR="unreadable gen"; return 1 ;; esac
    [ "$count" -gt 0 ] || { CACHE_ERR="empty site table"; return 1; }
    [ "$count" -le "$cap" ] || { CACHE_ERR="count=$count exceeds capacity=$cap"; return 1; }
    [ "$flags" = "$CACHE_FLAGS" ] || { CACHE_ERR="flags=$flags want=$CACHE_FLAGS"; return 1; }
    [ "$cap" = "$CACHE_CAPACITY" ] || { CACHE_ERR="capacity=$cap want=$CACHE_CAPACITY"; return 1; }
    [ "$gen" = "$CACHE_GEN" ] || { CACHE_ERR="gen=$gen want=$CACHE_GEN"; return 1; }
    [ "$size" = "$((24 + 8 * count))" ] || { CACHE_ERR="size=$size for count=$count"; return 1; }
    return 0
}

round() { # <round-number>
    local r=$1 d guestbin i p rc
    local -a pids rcs
    printf '\n--- round %d/%d (%d workers) ---\n' "$r" "$ROUNDS" "$WORKERS"

    rm -f "$CACHE"/.fp-svc-* 2>/dev/null
    d="$COPYDIR/r$r"
    mkdir -p "$d" || { bad "r$r/setup" "mkdir $d"; return; }
    # Each worker spawns subprocess execs of the runner before printing:
    # every exec writes .fp-svc-stats-<pid> on the cache-hit path, and the
    # launcher only unlinks its direct child's file — so without the
    # write-path trim these accumulate unbounded (the stats-bounded check).
    if [ "$MODE" = busybox ]; then
        cp -L "$RUNNER" "$d/sh" && chmod 755 "$d/sh" ||
            { bad "r$r/setup" "copy $RUNNER"; return; }
        guestbin="/tmp/${COPYDIR##*/}/r$r/sh"
    else
        cp -L "$RUNNER" "$d/run" && chmod 755 "$d/run" ||
            { bad "r$r/setup" "copy $RUNNER"; return; }
        guestbin="/tmp/${COPYDIR##*/}/r$r/run"
    fi
    set -- "$guestbin" -c 'i=0; while [ $i -lt 20 ]; do "$0" -c :; i=$((i+1)); done; printf "%s\n" cache-ok' "$guestbin"

    local -a fpargs=(--clean-env -0 -L -k "$FP_KREL" -r "$ROOT" "${BINDS[@]}" "$@")
    local ready gofifo gate_ok
    # True barrier: each worker first writes its private ready FIFO (blocking
    # until the parent reads it), then blocks reading its release FIFO. The
    # parent reads all ready signals before writing any release, so every
    # worker is parked inside the gate before the first one can run.
    pids=()
    for ((i = 0; i < WORKERS; i++)); do
        ready="$WORK/ready.$r.$i" gofifo="$WORK/go.$r.$i"
        rm -f "$ready" "$gofifo"
        mkfifo "$ready" "$gofifo" || {
            printf 'prerequisite: mkfifo failed under %s\n' "$WORK" >&2; exit 2; }
    done
    for ((i = 0; i < WORKERS; i++)); do
        ready="$WORK/ready.$r.$i" gofifo="$WORK/go.$r.$i"
        ( printf x > "$ready" || exit 125
          read -r -t 120 -n 1 _ < "$gofifo" || exit 125
          exec "$FP" "${fpargs[@]}" ) \
            >"$WORK/out.$r.$i" 2>"$WORK/err.$r.$i" &
        pids+=($!)
    done
    gate_ok=1
    for ((i = 0; i < WORKERS; i++)); do
        read -r -t 120 -n 1 _ < "$WORK/ready.$r.$i" || gate_ok=0
    done
    for ((i = 0; i < WORKERS; i++)); do
        printf x > "$WORK/go.$r.$i" || gate_ok=0
    done
    [ "$gate_ok" -eq 1 ] || bad "r$r/gate" "not every worker was ready before release"

    rcs=() allzero=1
    for p in "${pids[@]}"; do
        if wait "$p"; then rc=0; else rc=$?; fi
        rcs+=("$rc")
        [ "$rc" -eq 0 ] || allzero=0
    done

    for ((i = 0; i < WORKERS; i++)); do
        [ "${rcs[$i]}" -eq 0 ] || bad "r$r/rc.$i" "rc=${rcs[$i]}"
        [ "$(cat "$WORK/out.$r.$i" 2>/dev/null)" = "cache-ok" ] ||
            bad "r$r/stdout.$i" "out=[$(head -c 120 "$WORK/out.$r.$i" 2>/dev/null)]"
        [ ! -s "$WORK/err.$r.$i" ] ||
            bad "r$r/stderr.$i" "err=[$(head -c 120 "$WORK/err.$r.$i" 2>/dev/null)]"
    done
    [ "${#rcs[@]}" -eq "$WORKERS" ] && [ "$allzero" -eq 1 ] && ok "r$r/rc-all-zero"

    # Exactly one published cache file, nothing left mid-rename.
    shopt -s nullglob dotglob
    local -a finals tmps stats
    finals=() tmps=() stats=()
    for p in "$CACHE"/*; do
        case ${p##*/} in
            .fp-svc-stats) stats+=("$p"/*) ;;
            .fp-svc-stats-*) stats+=("$p") ;;
            .fp-svc-*.tmp.*) tmps+=("${p##*/}") ;;
            .fp-svc-*) finals+=("$p") ;;
        esac
    done
    shopt -u nullglob dotglob
    # Stats files are trimmed on every write (svc_stats_evict keeps the
    # newest 32): warm-cache subprocesses must not accumulate them.
    [ "${#stats[@]}" -le 32 ] ||
        bad "r$r/stats-bounded" "found ${#stats[@]} stats files"
    shopt -u nullglob dotglob
    [ "${#tmps[@]}" -eq 0 ] || bad "r$r/no-tmp" "leftover: ${tmps[*]}"
    local names=""
    for p in "${finals[@]}"; do names="$names ${p##*/}"; done
    [ "${#finals[@]}" -eq 1 ] ||
        bad "r$r/one-cache" "found ${#finals[@]}:${names:- none}"
    if [ "${#finals[@]}" -eq 1 ]; then
        if validate_cache "${finals[0]}"; then
            ok "r$r/cache-valid"
        else
            bad "r$r/cache-valid" "${finals[0]##*/}: $CACHE_ERR"
        fi
    fi
}

printf 'fastproot svc-patch cache concurrency: root=%s distro=%s runner=%s workers=%d rounds=%d\n' \
    "${ROOT##*/}" "$(fp_distro "$ROOT")" "${RUNNER#"$ROOT"}" "$WORKERS" "$ROUNDS"

r=1
while [ "$r" -le "$ROUNDS" ]; do
    round "$r"
    r=$((r + 1))
done

fp_summary
