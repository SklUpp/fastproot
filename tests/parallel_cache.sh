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
CALLER_PWD=$PWD
cd "$(dirname "$0")" && . ./lib.sh

ROUNDS=${FP_CACHE_ROUNDS:-3}
WORKERS=${FP_CACHE_WORKERS:-8}
ROOT=""

usage() { sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; }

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

for tool in od wc cp chmod mkdir mktemp; do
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
CACHE="$WORK/cache"
mkdir -p "$CACHE"

cleanup() { [ -n "${COPYDIR:-}" ] && rm -rf "$COPYDIR"; [ -n "${WORK:-}" ] && rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# Keep the cache out of the shared host/proot tmp dir for the whole run.
export FP_TMP_DIR="$CACHE" PROOT_TMP_DIR="$CACHE"

ok()   { FP_PASS=$((FP_PASS + 1)); printf 'PASS %s\n' "$1"; }
bad()  { FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$1"); printf 'FAIL %-24s %s\n' "$1" "$2"; }

# ---- cache header contract (parsed from src/svc_patch.c) ------------------
# Layout: magic[8] count[4] flags[4] capacity[4] reserved[4]; payload is
# count * 8 bytes of svc offsets. Parsing the defines keeps the suite valid
# across deliberate format/version bumps instead of pinning one build.
SVCSRC="$FPROOT_REPO/src/svc_patch.c"
[ -r "$SVCSRC" ] || { printf 'prerequisite: cannot read %s\n' "$SVCSRC" >&2; exit 2; }
magic_hex=$(sed -n 's/.*#define[[:space:]]\{1,\}SVC_CACHE_MAGIC[[:space:]]\{1,\}\(0x[0-9a-fA-F]\{1,\}\).*/\1/p' "$SVCSRC" | head -n1)
CACHE_CAPACITY=$(sed -n 's/.*#define[[:space:]]\{1,\}MAX_SVC_SITES[[:space:]]\{1,\}\([0-9]\{1,\}\).*/\1/p' "$SVCSRC" | head -n1)
[ -n "$magic_hex" ] && [ -n "$CACHE_CAPACITY" ] || {
    printf 'prerequisite: cannot parse cache defines in %s\n' "$SVCSRC" >&2; exit 2; }
magic_val=$((magic_hex))
CACHE_MAGIC=""
for ((b = 0; b < 8; b++)); do
    CACHE_MAGIC="$CACHE_MAGIC$(printf '%02x' $(((magic_val >> (8 * b)) & 0xff))) "
done
CACHE_MAGIC=${CACHE_MAGIC% }
CACHE_FLAGS=769            # fake_id0(1) | version<<8(0x300); fp_guest passes -0

validate_cache() { # <file>; sets CACHE_ERR
    local f=$1 magic count flags cap size
    CACHE_ERR=""
    magic=$(od -An -tx1 -N8 "$f" 2>/dev/null | tr -s ' ' | sed 's/^ //; s/ $//')
    [ "$magic" = "$CACHE_MAGIC" ] || { CACHE_ERR="bad magic [$magic]"; return 1; }
    count=$(od -An -tu4 -j8 -N4 "$f" 2>/dev/null | tr -d ' ')
    flags=$(od -An -tu4 -j12 -N4 "$f" 2>/dev/null | tr -d ' ')
    cap=$(od -An -tu4 -j16 -N4 "$f" 2>/dev/null | tr -d ' ')
    size=$(wc -c <"$f" 2>/dev/null | tr -d ' ')
    case $count in ''|*[!0-9]*) CACHE_ERR="unreadable count"; return 1 ;; esac
    [ "$count" -gt 0 ] || { CACHE_ERR="empty site table"; return 1; }
    [ "$flags" = "$CACHE_FLAGS" ] || { CACHE_ERR="flags=$flags want=$CACHE_FLAGS"; return 1; }
    [ "$cap" = "$CACHE_CAPACITY" ] || { CACHE_ERR="capacity=$cap"; return 1; }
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
    if [ "$MODE" = busybox ]; then
        cp -L "$RUNNER" "$d/echo" && chmod 755 "$d/echo" ||
            { bad "r$r/setup" "copy $RUNNER"; return; }
        guestbin="/tmp/${COPYDIR##*/}/r$r/echo"
        set -- "$guestbin" cache-ok            # busybox dispatches on argv[0]==echo
    else
        cp -L "$RUNNER" "$d/run" && chmod 755 "$d/run" ||
            { bad "r$r/setup" "copy $RUNNER"; return; }
        guestbin="/tmp/${COPYDIR##*/}/r$r/run"
        set -- "$guestbin" -c 'printf "%s\n" cache-ok'
    fi

    local -a fpargs=(--clean-env -0 -L -k "$FP_KREL" -r "$ROOT" "${BINDS[@]}" "$@")
    local fifo="" gate="" gfd=""
    if command -v mkfifo >/dev/null 2>&1; then
        fifo="$WORK/go.$r"
        if mkfifo "$fifo" 2>/dev/null; then gate=$fifo; fi
    fi

    pids=()
    for ((i = 0; i < WORKERS; i++)); do
        if [ -n "$gate" ]; then
            ( read -r -n 1 _ < "$gate"; exec "$FP" "${fpargs[@]}" ) \
                >"$WORK/out.$r.$i" 2>"$WORK/err.$r.$i" &
        else
            ( exec "$FP" "${fpargs[@]}" ) \
                >"$WORK/out.$r.$i" 2>"$WORK/err.$r.$i" &
        fi
        pids+=($!)
    done
    if [ -n "$gate" ]; then
        # A single writer fd held until every worker exits: each reader blocks
        # in open() until it appears, then takes exactly one released byte.
        # Opening a fresh writer per byte would let a late reader block on a
        # FIFO whose writer already closed.
        exec {gfd}>"$gate"
        printf '%*s' "$WORKERS" '' >&"$gfd" || bad "r$r/gate" "release write failed"
    fi

    rcs=() allzero=1
    for p in "${pids[@]}"; do
        if wait "$p"; then rc=0; else rc=$?; fi
        rcs+=("$rc")
        [ "$rc" -eq 0 ] || allzero=0
    done
    if [ -n "$gate" ]; then exec {gfd}>&-; fi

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
    local -a finals tmps
    finals=() tmps=()
    for p in "$CACHE"/*; do
        case ${p##*/} in
            .fp-svc-*.tmp.*) tmps+=("${p##*/}") ;;
            .fp-svc-*) finals+=("$p") ;;
        esac
    done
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
