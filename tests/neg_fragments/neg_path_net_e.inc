# ------------------------------------------------ wave-1 dircache fork isolation
# Parent caches guest /work/dir and evicts its pin slot; a fork child swaps
# /work/dir for a symlink to a host canary dir outside the rootfs.  The
# parent's next open must not follow the host canary through stale caches.
DCROOT="$TD/dircache_root"
DCCANARY="$TD/dircache_host_canary"
mkdir -p "$DCROOT/etc" "$DCROOT/work/dir" "$DCROOT/work/c60" "$DCCANARY"
printf 'GUESTCANARY\n' > "$DCROOT/etc/passwd"
printf 'ORIG\n' > "$DCROOT/work/dir/passwd"
printf 'ORIG2\n' > "$DCROOT/work/c60/passwd"
printf 'HOSTCANARY\n' > "$DCCANARY/passwd"
build_probe w1_dircache_probe "$(dirname "$SELF")/w1_dircache_probe.c"
cp "$TD/w1_dircache_probe" "$DCROOT/w1_dircache_probe"
expect_rc "wave1 dircache/fdcache_pin fork isolation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$DCROOT" \
    /w1_dircache_probe "$DCCANARY"

# Warm fdcache pin (open+getdents64): a fork child swaps /work/dir for a
# fresh directory with NEW content; the parent must observe NEW through the
# warm pin via the shared dir-epoch bump, with no c60 eviction pressure.
WROOT="$TD/dircache_warm_root"
mkdir -p "$WROOT/work/dir"
printf 'ORIG\n' > "$WROOT/work/dir/passwd"
cp "$TD/w1_dircache_probe" "$WROOT/w1_dircache_probe"
expect_rc "wave1 dircache warm-pin fork invalidation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$WROOT" \
    /w1_dircache_probe warm

# Concurrent first-start race: N=8 processes start at once, each initializing
# the directory epoch in its own fresh rt dir (per-process mkdtemp rt dirs,
# so this exercises concurrent starts, not same-file init contention).
# All must start without crash/SIGBUS and still invalidate cross-process.
RACE_N=8
RACE_PIDS=""
ri=1
while [ "$ri" -le "$RACE_N" ]; do
    RR="$TD/dircache_race_$ri"
    mkdir -p "$RR/work/dir"
    printf 'ORIG\n' > "$RR/work/dir/passwd"
    cp "$TD/w1_dircache_probe" "$RR/w1_dircache_probe"
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$RR" \
        /w1_dircache_probe race >"$TD/race.$ri.out" 2>"$TD/race.$ri.err" &
    RACE_PIDS="$RACE_PIDS $!"
    ri=$((ri + 1))
done
race_bad=0
for rp in $RACE_PIDS; do
    wait "$rp" || race_bad=1
done
if [ "$race_bad" -ne 0 ]; then
    for rf in "$TD"/race.*.err; do
        [ -s "$rf" ] && sed 's/^/  race stderr: /' "$rf" >&2
    done
    fail "wave1 dircache concurrent first-start (N=$RACE_N): a process failed"
fi
ok "wave1 dircache concurrent first-start (N=$RACE_N)"

