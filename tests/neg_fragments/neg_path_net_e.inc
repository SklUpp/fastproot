# Parent caches /work/dir and evicts pin; fork child swaps it for symlink to host
# canary; parent open must not follow canary through stale caches.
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

# Warm fdcache pin; fork child swaps dir with NEW content; parent sees NEW via
# shared dir-epoch bump.
WROOT="$TD/dircache_warm_root"
mkdir -p "$WROOT/work/dir"
printf 'ORIG\n' > "$WROOT/work/dir/passwd"
cp "$TD/w1_dircache_probe" "$WROOT/w1_dircache_probe"
expect_rc "wave1 dircache warm-pin fork invalidation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$WROOT" \
    /w1_dircache_probe warm

# Sibling exec descendant visibility: rename a->b is the shared-epoch stale-pin
# discriminator; bind/unlink /work/dir/sock are visibility-only regression checks.
SROOT="$TD/dircache_sib_root"
mkdir -p "$SROOT/work/dir/a"
printf 'XORIG\n' > "$SROOT/work/dir/a/x"
cp "$TD/w1_dircache_probe" "$SROOT/w1_dircache_probe"
expect_rc "wave1 dircache sibling exec rename epoch visibility + bind/unlink visibility" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$SROOT" \
    /w1_dircache_probe sib

# Concurrent first-start: 8 processes init dir epoch in fresh rt dirs; no
# crash/SIGBUS and cross-process invalidation still works.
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

