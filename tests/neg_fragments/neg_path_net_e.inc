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

