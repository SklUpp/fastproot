# Phase 3 AF_UNIX: bind must invalidate the parent dir cache; long host paths
# (>108 bytes) with a 100-char basename use the hashed-leaf alias fallback.
build_probe p18_sock_probe "$(dirname "$SELF")/p18_sock_probe.c"
cp "$TD/p18_sock_probe" "$ROOT/p18_sock_probe"
expect_rc "p18 bind invalidates dircache" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe bind-dircache
expect_rc "p18 long-path AF_UNIX bind/connect/getsockname" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe long-bind
expect_rc "p18 long-path AF_UNIX bind in 0555 parent" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe long-bind-dac
expect_rc "p18 long-path AF_UNIX bind in 0444 no-search parent" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe long-bind-nosearch
expect_rc "p18 long-path AF_UNIX bind in 0400 no-search parent" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe long-bind-noread
expect_rc "p18 getsockname after unlink still returns guest path" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe long-unlink-name

# F1: process A binds a long basename in its private unix_dir; process B has a
# fresh unix_dir, so the sidecar is missing and connect must fall back to the
# O_PATH pin path instead of returning ENOENT from the private alias dir.
rm -f "$ROOT/work/p18ready" "$ROOT/work/p18done"
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe long-serve >/dev/null 2>"$TD/err.txt" &
srv_pid=$!
i=0
while [ ! -e "$ROOT/work/p18ready" ] && [ "$i" -lt 250 ]; do
    sleep 0.02
    i=$((i + 1))
done
if [ ! -e "$ROOT/work/p18ready" ]; then
    touch "$ROOT/work/p18done"
    wait "$srv_pid" || true
    fail "p18 long-serve did not create readiness marker"
fi
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" \
    /p18_sock_probe long-connect >/dev/null 2>"$TD/err.txt"
crc=$?
touch "$ROOT/work/p18done"
wait "$srv_pid"
src=$?
if [ "$crc" -ne 0 ] || [ "$src" -ne 0 ]; then
    fail "p18 long connect with missing sidecar (O_PATH fallback) rc=$crc server=$src"
fi
ok "p18 long connect with missing sidecar falls back to O_PATH pin"
rm -f "$ROOT/work/p18ready" "$ROOT/work/p18done"
