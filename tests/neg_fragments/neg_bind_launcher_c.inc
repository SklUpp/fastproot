# ---------------------------------------------------------------- launcher
set +e
( ulimit -s 1024; "$FP" --clean-env -r "$ROOT" /neg_tc 0 ) >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
[ "$rc" -eq 0 ] || fail "small-stack launch: rc=$rc"
ok "launch under ulimit -s 1024"

# Deep tree --diff recursion with heap path buffers: 90 levels must not
# overflow a small stack, and a modified leaf must still be reported.
DL="$TD/deepdiff"
mkdir -p "$DL/lower" "$DL/upper"
_d="$DL/lower"
for _i in $(seq 1 90); do _d="$_d/d$_i"; done
mkdir -p "$_d"
printf 'old\n' > "$_d/leaf"
_d="$DL/upper"
for _i in $(seq 1 90); do _d="$_d/d$_i"; done
mkdir -p "$_d"
printf 'new!\n' > "$_d/leaf"
cp "$TD/neg_tc" "$DL/lower/neg_tc"
mkdir -p "$DL/lower/etc" "$DL/upper/etc"
printf '3.19\n' > "$DL/lower/etc/alpine-release"
set +e
( ulimit -s 512; "$FP" --overlay="$DL/upper" --diff -r "$DL/lower" /neg_tc 0 ) \
    >"$TD/deepdiff.out" 2>"$TD/deepdiff.err"
rc=$?
set +e
[ "$rc" -eq 0 ] || fail "deep --diff under ulimit -s 512: rc=$rc $(tail -2 "$TD/deepdiff.err")"
grep -q "M .*d90/leaf" "$TD/deepdiff.out" || fail "deep --diff did not report modified leaf"
ok "deep --diff under ulimit -s 512"

# Runtime-dir prune must stream a long environ: a live process whose
# FP_CFG_FILE sits past the first 8 KiB keeps its .fp-rt-* tree; an
# unreferenced old tree is removed.
RBASE="$TD/rtbase"
mkdir -p "$RBASE/.fp-rt-livex" "$RBASE/.fp-rt-deadx"
touch -t 202001010000 "$RBASE/.fp-rt-livex" "$RBASE/.fp-rt-deadx"
python3 - "$RBASE/.fp-rt-livex/cfg.bin" <<'PY' &
import os, subprocess, sys
env = {}
for i in range(200):
    env["FP_BIG_VAR_%03d" % i] = "x" * 60
env["FP_CFG_FILE"] = sys.argv[1]
env["PATH"] = os.environ.get("PATH", "/usr/bin:/bin")
p = subprocess.Popen(["sleep", "5"], env=env)
print(p.pid, flush=True)
import time; time.sleep(0.01)
PY
SLEEPER=$!
sleep 0.6
# FP_TMP_DIR/PROOT_TMP_DIR outrank TMPDIR in the launcher cascade and are
# exported by tests/ci_android_44.sh: pin all three to RBASE or prune
# would scan the suite base instead of this fixture tree.
FP_TMP_DIR="$RBASE" PROOT_TMP_DIR="$RBASE" TMPDIR="$RBASE" FP_PRUNE_DEBUG=1 "$FP" --clean-env -r "$TD/deepdiff/lower" /neg_tc 0 >/dev/null 2>"$TD/prune.err"
rc=$?
kill "$SLEEPER" 2>/dev/null || true
wait "$SLEEPER" 2>/dev/null || true
[ "$rc" -eq 0 ] || fail "prune test fastproot run failed rc=$rc"
if [ ! -d "$RBASE/.fp-rt-livex" ]; then
    sed 's/^/  prune: /' "$TD/prune.err" >&2
    fail "prune removed a live runtime dir (FP_CFG_FILE past 8 KiB environ)"
fi
if [ -d "$RBASE/.fp-rt-deadx" ]; then
    sed 's/^/  prune: /' "$TD/prune.err" >&2
    fail "prune kept an unreferenced stale runtime dir"
fi
ok "runtime-dir prune streams long environ"

# When FP is a wrapper script (tests/ci_android_44.sh emu profiles) the
# copy still execs the real binary with its sibling loader: the
# lonely-binary premise cannot hold, skip cleanly.
if [ "$(head -c 2 "$FP" 2>/dev/null)" = "#!" ]; then
    ok "missing loader fails cleanly (skipped: FP is a wrapper script)"
else
    mkdir -p "$TD/lonely"
    cp "$FP" "$TD/lonely/fastproot"
    set +e
    "$TD/lonely/fastproot" -r "$ROOT" /bin/true >"$TD/out.txt" 2>"$TD/err.txt"
    rc=$?
    set +e
    [ "$rc" -ne 0 ] && [ "$rc" -lt 128 ] || fail "missing loader: rc=$rc want clean nonzero <128"
    grep -q "fastproot-loader" "$TD/err.txt" || fail "missing loader: stderr lacks fastproot-loader"
    ok "missing loader fails cleanly"
fi

weird=$TD/$(printf 'we"ird\\escape\nname')
mkdir -p "$weird/root"
"$FP" --probe -r "$weird/root" >"$TD/probe.json" 2>"$TD/err.txt" ||
    fail "probe on weird rootfs path failed: $(cat "$TD/err.txt")"
if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$TD/probe.json" >/dev/null ||
        fail "probe JSON does not parse: $(cat "$TD/probe.json")"
    ok "probe JSON escapes weird paths"
elif command -v jq >/dev/null 2>&1; then
    jq -e . "$TD/probe.json" >/dev/null ||
        fail "probe JSON does not parse (jq)"
    ok "probe JSON escapes weird paths"
else
    echo "neg: skip json-escape (no python3/jq)"
fi

"$FP" --probe >"$TD/p.json" 2>/dev/null &
ppb=$!
exp_ppid=""
while read -r _k _v _rest; do
    if [ "$_k" = "Pid:" ]; then exp_ppid=$_v; break; fi
done < /proc/self/status
wait "$ppb" 2>/dev/null
got_ppid=$(sed -n 's/.*"ppid":\([0-9]*\).*/\1/p' "$TD/p.json" | head -n1)
[ -n "$got_ppid" ] || fail "probe JSON lacks ppid"
[ "$got_ppid" = "$exp_ppid" ] || fail "probe ppid=$got_ppid want $exp_ppid"
ok "probe ppid exact"

# No --clean-env on purpose: the launcher must strip inherited __FP_* itself.
expect_rc "inherited __FP_* stripped by launcher" 0 \
    env __FP_ROOT=/nonexistent __FP_SECCOMP=1 __FP_IDS=9999:0:0 \
    "$FP" -r "$ROOT" /neg_env

