# ---------------------------------------------------------------- wave-4 trap regressions (tests/w4_trap_probe.c)
build_probe w4_trap_probe "$(dirname "$SELF")/w4_trap_probe.c"
cp "$TD/w4_trap_probe" "$ROOT/w4_trap_probe"
expect_rc "w4 l2s AT_EMPTY_PATH" 0 "$FP" --clean-env -L -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe l2s-empty
expect_rc "w4 l2s fstat under -L" 0 "$FP" --clean-env -L -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe l2s-fstat
expect_rc "w4 dac create in 0555" 0 "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe dac-create
expect_rc "w4 exec envp loop bound" 0 "$FP" --clean-env -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe envp-bound
ok "wave4 trap probes"

