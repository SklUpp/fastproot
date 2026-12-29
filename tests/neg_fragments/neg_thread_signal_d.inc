# ---------------------------------------------------------------- wave-2 trap regressions (tests/w2_trap_probe.c)
build_probe w2_trap_probe "$(dirname "$SELF")/w2_trap_probe.c"
cp "$TD/w2_trap_probe" "$ROOT/w2_trap_probe"
expect_rc "w2 l2s rename" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-rename
expect_rc "w2 l2s gc" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-gc
expect_rc "w2 l2s cross" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-cross
expect_rc "w2 l2s fstat" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-fstat
expect_rc "w2 l2s empty readlink" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-empty-readlink
expect_rc "w2 l2s 0555 triple link" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-0555
expect_rc "w2 dac override" 0 "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe dac
expect_rc "w2 dac negative" 0 "$FP" --clean-env -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe dac-neg
expect_rc "w2 brk degrade" 0 "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe brk-degrade
printf 'PVM\n' > "$ROOT/work/w2p"
expect_rc "w2 process_vm fallback" 0 "$TD/w2_trap_probe" wrap-pvm "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe pvm
ok "wave2 trap probes (l2s/dac/brk/process_vm)"

