# ---------------------------------------------------------------- wave-4 runtime dir placement
R5ROOT="$TD/rt5root"; R5UP="$TD/rt5upper"; R5OV="$TD/rt5overlay"
mkdir -p "$R5ROOT/work" "$R5UP" "$R5OV"
cp "$TD/w4_trap_probe" "$R5ROOT/rt5_probe"
expect_rc "w4 runtime dir outside --upper" 0 \
    env FP_TMP_DIR="$R5UP" "$FP" --clean-env -k 6.6.0-fastproot -r "$R5ROOT" --upper="$R5UP" /rt5_probe root-clean
if find "$R5UP" -maxdepth 1 -name '.fp-*' -print -quit | grep -q .; then
    fail "runtime dir leaked into --upper $R5UP"
fi
expect_rc "w4 runtime dir outside --overlay" 0 \
    env FP_TMP_DIR="$R5OV" "$FP" --clean-env -k 6.6.0-fastproot -r "$R5ROOT" --overlay="$R5OV" /rt5_probe root-clean
if find "$R5OV" -maxdepth 1 -name '.fp-*' -print -quit | grep -q .; then
    fail "runtime dir leaked into --overlay $R5OV"
fi
ok "wave4 runtime dir outside upper/overlay"

echo "NEGATIVE_RUNTIME_OK"
exit 0
