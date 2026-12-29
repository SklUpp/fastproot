# ---------------------------------------------------------------- wave-2 overlay O_TMPFILE
# openat(lower_dir, ".", O_TMPFILE|O_RDWR) must materialize the directory in
# upper so the anonymous inode lives on the upper filesystem; lower untouched.
mkdir -p "$TD/w2ov-lower/otdir" "$TD/w2ov-upper"
printf 'K\n' > "$TD/w2ov-lower/otdir/keep"
build_probe w6_overlay_link_probe "$(dirname "$SELF")/w6_overlay_link_probe.c"
cp "$TD/w6_overlay_link_probe" "$TD/w2ov-lower/w6_overlay_link_probe"
expect_rc "wave2 overlay O_TMPFILE lower-dir open" 0 \
    "$FP" --clean-env --overlay="$TD/w2ov-upper" -0 -k 6.6.0-fastproot \
    -r "$TD/w2ov-lower" /w6_overlay_link_probe otmp-open
[ -d "$TD/w2ov-upper/otdir" ] ||
    fail "wave2 overlay O_TMPFILE: upper directory not materialized"
[ "$(cat "$TD/w2ov-lower/otdir/keep")" = "K" ] ||
    fail "wave2 overlay O_TMPFILE: lower keep changed"

# wave-2 linkat AT_EMPTY_PATH on a detached (unlinked lower source) fd: copy
# content into upper, clear destination whiteout, keep source removed.
mkdir -p "$TD/w2ov-lower/removed" "$TD/w2ov-rem-upper"
printf 'DATA' > "$TD/w2ov-lower/removed/src"
chmod 640 "$TD/w2ov-lower/removed/src"
printf 'ORIG' > "$TD/w2ov-lower/removed/dst"
expect_rc "wave2 overlay linkat AT_EMPTY_PATH detached" 0 \
    "$FP" --clean-env --overlay="$TD/w2ov-rem-upper" -0 -k 6.6.0-fastproot \
    -r "$TD/w2ov-lower" /w6_overlay_link_probe link-removed
[ "$(cat "$TD/w2ov-rem-upper/removed/dst" 2>/dev/null)" = "DATA" ] ||
    fail "wave2 linkat detached: upper dst content wrong"
[ "$(stat -c '%a' "$TD/w2ov-rem-upper/removed/dst" 2>/dev/null)" = "640" ] ||
    fail "wave2 linkat detached: upper dst mode wrong"
[ ! -e "$TD/w2ov-rem-upper/.fp-wh/removed/dst.wh" ] ||
    fail "wave2 linkat detached: destination whiteout not cleared"
[ "$(cat "$TD/w2ov-lower/removed/src")" = "DATA" ] ||
    fail "wave2 linkat detached: lower src mutated"
[ "$(cat "$TD/w2ov-lower/removed/dst")" = "ORIG" ] ||
    fail "wave2 linkat detached: lower dst mutated"
[ ! -e "$TD/w2ov-lower/removed/other" ] ||
    fail "wave2 linkat detached: link leaked into lower"
left=$(find "$TD/w2ov-rem-upper/removed" -maxdepth 1 -name '.fp-cu.*' 2>/dev/null | wc -l)
[ "$left" -eq 0 ] ||
    fail "wave2 linkat detached: temp sibling left behind"
[ ! -e "$TD/w2ov-lower/otdir/linked" ] ||
    fail "wave2 overlay O_TMPFILE: link leaked into lower"
mkdir -p "$TD/w2ov-upper2"
expect_rc "wave2 overlay O_TMPFILE lower-dir linkat" 0 \
    "$FP" --clean-env --overlay="$TD/w2ov-upper2" -0 -k 6.6.0-fastproot \
    -r "$TD/w2ov-lower" /w6_overlay_link_probe otmp-link
[ "$(cat "$TD/w2ov-lower/otdir/keep")" = "K" ] ||
    fail "wave2 overlay O_TMPFILE linkat: lower keep changed"
[ ! -e "$TD/w2ov-lower/otdir/linked" ] ||
    fail "wave2 overlay O_TMPFILE linkat: link leaked into lower"

