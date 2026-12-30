# openat(lower_dir, ".", O_TMPFILE|O_RDWR) materializes dir in upper so anonymous
# inode lives on upper fs; lower untouched.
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

# openat2(lower-dir, O_TMPFILE|O_RDONLY) is EINVAL before any lookup and must not
# materialize the lower-only directory (or a copy-up temp) in upper.
mkdir -p "$TD/w2ov-lower/ot2dir" "$TD/w2ov-ot2-upper"
printf 'K\n' > "$TD/w2ov-lower/ot2dir/keep"
cat > "$TD/neg_ov2_rdonly.c" <<EOF
$PRELUDE
struct ohow { unsigned long long flags, mode, resolve; };
void _start(void){
 struct ohow h;
 h.flags=020040000ULL; /* O_TMPFILE|O_RDONLY */
 h.mode=0600ULL; h.resolve=0;
 if (sc6(437,-100,(long)"/ot2dir",(long)&h,24,0,0)!=-22) ex(2);
 ex(0);
}
EOF
build_probe neg_ov2_rdonly "$TD/neg_ov2_rdonly.c"
cp "$TD/neg_ov2_rdonly" "$TD/w2ov-lower/neg_ov2_rdonly"
expect_rc "wave2 overlay openat2 O_TMPFILE|O_RDONLY EINVAL" 0 \
    "$FP" --clean-env --overlay="$TD/w2ov-ot2-upper" -0 -k 6.6.0-fastproot \
    -r "$TD/w2ov-lower" /neg_ov2_rdonly
[ ! -e "$TD/w2ov-ot2-upper/ot2dir" ] ||
    fail "wave2 openat2 O_TMPFILE|O_RDONLY: upper directory materialized"
[ "$(cat "$TD/w2ov-lower/ot2dir/keep")" = "K" ] ||
    fail "wave2 openat2 O_TMPFILE|O_RDONLY: lower keep changed"
# Control: O_TMPFILE|O_RDWR still succeeds and materializes the directory.
mkdir -p "$TD/w2ov-ot2-upper2"
cat > "$TD/neg_ov2_rdwr.c" <<EOF
$PRELUDE
struct ohow { unsigned long long flags, mode, resolve; };
void _start(void){
 struct ohow h;
 h.flags=020040002ULL; /* O_TMPFILE|O_RDWR */
 h.mode=0600ULL; h.resolve=0;
 long fd=sc6(437,-100,(long)"/ot2dir",(long)&h,24,0,0);
 if (fd<0) ex(2);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_ov2_rdwr "$TD/neg_ov2_rdwr.c"
cp "$TD/neg_ov2_rdwr" "$TD/w2ov-lower/neg_ov2_rdwr"
expect_rc "wave2 overlay openat2 O_TMPFILE|O_RDWR control" 0 \
    "$FP" --clean-env --overlay="$TD/w2ov-ot2-upper2" -0 -k 6.6.0-fastproot \
    -r "$TD/w2ov-lower" /neg_ov2_rdwr
[ -d "$TD/w2ov-ot2-upper2/ot2dir" ] ||
    fail "wave2 openat2 O_TMPFILE|O_RDWR: upper directory not materialized"
[ "$(cat "$TD/w2ov-lower/ot2dir/keep")" = "K" ] ||
    fail "wave2 openat2 O_TMPFILE|O_RDWR: lower keep changed"

# linkat AT_EMPTY_PATH on unlinked lower fd: copy to upper, clear dest whiteout, keep source removed.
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

