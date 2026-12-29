# ---------------------------------------------------------------- neg_ov
cat > "$TD/neg_ov.c" <<EOF
$PRELUDE
struct ohow { unsigned long long flags, mode; unsigned resolve, pad; };
void _start(void){
 struct ohow h; long fd, r;
 char buf[16];
 /* openat2 write-create under overlay must copy up */
 h.flags=1|0x40; h.mode=0644; h.resolve=0; h.pad=0;
 fd=sc6(437,-100,(long)"/etc/ov2",(long)&h,sizeof h,0,0);
 if(fd<0) ex(10);
 if(sc6(64,fd,(long)"ok",2,0,0,0)!=2) ex(11);
 sc6(57,fd,0,0,0,0,0);
 if(rd1("/etc/ov2")!='o') ex(12);
 /* O_EXCL on lower-existing -> EEXIST */
 h.flags=1|0x40|0x80; h.mode=0644;
 r=sc6(437,-100,(long)"/etc/ovtest",(long)&h,sizeof h,0,0);
 if(r!=-17) ex(13);
 /* unlink lower-only, then chmod must not resurrect */
 if(sc6(35,-100,(long)"/etc/ovtest",0,0,0,0)!=0) ex(14);
 if(sc6(56,-100,(long)"/etc/ovtest",0,0,0,0)!=-2) ex(15);
 if(sc6(53,-100,(long)"/etc/ovtest",0644,0,0,0)!=-2) ex(16);
 if(sc6(56,-100,(long)"/etc/ovtest",0,0,0,0)!=-2) ex(17);
 /* O_EXCL create on whiteouted path succeeds (empty) */
 h.flags=1|0x40|0x80;
 fd=sc6(437,-100,(long)"/etc/ovtest",(long)&h,sizeof h,0,0);
 if(fd<0) ex(18);
 sc6(57,fd,0,0,0,0,0);
 fd=sc6(56,-100,(long)"/etc/ovtest",1,0,0,0); /* O_WRONLY */
 if(fd<0) ex(19);
 if(sc6(46,fd,0,0,0,0,0)!=0) ex(20);
 sc6(57,fd,0,0,0,0,0);
 if(sc6(63,fd,(long)buf,1,0,0,0)!=-9) ex(21); /* closed fd */
 /* EISDIR without AT_REMOVEDIR */
 if(sc6(35,-100,(long)"/etc",0,0,0,0)!=-21) ex(22);
 if(rd1("/etc/alpine-release")!='b') ex(23);
 /* ENOTEMPTY rmdir of merged dir */
 if(sc6(35,-100,(long)"/etc",0x200,0,0,0)!=-39) ex(24);
 /* rename whiteouted source -> ENOENT */
 if(sc6(35,-100,(long)"/etc/wsrc",0,0,0,0)!=0) ex(25);
 if(sc6(38,-100,(long)"/etc/wsrc",-100,(long)"/etc/wsrc2",0,0)!=-2) ex(26);
 /* rename onto whiteouted dest succeeds */
 if(sc6(35,-100,(long)"/etc/wdest",0,0,0,0)!=0) ex(27);
 if(sc6(38,-100,(long)"/etc/ov2",-100,(long)"/etc/wdest",0,0)!=0) ex(28);
 if(rd1("/etc/wdest")!='o') ex(29);
 if(sc6(56,-100,(long)"/etc/ov2",0,0,0,0)!=-2) ex(30);
 /* truncate whiteouted -> ENOENT, still gone */
 if(sc6(45,(long)"/etc/wsrc",0,0,0,0,0)!=-2) ex(31);
 if(sc6(56,-100,(long)"/etc/wsrc",0,0,0,0)!=-2) ex(32);
 /* positive control */
 if(rd1("/etc/alpine-release")!='b') ex(33);
 ex(0);
}
EOF
build_probe neg_ov "$TD/neg_ov.c"
cp "$TD/neg_ov" "$LOWER/neg_ov"
expect_rc "overlay openat2/whiteout" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_ov
[ "$(hash_of "$LOWER/etc/ovtest")" = "$LOWER_HASH_BEFORE" ] ||
    fail "overlay mutated the lower tree (ovtest hash changed)"
ok "lower tree untouched by overlay writes"

# ---------------------------------------------------------------- neg_ov2
# link/rename under --overlay: lower-only source must be copied up before
# the host operation, creation destinations use mode 10 (whiteout-only
# name linkable, lower-existing name EEXIST), NOREPLACE/EXCHANGE decide on
# the merged view, and directory copy-up must skip whiteouted children.
printf 'L\n' > "$LOWER/etc/lsrc"
printf 'M\n' > "$LOWER/etc/lsrc2"
printf 'V\n' > "$LOWER/etc/victim"
printf 'W\n' > "$LOWER/etc/wdest2"
mkdir -p "$LOWER/tree"
printf 'a\n' > "$LOWER/tree/a"
printf 'b\n' > "$LOWER/tree/b"
mkdir -p "$LOWER/mix" "$UPPER/mix"
printf 'A\n' > "$LOWER/mix/a"
printf 'LOW\n' > "$LOWER/mix/b"
printf 'UP\n' > "$UPPER/mix/b"
mkdir -p "$LOWER/donly" "$LOWER/dfull" "$LOWER/dempty"
printf 'f\n' > "$LOWER/donly/f"
printf 'x\n' > "$LOWER/dfull/x"
printf 'F\n' > "$LOWER/fonly"
mkdir -p "$LOWER/mode1" "$UPPER/mode1"
printf 'F\n' > "$LOWER/mode1/f"
printf 'G\n' > "$UPPER/mode1/g"
mkdir -p "$LOWER/od" "$LOWER/ra" "$LOWER/rb"
printf 'A\n' > "$LOWER/od/a"
printf 'B\n' > "$LOWER/od/b"
printf 'NEW\n' > "$LOWER/ra/f"
printf 'OLD\n' > "$LOWER/rb/f"
chmod 0500 "$UPPER/mode1"
_deep="$LOWER/deep"; for _i in $(seq 1 20); do _deep="$_deep/d$_i"; done
mkdir -p "$_deep"
printf 'z\n' > "$_deep/leaf"
LSRC_HASH_BEFORE=$(hash_of "$LOWER/etc/lsrc")
TREEA_HASH_BEFORE=$(hash_of "$LOWER/tree/a")
cat > "$TD/neg_ov2.c" <<EOF
$PRELUDE
static long mkfile(const char*p,char c){
 long fd=sc6(56,-100,(long)p,1|0x40|0x80,0644,0,0);
 if(fd<0) return fd;
 long r=sc6(64,fd,(long)&c,1,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 return r==1 ? 0 : -1;
}
void _start(void){
 /* link lower-only source: must copy up, then hardlink in upper */
 if(sc6(37,-100,(long)"/etc/lsrc",-100,(long)"/etc/ldst",0,0)!=0) ex(10);
 if(rd1("/etc/ldst")!='L') ex(11);
 /* link onto a lower-existing name: EEXIST, both trees unchanged */
 if(sc6(37,-100,(long)"/etc/lsrc",-100,(long)"/etc/lsrc2",0,0)!=-17) ex(12);
 /* renameat2 NOREPLACE onto lower-only destination: EEXIST */
 if(mkfile("/etc/newsrc",'N')!=0) ex(13);
 if(sc6(276,-100,(long)"/etc/newsrc",-100,(long)"/etc/lsrc2",1,0)!=-17) ex(14);
 if(rd1("/etc/lsrc2")!='M') ex(15);
 if(rd1("/etc/newsrc")!='N') ex(16);
 /* link onto a whiteouted name: succeeds and clears the whiteout */
 if(sc6(35,-100,(long)"/etc/victim",0,0,0,0)!=0) ex(17);
 if(sc6(37,-100,(long)"/etc/lsrc",-100,(long)"/etc/victim",0,0)!=0) ex(18);
 if(rd1("/etc/victim")!='L') ex(19);
 /* NOREPLACE onto a whiteouted name: succeeds */
 if(sc6(35,-100,(long)"/etc/wdest2",0,0,0,0)!=0) ex(20);
 if(sc6(276,-100,(long)"/etc/newsrc",-100,(long)"/etc/wdest2",1,0)!=0) ex(21);
 if(rd1("/etc/wdest2")!='N') ex(22);
 /* EXCHANGE two lower-only files: contents swap, lower untouched */
 if(sc6(276,-100,(long)"/etc/lsrc",-100,(long)"/etc/lsrc2",2,0)!=0) ex(23);
 if(rd1("/etc/lsrc")!='M') ex(24);
 if(rd1("/etc/lsrc2")!='L') ex(25);
 /* EXCHANGE onto a nonexistent destination: ENOENT */
 if(sc6(276,-100,(long)"/etc/lsrc",-100,(long)"/etc/ghost",2,0)!=-2) ex(26);
 /* plain rename of a lower-only file: source copied up first */
 if(sc6(38,-100,(long)"/etc/lsrc2",-100,(long)"/etc/moved",0,0)!=0) ex(27);
 if(rd1("/etc/moved")!='L') ex(28);
 if(sc6(56,-100,(long)"/etc/lsrc2",0,0,0,0)!=-2) ex(29);
 /* directory copy-up must not resurrect a whiteouted child */
 if(sc6(35,-100,(long)"/tree/a",0,0,0,0)!=0) ex(30);
 if(sc6(38,-100,(long)"/tree",-100,(long)"/tree2",0,0)!=0) ex(31);
 if(sc6(56,-100,(long)"/tree2/a",0,0,0,0)!=-2) ex(32);
 if(rd1("/tree2/b")!='b') ex(33);
 /* mixed dir rename: upper /mix exists with its own b; the lower-only a
  * must be merge-copied before the host rename, upper content wins. */
 if(sc6(38,-100,(long)"/mix",-100,(long)"/mix2",0,0)!=0) ex(34);
 if(rd1("/mix2/a")!='A') ex(35);
 if(rd1("/mix2/b")!='U') ex(36);
 /* type conflicts against a lower-only destination: mode 11 must not
  * let the host rename shadow the lower object unchecked. */
 if(sc6(38,-100,(long)"/fonly",-100,(long)"/donly",0,0)!=-21) ex(37);
 if(sc6(38,-100,(long)"/donly",-100,(long)"/fonly",0,0)!=-20) ex(38);
 if(sc6(38,-100,(long)"/donly",-100,(long)"/dfull",0,0)!=-39) ex(39);
 if(sc6(38,-100,(long)"/donly",-100,(long)"/dempty",0,0)!=0) ex(40);
 if(rd1("/dempty/f")!='f') ex(41);
 /* deep tree rename: copy recursion under the altstack guard page */
 if(sc6(38,-100,(long)"/deep",-100,(long)"/deep2",0,0)!=0) ex(42);
 if(rd1("/deep2/d1/d2/d3/d4/d5/d6/d7/d8/d9/d10/d11/d12/d13/d14/d15/d16/d17/d18/d19/d20/leaf")!='z') ex(43);
 /* self-rename of a non-empty directory is a no-op success (not
  * ENOTEMPTY from the merged-view destination check) */
 if(sc6(38,-100,(long)"/dfull",-100,(long)"/dfull",0,0)!=0) ex(44);
 if(sc6(38,-100,(long)"/mix2",-100,(long)"/mix2",0,0)!=0) ex(45);
 if(rd1("/mix2/a")!='A') ex(46);
 /* mixed rename where the pre-existing upper dir is read-only (0500):
  * merge-copy of the lower-only child must succeed (temporary +w)
  * and the upper dir mode must survive (harness checks %a). */
 if(sc6(38,-100,(long)"/mode1",-100,(long)"/mode2",0,0)!=0) ex(47);
 if(rd1("/mode2/f")!='F') ex(48);
 if(rd1("/mode2/g")!='G') ex(49);
 /* rename a dir away + mkdir the same path: the recreated dir is
  * opaque, its former lower children must not resurrect (no per-child
  * whiteouts exist in this sequence to mask a missing opaque marker) */
 if(sc6(38,-100,(long)"/od",-100,(long)"/odx",0,0)!=0) ex(50);
 if(rd1("/odx/a")!='A') ex(51);
 if(sc6(34,-100,(long)"/od",0755,0,0,0)!=0) ex(52);
 if(rd1("/od/a")>=0) ex(53);
 if(rd1("/od/b")>=0) ex(54);
 /* rename over a dir whose child was whiteouted: the moved upper
  * child wins over the stale destination whiteout marker */
 if(sc6(35,-100,(long)"/rb/f",0,0,0,0)!=0) ex(56);
 if(sc6(38,-100,(long)"/ra",-100,(long)"/rb",0,0)!=0) ex(57);
 if(rd1("/rb/f")!='N') ex(58);
 ex(0);
}
EOF
build_probe neg_ov2 "$TD/neg_ov2.c"
cp "$TD/neg_ov2" "$LOWER/neg_ov2"
expect_rc "overlay link/rename copy-up" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_ov2
[ "$(stat -c %a "$UPPER/mode2" 2>/dev/null)" = "500" ] ||
    fail "upper dir mode overwritten by lower mode on merge rename (mode2)"
chmod 0755 "$UPPER/mode2" 2>/dev/null || true
chmod 0755 "$UPPER/mode1" 2>/dev/null || true
[ "$(hash_of "$LOWER/etc/lsrc")" = "$LSRC_HASH_BEFORE" ] ||
    fail "link/rename mutated lower lsrc"
[ "$(hash_of "$LOWER/tree/a")" = "$TREEA_HASH_BEFORE" ] ||
    fail "tree copy-up mutated lower tree/a"
_ldst="$UPPER/etc/ldst"
if [ -L "$_ldst" ]; then
    # -L same-dir targets are relative (./.fp.l2s.*): resolve on the host
    _ldst=$(readlink -f "$_ldst") || _ldst="$UPPER/etc/ldst"
fi
[ "$(cat "$_ldst" 2>/dev/null)" = "L" ] ||
    fail "upper ldst missing/wrong after lower link"
ok "lower tree untouched by link/rename"

