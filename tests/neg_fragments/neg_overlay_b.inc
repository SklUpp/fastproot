# Recreated (rmdir+mkdir) opaque dir and rename over stale whiteout: all ops
# work on upper objects; markers hide lower only.
mkdir -p "$LOWER/ocdir/sub"
printf 'OLD\n' > "$LOWER/ocdir/old"
printf 'SUB\n' > "$LOWER/ocdir/sub/oldsub"
mkdir -p "$LOWER/odest" "$LOWER/osrc" "$LOWER/osrc2"
printf 'O\n' > "$LOWER/odest/old"
printf 'N\n' > "$LOWER/osrc/f"
ln -s /etc/passwd "$LOWER/ocdir/olnkl" 2>/dev/null || true
mkdir -p "$LOWER/hdir" "$LOWER/qdst/sub" "$LOWER/qsrc/sub"
printf 'TGT\n' > "$LOWER/target.txt"
ln -s /target.txt "$LOWER/hdir/hlnk" 2>/dev/null || true
printf 'OSUB\n' > "$LOWER/qdst/sub/old"
printf 'ASUB\n' > "$LOWER/qsrc/sub/keep"
mkdir -p "$LOWER/vdirtest" "$LOWER/realb" "$LOWER/fdtest"
printf 'A\n' > "$LOWER/vdirtest/a"
printf 'B\n' > "$LOWER/vdirtest/b"
printf 'RC\n' > "$LOWER/realb/child"
ln -s realb "$LOWER/slink" 2>/dev/null || true
printf 'L\n' > "$LOWER/fdtest/file"
chmod 644 "$LOWER/fdtest/file"
mkdir -p "$LOWER/od2/sub" "$LOWER/rx"
printf 'OA\n' > "$LOWER/od2/a"
printf 'OS\n' > "$LOWER/od2/sub/old"
printf 'RA\n' > "$LOWER/rx/a"
python3 -c "import sys; sys.stdout.buffer.write(b''.join(bytes([i])*1048576 for i in range(20)))" > "$LOWER/big.bin"
touch -d @1000000000 "$LOWER/big.bin"
cat > "$TD/neg_opaque.c" <<EOF
$PRELUDE
struct de { unsigned long ino; long off; unsigned short reclen; unsigned char type; char name[]; };
static unsigned char g_st[256];
static char g_dbuf[512];
static int has_name(const char*p,int want){
 long fd=sc6(56,-100,(long)p,0x84000,0,0,0); /* O_RDONLY|O_DIRECTORY|O_CLOEXEC (aarch64) */
 if(fd<0) return -1;
 char *b=g_dbuf; long n;
 while((n=sc6(61,fd,(long)b,512,0,0,0))>0){
  long off=0;
  while(off+19<=n){
   struct de*d=(struct de*)(b+off);
   if(d->reclen<19||off+d->reclen>n) break;
   if(want<0){ if(d->name[0]&&d->name[0]!='.'){ sc6(57,fd,0,0,0,0,0); return 1; } }
   else if(d->name[0]==want) { sc6(57,fd,0,0,0,0,0); return 1; }
   off+=d->reclen;
  }
 }
 sc6(57,fd,0,0,0,0,0);
 return 0;
}
static long mkfile(const char*p,char c){
 long fd=sc6(56,-100,(long)p,0x241,0644,0,0); /* O_WRONLY|O_CREAT|O_TRUNC */
 if(fd<0) return fd;
 if(sc6(64,fd,(long)&c,1,0,0,0)!=1){ sc6(57,fd,0,0,0,0,0); return -1; }
 sc6(57,fd,0,0,0,0,0);
 return 0;
}
void _start(void){
#define st g_st
 /* rmdir+mkdir a lower dir: recreated dir is opaque */
 if(sc6(35,-100,(long)"/ocdir/sub/oldsub",0,0,0,0)!=0) ex(10);
 if(sc6(35,-100,(long)"/ocdir/old",0,0,0,0)!=0) ex(11);
 if(sc6(35,-100,(long)"/ocdir/olnkl",0,0,0,0)!=0) ex(15);
 if(sc6(35,-100,(long)"/ocdir/sub",0x200,0,0,0)!=0) ex(12);
 if(sc6(35,-100,(long)"/ocdir",0x200,0,0,0)!=0) ex(13);
 if(sc6(34,-100,(long)"/ocdir",0755,0,0,0)!=0) ex(14);
 /* P0-1: creation inside the recreated dir must succeed */
 if(mkfile("/ocdir/new",'N')!=0) ex(15);
 if(sc6(34,-100,(long)"/ocdir/sub2",0755,0,0,0)!=0) ex(16);
 if(mkfile("/ocdir/sub2/deep",'D')!=0) ex(17);
 if(rd1("/ocdir/new")!='N') ex(18);
 /* P0-2: upper files are listed; lower children stay hidden */
 if(has_name("/ocdir",'n')!=1) ex(19);
 if(has_name("/ocdir",'o')!=0) ex(20);
 if(has_name("/ocdir/sub2",'d')!=1) ex(21);
 /* hidden lower symlink must not be walked through */
 if(rd1("/ocdir/olnkl")>=0) ex(22);
 /* P0-3a: rename of an upper file inside opaque dir */
 if(sc6(79,-100,(long)"/ocdir/new",(long)st,0,0,0)!=0) ex(23);
 if(sc6(38,-100,(long)"/ocdir/new",-100,(long)"/ocdir/moved",0,0)!=0) ex(24);
 if(rd1("/ocdir/moved")!='N') ex(25);
 /* NOREPLACE must fail with EEXIST on existing upper file */
 if(sc6(276,-100,(long)"/ocdir/sub2/deep",-100,(long)"/ocdir/moved",1,0)!=-17) ex(26);
 /* EXCHANGE with upper file must succeed */
 if(sc6(276,-100,(long)"/ocdir/sub2/deep",-100,(long)"/ocdir/moved",2,0)!=0) ex(27);
 if(rd1("/ocdir/moved")!='D') ex(28);
 /* EXCHANGE swapped contents: sub2/deep now holds the other file */
 if(sc6(35,-100,(long)"/ocdir/sub2/deep",0,0,0,0)!=0) ex(29);
 if(sc6(35,-100,(long)"/ocdir/moved",0,0,0,0)!=0) ex(30);
 if(sc6(35,-100,(long)"/ocdir/old",0,0,0,0)!=-2) ex(33);
 /* rmdir of empty opaque dir works: all lower children are hidden */
 if(sc6(35,-100,(long)"/ocdir/sub2",0x200,0,0,0)!=0) ex(31);
 if(sc6(35,-100,(long)"/ocdir",0x200,0,0,0)!=0) ex(32);
 /* rename over a stale child whiteout: moved file wins everywhere;
  * first whiteout the lower /odest/old so its marker survives the rename */
 if(sc6(35,-100,(long)"/odest/old",0,0,0,0)!=0) ex(40);
 if(sc6(38,-100,(long)"/osrc",-100,(long)"/odest",0,0)!=0) ex(41);
 if(rd1("/odest/f")!='N') ex(42);
 if(has_name("/odest",'f')!=1) ex(43);
 if(rd1("/odest/old")>=0) ex(44);
 if(sc6(79,-100,(long)"/odest/f",(long)st,0,0,0)!=0) ex(45);
 if(sc6(35,-100,(long)"/odest/f",0,0,0,0)!=0) ex(46);
 /* the lower /odest/old stays deleted; second rename moves osrc2 in */
 if(sc6(35,-100,(long)"/odest/old",0,0,0,0)!=-2) ex(47);
 if(sc6(38,-100,(long)"/osrc2",-100,(long)"/odest",0,0)!=0) ex(48);
 if(sc6(79,-100,(long)"/odest/s",(long)st,0,0,0)!=0) ex(50);
 /* P0-1: a deleted/opaque-hidden lower symlink must not be followed on
  * the final component: reads/stat fail ENOENT, create lands in upper
  * and never touches the link target. */
 if(sc6(35,-100,(long)"/hdir/hlnk",0,0,0,0)!=0) ex(60);
 if(rd1("/hdir/hlnk")>=0) ex(61);
 if(sc6(79,-100,(long)"/hdir/hlnk",(long)st,0,0,0)<0){} else ex(62);
 if(mkfile("/hdir/hlnk",'X')!=0) ex(63);
 if(rd1("/hdir/hlnk")!='X') ex(64);
 if(rd1("/target.txt")!='T') ex(65);
 if(sc6(35,-100,(long)"/hdir/hlnk",0,0,0,0)!=0) ex(66);
 /* opaque-covered lower symlink: recreate /hdir opaque, same rule */
 if(sc6(35,-100,(long)"/hdir",0x200,0,0,0)!=0) ex(67);
 if(sc6(34,-100,(long)"/hdir",0755,0,0,0)!=0) ex(68);
 if(rd1("/hdir/hlnk")>=0) ex(69);
 if(mkfile("/hdir/hlnk",'Y')!=0) ex(70);
 if(rd1("/target.txt")!='T') ex(71);
 /* P0-2: creation inside a subdir moved by rename over a stale .wh:
  * upper/qdst/sub exists, so the stale marker must not hide children. */
 if(sc6(35,-100,(long)"/qdst/sub/old",0,0,0,0)!=0) ex(80);
 if(sc6(35,-100,(long)"/qdst/sub",0x200,0,0,0)!=0) ex(81);
 if(sc6(35,-100,(long)"/qdst",0x200,0,0,0)!=0) ex(82);
 if(sc6(38,-100,(long)"/qsrc",-100,(long)"/qdst",0,0)!=0) ex(83);
 if(mkfile("/qdst/sub/new",'Z')!=0) ex(84);
 if(rd1("/qdst/sub/new")!='Z') ex(85);
 if(sc6(79,-100,(long)"/qdst/sub/new",(long)st,0,0,0)!=0) ex(86);
 if(rd1("/qdst/sub/old")>=0) ex(87);
 if(sc6(35,-100,(long)"/qdst/sub/new",0,0,0,0)!=0) ex(88);
 /* P0: 100 plain-file opens must not exhaust g_vdirs; the merged
  * listing afterwards still filters the whiteouted "a". */
 if(sc6(35,-100,(long)"/vdirtest/a",0,0,0,0)!=0) ex(90);
 for(int i=0;i<100;i++){ if(sc6(56,-100,(long)"/vdirtest/b",0x80000,0,0,0)<0) ex(91); }
 for(int i=3;i<140;i++) sc6(57,i,0,0,0,0,0); /* close churn: stale slots must not block the listing */
 if(has_name("/vdirtest",'b')!=1) ex(92);
 if(has_name("/vdirtest",'a')!=0) ex(93);
 { long dfd=sc6(56,-100,(long)"/vdirtest",0x84000,0,0,0);
   if(dfd<0) ex(94);
   if(sc6(79,dfd,(long)"b",(long)st,0,0,0)!=0) ex(95);
   sc6(57,dfd,0,0,0,0,0); }
 if(sc6(35,-100,(long)"/vdirtest/b",0,0,0,0)!=0) ex(96);
 if(sc6(35,-100,(long)"/vdirtest",0x200,0,0,0)!=0) ex(97);
 /* P1: rename a dir over a lower symlink that was unlinked: the
  * symlink target's children must stay hidden under the moved dir. */
 if(sc6(35,-100,(long)"/slink",0,0,0,0)!=0) ex(100);
 if(sc6(34,-100,(long)"/sdir",0755,0,0,0)!=0) ex(101);
 if(mkfile("/sdir/new",'N')!=0) ex(102);
 if(sc6(38,-100,(long)"/sdir",-100,(long)"/slink",0,0)!=0) ex(103);
 if(rd1("/slink/new")!='N') ex(104);
 if(rd1("/slink/child")>=0) ex(105);
 if(has_name("/slink",'c')!=0) ex(106);
 if(sc6(79,-100,(long)"/slink/new",(long)st,0,0,0)!=0) ex(107);
 if(sc6(35,-100,(long)"/slink/new",0,0,0,0)!=0) ex(108);
 if(sc6(35,-100,(long)"/slink",0x200,0,0,0)!=0) ex(109);
 /* P0-1: opaque ancestor hides lower children, fresh fd and held fd. */
 { long hfd=sc6(56,-100,(long)"/od2",0x84000,0,0,0);
   if(hfd<0) ex(120);
   if(sc6(35,-100,(long)"/od2/a",0,0,0,0)!=0) ex(121);
   if(sc6(35,-100,(long)"/od2/sub/old",0,0,0,0)!=0) ex(122);
   if(sc6(35,-100,(long)"/od2/sub",0x200,0,0,0)!=0) ex(123);
   if(sc6(35,-100,(long)"/od2",0x200,0,0,0)!=0) ex(124);
   if(sc6(34,-100,(long)"/od2",0755,0,0,0)!=0) ex(125);
   { char *b=g_dbuf; long n; int found=0;
     while((n=sc6(61,hfd,(long)b,512,0,0,0))>0){
       long off=0;
       while(off+19<=n){ struct de*d=(struct de*)(b+off);
         if(d->reclen<19||off+d->reclen>n) break;
         if(d->name[0]=='a') found=1;
         off+=d->reclen; } }
     if(found) ex(126); }
   if(has_name("/od2",'a')!=0) ex(127);
   sc6(57,hfd,0,0,0,0,0); }
 /* P1-3: renameat ignores newdirfd for absolute newpath. */
 if(sc6(38,-100,(long)"/rx/a",-1,(long)"/rx/b",0,0)!=0) ex(130);
 { long rfd=sc6(56,-100,(long)"/rx/b",0x80000,0,0,0);
   if(rfd<0) ex(131);
   if(sc6(38,-100,(long)"/rx/b",rfd,(long)"/rx/c",0,0)!=0) ex(132);
   if(sc6(38,-100,(long)"/rx/c",rfd,(long)"rel",0,0)!=-20) ex(133);
   sc6(57,rfd,0,0,0,0,0); }
 /* P0-2/P1-1: >16MiB copy-up byte-exact (sha checked host-side);
    source mtime applied at copy-up before our append. */
 { long fd=sc6(56,-100,(long)"/big.bin",0x80002,0,0,0);
   if(fd<0) ex(140);
   if(sc6(80,fd,(long)st,0,0,0,0)!=0) ex(141);
   if(*(long*)((char*)st+88)!=1000000000) ex(142);
   if(*(long*)((char*)st+48)!=20*1048576) ex(143);
   if(sc6(62,fd,20*1048576,0,0,0,0)<0) ex(144);
   { char zc='Z';
     if(sc6(64,fd,(long)&zc,1,0,0,0)!=1) ex(145); }
   sc6(57,fd,0,0,0,0,0); }
 ex(0);
}
EOF
mkdir -p "$LOWER/osrc2"
printf 'S\n' > "$LOWER/osrc2/s"
build_probe neg_opaque "$TD/neg_opaque.c"
cp "$TD/neg_opaque" "$LOWER/neg_opaque"
expect_rc "opaque dir full lifecycle under overlay" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_opaque
EXP_SHA=$(python3 -c "import hashlib; h=hashlib.sha256(); [h.update(bytes([i])*1048576) for i in range(20)]; h.update(b'Z'); print(h.hexdigest())")
[ "$(sha256sum "$UPPER/big.bin" 2>/dev/null | cut -d' ' -f1)" = "$EXP_SHA" ] \
  || { echo "FAIL: big copy-up >16MiB sha256 mismatch"; exit 1; }

# copy-up carries user.* xattrs (best effort) and mirrors lower dir mode.
mkdir -p "$LOWER/rod0555"
printf 'cu\n' > "$LOWER/cux.bin"
chmod 644 "$LOWER/cux.bin"
printf 'L\n' > "$LOWER/rod0555/f"
chmod 644 "$LOWER/rod0555/f"
chmod 555 "$LOWER/rod0555"
HAS_X=0
if python3 -c 'import ctypes,sys
libc=ctypes.CDLL("libc.so")
sys.exit(0 if libc.syscall(5, sys.argv[1].encode(), b"user.fpcu", b"C", 1, 0)==0 else 1)' "$LOWER/cux.bin" 2>/dev/null; then
    HAS_X=1
fi
cat > "$TD/neg_cux.c" <<EOF
$PRELUDE
void _start(void){
 long fd=sc6(56,-100,(long)"/cux.bin",0x401,0,0,0); /* O_WRONLY|O_APPEND */
 if(fd<0) ex(10);
 if(sc6(64,fd,(long)"X",1,0,0,0)!=1) ex(11);
 sc6(57,fd,0,0,0,0,0);
 fd=sc6(56,-100,(long)"/rod0555/f",0x401,0,0,0);
 if(fd<0) ex(12);
 if(sc6(64,fd,(long)"X",1,0,0,0)!=1) ex(13);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_cux "$TD/neg_cux.c"
cp "$TD/neg_cux" "$LOWER/neg_cux"
expect_rc "copy-up dir-mode + xattr probe" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_cux
[ "$(stat -c %a "$UPPER/rod0555" 2>/dev/null)" = "555" ] \
  || { echo "FAIL: copy-up dir mode not mirrored (got $(stat -c %a "$UPPER/rod0555" 2>/dev/null))"; exit 1; }
[ "$(cat "$UPPER/rod0555/f")" = "$(printf 'L\nX')" ] ||
  { echo "FAIL: rod0555 file append lost"; exit 1; }
if [ "$HAS_X" = 1 ]; then
    python3 -c 'import ctypes,sys
libc=ctypes.CDLL("libc.so")
b=ctypes.create_string_buffer(16)
n=libc.syscall(8, sys.argv[1].encode(), b"user.fpcu", b, 16, 0)
sys.exit(0 if n==1 and b.raw[:1]==b"C" else 1)' "$UPPER/cux.bin" \
      || { echo "FAIL: copy-up did not carry user xattr"; exit 1; }
fi
chmod 755 "$LOWER/rod0555" "$UPPER/rod0555" 2>/dev/null || true

# fd-based mutations on O_RDONLY lower fd copy up, never touch lower.
cat > "$TD/neg_fdmut1.c" <<EOF
$PRELUDE
static long g_ts[4] = {1000000000,0,1000000000,0};
void _start(void){
 long fd=sc6(56,-100,(long)"/fdtest/file",0x80000,0,0,0);
 if(fd<0) ex(10);
 if(sc6(52,fd,0600,0,0,0,0)!=0) ex(11);                        /* fchmod */
 if(sc6(88,fd,(long)"",(long)g_ts,0x1000,0,0)!=0) ex(12);     /* utimensat AT_EMPTY_PATH */
 if(sc6(7,fd,(long)"user.fpmark",(long)"V1",2,0,0)!=0) ex(13); /* fsetxattr */
 if(sc6(55,fd,-1,-1,0,0,0)!=0) ex(14);                         /* fchown no-op ids */
 if(sc6(37,fd,(long)"",-100,(long)"/fdtest/linked",0x1000,0)!=0) ex(15); /* linkat AT_EMPTY_PATH */
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_fdmut1 "$TD/neg_fdmut1.c"
cp "$TD/neg_fdmut1" "$LOWER/neg_fdmut1"
LM=$(stat -c %Y "$LOWER/fdtest/file")
expect_rc "fd mutations copy up from lower" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_fdmut1
[ "$(stat -c %a "$LOWER/fdtest/file")" = "644" ] || { echo "FAIL: lower mode mutated via fd"; exit 1; }
[ "$(stat -c %Y "$LOWER/fdtest/file")" = "$LM" ] || { echo "FAIL: lower mtime mutated via fd"; exit 1; }
python3 -c 'import os,sys
try:
    sys.exit(1 if os.listxattr(sys.argv[1]) else 0)
except Exception:
    sys.exit(0)' "$LOWER/fdtest/file" \
  || { echo "FAIL: lower xattr mutated via fd"; exit 1; }
# With -L upper source may be .fp.l2s.* symlink (relative or abs): resolve for host checks.
_upfile="$UPPER/fdtest/file"
if [ -L "$_upfile" ]; then
    _uptgt=$(readlink -f "$_upfile") && _upfile="$_uptgt"
fi
[ "$(stat -c %a "$_upfile")" = "600" ] || { echo "FAIL: upper mode not 600"; exit 1; }
[ "$(stat -c %Y "$_upfile")" = "1000000000" ] || { echo "FAIL: upper mtime wrong"; exit 1; }
python3 -c 'import os,sys
try:
    sys.exit(0 if os.getxattr(sys.argv[1],"user.fpmark")==b"V1" else 1)
except AttributeError:
    sys.exit(0)
except OSError:
    sys.exit(1)' "$_upfile" \
  || { echo "FAIL: upper xattr missing"; exit 1; }
[ "$(stat -c %i "$LOWER/fdtest/file")" != "$(stat -c %i "$_upfile")" ] \
  || { echo "FAIL: linkat linked lower inode into upper"; exit 1; }
cat > "$TD/neg_fdmut2.c" <<EOF
$PRELUDE
static unsigned char g_st2[256];
static char g_xv[16];
void _start(void){
 if(sc6(79,-100,(long)"/fdtest/file",(long)g_st2,0,0,0)!=0) ex(20);
 { unsigned int md; __builtin_memcpy(&md,g_st2+16,4); if((md&07777)!=0600) ex(21); }
 if(rd1("/fdtest/file")!='L') ex(22);
 if(rd1("/fdtest/linked")!='L') ex(23);
 { long xn=sc6(8,(long)"/fdtest/file",(long)"user.fpmark",(long)g_xv,16,0,0);
   if(xn!=2||g_xv[0]!='V'||g_xv[1]!='1') ex(29); }
 if(sc6(38,-100,(long)"/fdtest/file",-100,(long)"/fdtest/file2",0,0)!=0) ex(24);
 if(rd1("/fdtest/file2")!='L') ex(25);
 if(sc6(35,-100,(long)"/fdtest/file2",0,0,0,0)!=0) ex(26);
 if(sc6(35,-100,(long)"/fdtest/linked",0,0,0,0)!=0) ex(27);
 if(sc6(35,-100,(long)"/fdtest",0x200,0,0,0)!=0) ex(28);
 ex(0);
}
EOF
build_probe neg_fdmut2 "$TD/neg_fdmut2.c"
cp "$TD/neg_fdmut2" "$LOWER/neg_fdmut2"
expect_rc "fdmut upper lifecycle" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_fdmut2
[ ! -e "$LOWER/fdtest/file2" ] && [ "$(cat "$LOWER/fdtest/file")" = "L" ] \
  || { echo "FAIL: lower fdtest tree changed"; exit 1; }

# P40: fake_id0 fchown/fchownat skip copy-up under --overlay; whiteout ENOENT
# and ro-bind EROFS preserved; without -0 fchown still copy-ups.
mkdir -p "$LOWER/p40own" "$TD/roown"
printf 'L\n' > "$LOWER/p40own/lower"
printf 'G\n' > "$LOWER/p40own/gone"
printf 'N\n' > "$LOWER/p40own/norm"
printf 'C\n' > "$LOWER/p40own/ucopy"
printf 'R\n' > "$TD/roown/f"
chmod 644 "$LOWER/p40own/lower" "$LOWER/p40own/gone" \
          "$LOWER/p40own/norm" "$LOWER/p40own/ucopy" "$TD/roown/f"
cat > "$TD/neg_p40own.c" <<EOF
$PRELUDE
void _start(void){
 long fd;
 fd=sc6(56,-100,(long)"/p40own/lower",0,0,0,0);
 if(fd<0) ex(10);
 if(sc6(55,fd,-1,-1,0,0,0)!=0) ex(11);              /* fchown */
 sc6(57,fd,0,0,0,0,0);
 if(sc6(54,-100,(long)"/p40own/lower",-1,-1,0,0)!=0) ex(12); /* fchownat path */
 fd=sc6(56,-100,(long)"/p40own/lower",0,0,0,0);
 if(fd<0) ex(13);
 if(sc6(54,fd,(long)"",-1,-1,0x1000,0)!=0) ex(14);  /* AT_EMPTY_PATH */
 sc6(57,fd,0,0,0,0,0);
 fd=sc6(56,-100,(long)"/p40own/gone",0,0,0,0);
 if(fd<0) ex(15);
 if(sc6(35,-100,(long)"/p40own/gone",0,0,0,0)!=0) ex(16);
 if(sc6(54,fd,(long)"",-1,-1,0x1000,0)!=-2) ex(17);
 if(sc6(55,fd,-1,-1,0,0,0)!=-2) ex(18);
 sc6(57,fd,0,0,0,0,0);
 if(sc6(54,-100,(long)"/p40own/gone",-1,-1,0,0)!=-2) ex(19);
 fd=sc6(56,-100,(long)"/roown/f",0,0,0,0);
 if(fd<0) ex(20);
 if(sc6(55,fd,0,0,0,0,0)!=-30) ex(21);
 if(sc6(54,fd,(long)"",0,0,0x1000,0)!=-30) ex(22);
 sc6(57,fd,0,0,0,0,0);
 if(sc6(54,-100,(long)"/roown/f",0,0,0,0)!=-30) ex(23);
 /* Upper-only file created in guest then unlinked: deleted fd -> ENOENT. */
 fd=sc6(56,-100,(long)"/p40own/uup",0x241,0644,0,0);
 if(fd<0) ex(24);
 if(sc6(64,fd,(long)"U",1,0,0,0)!=1) ex(25);
 if(sc6(35,-100,(long)"/p40own/uup",0,0,0,0)!=0) ex(26);
 if(sc6(55,fd,-1,-1,0,0,0)!=-2) ex(27);
 if(sc6(54,fd,(long)"",-1,-1,0x1000,0)!=-2) ex(28);
 sc6(57,fd,0,0,0,0,0);
 /* Copied-up upper-backed fd unlinked: strip " (deleted)" before marker check. */
 fd=sc6(56,-100,(long)"/p40own/ucopy",1,0,0,0);
 if(fd<0) ex(29);
 sc6(57,fd,0,0,0,0,0);
 fd=sc6(56,-100,(long)"/p40own/ucopy",0,0,0,0);
 if(fd<0) ex(30);
 if(sc6(35,-100,(long)"/p40own/ucopy",0,0,0,0)!=0) ex(31);
 if(sc6(55,fd,-1,-1,0,0,0)!=-2) ex(32);
 if(sc6(54,fd,(long)"",-1,-1,0x1000,0)!=-2) ex(33);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_p40own "$TD/neg_p40own.c"
cp "$TD/neg_p40own" "$LOWER/neg_p40own"
expect_rc "P40 fchown fake_id0 no copy-up + whiteout ENOENT + ro EROFS" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot \
    -r "$LOWER" -b "$TD/roown:/roown:ro" /neg_p40own
[ ! -e "$UPPER/p40own/lower" ] ||
    fail "P40 -0 fchown(fd) copied up lower-only file"
[ ! -e "$UPPER/p40own/gone" ] ||
    fail "P40 -0 fchownat copied up whiteouted file"
[ ! -e "$UPPER/p40own/uup" ] ||
    fail "P40 -0 deleted upper file still present"
[ ! -e "$UPPER/p40own/ucopy" ] ||
    fail "P40 -0 deleted copied-up file still present"
[ -f "$UPPER/.fp-wh/p40own/gone.wh" ] ||
    fail "P40 whiteout marker missing after unlink"
[ "$(stat -c %a "$LOWER/p40own/lower")" = "644" ] ||
    fail "P40 -0 fchown mutated lower mode"

cat > "$TD/neg_p40own_cu.c" <<EOF
$PRELUDE
void _start(void){
 long fd=sc6(56,-100,(long)"/p40own/norm",0,0,0,0);
 if(fd<0) ex(10);
 if(sc6(55,fd,-1,-1,0,0,0)!=0) ex(11);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_p40own_cu "$TD/neg_p40own_cu.c"
cp "$TD/neg_p40own_cu" "$LOWER/neg_p40own_cu"
expect_rc "P40 fchown without -0 still copy-ups" 0 \
    "$FP" --clean-env --overlay="$UPPER" -k 6.6.0-fastproot \
    -r "$LOWER" /neg_p40own_cu
[ -f "$UPPER/p40own/norm" ] ||
    fail "P40 fchown without -0 did not copy up lower-only file"

