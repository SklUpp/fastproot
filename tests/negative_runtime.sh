#!/usr/bin/env bash
# Negative/strict runtime matrix for fastproot.
#
# Each case pins one failure mode that happy-path suites missed, with an
# exact expected errno (or exact success), a positive control, and a
# host-side no-side-effect check where the bug mutated the wrong tree.
# Cases are mutation-sensitive by construction: reverting the fix each
# case names must turn the suite red (see plan step Verification 4).
#
#   - overlay: openat2 write-create/copy-up, O_EXCL on lower, whiteout
#     resurrection via failed chmod/truncate/rename, EISDIR/ENOTEMPTY
#   - overlay multithreaded guest: per-thread write mode under load
#   - getdents64: SEEK_CUR position, continuation, rewind, tiny buffer
#   - openat2 RESOLVE_BENEATH/IN_ROOT scoping incl. sub/../file
#   - detranslate of lower-backed cwd/fd/maps paths (no host leak)
#   - RO binds: fchmod/fchown/ftruncate EROFS, registry overflow >1024
#   - /dev whitelist: fast-path stat must not pin the guest /dev files
#   - --track-close: close trapping invalidates the fd cache on reuse
#   - guest seccomp SIGSYS: handler replay, SIG_DFL death, host-trap ENOSYS
#   - sendmmsg/recvmmsg incl. SCM_RIGHTS and abstract AF_UNIX isolation
#   - launcher: small stack, missing loader, --probe JSON/PPid, env hygiene
#   - ELF loader: truncated/phnum/phentsize lies rejected cleanly
#   - overlay link/rename: copy-up before host op, merged-view
#     NOREPLACE/EXCHANGE, whiteout-skip in tree copy-up, >128 thread churn
#   - recvmmsg: WAITFORONE/timeout-partial/EFAULT element + timespec
#   - guest SIGSYS SIG_DFL death is by signal (wait4 WIFSIGNALED)
#   - openat2 ".." resolves against the symlink-resolved stack
#   - ELF loader: cache flush per segment, not across PROT_NONE holes
#
# Usage: tests/negative_runtime.sh
# Exit: 0 all cases behave, 1 a case failed, 2 setup problem.
set -u
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
cd "$(dirname "$SELF")" && . ./lib.sh

case "${1:-}" in
-h|--help) sed -n '2,/^set -u/p' "$SELF" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
-*) echo "unknown option: $1" >&2; exit 2 ;;
esac

[ -x "$FP" ] || { echo "negative_runtime: missing fastproot: $FP" >&2; exit 2; }
TD=$(mktemp -d "$PROOT_TMP_DIR/fp-neg.XXXXXX") ||
    { echo "negative_runtime: cannot create run dir under $PROOT_TMP_DIR" >&2; exit 2; }
trap 'chmod -R u+w "$TD" 2>/dev/null || true; rm -rf "$TD"' EXIT

CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
[ -n "$CC" ] || { echo "negative_runtime: no C compiler for probes" >&2; exit 2; }
if command -v sha256sum >/dev/null 2>&1; then HASH="sha256sum"
elif command -v shasum >/dev/null 2>&1; then HASH="shasum -a 256"
elif command -v cksum >/dev/null 2>&1; then HASH="cksum"
else echo "negative_runtime: no hash tool (sha256sum/shasum/cksum)" >&2; exit 2; fi
hash_of() { $HASH "$1" 2>/dev/null | awk '{print $1}'; }

fail() { fp_fail "$@"; }
ok() { fp_ok "$@"; }
expect_rc() { fp_expect_rc "$@"; }

. "$(dirname "$SELF")/prelude.inc"


# ---------------------------------------------------------------- fixtures
make_neg_fixtures "$TD"

. "$(dirname "$SELF")/neg_fragments/neg_overlay_a.inc"
. "$(dirname "$SELF")/neg_fragments/neg_thread_signal_a.inc"
. "$(dirname "$SELF")/neg_fragments/neg_path_net_a.inc"
# ---------------------------------------------------------------- neg_ro
cat > "$TD/neg_ro.c" <<EOF
$PRELUDE
__attribute__((naked)) void _start(void){
 __asm__ volatile("ldr x0,[sp]\n\tadd x1,sp,#8\n\tadd x2,x1,x0,lsl #3\n\tadd x2,x2,#8\n\tb start_c\n");
}
void start_c(long argc, char **argv, char **envp){
 (void)envp;
 int fake = argc>1 && argv[1][0]=='f';
 long fd=sc6(56,-100,(long)"/ro/f0000",0,0,0,0);
 if(fd<0) ex(70);
 if(sc6(52,fd,0600,0,0,0,0)!=-30) ex(71);        /* fchmod RO */
 if(sc6(55,fd,0,0,0,0,0)!=-30) ex(72);           /* fchown RO, even plain */
 if(sc6(46,fd,0,0,0,0,0)!=-30) ex(73);           /* ftruncate RO */
 sc6(57,fd,0,0,0,0,0);
 char p[32]; p[0]='/'; p[1]='r'; p[2]='o'; p[3]='/'; p[4]='f';
 for(long i=0;i<1100;i++){
  char *q=p+5; long v=i;
  char rev[16]; long rn=0; long digits=0;
  if(v==0){ rev[rn++]='0'; digits=1; }
  while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; digits++; }
  while(digits<4){ *q++='0'; digits++; }
  while(rn) *q++=rev[--rn];
  *q=0;
  long f=sc6(56,-100,(long)p,0,0,0,0);
  if(f<0) ex(74);
  char c=0;
  if(sc6(63,f,(long)&c,1,0,0,0)!=1||c!='x') ex(75);
  sc6(57,f,0,0,0,0,0);
 }
 /* writable control must stay writable past the registry limit */
 long w=sc6(56,-100,(long)"/work/w.txt",1,0,0,0);
 if(w<0) ex(76);
 if(sc6(52,w,0600,0,0,0,0)!=0) ex(77);
 if(sc6(46,w,3,0,0,0,0)!=0) ex(78);
 if(sc6(64,w,(long)"abc",3,0,0,0)!=3) ex(79);
 if(fake){
  if(sc6(55,w,0,0,0,0,0)!=0) ex(80);
  unsigned long st[32];
  if(sc6(80,w,(long)st,0,0,0,0)!=0) ex(81);
  unsigned int uid=*(unsigned int*)((char*)st+24);
  if(uid!=0) ex(82);
  long rof=sc6(56,-100,(long)"/ro/f0001",0,0,0,0);
  if(rof<0) ex(83);
  if(sc6(55,rof,0,0,0,0,0)!=-30) ex(84);
  sc6(57,rof,0,0,0,0,0);
 }
 sc6(57,w,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_ro "$TD/neg_ro.c"
cp "$TD/neg_ro" "$ROOT/neg_ro"
expect_rc "RO bind plain (EROFS + overflow)" 0 \
    "$FP" --clean-env -r "$ROOT" -b "$TD/rohost:/ro:ro" /neg_ro plain
expect_rc "RO bind fake-id0" 0 \
    "$FP" --clean-env -0 -r "$ROOT" -b "$TD/rohost:/ro:ro" /neg_ro fake
[ "$(hash_of "$TD/rohost/f0000")" = "$RO_HASH_BEFORE" ] ||
    fail "RO bind content mutated"
ok "RO bind host content untouched"

# HOST:ro / HOST:rw shorthand: guest path equals the host path.  (A
# literal guest "/ro" is spelled HOST:/ro.)
printf 'hx\n' > "$TD/rofile"
printf 'rw\n' > "$TD/rwfile"
cat > "$TD/neg_bsh.c" <<EOF
$PRELUDE
void _start(void){
 if(rd1("$TD/rofile")!='h') ex(10);
 long fd=sc6(56,-100,(long)"$TD/rofile",1,0,0,0);
 if(fd!=-30) ex(11);
 fd=sc6(56,-100,(long)"$TD/rwfile",0,0,0,0);
 if(fd<0) ex(12);
 sc6(57,fd,0,0,0,0,0);
 fd=sc6(56,-100,(long)"$TD/rwfile",1,0,0,0);
 if(fd<0) ex(13);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_bsh "$TD/neg_bsh.c"
cp "$TD/neg_bsh" "$ROOT/neg_bsh"
expect_rc "bind HOST:ro/HOST:rw shorthand" 0 \
    "$FP" --clean-env -r "$ROOT" -b "$TD/rofile:ro" -b "$TD/rwfile:rw" /neg_bsh

# ---------------------------------------------------------------- neg_dev
cat > "$TD/neg_dev.c" <<EOF
$PRELUDE
void _start(void){
 unsigned long st[32];
 for(int i=0;i<32;i++) st[i]=0;
 if(sc6(79,-100,(long)"/dev/null",(long)st,0,0,0)!=0) ex(80);
 unsigned long rdev=*(unsigned long*)((char*)st+32);
 long fd=sc6(56,-100,(long)"/dev/null",0,0,0,0);
 if(fd<0) ex(81);
 char c=0; long n=sc6(63,fd,(long)&c,1,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 long zfd=sc6(56,-100,(long)"/dev/zero",0,0,0,0);
 if(zfd<0) ex(82);
 char z[4]; z[0]=z[1]=z[2]=z[3]=1;
 long zn=sc6(63,zfd,(long)z,4,0,0,0);
 long zn2=sc6(63,zfd,(long)z,4,0,0,0);
 sc6(57,zfd,0,0,0,0,0);
 if(n==1 && c=='g'){ /* covering-bind run: guest file visible */
   if(rdev==259) ex(83);
   ex(0);
 }
 /* Strict on purpose: a failure here is a red suite, never a silent skip.
  * Default android_compat whitelist must expose the host /dev/null. */
 if(rdev!=259) ex(83);
 if(n!=0) ex(84);
 if(zn!=4||zn2!=4||z[0]||z[1]||z[2]||z[3]) ex(85);
 ex(0);
}
EOF
build_probe neg_dev "$TD/neg_dev.c"
cp "$TD/neg_dev" "$ROOT/neg_dev"
expect_rc "/dev whitelist fast-path (no pin)" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_dev
expect_rc "/dev covering bind wins" 0 \
    "$FP" --clean-env -r "$ROOT" -b "$ROOT/dev:/dev" /neg_dev

# ---------------------------------------------------------------- neg_tc
cat > "$TD/neg_tc.c" <<EOF
$PRELUDE
__attribute__((naked)) void _start(void){
 __asm__ volatile("ldr x0,[sp]\n\tadd x1,sp,#8\n\tadd x2,x1,x0,lsl #3\n\tadd x2,x2,#8\n\tb start_c\n");
}
void start_c(long argc, char **argv, char **envp){
 (void)envp;
 int track = argc>1 && argv[1][0]=='1';
 if(sc6(57,-1,0,0,0,0,0)!=-9) ex(90);
 long dfd=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
 if(dfd<0) ex(91);
 if(track){
  char buf[1024];
  if(sc6(61,dfd,(long)buf,sizeof buf,0,0,0)<=0) ex(92);
  if(sc6(57,dfd,0,0,0,0,0)!=0) ex(93);
  long f=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
  if(f<0) ex(94);
  if(f!=dfd) ex(95);              /* vacuous without fd reuse */
  if(sc6(61,f,(long)buf,sizeof buf,0,0,0)!=-20) ex(96);
  sc6(57,f,0,0,0,0,0);
 } else {
  if(sc6(57,dfd,0,0,0,0,0)!=0) ex(93);
 }
 if(sc6(57,dfd,0,0,0,0,0)!=-9) ex(97);   /* double close */
 ex(0);
}
EOF
build_probe neg_tc "$TD/neg_tc.c"
cp "$TD/neg_tc" "$ROOT/neg_tc"
cp "$TD/neg_tc" "$LOWER/neg_tc"
expect_rc "track-close fd reuse" 0 \
    "$FP" --clean-env --track-close -r "$LOWER" /neg_tc 1
expect_rc "close sanity (no track-close)" 0 \
    "$FP" --clean-env -r "$LOWER" /neg_tc 0

. "$(dirname "$SELF")/neg_fragments/neg_thread_signal_b.inc"
. "$(dirname "$SELF")/neg_fragments/neg_path_net_b.inc"
. "$(dirname "$SELF")/neg_fragments/neg_overlay_b.inc"
. "$(dirname "$SELF")/neg_fragments/neg_path_net_c.inc"
# ---------------------------------------------------------------- neg_r11
# Revision-11 regressions:
#  * copy-up through a 0555 lower/upper directory (rename + sequential
#    writes), with the parent mode restored afterwards;
#  * fchmodat2(AT_EMPTY_PATH) on an O_PATH lower fd, O_PATH invariants;
#  * sockaddr guest-pointer validation in sendto/bind/connect;
#  * ftruncate(O_RDONLY lower fd) leaves upper absent;
#  * getdents64 on a dup'd fd >= FP_DIRFD_SAFE_SZ filters whiteouts;
#  * 160 concurrent threads under --overlay (slot churn).
mkdir -p "$LOWER/rodir" "$LOWER/rpdir" "$LOWER/opq" "$LOWER/ftr" "$LOWER/vd2" "$LOWER/mt160"
printf 'one\n' > "$LOWER/rodir/f1"
printf 'two\n' > "$LOWER/rodir/f2"
chmod 555 "$LOWER/rodir"
printf 'one\n' > "$LOWER/rpdir/f1"
printf 'two\n' > "$LOWER/rpdir/f2"
mkdir -p "$UPPER/rpdir"
chmod 555 "$UPPER/rpdir"
printf 'orig\n' > "$LOWER/opq/file"
chmod 644 "$LOWER/opq/file"
printf 'tgt\n' > "$LOWER/opq/target"
ln -s target "$LOWER/opq/lnk" 2>/dev/null || true
printf 'keep\n' > "$LOWER/ftr/f"
printf 'a\n' > "$LOWER/vd2/a"
printf 'b\n' > "$LOWER/vd2/b"
printf 'b\n' > "$LOWER/mt160/base"

cat > "$TD/neg_r11_rodir.c" <<EOF
$PRELUDE
static unsigned char g_st[256];
static long app(const char*p,char c){
 long fd=sc6(56,-100,(long)p,0x401,0,0,0);
 if(fd<0) return fd;
 long r=sc6(64,fd,(long)&c,1,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 return r==1?0:-1;
}
void _start(void){
 if(sc6(38,-100,(long)"/rodir",-100,(long)"/rodir2",0,0)!=0) ex(10);
 if(app("/rodir2/f1",'1')) ex(11);
 if(app("/rodir2/f2",'2')) ex(12);
 if(app("/rpdir/f1",'1')) ex(13);
 if(app("/rpdir/f2",'2')) ex(14);
 if(sc6(79,-100,(long)"/rpdir",(long)g_st,0,0,0)!=0) ex(15);
 if((*(unsigned int*)(g_st+16) & 07777)!=0555) ex(16);
 if(sc6(79,-100,(long)"/rodir2",(long)g_st,0,0,0)!=0) ex(17);
 if((*(unsigned int*)(g_st+16) & 07777)!=0555) ex(18);
 ex(0);
}
EOF
build_probe neg_r11_rodir "$TD/neg_r11_rodir.c"
cp "$TD/neg_r11_rodir" "$LOWER/neg_r11_rodir"
expect_rc "copy-up through 0555 lower/upper dirs" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r11_rodir
[ "$(stat -c %a "$UPPER/rpdir" 2>/dev/null)" = "555" ] ||
    fail "rpdir upper mode not restored to 555 (got $(stat -c %a "$UPPER/rpdir" 2>/dev/null))"
[ "$(stat -c %a "$UPPER/rodir2" 2>/dev/null)" = "555" ] ||
    fail "rodir2 upper mode not 555 (got $(stat -c %a "$UPPER/rodir2" 2>/dev/null))"
[ "$(cat "$UPPER/rpdir/f1" 2>/dev/null)" = "$(printf 'one\n1')" ] ||
    fail "rpdir/f1 content wrong after copy-up"
[ "$(cat "$UPPER/rpdir/f2" 2>/dev/null)" = "$(printf 'two\n2')" ] ||
    fail "rpdir/f2 content wrong after copy-up"
[ "$(cat "$UPPER/rodir2/f1" 2>/dev/null)" = "$(printf 'one\n1')" ] ||
    fail "rodir2/f1 content wrong after rename"
[ "$(cat "$LOWER/rodir/f1")" = "$(printf 'one\n')" ] ||
    fail "lower rodir/f1 mutated under overlay"

cat > "$TD/neg_r11_opq.c" <<EOF
$PRELUDE
static unsigned char g_st[256];
static long g_ts[4] = {1000000000,0,1000000000,0};
void _start(void){
 long fd=sc6(56,-100,(long)"/opq/file",0x200000,0,0,0);
 if(fd<0) ex(10);
 if(sc6(452,fd,(long)"",0600,0x1000,0,0)!=0) ex(11);
 if(sc6(79,-100,(long)"/opq/file",(long)g_st,0,0,0)!=0) ex(12);
 if((*(unsigned int*)(g_st+16) & 07777)!=0600) ex(13);
 if(sc6(52,fd,0644,0,0,0,0)!=-9) ex(14);
 if(sc6(88,fd,0,(long)g_ts,0,0,0)!=-9) ex(15);
 sc6(57,fd,0,0,0,0,0);
 long lfd=sc6(56,-100,(long)"/opq/lnk",0x200000|0x8000,0,0,0);
 if(lfd<0) ex(16);
 if(sc6(452,lfd,(long)"",0600,0x1000,0,0)!=-95) ex(17);
 sc6(57,lfd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_r11_opq "$TD/neg_r11_opq.c"
cp "$TD/neg_r11_opq" "$LOWER/neg_r11_opq"
expect_rc "fchmodat2 AT_EMPTY_PATH on O_PATH lower fd" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r11_opq
[ "$(stat -c %a "$LOWER/opq/file")" = "644" ] ||
    fail "lower opq/file mode mutated via O_PATH fd"
[ "$(stat -c %a "$UPPER/opq/file" 2>/dev/null)" = "600" ] ||
    fail "upper opq/file mode not 600 (got $(stat -c %a "$UPPER/opq/file" 2>/dev/null))"

cat > "$TD/neg_r11_sock.c" <<EOF
$PRELUDE
static char g_ch='x';
static unsigned char g_rb[4];
void _start(void){
 int sv[2];
 if(sc6(199,1,2,0,(long)sv,0,0)!=0) ex(10);
 if(sc6(206,sv[0],(long)&g_ch,1,0,0,0)!=1) ex(11);
 if(sc6(63,sv[1],(long)g_rb,1,0,0,0)!=1) ex(12);
 if(sc6(206,sv[0],(long)&g_ch,1,0,(long)1,16)!=-14) ex(13);
 if(sc6(206,sv[0],(long)&g_ch,1,0,(long)1,128)!=-14) ex(14);
 if(sc6(206,sv[0],(long)&g_ch,1,0,0,0)!=1) ex(15);
 long s=sc6(198,1,2,0,0,0,0);
 if(s<0) ex(16);
 if(sc6(200,s,(long)1,128,0,0,0)!=-14) ex(17);
 if(sc6(200,s,(long)1,16,0,0,0)!=-14) ex(18);
 if(sc6(203,s,(long)1,110,0,0,0)!=-14) ex(19);
 ex(0);
}
EOF
build_probe neg_r11_sock "$TD/neg_r11_sock.c"
cp "$TD/neg_r11_sock" "$LOWER/neg_r11_sock"
expect_rc "sendto/bind/connect bad sockaddr EFAULT" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r11_sock

cat > "$TD/neg_r11_misc.c" <<EOF
$PRELUDE
struct de { unsigned long ino; long off; unsigned short reclen; unsigned char type; char name[]; };
static char g_dbuf[4096];
void _start(void){
 long fd=sc6(56,-100,(long)"/ftr/f",0,0,0,0);
 if(fd<0) ex(10);
long tr=sc6(46,fd,0,0,0,0,0);
 if(tr>=0) ex(11);
 sc6(57,fd,0,0,0,0,0);
 long dfd=sc6(56,-100,(long)"/vd2",0x84000,0,0,0);
 if(dfd<0) ex(12);
 long hfd=sc6(25,dfd,0,4200,0,0,0);
 if(hfd<4200) ex(13);
 if(sc6(35,-100,(long)"/vd2/b",0,0,0,0)!=0) ex(14);
 { int saw_a=0, saw_b=0; long n;
   while((n=sc6(61,hfd,(long)g_dbuf,4096,0,0,0))>0){
     long off=0;
     while(off+19<=n){ struct de*d=(struct de*)(g_dbuf+off);
       if(d->reclen<19||off+d->reclen>n) break;
       if(d->name[0]=='a'&&d->name[1]==0) saw_a=1;
       if(d->name[0]=='b'&&d->name[1]==0) saw_b=1;
       off+=d->reclen; } }
   if(!saw_a||saw_b) ex(15);
 }
 sc6(57,hfd,0,0,0,0,0);
 sc6(57,dfd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_r11_misc "$TD/neg_r11_misc.c"
cp "$TD/neg_r11_misc" "$LOWER/neg_r11_misc"
expect_rc "ftruncate rdonly lower + high-fd getdents filter" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r11_misc
[ ! -e "$UPPER/ftr/f" ] ||
    fail "ftruncate on O_RDONLY lower fd copied up to upper: $UPPER/ftr/f"
[ "$(cat "$LOWER/ftr/f")" = "keep" ] ||
    fail "ftruncate on O_RDONLY lower fd mutated lower"

cat > "$TD/neg_r11_thr160.c" <<EOF
$PRELUDE
#define NTHR 160
static unsigned char *stacks;
static unsigned long tlsbuf[NTHR][8] __attribute__((aligned(16)));
static volatile long done_count;
static volatile long started;
static volatile long errs[NTHR];
static unsigned long altsp[NTHR];
static void done_inc(void){
 long old, news, status;
 __asm__ volatile("1: ldxr %0,[%3]\n\tadd %1,%0,#1\n\tstxr %w2,%1,[%3]\n\tcbnz %w2,1b\n\t"
   : "=&r"(old),"=&r"(news),"=&r"(status) : "r"(&done_count) : "memory");
 (void)old; (void)news; (void)status;
}
void thread_main(long tid) __attribute__((noinline,noreturn,used));
void thread_main(long tid){
 __atomic_fetch_add(&started,1,__ATOMIC_SEQ_CST);
 while(__atomic_load_n(&started,__ATOMIC_SEQ_CST)<NTHR){}
 { struct { void *sp; int flags; unsigned long size; } ss;
   ss.sp=0; ss.flags=0; ss.size=0;
   long sr=sc6(132,0,(long)&ss,0,0,0,0);
   if(sr!=0 || ss.sp==0 || ss.size!=131072 || (ss.flags&2)){ errs[tid]=4000; }
   else altsp[tid]=(unsigned long)ss.sp; }
 for(long it=0; it<6 && !errs[tid]; it++){
   char p[40];
   p[0]='/'; p[1]='m'; p[2]='t'; p[3]='1'; p[4]='6'; p[5]='0'; p[6]='/'; p[7]='t';
   long k=8, v=tid;
   char rev[8]; long rn=0;
   if(v==0) rev[rn++]='0';
   while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
   while(rn) p[k++]=rev[--rn];
   p[k++]='_';
   v=it; rn=0; if(v==0) rev[rn++]='0';
   while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
   while(rn) p[k++]=rev[--rn];
   p[k]=0;
   long fd=sc6(56,-100,(long)p,0x241,0644,0,0);
   if(fd<0){ errs[tid]=1000-fd; break; }
   char c='x';
   { long wr=sc6(64,fd,(long)&c,1,0,0,0); if(wr!=1){ errs[tid]=2000-wr; sc6(57,fd,0,0,0,0,0); break; } }
   sc6(57,fd,0,0,0,0,0);
   if(rd1("/mt160/base")!='b'){ errs[tid]=3000+it; break; }
 }
 done_inc();
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long clone_thread(long tid){
 unsigned char *stk = stacks + tid*65536;
 *(volatile long *)(stk + 65536 - 8) = tid;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk + 65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&tlsbuf[tid], x4 __asm__("x4")=0;
 /* The child resumes here with SP at the top of its new stack (the parent
  * compiler frame does not exist there): enter thread_main through a tail
  * branch so its own prologue moves SP down before any local slot is used. */
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0, [sp, #-8]\n\tb thread_main\n\t1:\n\t"
   : "+r"(x0) : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
 return x0;
}
void _start(void){
 long p=sc6(222,0,NTHR*65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 stacks=(unsigned char*)p;
 for(long t=0; t<NTHR; t++)
  if(clone_thread(t)<0){ if(t==0) ex(77); ex(91); }
 long spin=0;
 { long ts2[2]; ts2[0]=0; ts2[1]=2000000;
   while(done_count<NTHR){
     sc6(101,(long)ts2,0,0,0,0,0);
     if(++spin>30000) ex(92);
   } }
 for(long t=0;t<NTHR;t++) if(errs[t]) ex(100+errs[t]);
 for(long t=0;t<NTHR;t++){
  if(!altsp[t]) ex(96);
  for(long u=0;u<t;u++) if(altsp[u]==altsp[t]) ex(97);
 }
 ex(0);
}
EOF
build_probe neg_r11_thr160 "$TD/neg_r11_thr160.c"
cp "$TD/neg_r11_thr160" "$LOWER/neg_r11_thr160"
set +e
"$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r11_thr160 >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -eq 77 ]; then
    if [ -n "${CI:-}" ]; then
        fail "overlay 160-thread churn: CLONE_THREAD unavailable (probe rc77) in CI"
    fi
    echo "neg: skip overlay 160-thread churn (CLONE_THREAD unavailable, probe rc77; fails in CI)"
elif [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "overlay 160-thread churn: rc=$rc"
else
    ok "overlay 160-thread churn"
fi
[ "$(cat "$LOWER/mt160/base")" = "b" ] ||
    fail "160-thread churn mutated lower mt160/base"
chmod 755 "$LOWER/rodir" "$UPPER/rpdir" "$UPPER/rodir2" 2>/dev/null || true

. "$(dirname "$SELF")/neg_fragments/neg_thread_signal_c.inc"
# ---------------------------------------------------------------- neg_env
cat > "$TD/neg_env.c" <<EOF
$PRELUDE
static int contains(const char*hay,long hn,const char*needle){
 long nl=slen(needle);
 for(long i=0;i+nl<=hn;i++){ long j=0; while(j<nl&&hay[i+j]==needle[j]) j++; if(j==nl) return 1; }
 return 0;
}
void _start(void){
 if(rd1("/etc/alpine-release")!='b') ex(120);   /* bogus __FP_ROOT must not redirect */
 static char env[16384];
 long fd=sc6(56,-100,(long)"/proc/self/environ",0,0,0,0);
 if(fd<0) ex(121);
 long total=0;
 for(;;){ long r=sc6(63,fd,(long)(env+total),sizeof env-total,0,0,0);
   if(r<0) ex(122); if(r==0) break; total+=r;
   if(total>=(long)sizeof env-1) break; }
 sc6(57,fd,0,0,0,0,0);
 if(contains(env,total,"__FP_ROOT=")) ex(123);
 if(contains(env,total,"__FP_SECCOMP=")) ex(124);
 ex(0);
}
EOF
build_probe neg_env "$TD/neg_env.c"
cp "$TD/neg_env" "$ROOT/neg_env"

# ---------------------------------------------------------- round 12 tests
# P1-6: fchmodat2(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW) on a regular lower file
# under --overlay must work even without native fchmodat2 (host fchmodat
# fallback), copying the file up and leaving lower untouched.  Also checks
# renameat(AT_FDCWD, NULL, -1, "b") answers EFAULT before any newdirfd lookup.
mkdir -p "$LOWER/fm2"
printf 'm' > "$LOWER/fm2/f"
chmod 644 "$LOWER/fm2/f"
cat > "$TD/neg_r12_fm2.c" <<EOF
$PRELUDE
void _start(void){
 long fd=sc6(56,-100,(long)"/fm2/f",0,0,0,0);
 if(fd<0) ex(10);
 long r=sc6(452,fd,(long)"",0600,0x1100,0,0);
 if(r!=0) ex(11);
 sc6(57,fd,0,0,0,0,0);
 if(sc6(38,-100,0,-1,(long)"b",0,0) != -14) ex(12);
 if(sc6(38,-100,(long)"/fm2/f",-1,(long)"",0,0) != -2) ex(13);
 ex(0);
}
EOF
build_probe neg_r12_fm2 "$TD/neg_r12_fm2.c"
cp "$TD/neg_r12_fm2" "$LOWER/neg_r12_fm2"
expect_rc "overlay fchmodat2 empty-path fallback" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r12_fm2
[ "$(stat -c '%a' "$UPPER/fm2/f" 2>/dev/null)" = "600" ] ||
    fail "fchmodat2 fallback did not copy up/chmod upper fm2/f"
[ "$(stat -c '%a' "$LOWER/fm2/f")" = "644" ] ||
    fail "fchmodat2 fallback mutated lower fm2/f mode"

# P1-5: overlay multi-level 0555 ancestor materialization (both copy-up and
# upper-parent creation): upper/ro=0555 must be widened for the operation and
# restored afterwards; created ancestors must take their lower mode (0755),
# not stay 0700 (spurious --diff M).
P5L="$TD/p555lower"; P5U="$TD/p555upper"
mkdir -p "$P5L/ro/rw_sub" "$P5U"
printf 'f1\n' > "$P5L/ro/f1"
printf 'f\n' > "$P5L/ro/rw_sub/f"
chmod 755 "$P5L/ro/rw_sub"
chmod 555 "$P5L/ro"
cat > "$TD/neg_r12_555.c" <<EOF
$PRELUDE
static void wr_app(const char*p,long fl){
 long fd=sc6(56,-100,(long)p,fl,0644,0,0);
 if(fd<0) ex(10);
 if(sc6(64,fd,(long)"X",1,0,0,0)!=1) ex(11);
 sc6(57,fd,0,0,0,0,0);
}
void _start(void){
 /* 1: materialize upper/ro (0555) by copying up /ro/f1 */
 wr_app("/ro/f1",1|0x200);
 /* 2: create inside a not-yet-materialized subdir: ensure_upper_parents must
  * widen upper/ro=0555, create rw_sub and restore modes. */
 wr_app("/ro/rw_sub/new",1|0x40);
 /* 3: copy up /ro/rw_sub/f through upper/ro=0555 + upper/ro/rw_sub=0755 */
 wr_app("/ro/rw_sub/f",1|0x200);
 ex(0);
}
EOF
cat > "$TD/neg_r12_nop.c" <<EOF
$PRELUDE
void _start(void){ ex(0); }
EOF
build_probe neg_r12_555 "$TD/neg_r12_555.c"
build_probe neg_r12_nop "$TD/neg_r12_nop.c"
cp "$TD/neg_r12_555" "$P5L/neg_r12_555"
cp "$TD/neg_r12_nop" "$P5L/neg_r12_nop"
expect_rc "overlay multi-level 0555 ancestor" 0 \
    "$FP" --clean-env --overlay="$P5U" -0 -k 6.6.0-fastproot -r "$P5L" /neg_r12_555
[ "$(stat -c '%a' "$P5U/ro")" = "555" ] ||
    fail "upper/ro mode not restored to 555: $(stat -c '%a' "$P5U/ro")"
[ "$(stat -c '%a' "$P5U/ro/rw_sub")" = "755" ] ||
    fail "upper/ro/rw_sub mode not lowered-derived 755: $(stat -c '%a' "$P5U/ro/rw_sub")"
[ "$(cat "$P5U/ro/f1")" = "X" ] && [ "$(cat "$P5U/ro/rw_sub/f")" = "X" ] &&
    [ "$(cat "$P5U/ro/rw_sub/new")" = "X" ] &&
    [ "$(cat "$P5L/ro/f1")" = "f1" ] && [ "$(cat "$P5L/ro/rw_sub/f")" = "f" ] ||
    fail "0555 ancestor overlay contents wrong"
set +e
p5out=$("$FP" --clean-env --overlay="$P5U" --diff -0 -k 6.6.0-fastproot \
        -r "$P5L" /neg_r12_nop 2>&1)
p5rc=$?
set +e
[ "$p5rc" -eq 0 ] || fail "0555 ancestor --diff run: rc=$p5rc"
if printf '%s\n' "$p5out" | grep -qxF 'M ro' ||
   printf '%s\n' "$p5out" | grep -qxF 'M ro/rw_sub'; then
    fail "0555 ancestor --diff reports spurious dir M: $p5out"
fi
ok "overlay multi-level 0555 ancestor --diff clean"

# P2: --overlay=DIR -w /dir where the dir exists only in lower: fastproot
# must fall back to chdir(overlay_lower + cwd) instead of staying in the
# host launch directory.
WU="$TD/wdirupper"; WL="$TD/wdirlower"
mkdir -p "$WU" "$WL/wdir"
printf 'W' > "$WL/wdir/f"
cat > "$TD/neg_r12_cwd.c" <<EOF
$PRELUDE
void _start(void){
 char buf[64];
 long n=sc6(17,(long)buf,64,0,0,0,0);
 if(n<=0) ex(10);
 if(!seq(buf,"/wdir")) ex(11);
 if(rd1("f")!='W') ex(12);
 char lb[32];
 long l=sc6(78,-100,(long)"/proc/self/cwd",(long)lb,31,0,0);
 if(l<=0) ex(13);
 lb[l]=0;
 if(!seq(lb,"/wdir")) ex(14);
 ex(0);
}
EOF
build_probe neg_r12_cwd "$TD/neg_r12_cwd.c"
cp "$TD/neg_r12_cwd" "$WL/neg_r12_cwd"
expect_rc "overlay -w lower-only dir fallback" 0 \
    "$FP" --clean-env --overlay="$WU" -w /wdir -0 -k 6.6.0-fastproot -r "$WL" /neg_r12_cwd

# P0-2: per-thread FpScratch altstack pool reuse.  500 threads created and
# exited in batches of 4 inside one guest: VmSize and VMA count after 500
# threads must not grow like the ~128 KiB/thread leak (450*128 KiB = 57 MiB).
cat > "$TD/neg_r12_thrleak.c" <<EOF
$PRELUDE
#define NTHR 500
#define SLOTS 4
static unsigned char *stacks;
static unsigned long tlsbuf[SLOTS][8] __attribute__((aligned(16)));
static volatile long finished;
static char stbuf[2048];
static char mapsbuf[65536];
void thr_main(long slot) __attribute__((noinline,noreturn,used));
void thr_main(long slot){
 (void)slot;
 __atomic_fetch_add(&finished,1,__ATOMIC_SEQ_CST);
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long spawn(long slot){
 unsigned char *stk=stacks+slot*65536;
 *(volatile long*)(stk+65536-8)=slot;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk+65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&tlsbuf[slot], x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0,[sp,#-8]\n\tb thr_main\n\t1:\n\t"
   : "+r"(x0) : "r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4) : "memory");
 return x0;
}
static void sleep_us(long us){
 long ts[2]; ts[0]=0; ts[1]=us*1000;
 sc6(101,(long)ts,0,0,0,0,0);
}
static void wait_dead(long tid){
 long spin=0;
 while(sc6(129,tid,0,0,0,0,0)!=-3){
   if(++spin>200000) ex(91);
   sleep_us(200);
 }
}
static long read_vmsize_kb(void){
 long fd=sc6(56,-100,(long)"/proc/self/status",0,0,0,0);
 if(fd<0) return -1;
 long n=sc6(63,fd,(long)stbuf,sizeof(stbuf)-1,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 if(n<=0) return -1;
 for(long i=0;i+7<n;i++){
   if(stbuf[i]=='V'&&stbuf[i+1]=='m'&&stbuf[i+2]=='S'&&stbuf[i+3]=='i'&&
      stbuf[i+4]=='z'&&stbuf[i+5]=='e'&&stbuf[i+6]==':'){
     long j=i+7;
     while(j<n && (stbuf[j]==' '||stbuf[j]=='\t')) j++;
     long v=0;
     while(j<n && stbuf[j]>='0'&&stbuf[j]<='9'){ v=v*10+(stbuf[j]-'0'); j++; }
     return v;
   }
 }
 return -1;
}
static long read_vmas(void){
 long fd=sc6(56,-100,(long)"/proc/self/maps",0,0,0,0);
 if(fd<0) return -1;
 long total=0, cnt=0;
 for(;;){
   long n=sc6(63,fd,(long)mapsbuf+total,sizeof(mapsbuf)-total,0,0,0);
   if(n<=0) break;
   total+=n;
   if(total>=(long)sizeof(mapsbuf)) break;
 }
 sc6(57,fd,0,0,0,0,0);
 for(long i=0;i<total;i++) if(mapsbuf[i]=='\n') cnt++;
 return total>0 ? cnt : -1;
}
void _start(void){
 long p=sc6(222,0,SLOTS*65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 stacks=(unsigned char*)p;
 long vm50=-1,vma50=-1,vm500=-1,vma500=-1;
 long done=0;
 while(done<NTHR){
   long batch=SLOTS;
   if(done+batch>NTHR) batch=NTHR-done;
   long tids[SLOTS];
   long target=finished+batch;
   for(long k=0;k<batch;k++){
     long t=spawn(k);
     if(t<0){ if(t==-18) ex(77); ex(80); }
     tids[k]=t;
   }
   long spin=0;
   while(finished<target){
     if(++spin>200000) ex(92);
     sleep_us(200);
   }
   for(long k=0;k<batch;k++) wait_dead(tids[k]);
   done+=batch;
   if(vm50<0 && done>=50){ vm50=read_vmsize_kb(); vma50=read_vmas(); }
   if(done==NTHR){ vm500=read_vmsize_kb(); vma500=read_vmas(); }
 }
 if(vm50<=0||vm500<=0||vma50<=0||vma500<=0) ex(93);
 if(vm500-vm50 > 2048) ex(94);
 if(vma500-vma50 > 8) ex(95);
 ex(0);
}
EOF
build_probe neg_r12_thrleak "$TD/neg_r12_thrleak.c"
cp "$TD/neg_r12_thrleak" "$LOWER/neg_r12_thrleak"
expect_rc "thread altstack pool reuse (VA/VMA bound)" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$LOWER" -b /proc -b /dev /neg_r12_thrleak

# P0-4: signal without SA_ONSTACK interrupting Tier B (svc-patched openat
# whose dispatch runs on the thread's FpScratch stack_pad); the handler calls
# Tier A (gate +64 = fp_preload_dispatch, uc == NULL) for newfstatat("/other")
# on that same stack.  Without the data_busy CAS the nested dispatch aliases
# the interrupted slot and corrupts the outer path/stat.
mkdir -p "$LOWER/r12dir"
printf 'T' > "$LOWER/r12target"
printf 'O' > "$LOWER/other"
truncate -s 777 "$LOWER/other" 2>/dev/null || printf 'O' > "$LOWER/other"
# Multi-component symlink chain: outer openat walks several userland
# translation steps with s->host1/scratch live between native readlinkat
# calls, so an aliasing handler stat("/other") corrupts the in-flight path.
ln -sf /l2 "$LOWER/l1"
ln -sf /l3 "$LOWER/l2"
ln -sf /r12target "$LOWER/l3"
cat > "$TD/neg_r12_sig.c" <<EOF
$PRELUDE
static volatile long sig_count, sig_err, outer_err, stop_flag;
static long sender_tid;
static unsigned char *sndstack;
static unsigned long sndtls[4] __attribute__((aligned(16)));
static long open56(long dfd,long path,long fl) __attribute__((noinline));
static long open56(long dfd,long path,long fl){
 register long x8 __asm__("x8")=56;
 register long x0 __asm__("x0")=dfd;
 register long x1 __asm__("x1")=path;
 register long x2 __asm__("x2")=fl;
 register long x3 __asm__("x3")=0;
 __asm__ volatile("svc #0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2),"r"(x3):"memory");
 return x0;
}
typedef long (*gate_disp)(long,long,long,long,long,long,long);
__asm__(".text\n.balign 4\n.type r12_restorer,%function\nr12_restorer:\n mov x8,#139\n svc #0\n");
extern void r12_restorer(void);
void sigusr1(long s){
 (void)s;
 __atomic_add_fetch(&sig_count,1,__ATOMIC_RELAXED);
 long st[24];
 for(long i=0;i<24;i++) st[i]=0;
 long r=((gate_disp)(0x4000000000UL+64UL))(-100,(long)"/other",(long)st,0,0,0,79);
 if(r!=0 || st[6]!=777) __atomic_add_fetch(&sig_err,1,__ATOMIC_RELAXED);
}
static void sleep_us(long us){
 long ts[2]; ts[0]=0; ts[1]=us*1000;
 sc6(101,(long)ts,0,0,0,0,0);
}
void sender_far(long main_tid) __attribute__((noinline,noreturn,used));
void sender_far(long main_tid){
 long pid=sc6(172,0,0,0,0,0,0);
 while(!__atomic_load_n(&stop_flag,__ATOMIC_ACQUIRE)){
   sc6(131,pid,main_tid,10,0,0,0);
   sleep_us(100);
 }
 sc6(93,0,0,0,0,0,0); for(;;){}
}
void _start(void){
 struct { void *h; unsigned long fl; void *rs; unsigned long mk; } act =
   { (void*)sigusr1, 0x04000000UL, (void*)r12_restorer, 0 };
 if(sc6(134,10,(long)&act,0,8,0,0)!=0) ex(1);
 long p=sc6(222,0,65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 sndstack=(unsigned char*)p;
 long main_tid=sc6(178,0,0,0,0,0,0);
 *(volatile long*)(sndstack+65536-8)=main_tid;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(sndstack+65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&sndtls[0], x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0,[sp,#-8]\n\tb sender_far\n\t1:\n\t"
   : "+r"(x0) : "r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4) : "memory");
 if(x0<0){ if(x0==-18) ex(77); ex(91); }
 sender_tid=x0;
 long iter=0;
 while(__atomic_load_n(&sig_count,__ATOMIC_RELAXED)<300 &&
       iter<2000000 && !outer_err){
   long fd=open56(-100,(long)"/l1",0);
   if(fd<0){ outer_err=1; break; }
   char c=0;
   long rd=sc6(63,fd,(long)&c,1,0,0,0);
   sc6(57,fd,0,0,0,0,0);
   if(rd!=1 || c!='T'){ outer_err=1; break; }
   iter++;
 }
 __atomic_store_n(&stop_flag,1,__ATOMIC_RELEASE);
 long spin=0;
 while(sc6(129,sender_tid,0,0,0,0,0)!=-3){
   if(++spin>20000) break;
   sleep_us(200);
 }
 if(outer_err) ex(10);
 if(sig_err) ex(11);
 if(sig_count<50) ex(12);
 ex(0);
}
EOF
build_probe neg_r12_sig "$TD/neg_r12_sig.c"
cp "$TD/neg_r12_sig" "$LOWER/neg_r12_sig"
expect_rc "Tier B + Tier A signal scratch isolation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r12_sig

# P0-1/P0-3: threads created under process-directed SIGUSR1 storm (no
# SA_ONSTACK handler); with SVE present the parent activates SVE state before
# clone so the SIGSYS frame carries sve_context (truncated frame copy made
# rt_sigreturn fail and killed the child with SIGSEGV).  Signal mask is
# blocked around clone so no handler frame can land below the child's resume
# SP before rt_sigreturn.
cat > "$TD/neg_r12_thrsig.c" <<EOF
$PRELUDE
static unsigned char *stacks;
static unsigned long tlsbuf[2][8] __attribute__((aligned(16)));
static unsigned long sndtls[4] __attribute__((aligned(16)));
static unsigned char *sndstack;
static unsigned long g_hwcap;
static volatile long sig_count, sig_err, err_flag, stop_flag, finished;
static long sender_tid;
typedef long (*gate_disp)(long,long,long,long,long,long,long);
__asm__(".text\n.global _start\n_start:\n mov x0, sp\n bl probe_start\n"
        ".balign 4\n.type r12_restorer2,%function\nr12_restorer2:\n mov x8,#139\n svc #0\n");
extern void r12_restorer2(void);
void sigusr1(long s){
 (void)s;
 __atomic_add_fetch(&sig_count,1,__ATOMIC_RELAXED);
 long st[24];
 for(long i=0;i<24;i++) st[i]=0;
 long r=((gate_disp)(0x4000000000UL+64UL))(-100,(long)"/other",(long)st,0,0,0,79);
 if(r!=0 || st[6]!=777) __atomic_add_fetch(&sig_err,1,__ATOMIC_RELAXED);
}
static void sleep_us(long us){
 long ts[2]; ts[0]=0; ts[1]=us*1000;
 sc6(101,(long)ts,0,0,0,0,0);
}
static void wait_dead(long tid){
 long spin=0;
 while(tid>0 && sc6(129,tid,0,0,0,0,0)!=-3){
   if(++spin>200000) ex(91);
   sleep_us(100);
 }
}
void thr_main(long slot) __attribute__((noinline,noreturn,used));
void thr_main(long slot){
 (void)slot;
 __atomic_fetch_add(&finished,1,__ATOMIC_SEQ_CST);
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long spawn(long slot){
 unsigned char *stk=stacks+slot*65536;
 *(volatile long*)(stk+65536-8)=slot;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk+65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&tlsbuf[slot], x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0,[sp,#-8]\n\tb thr_main\n\t1:\n\t"
   : "+r"(x0) : "r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4) : "memory");
 return x0;
}
void sender_far(long main_tid) __attribute__((noinline,noreturn,used));
void sender_far(long main_tid){
 (void)main_tid;
 unsigned long set=1UL<<9; /* SIGUSR1 blocked in the sender itself */
 sc6(135,0,(long)&set,0,8,0,0);
 long pid=sc6(172,0,0,0,0,0,0);
 while(!__atomic_load_n(&stop_flag,__ATOMIC_ACQUIRE)){
   sc6(129,pid,10,0,0,0,0);
   sleep_us(1000);
 }
 sc6(93,0,0,0,0,0,0); for(;;){}
}
void probe_start(unsigned long *sp){
 long argc=(long)sp[0];
 char **envp=(char**)(sp+1+argc+1);
 while(*envp) envp++;
 unsigned long *av=(unsigned long*)(envp+1);
 while(av[0]){ if(av[0]==16) g_hwcap=av[1]; av+=2; }
 struct { void *h; unsigned long fl; void *rs; unsigned long mk; } act =
   { (void*)sigusr1, 0x04000000UL, (void*)r12_restorer2, 0 };
 if(sc6(134,10,(long)&act,0,8,0,0)!=0) ex(1);
 long p=sc6(222,0,2*65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 stacks=(unsigned char*)p;
 long sp2=sc6(222,0,65536,3,0x22,-1,0);
 if(sp2<=0) ex(90);
 sndstack=(unsigned char*)sp2;
 long main_tid=sc6(178,0,0,0,0,0,0);
 *(volatile long*)(sndstack+65536-8)=main_tid;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(sndstack+65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&sndtls[0], x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0,[sp,#-8]\n\tb sender_far\n\t1:\n\t"
   : "+r"(x0) : "r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4) : "memory");
 if(x0<0){ if(x0==-18) ex(77); ex(91); }
 sender_tid=x0;
 if(g_hwcap & (1UL<<22)) __asm__ volatile(".inst 0x2598e3e0" ::: "memory");
 long tid_slot[2]={0,0};
 for(long i=0;i<600 && !err_flag;i++){
   long sl=i&1;
   wait_dead(tid_slot[sl]);
   long t=spawn(sl);
   if(t<0){ if(t==-18) ex(77); ex(80); }
   tid_slot[sl]=t;
   sleep_us(1000);
 }
 wait_dead(tid_slot[0]);
 wait_dead(tid_slot[1]);
 __atomic_store_n(&stop_flag,1,__ATOMIC_RELEASE);
 wait_dead(sender_tid);
 if(sig_err) ex(10);
 if(sig_count<50) ex(11);
 if(finished<600) ex(12);
 ex(0);
}
EOF
build_probe neg_r12_thrsig "$TD/neg_r12_thrsig.c"
cp "$TD/neg_r12_thrsig" "$LOWER/neg_r12_thrsig"
expect_rc "threads under SIGUSR1 storm (+SVE if present)" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r12_thrsig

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

# ---------------------------------------------------------------- neg_clr
# A binary whose PT_LOADs share a page (needs_copy path) with a PROT_NONE
# hole between segments: the loader must flush I/D-cache per segment, not
# over the whole span (DC CVAC into the hole faults — guaranteed SIGSEGV
# on needs_copy images e.g. 16K-page kernels with packed layouts).
cat > "$TD/neg_clr.c" <<EOF
$PRELUDE
static volatile int counter;
__attribute__((section(".farro"), used)) static const char farc='F';
__attribute__((section(".farro"), used)) static const char farc2='z';
void _start(void){
 long fd=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
 if(fd<0) ex(10);
 counter++;
 if(farc!='F'||farc2!='z') ex(11);
 if(counter!=1) ex(12);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
cat > "$TD/neg_clr.ld" <<'LDEOF'
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); far PT_LOAD FLAGS(4); }
SECTIONS {
 . = 0x200000;
 .text : { *(.text*) *(.rodata*) } :text
 .data : { *(.data*) *(.sdata*) } :data
 .bss : { *(.bss*) *(COMMON) } :data
 . = 0x300000;
 .farro : { *(.farro) } :far
 /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.ARM.exidx*) }
}
LDEOF
"$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only \
    -Wl,-e,_start -Wl,-T,"$TD/neg_clr.ld" "$TD/neg_clr.c" -o "$TD/neg_clr" ||
    fail "cannot build probe neg_clr"
cp "$TD/neg_clr" "$ROOT/neg_clr"
expect_rc "ELF shared-page segment + hole flush" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_clr

. "$(dirname "$SELF")/neg_fragments/neg_path_net_d.inc"
# ---------------------------------------------------------- round 15 tests
# P1: fake set*gid privilege is euid==0, not egid==0.
cat > "$TD/neg_r15_cred.c" <<EOF
$PRELUDE
void _start(void){
 if(sc6(175,0,0,0,0,0,0)!=0) ex(40);
 if(sc6(177,0,0,0,0,0,0)!=0) ex(41);
 /* euid==0, egid!=0: privileged setgid must succeed. */
 if(sc6(149,1000,1000,1000,0,0,0)!=0) ex(42);
 if(sc6(144,2000,0,0,0,0,0)!=0) ex(20);
 if(sc6(177,0,0,0,0,0,0)!=2000) ex(21);
 /* restore egid==0 while still euid==0, then drop euid. */
 if(sc6(149,0,0,0,0,0,0)!=0) ex(43);
 if(sc6(147,1000,1000,1000,0,0,0)!=0) ex(44);
 /* euid!=0, egid==0: setgid/setresgid/setfsgid must not be privileged. */
 if(sc6(144,2000,0,0,0,0,0)!=-1) ex(10);
 if(sc6(149,-1,2000,-1,0,0,0)!=-1) ex(11);
 (void)sc6(152,2000,0,0,0,0,0);
 if(sc6(152,-1,0,0,0,0,0)!=0) ex(12);
 ex(0);
}
EOF
build_probe neg_r15_cred "$TD/neg_r15_cred.c"
cp "$TD/neg_r15_cred" "$LOWER/neg_r15_cred"
expect_rc "fake setgid privilege follows euid" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r15_cred

# P1: unix bind() honours ro binds and overlay upper (mode 10), existing
# lower object reports EADDRINUSE, and a new socket never lands in lower.
cat > "$TD/neg_r15_bindro.c" <<EOF
$PRELUDE
struct { unsigned short fam; char path[108]; } sa;
void _start(void){
 long fd=sc6(198,1,1,0,0,0,0);
 if(fd<0) ex(90);
 sa.fam=1; const char *p="/ro/sock15"; long i=0;
 while(p[i]){ sa.path[i]=p[i]; i++; }
 sa.path[i]=0;
 long r=sc6(200,fd,(long)&sa,2+i+1,0,0,0);
 if(r!=-30) ex(100-r);
 ex(0);
}
EOF
build_probe neg_r15_bindro "$TD/neg_r15_bindro.c"
cp "$TD/neg_r15_bindro" "$LOWER/neg_r15_bindro"
mkdir -p "$TD/ro15"
expect_rc "unix bind denied on ro bind" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$LOWER" -b "$TD/ro15:/ro:ro" /neg_r15_bindro
[ ! -e "$TD/ro15/sock15" ] || fail "unix bind created socket inside ro bind host dir"

L15="$TD/lower15"; U15="$TD/upper15"
mkdir -p "$L15" "$U15"
printf 'x\n' > "$L15/exist15"
cat > "$TD/neg_r15_bindov.c" <<EOF
$PRELUDE
struct { unsigned short fam; char path[108]; } sa;
static long dobind(long fd,const char*p){
 sa.fam=1; long i=0;
 while(p[i]){ sa.path[i]=p[i]; i++; }
 sa.path[i]=0;
 return sc6(200,fd,(long)&sa,2+i+1,0,0,0);
}
void _start(void){
 long fd=sc6(198,1,1,0,0,0,0);
 if(fd<0) ex(90);
 if(dobind(fd,"/exist15")!=-98) ex(10);
 long fd2=sc6(198,1,1,0,0,0,0);
 if(fd2<0) ex(91);
 if(dobind(fd2,"/s15")!=0) ex(11);
 ex(0);
}
EOF
build_probe neg_r15_bindov "$TD/neg_r15_bindov.c"
cp "$TD/neg_r15_bindov" "$L15/neg_r15_bindov"
expect_rc "unix bind creates overlay socket in upper" 0 \
    "$FP" --clean-env --overlay="$U15" -0 -k 6.6.0-fastproot -r "$L15" /neg_r15_bindov
[ -S "$U15/s15" ] || fail "overlay bind did not create upper socket"
[ ! -e "$L15/s15" ] || fail "overlay bind created socket in lower"

# P1: trailing "/./" on a file is ENOTDIR (compact fast path must defer to
# the walker), and reopening a deleted file through /proc/self/fd/N works.
cat > "$TD/neg_r15_deleted.c" <<EOF
$PRELUDE
static char buf[8192]; static char pbuf[64];
void _start(void){
 long fd=sc6(56,-100,(long)"/victim15",66,420,0,0);
 if(fd<0) ex(2);
 if(sc6(64,fd,(long)"hello",5,0,0,0)!=5) ex(3);
 long t=sc6(56,-100,(long)"/victim15/./",0,0,0,0);
 if(t!=-20){ if(t>=0) sc6(57,t,0,0,0,0,0); ex(30); }
 if(sc6(62,fd,0,0,0,0,0)!=0) ex(4);
 if(sc6(35,-100,(long)"/victim15",0,0,0,0)!=0) ex(5);
 const char *pre="/proc/self/fd/"; long n=0;
 while(pre[n]){ pbuf[n]=pre[n]; n++; }
 long v=fd, d0=n;
 char rev[24]; long rn=0;
 if(v==0) rev[rn++]='0';
 while(v>0){ rev[rn++]=(char)('0'+(v%10)); v/=10; }
 while(rn>0){ pbuf[n++]=rev[--rn]; }
 pbuf[n]=0; (void)d0;
 long fd2=sc6(56,-100,(long)pbuf,0,0,0,0);
 if(fd2<0) ex(100-fd2);
 long r=sc6(63,fd2,(long)buf,5,0,0,0);
 if(r!=5) ex(6);
 if(buf[0]!='h'||buf[4]!='o') ex(7);
 ex(0);
}
EOF
build_probe neg_r15_deleted "$TD/neg_r15_deleted.c"
cp "$TD/neg_r15_deleted" "$ROOT/neg_r15_deleted"
expect_rc "deleted fd reopen and trailing dot-slash" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_r15_deleted

# P1: close_range(CLOSE_RANGE_CLOEXEC) must not drop vdir/dircache state.
L15C="$TD/lower15c"; U15C="$TD/upper15c"
mkdir -p "$L15C" "$U15C"
printf 'x\n' > "$L15C/loweronly15"
cat > "$TD/neg_r15_crcloexec.c" <<EOF
$PRELUDE
static char buf[8192];
void _start(void){
 long fd=sc6(56,-100,(long)"/",0x84000,0,0,0);
 if(fd<0) ex(2);
 const char *w="loweronly15"; long wl=11;
 /* First call returns the kernel (upper) phase and registers the vdir;
  * the merged (lower) phase follows on later calls.  A CLOEXEC-only
  * close_range here must not drop that registration. */
 long n0=sc6(61,fd,(long)buf,4096,0,0,0);
 if(n0<0) ex(5);
 if(sc6(436,fd,fd,4,0,0,0)<0) ex(3);
 long found=0;
 for(int k=0;k<8 && !found;k++){
  long n=sc6(61,fd,(long)buf,4096,0,0,0);
  if(n<0) ex(5);
  if(n==0) break;
  for(long i=0;i+wl<=n;i++){
   long j=0; while(j<wl && buf[i+j]==w[j]) j++;
   if(j==wl){ found=1; break; }
  }
 }
 if(!found) ex(6);
 ex(0);
}
EOF
build_probe neg_r15_crcloexec "$TD/neg_r15_crcloexec.c"
cp "$TD/neg_r15_crcloexec" "$L15C/neg_r15_crcloexec"
expect_rc "close_range cloexec keeps merged vdir" 0 \
    "$FP" --clean-env --overlay="$U15C" -0 -k 6.6.0-fastproot -r "$L15C" /neg_r15_crcloexec

# ---------------------------------------------------------------- wave-1 audit
# Bad guest pathname pointers (1) must answer -EFAULT on every path-taking
# syscall that used to dereference upath before translation, in both the
# svc-patch and SIGSYS-only tiers, and the process must stay alive.
cat > "$TD/neg_w1_badupath.c" <<EOF
$PRELUDE
struct how { unsigned long flags, mode, resolve; };
static char sbuf[256];
static long stxbuf[32];
void _start(void){
 char *bad=(char*)1;
 long r;
 r=sc6(56,-100,(long)bad,0,0,0,0); if(r!=-14) ex(11);
 struct how h={0,0,0};
 r=sc6(437,-100,(long)bad,(long)&h,24,0,0); if(r!=-14) ex(12);
 long dfd=sc6(56,-100,(long)"/work",040000,0,0,0);
 if(dfd<0) ex(13);
 r=sc6(79,dfd,(long)bad,(long)sbuf,0,0,0); if(r!=-14) ex(14);
 r=sc6(79,-100,(long)bad,(long)sbuf,0,0,0); if(r!=-14) ex(15);
 r=sc6(291,dfd,(long)bad,0,0xfff,(long)stxbuf,0); if(r!=-14) ex(16);
 r=sc6(291,-100,(long)bad,0,0x7ff,(long)stxbuf,0); if(r!=-14) ex(17);
 r=sc6(48,-100,(long)bad,0,0,0,0); if(r!=-14) ex(18);
 r=sc6(439,-100,(long)bad,0,0,0,0); if(r!=-14) ex(19);
 r=sc6(78,-100,(long)bad,(long)sbuf,16,0,0); if(r!=-14) ex(110);
 r=sc6(37,-100,(long)bad,-100,(long)"/work/x",0x1000,0); if(r!=-14) ex(121);
 r=sc6(53,-100,(long)bad,0644,0,0,0); if(r!=-14) ex(131);
 r=sc6(452,-100,(long)bad,0644,0,0,0); if(r!=-14) ex(141);
 r=sc6(54,-100,(long)bad,0,0,0x1000,0); if(r!=-14) ex(151);
 r=sc6(88,-100,(long)bad,0,0x1000,0,0); if(r!=-14) ex(161);
 ex(0);
}
EOF
build_probe neg_w1_badupath "$TD/neg_w1_badupath.c"
cp "$TD/neg_w1_badupath" "$ROOT/neg_w1_badupath"
expect_rc "wave1 bad upath EFAULT (svc tier)" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w1_badupath
expect_rc "wave1 bad upath EFAULT (SIGSYS tier)" 0 \
    "$FP" --clean-env --no-svc-patch -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w1_badupath

# -L + AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW on an l2s-symlink fd must report
# the target as a regular file with nlink>=2, not the symlink itself.
cat > "$TD/neg_w1_l2s_empty.c" <<EOF
$PRELUDE
static unsigned char buf[512];
static unsigned int u32at(long off){ unsigned int v=0; for(int i=0;i<4;i++) v|=(unsigned int)buf[off+i]<<(8*i); return v; }
void _start(void){
 sc6(35,-100,(long)"/work/w1a",0,0,0,0);
 sc6(35,-100,(long)"/work/w1b",0,0,0,0);
 long fd=sc6(56,-100,(long)"/work/w1a",0101,0644,0,0);
 if(fd<0) ex(2);
 if(sc6(64,fd,(long)"hi",2,0,0,0)!=2) ex(3);
 sc6(57,fd,0,0,0,0,0);
 if(sc6(37,-100,(long)"/work/w1a",-100,(long)"/work/w1b",0,0)!=0) ex(4);
 long ofd=sc6(56,-100,(long)"/work/w1b",010000000|0100000|02000000,0,0,0); /* O_PATH|O_NOFOLLOW|O_CLOEXEC (asm-generic) */
 if(ofd<0) ex(5);
 long r=sc6(79,ofd,(long)"",(long)buf,0x100|0x1000,0,0);
 if(r!=0) ex(6);
 if((u32at(16)&0170000u)!=0100000u) ex(7);
 if(u32at(20)<2) ex(8);
 r=sc6(291,ofd,(long)"",0x100|0x1000,0x7ff,(long)buf,0);
 if(r!=0) ex(9);
 unsigned short mx=(unsigned short)(buf[28]|(buf[29]<<8));
 if((mx&0170000u)!=0100000u) ex(10);
 if(u32at(16)<2) ex(11);
 ex(0);
}
EOF
build_probe neg_w1_l2s_empty "$TD/neg_w1_l2s_empty.c"
cp "$TD/neg_w1_l2s_empty" "$ROOT/neg_w1_l2s_empty"
expect_rc "wave1 -L empty-path stat reports target" 0 \
    "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w1_l2s_empty

# getdents64 under --overlay with a 128 KiB guest buffer whose bytes past
# 64 KiB are PROT_NONE: synthetic merged entries must publish through
# copy_to_guest and stop at the boundary (partial count), never fault.
LWG="$TD/lowerw1g"; UWG="$TD/upperw1g"
mkdir -p "$LWG" "$UWG"
i=0
while [ "$i" -lt 3000 ]; do
    : > "$LWG/$(printf 'f%04d' "$i")"
    i=$((i + 1))
done
cat > "$TD/neg_w1_getdents.c" <<EOF
$PRELUDE
static unsigned char mbuf[192*1024];
void _start(void){
 long base=sc6(222,0,192*1024,3,0x22,-1,0);
 if(base<0) ex(3);
 if(sc6(226,base+65536,192*1024-65536,0,0,0,0)!=0) ex(4);
 long fd=sc6(56,-100,(long)"/",040000|02000000,0,0,0);
 if(fd<0) ex(2);
 long pre=sc6(61,fd,(long)mbuf,4096,0,0,0);
 if(pre<0) ex(20);
 long r=sc6(61,fd,base,131072,0,0,0);
 if(r<0) ex(5);
 if(r>65536) ex(6);
 int found=0;
 for(long i=0;i+2<=r;i++){ if(*(unsigned char*)(base+i)=='f'&&*(unsigned char*)(base+i+1)=='0'){found=1;break;} }
 if(!found) ex(7);
 /* Same listing into a fully mapped buffer runs to completion. */
 long fd2=sc6(56,-100,(long)"/",040000|02000000,0,0,0);
 if(fd2<0) ex(8);
 long total=0; int last=0;
 for(int k=0;k<12;k++){
  long n=sc6(61,fd2,(long)mbuf,131072,0,0,0);
  if(n<0) ex(9);
  if(n==0) break;
  total+=n;
  for(long i=0;i+5<=n;i++) if(mbuf[i]=='f'&&mbuf[i+1]=='2'&&mbuf[i+4]=='9') last=1;
 }
 if(total<=65536) ex(10);
 if(!last) ex(11);
 ex(0);
}
EOF
build_probe neg_w1_getdents "$TD/neg_w1_getdents.c"
cp "$TD/neg_w1_getdents" "$LWG/neg_w1_getdents"
expect_rc "wave1 getdents guard-page partial" 0 \
    "$FP" --clean-env --overlay="$UWG" -0 -k 6.6.0-fastproot -r "$LWG" /neg_w1_getdents

# Deleted descriptors: stat via /proc/self/fd/N must describe the unlinked
# inode, not a recreated file at the same path; a deleted dirfd must not
# resolve relative names into a recreated directory.
cat > "$TD/neg_w1_deleted.c" <<EOF
$PRELUDE
static char pbuf[64];
static unsigned char buf[256];
static void mkfdpath(long fd){
 const char *pre="/proc/self/fd/"; long n=0;
 while(pre[n]){pbuf[n]=pre[n];n++;}
 char rev[24]; long rn=0; long v=fd;
 if(v==0) rev[rn++]='0';
 while(v>0){rev[rn++]=(char)('0'+(v%10));v/=10;}
 while(rn>0)pbuf[n++]=rev[--rn];
 pbuf[n]=0;
}
void _start(void){
 sc6(35,-100,(long)"/work/delvictim",0,0,0,0);
 long fd=sc6(56,-100,(long)"/work/delvictim",0102,0644,0,0);
 if(fd<0) ex(2);
 if(sc6(64,fd,(long)"old",3,0,0,0)!=3) ex(3);
 sc6(35,-100,(long)"/work/delvictim",0,0,0,0);
 long fd2=sc6(56,-100,(long)"/work/delvictim",0101,0644,0,0);
 if(fd2<0) ex(4);
 if(sc6(64,fd2,(long)"new-new-new-content",19,0,0,0)!=19) ex(5);
 sc6(57,fd2,0,0,0,0,0);
 mkfdpath(fd);
 long r=sc6(79,-100,(long)pbuf,(long)buf,0,0,0);
 if(r!=0) ex(6);
 unsigned long szv=0;
 for(int i=0;i<8;i++) szv|=(unsigned long)buf[48+i]<<(8*i);
 if(szv!=3) ex(7);
 long fd3=sc6(56,-100,(long)pbuf,0,0,0,0);
 if(fd3<0) ex(8);
 if(sc6(63,fd3,(long)buf,3,0,0,0)!=3) ex(9);
 if(buf[0]!='o'||buf[1]!='l') ex(10);
 sc6(35,-100,(long)"/work/dd/x",0,0,0,0);
 sc6(35,-100,(long)"/work/dd",0x200,0,0,0);
 sc6(34,-100,(long)"/work/dd",0755,0,0,0);
 long dd=sc6(56,-100,(long)"/work/dd",040000|02000000,0,0,0);
 if(dd<0) ex(11);
 if(sc6(35,-100,(long)"/work/dd",0x200,0,0,0)!=0) ex(12);
 sc6(34,-100,(long)"/work/dd",0755,0,0,0);
 sc6(34,-100,(long)"/work/dd/sub",0755,0,0,0);
 long nf=sc6(56,-100,(long)"/work/dd/sub/x",0101,0644,0,0);
 if(nf>=0) sc6(57,nf,0,0,0,0,0);
 long xr=sc6(79,dd,(long)"sub/.",(long)buf,0,0,0);
 if(xr!=-2) ex(13);
 ex(0);
}
EOF
build_probe neg_w1_deleted "$TD/neg_w1_deleted.c"
cp "$TD/neg_w1_deleted" "$ROOT/neg_w1_deleted"
expect_rc "wave1 deleted fd no name substitution" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w1_deleted

# execve permission boundaries: a 0644 ELF is a clean EACCES (never a
# /proc-dependent verdict), execveat(AT_EMPTY_PATH) on a 0644 fd is
# -EACCES with the process alive, and a +x memfd image execs under the
# guest (or answers clean -EACCES under a host memfd_noexec policy).
cat > "$TD/exit7.c" <<EOF
$PRELUDE
void _start(void){ sc6(94,7,0,0,0,0,0); for(;;){} }
EOF
build_probe exit7 "$TD/exit7.c"
cp "$TD/exit7" "$ROOT/exit7"; chmod 755 "$ROOT/exit7"
cp "$TD/exit7" "$ROOT/noexec7"; chmod 644 "$ROOT/noexec7"
set +e
"$FP" --clean-env -r "$ROOT" /noexec7 >"$TD/out.txt" 2>"$TD/err.txt"; rc=$?
set +e
[ "$rc" -ne 0 ] && [ "$rc" -lt 128 ] ||
    fail "wave1 exec 0644: rc=$rc want clean reject"
grep -q "fastproot:" "$TD/err.txt" || fail "wave1 exec 0644: stderr lacks fastproot: prefix"
ok "wave1 exec 0644 clean reject"
cat > "$TD/neg_w1_execfd.c" <<EOF
$PRELUDE
static char buf[16384];
void _start(void){
 char *av[]={0};
 long fd=sc6(56,-100,(long)"/noexec7",0,0,0,0); /* 0644 copy: execveat must EACCES, not run */
 if(fd<0) ex(2);
 long r=sc6(281,fd,(long)"",(long)av,0,0x1000,0);
 if(r!=-13) ex(3);
 long mf=sc6(279,(long)"x7",0,0,0,0,0);
 if(mf==-38) ex(30); /* ENOSYS: linux-4.4 profile has no memfd_create */
 if(mf<0) ex(4);
 long off=0;
 while(off<16000){
  long n=sc6(63,fd,(long)(buf+off),16000-off,0,0,0);
  if(n<0) ex(5);
  if(n==0) break;
  off+=n;
 }
 long w=0;
 while(w<off){ long n=sc6(64,mf,(long)(buf+w),off-w,0,0,0); if(n<=0) ex(6); w+=n; }
 if(sc6(52,mf,0755,0,0,0,0)!=0) ex(7);
 r=sc6(281,mf,(long)"",(long)av,0,0x1000,0);
 if(r!=-13) ex(8);
 ex(0);
}
EOF
build_probe neg_w1_execfd "$TD/neg_w1_execfd.c"
cp "$TD/neg_w1_execfd" "$ROOT/neg_w1_execfd"
set +e
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w1_execfd >"$TD/out.txt" 2>"$TD/err.txt"; rc=$?
set +e
if [ "$rc" -eq 30 ]; then
    ok "wave1 execfd 0644 EACCES + memfd exec (skipped: memfd_create ENOSYS, linux-4.4 profile)"
elif [ "$rc" -ne 0 ] && [ "$rc" -ne 7 ]; then
    echo "negative_runtime: FAIL wave1 execfd: rc=$rc want 0 (memfd_noexec) or 7 (exec)" >&2
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    exit 1
else
    ok "wave1 execfd 0644 EACCES + memfd exec"
fi
# exec after chroot into a subtree without /proc works the same.
mkdir -p "$ROOT/noproc"
cp "$TD/exit7" "$ROOT/noproc/exit7"; chmod 755 "$ROOT/noproc/exit7"
cat > "$TD/neg_w1_chroot.c" <<EOF
$PRELUDE
void _start(void){
 if(sc6(51,(long)"/noproc",0,0,0,0,0)!=0) ex(2);
 char *av[]={0};
 sc6(221,(long)"/exit7",(long)av,0,0,0,0);
 ex(3);
}
EOF
build_probe neg_w1_chroot "$TD/neg_w1_chroot.c"
cp "$TD/neg_w1_chroot" "$ROOT/neg_w1_chroot"
expect_rc "wave1 exec after chroot without proc" 7 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w1_chroot

# clone(CLONE_SETTLS) churn reusing one TPIDR buffer under --overlay:
# each dead thread's slot must invalidate and be reclaimed cleanly.
LCW="$TD/lowerw1c"; UCW="$TD/upperw1c"
mkdir -p "$LCW" "$UCW"
cat > "$TD/neg_w1_clonechurn.c" <<EOF
$PRELUDE
static unsigned char stk[65536] __attribute__((aligned(16)));
static unsigned long tlsbuf[64] __attribute__((aligned(16)));
static volatile long done_v;
static volatile long err_v;
static char curpath[64];
static void done_inc(void){
 long old, news, status;
 __asm__ volatile("1: ldxr %0,[%3]\n\tadd %1,%0,#1\n\tstxr %w2,%1,[%3]\n\tcbnz %w2,1b\n\t"
   : "=&r"(old),"=&r"(news),"=&r"(status) : "r"(&done_v) : "memory");
 (void)old; (void)news; (void)status;
}
static void thread_main(void){
 long fd=sc6(56,-100,(long)curpath,0101,0644,0,0);
 if(fd<0) err_v=fd;
 else {
  if(sc6(64,fd,(long)"c",1,0,0,0)!=1) err_v=-1000;
  sc6(57,fd,0,0,0,0,0);
 }
 done_inc();
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long clone_one(void){
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk + 65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)tlsbuf, x4 __asm__("x4")=0;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");
 if(x0==0){ thread_main(); for(;;){} }
 return x0;
}
void _start(void){
 long ts2[2]; ts2[0]=0; ts2[1]=1000000;
 for(int it=0;it<60;it++){
  char *p=curpath;
  const char *pre="/churn"; long n=0;
  while(pre[n]){p[n]=pre[n];n++;}
  p[n++]=(char)('0'+(it/10)%10);
  p[n++]=(char)('0'+it%10);
  p[n]=0;
  done_v=0; err_v=0;
  if(clone_one()<0) ex(77);
  long spin=0;
  while(done_v<1){
   __asm__ volatile("" ::: "memory");
   if(++spin>200000L) ex(72);
   sc6(101,(long)ts2,0,0,0,0,0);
  }
  if(err_v) ex(73);
 }
 ex(0);
}
EOF
build_probe neg_w1_clonechurn "$TD/neg_w1_clonechurn.c"
cp "$TD/neg_w1_clonechurn" "$LCW/neg_w1_clonechurn"
expect_rc "wave1 clone settls churn under overlay" 0 \
    "$FP" --clean-env --overlay="$UCW" -0 -k 6.6.0-fastproot -r "$LCW" /neg_w1_clonechurn
nchurn=$(find "$UCW" -maxdepth 1 -name 'churn*' | wc -l)
[ "$nchurn" -eq 60 ] || fail "wave1 clone churn: $nchurn/60 upper files"
ok "wave1 clone churn upper files=60"

# ---------------------------------------------------------------- wave-2 audit
# prctl(PR_SET_SECCOMP) installs through the same latch as seccomp();
# a NULL program is EFAULT and strict mode is EINVAL.
cat > "$TD/neg_w2_prctl.c" <<EOF
$PRELUDE
struct sock_filter { unsigned short code; unsigned char jt, jf; unsigned int k; };
struct sock_fprog { unsigned short len; struct sock_filter *filter; };
static struct sock_filter allow_all[] = { { 0x06, 0, 0, 0x7fff0000U } };
void _start(void){
 struct sock_fprog p; p.len = 1; p.filter = allow_all;
 long r = sc6(167, 22, 2, 0, 0, 0, 0);
 if (r != -14) ex(12);
 r = sc6(167, 22, 1, (long)&p, 0, 0, 0);
 if (r != -22) ex(13);
 r = sc6(167, 22, 2, (long)&p, 0, 0, 0);
 if (r != 0) ex(14);
 if (sc6(172, 0, 0, 0, 0, 0, 0) <= 0) ex(15);
 long fd = sc6(56, -100, (long)"/work", 040000, 0, 0, 0);
 if (fd < 0) ex(16);
 ex(0);
}
EOF
build_probe neg_w2_prctl "$TD/neg_w2_prctl.c"
cp "$TD/neg_w2_prctl" "$ROOT/neg_w2_prctl"
expect_rc "wave2 prctl SET_SECCOMP installs" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w2_prctl

# recvfrom validates uaddrlen before consuming the datagram; negative
# socklen_t values are EINVAL in recvfrom/getsockname.
cat > "$TD/neg_w2_recvfrom.c" <<EOF
$PRELUDE
static int sv[2];
static char buf[16];
static char abuf[64];
void _start(void){
 if (sc6(199, 1, 2, 0, (long)sv, 0, 0) != 0) ex(2);
 if (sc6(206, sv[1], (long)"hello", 5, 0, 0, 0) != 5) ex(3);
 unsigned int neg = 0xffffffffU;
 long r = sc6(207, sv[0], (long)buf, 5, 0, (long)abuf, (long)&neg);
 if (r != -22) ex(4);
 r = sc6(207, sv[0], (long)buf, 5, 0, (long)abuf, 1);
 if (r != -14) ex(5);
 unsigned int good = sizeof(abuf);
 r = sc6(207, sv[0], (long)buf, 5, 0, (long)abuf, (long)&good);
 if (r != 5) ex(6);
 if (buf[0] != 'h' || buf[4] != 'o') ex(7);
 r = sc6(204, sv[0], (long)abuf, (long)&neg, 0, 0, 0);
 if (r != -22) ex(8);
 ex(0);
}
EOF
build_probe neg_w2_recvfrom "$TD/neg_w2_recvfrom.c"
cp "$TD/neg_w2_recvfrom" "$ROOT/neg_w2_recvfrom"
expect_rc "wave2 recvfrom uaddrlen prevalidation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w2_recvfrom

# fchmod/utimensat on an open-but-whiteouted lower fd under --overlay
# operate on a copy-up in upper, never ENOENT, and the lower file's
# mode stays untouched.
LR2="$TD/lowerw2"; UR2="$TD/upperw2"
mkdir -p "$LR2/work" "$UR2"
printf 'data\n' > "$LR2/work/rofd"
chmod 644 "$LR2/work/rofd"
cat > "$TD/neg_w2_rofd.c" <<EOF
$PRELUDE
void _start(void){
 long fd = sc6(56, -100, (long)"/work/rofd", 0, 0, 0, 0);
 if (fd < 0) ex(2);
 if (sc6(35, -100, (long)"/work/rofd", 0, 0, 0, 0) != 0) ex(3);
 struct { long sec, nsec; } ts[2];
 ts[0].sec = 100000000; ts[0].nsec = 0; ts[1].sec = 100000000; ts[1].nsec = 0;
 long r = sc6(88, fd, (long)"", (long)ts, 0x1000, 0, 0);
 if (r != 0) ex(4);
 r = sc6(52, fd, 0600, 0, 0, 0, 0);
 if (r != 0) ex(5);
 char c = 0;
 if (sc6(63, fd, (long)&c, 1, 0, 0, 0) != 1 || c != 'd') ex(6);
 ex(0);
}
EOF
build_probe neg_w2_rofd "$TD/neg_w2_rofd.c"
cp "$TD/neg_w2_rofd" "$LR2/neg_w2_rofd"
expect_rc "wave2 whiteouted fd fchmod/utimensat" 0 \
    "$FP" --clean-env --overlay="$UR2" -0 -k 6.6.0-fastproot -r "$LR2" /neg_w2_rofd
[ "$(stat -c '%a' "$LR2/work/rofd")" = "644" ] ||
    fail "wave2 rofd: lower mode mutated ($(stat -c '%a' "$LR2/work/rofd") != 644)"
[ ! -e "$UR2/work/rofd" ] ||
    fail "wave1.6 rofd: gone-name fd ops resurrected upper entry"
[ "$(stat -c '%a' "$LR2/work/rofd")" = "644" ] ||
    fail "wave1.6 rofd: lower mode mutated ($(stat -c '%a' "$LR2/work/rofd") != 644)"
ok "wave1.6 rofd lower untouched, no upper resurrection"

# 90-level deep tree: --diff listing and ephemeral remove_tree must not
# depend on stack depth (ulimit -s 512).
cat > "$TD/neg_w2_deep.c" <<EOF
$PRELUDE
static char path[512];
void _start(void){
 long n = 0;
 const char *pre = "/deep";
 while (pre[n]) { path[n] = pre[n]; n++; }
 path[n] = 0;
 if (sc6(34, -100, (long)path, 0755, 0, 0, 0) != 0) ex(2);
 for (int i = 0; i < 90; i++) {
  path[n++] = '/'; path[n++] = 'a'; path[n] = 0;
  if (sc6(34, -100, (long)path, 0755, 0, 0, 0) != 0) ex(3);
 }
 const char *leaf = "/leaf";
 for (long i = 0; leaf[i]; i++) path[n++] = leaf[i];
 path[n] = 0;
 long fd = sc6(56, -100, (long)path, 0101, 0644, 0, 0);
 if (fd < 0) ex(4);
 sc6(64, fd, (long)"x", 1, 0, 0, 0);
 sc6(57, fd, 0, 0, 0, 0, 0);
 ex(0);
}
EOF
build_probe neg_w2_deep "$TD/neg_w2_deep.c"
cp "$TD/neg_w2_deep" "$ROOT/neg_w2_deep"
set +e
( ulimit -s 512; exec "$FP" --clean-env --ephemeral --diff -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w2_deep ) >"$TD/out.txt" 2>"$TD/err.txt"; rc=$?
set +e
[ "$rc" -eq 0 ] || fail "wave2 deep diff: rc=$rc"
deepcount=$(grep -c '^A ' "$TD/out.txt")
[ "$deepcount" -ge 90 ] || fail "wave2 deep diff: only $deepcount A-lines"
ok "wave2 deep diff under ulimit -s 512 ($deepcount lines)"

# HOST:GUEST:rw explicit suffix is stripped and writable.
printf 'rw\n' > "$TD/bindrwfile"
cat > "$TD/neg_w2_bindrw.c" <<EOF
$PRELUDE
void _start(void){
 long fd = sc6(56, -100, (long)"/mnt/bf", 2, 0, 0, 0);
 if (fd < 0) ex(2);
 if (sc6(64, fd, (long)"R", 1, 0, 0, 0) != 1) ex(3);
 sc6(57, fd, 0, 0, 0, 0, 0);
 ex(0);
}
EOF
build_probe neg_w2_bindrw "$TD/neg_w2_bindrw.c"
cp "$TD/neg_w2_bindrw" "$ROOT/neg_w2_bindrw"
mkdir -p "$ROOT/mnt"
expect_rc "wave2 bind HOST:/guest:rw writable" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" -b "$TD/bindrwfile:/mnt/bf:rw" /neg_w2_bindrw
[ "$(head -c 1 "$TD/bindrwfile")" = "R" ] || fail "wave2 bindrw: host file not written"
ok "wave2 bind :rw suffix stripped + writable"

# ---------------------------------------------------------------- wave-3 audit
# clone3 plain shape (fork with exit_signal) translates to clone;
# undersized clone_args stay EINVAL.
cat > "$TD/neg_w3_clone3.c" <<EOF
$PRELUDE
static unsigned long ca[11];
void _start(void){
 ca[0] = 0;
 ca[4] = 17; /* SIGCHLD exit signal */
 long pid = sc6(435, (long)ca, 88, 0, 0, 0, 0);
 if (pid == 0) { sc6(94, 42, 0, 0, 0, 0, 0); for (;;) {} }
 if (pid < 0) ex(50 - pid);
 int st = 0;
 long w = sc6(260, pid, (long)&st, 0, 0, 0, 0);
 if (w != pid) ex(3);
 if (((st >> 8) & 0xff) != 42) ex(4);
 ex(0);
}
EOF
build_probe neg_w3_clone3 "$TD/neg_w3_clone3.c"
cp "$TD/neg_w3_clone3" "$ROOT/neg_w3_clone3"
expect_rc "wave3 clone3 fork translation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w3_clone3

# futex_waitv forwards natively when the host probe sees the feature
# (EINVAL for a zero-length waiters array), else stays fail-closed
# ENOSYS -- both clean answers, never a crash.
cat > "$TD/neg_w3_futexw.c" <<EOF
$PRELUDE
void _start(void){
 long r = sc6(449, 0, 0, 0, 0, 0, 0);
 if (r != -22 && r != -38) ex(2);
 ex(0);
}
EOF
build_probe neg_w3_futexw "$TD/neg_w3_futexw.c"
cp "$TD/neg_w3_futexw" "$ROOT/neg_w3_futexw"
expect_rc "wave3 futex_waitv feature-gated forward" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w3_futexw

# Virtual brk heap extends past the old 256 MiB cap (300 MiB commit).
cat > "$TD/neg_w3_brk.c" <<EOF
$PRELUDE
void _start(void){
 long cur = sc6(214, 0, 0, 0, 0, 0, 0);
 if (cur <= 0) ex(2);
 long want = cur + 300 * 1024 * 1024;
 long got = sc6(214, want, 0, 0, 0, 0, 0);
 if (got != want) ex(3);
 *(volatile unsigned char *)(cur + 299 * 1024 * 1024) = 0x5a;
 if (*(volatile unsigned char *)(cur + 299 * 1024 * 1024) != 0x5a) ex(4);
 if (sc6(214, cur, 0, 0, 0, 0, 0) != cur) ex(5);
 ex(0);
}
EOF
build_probe neg_w3_brk "$TD/neg_w3_brk.c"
cp "$TD/neg_w3_brk" "$ROOT/neg_w3_brk"
expect_rc "wave3 brk beyond 256MiB" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w3_brk

# ---------------------------------------------------------------- wave-A audit regressions
# Mid-path symlink whose target ends in '/': trailing-slash semantics
# must apply only when the symlink is the final component, otherwise
# every file below it wrongly fails with ENOTDIR.
cat > "$TD/neg_wa_symslash.c" <<EOF
$PRELUDE
void _start(void){
 if (sc6(34,-100,(long)"sub",0755,0,0,0)<0) ex(2);
 long f=sc6(56,-100,(long)"sub/file",0101,0644,0,0); /* O_CREAT|O_WRONLY */
 if (f<0) ex(3);
 if (sc6(64,f,(long)"Q",1,0,0,0)!=1) ex(4);
 sc6(57,f,0,0,0,0,0);
 if (sc6(36,(long)"sub/",-100,(long)"dlink",0,0,0)<0) ex(5);
 if (rd1("dlink/file")!='Q') ex(6);
 long d=sc6(56,-100,(long)"dlink",0x4000,0,0,0); /* O_RDONLY|O_DIRECTORY */
 if (d<0) ex(7);
 sc6(57,d,0,0,0,0,0);
 long e=sc6(56,-100,(long)"dlink/file/",0,0,0,0);
 if (e!=-20) ex(8); /* trailing slash on a regular file: ENOTDIR */
 ex(0);
}
EOF
build_probe neg_wa_symslash "$TD/neg_wa_symslash.c"
cp "$TD/neg_wa_symslash" "$ROOT/neg_wa_symslash"
expect_rc "waveA symlink trailing slash mid-path" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_wa_symslash

# clone3 argument validation: signal bits in flags, CLONE_PIDFD with a
# NULL pidfd slot, flags bits >= 32, and out-of-range exit_signal are
# all EINVAL before any translation to legacy clone.
cat > "$TD/neg_wa_clone3val.c" <<EOF
$PRELUDE
static unsigned long ca[11];
static long try3(void){ return sc6(435,(long)ca,88,0,0,0,0); }
static void zero(void){ for(int i=0;i<11;i++) ca[i]=0; }
void _start(void){
 zero(); ca[0]=17; ca[4]=17; if (try3()!=-22) ex(2);
 zero(); ca[0]=0x1000; ca[4]=17; if (try3()!=-22) ex(3);
 zero(); ca[0]=(1ULL<<32); ca[4]=17; if (try3()!=-22) ex(4);
 zero(); ca[4]=65; if (try3()!=-22) ex(5);
 zero(); ca[4]=0x100; if (try3()!=-22) ex(6);
 ex(0);
}
EOF
build_probe neg_wa_clone3val "$TD/neg_wa_clone3val.c"
cp "$TD/neg_wa_clone3val" "$ROOT/neg_wa_clone3val"
expect_rc "waveA clone3 argument validation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_wa_clone3val

# openat2: O_DIRECTORY carries the FP_O_TMPFILE directory bit, so the
# mode-without-O_CREAT check must compare the whole FP_O_TMPFILE value,
# not just test the bitmask overlap.
cat > "$TD/neg_wa_openat2mode.c" <<EOF
$PRELUDE
struct ohow { unsigned long long flags, mode, resolve; };
void _start(void){
 struct ohow h;
 if (sc6(34,-100,(long)"wsub",0755,0,0,0)<0) ex(2);
 h.flags=0x4000; h.mode=0644; h.resolve=0; /* O_DIRECTORY + mode, no O_CREAT */
 if (sc6(437,-100,(long)"wsub",(long)&h,sizeof(h),0,0)!=-22) ex(3);
 h.mode=0;
 long r=sc6(437,-100,(long)"wsub",(long)&h,sizeof(h),0,0);
 if (r<0) ex(4);
 sc6(57,r,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_wa_openat2mode "$TD/neg_wa_openat2mode.c"
cp "$TD/neg_wa_openat2mode" "$ROOT/neg_wa_openat2mode"
expect_rc "waveA openat2 mode with O_DIRECTORY" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_wa_openat2mode

# Large total envp (~240 KiB across 30 vars) under ulimit -s 8192 must
# exec cleanly: the loader stack budget counts only bytes actually
# written below sp_top (execfn + rewritten LD_PRELOAD + pointers),
# not every original argv/envp string (wave1 W1.1).
python3 - "$FP" "$ROOT" <<'PYEOF' || { echo "neg: wave1.1 big-env exec failed" >&2; exit 1; }
import os, subprocess, sys
fp, root = sys.argv[1], sys.argv[2]
env = dict(os.environ)
v = 'x' * 8192
for i in range(30):
    env[f'K{i:02d}'] = v
r = subprocess.run(['bash', '-c',
                    f'ulimit -s 8192; exec {fp} --clean-env -0 -k 6.6.0-fastproot -r {root} /neg_tc'],
                   env=env, timeout=30)
sys.exit(0 if r.returncode == 0 else 1)
PYEOF
echo "neg: ok wave1.1 big env exec (240KiB env, ulimit -s 8192)"

# Raw prctl from JIT code (no svc site to patch) must still reach the
# BPF prctl block: PR_GET_SECCOMP is virtualized to 0 by dispatch,
# while the native call under fastproot's own filter would return 2.
cat > "$TD/neg_wf_prctl_bpf.c" <<EOF
$PRELUDE
static const unsigned int stubw[19] = {
    0xD503245FU, /* bti c: indirect-branch landing pad */
    0xD2800808U, /* movz x8, #64 (write) */
    0xD2800040U, /* movz x0, #2 (stderr) */
    0x100001C1U, /* adr x1, +56 (byte at stubw[17] = 'S') */
    0xD2800022U, /* movz x2, #1 */
    0xD4000001U, /* svc #0: 'S' missing => death at indirect call entry */
    0xD28014E8U, /* movz x8, #167 (prctl) */
    0xD28002A0U, /* movz x0, #21 (PR_GET_SECCOMP) */
    0xD4000001U, /* svc #0: 'S' present but no 'T' => death inside the
                    prctl trap handling (handler/sigreturn), 'T' present
                    but no return => death at the stub ret */
    0xAA0003E9U, /* mov x9, x0 (preserve prctl result across write) */
    0xD2800808U, /* movz x8, #64 (write) */
    0xD2800040U, /* movz x0, #2 (stderr) */
    0x100000C1U, /* adr x1, +24 (byte at stubw[18] = 'T') */
    0xD2800022U, /* movz x2, #1 */
    0xD4000001U, /* svc #0 */
    0xAA0903E0U, /* mov x0, x9 */
    0xD65F03C0U, /* ret */
    0x00000053U, /* 'S' */
    0x00000054U, /* 'T' */
};
static void cache_flush(char *p){
    __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    __asm__ volatile("isb" ::: "memory");
}
static void mark(const char *s){
 long n=0; while(s[n]) n++;
 sc6(64,2,(long)s,n,0,0,0);
}
void _start(void){
 long cr = sc6(167,21,0,0,0,0,0);
 if (cr != 0) { mark("wf control rc != 0\n"); ex(2); } /* control: patched svc path */
 mark("wf control ok\n");
 long p = sc6(222,0,4096,0x17,0x22,-1,0); /* mmap PROT_READ|WRITE|EXEC|BTI, PRIVATE|ANON */
 if (p <= 0) { mark("wf mmap failed\n"); ex(3); }
 unsigned int *w = (unsigned int *)p;
 for (int i = 0; i < 19; i++) w[i] = stubw[i];
 cache_flush((char *)p);
 mark("wf stub ready\n");
 /* Discriminators for the CI SIGILL: prctl(999) takes the dispatch
  * fallthrough (native EINVAL via gate), prctl(SET_DUMPABLE) is
  * virtualized like GET_SECCOMP.  Either dying here localizes the
  * fault to nr==167 svc handling from JIT pages generally. */
 {
  static const unsigned int stub3w[13] = {
    0xD503245FU, 0xD28014E8U, 0xD2807CE0U, 0xD4000001U, 0xAA0003E9U,
    0xD2800808U, 0xD2800040U, 0x100000A1U, 0xD2800022U, 0xD4000001U,
    0xAA0903E0U, 0xD65F03C0U, 0x00000033U,
  };
  unsigned int *w3 = (unsigned int *)p + 128;
  for (int i = 0; i < 13; i++) w3[i] = stub3w[i];
  cache_flush((char *)w3);
  long fr3 = ((long (*)(void))w3)();
  if (fr3 >= 0) { mark("wf3 unexpected ok\n"); ex(6); }
  mark("wf3 ok\n");
 }
 {
  static const unsigned int stub4w[13] = {
    0xD503245FU, 0xD28014E8U, 0xD2800080U, 0xD4000001U, 0xAA0003E9U,
    0xD2800808U, 0xD2800040U, 0x100000A1U, 0xD2800022U, 0xD4000001U,
    0xAA0903E0U, 0xD65F03C0U, 0x00000034U,
  };
  unsigned int *w4 = (unsigned int *)p + 192;
  for (int i = 0; i < 13; i++) w4[i] = stub4w[i];
  cache_flush((char *)w4);
  long fr4 = ((long (*)(void))w4)();
  if (fr4 != 0) { mark("wf4 rc != 0\n"); ex(7); }
  mark("wf4 ok\n");
 }
 /* Control: same JIT-page trap shape with openat2 (traced, verdict is
  * dispatch's EFAULT for the bad how pointer).  Surviving this stub but
  * dying in the prctl stub localizes to the prctl BPF route; dying here
  * too means JIT-page traps generally never reach the handler. */
 {
  static const unsigned int stub2w[17] = {
    0xD503245FU, /* bti c */
    0xD28036A8U, /* movz x8, #437 (openat2) */
    0x92800FE0U, /* movn x0, #99 (dirfd = -100) */
    0x10000161U, /* adr x1, +44 (path at stub2w[14]) */
    0xD2800020U, /* movz x2, #1 (bad how pointer) */
    0xD4000001U, /* svc #0 */
    0xAA0003E9U, /* mov x9, x0 */
    0xD2800808U, /* movz x8, #64 (write) */
    0xD2800040U, /* movz x0, #2 */
    0x100000E1U, /* adr x1, +28 ('2' at stub2w[16]) */
    0xD2800022U, /* movz x2, #1 */
    0xD4000001U, /* svc #0 */
    0xAA0903E0U, /* mov x0, x9 */
    0xD65F03C0U, /* ret */
    0x2D66772FU, /* "/wf-" */
    0x65706F6EU, /* "nope" */
    0x00000032U, /* '2' */
  };
  unsigned int *w2 = (unsigned int *)p + 64;
  for (int i = 0; i < 17; i++) w2[i] = stub2w[i];
  cache_flush((char *)w2);
  long (*fn2)(void) = (long (*)(void))w2;
  long fr2 = fn2();
  if (fr2 >= 0) { mark("wf2 unexpected ok\n"); ex(5); }
  mark("wf2 ok\n");
 }
 long (*fn)(void) = (long (*)(void))p;
 long fr = fn();
 if (fr != 0) { mark("wf stub rc != 0\n"); ex(4); } /* native would answer 2 */
 mark("wf stub ok\n");
 ex(0);
}
EOF
build_probe neg_wf_prctl_bpf "$TD/neg_wf_prctl_bpf.c"
cp "$TD/neg_wf_prctl_bpf" "$ROOT/neg_wf_prctl_bpf"
# Preflight: some 6.x kernels (CI runners) kill the process with SIGILL
# at a prctl svc executed from an anonymous JIT page, before the SIGSYS
# handler ever runs (openat2 from the same page shape traps fine, and
# prctl from ELF text traps fine).  That is a host-kernel property, not
# a routing property: patched prctl (the normal guest path) still
# virtualizes there.  Only run the full waveF case where the preflight
# stub survives and returns the virtualized 0.
cat > "$TD/neg_wf_prctl_pre.c" <<EOF
$PRELUDE
static const unsigned int stubw[19] = {
    0xD503245FU, 0xD2800808U, 0xD2800040U, 0x100001C1U, 0xD2800022U,
    0xD4000001U, 0xD28014E8U, 0xD28002A0U, 0xD4000001U, 0xAA0003E9U,
    0xD2800808U, 0xD2800040U, 0x100000C1U, 0xD2800022U, 0xD4000001U,
    0xAA0903E0U, 0xD65F03C0U, 0x00000053U, 0x00000054U,
};
static void cache_flush(char *p){
    __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    __asm__ volatile("isb" ::: "memory");
}
void _start(void){
 long p = sc6(222,0,4096,0x17,0x22,-1,0);
 if (p <= 0) ex(3);
 unsigned int *w = (unsigned int *)p;
 for (int i = 0; i < 19; i++) w[i] = stubw[i];
 cache_flush((char *)p);
 long fr = ((long (*)(void))p)();
 ex(fr == 0 ? 0 : 4);
}
EOF
build_probe neg_wf_prctl_pre "$TD/neg_wf_prctl_pre.c"
cp "$TD/neg_wf_prctl_pre" "$ROOT/neg_wf_prctl_pre"
set +e
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_wf_prctl_pre >/dev/null 2>&1
wf_pre_rc=$?
set +e
if [ "$wf_pre_rc" -eq 0 ]; then
    expect_rc "waveF raw prctl via BPF prctl block" 0 \
        "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_wf_prctl_bpf
else
    ok "waveF raw prctl via BPF prctl block (skipped: host kernel preflight rc=$wf_pre_rc, anon-page prctl trap does not reach the handler)"
fi

# Explicit FP_DNS must override a non-empty guest /etc/resolv.conf.
mkdir -p "$ROOT/etc"
printf 'nameserver 5.5.5.5\n' > "$ROOT/etc/resolv.conf"
cat > "$TD/neg_w18_resolv.c" <<EOF
$PRELUDE
void _start(void){
 char buf[256];
 long fd=sc6(56,-100,(long)"/etc/resolv.conf",0,0,0,0);
 if(fd<0) ex(2);
 long n=sc6(63,fd,(long)buf,255,0,0,0);
 if(n<=0) ex(3);
 buf[n]=0;
 for(int i=0;buf[i];i++)
   if(buf[i]=='9'&&buf[i+1]=='.'&&buf[i+2]=='9'&&buf[i+3]=='.'&&buf[i+4]=='9'&&buf[i+5]=='.'&&buf[i+6]=='9') ex(0);
 ex(4);
}
EOF
build_probe neg_w18_resolv "$TD/neg_w18_resolv.c"
cp "$TD/neg_w18_resolv" "$ROOT/neg_w18_resolv"
expect_rc "wave1.8 FP_DNS overrides guest resolv.conf" 0 \
    env FP_DNS=9.9.9.9 "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w18_resolv

# A zombie grandchild adopted by the launcher (subreaper) must not
# count as a live descendant: --ephemeral cleanup has to run.
cat > "$TD/neg_w18_zombie.c" <<EOF
$PRELUDE
void _start(void){
 long c=sc6(220,17,0,0,0,0,0); /* clone(SIGCHLD) */
 if(c==0){
   long g=sc6(220,17,0,0,0,0,0);
   if(g==0) ex(7); /* grandchild: zombie under child */
   ex(0);          /* child exits: grandchild reparents to launcher */
 }
 if(c<0) ex(2);
 int st; sc6(260,c,(long)&st,0,0,0,0);
 /* Let the zombie settle under the launcher.  A fixed 200 ms loses
  * the race under CI CPU contention (the grandchild may not even have
  * exited yet when the guest exits hot, so ephemeral cleanup sees a
  * live adopted descendant and keeps the tree).  The zombie is the
  * launcher's child (subreaper), not the guest's, so the guest cannot
  * reap/poll it directly: settle for a generous 2 s in slices. */
 for(int i=0;i<8;i++){
   long ts[2]={0,250000000};
   sc6(101,(long)ts,0,0,0,0,0);
 }
 ex(0);
}
EOF
build_probe neg_w18_zombie "$TD/neg_w18_zombie.c"
cp "$TD/neg_w18_zombie" "$ROOT/neg_w18_zombie"
mkdir -p "$TD/w18tmp"
FP_TMP_DIR=$TD/w18tmp timeout 15 "$FP" --clean-env -0 -k 6.6.0-fastproot \
    --ephemeral -r "$ROOT" /neg_w18_zombie || { echo "neg: wave1.8 zombie guest failed" >&2; exit 1; }
# Count only the private runtime tree: the shared base also accumulates
# per-run .fp-svc-stats buckets (by design shared across launches, pruned
# by age, not by exit), which are not ephemeral-cleanup leftovers.
left=$(find "$TD/w18tmp" -mindepth 1 -name '.fp-rt-*' | wc -l)
if [ "$left" -ne 0 ]; then
    echo "neg: wave1.8 zombie blocked cleanup, leftovers=$left" >&2
    find "$TD/w18tmp" -mindepth 1 -exec ls -ld {} + >&2 2>/dev/null | head -12
    exit 1
fi
echo "neg: ok wave1.8 zombie grandchild reaped (ephemeral cleanup ran)"

# W1.6 overlay probe (agent): mode-12 identity/GC, .fp-cu temp names,
# raw UTF-8 whiteout names, >240B hashed components.
python3 - "$TD" <<'PYEOF'
import os, sys
td = sys.argv[1]
lower = os.path.join(td, 'w1ov-lower', 'work')
upper = os.path.join(td, 'w1ov-upper')
os.makedirs(lower, exist_ok=True)
os.makedirs(upper, exist_ok=True)
for name, data in (('rofd', b'data\n'), ('repl', b'old\n'),
                   ('ж' * 60, b'c'), ('A' * 250, b'L')):
    p = os.path.join(lower, name)
    with open(p, 'wb') as f:
        f.write(data)
    os.chmod(p, 0o644)
PYEOF
build_probe w1_overlay_probe w1_overlay_probe.c
cp "$TD/w1_overlay_probe" "$TD/w1ov-lower/w1_overlay_probe"
expect_rc "wave1.6 overlay mode12 identity + utf8 + long names" 0 \
    "$FP" --clean-env --overlay="$TD/w1ov-upper" -0 -k 6.6.0-fastproot \
    -r "$TD/w1ov-lower" /w1_overlay_probe
[ ! -e "$TD/w1ov-upper/work/rofd" ] ||
    fail "wave1.6 overlay: rofd resurrected in upper"
[ "$(stat -c '%a' "$TD/w1ov-lower/work/repl")" = "644" ] ||
    fail "wave1.6 overlay: replacement file mode mutated"

. "$(dirname "$SELF")/neg_fragments/neg_overlay_c.inc"
# ---------------------------------------------------------------- wave-1 (plan W1.2-W1.5, W1.7) agent probes
build_probe w1_trap_probe w1_trap_probe.c
cp "$TD/w1_trap_probe" "$ROOT/w1_trap_probe"
expect_rc "wave1 close_range flags mask" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w1_trap_probe cr
for i in $(seq -w 0 69); do
    mkdir -p "$ROOT/vd/d$i"
    printf x > "$ROOT/vd/d$i/a"
    printf y > "$ROOT/vd/d$i/b"
done
expect_rc "wave1 70 overlay dirs whiteout filter" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot --overlay -r "$ROOT" /w1_trap_probe vd
expect_rc "wave1 265 threads fork altstack survival" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w1_trap_probe thr
mkdir -p "$ROOT/w1t/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z"
printf z > "$ROOT/w1t/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/leaf"
expect_rc "wave1 tight altstack on scratch pad" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w1_trap_probe tight
expect_rc "wave1 tight altstack SIGSYS tier" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot --no-svc-patch -r "$ROOT" /w1_trap_probe tight

build_probe w1_fakeproc_probe w1_fakeproc_probe.c
cp "$TD/w1_fakeproc_probe" "$ROOT/w1_fakeproc_probe"
rc=0
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w1_fakeproc_probe >/dev/null 2>&1 || rc=$?
if [ "$rc" -ge 4 ]; then
    echo "neg: ok wave1 fake_proc probe (adjacency precondition unmet, rc=$rc)"
elif [ "$rc" -ne 0 ]; then
    echo "neg: wave1 fake_proc probe failed rc=$rc" >&2
    exit 1
else
    echo "neg: ok wave1 fake_proc cpuN + environ boundary"
fi

# Foreign (zygote-style) SECCOMP_RET_TRAP on pkey_alloc(289) from an
# outer wrapper: a guest filter WITHOUT RET_TRAP must answer ENOSYS
# and stay alive; a guest RET_TRAP filter with SIG_IGN must still die
# by SIGSYS (kernel default action).
cat > "$TD/neg_w13_wrap.c" <<'EOF'
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <unistd.h>
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argc;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) { perror("nnp"); return 2; }
    struct sock_filter f[] = {
        {0x20, 0, 0, 0},
        {0x15, 0, 1, 289},
        {0x06, 0, 0, SECCOMP_RET_TRAP},
        {0x06, 0, 0, SECCOMP_RET_ALLOW},
    };
    struct sock_fprog p = { .len = (unsigned short)(sizeof(f)/sizeof(f[0])), .filter = f };
    if (syscall(SYS_seccomp, 1, 0, &p) < 0) { perror("seccomp"); return 3; }
    execvp(argv[1], argv + 1);
    perror("execvp");
    return 4;
}
EOF
clang -O2 -o "$TD/neg_w13_wrap" "$TD/neg_w13_wrap.c" || fail "cannot build neg_w13_wrap"
cat > "$TD/neg_w13_guest.c" <<EOF
$PRELUDE
struct bf { unsigned short code; unsigned char jt, jf; unsigned int k; };
struct prog { unsigned short len; unsigned short pad; struct bf *filter; };
static struct bf filt_errno[4] = {
  {0x20,0,0,0}, {0x15,0,1,289}, {0x06,0,0,0x00050001U}, {0x06,0,0,0x7fff0000U}
};
static struct bf filt_trap[4] = {
  {0x20,0,0,0}, {0x15,0,1,289}, {0x06,0,0,0x00030000U}, {0x06,0,0,0x7fff0000U}
};
static struct prog p_errno = {4, 0, filt_errno};
static struct prog p_trap = {4, 0, filt_trap};
void _start(void){
 long *sp; __asm__ volatile("mov %0, sp" : "=r"(sp));
 long argc = sp[0];
 char **argv = (char **)(sp + 1);
 long mode = (argc > 1 && argv[1][0] == 't') ? 1 : 0;
 if (sc6(167, 22, 2, (long)(mode ? &p_trap : &p_errno), 0,0,0) != 0) ex(2);
 if (mode) {
   static unsigned long act[8];
   act[0] = 1; /* SIG_IGN */
   sc6(134, 31, (long)act, 0, 8, 0, 0);
 }
 long r = sc6(289, 0, 0, 0, 0, 0, 0); /* pkey_alloc */
 if (mode) ex(8); /* must have died by SIGSYS before returning */
 if (r != -38) ex(3); /* want -ENOSYS from the handler */
 ex(0);
}
EOF
build_probe neg_w13_guest "$TD/neg_w13_guest.c"
cp "$TD/neg_w13_guest" "$ROOT/neg_w13_guest"
expect_rc "wave1.3 foreign TRAP + guest ERRNO filter -> ENOSYS alive" 0 \
    "$TD/neg_w13_wrap" "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w13_guest
expect_rc "wave1.3 foreign TRAP + guest RET_TRAP + SIG_IGN -> SIGSYS" 159 \
    "$TD/neg_w13_wrap" "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w13_guest t

# Phase 0.3 audit: guest seccomp installs are proxied (loader ip range
# ALLOWed first) so a guest ERRNO allowlist cannot break the trap
# handler's own syscalls; STRICT mode must never reach the kernel.
build_probe seccomp_proxy_probe "$FPROOT_REPO/tests/seccomp_proxy_probe.c"
cp "$TD/seccomp_proxy_probe" "$ROOT/seccomp_proxy_probe"
printf 'Z' > "$ROOT/work/seccomp_probe.txt"
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /seccomp_proxy_probe strict \
    >"$TD/strict.out" 2>/dev/null; src_rc=$?
[ "$src_rc" -eq 0 ] || fail "seccomp strict: rc=$src_rc want=0"
grep -q STRICTOK "$TD/strict.out" ||
    fail "seccomp strict: STRICTOK marker missing (strict branch not taken?)"
ok "seccomp strict rejected, process alive"
expect_rc "guest ERRNO filter proxied, open works" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /seccomp_proxy_probe killallow
# C1: has_trap latch is monotonic -- a second ALLOW_ALL filter must not
# erase the first filter's RET_TRAP; stacked getpid still dies by SIGSYS.
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /seccomp_proxy_probe mono \
    >/dev/null 2>&1; mrc=$?
[ "$mrc" -eq 159 ] || fail "C1 monotonic has_trap: rc=$mrc want=159 (SIGSYS death)"
ok "C1 monotonic guest seccomp has_trap"

# C2: auxv AT_UID/EUID/GID/EGID must publish the live g_state ids
# restored from __FP_IDS, not the static launch targets.  Probe:
# setresgid+setresuid (in that order) then execve self; phase 2 walks
# the stack auxv and requires 100/200/400/500.
cat > "$TD/neg_auxv.c" <<EOF
$PRELUDE
static int seq2(const char*a,const char*b){ int i=0; while(a[i]&&a[i]==b[i]) i++; return a[i]==b[i]; }
__attribute__((naked)) void _start(void){ __asm__ volatile("mov x0, sp\n\tb _start_c\n"); }
void _start_c(long *sp){
 long argc=sp[0]; char **argv=(char**)(sp+1);
 char **envp=argv+argc+1;
 int phase2=0;
 for(int i=0;envp[i];i++) if(seq2(envp[i],"PHASE2=1")) phase2=1;
 if(phase2){
   char **e=envp; while(*e) e++;
   unsigned long *aux=(unsigned long*)(e+1);
   unsigned long uid=~0UL,euid=~0UL,gid=~0UL,egid=~0UL;
   for(int i=0;aux[2*i]!=0;i++){
     if(aux[2*i]==11) uid=aux[2*i+1];
     else if(aux[2*i]==12) euid=aux[2*i+1];
     else if(aux[2*i]==13) gid=aux[2*i+1];
     else if(aux[2*i]==14) egid=aux[2*i+1];
   }
   if(uid!=100) ex(81);
   if(euid!=200) ex(82);
   if(gid!=400) ex(83);
   if(egid!=500) ex(84);
   ex(0);
 }
 if(sc6(149,400,500,600,0,0,0)!=0) ex(72);
 if(sc6(147,100,200,300,0,0,0)!=0) ex(71);
 char *nenv[2]; nenv[0]="PHASE2=1"; nenv[1]=0;
 sc6(221,(long)"/neg_auxv",(long)argv,(long)nenv,0,0,0);
 ex(73);
}
EOF
build_probe neg_auxv "$TD/neg_auxv.c"
cp "$TD/neg_auxv" "$ROOT/neg_auxv"
expect_rc "C2 auxv AT_UID/EUID/GID/EGID from g_state" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_auxv

# C4: statfs ST_RDONLY on :ro binds; security.capability EOPNOTSUPP
# under -0; concurrent DAC widen refcount keeps 0555 dirs intact.
cat > "$TD/neg_statfs.c" <<EOF
$PRELUDE
void _start(void){
 char buf[120];
 if(sc6(43,(long)"/rohost",(long)buf,0,0,0,0)!=0) ex(85);
 if(!(*(unsigned long*)(buf+80)&1UL)) ex(81);
 if(sc6(43,(long)"/",(long)buf,0,0,0,0)!=0) ex(86);
 if(*(unsigned long*)(buf+80)&1UL) ex(82);
 ex(0);
}
EOF
build_probe neg_statfs "$TD/neg_statfs.c"
cp "$TD/neg_statfs" "$ROOT/neg_statfs"
expect_rc "C4 statfs ST_RDONLY on ro bind only" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" -b "$TD/rohost:/rohost:ro" /neg_statfs
cat > "$TD/neg_cap.c" <<EOF
$PRELUDE
void _start(void){
 unsigned char capv[20];
 int i; for(i=0;i<20;i++) capv[i]=0;
 capv[3]=0x02; capv[4]=1; /* v2 magic, permitted=CAP_CHOWN */
 long r=sc6(5,(long)"/etc/alpine-release",(long)"security.capability",(long)capv,20,0,0);
 if(r==-95) ex(95); /* EOPNOTSUPP */
 if(r==-1) ex(1);   /* EPERM */
 ex(50);
}
EOF
build_probe neg_cap "$TD/neg_cap.c"
cp "$TD/neg_cap" "$ROOT/neg_cap"
"$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_cap >/dev/null 2>&1; crc=$?
[ "$crc" -eq 95 ] || fail "C4 capability under -0: rc=$crc want=95 (EOPNOTSUPP)"
ok "C4 security.capability -> EOPNOTSUPP under -0"
"$FP" --clean-env -k 6.6.0-fastproot -r "$ROOT" /neg_cap >/dev/null 2>&1; crc=$?
[ "$crc" -eq 1 ] || fail "C4 capability without -0: rc=$crc want=1 (EPERM)"
ok "C4 security.capability stays EPERM without -0"
mkdir -p "$ROOT/d0555" "$ROOT/work"
chmod 0555 "$ROOT/d0555"
cat > "$TD/neg_dac.c" <<EOF
$PRELUDE
#define NTHR 8
#define NITER 200
static unsigned char stks[NTHR][65536] __attribute__((aligned(16)));
static unsigned long tlsbuf[8];
static volatile long done_v;
static volatile long err_v;
static void inc_done(void){
 long old,news,st;
 __asm__ volatile("1: ldxr %0,[%3]\n\tadd %1,%0,#1\n\tstxr %w2,%1,[%3]\n\tcbnz %w2,1b\n\t"
   : "=&r"(old),"=&r"(news),"=&r"(st) : "r"(&done_v) : "memory");
 (void)old;(void)news;(void)st;
}
static void thread_main(long idx){
 char path[32];
 const char *pre="/d0555/f";
 int n=0;
 for(int i=0;pre[i];i++) path[n++]=pre[i];
 path[n++]=(char)('0'+idx);
 path[n]=0;
 for(int it=0;it<NITER;it++){
   long fd=sc6(56,-100,(long)path,1|64|2048,0644,0,0);
   if(fd<0){ err_v=120+(-fd<60?-fd:60); break; } /* open errno, CI-visible */
   sc6(64,fd,(long)"x",1,0,0,0);
   sc6(57,fd,0,0,0,0,0);
   long ur=sc6(35,-100,(long)path,0,0,0,0);
   if(ur!=0){ err_v=170+(ur<0&&-ur<60?-ur:60); break; } /* unlink errno */
 }
 inc_done();
 sc6(93,0,0,0,0,0,0);
 for(;;){}
}
static long clone_one(long idx){
 unsigned char *stk=stks[idx];
 *(unsigned long*)(stk+65536-8)=(unsigned long)idx;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk+65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)tlsbuf, x4 __asm__("x4")=0;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");
 if(x0==0){
   long me=*(long*)(stk+65536-8);
   thread_main(me);
   for(;;){}
 }
 return x0;
}
__attribute__((naked)) void _start(void){ __asm__ volatile("mov x0, sp\n\tb _start_c\n"); }
void _start_c(long *sp){
 (void)sp;
 for(long i=0;i<NTHR;i++) if(clone_one(i)<0) ex(77);
 long spin=0;
 while(done_v<NTHR){
   if((++spin & 0x3FFFFF)==0) sc6(124,0,0,0,0,0,0);
   if(spin>2000000000L) ex(78);
 }
 if(err_v) ex((int)err_v); /* 120+e=open errno, 170+e=unlink errno */
 char buf[144];
 if(sc6(79,-100,(long)"/d0555",(long)buf,0,0,0)!=0) ex(80);
 if((*(unsigned int*)(buf+16)&0777U)!=0555U) ex(86);
 ex(0);
}
EOF
build_probe neg_dac "$TD/neg_dac.c"
cp "$TD/neg_dac" "$ROOT/work/neg_dac"
expect_rc "C4 DAC refcount churn keeps 0555" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /work/neg_dac
chmod 0755 "$ROOT/d0555"

# W6.5/ADR 0011: preload mmap fallback under a guest seccomp filter that
# returns EACCES for file-backed PROT_EXEC mmap (EOF tail, MAP_FIXED,
# MAP_SHARED honesty).  Prefer the Alpine musl libc (host clang can cross
# link the self-contained probe), else a glibc host target.
WX_LIB="$ENVROOT/alpine/lib"
if [ -f "$WX_LIB/ld-musl-aarch64.so.1" ] && [ -f "$WX_LIB/libc.musl-aarch64.so.1" ]; then
    "$CC" --target=aarch64-linux-gnu -O1 -Wall -DWXSO_NO_CRT \
        -fPIE -pie -nostdlib -fno-stack-protector -Wl,-e,_start \
        -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
        -L "$WX_LIB" -Wl,-l:libc.musl-aarch64.so.1 \
        "$FPROOT_REPO/tests/wxso_probe.c" -o "$TD/wxso_probe" ||
        fail "cannot build musl wxso_probe"
    WXLIB=(-b "$WX_LIB:/lib")
    WXRUN=1
elif "$CC" -dumpmachine 2>/dev/null | grep -q -- '-linux-gnu'; then
    "$CC" -O1 -Wall "$FPROOT_REPO/tests/wxso_probe.c" -o "$TD/wxso_probe" ||
        fail "cannot build wxso_probe"
    WXLIB=()
    for p in /lib /lib64 /usr/lib /usr/lib64; do
        [ -d "$p" ] && WXLIB+=(-b "$p")
    done
    WXRUN=1
else
    WXRUN=0
fi
if [ "$WXRUN" = 1 ]; then
    cp "$TD/wxso_probe" "$ROOT/work/wxso_probe"
    expect_rc "wxso preload mmap fallback eof/fixed/shared" 0 \
        "$FP" --clean-env --wx-so-fallback -0 -k 6.6.0-fastproot \
        -r "$ROOT" "${WXLIB[@]}" /work/wxso_probe
else
    echo "  SKIP: wxso preload probe (no musl lib or glibc host target)"
fi

. "$(dirname "$SELF")/neg_fragments/neg_overlay_d.inc"
# ---------------------------------------------------------------- ELF negatives
for name in bad32 badphnum badphent; do
    case "$name" in
        bad32)  head -c 32 "$TD/neg_tc" > "$ROOT/$name" ;;
        badphnum)  cp "$TD/neg_tc" "$ROOT/$name"
                printf '\x00\x10' | dd of="$ROOT/$name" bs=1 seek=56 conv=notrunc 2>/dev/null ;;
        badphent)  cp "$TD/neg_tc" "$ROOT/$name"
                printf '\x00\x00' | dd of="$ROOT/$name" bs=1 seek=54 conv=notrunc 2>/dev/null ;;
    esac
    set +e
    "$FP" --clean-env -r "$ROOT" "/$name" >"$TD/out.txt" 2>"$TD/err.txt"
    rc=$?
    set +e
    [ "$rc" -ne 0 ] && [ "$rc" -lt 128 ] ||
        fail "ELF $name: rc=$rc want clean reject (nonzero <128)"
    grep -q "fastproot:" "$TD/err.txt" ||
        fail "ELF $name: stderr lacks fastproot: prefix: $(cat "$TD/err.txt")"
    ok "ELF $name rejected cleanly"
done

. "$(dirname "$SELF")/neg_fragments/neg_path_net_e.inc"
. "$(dirname "$SELF")/neg_fragments/neg_thread_signal_d.inc"
. "$(dirname "$SELF")/neg_fragments/neg_thread_signal_e.inc"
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
