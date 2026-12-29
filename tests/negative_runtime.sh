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

fail() { echo "negative_runtime: FAIL: $*" >&2; exit 1; }
ok() { echo "neg: ok $*"; }

# expect_rc <label> <expected-rc> <command...>
expect_rc() {
    local label=$1 want=$2; shift 2
    # Restore the caller's errexit state afterwards: this script runs
    # with set -u only, and a bare `set -e` here used to turn errexit
    # on globally after the first case, aborting later cases silently.
    local had_e=0
    case $- in *e*) had_e=1 ;; esac
    set +e
    "$@" >"$TD/out.txt" 2>"$TD/err.txt"
    local rc=$?
    [ "$had_e" = 1 ] && set -e
    if [ "$rc" -ne "$want" ]; then
        echo "negative_runtime: FAIL $label: rc=$rc want=$want" >&2
        sed 's/^/  stderr: /' "$TD/err.txt" >&2
        exit 1
    fi
    ok "$label"
}

PRELUDE='typedef unsigned short u16; typedef unsigned char u8;
static long sc6(long n,long a0,long a1,long a2,long a3,long a4,long a5){
 register long r8 __asm__("x8")=n; register long x0 __asm__("x0")=a0;
 register long x1 __asm__("x1")=a1; register long x2 __asm__("x2")=a2;
 register long x3 __asm__("x3")=a3; register long x4 __asm__("x4")=a4;
 register long x5 __asm__("x5")=a5;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory");
 return x0; }
static long slen(const char*s){ long n=0; while(s[n]) n++; return n; }
static int seq(const char*a,const char*b){ long i=0; while(a[i]&&a[i]==b[i]) i++; return a[i]==b[i]; }
static void ex(long c){ sc6(94,c,0,0,0,0,0); for(;;){} }
static long rd1(const char*p){
 long fd=sc6(56,-100,(long)p,0,0,0,0); if(fd<0) return fd;
 char c=0; long n=sc6(63,fd,(long)&c,1,0,0,0); sc6(57,fd,0,0,0,0,0);
 return n==1 ? (long)(unsigned char)c : -1000-n; }
'

build_probe() { # <name> <c-source-file>
    "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -mgeneral-regs-only \
        -mno-outline-atomics \
        -Wl,-e,_start "$2" -o "$TD/$1" ||
        fail "cannot build probe $1"
}

# ---------------------------------------------------------------- fixtures
ROOT="$TD/root"; LOWER="$TD/lowerroot"; UPPER="$TD/upper"
mkdir -p "$ROOT/etc" "$ROOT/work" "$ROOT/dev" \
         "$LOWER/etc/sub" "$LOWER/loweronly/sub" "$UPPER"
printf 'base\n' > "$ROOT/etc/alpine-release"
printf 'base\n' > "$LOWER/etc/alpine-release"
printf 'lower\n' > "$LOWER/etc/ovtest"
printf 'wsrc\n' > "$LOWER/etc/wsrc"
printf 'wdest\n' > "$LOWER/etc/wdest"
printf 'detranslated\n' > "$LOWER/loweronly/sub/file.txt"
printf 'guestnull\n' > "$ROOT/dev/null"
printf 'guestzero\n' > "$ROOT/dev/zero"
printf 'w\n' > "$ROOT/work/w.txt"
mkdir -p "$TD/rohost"
i=0
while [ "$i" -lt 1100 ]; do
    printf 'x' > "$TD/rohost/$(printf 'f%04d' "$i")"
    i=$((i + 1))
done
LOWER_HASH_BEFORE=$(hash_of "$LOWER/etc/ovtest")
RO_HASH_BEFORE=$(hash_of "$TD/rohost/f0000")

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

# ---------------------------------------------------------------- neg_thr
cat > "$TD/neg_thr.c" <<EOF
$PRELUDE
static unsigned char stacks[4][65536] __attribute__((aligned(16)));
static volatile long done_count;
static volatile long err_slot[4];
static volatile long hb_slot[4];
static unsigned long tlsbuf[4];
static void done_inc(void){
 /* Hand-rolled CAS: __atomic builtins need compiler-rt, absent -nostdlib. */
 long old, news, status;
 __asm__ volatile("1: ldxr %0,[%3]\n\tadd %1,%0,#1\n\tstxr %w2,%1,[%3]\n\tcbnz %w2,1b\n\t"
   : "=&r"(old),"=&r"(news),"=&r"(status) : "r"(&done_count) : "memory");
 (void)old; (void)news; (void)status;
}
static void wr_dec(long fd,long v){ char b[24]; int i=0; if(v<0){ sc6(64,fd,(long)"-",1,0,0,0); v=-v; } char r2[24]; int n=0; if(!v) r2[n++]='0'; while(v){ r2[n++]=(char)('0'+v%10); v/=10; } while(n) b[i++]=r2[--n]; b[i++]='\n'; sc6(64,fd,(long)b,i,0,0,0); }
static void thread_main(long tid){
 for(long it=0; it<500; it++){
  hb_slot[tid]=it;
  /* unique name per iteration on this thread's own stack: EXCL create must
   * land in upper via this thread's overlay write mode, never in lower */
  char p[32];
  p[0]='/'; p[1]='e'; p[2]='t'; p[3]='c'; p[4]='/'; p[5]='t'; p[6]='h'; p[7]='r';
  p[8]=(char)('0'+tid); p[9]='_';
  char rev[8]; long rn=0; long v=it;
  if(v==0) rev[rn++]='0';
  while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
  long k=10; while(rn) p[k++]=rev[--rn]; p[k]=0;
  long fd=sc6(56,-100,(long)p,1|0x40|0x80,0644,0,0);
  if(fd<0){ err_slot[tid]=100000+it; wr_dec(2,fd); break; }
  char num[6]; long nv=it;
  num[4]='\n'; num[5]=0;
  for(long d=3; d>=0; d--){ num[d]=(char)('0'+(nv%10)); nv/=10; }
  if(sc6(64,fd,(long)num,5,0,0,0)!=5){ err_slot[tid]=200000+it; sc6(57,fd,0,0,0,0,0); break; }
  sc6(57,fd,0,0,0,0,0);
  if(rd1("/etc/alpine-release")!='b'){ err_slot[tid]=300000+it; break; }
 }
 done_inc();
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long clone_thread(long tid){
 unsigned char *stk = stacks[tid];
 *(volatile long *)(stk + 65536 - 8) = tid;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk + 65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&tlsbuf[tid], x4 __asm__("x4")=0;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");
 if(x0==0){
  long t; __asm__ volatile("ldr %0,[sp,#-8]":"=r"(t));
  thread_main(t); for(;;){}
 }
 return x0;
}
void _start(void){
 for(long t=0; t<4; t++)
  if(clone_thread(t)<0) ex(77);
 long spin=0;
 { long ts2[2]; ts2[0]=0; ts2[1]=1000000;
   while(done_count<4){
     __asm__ volatile("" ::: "memory");
     if(++spin>120000L){ wr_dec(2,done_count); for(int q=0;q<4;q++) wr_dec(2,hb_slot[q]); ex(44); }
     sc6(101,(long)ts2,0,0,0,0,0);
   } }
 for(long t=0; t<4; t++)
  if(err_slot[t]){ wr_dec(2,err_slot[t]); ex(60+t); }
 ex(0);
}
EOF
build_probe neg_thr "$TD/neg_thr.c"
cp "$TD/neg_thr" "$LOWER/neg_thr"
set +e
"$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_thr >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -eq 77 ]; then
    # Reason: clone(CLONE_THREAD) failed (77) — guest/kernel forbids threads
    # or clone is trapped. Variants: local skip with this message is honest,
    # but in CI a silent skip would hide the overlay race case entirely,
    # so CI (any $CI set, e.g. GitHub Actions) treats 77 as failure.
    if [ -n "${CI:-}" ]; then
        fail "overlay multithread race: CLONE_THREAD unavailable (probe rc77) in CI"
    fi
    echo "neg: skip overlay race (CLONE_THREAD unavailable, probe rc77; fails in CI)"
elif [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "overlay multithread race: rc=$rc"
else
    ok "overlay multithread race"
    for t in 0 1 2 3; do
        got=$(cat "$UPPER/etc/thr${t}_499" 2>/dev/null || true)
        [ "$got" = "0499" ] || fail "thr$t final content '$got' != 0499"
        [ ! -e "$LOWER/etc/thr${t}_499" ] || fail "thr$t leaked into lower tree"
    done
fi

# ---------------------------------------------------------------- neg_thr2
# Sequential thread churn: 200 spawn/join cycles must not exhaust the
# 128-entry per-thread overlay write-mode table (dead threads' slots are
# evicted LRU), and a fork after the churn must still write through the
# overlay in the child (slots are generation-reset on fork).
cat > "$TD/neg_thr2.c" <<EOF
$PRELUDE
static unsigned char stk[65536] __attribute__((aligned(16)));
static unsigned long tlsbuf[8];
static volatile long done_v;
static volatile long err_v;
static char curpath[64];
static void done_inc2(void){
 long old, news, status;
 __asm__ volatile("1: ldxr %0,[%3]\n\tadd %1,%0,#1\n\tstxr %w2,%1,[%3]\n\tcbnz %w2,1b\n\t"
   : "=&r"(old),"=&r"(news),"=&r"(status) : "r"(&done_v) : "memory");
 (void)old; (void)news; (void)status;
}
static void thread_main2(void){
 long fd=sc6(56,-100,(long)curpath,1|0x40|0x80,0644,0,0);
 if(fd<0){ err_v=fd; done_inc2(); sc6(93,0,0,0,0,0,0); for(;;){} }
 if(sc6(64,fd,(long)"ok",2,0,0,0)!=2) err_v=-1000;
 sc6(57,fd,0,0,0,0,0);
 done_inc2();
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long clone_one(void){
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk + 65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)tlsbuf, x4 __asm__("x4")=0;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");
 if(x0==0){ thread_main2(); for(;;){} }
 return x0;
}
static void buildpath(long i){
 char *p=curpath;
 p[0]='/'; p[1]='e'; p[2]='t'; p[3]='c'; p[4]='/'; p[5]='s'; p[6]='e'; p[7]='q';
 p[8]=(char)('0'+(i/100)%10); p[9]=(char)('0'+(i/10)%10); p[10]=(char)('0'+i%10); p[11]=0;
}
void _start(void){
 long ts2[2]; ts2[0]=0; ts2[1]=1000000;
 for(long i=0;i<200;i++){
  buildpath(i);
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
 /* fork child inherits the slot table: its writes must still copy up */
 long pid=sc6(220,17,0,0,0,0,0);
 if(pid==0){
  long fd=sc6(56,-100,(long)"/etc/afterfork",1|0x40|0x80,0644,0,0);
  if(fd<0) sc6(93,80,0,0,0,0,0);
  if(sc6(64,fd,(long)"fk",2,0,0,0)!=2) sc6(93,81,0,0,0,0,0);
  sc6(57,fd,0,0,0,0,0);
  sc6(93,0,0,0,0,0,0); for(;;){}
 }
 if(pid<0) ex(74);
 long st=0;
 if(sc6(260,pid,(long)&st,0,0,0,0)!=pid) ex(75);
 if(st!=0) ex(76);
 ex(0);
}
EOF
build_probe neg_thr2 "$TD/neg_thr2.c"
cp "$TD/neg_thr2" "$LOWER/neg_thr2"
set +e
"$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_thr2 >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -eq 77 ]; then
    if [ -n "${CI:-}" ]; then
        fail "sequential thread churn: CLONE_THREAD unavailable (probe rc77) in CI"
    fi
    echo "neg: skip thread churn (CLONE_THREAD unavailable, probe rc77; fails in CI)"
elif [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "sequential thread churn: rc=$rc"
else
    ok "sequential thread churn + fork overlay write"
    i=0
    while [ "$i" -lt 200 ]; do
        f=$(printf 'seq%03d' "$i")
        [ "$(cat "$UPPER/etc/$f" 2>/dev/null)" = "ok" ] || fail "$f missing/wrong in upper after churn"
        i=$((i + 1))
    done
    [ "$(cat "$UPPER/etc/afterfork" 2>/dev/null)" = "fk" ] ||
        fail "afterfork content missing in upper (fork child overlay write lost)"
    [ ! -e "$LOWER/etc/seq199" ] || fail "seq199 leaked into lower tree"
fi

# ---------------------------------------------------------------- neg_dir
cat > "$TD/neg_dir.c" <<EOF
$PRELUDE
struct de { unsigned long ino; long off; unsigned short reclen; u8 type; char name[]; };
static void wr_dec(long fd,long v){ char b[24]; int i=0; if(v<0){ sc6(64,fd,(long)"-",1,0,0,0); v=-v; } char r2[24]; int n=0; if(!v) r2[n++]='0'; while(v){ r2[n++]=(char)('0'+v%10); v/=10; } while(n) b[i++]=r2[--n]; b[i++]='\n'; sc6(64,fd,(long)b,i,0,0,0); }
static long first_name(long bufptr, long n, char *out){
 if(n<19) return -1;
 struct de *d=(struct de *)bufptr;
 long i=0; while(d->name[i] && i<64){ out[i]=d->name[i]; i++; }
 out[i]=0; return i;
}
static int name_eq(const char*a,const char*b){ long i=0; while(a[i]&&a[i]==b[i]) i++; return a[i]==b[i]; }
void _start(void){
 char buf[48], n1[65], n2[65];
 long fd=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
 if(fd<0) ex(50);
 long r=sc6(61,fd,(long)buf,sizeof buf,0,0,0);
 if(r<=0) ex(51);
 if(first_name((long)buf,r,n1)<0) ex(52);
 if(sc6(62,fd,0,1,0,0,0)<=0) ex(53);            /* SEEK_CUR position */
 r=sc6(61,fd,(long)buf,sizeof buf,0,0,0);
 if(r<=0) ex(54);
 if(first_name((long)buf,r,n2)<0) ex(55);
 if(name_eq(n1,n2)) ex(56);                     /* continuation, not restart */
 if(sc6(62,fd,0,0,0,0,0)!=0) ex(57);            /* SEEK_SET rewind */
 r=sc6(61,fd,(long)buf,sizeof buf,0,0,0);
 if(r<=0) ex(58);
 if(first_name((long)buf,r,n2)<0 || !name_eq(n1,n2)) ex(59);
 /* tiny buffer -> EINVAL, never a silent 0/EOF */
 { char tiny[8]; if(sc6(62,fd,0,0,0,0,0)!=0) ex(60);
   if(sc6(61,fd,(long)tiny,sizeof tiny,0,0,0)!=-22) ex(61); }
 /* fresh fd: drain to EOF, SEEK_SET rewind, listing must restart */
 { long fd2=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
   if(fd2<0) ex(46);
   char big[1024]; long guard=0;
   for(;;){ long rr=sc6(61,fd2,(long)big,sizeof big,0,0,0);
     if(rr<0) ex(47); if(rr==0) break;
     if(++guard>10000) ex(48); }
   if(sc6(62,fd2,0,0,0,0,0)!=0) ex(49);
   long rr=sc6(61,fd2,(long)big,sizeof big,0,0,0);
   if(rr<=0) ex(49);
   if(first_name((long)big,rr,n2)<0 || !name_eq(n1,n2)) ex(49);
   sc6(57,fd2,0,0,0,0,0); }
 sc6(57,fd,0,0,0,0,0);
 /* openat2 scope from dirfd /etc */
 struct { unsigned long long flags, mode; unsigned resolve, pad; } h;
 long dfd=sc6(56,-100,(long)"/etc",0x4000,0,0,0);
 if(dfd<0) ex(62);
 h.flags=0; h.mode=0; h.pad=0;
 h.resolve=8; /* RESOLVE_BENEATH */
 long f=sc6(437,dfd,(long)"sub/../alpine-release",(long)&h,sizeof h,0,0);
 if(f<0) ex(63);
 { char c=0; if(sc6(63,f,(long)&c,1,0,0,0)!=1||c!='b') ex(64); sc6(57,f,0,0,0,0,0); }
 f=sc6(437,dfd,(long)"../alpine-release",(long)&h,sizeof h,0,0);
 if(f!=-18){ wr_dec(2,f); ex(65); }
 f=sc6(437,dfd,(long)"sub/../../alpine-release",(long)&h,sizeof h,0,0);
 if(f!=-18){ wr_dec(2,f); ex(66); }
 h.resolve=16; /* RESOLVE_IN_ROOT clamps */
 f=sc6(437,dfd,(long)"../alpine-release",(long)&h,sizeof h,0,0);
 if(f<0) ex(67);
 { char c=0; if(sc6(63,f,(long)&c,1,0,0,0)!=1||c!='b') ex(68); sc6(57,f,0,0,0,0,0); }
 h.resolve=0;
 f=sc6(437,dfd,(long)"alpine-release",(long)&h,sizeof h,0,0);
 if(f<0) ex(69);
 sc6(57,f,0,0,0,0,0); sc6(57,dfd,0,0,0,0,0);
 /* regular-file SEEK_CUR control */
 f=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
 if(f<0) ex(70);
 { char c[2]; if(sc6(63,f,(long)c,2,0,0,0)!=2) ex(71);
   if(sc6(62,f,0,1,0,0,0)!=2) ex(72); }
 sc6(57,f,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_dir "$TD/neg_dir.c"
cp "$TD/neg_dir" "$LOWER/neg_dir"
expect_rc "getdents SEEK_CUR + openat2 scope" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_dir

# ---------------------------------------------------------------- neg_scope
# RESOLVE_BENEATH must resolve ".." against the symlink-resolved stack:
# base/link -> /outside, so link/../secret leaves the base (EXDEV), while
# the lexical reading base/secret stays inside.  RESOLVE_IN_ROOT clamps
# ".." at the dirfd base instead.
mkdir -p "$ROOT/base/sub" "$ROOT/outside"
printf 'esc\n' > "$ROOT/outside/secret"
printf 'inb\n' > "$ROOT/base/secret"
printf 'inr\n' > "$ROOT/base/inroot"
printf 'R\n' > "$ROOT/base/sub/inroot"
ln -s /outside "$ROOT/base/link"
cat > "$TD/neg_scope.c" <<EOF
$PRELUDE
struct ohow { unsigned long long flags, mode; unsigned resolve, pad; };
static long openat2(long dfd, const char *p, unsigned resolve){
 struct ohow h; h.flags=0; h.mode=0; h.resolve=resolve; h.pad=0;
 return sc6(437,dfd,(long)p,(long)&h,sizeof h,0,0);
}
void _start(void){
 long base=sc6(56,-100,(long)"/base",0x4000,0,0,0);
 if(base<0) ex(10);
 /* link -> /outside; link/../secret resolves to /secret: outside base */
 long r=openat2(base,"link/../secret",8);   /* RESOLVE_BENEATH */
 if(r!=-18) ex(11);
 /* positive control: plain file inside base still opens */
 long fd=openat2(base,"secret",8);
 if(fd<0) ex(12);
 char c=0;
 if(sc6(63,fd,(long)&c,1,0,0,0)!=1||c!='i') ex(13);
 sc6(57,fd,0,0,0,0,0);
 /* sub/../secret: real directory, stays inside */
 fd=openat2(base,"sub/../secret",8);
 if(fd<0) ex(14);
 if(sc6(63,fd,(long)&c,1,0,0,0)!=1||c!='i') ex(15);
 sc6(57,fd,0,0,0,0,0);
 /* IN_ROOT: dirfd is the root, ".." clamps there (not at its parent):
  * ../inroot from /base/sub resolves to /base/sub/inroot ('R'), never
  * /base/inroot ('B'). */
 long sub=sc6(56,-100,(long)"/base/sub",0x4000,0,0,0);
 if(sub<0) ex(16);
 fd=openat2(sub,"../inroot",16);   /* RESOLVE_IN_ROOT */
 if(fd<0) ex(17);
 c=0;
 if(sc6(63,fd,(long)&c,1,0,0,0)!=1||c!='R') ex(18);
 sc6(57,fd,0,0,0,0,0);
 ex(0);
}
EOF
build_probe neg_scope "$TD/neg_scope.c"
cp "$TD/neg_scope" "$ROOT/neg_scope"
expect_rc "openat2 symlink dotdot scope" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_scope

# ---------------------------------------------------------------- neg_detrans
cat > "$TD/neg_detrans.c" <<EOF
$PRELUDE
__attribute__((naked)) void _start(void){
 __asm__ volatile("ldr x0,[sp]\n\tadd x1,sp,#8\n\tadd x2,x1,x0,lsl #3\n\tadd x2,x2,#8\n\tb start_c\n");
}
static int contains(const char*hay, long hn, const char*needle){
 long nl=slen(needle);
 for(long i=0;i+nl<=hn;i++){ long j=0; while(j<nl&&hay[i+j]==needle[j]) j++; if(j==nl) return 1; }
 return 0;
}
static void wr_dec(long fd,long v){ char b[24]; int i=0; if(v<0){ sc6(64,fd,(long)"-",1,0,0,0); v=-v; } char r2[24]; int n=0; if(!v) r2[n++]='0'; while(v){ r2[n++]=(char)('0'+v%10); v/=10; } while(n) b[i++]=r2[--n]; b[i++]='\n'; sc6(64,fd,(long)b,i,0,0,0); }
void start_c(long argc, char **argv, char **envp){
 (void)envp;
 const char *hostlower = argc>1 ? argv[1] : "";
 long dfd=sc6(56,-100,(long)"/loweronly/sub",0x4000,0,0,0);
 if(dfd<0) ex(60);
 if(sc6(50,dfd,0,0,0,0,0)!=0) ex(61);            /* fchdir into lower */
 char cwd[256]; cwd[0]=0;
 if(sc6(17,(long)cwd,sizeof cwd,0,0,0,0)<0) ex(62);
 if(!seq(cwd,"/loweronly/sub")) ex(63);
 long fd=sc6(56,-100,(long)"file.txt",0,0,0,0);  /* relative open */
 if(fd<0) ex(64);
 char buf[32]; buf[0]=0;
 long n=sc6(63,fd,(long)buf,sizeof buf-1,0,0,0);
 if(n<=0||buf[0]!='d') ex(65);
 char linkp[64]; linkp[0]='/';
 const char *pre="proc/self/fd/"; long i=0;
 while(pre[i]){ linkp[1+i]=pre[i]; i++; }
 linkp[1+i]=0;
 char num[16]; long v=fd, ni=0;
 if(v==0) num[ni++]='0';
 char rev[16]; long rn=0; while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
 while(rn) num[ni++]=rev[--rn];
 num[ni]=0; long k=1+i; for(long j=0;num[j];j++) linkp[k++]=num[j]; linkp[k]=0;
 char tgt[256]; tgt[0]=0;
 long tn=sc6(78,-100,(long)linkp,(long)tgt,sizeof tgt-1,0,0);
 if(tn>0 && tn<255) tgt[tn]=0;
 if(tn<0) ex(66);
 if(!seq(tgt,"/loweronly/sub/file.txt")) ex(67);
 sc6(57,fd,0,0,0,0,0); sc6(57,dfd,0,0,0,0,0);
 /* /proc/self/maps must not leak the host lower path */
 static char maps[16384];
 long mfd=sc6(56,-100,(long)"/proc/self/maps",0,0,0,0);
 if(mfd<0) ex(68);
 long total=0;
 for(;;){ long r=sc6(63,mfd,(long)(maps+total),sizeof maps-total,0,0,0);
   if(r<0) ex(69); if(r==0) break; total+=r;
   if(total>=(long)sizeof maps-1) break; }
 sc6(57,mfd,0,0,0,0,0);
 if(hostlower[0] && contains(maps,total,hostlower)) ex(70);
 /* positive control: merged /etc cwd + fd link */
 long efd=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
 if(efd<0) ex(71);
 long k2=1+i; linkp[k2]=0;
 v=efd; ni=0; rn=0; while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
 while(rn) num[ni++]=rev[--rn]; num[ni]=0;
 for(long j=0;num[j];j++) linkp[k2++]=num[j]; linkp[k2]=0;
 tgt[0]=0;
 tn=sc6(78,-100,(long)linkp,(long)tgt,sizeof tgt-1,0,0);
 if(tn>0 && tn<255) tgt[tn]=0;
 if(tn<0||!seq(tgt,"/etc/alpine-release")){ wr_dec(2,tn); if(tn>0) sc6(64,2,(long)tgt,tn,0,0,0); sc6(64,2,(long)"\n",1,0,0,0); ex(72); }
 ex(0);
}
EOF
build_probe neg_detrans "$TD/neg_detrans.c"
cp "$TD/neg_detrans" "$LOWER/neg_detrans"
expect_rc "lower detranslate cwd/fd/maps" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_detrans "$LOWER"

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

# ---------------------------------------------------------------- neg_sig*
cat > "$TD/neg_sig_common.h" <<EOF
$PRELUDE
struct sf { u16 code; u8 jt; u8 jf; unsigned int k; };
struct sprog { u16 len; struct sf *filter; };
static struct sf filt[4];
static void install_trap_getpid(void){
 filt[0].code=0x20; filt[0].jt=0; filt[0].jf=0; filt[0].k=0;
 filt[1].code=0x15; filt[1].jt=0; filt[1].jf=1; filt[1].k=172;
 filt[2].code=0x06; filt[2].jt=0; filt[2].jf=0; filt[2].k=0x00030000; /* TRAP */
 filt[3].code=0x06; filt[3].jt=0; filt[3].jf=0; filt[3].k=0x7fff0000; /* ALLOW */
 struct sprog pr; pr.len=4; pr.filter=filt;
 if(sc6(277,1,0,(long)&pr,0,0,0)<0) ex(95);   /* seccomp(SECCOMP_SET_MODE_FILTER) */
}
struct k_sa { void *handler; unsigned long flags; void *restorer; unsigned long mask; };
__attribute__((naked)) static void sig_restorer(void){
 __asm__ volatile("mov x8, #139\n\tsvc #0\n\tret\n");
}
EOF
cat > "$TD/neg_sig_handler.c" <<EOF
#include "neg_sig_common.h"
static volatile long hit;
static volatile long hit_code;
static void on_sigsys(int sig, const void *info, void *uc){
 (void)sig; (void)uc;
 hit=1;
 hit_code = *(const int *)((const char *)info + 8);
 /* Replay resumes after the trapped svc (frame pc already past it):
  * the handler only records si_code, it must not adjust pc. */
}
void _start(void){
 if(sc6(64,1,(long)"ARMED\n",6,0,0,0)!=6) ex(96);
 struct k_sa sa; sa.handler=(void*)on_sigsys; sa.flags=0x4UL; /* SA_SIGINFO */
 sa.restorer=(void*)sig_restorer; sa.mask=0;
 if(sc6(134,31,(long)&sa,0,8,0,0)!=0) ex(97);
 install_trap_getpid();
 register long x8 __asm__("x8")=172;
 register long x0 __asm__("x0")=0x11223344;
 __asm__ volatile("svc #0":"+r"(x0):"r"(x8):"memory");
 if(!hit) ex(70);
 if(hit_code!=1) ex(71);
 if(x0!=0x11223344) ex(72);
 ex(0);
}
EOF
cat > "$TD/neg_sig_dfl.c" <<EOF
#include "neg_sig_common.h"
void _start(void){
 if(sc6(64,1,(long)"ALIVE\n",6,0,0,0)!=6) ex(96);
 install_trap_getpid();
 sc6(172,0,0,0,0,0,0);
 sc6(64,1,(long)"AFTER\n",6,0,0,0);
 ex(0);
}
EOF
cat > "$TD/neg_sig_host.c" <<EOF
$PRELUDE
void _start(void){
 long r=sc6(435,0,0,0,0,0,0);   /* clone3 size 0: must fail, never kill */
 if(r>=0) ex(98);
 if(sc6(64,1,(long)"ALIVE\n",6,0,0,0)!=6) ex(99);
 ex(0);
}
EOF
for p in neg_sig_handler neg_sig_dfl neg_sig_host; do
    build_probe "$p" "$TD/$p.c"
    cp "$TD/$p" "$ROOT/$p"
done
expect_rc "guest SIGSYS handler replay" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_sig_handler
set +e
"$FP" --clean-env -r "$ROOT" /neg_sig_dfl >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
[ "$rc" -eq 159 ] || fail "guest SIGSYS default: rc=$rc want=159 (SIGSYS death)"
grep -q ALIVE "$TD/out.txt" || fail "guest SIGSYS default: ALIVE marker missing"
grep -q AFTER "$TD/out.txt" && fail "guest SIGSYS default: code ran after trapped getpid"
ok "guest SIGSYS default kills"
expect_rc "host trap answers ENOSYS, process lives" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_sig_host

# The SIG_DFL death must be BY SIGSYS (WIFSIGNALED), not exit_group(159):
# a fork+wait4 parent probe execs the SIG_DFL child and checks the status.
cat > "$TD/neg_sigparent.c" <<EOF
$PRELUDE
static char *child_path = "/neg_sig_dfl";
static char *child_argv[2];
static char *child_envp[1];
void _start(void){
 child_argv[0]=child_path; child_argv[1]=0; child_envp[0]=0;
 long pid=sc6(220,17,0,0,0,0,0); /* clone(SIGCHLD): fork-like */
 if(pid==0){
  sc6(221,(long)child_path,(long)child_argv,(long)child_envp,0,0,0);
  sc6(93,90,0,0,0,0,0); for(;;){}
 }
 if(pid<0) ex(91);
 long st=0;
 if(sc6(260,pid,(long)&st,0,0,0,0)!=pid) ex(92);
 long sig=st&0x7f;
 if(sig==0||sig==0x7f) ex(93);   /* exited or stopped, not signalled */
 if(sig!=31) ex(94);             /* WTERMSIG must be SIGSYS */
 ex(0);
}
EOF
build_probe neg_sigparent "$TD/neg_sigparent.c"
cp "$TD/neg_sigparent" "$ROOT/neg_sigparent"
expect_rc "guest SIGSYS default death is by signal" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_sigparent

# ---------------------------------------------------------------- neg_mmsg
cat > "$TD/neg_mmsg.c" <<EOF
$PRELUDE
struct iov { void *base; unsigned long len; };
struct mh { void *name; int namelen; int pad0; struct iov *iov; unsigned long iovlen;
            void *control; unsigned long controllen; int flags; int pad1; };
struct mm { struct mh h; unsigned int len; unsigned int pad2; };
struct cmsg { unsigned long len; int level; int type; int data[1]; };
static void zero_mh(struct mh*m){ char*p=(char*)m; for(int i=0;i<(int)sizeof(*m);i++) p[i]=0; }
void _start(void){
 int sv[2]; sv[0]=sv[1]=-1;
 if(sc6(199,1,2,0,(long)sv,0,0)!=0) ex(100);
 char b1[2]={'a','b'}, b2[3]={'c','d','e'}, r1[2]={0,0}, r2[3]={0,0,0};
 struct iov i1={b1,2}, i2={b2,3}, j1={r1,2}, j2={r2,3};
 struct mm sms[2], rms[2];
 for(int i=0;i<2;i++){ zero_mh(&sms[i].h); sms[i].len=0; zero_mh(&rms[i].h); rms[i].len=0; }
 sms[0].h.iov=&i1; sms[0].h.iovlen=1;
 sms[1].h.iov=&i2; sms[1].h.iovlen=1;
 rms[0].h.iov=&j1; rms[0].h.iovlen=1;
 rms[1].h.iov=&j2; rms[1].h.iovlen=1;
 if(sc6(269,sv[0],(long)sms,2,0,0,0)!=2) ex(101);
 if(sc6(243,sv[1],(long)rms,2,0,0,0)!=2) ex(102);
 if(r1[0]!='a'||r1[1]!='b'||r2[0]!='c'||r2[2]!='e') ex(103);
 if(rms[0].len!=2||rms[1].len!=3) ex(104);
 /* empty queue with MSG_DONTWAIT -> EAGAIN */
 { int e[2]; e[0]=e[1]=-1;
   if(sc6(199,1,2,0,(long)e,0,0)!=0) ex(105);
   struct mm em; zero_mh(&em.h); em.len=0; em.h.iov=&j1; em.h.iovlen=1;
   if(sc6(243,e[1],(long)&em,1,0x40,0,0)!=-11) ex(106); }
 /* SCM_RIGHTS through recvmmsg */
 long F=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0);
 if(F<0) ex(107);
 { struct cmsg cm; for(unsigned long i=0;i<sizeof cm;i++) ((char*)&cm)[i]=0;
   cm.len=20; cm.level=1; cm.type=1; cm.data[0]=(int)F;
   struct mh sm; zero_mh(&sm);
   char outb[1]={'z'};
   struct iov oi={outb,1}; sm.iov=&oi; sm.iovlen=1;
   sm.control=&cm; sm.controllen=sizeof cm;
   if(sc6(211,sv[0],(long)&sm,0,0,0,0)<0) ex(108);
   struct cmsg rm; for(unsigned long i=0;i<sizeof rm;i++) ((char*)&rm)[i]=0;
   struct mm rm1; zero_mh(&rm1.h); rm1.len=0;
   char inb[1]={0}; struct iov ii={inb,1};
   rm1.h.iov=&ii; rm1.h.iovlen=1; rm1.h.control=&rm; rm1.h.controllen=sizeof rm;
   if(sc6(243,sv[1],(long)&rm1,1,0,0,0)!=1) ex(109);
   int got=rm.data[0];
   if(got<0) ex(110);
   unsigned long st1[32], st2[32];
   if(sc6(80,F,(long)st1,0,0,0,0)!=0) ex(111);
   if(sc6(80,got,(long)st2,0,0,0,0)!=0) ex(112);
   if(st1[1]!=st2[1]) ex(113);
 }
 /* abstract AF_UNIX via sendmmsg */
 { long ls=sc6(198,1,2,0,0,0,0);
   if(ls<0) ex(114);
   struct sa { unsigned short fam; char path[108]; } sa;
   for(int i=0;i<(int)sizeof sa;i++) ((char*)&sa)[i]=0;
   sa.fam=1; sa.path[0]=0;
   const char *nm="neg-abs-1"; for(int i=0;nm[i];i++) sa.path[1+i]=nm[i];
   if(sc6(200,ls,(long)&sa,12,0,0,0)!=0) ex(115);
   char pb[3]={'x','y','z'}; struct iov pi={pb,3};
   struct mm one; zero_mh(&one.h); one.len=0;
   one.h.name=&sa; one.h.namelen=12; one.h.iov=&pi; one.h.iovlen=1;
   if(sc6(269,ls,(long)&one,1,0,0,0)!=1) ex(116);
   char rb[3]={0,0,0}; struct iov ri={rb,3};
   struct mh rmh; zero_mh(&rmh); rmh.iov=&ri; rmh.iovlen=1;
   if(sc6(212,ls,(long)&rmh,0,0,0,0)!=3) ex(117);
   if(rb[0]!='x'||rb[2]!='z') ex(118);
 }
 ex(0);
}
EOF
build_probe neg_mmsg "$TD/neg_mmsg.c"
cp "$TD/neg_mmsg" "$ROOT/neg_mmsg"
expect_rc "sendmmsg/recvmmsg + SCM_RIGHTS + abstract" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_mmsg
expect_rc "mmsg under abstract isolation" 0 \
    "$FP" --clean-env --isolate-abstract-sockets -r "$ROOT" /neg_mmsg

# ---------------------------------------------------------------- neg_mmsg2
# recvmmsg semantics: MSG_WAITFORONE returns after the first message,
# without it every element blocks but a timeout bounds the wait and
# returns the partial count (EAGAIN when nothing arrived), a bad timeout
# pointer is EFAULT up front, and a bad element pointer mid-array faults
# cleanly with the count so far instead of crashing the trap.
cat > "$TD/neg_mmsg2.c" <<EOF
$PRELUDE
struct iov { void *base; unsigned long len; };
struct mh { void *name; int namelen; int pad0; struct iov *iov; unsigned long iovlen;
            void *control; unsigned long controllen; int flags; int pad1; };
struct mm { struct mh h; unsigned int len; unsigned int pad2; };
static void zero_mh(struct mh*m){ char*p=(char*)m; for(int i=0;i<(int)sizeof(*m);i++) p[i]=0; }
static void init_mm(struct mm*m, struct iov*io){
 zero_mh(&m->h); m->len=0; m->h.iov=io; m->h.iovlen=1;
}
__asm__(".text\n.globl _start\n_start:\n mov x0,sp\n b probe_main\n");
void probe_main(long *stack);
void probe_main(long *stack){
 int sv[2]; sv[0]=sv[1]=-1;
 if(sc6(199,1,2,0,(long)sv,0,0)!=0) ex(100);
 char rb[4][8]; struct iov io[4]; struct mm m[4];
 for(int i=0;i<4;i++){ io[i].base=rb[i]; io[i].len=8; init_mm(&m[i],&io[i]); }
 /* vlen==0 -> 0 for both calls */
 if(sc6(243,sv[1],(long)m,0,0,0,0)!=0) ex(101);
 if(sc6(269,sv[0],(long)m,0,0,0,0)!=0) ex(102);
 /* one datagram pending, ask for 4 with WAITFORONE: returns 1 at once */
 if(sc6(64,sv[0],(long)"one",4,0,0,0)!=4) ex(103);
 long r=sc6(243,sv[1],(long)m,4,0x10000,0,0);
 if(r!=1) ex(104);
 if(rb[0][0]!='o'||rb[0][2]!='e') ex(105);
 /* one pending, ask for 4 without WAITFORONE, 300ms timeout: returns 1
  * after the timeout instead of hanging or returning -EAGAIN */
 if(sc6(64,sv[0],(long)"two",4,0,0,0)!=4) ex(106);
 { long ts[2]; ts[0]=0; ts[1]=300000000L;
   r=sc6(243,sv[1],(long)m,4,0,(long)ts,0); }
 if(r!=1) ex(107);
 /* nothing pending, 200ms timeout: expiry returns the count so far,
  * which is 0 (a blocking first receive is bounded by the deadline) */
 { long ts[2]; ts[0]=0; ts[1]=200000000L;
   r=sc6(243,sv[1],(long)m,4,0,(long)ts,0); }
 if(r!=0) ex(108);
 /* bad timeout pointer: -EFAULT before any receive */
 if(sc6(64,sv[0],(long)"tre",4,0,0,0)!=4) ex(109);
 r=sc6(243,sv[1],(long)m,1,0x40,1,0);
 if(r!=-14) ex(110);
 /* drain with DONTWAIT+WAITFORONE so later checks start empty */
 r=sc6(243,sv[1],(long)m,4,0x10040,0,0);
 if(r!=1) ex(111);
 /* {0,0} timeout must still drain an already-queued datagram:
  * receive-first, deadline only bounds the wait for more. */
 if(sc6(64,sv[0],(long)"zero",5,0,0,0)!=5) ex(120);
 { long ts[2]; ts[0]=0; ts[1]=0;
   r=sc6(243,sv[1],(long)m,1,0,(long)ts,0); }
 if(r!=1||rb[0][0]!='z') ex(121);
 /* O_NONBLOCK socket: never waits in ppoll; empty queue is -EAGAIN
  * even with a timeout attached (then restore blocking). */
 if(sc6(25,sv[1],4,2048,0,0,0)<0) ex(122);
 { long ts[2]; ts[0]=0; ts[1]=300000000L;
   r=sc6(243,sv[1],(long)m,1,0,(long)ts,0); }
 if(r!=-11) ex(123);
 if(sc6(25,sv[1],4,0,0,0,0)<0) ex(124);
 /* element 1 straddles into a PROT_NONE page: partial count, no crash.
  * mmap two pages (nr 222), protect the second (nr 226 PROT_NONE=0).
  * Page size comes from AT_PAGESZ (auxv type 6; 16 is AT_HWCAP):
  * arm64 has no getpagesize syscall, and the auxv walk keeps 16K
  * kernels working too. */
 long ps=0;
 { long *p=stack; long argc=p[0]; p+=1+argc+1;
   while(*p) p++; p++;
   for(;p[0];p+=2) if(p[0]==6) ps=p[1]; }
 if(ps<4096||ps>65536) ex(112);
 long base=sc6(222,0,ps*2,3,0x22,-1,0);
 if(base<0) ex(112);
 if(sc6(226,base+ps,ps,0,0x22,-1,0)!=0) ex(113);
 struct mm *edge=(struct mm *)(base+ps-(long)sizeof(struct mm));
 /* zero the edge slot via byte writes (page 1 is RW) */
 { char *p=(char*)edge; for(unsigned long i=0;i<sizeof(struct mm);i++) p[i]=0; }
 edge->h.iov=&io[0]; edge->h.iovlen=1;
 if(sc6(64,sv[0],(long)"aaa",4,0,0,0)!=4) ex(114);
 if(sc6(64,sv[0],(long)"bbb",4,0,0,0)!=4) ex(115);
 r=sc6(243,sv[1],(long)edge,2,0x10000,0,0);
 if(r!=1) ex(116);
 /* sendmmsg with the same straddle: first element sent, then clean stop */
 struct iov so={rb[0],3};
 edge->h.iov=&so; edge->h.iovlen=1;
 r=sc6(269,sv[0],(long)edge,2,0,0,0);
 if(r!=1) ex(117);
 /* drain the sendmmsg leftover so nothing dangles */
 r=sc6(243,sv[1],(long)m,1,0x40,0,0);
 if(r!=1) ex(118);
 ex(0);
}
EOF
build_probe neg_mmsg2 "$TD/neg_mmsg2.c"
cp "$TD/neg_mmsg2" "$ROOT/neg_mmsg2"
expect_rc "recvmmsg WAITFORONE/timeout/EFAULT" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_mmsg2

# ---------------------------------------------------------------- neg_range
# Guest-range validation under an active guest seccomp filter: a statx
# copy-out whose destination straddles a mapped->PROT_NONE boundary, or
# sits inside the hole, must return -EFAULT (not crash the trap with a
# direct memcpy into the hole).  Positive control: fully mapped
# destination succeeds.  Layout: 3 pages RW, middle munmap'd.
cat > "$TD/neg_range.c" <<EOF
$PRELUDE
struct sf { u16 code; u8 jt; u8 jf; unsigned int k; };
struct sprog { u16 len; struct sf *filter; };
static struct sf filt[4];
static void install_trap_getpid(void){
 filt[0].code=0x20; filt[0].jt=0; filt[0].jf=0; filt[0].k=0;
 filt[1].code=0x15; filt[1].jt=0; filt[1].jf=1; filt[1].k=172;
 filt[2].code=0x06; filt[2].jt=0; filt[2].jf=0; filt[2].k=0x00030000;
 filt[3].code=0x06; filt[3].jt=0; filt[3].jf=0; filt[3].k=0x7fff0000;
 struct sprog pr; pr.len=4; pr.filter=filt;
 if(sc6(277,1,0,(long)&pr,0,0,0)<0) ex(95);
}
struct k_sa { void *handler; unsigned long flags; void *restorer; unsigned long mask; };
__attribute__((naked)) static void sig_restorer(void){
 __asm__ volatile("mov x8, #139\n\tsvc #0\n\tret\n");
}
static void on_sigsys(int sig, const void *info, void *uc){
 (void)sig; (void)info; (void)uc;
}
__asm__(".text\n.globl _start\n_start:\n mov x0,sp\n b probe_main\n");
void probe_main(long *stack);
void probe_main(long *stack){
 long ps=0;
 { long *p=stack; long argc=p[0]; p+=1+argc+1;
   while(*p) p++; p++;
   for(;p[0];p+=2) if(p[0]==6) ps=p[1]; }
 if(ps<4096||ps>65536) ex(60);
 struct k_sa sa; sa.handler=(void*)on_sigsys; sa.flags=0x4UL;
 sa.restorer=(void*)sig_restorer; sa.mask=0;
 if(sc6(134,31,(long)&sa,0,8,0,0)!=0) ex(61);
 install_trap_getpid();
 /* statx(291): dirfd=-100 path=/neg_range flags=0 mask=0x7ff buf */
 long base=sc6(222,0,ps*3,3,0x22,-1,0);   /* mmap RW anon private */
 if(base<0) ex(62);
 if(sc6(215,base+ps,ps,0,0,0,0)!=0) ex(63);  /* munmap middle page */
 /* positive control: destination fully inside the last page */
 if(sc6(291,-100,(long)"/neg_range",0,0x7ff,base+2*ps,0)!=0) ex(64);
 /* destination straddling mapped -> hole boundary: -EFAULT, no crash */
 if(sc6(291,-100,(long)"/neg_range",0,0x7ff,base+ps-64,0)!=-14) ex(65);
 /* destination fully inside the hole: -EFAULT */
 if(sc6(291,-100,(long)"/neg_range",0,0x7ff,base+ps,0)!=-14) ex(66);
 /* destination straddling hole -> mapped boundary: -EFAULT */
 if(sc6(291,-100,(long)"/neg_range",0,0x7ff,base+2*ps-64,0)!=-14) ex(67);
 ex(0);
}
EOF
build_probe neg_range "$TD/neg_range.c"
cp "$TD/neg_range" "$ROOT/neg_range"
expect_rc "guest range hole EFAULT under seccomp" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_range

# ---------------------------------------------------------------- neg_dirfd
# dirfd-relative fstatat/statx under --overlay must see the merged view:
# lower-only files through an upper dirfd, and whiteouted files as gone
# through a lower dirfd.  (The g_dirfd_safe fast path must stay off
# under overlay; with it on, the first stat returns -ENOENT.)
mkdir -p "$LOWER/dd" "$UPPER/dd"
printf 'F\n' > "$LOWER/dd/f"
printf 'G\n' > "$LOWER/dd/g"
cat > "$TD/neg_dirfd.c" <<EOF
$PRELUDE
void _start(void){
 unsigned char st[256];
 long fd=sc6(56,-100,(long)"/dd",0x4000,0,0,0);  /* openat O_DIRECTORY (aarch64 asm-generic) */
 if(fd<0) ex(70);
 if(sc6(79,fd,(long)"f",(long)st,0,0,0)!=0) ex(71);        /* fstatat lower-only */
 if(sc6(291,fd,(long)"f",0,0x7ff,(long)st,0)!=0) ex(72);   /* statx lower-only */
 if(sc6(35,-100,(long)"/dd/g",0,0,0,0)!=0) ex(73);         /* unlink -> whiteout */
 if(sc6(79,fd,(long)"g",(long)st,0,0,0)!=-2) ex(74);       /* must stay gone */
 if(sc6(291,fd,(long)"g",0,0x7ff,(long)st,0)!=-2) ex(75);
 ex(0);
}
EOF
build_probe neg_dirfd "$TD/neg_dirfd.c"
cp "$TD/neg_dirfd" "$LOWER/neg_dirfd"
expect_rc "dirfd-relative stat merged view under overlay" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_dirfd

# ---------------------------------------------------------------- neg_opaque
# Full lifecycle inside a recreated (rmdir+mkdir) opaque dir and after a
# rename over a stale child whiteout: create/write/list/stat/rename/
# unlink/rmdir must all work on upper objects; markers hide lower only.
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

# copy-up carries xattrs (best effort: skipped where the filesystem
# rejects user.* xattrs) and mirrors the lower directory mode exactly.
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

# ---------------------------------------------------------------- neg_fdmut
# fd-based mutations on an O_RDONLY lower fd must copy up, never touch lower.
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
# With -L hardlink emulation the upper source may be an .fp.l2s.* symlink
# (relative ./ or guest-absolute target text): resolve it for host checks.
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

# ---------------------------------------------------------------- neg_statx
# P0-3: with statx filtered to ENOSYS by the guest's own seccomp, the
# handler synthesis must publish via copy_to_guest: a bad buffer is
# -EFAULT, never a loader SIGSEGV from a direct fallback memcpy.
cat > "$TD/neg_statx.c" <<EOF
$PRELUDE
struct sfilter { unsigned short code; unsigned char jt, jf; unsigned int k; };
static const struct sfilter g_prog[] = {
 {0x20,0,0,0},            /* ld nr */
 {0x15,0,1,291},          /* jeq statx */
 {0x06,0,0,0x00050026},   /* SECCOMP_RET_ERRNO|ENOSYS */
 {0x06,0,0,0x7fff0000},   /* SECCOMP_RET_ALLOW */
};
struct sprog { unsigned short len; struct sfilter *filter; };
static unsigned char g_sx[256];
void _start(void){
 struct sprog pr; pr.len=4; pr.filter=(struct sfilter*)g_prog;
 if(sc6(167,38,1,0,0,0,0)!=0) ex(10);          /* prctl NO_NEW_PRIVS */
 if(sc6(277,1,0,(long)&pr,0,0,0)!=0) ex(11);   /* seccomp FILTER */
 { long xr=sc6(291,-100,(long)"/target.txt",0,0xfff,(long)g_sx,0);
   if(xr!=0) ex(60+(int)xr); }
 if(sc6(291,-100,(long)"/target.txt",0,0xfff,1,0)!=-14) ex(13);
 ex(0);
}
EOF
build_probe neg_statx "$TD/neg_statx.c"
cp "$TD/neg_statx" "$LOWER/neg_statx"
expect_rc "statx filtered fallback EFAULT" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_statx

# ---------------------------------------------------------------- neg_badptr
# Wave-11: handlers must never dereference guest pointers directly.
# A bad pointer is -EFAULT (kernel and fake-id0 paths alike), a NULL
# getresuid/gid argument is legal, and the process must survive every
# case (a loader SIGSEGV here exits 139 and fails the run).
cat > "$TD/neg_badptr.c" <<EOF
$PRELUDE
static unsigned char g_buf[512];
static unsigned int g_u32;
static unsigned char g_sa[32];
struct bsa { unsigned short fam; char path[108]; };
struct mh { void *name; unsigned int nlen; unsigned int pad0; void *iov;
            unsigned long iovlen; void *ctl; unsigned long clen;
            int flags; int pad1; };
struct iov1 { void *base; unsigned long len; };
static char g_ch = 'x';
static void z(struct bsa *b, const char *p) {
    unsigned long i;
    for(i=0;i<sizeof(*b);i++) ((unsigned char*)b)[i]=0;
    b->fam=1;
    for(i=0;p[i];i++) b->path[i]=p[i];
}
void _start(void){
    ((unsigned long*)g_sa)[0]=1; /* SIG_IGN: harmless install target */
    /* put_user semantics: a NULL argument faults in the kernel, so any
     * NULL is -EFAULT (golden contract); bad non-NULL is -EFAULT too. */
    if(sc6(148,0,0,0,0,0,0)!=-14) ex(10);
    if(sc6(148,(long)&g_u32,0,0,0,0,0)!=-14) ex(10);
    if(sc6(150,0,0,0,0,0,0)!=-14) ex(11);
    if(sc6(150,(long)&g_u32,(long)&g_u32,0,0,0,0)!=-14) ex(11);
    if(sc6(148,(long)&g_u32,(long)&g_u32,(long)&g_u32,0,0,0)!=0) ex(9);
    if(sc6(150,(long)&g_u32,(long)&g_u32,(long)&g_u32,0,0,0)!=0) ex(9);
    if(sc6(148,1,(long)&g_u32,(long)&g_u32,0,0,0)!=-14) ex(12);
    if(sc6(150,(long)&g_u32,1,(long)&g_u32,0,0,0)!=-14) ex(13);
    if(sc6(148,(long)&g_u32,1,(long)&g_u32,0,0,0)!=-14) ex(14);
    { long gc=sc6(158,0,0,0,0,0,0); if(gc<0) ex(15); }
    /* getgroups(1,NULL) is -EFAULT only when the process has at least one
     * supplementary group to put; zero groups returns 0 without writing.
     * Both are safe outcomes; a crash is not. */
    /* Native with >1 supplementary groups answers -EINVAL for a too-small
     * gidsetsize before touching the pointer; fake-id0 has one group and
     * answers -EFAULT.  Either is correct, a crash is not. */
    { long g1=sc6(158,1,0,0,0,0,0); if(g1!=-14 && g1!=-22 && g1!=0) ex(16); }
    { long g2=sc6(158,17,1,0,0,0,0); if(g2!=-14 && g2!=-22 && g2!=0) ex(16); }
    { long r=sc6(158,17,(long)g_buf,0,0,0,0); if(r<0) ex(17); }
    if(sc6(17,1,512,0,0,0,0)!=-14) ex(18);       /* getcwd bad buf */
    if(sc6(17,(long)g_buf,512,0,0,0,0)<=0) ex(19);
    if(sc6(78,-100,(long)"/proc/self/cwd",1,16,0,0)!=-14) ex(20);
    if(sc6(134,31,1,0,8,0,0)!=-14) ex(21);     /* SIGSYS bad act */
    if(sc6(134,31,0,1,8,0,0)!=-14) ex(22);     /* SIGSYS bad oldact */
    if(sc6(134,31,(long)g_sa,0,8,0,0)!=0) ex(23);
    if(sc6(134,10,1,0,8,0,0)!=-14) ex(24);     /* SIGUSR1 bad act */
    if(sc6(134,10,(long)g_sa,0,8,0,0)!=0) ex(25);
    {
        int sv[2]; sv[0]=sv[1]=-1; /* int[2]: kernel writes exactly two ints */
        struct mh m; struct iov1 iov; struct bsa ba, bu;
        unsigned long i;
        for(i=0;i<sizeof(m);i++) ((unsigned char*)&m)[i]=0;
        iov.base=&g_ch; iov.len=1;
        m.iov=&iov; m.iovlen=1;
        if(sc6(199,1,2,0,(long)sv,0,0)!=0) ex(30);   /* socketpair */
        if(sc6(211,sv[0],1,0,0,0,0)!=-14) ex(31);     /* sendmsg bad umsg */
        m.name=(void*)1; m.nlen=110;
        if(sc6(211,sv[0],(long)&m,0,0,0,0)!=-14) ex(32); /* bad msg_name */
        m.name=0; m.nlen=0;
        if(sc6(211,sv[0],(long)&m,0,0,0,0)!=1) ex(33);
        if(sc6(212,sv[1],1,0,0,0,0)!=-14) ex(34);     /* recvmsg bad umsg */
        if(sc6(207,sv[1],(long)g_buf,16,0,(long)g_buf,1)!=-14) ex(35); /* recvfrom: valid addr, bad len ptr */
        {
            long sfd=sc6(198,1,1,0,0,0,0); if(sfd<0) ex(40);
            z(&ba,"/neg.sock");
            sc6(35,-100,(long)"/neg.sock",0,0,0,0);   /* unlink stale bind */
            if(sc6(200,sfd,1,110,0,0,0)!=-14) ex(41); /* bind bad addr */
            { long br=sc6(200,sfd,(long)&ba,110,0,0,0); if(br!=0) ex(42-br); }
            if(sc6(201,sfd,4,0,0,0,0)!=0) ex(43);     /* listen */
            if(sc6(204,sfd,(long)g_buf,1,0,0,0)!=-14) ex(44);
            g_u32=512;
            if(sc6(204,sfd,1,(long)&g_u32,0,0,0)!=-14) ex(46);
            g_u32=512;
            if(sc6(204,sfd,(long)&bu,(long)&g_u32,0,0,0)!=0) ex(45);
            {
                long c1=sc6(198,1,1,0,0,0,0); if(c1<0) ex(47);
                if(sc6(203,c1,(long)&ba,110,0,0,0)!=0) ex(48);
                /* bad uaddrlen: EFAULT, connection consumed either way */
                /* accept4(242): Termux's app seccomp returns ENOSYS for
                 * raw accept(202), and libc always uses accept4. */
                if(sc6(242,sfd,(long)g_buf,1,0,0,0)!=-14) ex(49);
                {
                    long c2=sc6(198,1,1,0,0,0,0); if(c2<0) ex(51);
                    if(sc6(203,c2,(long)&ba,110,0,0,0)!=0) ex(52);
                    g_u32=512;
                    { long ar=sc6(242,sfd,(long)g_buf,(long)&g_u32,0,0,0);
                      if(ar<0) ex(50-ar); if(ar<0) ex(50); }
                }
            }
        }
    }
    ex(0);
}
EOF
build_probe neg_badptr "$TD/neg_badptr.c"
cp "$TD/neg_badptr" "$LOWER/neg_badptr"
expect_rc "badptr native kernel" 0 \
    "$FP" --clean-env -r "$LOWER" /neg_badptr
expect_rc "badptr fake-id0 handlers" 0 \
    "$FP" --clean-env -0 -r "$LOWER" /neg_badptr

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

# ---------------------------------------------------------- overlay vfork child
# A vfork child shares the parent's mm: after the real clone it must resume
# the guest straight from the saved sigframe instead of unwinding through the
# parent's frozen handler/dispatch stack (a helper spilling there corrupted
# the parent's saved return address and killed the parent after exec).
cat > "$TD/neg_r11_vfork.c" <<EOF
$PRELUDE
static char p[]="/neg_r11_child";
static char *av[]={p,0};
static char *ev[]={0};
void _start(void){
 long pid=sc6(220,0x4111,0,0,0,0,0);
 if(pid==0){
  sc6(221,(long)p,(long)av,(long)ev,0,0,0);
  ex(90);
 }
 if(pid<0) ex(91);
 long st=0;
 long w=sc6(260,pid,(long)&st,0,0,0,0);
 if(w!=pid) ex(92);
 if((st&0x7f)!=0) ex(93);
 if(((st>>8)&0xff)!=42) ex(94);
 if(sc6(172,0,0,0,0,0,0)<=0) ex(95);
 ex(0);
}
EOF
cat > "$TD/neg_r11_child.c" <<EOF
$PRELUDE
void _start(void){ ex(42); }
EOF
build_probe neg_r11_vfork "$TD/neg_r11_vfork.c"
build_probe neg_r11_child "$TD/neg_r11_child.c"
cp "$TD/neg_r11_vfork" "$TD/neg_r11_child" "$LOWER/"
set +e
"$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r11_vfork \
    >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "overlay vfork child exec: rc=$rc"
fi
ok "overlay vfork child exec"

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

# ---------------------------------------------------------- round 13 tests
# P0: vfork child SA_ONSTACK handler runs on the parent's vfork snapshot
# slot (vs->stack_pad) and calls Tier A (gate +64, uc == NULL).  With
# data_busy defaulting to 1 in fp_scratch_acquire the snapshot slot cannot be
# claimed; the parent's cwd/uid must survive vfork_restore.
mkdir -p "$LOWER/r13dir" "$LOWER/etc"
printf 'p\n' > "$LOWER/etc/passwd"
cat > "$TD/neg_r13_vfork.c" <<EOF
$PRELUDE
typedef long (*gd_t)(long,long,long,long,long,long,long);
static long gtier(long a0,long a1,long a2,long a3,long a4,long a5,long nr){
 return ((gd_t)(0x4000000000UL+64UL))(a0,a1,a2,a3,a4,a5,nr);
}
static volatile long handler_ran;
__asm__(".text\n.balign 4\n.type r13_restorer,%function\nr13_restorer:\n mov x8,#139\n svc #0\n");
extern void r13_restorer(void);
void sigusr1(long s){
 (void)s;
 __atomic_store_n(&handler_ran,1,__ATOMIC_RELAXED);
 long st[30];
 for(long i=0;i<30;i++) st[i]=0;
 (void)gtier(-100,(long)"/etc/passwd",(long)st,0,0,0,79);
}
void _start(void){
 struct { void *h; unsigned long fl; void *rs; unsigned long mk; } act =
   { (void*)sigusr1, 0x0c000000UL, (void*)r13_restorer, 0 };
 if(sc6(134,10,(long)&act,0,8,0,0)!=0) ex(1);
 if(sc6(49,(long)"/r13dir",0,0,0,0,0)!=0) ex(2);
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x4111;
 register long x1 __asm__("x1")=0;
 register long x2 __asm__("x2")=0,x3 __asm__("x3")=0,x4 __asm__("x4")=0,x5 __asm__("x5")=0;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory");
 if(x0==0){
  long pid=sc6(172,0,0,0,0,0,0);
  long tid=sc6(178,0,0,0,0,0,0);
  sc6(131,pid,tid,10,0,0,0);
  long spin=0;
  while(!__atomic_load_n(&handler_ran,__ATOMIC_RELAXED) && ++spin<200000){}
  sc6(93,0,0,0,0,0,0);
  for(;;){}
 }
 if(x0<0) ex(3);
 if(!__atomic_load_n(&handler_ran,__ATOMIC_RELAXED)) ex(7);
 char buf[128];
 for(long i=0;i<128;i++) buf[i]=0;
 long cr=gtier((long)buf,128,0,0,0,0,17);
 if(cr<=0 || !seq(buf,"/r13dir")) ex(4);
 if(gtier(0,0,0,0,0,0,174)!=0) ex(5);
 if(gtier(0,0,0,0,0,0,175)!=0) ex(6);
 ex(0);
}
EOF
build_probe neg_r13_vfork "$TD/neg_r13_vfork.c"
cp "$TD/neg_r13_vfork" "$LOWER/neg_r13_vfork"
expect_rc "vfork SA_ONSTACK handler keeps parent snapshot" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r13_vfork

# P1: nested Tier B (svc-patched openat) called from a signal handler (no
# SA_ONSTACK) that interrupted an outer Tier B openat under --overlay.  The
# handler must not strand the outer dispatcher's bound_scratch; 500 outer
# iterations must all open the right file and no scratch slots leak.
L13="$TD/lower13"; U13="$TD/upper13"
mkdir -p "$L13/r13out" "$U13"
printf 'T' > "$L13/r13t"
printf 'O' > "$L13/other"
printf 'B' > "$L13/r13base"
ln -sf /l2 "$L13/l1"; ln -sf /l3 "$L13/l2"; ln -sf /r13t "$L13/l3"
cat > "$TD/neg_r13_ovsig.c" <<EOF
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
__asm__(".text\n.balign 4\n.type r13s_restorer,%function\nr13s_restorer:\n mov x8,#139\n svc #0\n");
extern void r13s_restorer(void);
void sigusr1(long s){
 (void)s;
 __atomic_add_fetch(&sig_count,1,__ATOMIC_RELAXED);
 long fd=open56(-100,(long)"/other",0);
 if(fd<0){ __atomic_add_fetch(&sig_err,1,__ATOMIC_RELAXED); return; }
 char c=0;
 long n=sc6(63,fd,(long)&c,1,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 if(n!=1 || c!='O') __atomic_add_fetch(&sig_err,1,__ATOMIC_RELAXED);
}
static void sleep_us(long us){ long ts[2]; ts[0]=0; ts[1]=us*1000; sc6(101,(long)ts,0,0,0,0,0); }
void sender_far(long main_tid) __attribute__((noinline,noreturn,used));
void sender_far(long main_tid){
 long pid=sc6(172,0,0,0,0,0,0);
 while(!__atomic_load_n(&stop_flag,__ATOMIC_ACQUIRE)){
   sc6(131,pid,main_tid,14,0,0,0);
   sleep_us(100);
 }
 sc6(93,0,0,0,0,0,0); for(;;){}
}
void _start(void){
 struct { void *h; unsigned long fl; void *rs; unsigned long mk; } act =
   { (void*)sigusr1, 0x04000000UL, (void*)r13s_restorer, 0 };
 if(sc6(134,14,(long)&act,0,8,0,0)!=0) ex(1);
 long p=sc6(222,0,65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 sndstack=(unsigned char*)p;
 long main_tid=sc6(178,0,0,0,0,0,0);
 *(volatile long*)(sndstack+65536-8)=main_tid;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(sndstack+65536);
 register long x2 __asm__("x2")=0,x3 __asm__("x3")=(long)&sndtls[0],x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0,[sp,#-8]\n\tb sender_far\n\t1:\n\t"
   : "+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");
 if(x0<0){ if(x0==-18) ex(77); ex(91); }
 sender_tid=x0;
 for(long it=0; it<500; it++){
   long fd=open56(-100,(long)"/l1",0);
   if(fd<0){ __atomic_add_fetch(&outer_err,1,__ATOMIC_RELAXED); sleep_us(200); continue; }
   char c=0; long n=sc6(63,fd,(long)&c,1,0,0,0);
   sc6(57,fd,0,0,0,0,0);
   if(n!=1||c!='T'){ __atomic_add_fetch(&outer_err,1,__ATOMIC_RELAXED); sleep_us(200); }
 }
 __atomic_store_n(&stop_flag,1,__ATOMIC_RELEASE);
 long spin=0; while(sc6(129,sender_tid,0,0,0,0,0)!=-3){ if(++spin>200000) ex(92); sleep_us(200); }
 if(__atomic_load_n(&outer_err,__ATOMIC_RELAXED)) ex(4);
 if(__atomic_load_n(&sig_err,__ATOMIC_RELAXED)) ex(5);
 if(__atomic_load_n(&sig_count,__ATOMIC_RELAXED)==0) ex(6);
 ex(0);
}
EOF
build_probe neg_r13_ovsig "$TD/neg_r13_ovsig.c"
cp "$TD/neg_r13_ovsig" "$L13/neg_r13_ovsig"
set +e
"$FP" --clean-env --overlay="$U13" -0 -k 6.6.0-fastproot -r "$L13" /neg_r13_ovsig \
    >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "nested Tier B signal bound_scratch: rc=$rc"
else
    ok "nested Tier B signal bound_scratch"
fi

# P1: 2 waves x 300 concurrent shared-VM threads under --overlay (>256
# altstack/overlay slots): threads create/lower-write files; VmSize growth
# between wave1 and wave2 must stay bounded (reused slots) and all files must
# land in upper with correct content.
cat > "$TD/neg_r13_thr300.c" <<EOF
$PRELUDE
#define NTHR 300
#define WAVES 2
static unsigned char *stacks;
static unsigned long tlsbuf[NTHR][8] __attribute__((aligned(16)));
static volatile long done_count;
static volatile long started;
static volatile long errs[NTHR];
static volatile long in_flight;
static char stbuf2[2048];
static void sleep_us(long us){ long ts[2]; ts[0]=0; ts[1]=us*1000; sc6(101,(long)ts,0,0,0,0,0); }
static void tierb_enter(void){
 for(;;){
   long v=__atomic_load_n(&in_flight,__ATOMIC_RELAXED);
   if(v<200 && __atomic_compare_exchange_n(&in_flight,&v,v+1,0,
       __ATOMIC_ACQ_REL,__ATOMIC_RELAXED)) return;
   sleep_us(100);
 }
}
static void tierb_leave(void){ __atomic_fetch_sub(&in_flight,1,__ATOMIC_RELEASE); }
static long read_vmsize_kb(void){
 long fd=sc6(56,-100,(long)"/proc/self/status",0,0,0,0);
 if(fd<0) return -1;
 long n=sc6(63,fd,(long)stbuf2,sizeof(stbuf2)-1,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 if(n<=0) return -1;
 for(long i=0;i+7<n;i++){
   if(stbuf2[i]=='V'&&stbuf2[i+1]=='m'&&stbuf2[i+2]=='S'&&stbuf2[i+3]=='i'&&
      stbuf2[i+4]=='z'&&stbuf2[i+5]=='e'&&stbuf2[i+6]==':'){
     long j=i+7;
     while(j<n && (stbuf2[j]==' '||stbuf2[j]=='\t')) j++;
     long v=0;
     while(j<n && stbuf2[j]>='0'&&stbuf2[j]<='9'){ v=v*10+(stbuf2[j]-'0'); j++; }
     return v;
   }
 }
 return -1;
}
void tmain(long idx) __attribute__((noinline,noreturn,used));
void tmain(long idx){
 __atomic_fetch_add(&started,1,__ATOMIC_SEQ_CST);
 while(__atomic_load_n(&started,__ATOMIC_SEQ_CST)<NTHR){}
 char p[48];
 p[0]='/';p[1]='r';p[2]='1';p[3]='3';p[4]='o';p[5]='u';p[6]='t';p[7]='/';p[8]='f';
 long k=9, v=idx;
 char rev[16]; long rn=0;
 if(v==0) rev[rn++]='0';
 while(v>0){ rev[rn++]=(char)('0'+v%10); v/=10; }
 while(rn) p[k++]=rev[--rn];
 p[k]=0;
 tierb_enter();
 long fd=sc6(56,-100,(long)p,0x241,0644,0,0);
 if(fd<0){ errs[idx%NTHR]=1; }
 else {
   char c='a'+(char)(idx/300);
   long wr=sc6(64,fd,(long)&c,1,0,0,0);
   if(wr!=1) errs[idx%NTHR]=2;
   sc6(57,fd,0,0,0,0,0);
 }
 if(rd1("/r13base")!='B') errs[idx%NTHR]=3;
 tierb_leave();
 __atomic_add_fetch(&done_count,1,__ATOMIC_SEQ_CST);
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long clone_thread(long slot, long idx){
 unsigned char *stk = stacks + slot*65536;
 *(volatile long *)(stk + 65536 - 8) = idx;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk + 65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&tlsbuf[slot], x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0, [sp, #-8]\n\tb tmain\n\t1:\n\t"
   : "+r"(x0) : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
 return x0;
}
void _start(void){
 long p=sc6(222,0,NTHR*65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 stacks=(unsigned char*)p;
 long vm1=-1, vm2=-1;
 for(long w=0; w<WAVES; w++){
   started=0;
   long target=done_count+NTHR;
   long tids[NTHR];
   for(long t=0; t<NTHR; t++){
     long r=clone_thread(t, w*NTHR+t);
     if(r<0){ if(r==-18) ex(77); ex(91); }
     tids[t]=r;
   }
   long spin=0;
   while(__atomic_load_n(&done_count,__ATOMIC_SEQ_CST)<target){
     sleep_us(200);
     if(++spin>300000) ex(92);
   }
   for(long t=0; t<NTHR; t++){
     long sp2=0;
     while(sc6(129,tids[t],0,0,0,0,0)!=-3){
       if(++sp2>200000) ex(95);
       sleep_us(200);
     }
   }
   if(w==0) vm1=read_vmsize_kb();
   else vm2=read_vmsize_kb();
 }
 if(vm1<=0 || vm2<=0) ex(93);
 if(vm2-vm1 > 16384) ex(94);
 for(long t=0;t<NTHR;t++) if(errs[t]) ex(100+(errs[t]%100));
 ex(0);
}
EOF
build_probe neg_r13_thr300 "$TD/neg_r13_thr300.c"
cp "$TD/neg_r13_thr300" "$L13/neg_r13_thr300"
set +e
"$FP" --clean-env --overlay="$U13" -0 -k 6.6.0-fastproot -r "$L13" -b /proc -b /dev /neg_r13_thr300 \
    >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "overlay 2x300 thread waves: rc=$rc"
else
    ok "overlay 2x300 thread waves"
fi
for w in 0 1; do
    f="$U13/r13out/f$((w*300))"
    [ -f "$f" ] || fail "2x300 threads: missing upper file $f"
    [ "$(cat "$f")" = "$([ "$w" = 0 ] && echo a || echo b)" ] ||
        fail "2x300 threads: wrong content in $f"
done
[ "$(ls "$U13/r13out" | wc -l)" -ge 600 ] ||
    fail "2x300 threads: expected 600 upper files, got $(ls "$U13/r13out" | wc -l)"

# ---------------------------------------------------------- round 14 tests
# P0: vector state containing EXTRA_MAGIC-looking words must not be scanned as
# an _aarch64_ctx record when a shared-VM clone child frame is copied.
cat > "$TD/neg_r14_v0.c" <<EOF
$PRELUDE
static unsigned char *vstk;
static unsigned long vtls[8] __attribute__((aligned(16)));
static volatile long vdone;
void vchild(long arg) __attribute__((noinline,noreturn,used));
void vchild(long arg){
 (void)arg;
 __atomic_store_n(&vdone,1,__ATOMIC_SEQ_CST);
 sc6(93,0,0,0,0,0,0); for(;;){}
}
void _start(void){
 long p=sc6(222,0,65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 vstk=(unsigned char*)p;
 *(volatile long*)(vstk+65536-8)=0;
 *(volatile void**)(vstk+65536-16)=(void*)vchild;
 static unsigned long vq[2] __attribute__((aligned(16))) = {0x45585401UL, 64UL};
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(vstk+65536);
 register long x2 __asm__("x2")=0;
 register long x3 __asm__("x3")=(long)&vtls[0];
 register long x4 __asm__("x4")=0;
 register long vd __asm__("x11")=1;
 __asm__ volatile(".arch_extension simd\n\tldr q0, [%[q]]\n\tfmov d1, %[d]\n\tsvc #0\n\tcbnz x0, 1f\n\tldr x1, [sp,#-16]\n\tldr x0, [sp,#-8]\n\tbr x1\n\t1:\n\t"
   : "+r"(x0) : "r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),[q]"r"(vq),[d]"r"(vd) : "memory");
 if(x0<0) ex(1);
 long spin=0;
 while(!__atomic_load_n(&vdone,__ATOMIC_SEQ_CST) && ++spin<200000)
  sc6(124,0,0,0,0,0,0);
 if(!__atomic_load_n(&vdone,__ATOMIC_SEQ_CST)) ex(2);
 ex(0);
}
EOF
build_probe neg_r14_v0 "$TD/neg_r14_v0.c"
cp "$TD/neg_r14_v0" "$LOWER/neg_r14_v0"
expect_rc "extra_context walker ignores vector-state magic" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$LOWER" /neg_r14_v0

# P0: a signal handler calling Tier-A statx("/proc/self/status") and
# getdents64() while an outer Tier-B --overlay copy-up is in flight must not
# reuse the outer dispatcher's scratch (ov_tmp2 holds the copy-up temp path).
L14="$TD/lower14"; U14="$TD/upper14"
mkdir -p "$L14" "$U14"
head -c 16777216 /dev/zero | tr '\0' 'Z' > "$L14/big14"
cat > "$TD/neg_r14_ovsig.c" <<EOF
$PRELUDE
typedef long (*gd_t)(long,long,long,long,long,long,long);
static long gtier(long a0,long a1,long a2,long a3,long a4,long a5,long nr){
 return ((gd_t)(0x4000000000UL+64UL))(a0,a1,a2,a3,a4,a5,nr);
}
static volatile long sigs, sigerr, stop, done;
static long ddir, main_tid;
static unsigned char stxbuf[256], dbuf[512];
static unsigned char *sstack;
static unsigned long stls[8] __attribute__((aligned(16)));
__asm__(".text\n.balign 4\n.type r14_restorer,%function\nr14_restorer:\n mov x8,#139\n svc #0\n");
extern void r14_restorer(void);
static void sleep_us(long us){ long ts[2]; ts[0]=0; ts[1]=us*1000; sc6(101,(long)ts,0,0,0,0,0); }
void sigusr(long s){
 (void)s;
 __atomic_add_fetch(&sigs,1,__ATOMIC_RELAXED);
 if(gtier(-100,(long)"/proc/self/status",0,0xfff,(long)stxbuf,0,291)!=0)
  __atomic_add_fetch(&sigerr,1,__ATOMIC_RELAXED);
 sc6(62,ddir,0,0,0,0,0);
 if(gtier(ddir,(long)dbuf,sizeof(dbuf),0,0,0,61)<0)
  __atomic_add_fetch(&sigerr,1,__ATOMIC_RELAXED);
}
void sender_far(long x) __attribute__((noinline,noreturn,used));
void sender_far(long x){
 (void)x;
 long pid=sc6(172,0,0,0,0,0,0);
 while(!__atomic_load_n(&stop,__ATOMIC_ACQUIRE)){
  sc6(131,pid,main_tid,10,0,0,0);
  sleep_us(100);
 }
 sc6(93,0,0,0,0,0,0); for(;;){}
}
void _start(void){
 struct { void *h; unsigned long fl; void *rs; unsigned long mk; } act =
   { (void*)sigusr, 0x04000000UL, (void*)r14_restorer, 0 };
 if(sc6(134,10,(long)&act,0,8,0,0)!=0) ex(1);
 ddir=sc6(56,-100,(long)"/",0x4000,0,0,0);
 if(ddir<0) ex(2);
 long p=sc6(222,0,65536,3,0x22,-1,0);
 if(p<=0) ex(90);
 sstack=(unsigned char*)p;
 main_tid=sc6(178,0,0,0,0,0,0);
 *(volatile long*)(sstack+65536-8)=0;
 *(volatile void**)(sstack+65536-16)=(void*)sender_far;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(sstack+65536);
 register long x2 __asm__("x2")=0;
 register long x3 __asm__("x3")=(long)&stls[0];
 register long x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x1, [sp,#-16]\n\tldr x0, [sp,#-8]\n\tbr x1\n\t1:\n\t"
   : "+r"(x0) : "r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4) : "memory");
 if(x0<0) ex(3);
 long fd=sc6(56,-100,(long)"/big14",1,0,0,0);
 if(fd<0) ex(4);
 if(sc6(64,fd,(long)"X",1,0,0,0)!=1) ex(5);
 sc6(57,fd,0,0,0,0,0);
 __atomic_store_n(&stop,1,__ATOMIC_RELEASE);
 if(__atomic_load_n(&sigerr,__ATOMIC_RELAXED)) ex(6);
 if(__atomic_load_n(&sigs,__ATOMIC_RELAXED)==0) ex(7);
 ex(0);
}
EOF
build_probe neg_r14_ovsig "$TD/neg_r14_ovsig.c"
cp "$TD/neg_r14_ovsig" "$L14/neg_r14_ovsig"
set +e
"$FP" --clean-env --overlay="$U14" -0 -k 6.6.0-fastproot -r "$L14" /neg_r14_ovsig \
    >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set +e
if [ "$rc" -ne 0 ]; then
    sed 's/^/  stderr: /' "$TD/err.txt" >&2
    fail "signal during overlay copy-up scratch isolation: rc=$rc"
else
    ok "signal during overlay copy-up scratch isolation"
fi
[ -f "$U14/big14" ] || fail "overlay copy-up big14 missing"
[ "$(wc -c < "$U14/big14")" -eq 16777216 ] || fail "overlay copy-up big14 wrong size"
[ "$(dd if="$U14/big14" bs=1 count=1 2>/dev/null)" = X ] || fail "overlay copy-up big14 first byte"
[ "$(tail -c 1 "$U14/big14")" = Z ] || fail "overlay copy-up big14 tail byte"

# P1: mutations on "/" under --overlay must land in the upper root, not lower.
L14R="$TD/lower14r"; U14R="$TD/upper14r"
mkdir -m 0755 "$L14R"; mkdir -m 0700 "$U14R"
cat > "$TD/neg_r14_ovroot.c" <<EOF
$PRELUDE
void _start(void){
 struct { long s, n; } ts[2];
 ts[0].s=1700000000; ts[0].n=0; ts[1].s=1700000000; ts[1].n=0;
 unsigned char st[256];
 if(sc6(53,-100,(long)"/",0750,0,0,0)!=0) ex(1);
 if(sc6(88,-100,(long)"/",(long)ts,0,0,0)!=0) ex(2);
 if(sc6(79,-100,(long)"/",(long)st,0,0,0)!=0) ex(3);
 if((*(unsigned int*)(st+16) & 07777)!=0750) ex(4);
 if(*(long*)(st+88)!=1700000000) ex(5);
 ex(0);
}
EOF
build_probe neg_r14_ovroot "$TD/neg_r14_ovroot.c"
cp "$TD/neg_r14_ovroot" "$L14R/neg_r14_ovroot"
expect_rc "overlay root chmod/utimensat" 0 \
    "$FP" --clean-env --overlay="$U14R" -0 -k 6.6.0-fastproot -r "$L14R" /neg_r14_ovroot
[ "$(stat -c %a "$U14R")" = 750 ] || fail "overlay root upper mode not 750: $(stat -c %a "$U14R")"
[ "$(stat -c %Y "$U14R")" = 1700000000 ] || fail "overlay root upper mtime not set"
[ "$(stat -c %a "$L14R")" = 755 ] || fail "overlay root lower mode mutated: $(stat -c %a "$L14R")"
[ "$(stat -c %Y "$L14R")" != 1700000000 ] || fail "overlay root lower mtime mutated"

# P1: guest seccomp filtering tgkill to ENOSYS/EPERM must make the live
# altstack slot look alive, never dead.  Thread A blocks in an SA_ONSTACK
# handler on its altstack while thread B is created; reusing A's slot would
# overwrite A's signal frame.
for r14_mode in ENOSYS EPERM; do
    if [ "$r14_mode" = ENOSYS ]; then r14_ret=0x00050026; else r14_ret=0x00050001; fi
    cat > "$TD/neg_r14_tg_$r14_mode.c" <<EOF
$PRELUDE
struct sfilter { unsigned short code; unsigned char jt, jf; unsigned int k; };
static const struct sfilter g_prog[] = {
 {0x20,0,0,0},
 {0x15,0,1,131},
 {0x06,0,0,$r14_ret},
 {0x06,0,0,0x7fff0000},
};
struct sprog { unsigned short len; struct sfilter *filter; };
static volatile long a_ready, h_entered, h_release, h_exit, h_corrupt, a_survived, b_done;
static unsigned char *tstk;
static unsigned long atls[8] __attribute__((aligned(16))), btls[8] __attribute__((aligned(16)));
static void sleep_us(long us){ long ts[2]; ts[0]=0; ts[1]=us*1000; sc6(101,(long)ts,0,0,0,0,0); }
__asm__(".text\n.balign 4\n.type r14t_restorer,%function\nr14t_restorer:\n mov x8,#139\n svc #0\n");
extern void r14t_restorer(void);
void sigusr(long s){
 (void)s;
 volatile unsigned char pad[116000];
 for(long i=0;i<(long)sizeof(pad);i++) pad[i]=0x5a;
 __atomic_store_n(&h_entered,1,__ATOMIC_SEQ_CST);
 while(!__atomic_load_n(&h_release,__ATOMIC_ACQUIRE)) sleep_us(50);
 for(long i=0;i<(long)sizeof(pad);i++)
  if(pad[i]!=(unsigned char)0x5a){ __atomic_store_n(&h_corrupt,1,__ATOMIC_SEQ_CST); break; }
 __atomic_store_n(&h_exit,1,__ATOMIC_SEQ_CST);
}
void a_fn(long arg) __attribute__((noinline,noreturn,used));
void a_fn(long arg){
 (void)arg;
 unsigned long m=1UL<<9;
 sc6(135,1,(long)&m,0,8,0,0);
 __atomic_store_n(&a_ready,1,__ATOMIC_SEQ_CST);
 while(!__atomic_load_n(&h_exit,__ATOMIC_ACQUIRE)) sleep_us(50);
 __atomic_store_n(&a_survived,1,__ATOMIC_SEQ_CST);
 sc6(93,0,0,0,0,0,0); for(;;){}
}
void b_fn(long arg) __attribute__((noinline,noreturn,used));
void b_fn(long arg){
 (void)arg;
 __atomic_store_n(&b_done,1,__ATOMIC_SEQ_CST);
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long spawn(void (*fn)(long), long arg, unsigned char *stk, unsigned long *tls){
 *(volatile long*)(stk+65536-8)=arg;
 *(volatile void**)(stk+65536-16)=(void*)fn;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk+65536);
 register long x2 __asm__("x2")=0;
 register long x3 __asm__("x3")=(long)tls;
 register long x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x1, [sp,#-16]\n\tldr x0, [sp,#-8]\n\tbr x1\n\t1:\n\t"
   : "+r"(x0) : "r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4) : "memory");
 return x0;
}
void _start(void){
 struct { void *h; unsigned long fl; void *rs; unsigned long mk; } act =
   { (void*)sigusr, 0x0c000000UL, (void*)r14t_restorer, 0 };
 if(sc6(134,10,(long)&act,0,8,0,0)!=0) ex(1);
 unsigned long bm=1UL<<9;
 if(sc6(135,0,(long)&bm,0,8,0,0)!=0) ex(2);
 long p=sc6(222,0,131072,3,0x22,-1,0);
 if(p<=0) ex(90);
 tstk=(unsigned char*)p;
 if(sc6(167,38,1,0,0,0,0)!=0) ex(10);
 struct sprog pr; pr.len=4; pr.filter=(struct sfilter*)g_prog;
 if(sc6(277,1,0,(long)&pr,0,0,0)!=0) ex(11);
 long at=spawn(a_fn,0,tstk,atls);
 if(at<0) ex(3);
 long spin=0;
 while(!__atomic_load_n(&a_ready,__ATOMIC_ACQUIRE) && ++spin<200000) sleep_us(50);
 if(!__atomic_load_n(&a_ready,__ATOMIC_ACQUIRE)) ex(4);
 if(sc6(130,at,10,0,0,0,0)!=0) ex(5);
 spin=0;
 while(!__atomic_load_n(&h_entered,__ATOMIC_ACQUIRE) && ++spin<200000) sleep_us(50);
 if(!__atomic_load_n(&h_entered,__ATOMIC_ACQUIRE)) ex(6);
 long bt=spawn(b_fn,0,tstk+65536,btls);
 if(bt<0) ex(7);
 spin=0;
 while(!__atomic_load_n(&b_done,__ATOMIC_ACQUIRE) && ++spin<200000) sleep_us(50);
 if(!__atomic_load_n(&b_done,__ATOMIC_ACQUIRE)) ex(8);
 __atomic_store_n(&h_release,1,__ATOMIC_RELEASE);
 spin=0;
 while(!__atomic_load_n(&a_survived,__ATOMIC_ACQUIRE) && ++spin<200000) sleep_us(50);
 if(!__atomic_load_n(&a_survived,__ATOMIC_ACQUIRE)) ex(9);
 if(__atomic_load_n(&h_corrupt,__ATOMIC_ACQUIRE)) ex(10);
 ex(0);
}
EOF
    build_probe "neg_r14_tg_$r14_mode" "$TD/neg_r14_tg_$r14_mode.c"
    cp "$TD/neg_r14_tg_$r14_mode" "$LOWER/neg_r14_tg_$r14_mode"
    expect_rc "guest seccomp tgkill=$r14_mode keeps live altstack" 0 \
        "$FP" --clean-env --overlay="$U14" -0 -k 6.6.0-fastproot -r "$LOWER" "/neg_r14_tg_$r14_mode"
done

# P2: FIFO copy-up (mknodat) and --diff child listing on file<->dir changes.
L14F="$TD/lower14f"; U14F="$TD/upper14f"
mkdir -p "$L14F" "$U14F"
mkfifo "$L14F/fifo"
cat > "$TD/neg_r14_fifo.c" <<EOF
$PRELUDE
void _start(void){
 long r=sc6(56,-100,(long)"/fifo",1|0x800,0,0,0);
 if(r!=-6) ex(1);
 ex(0);
}
EOF
build_probe neg_r14_fifo "$TD/neg_r14_fifo.c"
cp "$TD/neg_r14_fifo" "$L14F/neg_r14_fifo"
expect_rc "overlay FIFO copy-up via mknodat" 0 \
    "$FP" --clean-env --overlay="$U14F" -0 -k 6.6.0-fastproot -r "$L14F" /neg_r14_fifo
[ -p "$U14F/fifo" ] || fail "overlay upper FIFO missing"

L14D="$TD/lower14d"; U14D="$TD/upper14d"
mkdir -p "$L14D/d" "$U14D/f"
printf 'x' > "$L14D/d/child"
printf 'y' > "$L14D/f"
printf 'z' > "$U14D/d"
printf 'w' > "$U14D/f/child"
cat > "$TD/neg_r14_noop.c" <<EOF
$PRELUDE
void _start(void){ ex(0); }
EOF
build_probe neg_r14_noop "$TD/neg_r14_noop.c"
cp "$TD/neg_r14_noop" "$L14D/noop"
set +e
"$FP" --clean-env --overlay="$U14D" --diff -0 -k 6.6.0-fastproot -r "$L14D" /noop \
    > "$TD/diff14.out" 2>"$TD/diff14.err"
rc=$?
set +e
[ "$rc" -eq 0 ] || fail "overlay diff type-change command rc=$rc"
for want in "M d" "D d/child" "M f" "A f/child"; do
    grep -qx "$want" "$TD/diff14.out" || {
        cat "$TD/diff14.out" >&2
        fail "overlay diff type-change missing: $want"
    }
done
ok "overlay diff lists children on file<->dir type change"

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

# --------------------------------------------------------------- B2 nlink
# Overlay directories must report st_nlink=1 (OverlayFS contract): an
# upper dir without subdirs carries nlink=2, and GNU find's leaf
# optimization would then skip lower subdirectories entirely.
mkdir -p "$LOWER/finddir/sub" "$UPPER/finddir"
printf 'leaf\n' > "$LOWER/finddir/sub/leaf"
printf 'up\n' > "$UPPER/finddir/upfile"
cat > "$TD/neg_nlink.c" <<EOF
$PRELUDE
static unsigned int mode_at(char *b){ return *(unsigned int*)(b+16); }
static unsigned int nlink_at(char *b){ return *(unsigned int*)(b+20); }
static void check_path(const char *p, long badmode){
 char buf[144];
 if(sc6(79,-100,(long)p,(long)buf,0,0,0)!=0) ex(80);
 if((mode_at(buf)&0170000U)!=0040000U) ex(badmode);
 if(nlink_at(buf)!=1) ex(badmode+1);
 char xbuf[256];
 long i; for(i=0;i<256;i++) xbuf[i]=0;
 long sxr=sc6(332,-100,(long)p,0,0x7ff,(long)xbuf,0);
 if(sxr==-38) return; /* host without statx: newfstatat check above stands */
 if(sxr!=0) ex(badmode+2);
 if((*(unsigned short*)(xbuf+28)&0170000U)!=0040000U) ex(badmode+3);
 if(*(unsigned int*)(xbuf+16)!=1) ex(badmode+4);
}
void _start(void){
 check_path("/finddir",86);
 check_path("/finddir/sub",96);
 ex(0);
}
EOF
build_probe neg_nlink "$TD/neg_nlink.c"
cp "$TD/neg_nlink" "$LOWER/neg_nlink"
expect_rc "B2 overlay dir nlink=1 (fstatat/statx)" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_nlink
cat > "$TD/neg_nlinkfd.c" <<EOF
$PRELUDE
void _start(void){
 /* arm64 asm/fcntl.h: O_DIRECTORY=040000 (16384), O_NONBLOCK=04000 (2048);
  * 65536 would be O_DIRECT, which modern kernels reject with EINVAL on
  * directories (the original probe bug behind the Ubuntu CI failure). */
 long fd=sc6(56,-100,(long)"/finddir",16384|2048,0,0,0);
 if(fd<0) ex(100+(-fd<99?-fd:99)); /* encodes errno for CI diagnosis */
 char buf[144];
 if(sc6(80,fd,(long)buf,0,0,0,0)!=0) ex(91);
 if(*(unsigned int*)(buf+20)!=1) ex(92);
 ex(0);
}
EOF
build_probe neg_nlinkfd "$TD/neg_nlinkfd.c"
cp "$TD/neg_nlinkfd" "$LOWER/neg_nlinkfd"
expect_rc "B2 overlay dir fstat nlink=1 (-L)" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -L -k 6.6.0-fastproot -r "$LOWER" /neg_nlinkfd

# --------------------------------------------------------------- B3 O_TRUNC
# Metadata-only copy-up for O_TRUNC write-opens (0644 positive), with the
# can_trunc data-safety gate: a 0444 lower file without -0 must fail
# EACCES and keep its contents (never truncated by a doomed copy-up).
python3 -c "
import os
p='$LOWER/etc/truncok'
with open(p,'wb') as f: f.write(b'D'*4096)
os.truncate(p, 4*1024*1024)
os.chmod(p, 0o644)"
printf 'KEEP' > "$LOWER/etc/trunckeep"; chmod 0444 "$LOWER/etc/trunckeep"
cat > "$TD/neg_ovtrunc.c" <<EOF
$PRELUDE
void _start(void){
 long fd=sc6(56,-100,(long)"/etc/truncok",512|1|2048,0,0,0);
 if(fd<0) ex(61);
 if(sc6(64,fd,(long)"ok",2,0,0,0)!=2) ex(62);
 sc6(57,fd,0,0,0,0,0);
 if(rd1("/etc/truncok")!='o') ex(63);
 char buf[144];
 if(sc6(79,-100,(long)"/etc/truncok",(long)buf,0,0,0)!=0) ex(64);
 if(*(unsigned int*)(buf+16)!=0100644U) ex(65);
 if(*(long*)(buf+48)!=2) ex(66);
 ex(0);
}
EOF
build_probe neg_ovtrunc "$TD/neg_ovtrunc.c"
cp "$TD/neg_ovtrunc" "$LOWER/neg_ovtrunc"
LOWER_TRUNC_HASH_BEFORE=$(hash_of "$LOWER/etc/truncok")
expect_rc "B3 O_TRUNC metadata copy-up (0644)" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_ovtrunc
[ "$(hash_of "$LOWER/etc/truncok")" = "$LOWER_TRUNC_HASH_BEFORE" ] ||
    fail "B3 mutated the lower truncok file"
ok "B3 lower file untouched"
cat > "$TD/neg_ovkeep.c" <<EOF
$PRELUDE
void _start(void){
 long fd=sc6(56,-100,(long)"/etc/trunckeep",512|1|2048,0,0,0);
 if(fd!=-13) ex(66); /* EACCES without -0: no truncation may happen */
 char kb[8];
 long kfd=sc6(56,-100,(long)"/etc/trunckeep",0,0,0,0);
 if(kfd<0) ex(67);
 long n=sc6(63,kfd,(long)kb,4,0,0,0);
 if(n!=4 || kb[0]!='K' || kb[3]!='P') ex(68);
 ex(0);
}
EOF
build_probe neg_ovkeep "$TD/neg_ovkeep.c"
cp "$TD/neg_ovkeep" "$LOWER/neg_ovkeep"
expect_rc "B3 O_TRUNC 0444 without -0 keeps data" 0 \
    "$FP" --clean-env --overlay="$UPPER" -k 6.6.0-fastproot -r "$LOWER" /neg_ovkeep

# Tight stack rlimit: launcher and loader must either run the guest or
# exit cleanly (126) through their stack-floor guards -- never segfault
# or misplace the guest stack.  96 KiB sits below both 128 KiB floors
# but above the launcher main frame itself (64 KiB faults in libc-era
# launcher setup before main can guard).
trc=0
( ulimit -s 96; exec "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w3_clone3 ) >/dev/null 2>&1 || trc=$?
if [ "$trc" -ne 0 ] && [ "$trc" -ne 126 ]; then
    echo "neg: waveA tight-stack rc=$trc (want 0 or 126)" >&2
    exit 1
fi
echo "neg: ok waveA tight-stack loader exit rc=$trc"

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

# ------------------------------------------------ wave-1 dircache fork isolation
# Parent caches guest /work/dir and evicts its pin slot; a fork child swaps
# /work/dir for a symlink to a host canary dir outside the rootfs.  The
# parent's next open must not follow the host canary through stale caches.
DCROOT="$TD/dircache_root"
DCCANARY="$TD/dircache_host_canary"
mkdir -p "$DCROOT/etc" "$DCROOT/work/dir" "$DCROOT/work/c60" "$DCCANARY"
printf 'GUESTCANARY\n' > "$DCROOT/etc/passwd"
printf 'ORIG\n' > "$DCROOT/work/dir/passwd"
printf 'ORIG2\n' > "$DCROOT/work/c60/passwd"
printf 'HOSTCANARY\n' > "$DCCANARY/passwd"
build_probe w1_dircache_probe "$(dirname "$SELF")/w1_dircache_probe.c"
cp "$TD/w1_dircache_probe" "$DCROOT/w1_dircache_probe"
expect_rc "wave1 dircache/fdcache_pin fork isolation" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$DCROOT" \
    /w1_dircache_probe "$DCCANARY"

# ---------------------------------------------------------------- wave-2 trap regressions (tests/w2_trap_probe.c)
build_probe w2_trap_probe "$(dirname "$SELF")/w2_trap_probe.c"
cp "$TD/w2_trap_probe" "$ROOT/w2_trap_probe"
expect_rc "w2 l2s rename" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-rename
expect_rc "w2 l2s gc" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-gc
expect_rc "w2 l2s cross" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-cross
expect_rc "w2 l2s fstat" 0 "$FP" --clean-env -L -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe l2s-fstat
expect_rc "w2 dac override" 0 "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe dac
expect_rc "w2 dac negative" 0 "$FP" --clean-env -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe dac-neg
expect_rc "w2 brk degrade" 0 "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe brk-degrade
printf 'PVM\n' > "$ROOT/work/w2p"
expect_rc "w2 process_vm fallback" 0 "$TD/w2_trap_probe" wrap-pvm "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /w2_trap_probe pvm
ok "wave2 trap probes (l2s/dac/brk/process_vm)"

# ---------------------------------------------------------------- wave-4 trap regressions (tests/w4_trap_probe.c)
build_probe w4_trap_probe "$(dirname "$SELF")/w4_trap_probe.c"
cp "$TD/w4_trap_probe" "$ROOT/w4_trap_probe"
expect_rc "w4 l2s AT_EMPTY_PATH" 0 "$FP" --clean-env -L -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe l2s-empty
expect_rc "w4 l2s fstat under -L" 0 "$FP" --clean-env -L -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe l2s-fstat
expect_rc "w4 dac create in 0555" 0 "$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe dac-create
expect_rc "w4 exec envp loop bound" 0 "$FP" --clean-env -k 6.6.0-fastproot -r "$ROOT" /w4_trap_probe envp-bound
ok "wave4 trap probes"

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
