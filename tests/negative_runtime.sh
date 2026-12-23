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
trap 'rm -rf "$TD"' EXIT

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
    set +e
    "$@" >"$TD/out.txt" 2>"$TD/err.txt"
    local rc=$?
    set -e 2>/dev/null || true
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
set -e 2>/dev/null || true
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
set -e 2>/dev/null || true
[ "$rc" -eq 159 ] || fail "guest SIGSYS default: rc=$rc want=159 (SIGSYS death)"
grep -q ALIVE "$TD/out.txt" || fail "guest SIGSYS default: ALIVE marker missing"
grep -q AFTER "$TD/out.txt" && fail "guest SIGSYS default: code ran after trapped getpid"
ok "guest SIGSYS default kills"
expect_rc "host trap answers ENOSYS, process lives" 0 \
    "$FP" --clean-env -r "$ROOT" /neg_sig_host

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

# ---------------------------------------------------------------- launcher
set +e
( ulimit -s 1024; "$FP" --clean-env -r "$ROOT" /neg_tc 0 ) >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set -e 2>/dev/null || true
[ "$rc" -eq 0 ] || fail "small-stack launch: rc=$rc"
ok "launch under ulimit -s 1024"

mkdir -p "$TD/lonely"
cp "$FP" "$TD/lonely/fastproot"
set +e
"$TD/lonely/fastproot" -r "$ROOT" /bin/true >"$TD/out.txt" 2>"$TD/err.txt"
rc=$?
set -e 2>/dev/null || true
[ "$rc" -ne 0 ] && [ "$rc" -lt 128 ] || fail "missing loader: rc=$rc want clean nonzero <128"
grep -q "fastproot-loader" "$TD/err.txt" || fail "missing loader: stderr lacks fastproot-loader"
ok "missing loader fails cleanly"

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
    set -e 2>/dev/null || true
    [ "$rc" -ne 0 ] && [ "$rc" -lt 128 ] ||
        fail "ELF $name: rc=$rc want clean reject (nonzero <128)"
    grep -q "fastproot:" "$TD/err.txt" ||
        fail "ELF $name: stderr lacks fastproot: prefix: $(cat "$TD/err.txt")"
    ok "ELF $name rejected cleanly"
done

echo "NEGATIVE_RUNTIME_OK"
exit 0
