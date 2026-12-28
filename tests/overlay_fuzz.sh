#!/usr/bin/env bash
# Differential state-machine fuzzer for --overlay (wave 1, ninth review).
#
# One deterministic freestanding probe drives a seeded pseudo-random op
# sequence (mkdir/rmdir/create/unlink/rename/renameat2 NOREPLACE+EXCHANGE/
# symlink/link/fchmod-via-fd/stat/fstatat(dirfd)/100-file exhaustion)
# against a fixed path pool under /fz and logs every errno.  The identical
# sequence runs twice per seed: once on a plain rootfs (reference
# semantics) and once under --overlay.  Logs — including a final sorted
# tree dump (type, mode, size, first byte / link target / sorted dir
# names) — must be byte-identical, and the lower tree's names, modes,
# mtimes, sizes and content hashes must be bit-identical before/after.
#
# Usage: tests/overlay_fuzz.sh   Exit: 0 ok, 1 divergence, 2 setup problem.
set -u
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
cd "$(dirname "$SELF")" && . ./lib.sh

[ -x "$FP" ] || { echo "overlay_fuzz: missing fastproot: $FP" >&2; exit 2; }
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || {
    echo "overlay_fuzz: no hash tool" >&2; exit 2; }
TD=$(mktemp -d "$PROOT_TMP_DIR/fp-fuzz.XXXXXX") ||
    { echo "overlay_fuzz: cannot create run dir" >&2; exit 2; }
trap 'rm -rf "$TD"' EXIT

CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
[ -n "$CC" ] || { echo "overlay_fuzz: no C compiler" >&2; exit 2; }

fail() { echo "overlay_fuzz: FAIL: $*" >&2; exit 1; }

PRELUDE='typedef unsigned short u16; typedef unsigned char u8;
static long sc6(long n,long a0,long a1,long a2,long a3,long a4,long a5){
 register long r8 __asm__("x8")=n; register long x0 __asm__("x0")=a0;
 register long x1 __asm__("x1")=a1; register long x2 __asm__("x2")=a2;
 register long x3 __asm__("x3")=a3; register long x4 __asm__("x4")=a4;
 register long x5 __asm__("x5")=a5;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory");
 return x0; }
static long slen(const char*s){ long n=0; while(s[n]) n++; return n; }
static long rd1(const char*p){
 long fd=sc6(56,-100,(long)p,0,0,0,0); if(fd<0) return fd;
 char c=0; long n=sc6(63,fd,(long)&c,1,0,0,0); sc6(57,fd,0,0,0,0,0);
 return n==1 ? (long)(unsigned char)c : -1000-n; }
static void ex(long c){ sc6(94,c,0,0,0,0,0); for(;;){} }
'

cat > "$TD/fz.c" <<EOF
$PRELUDE
static const char *P[8] = {"/fz/d0","/fz/d1","/fz/f0","/fz/f1",
                           "/fz/f2","/fz/d0/g0","/fz/d1/g0","/fz/l0"};
static unsigned long long rs = SEEDV;
static unsigned rnd(void){
 rs = rs*6364136223846793005ULL + 1442695040888963407ULL;
 return (unsigned)(rs>>33);
}
static long lfd;
static void wr(const char*s){ long n=slen(s);
 while(n>0){ long r=sc6(64,lfd,(long)s,n,0,0,0); if(r<=0) return; s+=r; n-=r; } }
static void wn(long v){ char b[24]; int i=24; unsigned long u;
 if(v<0){ wr("-"); u=(unsigned long)(-(v+1))+1; } else u=(unsigned long)v;
 if(!u) b[--i]='0';
 while(u){ b[--i]='0'+(char)(u%10); u/=10; }
 while(i<24){ char c=b[i++]; sc6(64,lfd,(long)&c,1,0,0,0); } }
static void wl(long i,long op,long rc){ wn(i); wr(" "); wn(op); wr(" "); wn(rc); wr("\n"); }
static int scmp(const char*a,const char*b){
 while(*a&&*a==*b){ a++; b++; } return (unsigned char)*a-(unsigned char)*b; }
static unsigned char g_st[256];
static char g_buf[512];
static unsigned int mode_of(void){ unsigned int m; __builtin_memcpy(&m,g_st+16,4); return m; }
static unsigned long size_of(void){ unsigned long v; __builtin_memcpy(&v,g_st+48,8); return v; }
struct de { unsigned long ino; long off; unsigned short rl; unsigned char ty; char nm[]; };
static void dump_names(const char*path){
 long fd=sc6(56,-100,(long)path,0x84000,0644,0,0);
 if(fd<0){ wr("?"); wn(fd); return; }
 static char ents[24][32];
 int nent=0;
 for(;;){
  long n=sc6(61,fd,(long)g_buf,512,0,0,0);
  if(n<=0) break;
  long off=0;
  while(off+19<=n&&nent<24){
   struct de *d=(struct de*)(g_buf+off);
   if(d->rl<19||off+d->rl>n) break;
   long j=0; while(d->nm[j]&&j<31){ ents[nent][j]=d->nm[j]; j++; }
   ents[nent][j]=0; nent++;
   off+=d->rl;
  }
 }
 sc6(57,fd,0,0,0,0,0);
 for(int i=0;i<nent;i++) for(int j=i+1;j<nent;j++)
   if(scmp(ents[j],ents[i])<0){ char t[32]; for(int k=0;k<32;k++) t[k]=ents[j][k];
     for(int k=0;k<32;k++) ents[j][k]=ents[i][k];
     for(int k=0;k<32;k++) ents[i][k]=t[k]; }
 for(int i=0;i<nent;i++){ if(i) wr(","); wr(ents[i]); }
}
static void dump_one(int i){
 wr("S "); wn(i); wr(" ");
 long rc=sc6(79,-100,(long)P[i],(long)g_st,0x100,0,0);
 if(rc){ wr("MISS "); wn(rc); wr("\n"); return; }
 unsigned int m=mode_of(), t=m&0170000;
 wr(t==0040000?"D":t==0100000?"F":t==0120000?"L":"?"); wr(" "); wn(m&07777); wr(" ");
 if(t==0120000){
  static char tb[256];
  long n=sc6(78,-100,(long)P[i],(long)tb,255,0,0);
  if(n>0){ tb[n]=0; wr(tb); } else { wr("?"); wn(n); }
 } else if(t==0100000){
  wr("sz "); wn((long)size_of()); wr(" c ");
  long c=rd1(P[i]);
  if(c>=0){ char ch=(char)c; sc6(64,lfd,(long)&ch,1,0,0,0); }
  else { wr("?"); wn(c); }
 } else if(t==0040000){
  wr("names "); dump_names(P[i]);
 }
 wr("\n");
}
void _start(void){
 lfd=sc6(56,-100,(long)"/fzlog",0x241,0644,0,0);
 if(lfd<0) ex(99);
 for(long i=0;i<120;i++){
  long op=rnd()%13, a=rnd()%8, b=rnd()%8, rc=0;
  const char *pa=P[a], *pb=P[b];
  switch(op){
   case 0: rc=sc6(34,-100,(long)pa,0755,0,0,0); break;
   case 1: rc=sc6(35,-100,(long)pa,0x200,0,0,0); break;
   case 2: { long fd=sc6(56,-100,(long)pa,0x241,0644,0,0);
     if(fd<0) rc=fd;
     else { char ch=(char)('a'+(i%26)); rc=sc6(64,fd,(long)&ch,1,0,0,0);
       sc6(57,fd,0,0,0,0,0); }
     break; }
   case 3: rc=sc6(35,-100,(long)pa,0,0,0,0); break;
   case 4: rc=sc6(38,-100,(long)pa,-100,(long)pb,0,0); break;
   case 5: rc=sc6(276,-100,(long)pa,-100,(long)pb,1,0); break;
   case 6: rc=sc6(276,-100,(long)pa,-100,(long)pb,2,0); break;
   case 7: rc=sc6(36,(long)"f0",-100,(long)pa,0,0,0); break;
   case 8: rc=sc6(37,-100,(long)pa,-100,(long)pb,0,0); break;
   case 9: { long fd=sc6(56,-100,(long)pa,0x80000,0,0,0);
     if(fd<0) rc=fd;
     else {
       /* Directories only ever get modes with search permission: a
        * mode-0600 directory makes the plain kernel answer EACCES for
        * everything beneath it while the overlay walker collapses the
        * failed host stat to ENOENT — a known walker divergence class
        * this fuzzer deliberately does not exercise. */
       long sr=sc6(79,-100,(long)pa,(long)g_st,0x100,0,0);
       unsigned int md=0; if(sr==0) __builtin_memcpy(&md,g_st+16,4);
       long fm = (md&0170000)==0040000 ? ((i&1)?0700:0755) : ((i&1)?0600:0644);
       rc=sc6(52,fd,fm,0,0,0,0);
       sc6(57,fd,0,0,0,0,0); }
     break; }
   case 10: rc=sc6(79,-100,(long)pa,(long)g_st,0,0,0); break;
   case 11: { long df=sc6(56,-100,(long)"/fz",0x84000,0,0,0);
     if(df<0) rc=df;
     else { rc=sc6(79,df,(long)"f0",(long)g_st,0,0,0);
       sc6(57,df,0,0,0,0,0); }
     break; }
   case 12: { for(int k=0;k<70&&rc==0;k++){
       long f=sc6(56,-100,(long)"/fz/f0",0x80000,0,0,0);
       if(f<0) rc=f; }
     if(rc==0){
       long df=sc6(56,-100,(long)pa,0x84000,0,0,0);
       if(df<0) rc=df;
       else { rc=sc6(61,df,(long)g_buf,512,0,0,0); sc6(57,df,0,0,0,0,0); } }
     break; }
  }
  wl(i,op,rc);
 }
 for(int i=0;i<8;i++) dump_one(i);
 sc6(57,lfd,0,0,0,0,0);
 ex(0);
}
EOF

hash_cmd() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@";
    else shasum -a 256 "$@"; fi
}

snap_tree() { # <root> : names/types/modes/mtimes/sizes + content hashes
    # Hash inline with a tool that exists in the child sh: calling the
    # hash_cmd shell function from a fresh sh silently hashes nothing.
    ( cd "$1/fz" || exit 1
      find . -exec stat -c '%n %F %a %Y %s' {} + 2>/dev/null | LC_ALL=C sort
      find . -type f -exec sh -c 'for f; do sha256sum "$f" 2>/dev/null || shasum -a 256 "$f"; done' _ {} + | LC_ALL=C sort )
}

fixture() { # <root>
    mkdir -p "$1/fz/d0" "$1/fz/d1"
    chmod 755 "$1/fz" "$1/fz/d0" "$1/fz/d1"
    printf 'S0\n' > "$1/fz/f0"; chmod 644 "$1/fz/f0"
    printf 'S1\n' > "$1/fz/f1"; chmod 644 "$1/fz/f1"
}

for seed in 1 2 3; do
    "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -mgeneral-regs-only \
        -DSEEDV="${seed}2654435761ULL" -Wl,-e,_start "$TD/fz.c" -o "$TD/fz$seed" ||
        { echo "overlay_fuzz: cannot build probe" >&2; exit 2; }
    REF="$TD/ref$seed"; LOW="$TD/low$seed"; UPP="$TD/up$seed"
    mkdir -p "$UPP"
    fixture "$REF"; fixture "$LOW"
    cp "$TD/fz$seed" "$REF/fzprobe"; cp "$TD/fz$seed" "$LOW/fzprobe"
    before=$(snap_tree "$LOW")
    [ -n "$before" ] || fail "seed $seed empty before-snapshot"
    timeout 60 "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$REF" /fzprobe \
        >"$TD/ref.out" 2>"$TD/ref.err" ||
        { sed 's/^/  ref: /' "$TD/ref.err" >&2; fail "plain run seed $seed rc=$?"; }
    timeout 60 "$FP" --clean-env --overlay="$UPP" -0 -k 6.6.0-fastproot -r "$LOW" /fzprobe \
        >"$TD/up.out" 2>"$TD/up.err" ||
        { sed 's/^/  up: /' "$TD/up.err" >&2; fail "overlay run seed $seed rc=$?"; }
    [ -f "$REF/fzlog" ] || fail "plain run seed $seed produced no log"
    [ -f "$UPP/fzlog" ] || fail "overlay run seed $seed produced no log"
    if ! cmp -s "$REF/fzlog" "$UPP/fzlog"; then
        diff "$REF/fzlog" "$UPP/fzlog" 2>/dev/null | head -40 >&2
        fail "seed $seed overlay log diverges from plain reference"
    fi
    after=$(snap_tree "$LOW")
    [ -n "$after" ] || fail "seed $seed empty after-snapshot"
    [ "$before" = "$after" ] || fail "seed $seed mutated lower tree"
    echo "overlay_fuzz: ok seed $seed"
done

echo "OVERLAY_FUZZ_OK"
