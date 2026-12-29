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

