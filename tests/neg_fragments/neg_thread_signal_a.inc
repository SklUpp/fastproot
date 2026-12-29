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

