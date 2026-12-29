typedef unsigned short u16; typedef unsigned char u8;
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
struct sf { u16 code; u8 jt; u8 jf; unsigned int k; };
struct sprog { u16 len; struct sf *filter; };
static struct sf filt[4];
static struct sf rfilt[4];
static void run_loader_range(void){
 /* More than 16 KiB of /proc/self/maps below the loader's own VMAs:
  * 512 alternating pages produce 512 VMAs before the executable.  The
  * proxy prologue must still find and allow-list the loader image.  A
  * filter that kills rt_sigreturn (nr 139) traps the loader's restorer
  * at the loader image IP: with the range found the proxy allows it,
  * without the range the handler return dies by SIGSYS. */
 /* Own fixture: the shared /work/w.txt is clobbered by earlier suites. */
 { long wf = sc6(56, -100, (long)"/work/range_w.txt", 1 | 64 | 512, 0644, 0, 0);
   if (wf < 0) ex(90);
   if (sc6(64, wf, (long)"w", 1, 0, 0, 0) != 1) ex(90);
   sc6(57, wf, 0, 0, 0, 0, 0); }
 long p = sc6(222, 0, 512L * 4096, 3, 0x22, -1, 0);
 if (p < 0) ex(91);
 for (int i = 0; i < 512; i++)
   if (sc6(226, p + (long)i * 4096, 4096, (i & 1) ? 1 : 0, 0, 0, 0) < 0)
     ex(92);
 rfilt[0].code = 0x20; rfilt[0].jt = 0; rfilt[0].jf = 0; rfilt[0].k = 0;
 rfilt[1].code = 0x15; rfilt[1].jt = 0; rfilt[1].jf = 1; rfilt[1].k = 139;
 rfilt[2].code = 0x06; rfilt[2].jt = 0; rfilt[2].jf = 0; rfilt[2].k = 0x00000000; /* KILL */
 rfilt[3].code = 0x06; rfilt[3].jt = 0; rfilt[3].jf = 0; rfilt[3].k = 0x7fff0000; /* ALLOW */
 struct sprog pr; pr.len = 4; pr.filter = rfilt;
 if (sc6(277, 1, 0, (long)&pr, 0, 0, 0) < 0) ex(93);
 long fd = sc6(56, -100, (long)"/work/range_w.txt", 0, 0, 0, 0);
 if (fd < 0) ex(94);
 char c = 0; long nn = -4;
 for (int t = 0; t < 3 && nn == -4; t++) nn = sc6(63, fd, (long)&c, 1, 0, 0, 0);
 if (nn < 0) ex(120 + -nn);          /* 124=EINTR residue, 113=EFAULT... */
 if (nn != 1) ex(50);                /* short/EOF read */
 if (c != 'w') ex(60 + (long)(unsigned char)c); /* wrong first byte */
 ex(0);
}
static void install_trap_getpid(void){
 filt[0].code=0x20; filt[0].jt=0; filt[0].jf=0; filt[0].k=0;
 filt[1].code=0x15; filt[1].jt=0; filt[1].jf=1; filt[1].k=56;
 filt[2].code=0x06; filt[2].jt=0; filt[2].jf=0; filt[2].k=0x00050001; /* TRAP */
 filt[3].code=0x06; filt[3].jt=0; filt[3].jf=0; filt[3].k=0x7fff0000; /* ALLOW */
 struct sprog pr; pr.len=4; pr.filter=filt;
 if(sc6(277,1,0,(long)&pr,0,0,0)<0) ex(95);   /* seccomp(SECCOMP_SET_MODE_FILTER) */
}
static struct sf mfilt[4];
static struct sf afilt[1];
static void run_mono(void){
 /* C1: filter1 TRAPs getpid, filter2 ALLOWs everything.  Kernel
  * filters stack, so getpid must still TRAP; with SIG_DFL the
  * process dies by SIGSYS.  A non-monotonic has_trap latch makes
  * the loader answer -ENOSYS instead and getpid returns -> ex(70). */
 mfilt[0].code=0x20; mfilt[0].jt=0; mfilt[0].jf=0; mfilt[0].k=0;
 mfilt[1].code=0x15; mfilt[1].jt=0; mfilt[1].jf=1; mfilt[1].k=172; /* getpid */
 mfilt[2].code=0x06; mfilt[2].jt=0; mfilt[2].jf=0; mfilt[2].k=0x00030000; /* RET_TRAP */
 mfilt[3].code=0x06; mfilt[3].jt=0; mfilt[3].jf=0; mfilt[3].k=0x7fff0000; /* ALLOW */
 struct sprog pr; pr.len=4; pr.filter=mfilt;
 if(sc6(277,1,0,(long)&pr,0,0,0)<0) ex(95);
 afilt[0].code=0x06; afilt[0].jt=0; afilt[0].jf=0; afilt[0].k=0x7fff0000;
 struct sprog pr2; pr2.len=1; pr2.filter=afilt;
 if(sc6(277,1,0,(long)&pr2,0,0,0)<0) ex(96);
 sc6(172,0,0,0,0,0,0);
 ex(70);
}
struct k_sa { void *handler; unsigned long flags; void *restorer; unsigned long mask; };
__attribute__((naked)) static void sig_restorer(void){
 __asm__ volatile("mov x8, #139\n\tsvc #0\n\tret\n");
}
/* Fork during proxy install: two guest threads hammer seccomp() installs
 * while the main thread forks children.  Each child inherits the loader
 * state mid-install; if the process-global proxy build lock was held by a
 * hammer thread at fork time, the child inherits it locked and its own
 * seccomp install must not fail with EBUSY (or hang).  A 2048-insn ALLOW
 * filter makes every proxy build copy 16 KiB under the lock (the kernel
 * rejects later installs EINVAL once the path limit is full, but the build
 * still happens first), widening the window for the race. */
#define FK_THREADS 2
#define FK_BIG 2048
static unsigned char fk_stacks[FK_THREADS][65536] __attribute__((aligned(16)));
static unsigned long fk_tls[FK_THREADS];
static struct sf fk_big[FK_BIG];
static struct sf fk_small[1];
static volatile long fk_stop;
static void fk_hammer(void){
 struct sprog pr; pr.len = FK_BIG; pr.filter = fk_big;
 while(!fk_stop)
   (void)sc6(277, 1, 0, (long)&pr, 0, 0, 0);
 sc6(93,0,0,0,0,0,0); for(;;){}
}
static long fk_clone_thread(long tid){
 unsigned char *stk = fk_stacks[tid];
 *(volatile long *)(stk + 65536 - 8) = tid;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk + 65536);
 register long x2 __asm__("x2")=0, x3 __asm__("x3")=(long)&fk_tls[tid], x4 __asm__("x4")=0;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4):"memory");
 if(x0==0){ fk_hammer(); for(;;){} }
 return x0;
}
static void run_fork_race(void){
 for(int i=0;i<FK_BIG;i++){
   fk_big[i].code=0x06; fk_big[i].jt=0; fk_big[i].jf=0; fk_big[i].k=0x7fff0000;
 }
 fk_small[0].code=0x06; fk_small[0].jt=0; fk_small[0].jf=0;
 fk_small[0].k=0x7fff0000;
 fk_stop=0;
 for(long t=0;t<FK_THREADS;t++)
   if(fk_clone_thread(t)<0) ex(77);
 { long ts[2]; ts[0]=0; ts[1]=2000000; /* 2 ms */
   for(int i=0;i<20;i++) sc6(101,(long)ts,0,0,0,0,0); }
 struct sprog small; small.len=1; small.filter=fk_small;
 for(int it=0;it<150;it++){
   long pid=sc6(220,17,0,0,0,0,0);
   if(pid==0){
     /* Inherited proxy lock must be free: EBUSY means a dead peer's lock
      * survived fork.  EINVAL is expected once the parent's filter path
      * limit is exhausted; the proxy build still ran under the lock. */
     long r=sc6(277,1,0,(long)&small,0,0,0);
     if(r==-16) ex(40);
     if(r!=0 && r!=-22) ex(41);
     long gp=sc6(172,0,0,0,0,0,0);
     if(gp<=0) ex(42);
     ex(0);
   }
   if(pid<0) ex(43);
   int st=0;
   if(sc6(260,pid,(long)&st,0,0,0,0)!=pid) ex(44);
   if((st & 0x7f)!=0) ex(45);
   long code=(st>>8)&0xff;
   if(code!=0) ex(code);
 }
 fk_stop=1;
 ex(0);
}
static volatile long hit;
static volatile long hit_code;
static void on_sigsys(int sig, const void *info, void *uc){
 (void)sig; (void)uc;
 hit=1;
 hit_code = *(const int *)((const char *)info + 8);
 /* Replay resumes after the trapped svc (frame pc already past it):
  * the handler only records si_code, it must not adjust pc. */
}
/* Naked entry: sp must be read before any prologue lowers it (a plain
 * _start frame made the compiler read argc/argv from the wrong slot,
 * silently routing "strict" runs into the killallow path below). */
__attribute__((naked)) void _start(void) {
    __asm__ volatile("mov x0, sp\n\tb _start_c\n");
}
void _start_c(long *sp) {
 long argc = sp[0];
 char **argv = (char **)(sp + 1);
 if (argc >= 2 && argv[1][0] == 's') {
   /* strict: seccomp(SET_MODE_STRICT) must fail EINVAL, never install */
   long r = sc6(277,0,0,0,0,0,0);
   if (r >= 0) ex(98);
   long fd = sc6(56,-100,(long)"/work/seccomp_probe.txt",0,0,0,0);
   if (fd < 0) ex(99);
   sc6(64,1,(long)"STRICTOK\n",9,0,0,0);
   ex(0);
 }
 if (argc >= 2 && argv[1][0] == 'm') run_mono();
 if (argc >= 2 && argv[1][0] == 'r') run_loader_range();
 if (argc >= 2 && argv[1][0] == 'f') run_fork_race();
 if(sc6(64,1,(long)"ARMED\n",6,0,0,0)!=6) ex(96);
 struct k_sa sa; sa.handler=(void*)on_sigsys; sa.flags=0x4UL; /* SA_SIGINFO */
 sa.restorer=(void*)sig_restorer; sa.mask=0;
 if(sc6(134,31,(long)&sa,0,8,0,0)!=0) ex(97);
 install_trap_getpid();
 long fd = sc6(56,-100,(long)"/work/seccomp_probe.txt",0,0,0,0);
 if(fd<0) ex(73);
 char cbuf[4]; long nn = sc6(63,fd,(long)cbuf,1,0,0,0);
 if(nn!=1 || cbuf[0]!='Z') ex(74);
 ex(0);
}
