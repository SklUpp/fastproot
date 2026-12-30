# close_range vs fdcache pin: EINVAL/CLOEXEC semantics and MT fd-identity race.
# Resolvers rapidly resolve /crfd/dN/f through pinned dirfds >= 8192 while
# closers loop close_range(8192, ~0, 0); every read must see its own dir's data.
mkdir -p "$ROOT/crfd"
i=0
while [ "$i" -lt 64 ]; do
    mkdir -p "$ROOT/crfd/d$i"
    printf 'd%s\n' "$i" > "$ROOT/crfd/d$i/f"
    i=$((i + 1))
done

cat > "$TD/neg_crfd.c" <<EOF
$PRELUDE
#define NRES 8
#define NCLOSE 2
#define NTHR (NRES + NCLOSE)
#define ITERS 30000
static unsigned char stacks[NTHR * 65536] __attribute__((aligned(16)));
static unsigned long tlsbuf[NTHR] __attribute__((aligned(16)));
static volatile long g_ops, g_closes, g_res_done, g_done, g_stop;
static volatile long g_err_id[NTHR], g_err_where[NTHR];
static void membar(void){ __asm__ volatile("dmb ish" ::: "memory"); }
static long aload(volatile long *p){
 long v; __asm__ volatile("ldr %0,[%1]" : "=r"(v) : "r"(p) : "memory"); return v;
}
static void astore(volatile long *p, long v){
 __asm__ volatile("str %1,[%0]" :: "r"(p), "r"(v) : "memory");
}
static long ainc(volatile long *p){
 long old, nw, st;
 __asm__ volatile("1: ldxr %0,[%3]\n\tadd %1,%0,#1\n\tstxr %w2,%1,[%3]\n\tcbnz %w2,1b\n\t"
   : "=&r"(old), "=&r"(nw), "=&r"(st) : "r"(p) : "memory");
 return old;
}
static void sleep_us(long us){ long ts[2]; ts[0]=0; ts[1]=us*1000; sc6(101,(long)ts,0,0,0,0,0); }
static void wstr(long fd, const char *s){ sc6(64,fd,(long)s,slen(s),0,0,0); }
static void wnum(long fd, long v){
 char b[24], r[24]; long n=0, k=0;
 if(v<0){ sc6(64,fd,(long)"-",1,0,0,0); v=-v; }
 if(!v) r[n++]='0';
 while(v){ r[n++]=(char)('0'+v%10); v/=10; }
 while(n) b[k++]=r[--n];
 b[k++]='\n';
 sc6(64,fd,(long)b,k,0,0,0);
}
static void fill_path(char *p, long idx){
 p[0]='/';p[1]='c';p[2]='r';p[3]='f';p[4]='d';p[5]='/';p[6]='d';
 long k=7;
 if(idx>=10) p[k++]=(char)('0'+idx/10);
 p[k++]=(char)('0'+idx%10);
 p[k++]='/'; p[k++]='f'; p[k]=0;
}
static long mkexp(char *b, long idx){
 long n=0; b[n++]='d';
 if(idx>=10) b[n++]=(char)('0'+idx/10);
 b[n++]=(char)('0'+idx%10);
 b[n++]='\n';
 return n;
}
static long open_at(long dfd, const char *p, long fl){
 return sc6(56,dfd,(long)p,fl,0,0,0);
}
static long pread1(long fd, char *b, long n){ return sc6(67,fd,(long)b,n,0,0,0); }
static long ck(long idx){
 char p[24], got[8], exp[8];
 fill_path(p, idx);
 long fd;
 for(int tr=0; ; tr++){
   fd = open_at(-100, p, 0);
   if(fd >= 0 || fd != -4 || tr >= 3) break;
 }
 if(fd == -4) return 900000 + 4;
 if(fd < 0) return 900000 + (-fd);
 long n;
 for(int tr=0; ; tr++){
   n = pread1(fd, got, 8);
   if(n >= 0 || n != -4 || tr >= 3) break;
 }
 sc6(57,fd,0,0,0,0,0);
 long en = mkexp(exp, idx);
 if(n < 0) return 900000 + (-n);
 if(n != en) return 910000 + n;
 for(long i=0; i<en; i++)
   if(got[i] != exp[i]) return 920000 + (long)(unsigned char)got[i];
 return 0;
}
void tmain(long id) __attribute__((noinline,noreturn,used));
void tmain(long id){
 if(id < NCLOSE){
   for(;;){
     long r = sc6(436, 8192, 0xffffffffL, 0, 0, 0, 0);
     ainc(&g_closes);
     if(r != 0){
       g_err_id[id] = 900000;
       g_err_where[id] = -r;
       membar();
       break;
     }
     if(aload(&g_stop)) break;
   }
 } else {
   for(long it=0; it<ITERS; it++){
     long idx = ainc(&g_ops) & 63;
     long e = ck(idx);
     if(e){
       g_err_id[id] = idx + 1;
       g_err_where[id] = e;
       membar();
       break;
     }
   }
   ainc(&g_res_done);
 }
 membar();
 ainc(&g_done);
 sc6(93,0,0,0,0,0,0);
 for(;;){}
}
static long clone_thread(long slot, long id){
 unsigned char *stk = stacks + slot*65536;
 *(volatile long *)(stk + 65536 - 8) = id;
 register long r8 __asm__("x8")=220;
 register long x0 __asm__("x0")=0x90f00;
 register long x1 __asm__("x1")=(long)(stk + 65536);
 register long x2 __asm__("x2")=0;
 register long x3 __asm__("x3")=(long)&tlsbuf[slot];
 register long x4 __asm__("x4")=0;
 __asm__ volatile("svc #0\n\tcbnz x0, 1f\n\tldr x0, [sp, #-8]\n\tb tmain\n\t1:\n\t"
   : "+r"(x0) : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
 return x0;
}
void _start(void){
 char b[8];
 /* Deterministic range/flag validation and CLOEXEC semantics. */
 long fd = open_at(-100, "/crfd/d0/f", 0);
 if(fd < 0) ex(2);
 if(sc6(436, 5, 3, 0, 0, 0, 0) != -22) ex(3);
 if(pread1(fd, b, 4) != 3 || b[0] != 'd' || b[1] != '0' || b[2] != '\n') ex(4);
 if(sc6(436, 0, 0xffffffffL, 8, 0, 0, 0) != -22) ex(5);
 if(pread1(fd, b, 4) != 3 || b[0] != 'd' || b[1] != '0' || b[2] != '\n') ex(6);
 /* CLOEXEC range must not close fds or drop tracking. */
 if(sc6(436, 8192, 0xffffffffL, 4, 0, 0, 0) != 0) ex(7);
 if(pread1(fd, b, 4) != 3 || b[0] != 'd' || b[1] != '0' || b[2] != '\n') ex(8);
 sc6(57,fd,0,0,0,0,0);
 /* openat2 uses the safecopy cache; both it and pinned paths must work. */
 struct { unsigned long flags, mode, resolve; } how = { 0, 0, 0 };
 long f2 = sc6(437, -100, (long)"/crfd/d1/f", (long)&how, sizeof(how), 0, 0);
 if(f2 < 0) ex(9);
 if(pread1(f2, b, 4) != 3 || b[0] != 'd' || b[1] != '1' || b[2] != '\n') ex(10);
 sc6(57,f2,0,0,0,0,0);
 long f3 = open_at(-100, "/crfd/d2/f", 0);
 if(f3 < 0) ex(11);
 if(pread1(f3, b, 4) != 3 || b[0] != 'd' || b[1] != '2' || b[2] != '\n') ex(12);
 sc6(57,f3,0,0,0,0,0);
 /* A raw non-CLOEXEC range covering the cache must not break next use. */
 if(sc6(436, 8192, 8192, 0, 0, 0, 0) != 0) ex(13);
 long f4 = open_at(-100, "/crfd/d3/f", 0);
 if(f4 < 0) ex(14);
 if(pread1(f4, b, 4) != 3 || b[0] != 'd' || b[1] != '3' || b[2] != '\n') ex(15);
 sc6(57,f4,0,0,0,0,0);
 /* Warm all 64 fdcache pins. */
 for(long i=0; i<64; i++)
   if(ck(i) != 0) ex(20);
 for(long t=0; t<NTHR; t++){
   long r = clone_thread(t, t);
   if(r < 0){
     if(t == 0 && r == -18) ex(77);
     ex(91);
   }
 }
 long spin=0;
 while(aload(&g_res_done) < NRES && spin < 20000){ sleep_us(1000); spin++; }
 astore(&g_stop, 1);
 spin=0;
 while(aload(&g_done) < NTHR && spin < 20000){ sleep_us(1000); spin++; }
 membar();
 if(aload(&g_done) < NTHR) ex(44);
 for(long t=0; t<NTHR; t++){
   long eid = aload(&g_err_id[t]);
   if(eid){
     wstr(2, "crfd: thread ");
     wnum(2, t);
     wstr(2, "dir ");
     wnum(2, eid - 1);
     wstr(2, "detail ");
     wnum(2, aload(&g_err_where[t]));
     ex(30);
   }
 }
 if(aload(&g_ops) < 1000 || aload(&g_closes) < 10) ex(31);
 ex(0);
}
EOF
build_probe neg_crfd "$TD/neg_crfd.c"
cp "$TD/neg_crfd" "$ROOT/neg_crfd"
expect_rc "close_range fdcache pin race" 0 \
    "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_crfd
