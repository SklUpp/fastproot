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

