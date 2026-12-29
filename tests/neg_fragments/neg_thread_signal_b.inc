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

