/* Standalone extraction of the neg_clr probe from tests/negative_runtime.sh.
 * Build with the linker script in scripts/ci-qemu-test.sh (shared-page
 * PT_LOADs plus a PROT_NONE hole between .data and .farro) to exercise the
 * loader's per-segment I/D-cache flush without touching the hole.
 * Freestanding: raw svc #0, no libc.
 */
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
