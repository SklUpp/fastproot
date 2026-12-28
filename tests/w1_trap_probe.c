/* Wave-1 trap regression probe (freestanding, raw svc like the negative
 * runtime probes).  Build with:
 *   cc --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *      -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *      -mno-outline-atomics -Wl,-e,_start tests/w1_trap_probe.c -o probe
 * Run under fastproot with the mode name as argv[1]:
 *   cr    - close_range(2) must reach the syscall (never EINVAL from the
 *           loader's flag validation), flags bit0 must be EINVAL, and
 *           CLOSE_RANGE_UNSHARE|CLOEXEC (6) must validate too.
 *   vd    - 70 simultaneously open overlay dirs filter their whiteouted
 *           lower file (needs /vd/d00../vd/d69 with lower files a,b).
 *   thr   - 265 live CLONE_THREAD threads; the 264th invokes clone(SIGCHLD)
 *           and waits for a clean child exit 0 (its unpooled altstack must
 *           survive the fork child's thr_altstack_after_fork()).
 *   tight - 8 KiB guest altstack + guest SP only 2 KiB above a PROT_NONE
 *           page; a deep guest path open must complete on the loader's
 *           128 KiB scratch stack (needs /w1t/a/.../z/leaf in the root).
 */
typedef unsigned short u16;
typedef unsigned char u8;
typedef unsigned int u32;
static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ __volatile__("svc #0"
                         : "+r"(x0)
                         : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                         : "memory");
    return x0;
}
static void ex(long c) { sc6(94, c, 0, 0, 0, 0, 0); for (;;) {} }
static long eqs(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}
static void wr_hex(long v) {
    char b[19]; int i = 18; b[i--] = '\n';
    if (v < 0) { sc6(64, 2, (long)"-", 1, 0, 0, 0); v = -v; }
    if (v == 0) b[i--] = '0';
    while (v > 0) { long d = v & 15; b[i--] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v >>= 4; }
    sc6(64, 2, (long)(b + i + 1), 17 - i, 0, 0, 0);
}
static void nap_us(long us) {
    long ts[2]; ts[0] = 0; ts[1] = us * 1000L;
    sc6(101, (long)ts, 0, 0, 0, 0, 0);
}

/* ------------------------------------------------------------ close_range */
static void run_close_range(void) {
    /* flags=2 (CLOSE_RANGE_UNSHARE): valid; old ~5L mask rejected it EINVAL.
     * Kernel < 5.9 answers ENOSYS; either is acceptable, EINVAL is not. */
    long r = sc6(436, 100, 101, 2, 0, 0, 0);
    if (r == -22) ex(10);
    /* flags=1 is not a defined close_range flag: must be EINVAL before
     * reaching the kernel (kernel may be old and answer ENOSYS). */
    if (sc6(436, 100, 101, 1, 0, 0, 0) != -22) ex(11);
    /* flags=6 (UNSHARE|CLOEXEC): both valid bits, must not be EINVAL. */
    if (sc6(436, 100, 101, 6, 0, 0, 0) == -22) ex(12);
    /* flags=4 (CLOEXEC): valid, must not be EINVAL. */
    if (sc6(436, 100, 101, 4, 0, 0, 0) == -22) ex(13);
    /* unknown bit 3 and first > last: EINVAL. */
    if (sc6(436, 100, 101, 8, 0, 0, 0) != -22) ex(14);
    if (sc6(436, 101, 100, 0, 0, 0, 0) != -22) ex(15);
    ex(0);
}

/* ----------------------------------------------------------- 70 overlay dirs */
struct de64 { unsigned long ino; long off; unsigned short reclen; unsigned char type; char name[]; };
static char g_dbuf[4096];
static void run_vdir70(void) {
    long fds[70];
    char p[32];
    const char *pfx = "/vd/d";
    for (int i = 0; i < 70; i++) {
        int n = 0;
        for (int k = 0; k < 5; k++) p[n++] = pfx[k];
        p[n++] = (char)('0' + i / 10);
        p[n++] = (char)('0' + i % 10);
        p[n++] = '/';
        p[n++] = 'a';
        p[n] = 0;
        if (sc6(35, -100, (long)p, 0, 0, 0, 0) != 0) ex(20);
    }
    for (int i = 0; i < 70; i++) {
        int n = 0;
        for (int k = 0; k < 5; k++) p[n++] = pfx[k];
        p[n++] = (char)('0' + i / 10);
        p[n++] = (char)('0' + i % 10);
        p[n] = 0;
        long fd = sc6(56, -100, (long)p, 0x84000, 0, 0, 0);
        if (fd < 0) ex(21);
        fds[i] = fd;
    }
    for (int i = 0; i < 70; i++) {
        int saw_a = 0, saw_b = 0;
        for (;;) {
            long n = sc6(61, fds[i], (long)g_dbuf, sizeof(g_dbuf), 0, 0, 0);
            if (n < 0) ex(22);
            if (n == 0) break;
            long off = 0;
            while (off + 20 <= n) {
                struct de64 *d = (struct de64 *)(g_dbuf + off);
                if (d->reclen < 20 || off + d->reclen > n) break;
                if (d->name[0] == 'a' && d->name[1] == 0) saw_a = 1;
                if (d->name[0] == 'b' && d->name[1] == 0) saw_b = 1;
                off += d->reclen;
            }
        }
        if (saw_a) { wr_hex(0x1000 + i); ex(23); }
        if (!saw_b) { wr_hex(0x2000 + i); ex(24); }
    }
    for (int i = 0; i < 70; i++) sc6(57, fds[i], 0, 0, 0, 0, 0);
    ex(0);
}

/* ------------------------------------------- 265 live threads + SIGCHLD fork */
#define NTHR 265
static unsigned char *g_stacks;
static unsigned long g_tls[NTHR][8] __attribute__((aligned(16)));
static volatile long g_started, g_go, g_stop, g_fork_done, g_fork_status;
void w1_thread_entry(long idx) __attribute__((noinline, noreturn, used));
void w1_thread_entry(long idx) {
    __atomic_fetch_add(&g_started, 1, __ATOMIC_SEQ_CST);
    while (!__atomic_load_n(&g_go, __ATOMIC_ACQUIRE))
        __asm__ __volatile__("yield" ::: "memory");
    if (idx == 263) {
        /* 264th live thread: its altstack is in g_unpooled_alts (256 pooled
         * slots are occupied).  clone(SIGCHLD) forks a private-mm child that
         * unwinds through thr_altstack_after_fork() while still on that
         * mapping. */
        long pid = sc6(220, 17, 0, 0, 0, 0, 0);
        if (pid == 0) {
            sc6(94, 0, 0, 0, 0, 0, 0);
            for (;;) {}
        }
        if (pid < 0) {
            __atomic_store_n(&g_fork_status, 1000 - pid, __ATOMIC_RELEASE);
        } else {
            long st = 0;
            long r = sc6(260, pid, (long)&st, 0, 0, 0, 0);
            if (r != pid) __atomic_store_n(&g_fork_status, 2000, __ATOMIC_RELEASE);
            else if (st != 0) __atomic_store_n(&g_fork_status, 3000 + st, __ATOMIC_RELEASE);
            else __atomic_store_n(&g_fork_status, 1, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&g_fork_done, 1, __ATOMIC_RELEASE);
    }
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE))
        __asm__ __volatile__("yield" ::: "memory");
    sc6(93, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
static long spawn_thread(long idx) {
    unsigned char *stk = g_stacks + (long)idx * 32768L;
    *(volatile long *)(stk + 32768 - 8) = idx;
    register long r8 __asm__("x8") = 220;
    register long x0 __asm__("x0") = 0x90f00;
    register long x1 __asm__("x1") = (long)(stk + 32768);
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = (long)&g_tls[idx][0];
    register long x4 __asm__("x4") = 0;
    __asm__ __volatile__("svc #0\n\tcbnz x0, 1f\n\tldr x0,[sp,#-8]\n\tb w1_thread_entry\n\t1:\n\t"
                         : "+r"(x0)
                         : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                         : "memory");
    return x0;
}
static void run_thr(void) {
    long p = sc6(222, 0, (long)NTHR * 32768L, 3, 0x22, -1, 0);
    if (p <= 0) ex(70);
    g_stacks = (unsigned char *)p;
    for (long i = 0; i < NTHR; i++) {
        long t = spawn_thread(i);
        if (t < 0) { if (t == -18) ex(77); ex(71); }
    }
    long spin = 0;
    while (__atomic_load_n(&g_started, __ATOMIC_ACQUIRE) < NTHR) {
        nap_us(200);
        if (++spin > 100000) ex(72);
    }
    __atomic_store_n(&g_go, 1, __ATOMIC_RELEASE);
    spin = 0;
    while (!__atomic_load_n(&g_fork_done, __ATOMIC_ACQUIRE)) {
        nap_us(200);
        if (++spin > 100000) ex(73);
    }
    long fs = __atomic_load_n(&g_fork_status, __ATOMIC_ACQUIRE);
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    if (fs != 1) { wr_hex(fs); ex(74); }
    ex(0);
}

/* ------------------------------------------- 8 KiB altstack + 2 KiB tiny SP */
__asm__(
    ".text\n"
    ".globl w1_tiny_enter\n"
    ".type w1_tiny_enter,%function\n"
    "w1_tiny_enter:\n"
    "  mov x2, x0\n"
    "  mov sp, x1\n"
    "  mov x29, xzr\n"
    "  mov x30, xzr\n"
    "  mov x8, #56\n"
    "  mov x0, #-100\n"
    "  mov x1, x2\n"
    "  mov x2, #0x8000\n"   /* O_NOFOLLOW forces the slow path translation */
    "  mov x3, #0\n"
    "  svc #0\n"
    "  cmp x0, #0\n"
    "  cset w0, lt\n"
    "  mov x8, #94\n"
    "  svc #0\n"
    "  b .\n"
    ".size w1_tiny_enter, .-w1_tiny_enter\n"
);
extern void w1_tiny_enter(const char *path, unsigned long sp);
static const char g_deep_path[] =
    "/w1t/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/leaf";
static void run_tight(long *sp) {
    long ps = 0;
    {
        long *p = sp;
        long argc = p[0];
        p += 1 + argc + 1;
        while (*p) p++;
        p++;
        for (; p[0]; p += 2) if (p[0] == 6) ps = p[1]; /* AT_PAGESZ */
    }
    if (ps < 4096 || ps > 65536) ex(60);
    /* 8 KiB guest altstack (below FP_ALTSTACK_FRAME_MIN=24 KiB) */
    long ap = sc6(222, 0, 8192, 3, 0x22, -1, 0);
    if (ap <= 0) ex(61);
    struct { void *sp; int flags; int pad; unsigned long size; } ss;
    ss.sp = (void *)ap; ss.flags = 0; ss.pad = 0; ss.size = 8192;
    if (sc6(132, (long)&ss, 0, 0, 0, 0, 0) != 0) ex(62);
    /* two pages: first PROT_NONE guard, SP exactly 2 KiB above its top */
    long p = sc6(222, 0, ps * 2, 3, 0x22, -1, 0);
    if (p <= 0) ex(63);
    if (sc6(226, p, ps, 0, 0, 0, 0) != 0) ex(64);
    unsigned long tiny_sp = (unsigned long)p + (unsigned long)ps + 2048UL;
    w1_tiny_enter(g_deep_path, tiny_sp);
}

__asm__(".text\n.globl _start\n_start:\n mov x0, sp\n b probe_main\n");
void probe_main(long *sp);
void probe_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *mode = argc > 1 ? argv[1] : "";
    if (eqs(mode, "cr")) run_close_range();
    else if (eqs(mode, "vd")) run_vdir70();
    else if (eqs(mode, "thr")) run_thr();
    else if (eqs(mode, "tight")) run_tight(sp);
    else ex(2);
    ex(0);
}
