/* BTI guest probe (freestanding, raw svc). Build with -mbranch-protection=bti:
 *   clang --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
 *       -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *       -mno-outline-atomics -mbranch-protection=bti -Wl,-e,_start \
 *       tests/bti_probe.c -o bti_probe
 * Prints AT_HWCAP2 (bit 17 = HWCAP2_BTI, <asm/hwcap.h>), does an indirect
 * function-pointer call, an openat/newfstatat/getcwd smoke, and an
 * mmap(PROT_READ|PROT_EXEC|PROT_BTI) page (PROT_BTI = 0x10, <asm/mman.h>)
 * whose landing pad is `bti c`; prints QEMU_BTI_OK and exits 0 on success. */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

static i64 sc6(i64 n, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

#define AT_FDCWD (-100)
#define SYS_getcwd 17
#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
#define SYS_newfstatat 79
#define SYS_exit 94
#define SYS_munmap 215
#define SYS_mmap 222
#define AT_HWCAP 16
#define AT_HWCAP2 26
#define HWCAP2_BTI (1UL << 17)
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4
#define PROT_BTI 0x10
#define MAP_PRIVATE 0x02
#define MAP_ANONYMOUS 0x20

static char g_out[160];
static int g_len;

static void ochar(char c) {
    if (g_len < (int)sizeof(g_out) - 1) g_out[g_len++] = c;
}
static void ostr(const char *s) {
    while (*s) ochar(*s++);
}
static void odec(long v) {
    char tmp[24];
    int n = 0;
    unsigned long u;
    if (v < 0) {
        ochar('-');
        u = (unsigned long)(-(v + 1)) + 1UL;
    } else {
        u = (unsigned long)v;
    }
    do {
        tmp[n++] = (char)('0' + (u % 10));
        u /= 10;
    } while (u);
    while (n) ochar(tmp[--n]);
}
static void ohex(u64 v) {
    static const char h[] = "0123456789abcdef";
    int started = 0;
    ostr("0x");
    for (int i = 60; i >= 0; i -= 4) {
        int d = (int)((v >> i) & 15U);
        if (d) started = 1;
        if (started || i == 0) ochar(h[d]);
    }
}
static void flush(int code) {
    (void)sc6(SYS_write, 1, (i64)g_out, (i64)g_len, 0, 0, 0);
    (void)sc6(SYS_exit, code, 0, 0, 0, 0, 0);
    for (;;) {}
}
static void fail(long stage) {
    g_len = 0;
    ostr("BTI_PROBE_FAIL stage=");
    odec(stage);
    ochar('\n');
    flush((int)stage);
}

static u8 g_auxv[512] __attribute__((aligned(8)));

static void read_auxv(u64 *hwcap, u64 *hwcap2) {
    i64 fd = sc6(SYS_openat, AT_FDCWD, (i64)"/proc/self/auxv", 0, 0, 0, 0);
    if (fd < 0) fail(1);
    i64 n = sc6(SYS_read, fd, (i64)g_auxv, (i64)sizeof(g_auxv), 0, 0, 0);
    (void)sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (n < 0) fail(2);
    *hwcap = 0;
    *hwcap2 = 0;
    for (i64 off = 0; off + 16 <= n; off += 16) {
        u64 t = *(const u64 *)(const void *)(g_auxv + off);
        u64 v = *(const u64 *)(const void *)(g_auxv + off + 8);
        if (t == 0) break;
        if (t == AT_HWCAP) *hwcap = v;
        else if (t == AT_HWCAP2) *hwcap2 = v;
    }
}

__attribute__((noinline)) static long bti_target(long v) { return v * 3 + 1; }

static void indirect_call(void) {
    long (*volatile fp)(long) = bti_target;
    if (fp(7) != 22) fail(3);
}

static void fs_smoke(void) {
    static const char p_alpine[] = "/etc/alpine-release";
    static const char p_osrel[] = "/etc/os-release";
    const char *path = p_alpine;
    i64 fd = sc6(SYS_openat, AT_FDCWD, (i64)path, 0, 0, 0, 0);
    if (fd < 0) {
        path = p_osrel;
        fd = sc6(SYS_openat, AT_FDCWD, (i64)path, 0, 0, 0, 0);
    }
    if (fd < 0) fail(4);
    char c = 0;
    i64 n = sc6(SYS_read, fd, (i64)&c, 1, 0, 0, 0);
    (void)sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (n != 1) fail(5);
    u8 st[128];
    for (int i = 0; i < (int)sizeof(st); i++) st[i] = 0;
    if (sc6(SYS_newfstatat, AT_FDCWD, (i64)path, (i64)st, 0, 0, 0) != 0)
        fail(6);
    if ((*(const u32 *)(const void *)(st + 16) & 0170000U) != 0100000U)
        fail(7);
    char cwd[256];
    i64 rc = sc6(SYS_getcwd, (i64)cwd, (i64)sizeof(cwd), 0, 0, 0, 0);
    if (rc <= 0 || cwd[0] != '/') fail(8);
}

static void prot_bti_map(void) {
    i64 p = sc6(SYS_mmap, 0, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC | PROT_BTI,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p < 0) fail(9);
    u32 *code = (u32 *)p;
    code[0] = 0xd503245fU; /* bti c */
    code[1] = 0x52800000U; /* mov w0, #0 */
    code[2] = 0xd65f03c0U; /* ret */
    u64 start = (u64)p & ~15UL;
    u64 end = ((u64)p + 0x1000UL + 15UL) & ~15UL;
    for (u64 a = start; a < end; a += 16)
        __asm__ volatile("dc cvau, %0" ::"r"(a) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (u64 a = start; a < end; a += 16)
        __asm__ volatile("ic ivau, %0" ::"r"(a) : "memory");
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
    long (*volatile jitted)(void) = (long (*)(void))p;
    if (jitted() != 0) fail(10);
    (void)sc6(SYS_munmap, p, 0x4000, 0, 0, 0, 0);
}

void _start(void) {
    u64 hwcap = 0, hwcap2 = 0;
    read_auxv(&hwcap, &hwcap2);
    indirect_call();
    fs_smoke();
    prot_bti_map();
    g_len = 0;
    ostr("AT_HWCAP=");
    ohex(hwcap);
    ostr(" AT_HWCAP2=");
    ohex(hwcap2);
    ostr(" HWCAP2_BTI=");
    odec((hwcap2 & HWCAP2_BTI) ? 1 : 0);
    ochar('\n');
    ostr("QEMU_BTI_OK\n");
    flush(0);
}
