/* Static raw-syscall microbenchmark: runs natively and under fastproot.
 * Build: clang -O2 -fno-builtin -nostdlib -static -fPIE -Wl,-pie \
 *              -Wl,--no-dynamic-linker -o syscall_bench syscall_bench.c
 */
static inline long sc6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
static long ts(void) {
    struct { long s, ns; } t;
    sc6(113, 1, (long)&t, 0, 0, 0, 0);
    return t.s * 1000000000L + t.ns;
}
static void put(const char *s) { long n = 0; while (s[n]) n++; sc6(64, 1, (long)s, n, 0, 0, 0); }
static void num(long v) {
    char b[32]; int i = 31; b[i] = 0;
    if (!v) b[--i] = '0';
    while (v > 0) { b[--i] = '0' + v % 10; v /= 10; }
    put(b + i);
}
static void bench(const char *name, long n, long (*fn)(void)) {
    for (long i = 0; i < 2000; i++) fn();
    long t0 = ts();
    for (long i = 0; i < n; i++) fn();
    long t1 = ts();
    put(name); put(": "); num((t1 - t0) / n); put(" ns/call\n");
}
static char stbuf[256];
static long f_getpid(void) { return sc6(172, 0, 0, 0, 0, 0, 0); }
static long f_stat(void) { return sc6(79, -100, (long)"/etc/passwd", (long)stbuf, 0, 0, 0); }
static long f_open(void) {
    long fd = sc6(56, -100, (long)"/etc/hostname", 0, 0, 0, 0);
    if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
    return fd;
}
static long f_getcwd(void) { char b[256]; return sc6(17, (long)b, 256, 0, 0, 0, 0); }
void _start(void) {
    bench("getpid", 200000, f_getpid);
    bench("newfstatat", 100000, f_stat);
    bench("open+close", 50000, f_open);
    bench("getcwd", 200000, f_getcwd);
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
