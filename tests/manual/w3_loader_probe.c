/* W5.2 standalone probe: verifies the preload library's file-backed SysV
 * shared-memory wrappers inside a dynamically linked musl guest.
 *
 * Build against a musl rootfs so the four symbols get real dynamic
 * relocations (LD_PRELOAD then interposes them ahead of libc):
 *   clang -O2 -fPIE -pie -nostdlib -Wl,-e,_start \
 *     -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
 *     -L<alpine-root>/lib -Wl,-l:libc.musl-aarch64.so.1 \
 *     tests/manual/w3_loader_probe.c -o probe
 *   bin/fastproot --clean-env -0 -L -k 6.6.0-fastproot \
 *     -r <alpine-root> -b <probe-dir>:/mnt /mnt/probe
 * Exit 0 prints "PASS sysv-shm-roundtrip"; any failure prints "FAIL <step>".
 */
typedef unsigned long usize;

extern int shmget(int key, usize size, int shmflg);
extern void *shmat(int shmid, const void *shmaddr, int shmflg);
extern int shmdt(const void *shmaddr);
extern int shmctl(int shmid, int cmd, void *buf);

static long sc3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}
static void out(const char *s, usize n) { sc3(64, 1, (long)s, (long)n); }
static void die(const char *s) {
    out("FAIL ", 5);
    while (*s) { out(s, 1); s++; }
    out("\n", 1);
    sc3(94, 1, 0, 0);
    for (;;) {}
}
static void ok(const char *s) {
    out("PASS ", 5);
    while (*s) { out(s, 1); s++; }
    out("\n", 1);
}

void _start(void) {
    const int IPC_CREAT = 01000, IPC_EXCL = 02000;
    const int IPC_RMID = 0, IPC_STAT = 2;
    const int SHM_RDONLY = 010000;
    int key = 0x12345;
    int id = shmget(key, 8192, IPC_CREAT | 0600);
    if (id < 0) die("shmget create");
    int id2 = shmget(key, 8192, IPC_CREAT | 0600);
    if (id2 != id) die("shmget same-key id");
    if (shmget(key, 16384, IPC_CREAT) >= 0) die("shmget bigger size must fail");
    int id_excl = shmget(0x22345, 8192, IPC_CREAT | IPC_EXCL);
    if (id_excl < 0) die("shmget IPC_CREAT|IPC_EXCL");
    int priv1 = shmget(0, 4096, IPC_CREAT | 0600);
    int priv2 = shmget(0, 4096, IPC_CREAT | 0600);
    if (priv1 < 0 || priv2 < 0 || priv1 == priv2)
        die("shmget IPC_PRIVATE unique");
    char *p = (char *)shmat(id, 0, 0);
    if (p == (char *)-1) die("shmat rw");
    p[0] = 0x41; p[4095] = 0x42; p[8191] = 0x43;
    unsigned char ds[160];
    for (int i = 0; i < 160; i++) ds[i] = 0;
    if (shmctl(id, IPC_STAT, ds) != 0) die("shmctl IPC_STAT");
    usize segsz;
    __builtin_memcpy(&segsz, ds + 48, 8);
    if (segsz != 8192) die("IPC_STAT segsz");
    {
        unsigned int mode;
        __builtin_memcpy(&mode, ds + 20, 4);
        if ((mode & 0777) != 0600) die("IPC_STAT mode");
    }
    unsigned long nattch;
    __builtin_memcpy(&nattch, ds + 88, 8);
    if (nattch != 1) die("IPC_STAT nattch");
    if (shmdt(p) != 0) die("shmdt");
    char *r = (char *)shmat(id, 0, SHM_RDONLY);
    if (r == (char *)-1) die("shmat ro");
    if (r[0] != 0x41 || r[4095] != 0x42 || r[8191] != 0x43)
        die("shared data");
    if (shmdt(r) != 0) die("shmdt ro");
    if (shmctl(id, IPC_RMID, 0) != 0) die("shmctl IPC_RMID");
    if (shmat(id, 0, 0) != (char *)-1) die("shmat after RMID");
    if (shmctl(priv1, IPC_RMID, 0) != 0 || shmctl(priv2, IPC_RMID, 0) != 0 ||
        shmctl(id_excl, IPC_RMID, 0) != 0)
        die("RMID private");
    ok("sysv-shm-roundtrip");
    sc3(94, 0, 0, 0);
    for (;;) {}
}
