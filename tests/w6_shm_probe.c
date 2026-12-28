/* W6-A4 standalone probe: SysV shared-memory thread safety, X11 RMID ordering
 * and PostgreSQL cross-process nattch semantics for libfp_preload.so.
 *
 * Dynamic musl guest (so shmget/shmat/shmdt/shmctl get real dynamic
 * relocations and LD_PRELOAD interposes ahead of libc):
 *   clang -O2 -fPIE -pie -nostdlib -Wl,-e,_start \
 *     -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
 *     -L<alpine-root>/lib -Wl,-l:libc.musl-aarch64.so.1 \
 *     tests/w6_shm_probe.c -o probe
 *   bin/fastproot --clean-env -k 6.6.0-fastproot -r <alpine-root> /w6_shm_probe
 *
 * Optional argv[1]: mt | x11 | pg (default runs all three).
 * Prints "PASS w6-shm <scenario>" per scenario; exits 0 only if all pass.
 */
typedef unsigned long usize;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

extern int shmget(int key, usize size, int shmflg);
extern void *shmat(int shmid, const void *shmaddr, int shmflg);
extern int shmdt(const void *shmaddr);
extern int shmctl(int shmid, int cmd, void *buf);

extern int fork(void);
extern int waitpid(int pid, int *status, int options);
extern int kill(int pid, int sig);
extern int pipe(int fds[2]);
extern long read(int fd, void *buf, usize len);
extern long write(int fd, const void *buf, usize len);
extern int close(int fd);
extern int pause(void);
extern unsigned long pthread_create(unsigned long *tid, const void *attr,
                                   void *(*start)(void *), void *arg);
extern int pthread_join(unsigned long tid, void **ret);
extern void _exit(int code) __attribute__((noreturn));

extern int __libc_start_main(int (*main)(int, char **, char **), int argc,
                             char **argv, void (*init)(void),
                             void (*fini)(void), void (*ldso)(void));

static long sc3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}

static usize slen(const char *s) {
    usize n = 0;
    while (s[n]) n++;
    return n;
}

static void out_str(const char *s) {
    sc3(64, 1, (long)s, (long)slen(s));
}

static void out_num(long v) {
    char b[24];
    int i = 23;
    b[i--] = '\0';
    if (v < 0) { out_str("-"); v = -v; }
    if (v == 0) b[i--] = '0';
    while (v > 0) {
        int d = (int)(v % 10);
        b[i--] = (char)('0' + d);
        v /= 10;
    }
    out_str(&b[i + 1]);
}

static void fail(const char *what) __attribute__((noreturn));
static void fail(const char *what) {
    out_str("FAIL w6-shm ");
    out_str(what);
    out_str("\n");
    _exit(1);
}

static void child_fail(const char *what) __attribute__((noreturn));
static void child_fail(const char *what) {
    out_str("FAIL w6-shm child ");
    out_str(what);
    out_str("\n");
    _exit(1);
}

static void pass(const char *scenario) {
    out_str("PASS w6-shm ");
    out_str(scenario);
    out_str("\n");
}

#define IPC_PRIVATE 0
#define IPC_CREAT   01000
#define IPC_EXCL    02000
#define IPC_RMID    0
#define IPC_STAT    2
#define W6_READ_LEN 160

static unsigned long stat_nattch(const void *buf) {
    unsigned long n;
    __builtin_memcpy(&n, (const char *)buf + 88, 8);
    return n;
}

static void read_all(int fd, void *buf, usize len) {
    char *p = (char *)buf;
    usize done = 0;
    while (done < len) {
        long r = read(fd, p + done, len - done);
        if (r <= 0) child_fail("pipe read");
        done += (usize)r;
    }
}

static void write_one(int fd, char c) {
    if (write(fd, &c, 1) != 1) child_fail("pipe write");
}

/* ---------------------------------------------------------------- mt stress */
#define MT_THREADS 8
#define MT_ITERS   120
static int g_mt_fail;
static int g_mt_shared_id;

static void *mt_worker(void *arg) {
    long tid = (long)arg;
    for (int i = 0; i < MT_ITERS; i++) {
        int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
        if (id < 0) { g_mt_fail = 1; return 0; }
        char *p = (char *)shmat(id, 0, 0);
        if (p == (char *)-1) { g_mt_fail = 2; return 0; }
        p[0] = (char)(tid + i + 1);
        p[4095] = (char)(tid ^ i);
        if (p[0] != (char)(tid + i + 1) || p[4095] != (char)(tid ^ i)) {
            g_mt_fail = 3;
            return 0;
        }
        if (shmdt(p) != 0) { g_mt_fail = 4; return 0; }
        if (shmctl(id, IPC_RMID, 0) != 0) { g_mt_fail = 5; return 0; }

        char *q = (char *)shmat(g_mt_shared_id, 0, 0);
        if (q == (char *)-1) { g_mt_fail = 6; return 0; }
        long off = 512 + tid * 16;
        q[off] = (char)(tid + 1);
        q[off + 8] = (char)(i + 3);
        if (q[off] != (char)(tid + 1) || q[off + 8] != (char)(i + 3)) {
            g_mt_fail = 7;
            return 0;
        }
        if (shmdt(q) != 0) { g_mt_fail = 8; return 0; }
    }
    return 0;
}

static void run_mt(void) {
    g_mt_shared_id = shmget(0x51a7a001, 8192, IPC_CREAT | 0600);
    if (g_mt_shared_id < 0) fail("mt shmget shared");
    unsigned long tids[MT_THREADS];
    for (long t = 0; t < MT_THREADS; t++) {
        if (pthread_create(&tids[t], 0, mt_worker, (void *)t) != 0)
            fail("mt pthread_create");
    }
    for (int t = 0; t < MT_THREADS; t++) {
        if (pthread_join(tids[t], 0) != 0) fail("mt pthread_join");
    }
    if (g_mt_fail) {
        out_str("FAIL w6-shm mt worker step ");
        out_num(g_mt_fail);
        out_str("\n");
        _exit(1);
    }
    unsigned char ds[W6_READ_LEN];
    for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
    if (shmctl(g_mt_shared_id, IPC_STAT, ds) != 0) fail("mt IPC_STAT");
    if (stat_nattch(ds) != 0) fail("mt nattch after joins");
    if (shmctl(g_mt_shared_id, IPC_RMID, 0) != 0) fail("mt shared RMID");
    pass("mt-stress");
}

/* ------------------------------------------------------------ X11 RMID order */
static void run_x11(void) {
    int key = 0x51a7b001;
    int id = shmget(key, 8192, IPC_CREAT | 0600);
    if (id < 0) fail("x11 shmget");
    char *p = (char *)shmat(id, 0, 0);
    if (p == (char *)-1) fail("x11 parent shmat");
    p[0] = 0x5a;
    p[4095] = 0x6b;
    if (shmctl(id, IPC_RMID, 0) != 0) fail("x11 RMID while attached");

    /* The backing file must still exist while the parent attachment is live:
     * a freshly forked child shmats the removed shmid (X11 MIT-SHM order). */
    int done[2];
    if (pipe(done) != 0) fail("x11 pipe");
    int pid = fork();
    if (pid < 0) fail("x11 fork");
    if (pid == 0) {
        close(done[0]);
        char *c = (char *)shmat(id, 0, 0);
        if (c == (char *)-1) child_fail("x11 shmat after RMID");
        if (c[0] != 0x5a || c[4095] != 0x6b) child_fail("x11 data");
        c[1] = 0x77;
        if (shmdt(c) != 0) child_fail("x11 shmdt");
        write_one(done[1], 'K');
        _exit(0);
    }
    close(done[1]);
    char ack = 0;
    read_all(done[0], &ack, 1);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("x11 waitpid");
    if (ack != 'K' || (st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0)
        fail("x11 child status");
    if (p[1] != 0x77) fail("x11 shared write visibility");
    if (shmdt(p) != 0) fail("x11 parent shmdt");
    close(done[0]);
    /* Last detach unlinked the removed segment; new attach must fail. */
    if (shmat(id, 0, 0) != (char *)-1) fail("x11 shmat after last detach");
    pass("x11-rmid-attach");
}

/* --------------------------------------------------- PostgreSQL nattch cross */
static void run_pg(void) {
    int key = 0x51a7c001;
    int id = shmget(key, 8192, IPC_CREAT | 0600);
    if (id < 0) fail("pg shmget");

    /* Part A: child (forked before the parent attaches) sees the parent's
     * attachment via IPC_STAT; its own local nattch is 0 so the answer must
     * come from the backing-file flock. */
    int sync1[2], sync2[2];
    if (pipe(sync1) != 0 || pipe(sync2) != 0) fail("pg pipe");
    int pid = fork();
    if (pid < 0) fail("pg fork");
    if (pid == 0) {
        close(sync1[1]);
        close(sync2[0]);
        char c = 0;
        read_all(sync1[0], &c, 1);
        int sid = shmget(key, 0, 0);
        if (sid != id) child_fail("pg child shmget key");
        unsigned char ds[W6_READ_LEN];
        for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
        if (shmctl(id, IPC_STAT, ds) != 0) child_fail("pg child IPC_STAT attached");
        if (stat_nattch(ds) < 1) child_fail("pg child nattch while parent attached");
        write_one(sync2[1], '1');
        read_all(sync1[0], &c, 1);
        for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
        if (shmctl(id, IPC_STAT, ds) != 0) child_fail("pg child IPC_STAT detached");
        if (stat_nattch(ds) != 0) child_fail("pg child nattch after parent detach");
        write_one(sync2[1], '0');
        _exit(0);
    }
    close(sync1[0]);
    close(sync2[1]);
    char *p = (char *)shmat(id, 0, 0);
    if (p == (char *)-1) fail("pg parent shmat");
    write_one(sync1[1], 'A');
    char r1 = 0;
    read_all(sync2[0], &r1, 1);
    if (r1 != '1') fail("pg child reported attached");
    if (shmdt(p) != 0) fail("pg parent shmdt");
    write_one(sync1[1], 'D');
    char r2 = 0;
    read_all(sync2[0], &r2, 1);
    if (r2 != '0') fail("pg child reported detached");
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("pg wait child");
    if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) fail("pg child status");
    close(sync1[1]);
    close(sync2[0]);

    /* Part B: a second process attaches; parent observes nattch >= 1, kills
     * the holder with SIGKILL, and the kernel releases its flock so the next
     * IPC_STAT drops back to 0 (PostgreSQL expects >0 while held). */
    int hp[2];
    if (pipe(hp) != 0) fail("pg holder pipe");
    int holder = fork();
    if (holder < 0) fail("pg holder fork");
    if (holder == 0) {
        close(hp[0]);
        char *q = (char *)shmat(id, 0, 0);
        if (q == (char *)-1) child_fail("pg holder shmat");
        write_one(hp[1], 'A');
        for (;;) pause();
    }
    close(hp[1]);
    char ha = 0;
    read_all(hp[0], &ha, 1);
    if (ha != 'A') fail("pg holder attach signal");
    close(hp[0]);
    unsigned char ds[W6_READ_LEN];
    for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
    if (shmctl(id, IPC_STAT, ds) != 0) fail("pg holder IPC_STAT attached");
    if (stat_nattch(ds) < 1) fail("pg nattch while holder attached");
    if (kill(holder, 9) != 0) fail("pg kill holder");
    int hst = 0;
    if (waitpid(holder, &hst, 0) != holder) fail("pg wait holder");
    for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
    if (shmctl(id, IPC_STAT, ds) != 0) fail("pg holder IPC_STAT after kill");
    if (stat_nattch(ds) != 0) fail("pg nattch after holder SIGKILL");
    if (shmctl(id, IPC_RMID, 0) != 0) fail("pg RMID");
    pass("pg-nattch");
}

static int probe_main(int argc, char **argv, char **envp) {
    (void)envp;
    int all = 1;
    if (argc > 1) {
        all = 0;
        if (slen(argv[1]) == 2 && argv[1][0] == 'm' && argv[1][1] == 't') {
            run_mt();
        } else if (slen(argv[1]) == 3 && argv[1][0] == 'x' && argv[1][1] == '1' &&
                   argv[1][2] == '1') {
            run_x11();
        } else if (slen(argv[1]) == 2 && argv[1][0] == 'p' && argv[1][1] == 'g') {
            run_pg();
        } else {
            fail("unknown scenario");
        }
    }
    if (all) {
        run_mt();
        run_x11();
        run_pg();
    }
    return 0;
}

static void init_stub(void) {}
static void fini_stub(void) {}

__asm__(
".global _start\n"
".type _start,%function\n"
"_start:\n"
" mov x29, #0\n"
" mov x30, #0\n"
" mov x0, sp\n"
" b start_c\n"
);

__attribute__((used)) void start_c(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    __libc_start_main(probe_main, argc, argv, init_stub, fini_stub, 0);
    _exit(127);
}
