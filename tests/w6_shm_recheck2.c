/* Wave 3 SysV SHM stress/recheck probe (musl or glibc guest, same freestanding
 * _start scaffold as w6_shm_probe.c).
 *
 * Scenarios (argv[1], default all):
 *   mt       concurrent shmdt() on the same address: exactly one must succeed
 *   rmid     shmdt() racing IPC_RMID from another process must not leak files
 *   get      concurrent shmget(key, size, IPC_CREAT) must all see the full
 *            segment (no transient st_size == 0)
 *   symlink  a dangling symlink at the backing path must fail fast with
 *            ELOOP/EEXIST instead of recursing shmget()
 *   errno    shmget failures report positive errnos in both the private
 *            (IPC_PRIVATE) and named paths (EINVAL and EFBIG)
 *   fork     child immediately after fork must not inherit a stuck SHM lock
 *            (EBUSY) while two threads hammer shmget/shmat/shmdt/IPC_RMID
 *   deleted  shmget must not hand a deleted segment to a new caller by key
 *   set      shmctl(IPC_SET) rejects a nonexistent shmid with EINVAL
 *   xdeleted cross-process RMID + child detach: stale local record must not
 *            wedge recreation of the same key
 *   setx     fresh self-exec image: IPC_SET on a foreign-created id is
 *            visible via IPC_STAT; nonexistent id returns EINVAL
 *   uid      run under -0: virtual creds create at uid 0, IPC_STAT reports
 *            uid 0, after setresuid(1000) a 0600 segment refuses shmat
 *            (EACCES) and IPC_RMID (EPERM) while a 0666 segment owned by 0
 *            attaches/reads/writes and stays visible via IPC_STAT
 *
 * Guest build (glibc rootfs, no crt needed):
 *   clang --target=aarch64-linux-gnu -O2 -fPIE -pie -nostdlib \
 *     -fno-stack-protector -Wl,-e,_start \
 *     -Wl,--dynamic-linker=/lib/ld-linux-aarch64.so.1 \
 *     tests/w6_shm_recheck2.c -o probe \
 *     <root>/usr/lib/aarch64-linux-gnu/libc.so.6
 * Guest run:
 *   bin/fastproot --clean-env -0 -L -k 6.6.0-fastproot -r <root> \
 *     -b /dev -b /proc -b <dir>:/probe -b <shm-dir>:/dev/shm \
 *     /probe/w6_shm_recheck2 [mt|rmid|get|symlink|errno|fork]
 */
typedef unsigned long usize;
typedef unsigned int u32;
typedef unsigned char u8;

extern int shmget(int key, usize size, int shmflg);
extern void *shmat(int shmid, const void *shmaddr, int shmflg);
extern int shmdt(const void *shmaddr);
extern int shmctl(int shmid, int cmd, void *buf);

extern int fork(void);
extern int waitpid(int pid, int *status, int options);
extern int pipe(int fds[2]);
extern long read(int fd, void *buf, usize len);
extern long write(int fd, const void *buf, usize len);
extern int close(int fd);
extern int symlink(const char *target, const char *linkpath);
extern int unlink(const char *path);
extern int execve(const char *path, char *const argv[], char *const envp[]);
extern int alarm(unsigned int seconds);
extern unsigned int umask(unsigned int mask);
extern unsigned long pthread_create(unsigned long *tid, const void *attr,
                                    void *(*start)(void *), void *arg);
extern int pthread_join(unsigned long tid, void **ret);
extern void _exit(int code) __attribute__((noreturn));
extern int __libc_start_main(int (*main)(int, char **, char **), int argc, char **argv,
                             void (*init)(void), void (*fini)(void), void (*ldso)(void));
extern int *__errno_location(void);
extern int setresuid(unsigned int ruid, unsigned int euid, unsigned int suid);
extern unsigned int geteuid(void);

#define ERRNO (*__errno_location())

static long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static void do_yield(void) {
    (void)sc6(124, 0, 0, 0, 0, 0, 0);
}

#define AT_FDCWD (-100)
#define AT_SYMLINK_NOFOLLOW 0x100
#define NR_newfstatat 79
#define NR_unlinkat 35
#define NR_symlinkat 36

static int path_exists(const char *path) {
    unsigned char st[256] __attribute__((aligned(16)));
    long r =
        sc6(NR_newfstatat, AT_FDCWD, (long)path, (long)st, AT_SYMLINK_NOFOLLOW, 0, 0);
    return r == 0;
}

static void raw_unlink(const char *path) {
    (void)sc6(NR_unlinkat, AT_FDCWD, (long)path, 0, 0, 0, 0);
}

static int raw_symlink(const char *target, const char *path) {
    long r = sc6(NR_symlinkat, (long)target, AT_FDCWD, (long)path, 0, 0, 0);
    return r == 0 ? 0 : (int)r;
}

static usize slen(const char *s) {
    usize n = 0;
    while (s[n]) n++;
    return n;
}

static void out_str(const char *s) {
    (void)sc6(64, 1, (long)s, (long)slen(s), 0, 0, 0);
}

static void out_num(long v) {
    char b[24];
    int i = 23;
    b[i--] = '\0';
    if (v < 0) {
        out_str("-");
        v = -v;
    }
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
    out_str("FAIL w6-shm2 ");
    out_str(what);
    out_str("\n");
    _exit(1);
}

static void fail_num(const char *what, long v) {
    out_str("FAIL w6-shm2 ");
    out_str(what);
    out_str(" ");
    out_num(v);
    out_str("\n");
    _exit(1);
}

static void pass(const char *scenario) {
    out_str("PASS w6-shm2 ");
    out_str(scenario);
    out_str("\n");
}

static void read_all(int fd, void *buf, usize len) {
    char *p = (char *)buf;
    usize done = 0;
    while (done < len) {
        long r = read(fd, p + done, len - done);
        if (r <= 0) fail("pipe read");
        done += (usize)r;
    }
}

static void write_one(int fd, char c) {
    if (write(fd, &c, 1) != 1) fail("pipe write");
}

#define IPC_PRIVATE 0
#define IPC_CREAT 01000
#define IPC_EXCL 02000
#define IPC_RMID 0
#define IPC_SET     1
#define IPC_STAT    2
#define SHM_RDONLY  010000
#define EIDRM_ERR   43
#define W6_READ_LEN 160

/* backing paths are /dev/shm/.fp-sysv-<shmid>; the shmid is now a unique
 * per-generation positive int returned by shmget (not derived from key). */
static void seg_path(int shmid, char *out, usize cap, int del) {
    const char *pfx = "/dev/shm/.fp-sysv-";
    usize o = 0;
    for (const char *p = pfx; *p && o + 1 < cap; p++) out[o++] = *p;
    char d[16];
    int n = 0;
    unsigned int v = (unsigned int)shmid;
    if (v == 0) d[n++] = '0';
    while (v > 0) {
        d[n++] = (char)('0' + (v % 10U));
        v /= 10U;
    }
    while (n > 0 && o + 1 < cap) out[o++] = d[--n];
    if (del)
        for (const char *p = ".del"; *p && o + 1 < cap; p++) out[o++] = *p;
    out[o] = '\0';
}

static void seg_meta_path(int shmid, char *out, usize cap) {
    char p[96];
    seg_path(shmid, p, sizeof(p), 0);
    usize o = 0;
    for (; p[o] && o + 1 < cap; o++) out[o] = p[o];
    for (const char *s = ".meta"; *s && o + 1 < cap; s++) out[o++] = *s;
    out[o] = '\0';
}

static void index_path(int key, char *out, usize cap) {
    const char *pfx = "/dev/shm/.fp-sysv-k-";
    usize o = 0;
    for (const char *p = pfx; *p && o + 1 < cap; p++) out[o++] = *p;
    unsigned int v = (unsigned int)key;
    char d[16];
    int n = 0;
    if (v == 0) d[n++] = '0';
    while (v > 0) {
        d[n++] = (char)('0' + (v % 10U));
        v /= 10U;
    }
    while (n > 0 && o + 1 < cap) out[o++] = d[--n];
    out[o] = '\0';
}

static unsigned long stat_nattch_val(const void *buf) {
    unsigned long n = 0;
    __builtin_memcpy(&n, (const char *)buf + 88, 8);
    return n;
}

static unsigned int path_mode0777(const char *path) {
    unsigned char st[256];
    for (int i = 0; i < 256; i++) st[i] = 0;
    if (sc6(NR_newfstatat, AT_FDCWD, (long)path, (long)st, AT_SYMLINK_NOFOLLOW, 0, 0) != 0)
        return 0;
    unsigned int m = 0;
    __builtin_memcpy(&m, st + 16, 4);
    return m & 0777U;
}

struct ldir64 {
    unsigned long ino;
    long off;
    unsigned short reclen;
    unsigned char type;
    char name[];
};

static int name_has_sysv_prefix(const char *name) {
    const char *pfx = ".fp-sysv-";
    for (int i = 0; pfx[i]; i++)
        if (name[i] != pfx[i]) return 0;
    return 1;
}

static void check_shm_dir_clean(void) {
    long fd = sc6(56 /* openat */, AT_FDCWD, (long)"/dev/shm", 0x4000 /* O_DIRECTORY */,
                  0, 0, 0);
    if (fd < 0) fail_num("shm dir open", fd);
    char buf[2048];
    for (;;) {
        long n = sc6(61 /* getdents64 */, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n < 0) {
            sc6(57, fd, 0, 0, 0, 0, 0);
            fail_num("shm dir getdents", n);
        }
        if (n == 0) break;
        long off = 0;
        while (off < n) {
            struct ldir64 *d = (struct ldir64 *)(buf + off);
            if (d->reclen < 19 || off + d->reclen > n) break;
            if (name_has_sysv_prefix(d->name)) {
                out_str("  leftover shm file: ");
                out_str(d->name);
                out_str("\n");
                sc6(57, fd, 0, 0, 0, 0, 0);
                fail("shm dir not clean");
            }
            off += d->reclen;
        }
    }
    sc6(57, fd, 0, 0, 0, 0, 0);
}

static void cleanup_key(int key) {
    for (int i = 0; i < 4; i++) {
        ERRNO = 0;
        int id = shmget(key, 0, 0);
        if (id <= 0) break;
        (void)shmctl(id, IPC_RMID, 0);
        char p[96], pd[96], pm[96];
        seg_path(id, p, sizeof(p), 0);
        seg_path(id, pd, sizeof(pd), 1);
        seg_meta_path(id, pm, sizeof(pm));
        raw_unlink(p);
        raw_unlink(pd);
        raw_unlink(pm);
    }
    char ip[96];
    index_path(key, ip, sizeof(ip));
    raw_unlink(ip);
}

/* --------------------------------------------------- mt: same-address shmdt */
#define MT_THREADS 16
#define MT_ROUNDS 64

static volatile int mt_epoch;
static volatile int mt_done;
static volatile int mt_ok;
static volatile int mt_bad;
static volatile long mt_target;

static void *mt_worker(void *arg) {
    (void)arg;
    int seen = 0;
    for (;;) {
        int ep = __atomic_load_n(&mt_epoch, __ATOMIC_ACQUIRE);
        if (ep < 0) return 0;
        if (ep == seen) {
            do_yield();
            continue;
        }
        seen = ep;
        const void *p =
            (const void *)(usize)__atomic_load_n(&mt_target, __ATOMIC_RELAXED);
        int r = shmdt(p);
        if (r == 0) {
            __atomic_fetch_add(&mt_ok, 1, __ATOMIC_RELAXED);
        } else if (ERRNO != 22 /* EINVAL */) {
            __atomic_store_n(&mt_bad, 100 + (ERRNO & 63), __ATOMIC_RELAXED);
        }
        __atomic_fetch_add(&mt_done, 1, __ATOMIC_RELEASE);
    }
}

static void run_mt(void) {
    int key = 0x51a83001;
    cleanup_key(key);
    int id = shmget(key, 8192, IPC_CREAT | 0600);
    if (id <= 0) fail_num("mt shmget", ERRNO);
    unsigned long tids[MT_THREADS];
    for (long t = 0; t < MT_THREADS; t++) {
        if (pthread_create(&tids[t], 0, mt_worker, (void *)t) != 0)
            fail("mt pthread_create");
    }
    __atomic_store_n(&mt_epoch, 0, __ATOMIC_RELEASE);
    for (int round = 1; round <= MT_ROUNDS; round++) {
        char *p = (char *)shmat(id, 0, 0);
        if (p == (char *)-1) fail_num("mt shmat", ERRNO);
        p[0] = 0x11;
        p[8191] = 0x22;
        __atomic_store_n(&mt_target, (long)(usize)p, __ATOMIC_RELAXED);
        __atomic_store_n(&mt_ok, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&mt_bad, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&mt_done, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&mt_epoch, round, __ATOMIC_RELEASE);
        while (__atomic_load_n(&mt_done, __ATOMIC_ACQUIRE) < MT_THREADS) do_yield();
        int bad = __atomic_load_n(&mt_bad, __ATOMIC_RELAXED);
        if (bad) fail_num("mt shmdt error", bad);
        int ok = __atomic_load_n(&mt_ok, __ATOMIC_RELAXED);
        if (ok != 1) {
            out_str("  mt round ");
            out_num(round);
            out_str(" successes ");
            out_num(ok);
            out_str(" (expected 1)\n");
            fail("mt multiple shmdt succeeded");
        }
        /* The mapping is gone; reattach is the next round. */
    }
    __atomic_store_n(&mt_epoch, -1, __ATOMIC_RELEASE);
    for (int t = 0; t < MT_THREADS; t++)
        if (pthread_join(tids[t], 0) != 0) fail("mt pthread_join");
    if (shmctl(id, IPC_RMID, 0) != 0) fail_num("mt RMID", ERRNO);
    cleanup_key(key);
    pass("mt-same-addr");
}

/* --------------------------------------------------- rmid: detach vs IPC_RMID */
#define RMID_ROUNDS 8
#define RMID_SIZE (16UL * 1024UL * 1024UL)

static void run_rmid(void) {
    for (int round = 0; round < RMID_ROUNDS; round++) {
        int key = 0x51a83101 + round;
        cleanup_key(key);
        int id = shmget(key, RMID_SIZE, IPC_CREAT | 0600);
        if (id <= 0) fail_num("rmid shmget", ERRNO);

        int to_child[2];
        if (pipe(to_child) != 0) fail("rmid pipe");
        int pid = fork();
        if (pid < 0) fail("rmid fork");
        if (pid == 0) {
            close(to_child[1]);
            char c = 0;
            if (read(to_child[0], &c, 1) != 1) _exit(2);
            int r = shmctl(id, IPC_RMID, 0);
            _exit(r == 0 ? 0 : 3);
        }
        close(to_child[0]);
        char *p = (char *)shmat(id, 0, 0);
        if (p == (char *)-1) fail_num("rmid shmat", ERRNO);
        for (usize off = 0; off < RMID_SIZE; off += 4096) p[off] = (char)(off >> 12);
        if (write(to_child[1], "x", 1) != 1) fail("rmid sync write");
        close(to_child[1]);
        if (shmdt(p) != 0) fail_num("rmid shmdt", ERRNO);
        int st = 0;
        if (waitpid(pid, &st, 0) != pid) fail("rmid wait");
        if (st != 0) {
            out_str("  rmid child status ");
            out_num(st);
            out_str("\n");
            fail("rmid child failed");
        }
        char path[96], marker[96];
        seg_path(id, path, sizeof(path), 0);
        seg_path(id, marker, sizeof(marker), 1);
        int leak_path = path_exists(path);
        int leak_marker = path_exists(marker);
        if (leak_path || leak_marker) {
            out_str("  rmid round ");
            out_num(round);
            out_str(" leftover path=");
            out_num(leak_path);
            out_str(" marker=");
            out_num(leak_marker);
            out_str("\n");
            cleanup_key(key);
            fail("rmid race leaked backing file");
        }
        /* A removed segment must not attach again. */
        if (shmat(id, 0, 0) != (char *)-1) fail("rmid segment attachable after delete");
    }
    pass("rmid-race");
}

/* --------------------------------------------------- get: concurrent shmget */
#define GET_THREADS 12
#define GET_ROUNDS 600
#define GET_SIZE 4096UL

static volatile int get_epoch;
static volatile int get_done;
static volatile int get_fail;
static volatile int get_key;
static volatile int get_sid;

static void run_stress(void);

static void *get_worker(void *arg) {
    (void)arg;
    int seen = 0;
    for (;;) {
        int ep = __atomic_load_n(&get_epoch, __ATOMIC_ACQUIRE);
        if (ep < 0) return 0;
        if (ep == seen) {
            do_yield();
            continue;
        }
        seen = ep;
        int key = __atomic_load_n(&get_key, __ATOMIC_RELAXED);
        int id = shmget(key, GET_SIZE, IPC_CREAT | 0600);
        if (id <= 0) {
            __atomic_store_n(&get_fail, 1000 + (ERRNO & 255), __ATOMIC_RELAXED);
        } else {
            int seen_id = __atomic_load_n(&get_sid, __ATOMIC_RELAXED);
            if (seen_id == 0) {
                int zero = 0;
                if (__atomic_compare_exchange_n(&get_sid, &zero, id, 0,
                                                __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                    seen_id = id;
                else
                    seen_id = zero;
            }
            if (seen_id != id)
                __atomic_store_n(&get_fail, 2000 + ((unsigned)id & 255),
                                 __ATOMIC_RELAXED);
        }
        __atomic_fetch_add(&get_done, 1, __ATOMIC_RELEASE);
    }
}

static void run_get(void) {
    unsigned long tids[GET_THREADS];
    for (long t = 0; t < GET_THREADS; t++) {
        if (pthread_create(&tids[t], 0, get_worker, (void *)t) != 0)
            fail("get pthread_create");
    }
    __atomic_store_n(&get_epoch, 0, __ATOMIC_RELEASE);
    for (int round = 1; round <= GET_ROUNDS; round++) {
        int key = 0x51a84001 + round;
        __atomic_store_n(&get_fail, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&get_done, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&get_sid, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&get_key, key, __ATOMIC_RELAXED);
        __atomic_store_n(&get_epoch, round, __ATOMIC_RELEASE);
        while (__atomic_load_n(&get_done, __ATOMIC_ACQUIRE) < GET_THREADS) do_yield();
        int bad = __atomic_load_n(&get_fail, __ATOMIC_RELAXED);
        if (bad) {
            out_str("  get round ");
            out_num(round);
            out_str(" failure ");
            out_num(bad);
            out_str("\n");
            cleanup_key(key);
            fail("concurrent shmget saw incomplete segment");
        }
        int id = __atomic_load_n(&get_sid, __ATOMIC_RELAXED);
        if (id <= 0) fail("concurrent shmget saw no id");
        if (shmget(key, GET_SIZE, IPC_CREAT | 0600) != id)
            fail("concurrent shmget id changed");
        char *p = (char *)shmat(id, 0, 0);
        if (p == (char *)-1) {
            out_str("  get round ");
            out_num(round);
            fail_num("get shmat", ERRNO);
        }
        p[0] = 0x33;
        p[GET_SIZE - 1] = 0x44;
        if (p[0] != 0x33 || p[GET_SIZE - 1] != 0x44) fail("get segment data");
        if (shmdt(p) != 0) fail_num("get shmdt", ERRNO);
        if (shmctl(id, IPC_RMID, 0) != 0) fail_num("get RMID", ERRNO);
    }
    __atomic_store_n(&get_epoch, -1, __ATOMIC_RELEASE);
    for (int t = 0; t < GET_THREADS; t++)
        if (pthread_join(tids[t], 0) != 0) fail("get pthread_join");
    run_stress();
    pass("get-concurrent");
}

/* ---------------------------------------- T5: multi-process key stress loop */
#define ST_NPROC 6
#define ST_ITERS 40
#define ST_SIZE 65536UL
#define ST_KEY 0x51a8a001

static int stress_child(int idx) {
    long base = (long)idx * 64;
    for (int it = 0; it < ST_ITERS; it++) {
        ERRNO = 0;
        int id = shmget(ST_KEY, ST_SIZE, IPC_CREAT | 0600);
        if (id <= 0) {
            int e = ERRNO;
            if (e == 16 /* EBUSY */) return 100;
            return 101 + (e & 63);
        }
        char *p = (char *)shmat(id, 0, 0);
        if (p == (char *)-1) {
            int e = ERRNO;
            /* A peer may have IPC_RMIDed the segment between shmget and
             * shmat; native SysV also answers EIDRM/EINVAL/ENOENT. */
            if (e != 43 && e != 22 && e != 2) return 200 + (e & 63);
        } else {
            p[base] = (char)(0x40 + idx);
            p[base + 7] = (char)(it & 0x7f);
            if (p[base] != (char)(0x40 + idx) ||
                p[base + 7] != (char)(it & 0x7f))
                return 210;
            if (shmdt(p) != 0) {
                int e = ERRNO;
                if (e == 16) return 220;
                return 221 + (e & 31);
            }
        }
        ERRNO = 0;
        int r = shmctl(id, IPC_RMID, 0);
        if (r != 0) {
            int e = ERRNO;
            if (e == 16 /* EBUSY */) return 300;
            if (e != 22 && e != 2 && e != 43) return 301 + (e & 63);
        }
    }
    return 0;
}

static void run_stress(void) {
    cleanup_key(ST_KEY);
    int go[2];
    if (pipe(go) != 0) fail("stress pipe");
    int pids[ST_NPROC];
    for (int i = 0; i < ST_NPROC; i++) {
        int pid = fork();
        if (pid < 0) fail("stress fork");
        if (pid == 0) {
            close(go[1]);
            char c = 0;
            if (read(go[0], &c, 1) != 1) _exit(5);
            close(go[0]);
            alarm(30);
            _exit(stress_child(i));
        }
        pids[i] = pid;
    }
    close(go[0]);
    for (int i = 0; i < ST_NPROC; i++)
        if (write(go[1], "x", 1) != 1) fail("stress release write");
    close(go[1]);
    int bad = 0;
    for (int i = 0; i < ST_NPROC; i++) {
        int st = 0;
        if (waitpid(pids[i], &st, 0) != pids[i]) fail("stress waitpid");
        if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) {
            out_str("  stress child ");
            out_num(i);
            out_str(" status ");
            out_num(st);
            out_str("\n");
            bad = 1;
        }
    }
    if (bad) fail("stress child failed");
    check_shm_dir_clean();
    cleanup_key(ST_KEY);
    pass("stress-procs");
}

/* --------------------------------------------------- symlink: dangling link */
static void run_symlink(void) {
    int key = 0x51a85001;
    char path[96], marker[96];
    cleanup_key(key);
    index_path(key, path, sizeof(path));
    seg_path(0, marker, sizeof(marker), 1);
    raw_unlink(path);
    if (raw_symlink("/nonexistent-fp-shm-target", path) != 0) fail("symlink setup");
    int pid = fork();
    if (pid < 0) fail("symlink fork");
    if (pid == 0) {
        alarm(3);
        int r = shmget(key, 4096, IPC_CREAT | 0600);
        int e = ERRNO;
        if (r < 0 && (e == 40 /* ELOOP */ || e == 17 /* EEXIST */)) _exit(0);
        out_str("  symlink shmget r=");
        out_num(r);
        out_str(" errno=");
        out_num(e);
        out_str("\n");
        _exit(4);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("symlink wait");
    raw_unlink(path);
    cleanup_key(key);
    (void)marker;
    if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) {
        out_str("  symlink child status ");
        out_num(st);
        out_str("\n");
        fail("dangling symlink shmget did not fail fast");
    }
    pass("symlink-loop");
}

/* --------------------------------------------------- errno: positive errno */
struct k_rlimit {
    unsigned long cur;
    unsigned long max;
};
struct k_sigaction {
    unsigned long handler;
    unsigned long flags;
    unsigned long restorer;
    unsigned long mask;
};

static void ignore_sigxfsz(void) {
    struct k_sigaction sa;
    sa.handler = 1; /* SIG_IGN */
    sa.flags = 0;
    sa.restorer = 0;
    sa.mask = 0;
    (void)sc6(134 /* rt_sigaction */, 25 /* SIGXFSZ */, (long)&sa, 0, 8, 0, 0);
}

static int limit_fsize(unsigned long lim) {
    struct k_rlimit rl;
    rl.cur = lim;
    rl.max = lim;
    return (int)sc6(164 /* setrlimit */, 1 /* RLIMIT_FSIZE */, (long)&rl, 0, 0, 0, 0);
}

static void run_errno(void) {
    /* key==0 private branch: size 0 must fail with EINVAL, positive. */
    ERRNO = 0;
    int r = shmget(IPC_PRIVATE, 0, IPC_CREAT | 0600);
    if (r != -1) fail("errno private size0 accepted");
    if (ERRNO != 22 /* EINVAL */) fail_num("errno private size0", ERRNO);

    /* Backing-file creation failure in both shmget branches: RLIMIT_FSIZE
     * makes ftruncate fail with EFBIG, which must reach the caller as
     * positive EFBIG. */
    int key = 0x51a87001;
    cleanup_key(key);
    int pid = fork();
    if (pid < 0) fail("errno fork");
    if (pid == 0) {
        alarm(5);
        ignore_sigxfsz();
        if (limit_fsize(1024) != 0) _exit(10);

        ERRNO = 0;
        int nr = shmget(key, 4096, IPC_CREAT | 0600);
        int ne = ERRNO;
        if (nr != -1) _exit(11);
        if (ne != 27 /* EFBIG */) {
            out_str("  named create errno ");
            out_num(ne);
            out_str("\n");
            _exit(12);
        }

        ERRNO = 0;
        nr = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
        ne = ERRNO;
        if (nr != -1) _exit(13);
        if (ne != 27 /* EFBIG */) {
            out_str("  private create errno ");
            out_num(ne);
            out_str("\n");
            _exit(14);
        }
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("errno wait");
    cleanup_key(key);
    if (st != 0) {
        out_str("  errno child status ");
        out_num(st);
        out_str("\n");
        fail("shmget reported non-positive errno");
    }
    pass("errno-positive");
}

/* --------------------------------------------------- fork: lock inheritance */
#define FK_THREADS 2
#define FK_ROUNDS 300
#define FK_SIZE 4096UL

static volatile int fk_live;
static volatile int fk_stop_ack;

static void *fk_worker(void *arg) {
    int idx = (int)(long)arg;
    int key = 0x51a88100 + idx;
    while (__atomic_load_n(&fk_live, __ATOMIC_ACQUIRE)) {
        int id = shmget(key, FK_SIZE, IPC_CREAT | 0600);
        if (id < 0) continue;
        char *p = (char *)shmat(id, 0, 0);
        if (p != (char *)-1) {
            p[0] = (char)(0x10 + idx);
            p[FK_SIZE - 1] = (char)(0x20 + idx);
            (void)shmdt(p);
        }
        (void)shmctl(id, IPC_RMID, 0);
        /* Cheap shmdt misses take the SHM table lock without doing file
         * I/O; repeating them widens the critical-section window so a
         * fork is likely to land while the lock word is owned. */
        for (int j = 0; j < 1024; j++) (void)shmdt((const void *)1);
    }
    __atomic_fetch_add(&fk_stop_ack, 1, __ATOMIC_RELEASE);
    return 0;
}

static void fk_child_check(int key) {
    alarm(5);
    ERRNO = 0;
    int id = shmget(key, FK_SIZE, IPC_CREAT | 0600);
    if (id < 0) {
        out_str("  fork child shmget errno ");
        out_num(ERRNO);
        out_str("\n");
        _exit(1);
    }
    char *p = (char *)shmat(id, 0, 0);
    if (p == (char *)-1) {
        out_str("  fork child shmat errno ");
        out_num(ERRNO);
        out_str("\n");
        _exit(2);
    }
    p[0] = 0x5a;
    p[FK_SIZE - 1] = 0x5b;
    if (p[0] != 0x5a || p[FK_SIZE - 1] != 0x5b) _exit(3);
    if (shmdt(p) != 0) {
        out_str("  fork child shmdt errno ");
        out_num(ERRNO);
        out_str("\n");
        _exit(4);
    }
    if (shmctl(id, IPC_RMID, 0) != 0) {
        out_str("  fork child RMID errno ");
        out_num(ERRNO);
        out_str("\n");
        _exit(5);
    }
    _exit(0);
}

static void run_fork(void) {
    int key = 0x51a88201;
    cleanup_key(key);
    __atomic_store_n(&fk_live, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&fk_stop_ack, 0, __ATOMIC_RELEASE);
    unsigned long tids[FK_THREADS];
    for (long t = 0; t < FK_THREADS; t++) {
        if (pthread_create(&tids[t], 0, fk_worker, (void *)t) != 0)
            fail("fork pthread_create");
    }
    for (int round = 1; round <= FK_ROUNDS; round++) {
        int pid = fork();
        if (pid < 0) fail("fork stress fork");
        if (pid == 0) fk_child_check(key);
        int st = 0;
        if (waitpid(pid, &st, 0) != pid) fail("fork stress wait");
        if (st != 0) {
            out_str("  fork round ");
            out_num(round);
            out_str(" child status ");
            out_num(st);
            out_str("\n");
            __atomic_store_n(&fk_live, 0, __ATOMIC_RELEASE);
            fail("fork child saw SHM lock state from parent");
        }
    }
    __atomic_store_n(&fk_live, 0, __ATOMIC_RELEASE);
    for (int t = 0; t < FK_THREADS; t++)
        if (pthread_join(tids[t], 0) != 0) fail("fork pthread_join");
    cleanup_key(key);
    pass("fork-lock");
}

/* ------------------------------------------------- deleted segment reuse */
static void run_rmid3(void) {
    int key = 0x51a86002;
    cleanup_key(key);
    int sid = shmget(key, 4096, IPC_CREAT | 0600);
    if (sid <= 0) fail_num("rmid3 shmget", ERRNO);
    int pid = fork();
    if (pid < 0) fail("rmid3 fork");
    if (pid == 0) {
        /* Third process that never attached to the segment. */
        int r = shmctl(sid, IPC_RMID, 0);
        _exit(r == 0 ? 0 : 1);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("rmid3 waitpid");
    if ((st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) fail("rmid3 child failed");
    char path[96], marker[96], meta[96], ipath[96];
    seg_path(sid, path, sizeof(path), 0);
    seg_path(sid, marker, sizeof(marker), 1);
    seg_meta_path(sid, meta, sizeof(meta));
    index_path(key, ipath, sizeof(ipath));
    if (path_exists(path) || path_exists(marker) || path_exists(meta))
        fail("rmid3 left segment files");
    if (path_exists(ipath)) fail("rmid3 left key index");
    if (shmat(sid, 0, 0) != (char *)-1) fail("rmid3 old id attachable");
    int sid2 = shmget(key, 4096, IPC_CREAT | 0600);
    if (sid2 <= 0) fail_num("rmid3 recreate", ERRNO);
    if (sid2 == sid) fail("rmid3 recreate reused shmid");
    char *q = (char *)shmat(sid2, 0, 0);
    if (q == (char *)-1) fail_num("rmid3 recreate shmat", ERRNO);
    if (q[0] != 0 || q[4095] != 0) fail("rmid3 recreate data not fresh");
    if (shmdt(q) != 0) fail_num("rmid3 recreate shmdt", ERRNO);
    if (shmctl(sid2, IPC_RMID, 0) != 0) fail_num("rmid3 recreate RMID", ERRNO);
    cleanup_key(key);
}

static void run_deleted(void) {
    int key = 0x51a86001;
    char path[96], marker[96], meta[96];
    cleanup_key(key);
    int sid = shmget(key, 8192, IPC_CREAT | 0600);
    if (sid <= 0) fail_num("deleted shmget", ERRNO);
    char *p = (char *)shmat(sid, 0, 0);
    if (p == (char *)-1) fail_num("deleted shmat", ERRNO);
    p[0] = 0x5a;
    p[8191] = 0x6b;
    if (shmctl(sid, IPC_RMID, 0) != 0) fail_num("deleted RMID", ERRNO);

    /* A repeated RMID on a segment already marked deferred-delete is EINVAL. */
    ERRNO = 0;
    int rr = shmctl(sid, IPC_RMID, 0);
    if (rr != -1 || ERRNO != 22 /* EINVAL */) {
        out_str("  deleted second RMID r=");
        out_num(rr);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("deleted second RMID errno");
    }

    /* The key was removed while still attached: a non-creating lookup must
     * report ENOENT, not the removed segment. */
    ERRNO = 0;
    int r = shmget(key, 8192, 0);
    if (r == sid) fail("deleted segment returned by shmget");
    if (r != -1 || ERRNO != 2 /* ENOENT */) {
        out_str("  deleted no-create r=");
        out_num(r);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("deleted shmget no-create");
    }

    /* T1: immediate IPC_CREAT|IPC_EXCL while the old generation is still
     * attached succeeds with a new unique shmid; the generations are
     * isolated.  EBUSY is no longer returned. */
    ERRNO = 0;
    int sid2 = shmget(key, 8192, IPC_CREAT | IPC_EXCL | 0600);
    if (sid2 <= 0) {
        out_str("  deleted create r=");
        out_num(sid2);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("deleted shmget create");
    }
    if (sid2 == sid) fail("deleted recreate reused live shmid");
    char *q = (char *)shmat(sid2, 0, 0);
    if (q == (char *)-1) fail_num("deleted new shmat", ERRNO);
    if (q[0] != 0 || q[8191] != 0) fail("deleted segment data reused");
    q[0] = 0x11;
    q[8191] = 0x22;
    if (p[0] != 0x5a || p[8191] != 0x6b) fail("deleted old segment mutated");

    if (shmdt(p) != 0) fail_num("deleted shmdt", ERRNO);
    seg_path(sid, path, sizeof(path), 0);
    seg_path(sid, marker, sizeof(marker), 1);
    seg_meta_path(sid, meta, sizeof(meta));
    if (path_exists(path) || path_exists(marker) || path_exists(meta))
        fail("deleted detach left backing files");
    /* RMID on a fully removed generation is EINVAL as well. */
    ERRNO = 0;
    rr = shmctl(sid, IPC_RMID, 0);
    if (rr != -1 || ERRNO != 22 /* EINVAL */) {
        out_str("  deleted removed RMID r=");
        out_num(rr);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("deleted RMID after removal errno");
    }
    if (q[0] != 0x11 || q[8191] != 0x22) fail("deleted new data lost after old detach");
    if (shmdt(q) != 0) fail_num("deleted new shmdt", ERRNO);
    if (shmctl(sid2, IPC_RMID, 0) != 0) fail_num("deleted new RMID", ERRNO);

    /* A later generation gets its own id as well. */
    int sid3 = shmget(key, 8192, IPC_CREAT | 0600);
    if (sid3 <= 0) fail_num("deleted recreate", ERRNO);
    if (sid3 == sid2 || sid3 == sid) fail("deleted recreate shmid reused");
    char *q3 = (char *)shmat(sid3, 0, 0);
    if (q3 == (char *)-1) fail_num("deleted recreate shmat", ERRNO);
    if (q3[0] != 0 || q3[8191] != 0) fail("deleted recreate data not fresh");
    if (shmdt(q3) != 0) fail_num("deleted recreate shmdt", ERRNO);
    if (shmctl(sid3, IPC_RMID, 0) != 0) fail_num("deleted recreate RMID", ERRNO);

    run_rmid3();
    cleanup_key(key);
    pass("deleted-reuse");
}

/* --------------------------------------------------------- IPC_SET bad id */
static void run_set(void) {
    int badid = 0x51a89f01;
    unsigned char ds[W6_READ_LEN];
    for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
    unsigned int mode = 0640;
    __builtin_memcpy(ds + 20, &mode, 4);

    ERRNO = 0;
    int r = shmctl(badid, IPC_SET, ds);
    if (r == 0) fail("IPC_SET accepted nonexistent shmid");
    if (r != -1 || ERRNO != 22 /* EINVAL */) {
        out_str("  IPC_SET bad r=");
        out_num(r);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("IPC_SET bad shmid errno");
    }

    /* shmat on a never-existent id must be EINVAL, not EIDRM. */
    ERRNO = 0;
    void *badp = shmat(badid, 0, 0);
    if (badp != (void *)-1 || ERRNO != 22 /* EINVAL */) {
        out_str("  shmat bad errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("shmat bad shmid errno");
    }

    /* P1: shmget mode requests come from meta, not a 3-bit mask of the
     * entire 9-bit mode. */
    int pkey = 0x51a89e02;
    cleanup_key(pkey);
    int pid0 = shmget(pkey, 4096, IPC_CREAT | 0000);
    if (pid0 <= 0) fail_num("perm mode0 shmget", ERRNO);
    ERRNO = 0;
    int pr = shmget(pkey, 0, IPC_CREAT | 0600);
    if (pr != -1 || ERRNO != 13 /* EACCES */) {
        out_str("  perm mode0 0600 r=");
        out_num(pr);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("shmget mode0 0600 must be EACCES");
    }
    pr = shmget(pkey, 0, IPC_CREAT | 0000);
    if (pr != pid0) fail("shmget mode0 0000");
    if (shmctl(pid0, IPC_RMID, 0) != 0) fail_num("perm mode0 RMID", ERRNO);
    cleanup_key(pkey);

    int pkey2 = 0x51a89e03;
    cleanup_key(pkey2);
    int pid2 = shmget(pkey2, 4096, IPC_CREAT | 0600);
    if (pid2 <= 0) fail_num("perm 0600 shmget", ERRNO);
    ERRNO = 0;
    pr = shmget(pkey2, 0, IPC_CREAT | 0666);
    if (pr != -1 || ERRNO != 13 /* EACCES */) {
        out_str("  perm 0666 r=");
        out_num(pr);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        fail("shmget 0666 on 0600 must be EACCES");
    }
    pr = shmget(pkey2, 0, IPC_CREAT | 0600);
    if (pr != pid2) fail("shmget 0600 on 0600");
    if (shmctl(pid2, IPC_RMID, 0) != 0) fail_num("perm 0600 RMID", ERRNO);
    cleanup_key(pkey2);

    /* Published meta/index must land 0644 even under umask 077, while the
     * backing file stays 0600. */
    int ukey = 0x51a89e04;
    cleanup_key(ukey);
    unsigned int saved_um = umask(077);
    int uid = shmget(ukey, 4096, IPC_CREAT | 0600);
    (void)umask(saved_um);
    if (uid <= 0) fail_num("umask shmget", ERRNO);
    char up[96], um[96], ui[96];
    seg_path(uid, up, sizeof(up), 0);
    seg_meta_path(uid, um, sizeof(um));
    index_path(ukey, ui, sizeof(ui));
    if (path_mode0777(up) != 0600U) fail("umask backing mode not 0600");
    if (path_mode0777(um) != 0644U) fail("umask meta mode not 0644");
    if (path_mode0777(ui) != 0644U) fail("umask index mode not 0644");
    if (shmctl(uid, IPC_RMID, 0) != 0) fail_num("umask RMID", ERRNO);
    cleanup_key(ukey);

    int key = 0x51a89e01;
    cleanup_key(key);
    int sid = shmget(key, 4096, IPC_CREAT | 0600);
    if (sid <= 0) fail_num("set shmget", ERRNO);
    char *p = (char *)shmat(sid, 0, 0);
    if (p == (char *)-1) fail_num("set shmat", ERRNO);
    p[0] = 0x5a;
    p[4095] = 0x6b;
    if (shmdt(p) != 0) fail_num("set shmdt", ERRNO);

    /* T4: child forked before the parent IPC_SET inherits the old local
     * seg mode 0600; IPC_STAT must still observe the new mode from meta. */
    int to_child[2], to_parent[2];
    if (pipe(to_child) != 0 || pipe(to_parent) != 0) fail("set pipe");
    int pid = fork();
    if (pid < 0) fail("set fork");
    if (pid == 0) {
        close(to_child[1]);
        close(to_parent[0]);
        char c = 0;
        read_all(to_child[0], &c, 1);
        unsigned char st[W6_READ_LEN];
        for (int i = 0; i < W6_READ_LEN; i++) st[i] = 0;
        if (shmctl(sid, IPC_STAT, st) != 0) _exit(31);
        unsigned int got = 0;
        __builtin_memcpy(&got, st + 20, 4);
        if ((got & 0777U) != 0400U) _exit(32);
        if (stat_nattch_val(st) < 1) _exit(37);
        char bp[96];
        seg_path(sid, bp, sizeof(bp), 0);
        if (path_mode0777(bp) != 0600U) _exit(33);
        char *ro = (char *)shmat(sid, 0, SHM_RDONLY);
        if (ro == (char *)-1) _exit(34);
        if (ro[0] != 0x5a || ro[4095] != 0x6b) _exit(35);
        if (shmdt(ro) != 0) _exit(36);
        write_one(to_parent[1], 'M');
        _exit(0);
    }
    close(to_child[0]);
    close(to_parent[1]);
    unsigned int m400 = 0400;
    __builtin_memcpy(ds + 20, &m400, 4);
    if (shmctl(sid, IPC_SET, ds) != 0) fail_num("set IPC_SET 0400", ERRNO);
    char *par_ro = (char *)shmat(sid, 0, SHM_RDONLY);
    if (par_ro == (char *)-1) fail_num("set parent attach", ERRNO);
    write_one(to_child[1], 'S');
    char ack = 0;
    read_all(to_parent[0], &ack, 1);
    if (shmdt(par_ro) != 0) fail_num("set parent detach", ERRNO);
    if (ack != 'M') fail("set child ack");
    int cst = 0;
    if (waitpid(pid, &cst, 0) != pid) fail("set wait child");
    if ((cst & 0x7f) != 0 || ((cst >> 8) & 0xff) != 0) {
        out_str("  set child status ");
        out_num(cst);
        out_str("\n");
        fail("set cross-process mode/flock child failed");
    }
    close(to_child[1]);
    close(to_parent[0]);

    unsigned int m640 = 0640;
    __builtin_memcpy(ds + 20, &m640, 4);
    if (shmctl(sid, IPC_SET, ds) != 0) fail_num("set IPC_SET", ERRNO);
    unsigned char st[W6_READ_LEN];
    for (int i = 0; i < W6_READ_LEN; i++) st[i] = 0;
    if (shmctl(sid, IPC_STAT, st) != 0) fail_num("set IPC_STAT", ERRNO);
    unsigned int got = 0;
    __builtin_memcpy(&got, st + 20, 4);
    if ((got & 0777U) != 0640U) {
        out_str("  IPC_SET mode got ");
        out_num((long)(got & 0777U));
        out_str("\n");
        fail("IPC_SET mode not applied");
    }
    if (shmctl(sid, IPC_RMID, 0) != 0) fail_num("set RMID", ERRNO);
    cleanup_key(key);
    pass("set-bad-id");
}

/* --------------------------------------- deleted segment across processes */
static void run_xdeleted(void) {
    int key = 0x51a86101;
    char path[96], marker[96], meta[96];
    cleanup_key(key);
    int sid = shmget(key, 8192, IPC_CREAT | 0600);
    if (sid <= 0) fail_num("xdeleted create", sid);
    int id = sid;

    int to_child[2], to_parent[2];
    if (pipe(to_child) != 0 || pipe(to_parent) != 0) fail("xdeleted pipe");
    int pid = fork();
    if (pid < 0) fail("xdeleted fork");
    if (pid == 0) {
        close(to_child[1]);
        close(to_parent[0]);
        char *p = (char *)shmat(sid, 0, 0);
        if (p == (char *)-1) _exit(11);
        p[0] = 0x5a;
        write_one(to_parent[1], 'A');
        char c = 0;
        read_all(to_child[0], &c, 1);
        if (shmdt(p) != 0) _exit(12);
        write_one(to_parent[1], 'D');
        _exit(0);
    }
    close(to_child[0]);
    close(to_parent[1]);
    char ack = 0;
    read_all(to_parent[0], &ack, 1);
    if (ack != 'A') fail("xdeleted child attach");
    /* Parent has no local attachment; RMID leaves backing+marker because
     * the child holds the SH flock, and leaves parent's record deleted. */
    if (shmctl(sid, IPC_RMID, 0) != 0) fail_num("xdeleted RMID", ERRNO);
    write_one(to_child[1], 'G');
    char det = 0;
    read_all(to_parent[0], &det, 1);
    if (det != 'D') fail("xdeleted child detach signal");
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("xdeleted wait");
    if (st != 0) {
        out_str("  xdeleted child status ");
        out_num(st);
        out_str("\n");
        fail("xdeleted child failed");
    }
    close(to_child[1]);
    close(to_parent[0]);
    seg_path(id, path, sizeof(path), 0);
    seg_path(id, marker, sizeof(marker), 1);
    seg_meta_path(id, meta, sizeof(meta));
    if (path_exists(path) || path_exists(marker) || path_exists(meta))
        fail("xdeleted child detach left backing files");

    /* Child reaped the backing file; parent must not wedge on its stale
     * deleted record when recreating the key. */
    ERRNO = 0;
    int sid2 = shmget(key, 8192, IPC_CREAT | 0600);
    if (sid2 <= 0) fail_num("xdeleted recreate", ERRNO);
    if (sid2 == id) fail("xdeleted recreate reused dead shmid");
    char *q = (char *)shmat(sid2, 0, 0);
    if (q == (char *)-1) fail_num("xdeleted recreate shmat", ERRNO);
    if (q[0] != 0 || q[8191] != 0) fail("xdeleted segment data reused");
    int again = shmget(key, 0, 0);
    if (again != sid2) fail("xdeleted reopen");
    if (shmdt(q) != 0) fail_num("xdeleted recreate shmdt", ERRNO);
    if (shmctl(sid2, IPC_RMID, 0) != 0) fail_num("xdeleted recreate RMID", ERRNO);
    cleanup_key(key);
    pass("xproc-deleted-reuse");
}

/* ------------------------------------------------ IPC_SET across exec image */
#define XSET_GOOD_KEY 0x51a89d01
#define XSET_BAD_KEY  0x51a89f01

static void run_setx_child(void) {
    int sid = shmget(XSET_GOOD_KEY, 0, 0);
    if (sid <= 0) _exit(19);
    int badid = XSET_BAD_KEY;
    unsigned char ds[W6_READ_LEN];
    for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
    unsigned int mode = 0640;
    __builtin_memcpy(ds + 20, &mode, 4);

    ERRNO = 0;
    int r = shmctl(sid, IPC_SET, ds);
    if (r != 0) {
        out_str("  setx child IPC_SET errno ");
        out_num(ERRNO);
        out_str("\n");
        _exit(20);
    }
    unsigned char st[W6_READ_LEN];
    for (int i = 0; i < W6_READ_LEN; i++) st[i] = 0;
    if (shmctl(sid, IPC_STAT, st) != 0) _exit(21);
    unsigned int got = 0;
    __builtin_memcpy(&got, st + 20, 4);
    if ((got & 0777U) != 0640U) {
        out_str("  setx child mode ");
        out_num((long)(got & 0777U));
        out_str("\n");
        _exit(22);
    }
    ERRNO = 0;
    r = shmctl(badid, IPC_SET, ds);
    if (r != -1 || ERRNO != 22 /* EINVAL */) {
        out_str("  setx child bad r=");
        out_num(r);
        out_str(" errno=");
        out_num(ERRNO);
        out_str("\n");
        _exit(23);
    }
    _exit(0);
}

static void run_setx(char **argv, char **envp) {
    cleanup_key(XSET_GOOD_KEY);
    cleanup_key(XSET_BAD_KEY);
    int sid = shmget(XSET_GOOD_KEY, 4096, IPC_CREAT | 0600);
    if (sid <= 0) fail_num("setx shmget", ERRNO);

    char *cargv[3];
    cargv[0] = argv[0];
    cargv[1] = (char *)"setx-child";
    cargv[2] = 0;
    int pid = fork();
    if (pid < 0) fail("setx fork");
    if (pid == 0) {
        execve(argv[0], cargv, envp);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("setx wait");
    if (st != 0) {
        out_str("  setx child status ");
        out_num(st);
        out_str("\n");
        fail("setx child failed");
    }
    if (shmctl(sid, IPC_RMID, 0) != 0) fail_num("setx RMID", ERRNO);
    cleanup_key(XSET_GOOD_KEY);
    cleanup_key(XSET_BAD_KEY);
    pass("xproc-ipc-set");
}

/* ------------------------------------------------ virtual uid/egid (-0) */
static void run_uid(void) {
    int keya = 0x51a8a101;
    int keyb = 0x51a8a201;
    cleanup_key(keya);
    cleanup_key(keyb);
    int ida = shmget(keya, 4096, IPC_CREAT | 0600);
    if (ida <= 0) fail_num("uid shmget A", ERRNO);
    int idb = shmget(keyb, 4096, IPC_CREAT | 0666);
    if (idb <= 0) fail_num("uid shmget B", ERRNO);

    unsigned char ds[W6_READ_LEN];
    for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
    if (shmctl(ida, IPC_STAT, ds) != 0) fail_num("uid IPC_STAT A", ERRNO);
    unsigned int uid = 0;
    __builtin_memcpy(&uid, ds + 4, 4);
    if (uid != 0) {
        out_str("  uid IPC_STAT A uid ");
        out_num((long)uid);
        out_str(" (expected 0)\n");
        fail("uid virtual creds not in meta");
    }

    int pid = fork();
    if (pid < 0) fail("uid fork");
    if (pid == 0) {
        if (setresuid(1000, 1000, 1000) != 0) _exit(41);
        if (geteuid() != 1000) _exit(42);
        ERRNO = 0;
        void *pa = shmat(ida, 0, 0);
        if (pa != (void *)-1) _exit(43);
        if (ERRNO != 13 /* EACCES */) _exit(44);
        ERRNO = 0;
        if (shmctl(ida, IPC_RMID, 0) != -1) _exit(45);
        if (ERRNO != 1 /* EPERM */) _exit(46);
        char *pb = (char *)shmat(idb, 0, 0);
        if (pb == (char *)-1) _exit(47);
        pb[0] = 0x42;
        pb[4095] = 0x24;
        if (pb[0] != 0x42 || pb[4095] != 0x24) _exit(48);
        if (shmdt(pb) != 0) _exit(49);
        for (int i = 0; i < W6_READ_LEN; i++) ds[i] = 0;
        if (shmctl(idb, IPC_STAT, ds) != 0) _exit(50);
        unsigned int buid = 0;
        __builtin_memcpy(&buid, ds + 4, 4);
        if (buid != 0) _exit(51);
        _exit(0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) fail("uid wait");
    if (st != 0) {
        out_str("  uid child status ");
        out_num(st);
        out_str("\n");
        fail("uid virtual creds child failed");
    }
    char *pb = (char *)shmat(idb, 0, 0);
    if (pb == (char *)-1) fail_num("uid parent shmat B", ERRNO);
    if (pb[0] != 0x42 || pb[4095] != 0x24) fail("uid cross-uid write lost");
    if (shmdt(pb) != 0) fail_num("uid parent shmdt B", ERRNO);
    if (shmctl(ida, IPC_RMID, 0) != 0) fail_num("uid RMID A", ERRNO);
    if (shmctl(idb, IPC_RMID, 0) != 0) fail_num("uid RMID B", ERRNO);
    cleanup_key(keya);
    cleanup_key(keyb);
    pass("uid-virtual-creds");
}

static int str_eq(const char *a, const char *b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

static int probe_main(int argc, char **argv, char **envp) {
    const char *which = argc > 1 ? argv[1] : "all";
    int all = str_eq(which, "all");
    if (all || str_eq(which, "mt")) run_mt();
    if (all || str_eq(which, "rmid")) run_rmid();
    if (all || str_eq(which, "get")) run_get();
    if (all || str_eq(which, "symlink")) run_symlink();
    if (all || str_eq(which, "errno")) run_errno();
    if (all || str_eq(which, "fork")) run_fork();
    if (all || str_eq(which, "deleted")) run_deleted();
    if (all || str_eq(which, "set")) run_set();
    if (all || str_eq(which, "xdeleted")) run_xdeleted();
    if (str_eq(which, "setx-child")) run_setx_child();
    if (all || str_eq(which, "setx")) run_setx(argv, envp);
    /* uid requires -0 (virtual root); explicit-only, not part of "all". */
    if (str_eq(which, "uid")) run_uid();
    if (str_eq(which, "stress")) run_stress();
    if (!all && !str_eq(which, "errno") && !str_eq(which, "fork") &&
        !str_eq(which, "mt") && !str_eq(which, "rmid") && !str_eq(which, "get") &&
        !str_eq(which, "symlink") && !str_eq(which, "deleted") &&
        !str_eq(which, "set") && !str_eq(which, "xdeleted") &&
        !str_eq(which, "setx") && !str_eq(which, "setx-child") &&
        !str_eq(which, "uid") && !str_eq(which, "stress"))
        fail("unknown scenario");
    return 0;
}

static void init_stub(void) {
}
static void fini_stub(void) {
}

__asm__(".global _start\n"
        ".type _start,%function\n"
        "_start:\n"
        " mov x29, #0\n"
        " mov x30, #0\n"
        " mov x0, sp\n"
        " b start_c\n");

__attribute__((used)) void start_c(long *sp) {
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    __libc_start_main(probe_main, argc, argv, init_stub, fini_stub, 0);
    _exit(127);
}
