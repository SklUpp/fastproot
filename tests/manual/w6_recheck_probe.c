/* W6 re-review probes (musl guest, same build recipe as w6_shm_probe.c):
 *   f1: stale detached-temp regression — after a mode-12 fchmod on a
 *       lower-backed fd, fchmod on the overlay-root fd must apply to the
 *       upper root, not to the detached temp (ro_bind.c shortcut used to
 *       leave tmp_detached set).
 *   f2: SysV IPC_RMID cross-process leak — the last detach happens in a
 *       process that never issued RMID; the backing file must still be
 *       unlinked (persisted .del marker), checked host-side afterwards.
 *
 *   clang -O2 -fPIE -pie -nostdlib -Wl,-e,_start \
 *     -Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1 \
 *     -L<alpine-root>/lib -Wl,-l:libc.musl-aarch64.so.1 \
 *     tests/manual/w6_recheck_probe.c -o probe
 *   bin/fastproot --clean-env -0 -k 6.6.0-fastproot -r <root> \
 *     --overlay=<upper> /work/w6_recheck_probe f1
 *   bin/fastproot --clean-env -0 -k 6.6.0-fastproot -r <root> \
 *     /work/w6_recheck_probe f2
 */
typedef unsigned long usize;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

extern int open(const char *path, int flags, ...);
extern int close(int fd);
extern int fchmod(int fd, u32 mode);
extern int chmod(const char *path, u32 mode);
extern int unlink(const char *path);
extern long read(int fd, void *buf, usize len);
extern long write(int fd, const void *buf, usize len);
extern int pipe(int fds[2]);
extern int fork(void);
extern int waitpid(int pid, int *status, int options);
extern void _exit(int code);
extern int __libc_start_main(int (*main)(int, char **, char **), int argc,
                             char **argv, void (*init)(void),
                             void (*fini)(void), void (*ldso)(void));

/* musl aarch64 struct stat: st_dev@0, st_ino@8, st_mode@16 (u32). */
struct stat_t { unsigned long long dev, ino; u32 mode; u32 nlink; char rest[96]; };
extern int stat(const char *path, struct stat_t *st);

extern int shmget(int key, usize size, int shmflg);
extern void *shmat(int shmid, const void *shmaddr, int shmflg);
extern int shmdt(const void *shmaddr);
extern int shmctl(int shmid, int cmd, void *buf);

#define O_RDONLY 0
#define O_RDWR 2
#define O_DIRECTORY 0x4000
#define IPC_CREAT 0001000
#define IPC_RMID 0

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void putx(const char *s) { write(2, s, (usize)slen(s)); }

/* f1: needs --overlay and a lower file at /work/f1file. */
static int run_f1(void) {
    int fd = open("/work/f1file", O_RDWR);
    if (fd < 0) { putx("FAIL f1 open lower\n"); return 1; }
    if (fchmod(fd, 0600) != 0) { putx("FAIL f1 mode12 fchmod\n"); return 1; }
    close(fd);
    if (chmod("/", 0700) != 0) { putx("FAIL f1 chmod root 0700\n"); return 1; }
    int rfd = open("/", O_RDONLY | O_DIRECTORY);
    if (rfd < 0) { putx("FAIL f1 open root\n"); return 1; }
    if (fchmod(rfd, 0755) != 0) { putx("FAIL f1 fchmod rootfd\n"); return 1; }
    close(rfd);
    struct stat_t st;
    if (stat("/", &st) != 0) { putx("FAIL f1 stat root\n"); return 1; }
    if ((st.mode & 0777U) != 0755U) {
        putx("FAIL f1 root mode not 0755 (stale temp hit)\n");
        return 1;
    }
    putx("PASS w6-recheck f1\n");
    return 0;
}

/* f2: A attaches, B attaches, A RMIDs + detaches, B detaches last.
 * Host-side check afterwards: no backing/marker files remain. */
static int run_f2(void) {
    int id = shmget(0x51f7, 4096, IPC_CREAT | 0600);
    if (id < 0) { putx("FAIL f2 shmget\n"); return 1; }
    void *p = shmat(id, 0, 0);
    if (p == (void *)-1) { putx("FAIL f2 shmat A\n"); return 1; }
    int pc[2], pb[2];
    if (pipe(pc) != 0 || pipe(pb) != 0) { putx("FAIL f2 pipe\n"); return 1; }
    int pid = fork();
    if (pid < 0) { putx("FAIL f2 fork\n"); return 1; }
    if (pid == 0) {
        void *q = shmat(id, 0, 0);
        if (q == (void *)-1) _exit(2);
        char c = 's';
        if (write(pb[1], &c, 1) != 1) _exit(3);
        if (read(pc[0], &c, 1) != 1) _exit(4); /* wait: A RMID + detached */
        if (shmdt(q) != 0) _exit(5);
        _exit(0);
    }
    char c;
    if (read(pb[0], &c, 1) != 1) { putx("FAIL f2 sync B attach\n"); return 1; }
    if (shmctl(id, IPC_RMID, 0) != 0) { putx("FAIL f2 RMID\n"); return 1; }
    if (shmdt(p) != 0) { putx("FAIL f2 shmdt A\n"); return 1; }
    c = 'g';
    if (write(pc[1], &c, 1) != 1) { putx("FAIL f2 sync A detach\n"); return 1; }
    int st;
    if (waitpid(pid, &st, 0) != pid) { putx("FAIL f2 waitpid\n"); return 1; }
    if ((st & 0xff) != 0 || ((st >> 8) & 0xff) != 0) {
        putx("FAIL f2 child status\n");
        return 1;
    }
    putx("PASS w6-recheck f2 (host must find no .fp-sysv-* leftovers)\n");
    return 0;
}

static int probe_main(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc >= 2 && argv[1][0] == 'f' && argv[1][1] == '1')
        return run_f1();
    if (argc >= 2 && argv[1][0] == 'f' && argv[1][1] == '2')
        return run_f2();
    putx("usage: w6_recheck_probe f1|f2\n");
    return 2;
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
