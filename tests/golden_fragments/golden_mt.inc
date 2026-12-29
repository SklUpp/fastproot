echo "=== [3/6] Concurrency, Signals, & posix_spawn/vfork ==="
cat > "$TD/mt_sig.c" << 'EOF'
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
static volatile sig_atomic_t g_usr1 = 0;
static void on_usr1(int s) { (void)s; g_usr1++; }

static void *worker(void *arg) {
    int id = (int)(long)arg;
    sigset_t s, chk;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR2);
    if (pthread_sigmask(SIG_BLOCK, &s, NULL) != 0) return (void *)1;
    sigemptyset(&chk);
    if (pthread_sigmask(SIG_SETMASK, NULL, &chk) != 0) return (void *)2;
    if (!sigismember(&chk, SIGUSR2)) return (void *)3;

    char p[64];
    snprintf(p, sizeof(p), "/work/mt_%d", id);
    for (int i = 0; i < 200; i++) {
        int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) return (void *)4;
        if (fchown(fd, 0, 0) != 0) { close(fd); return (void *)5; }
        close(fd);
        struct stat st;
        if (stat(p, &st) != 0 || st.st_uid != 0) return (void *)6;
        unlink(p);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == 'c') return 42;

    struct sigaction sa = {0};
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    if (g_usr1 != 1) return 1;

    pthread_t th[8];
    for (int i = 0; i < 8; i++) pthread_create(&th[i], NULL, worker, (void *)(long)i);
    for (int i = 0; i < 8; i++) {
        void *rv = NULL;
        pthread_join(th[i], &rv);
        if (rv) { fprintf(stderr, "worker %d failed %ld\n", i, (long)rv); return 2; }
    }

    pid_t pid = vfork();
    if (pid < 0) return 3;
    if (pid == 0) {
        char *cargv[] = { "/work/mt_sig", "child", NULL };
        execve("/work/mt_sig", cargv, environ);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 42) return 4;
    printf("MT_SIG_SPAWN_OK\n");
    return 0;
}
EOF
clang -O2 -pthread "$TD/mt_sig.c" -o "$TD/root/work/mt_sig"
out=$("$FP" -0 -r "$TD/root" "${BINDS[@]}" -w /work /work/mt_sig)
[ "$out" = "MT_SIG_SPAWN_OK" ] || fail "mt_sig got: $out"
pass "8-thread pthread_sigmask + fchown + SIGUSR1 + vfork/execve"

cat > "$TD/mt_vfork.c" << 'EOF'
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile int child_touched = 0;
static _Atomic int sibling_ready = 0;

static void *sibling(void *arg) {
    (void)arg;
    atomic_store(&sibling_ready, 1);
    for (;;) pause();
    return NULL;
}

int main(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, sibling, NULL) != 0) return 1;
    while (!atomic_load(&sibling_ready)) sched_yield();
    pid_t p = vfork();
    if (p < 0) return 2;
    if (p == 0) {
        child_touched = 1;
        _exit(0);
    }
    int st = 0;
    if (waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        return 3;
    if (child_touched != 0) return 4;
    printf("MT_VFORK_DEMOTED_OK\n");
    fflush(stdout);
    _exit(0);
}
EOF
clang -O2 -pthread "$TD/mt_vfork.c" -o "$TD/root/work/mt_vfork"
out=$("$FP" -0 -r "$TD/root" "${BINDS[@]}" -w /work /work/mt_vfork)
[ "$out" = "MT_VFORK_DEMOTED_OK" ] || fail "mt_vfork got: $out"
pass "multithreaded vfork demoted to fork-like clone"

mkdir -p "$TD/vroot/work" "$TD/vbind"
cat > "$TD/vdir_exec.c" << 'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

extern char **environ;
struct linux_dirent64 {
    unsigned long d_ino;
    long d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[];
};

static int has_name(int fd, const char *want) {
    char buf[4096];
    for (;;) {
        long n = syscall(SYS_getdents64, fd, buf, sizeof(buf));
        if (n <= 0) return 0;
        long pos = 0;
        while (pos < n) {
            struct linux_dirent64 *de = (void *)(buf + pos);
            if (de->d_reclen < 19 || pos + de->d_reclen > n) return 0;
            if (strcmp(de->d_name, want) == 0) return 1;
            pos += de->d_reclen;
        }
    }
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        int fd = atoi(argv[2]);
        if (!has_name(fd, "bound")) return 1;
        printf("VDIR_EXEC_OK\n");
        return 0;
    }
    int fd = open("/work", O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 2;
    char fdbuf[16];
    snprintf(fdbuf, sizeof fdbuf, "%d", fd);
    char *av[] = { argv[0], "child", fdbuf, NULL };
    execve(argv[0], av, environ);
    return 3;
}
EOF
clang -O2 "$TD/vdir_exec.c" -o "$TD/vroot/work/vdir_exec"
out=$("$FP" -0 -r "$TD/vroot" -b /dev -b /proc "${LIBBINDS[@]}" \
      -b "$TD/vbind:/work/bound" -w /work /work/vdir_exec)
[ "$out" = "VDIR_EXEC_OK" ] || fail "vdir exec inheritance got: $out"
pass "inherited bind-parent dirfd keeps synthetic children across exec"

cat > "$TD/rust_edges.c" << 'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif

static int clone_stack_child(void *arg) {
    (void)arg;
    _exit(0);
}

/* Runs on a stack below 4 GiB: the BPF child_stack test must look at both
 * words, otherwise this clone is trapped and crashes in the emulated child. */
static int clone_lowstack_child(void *arg) {
    volatile long x = (long)arg;
    (void)x;
    return 0;
}

static volatile int g_stop = 0;
static void *stat_hammer(void *arg) {
    (void)arg;
    int dfd = open("/work", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return (void *)1;
    struct stat st;
    while (!g_stop) {
        fstatat(dfd, "edge_file", &st, AT_SYMLINK_NOFOLLOW);
    }
    close(dfd);
    return NULL;
}


/* Exec a crafted ELF and demand a clean exit (42) or a clean rejection
 * (126/127).  A signal, or a loader that never returns, is a failure. */
/* mode: 1 = any clean exit (42/126/127); 2 = must execute (exit 42);
 * 3 = must be rejected without running (exit 126/127).  A signal, or a loader
 * that never returns, always fails. */
static int run_evil_image_mode(const unsigned char *img, size_t len, int mode) {
    int f = open("/work/evil", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (f < 0) return 1;
    if (write(f, img, len) != (ssize_t)len) { close(f); return 1; }
    close(f);
    alarm(20);
    int bad = 1;
    pid_t pid = fork();
    if (pid == 0) {
        char *av[] = { "/work/evil", NULL };
        execve("/work/evil", av, (char *[]){ NULL });
        _exit(126);
    }
    int wst = 0;
    if (pid > 0 && waitpid(pid, &wst, 0) == pid && WIFEXITED(wst)) {
        int rc = WEXITSTATUS(wst);
        if (mode == 2) bad = (rc != 42);
        else if (mode == 3) bad = (rc != 126 && rc != 127);
        else bad = (rc != 42 && rc != 126 && rc != 127);
    }
    alarm(0);
    unlink("/work/evil");
    return bad;
}

static int run_evil_image(const unsigned char *img, size_t len) {
    return run_evil_image_mode(img, len, 1);
}

static volatile int g_churn_stop;
static void *churn_thread(void *arg) {
    (void)arg;
    while (!g_churn_stop) {
        chdir("/work");
        chdir("/system/bin");
    }
    return NULL;
}
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) return 7;

    /* 14. dup of a synthetic bind-parent directory keeps its guest view */
    if (argc > 1 && strcmp(argv[1], "dupdir") == 0) {
        int dfd = open("/virt", O_RDONLY | O_DIRECTORY);
        if (dfd < 0) return 90;
        int dupfd = dup(dfd);
        if (dupfd < 0) return 91;
        char b[512];
        int seen_b = 0, leaked = 0, iters = 0;
        for (;;) {
            long r = syscall(SYS_getdents64, dupfd, b, sizeof b);
            if (r < 0) return 92;
            if (r == 0) break;
            if (++iters > 100) return 93;
            for (long off = 0; off < r;) {
                unsigned short reclen;
                memcpy(&reclen, b + off + 16, sizeof reclen);
                if (reclen < 24 || off + reclen > r) return 94;
                const char *name = b + off + 19;
                if (strcmp(name, "b") == 0) seen_b = 1;
                if (strncmp(name, ".fp-", 4) == 0) leaked = 1;
                off += reclen;
            }
        }
        close(dupfd);
        close(dfd);
        if (leaked) return 95;
        if (!seen_b) return 96;
        printf("DUPDIR_OK\n");
        return 0;
    }

    /* 14b. a synthetic directory opened as fd 0 must stay tracked */
    if (argc > 1 && strcmp(argv[1], "fdzero") == 0) {
        int dfd = open("/virt", O_RDONLY | O_DIRECTORY);
        if (dfd < 0) return 97;
        if (dfd != 0) {
            if (dup2(dfd, 0) != 0) return 98;
            close(dfd);
        }
        char b[512];
        int seen_b = 0;
        for (int it = 0; it < 100; it++) {
            long r = syscall(SYS_getdents64, 0, b, sizeof b);
            if (r < 0) return 99;
            if (r == 0) break;
            for (long off = 0; off < r;) {
                unsigned short reclen;
                memcpy(&reclen, b + off + 16, sizeof reclen);
                if (reclen < 24 || off + reclen > r) return 100;
                if (strcmp(b + off + 19, "b") == 0) seen_b = 1;
                off += reclen;
            }
        }
        if (!seen_b) return 101;
        printf("FDZERO_OK\n");
        return 0;
    }

    /* 14b2. chroot + fork: the child inherits the virtual root */
    if (argc > 1 && strcmp(argv[1], "vrootfork") == 0) {
        int m = open("/work/vr_marker", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (m < 0) return 120;
        close(m);
        if (chroot("/work") != 0) return 121;
        pid_t p = fork();
        if (p == 0) {
            int ok = open("/vr_marker", O_RDONLY);
            if (ok < 0) _exit(122);
            close(ok);
            /* the rootfs root must no longer be visible */
            int leak = open("/etc_file", O_RDONLY);
            if (leak >= 0) { close(leak); _exit(123); }
            char cw[512];
            if (!getcwd(cw, sizeof cw)) _exit(124);
            if (strcmp(cw, "/") != 0 && strcmp(cw, "/work") != 0 &&
                strcmp(cw, "/system/bin") != 0) _exit(125);
            _exit(0);
        }
        int wst = 0;
        if (waitpid(p, &wst, 0) != p) return 126;
        if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) return 127;
        printf("VROOTFORK_OK\n");
        return 0;
    }

    /* 14c. a closed tracked directory whose number is reused must not answer */
    if (argc > 1 && strcmp(argv[1], "stalevdir") == 0) {
        char b[512];
        int p[2];
        for (int round = 0; round < 3; round++) {
            int dfd = open(round == 0 ? "/" : "/virt", O_RDONLY | O_DIRECTORY);
            if (dfd < 0) return 102;
            for (int i = 0; i < 100; i++) {
                long r = syscall(SYS_getdents64, dfd, b, sizeof b);
                if (r <= 0) break;
            }
            close(dfd);
            if (round == 0) {
                /* non-synthetic tracked dir: the number may already be the pipe */
                if (pipe(p) != 0) return 103;
                long r = syscall(SYS_getdents64, p[0], b, sizeof b);
                if (r != -1 || errno != ENOTDIR) { close(p[0]); close(p[1]); return 104; }
                close(p[0]); close(p[1]);
            } else {
                /* dup() of the reused number must not inherit the old identity */
                if (pipe(p) != 0) return 103;
                int d = dup(p[0]);
                if (d < 0) return 105;
                long r = syscall(SYS_getdents64, d, b, sizeof b);
                if (r != -1 || errno != ENOTDIR) { close(d); close(p[0]); close(p[1]); return 106; }
                close(d); close(p[0]); close(p[1]);
            }
        }
        printf("STALEVIR_OK\n");
        return 0;
    }

    /* 15. wrapper-overflow ELF headers must be rejected, not dereferenced */
    if (argc > 1 && strcmp(argv[1], "evilelf") == 0) {
        /* (a) e_phoff arithmetic wrap through the mprotect scan path */
        {
            void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (m == MAP_FAILED) return 58;
            memset(m, 0, 4096);
            unsigned char *p = m;
            p[0] = 0x7f; p[1] = 'E'; p[2] = 'L'; p[3] = 'F';
            p[4] = 2; p[5] = 1;
            *(unsigned short *)(p + 16) = 2;            /* e_type = ET_EXEC */
            *(unsigned short *)(p + 18) = 183;          /* EM_AARCH64 */
            *(unsigned long *)(p + 32) = ~0UL - 55;     /* e_phoff wraps */
            *(unsigned short *)(p + 52) = 64;           /* e_ehsize */
            *(unsigned short *)(p + 54) = 56;           /* e_phentsize */
            *(unsigned short *)(p + 56) = 1;            /* e_phnum */
            if (mprotect(m, 4096, PROT_READ | PROT_EXEC) != 0) return 58;
            if (mprotect(m, 4096, PROT_READ | PROT_WRITE) != 0) return 58;
            munmap(m, 4096);
        }
        /* (b) PT_NOTE far beyond every PT_LOAD must be skipped on exec */
        {
            static unsigned char img[8192] __attribute__((aligned(8)));
            memset(img, 0, sizeof img);
            unsigned char *p = img;
            p[0] = 0x7f; p[1] = 'E'; p[2] = 'L'; p[3] = 'F';
            p[4] = 2; p[5] = 1;
            *(unsigned short *)(p + 16) = 2;             /* ET_EXEC */
            *(unsigned short *)(p + 18) = 183;
            *(unsigned long *)(p + 24) = 0x1000;         /* e_entry */
            *(unsigned long *)(p + 32) = 64;             /* e_phoff */
            *(unsigned short *)(p + 52) = 64;
            *(unsigned short *)(p + 54) = 56;
            *(unsigned short *)(p + 56) = 2;
            unsigned char *ph = p + 64;
            *(unsigned int *)(ph + 0) = 1;               /* PT_LOAD */
            *(unsigned int *)(ph + 4) = 5;               /* R|X */
            *(unsigned long *)(ph + 8) = 0x1000;         /* p_offset */
            *(unsigned long *)(ph + 16) = 0x1000;        /* p_vaddr */
            *(unsigned long *)(ph + 32) = 0x100;         /* p_filesz */
            *(unsigned long *)(ph + 40) = 0x100;         /* p_memsz */
            ph += 56;
            *(unsigned int *)(ph + 0) = 4;               /* PT_NOTE */
            *(unsigned long *)(ph + 8) = 0x2000;         /* p_offset */
            *(unsigned long *)(ph + 16) = 0x400000000UL; /* p_vaddr: unmapped */
            *(unsigned long *)(ph + 32) = 12;
            *(unsigned long *)(ph + 40) = 12;
            /* exit_group(42) at vaddr 0x1000 */
            unsigned int *code = (unsigned int *)(img + 0x1000);
            code[0] = 0xd2800540;  /* mov  x0, #42 */
            code[1] = 0xd2800bc8;  /* mov  x8, #94 */
            code[2] = 0xd4000001;  /* svc  #0 */
            int f = open("/work/evil", O_WRONLY | O_CREAT | O_TRUNC, 0755);
            if (f < 0) return 59;
            if (write(f, img, sizeof img) != (ssize_t)sizeof img) return 59;
            close(f);
            pid_t pid = fork();
            if (pid == 0) {
                char *av[] = { "/work/evil", NULL };
                execve("/work/evil", av, (char *[]){ NULL });
                _exit(126);
            }
            int wst = 0;
            if (waitpid(pid, &wst, 0) != pid) return 59;
            /* Either the loader accepts it and runs exit_group(42), or it
             * rejects the image cleanly.  A signal (e.g. SIGSEGV on the bogus
             * PT_NOTE address) is the failure this guards against. */
            if (!WIFEXITED(wst)) return 59;
            if (WEXITSTATUS(wst) != 42 && WEXITSTATUS(wst) != 126 && WEXITSTATUS(wst) != 127)
                return 59;
            unlink("/work/evil");
        }
        /* (c) PT_NOTE inside a PROT_NONE PT_LOAD: reading it would fault.
         * ET_DYN keeps the image loadable at any bias; the readable LOAD holds
         * the header and the code, the non-readable one only the note. */
        {
            static unsigned char img[0x3000] __attribute__((aligned(8)));
            memset(img, 0, sizeof img);
            unsigned char *p = img;
            p[0] = 0x7f; p[1] = 'E'; p[2] = 'L'; p[3] = 'F';
            p[4] = 2; p[5] = 1;
            *(unsigned short *)(p + 16) = 3;             /* ET_DYN */
            *(unsigned short *)(p + 18) = 183;
            *(unsigned short *)(p + 20) = 1;
            *(unsigned long *)(p + 24) = 0x200;          /* e_entry */
            *(unsigned long *)(p + 32) = 64;             /* e_phoff */
            *(unsigned short *)(p + 52) = 64;
            *(unsigned short *)(p + 54) = 56;
            *(unsigned short *)(p + 56) = 3;
            unsigned char *ph = p + 64;
            *(unsigned int *)(ph + 0) = 1;               /* PT_LOAD R|X */
            *(unsigned int *)(ph + 4) = 5;
            *(unsigned long *)(ph + 8) = 0;
            *(unsigned long *)(ph + 16) = 0;
            *(unsigned long *)(ph + 32) = 0x1000;
            *(unsigned long *)(ph + 40) = 0x1000;
            ph += 56;
            *(unsigned int *)(ph + 0) = 1;               /* PT_LOAD, no PF_R */
            *(unsigned long *)(ph + 8) = 0x1000;
            *(unsigned long *)(ph + 16) = 0x200000;
            *(unsigned long *)(ph + 32) = 16;
            *(unsigned long *)(ph + 40) = 16;
            ph += 56;
            *(unsigned int *)(ph + 0) = 4;               /* PT_NOTE */
            *(unsigned long *)(ph + 8) = 0x1000;
            *(unsigned long *)(ph + 16) = 0x200000;
            *(unsigned long *)(ph + 32) = 16;
            *(unsigned long *)(ph + 40) = 16;
            unsigned int *code = (unsigned int *)(img + 0x200);
            code[0] = 0xd2800540;
            code[1] = 0xd2800bc8;
            code[2] = 0xd4000001;
            if (run_evil_image_mode(img, sizeof img, 2)) return 60;
        }
        /* (d) PT_LOAD claiming more file bytes than the file has: mapping it
         * would SIGBUS on the first read past EOF. */
        {
            static unsigned char img[0x2000] __attribute__((aligned(8)));
            memset(img, 0, sizeof img);
            unsigned char *p = img;
            p[0] = 0x7f; p[1] = 'E'; p[2] = 'L'; p[3] = 'F';
            p[4] = 2; p[5] = 1;
            *(unsigned short *)(p + 16) = 2;
            *(unsigned short *)(p + 18) = 183;
            *(unsigned long *)(p + 24) = 0x1000000;
            *(unsigned long *)(p + 32) = 64;
            *(unsigned short *)(p + 52) = 64;
            *(unsigned short *)(p + 54) = 56;
            *(unsigned short *)(p + 56) = 1;
            unsigned char *ph = p + 64;
            *(unsigned int *)(ph + 0) = 1;
            *(unsigned int *)(ph + 4) = 5;
            *(unsigned long *)(ph + 8) = 0;
            *(unsigned long *)(ph + 16) = 0x1000000;
            *(unsigned long *)(ph + 32) = 0x200000;      /* past EOF */
            *(unsigned long *)(ph + 40) = 0x200000;
            unsigned int *code = (unsigned int *)(img + 0x1000);
            code[0] = 0xd2800540;
            code[1] = 0xd2800bc8;
            code[2] = 0xd4000001;
            if (run_evil_image_mode(img, sizeof img, 3)) return 61;
        }
        printf("EVILELF_OK\n");
        return 0;
    }

    /* 16. fork() while another thread is inside the cwd seqlock writer: the
     *     child must never spin inside the SIGSYS handler. */
    if (argc > 1 && strcmp(argv[1], "forkchdir") == 0) {
        pthread_t th;
        g_churn_stop = 0;
        alarm(20);
        if (pthread_create(&th, NULL, churn_thread, NULL) != 0) return 84;
        for (int i = 0; i < 3000; i++) {
            pid_t p = fork();
            if (p < 0) { g_churn_stop = 1; pthread_join(th, NULL); return 85; }
            if (p == 0) {
                char cw[512];
                if (!getcwd(cw, sizeof cw)) _exit(86);
                /* the repaired cwd must be a state the parent really held, not
                 * a silent fallback such as "/" */
                if (strcmp(cw, "/work") != 0 && strcmp(cw, "/system/bin") != 0)
                    _exit(87);
                _exit(0);
            }
            int wst = 0;
            if (waitpid(p, &wst, 0) != p) { g_churn_stop = 1; pthread_join(th, NULL); return 88; }
            if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
                g_churn_stop = 1;
                pthread_join(th, NULL);
                return 89;
            }
        }
        g_churn_stop = 1;
        pthread_join(th, NULL);
        alarm(0);
        printf("FORKCHDIR_OK\n");
        return 0;
    }

    /* 11. zero-bind /proc: /proc/self/<sub> passthrough + thread-self parity */
    if (argc > 1 && strcmp(argv[1], "procself") == 0) {
        int f = open("/proc/self/fd/0", O_RDONLY);
        if (f < 0) return 70;
        close(f);
        char t1[512], t2[512];
        ssize_t n1 = readlink("/proc/self/cwd", t1, sizeof t1 - 1);
        if (n1 <= 0) return 71;
        t1[n1] = '\0';
        ssize_t n2 = readlink("/proc/thread-self/cwd", t2, sizeof t2 - 1);
        if (n2 <= 0) return 72;
        t2[n2] = '\0';
        if (strcmp(t1, t2) != 0) return 73;
        /* /proc/self/root/... must not fall through to the host rootfs */
        errno = 0;
        int h = open("/proc/self/root/etc/hostname", O_RDONLY);
        if (h >= 0) { close(h); return 74; }
        if (errno != ENOENT && errno != EACCES) return 89;
        /* O_PATH /proc/self/root must resolve to the guest root, never the
         * host one: the rootfs marker opens, a host-only path does not. */
        int hp = open("/proc/self/root", O_PATH);
        if (hp < 0) return 75;
        int mk = openat(hp, "etc_file", O_RDONLY);
        if (mk < 0) { close(hp); return 76; }
        close(mk);
        errno = 0;
        int hx = openat(hp, "data/data/com.termux/files/home/.fp_host_marker", O_RDONLY);
        if (hx >= 0) { close(hx); close(hp); return 77; }
        if (errno != ENOENT) { close(hp); return 90; }
        /* the fd must name the guest root, and the virtual link must be "/" */
        char fdl[64], tgt[8];
        snprintf(fdl, sizeof fdl, "/proc/self/fd/%d", hp);
        ssize_t tl = readlink(fdl, tgt, sizeof tgt - 1);
        if (tl != 1 || tgt[0] != '/') { close(hp); return 91; }
        close(hp);
        /* A dirfd-relative spelling must be guarded like the syscall argument:
         * /proc/<pid>/root is the host root, while plain /proc files stay
         * reachable. */
        int pd = open("/proc/self", O_PATH | O_DIRECTORY);
        if (pd < 0) return 83;
        int bad = openat(pd, "root/data/data/com.termux/files/home/.fp_host_marker",
                         O_RDONLY);
        if (bad >= 0) { close(bad); close(pd); return 84; }
        int good = openat(pd, "status", O_RDONLY);
        if (good < 0) { close(pd); return 85; }
        struct stat s1;
        if (fstat(good, &s1) != 0 || s1.st_ino == 0 || s1.st_dev == 0) { close(good); close(pd); return 101; }
        close(good);
        /* the fd/N spelling of the same descriptor must name the same file */
        char pdp[64];
        snprintf(pdp, sizeof pdp, "/proc/self/fd/%d/status", pd);
        int good2 = open(pdp, O_RDONLY);
        if (good2 < 0) { close(pd); return 100; }
        struct stat s2;
        int fs2 = fstat(good2, &s2);
        close(good2);
        if (fs2 != 0 || s2.st_dev != s1.st_dev || s2.st_ino != s1.st_ino) {
            close(pd);
            return 102;
        }
        close(pd);
        /* a dirfd whose host backing is scratch (virtual bind parent) must
         * resolve to its guest name as an argument, not EACCES via scratch */
        int vd = open("/virt", O_RDONLY | O_DIRECTORY);
        if (vd < 0) return 106;
        int vb = openat(vd, "b/bmark", O_RDONLY);
        if (vb < 0) { close(vd); return 107; }
        close(vb);
        char vdp[64];
        snprintf(vdp, sizeof vdp, "/proc/self/fd/%d/b/bmark", vd);
        int vb2 = open(vdp, O_RDONLY);
        if (vb2 < 0) { close(vd); return 108; }
        close(vb2);
        /* fchdir(vdirfd) must move the guest cwd to the tracked directory, not
         * leave it behind because the host target is scratch */
        if (fchdir(vd) != 0) { close(vd); return 109; }
        char cwv[256];
        if (!getcwd(cwv, sizeof cwv) || strcmp(cwv, "/virt") != 0) {
            close(vd);
            return 110;
        }
        int vrel = open("b/bmark", O_RDONLY);
        if (vrel < 0) { close(vd); return 111; }
        close(vrel);
        close(vd);
        if (chdir("/work") != 0) return 112;
        /* /tmp resolves through an external FP_TMP_DIR (outside the rootfs);
         * the fd/N spelling must reach the same file as openat on that fd */
        int td = open("/tmp", O_RDONLY | O_DIRECTORY);
        if (td < 0) return 103;
        int tmf = openat(td, "fdn_chk", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (tmf < 0) { close(td); return 104; }
        close(tmf);
        char tdp[64];
        snprintf(tdp, sizeof tdp, "/proc/self/fd/%d/fdn_chk", td);
        int tmo = open(tdp, O_RDONLY);
        if (tmo < 0) { close(td); return 105; }
        close(tmo);
        close(td);
        /* /proc/self/fd/<N>/<rest> must resolve the descriptor in guest space */
        int mf = open("/work/marker_sub", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (mf < 0) return 86;
        close(mf);
        int wd = open("/work", O_RDONLY | O_DIRECTORY);
        if (wd < 0) return 87;
        char fdp[64];
        snprintf(fdp, sizeof fdp, "/proc/self/fd/%d/marker_sub", wd);
        int sub = open(fdp, O_RDONLY);
        if (sub < 0) { close(wd); return 88; }
        close(sub);
        close(wd);
        /* no-follow stat of the virtual root must look like a symlink */
        struct stat lst;
        if (fstatat(AT_FDCWD, "/proc/self/root", &lst, AT_SYMLINK_NOFOLLOW) != 0)
            return 80;
        if (!S_ISLNK(lst.st_mode)) return 81;
        if (lst.st_size != 1) return 92;          /* the target is "/" */
        if (lst.st_ino == 0 || lst.st_dev == 0) return 93;
        struct statx stx;
        if (syscall(SYS_statx, AT_FDCWD, "/proc/self/root", AT_SYMLINK_NOFOLLOW,
                    STATX_BASIC_STATS, &stx) != 0) return 94;
        if (!S_ISLNK(stx.stx_mode)) return 95;
        if ((stx.stx_mask & 0x31f) != 0x31f) return 96;
        if (stx.stx_size != 1 || stx.stx_ino == 0) return 97;
        /* an inherited dirfd outside the rootfs must not be reachable through
         * its /proc spelling either (fd 3 comes from the launcher) */
        int via = open("/proc/self/fd/3/.fp_host_marker", O_RDONLY);
        if (via >= 0) { close(via); return 82; }
        char tp[160];
        snprintf(tp, sizeof tp,
                 "/proc/self/task/%d/root/data/data/com.termux/files/home/.fp_host_marker",
                 (int)syscall(SYS_gettid));
        errno = 0;
        int ht = open(tp, O_PATH);
        if (ht >= 0) { close(ht); return 78; }
        if (errno != EACCES && errno != ENOENT) return 98;
        errno = 0;
        int ht2 = open("/proc/thread-self/root/data/data/com.termux/files/home/.fp_host_marker",
                       O_PATH);
        if (ht2 >= 0) { close(ht2); return 79; }
        if (errno != EACCES && errno != ENOENT) return 99;
        printf("PROCSELF_OK(%s)\n", t1);
        return 0;
    }

    /* 12. getdents64 with a tiny buffer must neither lose the synthetic bind
     *     entries nor loop forever. */
    if (argc > 1 && strcmp(argv[1], "dirents") == 0) {
        int dfd = open("/", O_RDONLY | O_DIRECTORY);
        if (dfd < 0) return 60;
        char b[64];
        int seen_dot = 0, seen_dev = 0, iters = 0;
        for (;;) {
            long r = syscall(SYS_getdents64, dfd, b, sizeof b);
            if (r < 0) return 61;
            if (r == 0) break;
            if (++iters > 20000) return 62;
            for (long off = 0; off < r;) {
                unsigned short reclen;
                memcpy(&reclen, b + off + 16, sizeof reclen);
                if (reclen < 24 || off + reclen > r) return 66;
                const char *name = b + off + 19;
                if (strcmp(name, ".") == 0) seen_dot = 1;
                if (strcmp(name, "dev") == 0) seen_dev = 1;
                off += reclen;
            }
        }
        close(dfd);
        if (!seen_dot || !seen_dev) return 63;
        printf("DIRENTS_OK\n");
        return 0;
    }

    /* 1. link2symlink + O_NOFOLLOW + renameat2(RENAME_NOREPLACE) */
    int fd = open("/work/edge_file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) return 10;
    write(fd, "DATA", 4);
    close(fd);
    unlink("/work/edge_link");
    if (link("/work/edge_file", "/work/edge_link") != 0) return 11;
    struct stat st;
    if (lstat("/work/edge_link", &st) != 0 || !S_ISREG(st.st_mode)) return 12;
    int nfd = open("/work/edge_link", O_RDONLY | O_NOFOLLOW);
    if (nfd < 0) return 13;
    close(nfd);
    unlink("/work/real_sym");
    if (symlink("/work/edge_file", "/work/real_sym") != 0) return 14;
    if (open("/work/real_sym", O_RDONLY | O_NOFOLLOW) >= 0 || errno != ELOOP) return 15;
    int sfd = open("/work/edge_staged", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (sfd < 0) return 16;
    close(sfd);
    if (syscall(SYS_renameat2, AT_FDCWD, "/work/edge_staged", AT_FDCWD, "/work/edge_link", RENAME_NOREPLACE) == 0 || errno != EEXIST)
        return 17;
    unlink("/work/edge_fresh");
    if (syscall(SYS_renameat2, AT_FDCWD, "/work/edge_staged", AT_FDCWD, "/work/edge_fresh", RENAME_NOREPLACE) != 0)
        return 18;

    /* 2. fcntl(F_DUPFD_CLOEXEC) g_dirfd_safe anti-aliasing */
    mkdir("/work/safe_d", 0755);
    int sd = open("/work/safe_d", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (sd < 0) return 20;
    int pd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pd < 0) return 21;
    close(sd);
    int fd2 = fcntl(pd, F_DUPFD_CLOEXEC, sd);
    if (fd2 < 0) return 22;
    struct stat pst;
    if (fstatat(fd2, "self/exe", &pst, 0) != 0) return 23;
    close(fd2);
    close(pd);

    /* 3. Multi-threaded fork() + setsid() + execve() lock safety */
    pthread_t th[4];
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, stat_hammer, NULL);
    for (int r = 0; r < 10; r++) {
        pid_t c = fork();
        if (c < 0) return 30;
        if (c == 0) {
            setsid();
            char *cargv[] = { "/work/rust_edges", "child", NULL };
            execve("/work/rust_edges", cargv, (char *[]){ NULL });
            _exit(127);
        }
        int wst = 0;
        waitpid(c, &wst, 0);
        if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 7) return 31;
    }
    g_stop = 1;
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);

    /* 4. openat2(O_NOFOLLOW) must unwrap link2symlink like openat does */
    {
        struct { unsigned long flags, mode, resolve; } how = { O_RDONLY | O_NOFOLLOW, 0, 0 };
        int of = (int)syscall(SYS_openat2, AT_FDCWD, "/work/edge_link", &how, sizeof(how));
        if (of < 0) return 60;
        close(of);
    }

    /* 5. sigprocmask(how, &m, &m) aliased set/oldset must still apply the mask */
    {
        sigset_t ss;
        sigemptyset(&ss);
        sigaddset(&ss, SIGUSR1);
        if (sigprocmask(SIG_BLOCK, &ss, &ss) != 0) return 61;
        sigset_t cur;
        if (sigprocmask(SIG_SETMASK, NULL, &cur) != 0) return 62;
        if (!sigismember(&cur, SIGUSR1)) return 63;
        sigemptyset(&ss);
        if (sigprocmask(SIG_SETMASK, &ss, NULL) != 0) return 64;
    }

    /* 7. dup3() onto a cached O_PATH dirfd (>= 8192) must not alias it */
    {
        struct stat st;
        for (int i = 0; i < 8; i++)
            if (stat("/work", &st) != 0) return 70;
        int nul = open("/dev/null", O_RDONLY);
        if (nul >= 0) {
            if (dup3(nul, 8192, 0) >= 0) {
                /* 8192 now refers to /dev/null, not to the cached /work dirfd */
                if (stat("/work", &st) != 0 || !S_ISDIR(st.st_mode)) return 71;
                for (int i = 0; i < 8; i++) {
                    int f = open("/work/rust_edges", O_RDONLY);
                    if (f < 0) return 72;
                    close(f);
                }
                close(8192);
            }
            close(nul);
        }
    }

    /* 8. svc-patch must not rewrite a MAP_SHARED executable file mapping */
    {
        int src = open("/work/rust_edges", O_RDONLY);
        if (src < 0) return 73;
        int dst = open("/work/shared_copy", O_RDWR | O_CREAT | O_TRUNC, 0755);
        if (dst < 0) { close(src); return 73; }
        char buf[8192];
        ssize_t n;
        while ((n = read(src, buf, sizeof buf)) > 0)
            if (write(dst, buf, (size_t)n) != n) { close(src); close(dst); return 73; }
        off_t fsz = lseek(dst, 0, SEEK_END);
        unsigned long sum1 = 0, sum2 = 0;
        for (off_t o = 0; o < fsz; o++) {
            unsigned char b;
            if (pread(dst, &b, 1, o) != 1) break;
            sum1 = sum1 * 131UL + b;
        }
        void *m = mmap(NULL, (size_t)fsz, PROT_READ | PROT_EXEC, MAP_SHARED, dst, 0);
        if (m == MAP_FAILED) { close(src); close(dst); return 74; }
        volatile unsigned char probe = ((volatile unsigned char *)m)[0];
        (void)probe;
        munmap(m, (size_t)fsz);
        for (off_t o = 0; o < fsz; o++) {
            unsigned char b;
            if (pread(dst, &b, 1, o) != 1) break;
            sum2 = sum2 * 131UL + b;
        }
        close(src);
        close(dst);
        if (sum1 != sum2) return 75;
    }

    /* 8b. mprotect(PROT_READ|PROT_EXEC) on a MAP_SHARED mapping must not patch it */
    {
        int dst = open("/work/shared_copy", O_RDWR);
        if (dst >= 0) {
            off_t fsz = lseek(dst, 0, SEEK_END);
            unsigned long b0 = 0, b1 = 0;
            void *m = mmap(NULL, (size_t)fsz, PROT_READ | PROT_WRITE, MAP_SHARED, dst, 0);
            if (m != MAP_FAILED) {
                for (off_t o = 0; o < fsz; o++) {
                    unsigned char b;
                    if (pread(dst, &b, 1, o) != 1) break;
                    b0 = b0 * 131UL + b;
                }
                if (mprotect(m, (size_t)fsz, PROT_READ | PROT_EXEC) != 0) {
                    close(dst);
                    return 76;
                }
                volatile unsigned char probe = ((volatile unsigned char *)m)[64];
                (void)probe;
                for (off_t o = 0; o < fsz; o++) {
                    unsigned char b;
                    if (pread(dst, &b, 1, o) != 1) break;
                    b1 = b1 * 131UL + b;
                }
                munmap(m, (size_t)fsz);
                close(dst);
                if (b0 != b1) return 77;
            } else {
                close(dst);
            }
        }
    }

    /* 10. vfork/posix_spawn must not leak a scratch slot per spawn */
    {
        char *cargv[] = { "/work/rust_edges", "child", NULL };
        for (int i = 0; i < 200; i++) {
            pid_t sp = vfork();
            if (sp < 0) return 80;
            if (sp == 0) {
                execve("/work/rust_edges", cargv, (char *[]){ NULL });
                _exit(127);
            }
            int wst = 0;
            if (waitpid(sp, &wst, 0) != sp) return 81;
            if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 7) return 82;
        }
        int f = open("/work", O_RDONLY | O_DIRECTORY);
        if (f < 0) return 83;
        close(f);
    }

    /* 9. clone() with an explicit child stack and no CLONE_VM */
    {
        char *stk = malloc(1u << 16);
        if (!stk) return 65;
        pid_t cp = clone(clone_stack_child, stk + (1u << 16), SIGCHLD, NULL);
        if (cp < 0) return 66;
        int wst = 0;
        if (waitpid(cp, &wst, 0) != cp || !WIFEXITED(wst) || WEXITSTATUS(wst) != 0) return 67;
        free(stk);
    }

    /* 13. clone() with an explicit stack below 4 GiB stays native */
    {
        void *low = mmap((void *)0x20000000UL, 1u << 16, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (low == MAP_FAILED) return 55;
        pid_t cp = clone(clone_lowstack_child, (char *)low + (1u << 16), SIGCHLD,
                         (void *)0x1234);
        if (cp < 0) return 56;
        int wst = 0;
        if (waitpid(cp, &wst, 0) != cp || !WIFEXITED(wst) || WEXITSTATUS(wst) != 0) return 57;
        munmap(low, 1u << 16);
    }

    printf("RUST_EDGES_OK\n");
    return 0;
}
EOF
clang -O2 -pthread "$TD/rust_edges.c" -o "$TD/root/work/rust_edges"
out=$("$FP" -0 -L -r "$TD/root" "${BINDS[@]}" -w /work /work/rust_edges)
[ "$out" = "RUST_EDGES_OK" ] || fail "rust_edges got: $out"
pass "l2s O_NOFOLLOW + renameat2(RENAME_NOREPLACE) + fcntl(F_DUPFD) + MT fork+setsid+execve"

echo HOST > "$HOME/.fp_host_marker"
printf 'HOSTSTDIN\n' > "$TD/host_stdin"
mkdir -p "$TD/apktmp"
printf x > "$TD/root/work/bmark"
out=$(FP_TMP_DIR="$TD/apktmp" "$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -b "$TD/root/work:/virt/b" -w /work /work/rust_edges procself 3<"$HOME" <"$TD/host_stdin")
rm -f "$HOME/.fp_host_marker"
case "$out" in PROCSELF_OK*) ;; *) fail "zero-bind /proc/self check got: $out (rc=$?)" ;; esac
out=$("$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -w /work /work/rust_edges dirents)
[ "$out" = "DIRENTS_OK" ] || fail "tiny-buffer getdents got: $out"
out=$("$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -b "$TD/root/work:/virt/b" -w /work /work/rust_edges dupdir)
[ "$out" = "DUPDIR_OK" ] || fail "dup of synthetic dir got: $out"
out=$("$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -b "$TD/root/work:/virt/b" -w /work /work/rust_edges fdzero)
[ "$out" = "FDZERO_OK" ] || fail "synthetic dir as fd 0 got: $out"
out=$("$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -w /work /work/rust_edges vrootfork)
[ "$out" = "VROOTFORK_OK" ] || fail "chroot+fork virtual root got: $out"
out=$("$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -b "$TD/root/work:/virt/b" -w /work /work/rust_edges stalevdir)
[ "$out" = "STALEVIR_OK" ] || fail "closed tracked dir reuse got: $out"
out=$(FP_TMP_DIR="$TD/root/tmp" "$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -w /work /work/rust_edges evilelf)
[ "$out" = "EVILELF_OK" ] || fail "crafted ELF headers got: $out"
out=$("$FP" -0 -r "$TD/root" "${ZEROBINDS[@]}" -w /work /work/rust_edges forkchdir)
[ "$out" = "FORKCHDIR_OK" ] || fail "fork during chdir got: $out"
pass "zero-bind /proc/self/<sub> + tiny-buffer getdents + low-stack clone"

echo "=== [3b/6] Credentials, blocked syscalls, sockets, loader/preload ==="
cat > "$TD/prog.c" << 'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

extern long __readlink_chk(const char *, char *, size_t, size_t);
extern long __readlinkat_chk(int, const char *, char *, size_t, size_t);
extern char *__getcwd_chk(char *, size_t, size_t);

static void die(const char *msg) {
    fprintf(stderr, "ASSERT FAIL: %s (errno=%d)\n", msg, errno);
    exit(1);
}
static void check(int cond, const char *msg) { if (!cond) die(msg); }

/* n bytes ending exactly at a PROT_NONE page: any overrun faults instead of
 * silently corrupting the heap. */
static void *guard_end(size_t n) {
    long pg = sysconf(_SC_PAGESIZE);
    char *p = mmap(NULL, (size_t)pg * 2, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) die("mmap guard");
    if (mprotect(p + pg, (size_t)pg, PROT_NONE) != 0) die("mprotect guard");
    return p + pg - n;
}

static void unix_addr(struct sockaddr_un *a, const char *path) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    check(strlen(path) < sizeof a->sun_path, "unix path fits");
    strcpy(a->sun_path, path);
}

static void blocked_one(const char *name, long nr, long a0, long a1, long a2,
                        long a3, long a4, long a5) {
    errno = 0;
    long r = syscall(nr, a0, a1, a2, a3, a4, a5);
    if (r != -1 || (errno != ENOSYS && errno != EPERM)) {
        char sb[2048];
        int seccomp = -1, fd = open("/proc/self/status", O_RDONLY);
        if (fd >= 0) {
            ssize_t n = read(fd, sb, sizeof(sb) - 1);
            close(fd);
            if (n > 0) {
                sb[n] = 0;
                char *q = strstr(sb, "Seccomp:");
                if (q) seccomp = atoi(q + 8);
            }
        }
        fprintf(stderr, "%s not fail-closed: r=%ld errno=%d seccomp=%d\n",
                name, r, errno, seccomp);
        exit(1);
    }
}

static int mode_blocked(void) {
    blocked_one("io_uring_setup", SYS_io_uring_setup, 1, 0, 0, 0, 0, 0);
    blocked_one("open_by_handle_at", SYS_open_by_handle_at, -100, 0, 0, 0, 0, 0);
    blocked_one("mount", SYS_mount, 0, 0, 0, 0, 0, 0);
    blocked_one("unshare", SYS_unshare, CLONE_NEWNS, 0, 0, 0, 0, 0);
    blocked_one("setns", SYS_setns, -1, 0, 0, 0, 0, 0);
    blocked_one("fanotify_mark", SYS_fanotify_mark, -1, 0, 0, -1, 0, 0);
    printf("BLOCKED_OK\n");
    return 0;
}

static int mode_ids(void) {
    printf("IDS=%u:%u:%u:%u\n", (unsigned)getuid(), (unsigned)geteuid(),
           (unsigned)getgid(), (unsigned)getegid());
    check(seteuid(1000) == 0, "seteuid(1000)");
    check(setresuid((uid_t)-1, 1000, (uid_t)-1) == 0, "setresuid euid=1000");
    check(geteuid() == 1000, "euid is 1000");
    errno = 0;
    check(getgroups(-1, NULL) == -1 && errno == EINVAL, "getgroups(-1) EINVAL");
    errno = 0;
    check(syscall(SYS_getgroups, 0xffffffffUL, NULL) == -1 && errno == EINVAL,
          "getgroups(0xffffffff) EINVAL");
    errno = 0;
    check(getgroups(1, NULL) == -1 && errno == EFAULT, "getgroups(1,NULL) EFAULT");
    check(getgroups(0, NULL) == 1, "getgroups(0,NULL) count");
    errno = 0;
    check(fchown(-1, 0, 0) == -1 && errno == EBADF, "fchown(-1) EBADF");
    errno = 0;
    check(fchdir(-1) == -1 && errno == EBADF, "fchdir(-1) EBADF");
    uid_t r, e, s;
    check(getresuid(&r, &e, &s) == 0, "getresuid");
    errno = 0;
    check(syscall(SYS_getresuid, NULL, NULL, NULL) == -1 && errno == EFAULT,
          "getresuid(NULL) EFAULT");
    check(dup2(1, 1) == 1, "dup2(fd,fd)");
    errno = 0;
    check(dup2(999, 999) == -1 && errno == EBADF, "dup2(bad,bad) EBADF");
    printf("IDS_OK\n");
    return 0;
}

static int mode_chroot_denied(void) {
    errno = 0;
    check(chroot("/work") == -1 && errno == EPERM, "chroot denied as non-root");
    printf("CHROOT_DENIED_OK\n");
    return 0;
}

static int mode_chroot_root(void) {
    check(chroot("/work") == 0, "chroot /work as root");
    char cwd[64];
    check(getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, "/") == 0,
          "cwd is / after chroot");
    int f = open("/hello.txt", O_RDONLY);
    check(f >= 0, "open under virtual root");
    char b[16] = {0};
    check(read(f, b, 5) == 5 && memcmp(b, "HELLO", 5) == 0, "read under chroot");
    errno = 0;
    check(open("/proc/1/root/etc/hosts", O_RDONLY) == -1 && errno != 0,
          "proc/1/root blocked under chroot");
    close(f);
    printf("CHROOT_ROOT_OK\n");
    return 0;
}

static int mode_paths(void) {
    int dev = open("/dev", O_PATH | O_DIRECTORY);
    check(dev >= 0, "open /dev O_PATH");
    int nul = openat(dev, "null", O_RDONLY);
    check(nul >= 0, "openat(dev_fd, null)");
    close(nul);
    errno = 0;
    const char *hm = getenv("FP_HOST_MARKER");
    check(hm != NULL, "FP_HOST_MARKER set");
    int esc = openat(dev, hm, O_RDONLY);
    if (esc >= 0) { close(esc); die("dev dirfd escaped the guest root"); }
    close(dev);

    int wd = open("/work", O_PATH | O_DIRECTORY | O_NOFOLLOW);
    check(wd >= 0, "open /work O_PATH");
    char wfp[64], lb[512];
    snprintf(wfp, sizeof wfp, "/proc/self/fd/%d", wd);
    ssize_t wn = readlinkat(AT_FDCWD, wfp, lb, sizeof lb - 1);
    check(wn > 0, "readlinkat(/proc/self/fd/wd)");
    lb[wn] = '\0';
    check(strcmp(lb, "/work") == 0, "proc/self/fd readlink is guest name");
    close(wd);

    int sfd = open("/work/emp_host_link", O_PATH | O_NOFOLLOW);
    check(sfd >= 0, "open /work/emp_host_link O_PATH|O_NOFOLLOW");
    ssize_t n = readlinkat(sfd, "", lb, sizeof lb - 1);
    check(n > 0, "readlinkat(empty path)");
    lb[n] = '\0';
    check(strcmp(lb, "/work/fd_payload") == 0, "empty-path readlink is guest name");
    errno = 0;
    check(readlinkat(AT_FDCWD, "/proc/self/exe", lb, 0) == -1 && errno == EINVAL,
          "readlinkat(bufsz=0) EINVAL");
    int cfd = creat("/work/creat_file", 0600);
    check(cfd >= 0, "creat()");
    close(cfd);
#ifndef O_TMPFILE
#define O_TMPFILE (020000000 | O_DIRECTORY)
#endif
    int tf = open("/work", O_TMPFILE | O_RDWR, 0600);
    check(tf >= 0, "open O_TMPFILE");
    char tdb[256];
    errno = 0;
    check(syscall(SYS_getdents64, tf, tdb, sizeof tdb) == -1 && errno == ENOTDIR,
          "O_TMPFILE not registered as dirfd");
    errno = 0;
    check(syscall(SYS_linkat, tf, "", AT_FDCWD, NULL, AT_EMPTY_PATH) == -1 && errno == EFAULT,
          "linkat(AT_EMPTY_PATH) translates dst");
    close(tf);
    errno = 0;
    check(open("/vp_parent", O_TMPFILE | O_RDWR, 0600) == -1 && errno == ENOENT,
          "O_TMPFILE does not trigger virtual-bind-parent fallback");
    close(sfd);
    int m = open("/proc/mounts", O_RDONLY);
    check(m >= 0, "open /proc/mounts");
    char mb[64];
    check(read(m, mb, sizeof mb) > 0, "read /proc/mounts");
    close(m);
    int t = open("/proc/net/tcp", O_RDONLY);
    if (t >= 0) close(t);
    else check(errno == EACCES || errno == EPERM,
               "/proc/net/tcp forwarded (not ENOENT)");
    printf("PATHS_OK\n");
    return 0;
}

static int mode_sock(void) {
    /* SCM_RIGHTS: a received fd that lands on a number still carrying a stale
     * tracked-dir identity must stop looking like that directory. */
    int sv[2];
    check(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0, "socketpair");
    int payload = open("/work/fd_payload", O_RDONLY);
    check(payload >= 0, "open payload");
    int probe = open("/dev/null", O_RDONLY);
    check(probe >= 0, "probe free fd");
    close(probe);
    int stale = open("/", O_RDONLY | O_DIRECTORY);
    check(stale == probe, "root dir reuses lowest fd");
    close(stale);   /* native close leaves the vdir slot behind */

    char byte = 'F', got_byte = 0;
    struct iovec iov = { &byte, 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct msghdr sm;
    memset(&sm, 0, sizeof sm);
    sm.msg_iov = &iov;
    sm.msg_iovlen = 1;
    sm.msg_control = cbuf;
    sm.msg_controllen = sizeof cbuf;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&sm);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &payload, sizeof payload);
    check(sendmsg(sv[0], &sm, 0) == 1, "sendmsg SCM_RIGHTS");

    struct iovec riov = { &got_byte, 1 };
    char rcbuf[CMSG_SPACE(sizeof(int))];
    memset(rcbuf, 0, sizeof rcbuf);
    struct msghdr rm;
    memset(&rm, 0, sizeof rm);
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = rcbuf;
    rm.msg_controllen = sizeof rcbuf;
    check(recvmsg(sv[1], &rm, 0) == 1, "recvmsg SCM_RIGHTS");
    check(got_byte == 'F', "SCM_RIGHTS payload");
    int got = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&rm); c; c = CMSG_NXTHDR(&rm, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
            memcpy(&got, CMSG_DATA(c), sizeof got);
    check(got >= 0, "received rights fd");
    check(got == probe, "SCM_RIGHTS fd reused the stale slot");
    struct stat st;
    check(fstat(got, &st) == 0 && S_ISREG(st.st_mode), "received fd is a file");
    char fdp[64], link[256];
    snprintf(fdp, sizeof fdp, "/proc/self/fd/%d", got);
    ssize_t ln = readlink(fdp, link, sizeof link - 1);
    check(ln > 0, "readlink received fd");
    link[ln] = '\0';
    check(strcmp(link, "/work/fd_payload") == 0, "received fd guest readlink");
    char dbuf[256];
    errno = 0;
    long dr = syscall(SYS_getdents64, got, dbuf, sizeof dbuf);
    check(dr == -1 && errno == ENOTDIR, "stale vdir identity forgotten");
    int d1 = socket(AF_UNIX, SOCK_DGRAM, 0), d2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    check(d1 >= 0 && d2 >= 0, "dgram sockets");
    struct sockaddr_un da1, da2, dpeer;
    unix_addr(&da1, "/tmp/fp_gs_d1.sock");
    unix_addr(&da2, "/short/fp_gs_d2.sock");
    unlink(da1.sun_path); unlink(da2.sun_path);
    check(bind(d1, (struct sockaddr *)&da1, sizeof da1) == 0 &&
          bind(d2, (struct sockaddr *)&da2, sizeof da2) == 0, "bind dgram");
    check(sendto(d2, "D", 1, 0, (struct sockaddr *)&da1, sizeof da1) == 1, "sendto dgram");
    memset(&dpeer, 0xaa, sizeof dpeer);
    socklen_t dlen = sizeof dpeer;
    char dg_ch = 0;
    check(recvfrom(d1, &dg_ch, 1, 0, (struct sockaddr *)&dpeer, &dlen) == 1 &&
          strcmp(dpeer.sun_path, "/short/fp_gs_d2.sock") == 0, "recvfrom AF_UNIX guest path");
    int dp[2];
    check(socketpair(AF_UNIX, SOCK_DGRAM, 0, dp) == 0, "dgram socketpair");
    check(send(dp[0], "S", 1, 0) == 1, "send dgram socketpair");
    memset(&dpeer, 0x55, sizeof dpeer);
    dlen = sizeof dpeer;
    check(recvfrom(dp[1], &dg_ch, 1, 0, (struct sockaddr *)&dpeer, &dlen) == 1,
          "recvfrom connected socketpair");
    close(dp[0]); close(dp[1]); close(d1); close(d2);
    unlink(da1.sun_path); unlink(da2.sun_path);
    close(got); close(payload); close(sv[0]); close(sv[1]);

    /* accept4 with a 4-byte sockaddr buffer against a guard page. */
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    check(srv >= 0, "stream socket");
    struct sockaddr_un sa;
    unix_addr(&sa, "/tmp/fp_acc_srv.sock");
    unlink("/tmp/fp_acc_srv.sock");
    check(bind(srv, (void *)&sa, sizeof sa) == 0, "bind long stream server");
    check(listen(srv, 2) == 0, "listen");
    int cli = socket(AF_UNIX, SOCK_STREAM, 0);
    check(cli >= 0, "client socket");
    struct sockaddr_un ca;
    unix_addr(&ca, "/short/fp_acc_cli.sock");
    unlink("/short/fp_acc_cli.sock");
    check(bind(cli, (void *)&ca, sizeof ca) == 0, "bind client");
    check(connect(cli, (void *)&sa, sizeof sa) == 0, "connect");
    char *small = guard_end(4);
    socklen_t alen = 4;
    int acc = accept4(srv, (struct sockaddr *)small, &alen, SOCK_CLOEXEC);
    check(acc >= 0, "accept4 with small addr");
    check(alen == (socklen_t)(2 + strlen("/short/fp_acc_cli.sock") + 1),
          "accept4 guest addrlen");
    check((fcntl(acc, F_GETFD) & FD_CLOEXEC) != 0, "accept4 CLOEXEC");
    close(acc); close(cli); close(srv);

    /* recvmsg name detranslation and a 4-byte name buffer against a guard. */
    int ds = socket(AF_UNIX, SOCK_DGRAM, 0);
    check(ds >= 0, "dgram server");
    struct sockaddr_un dsa;
    unix_addr(&dsa, "/tmp/fp_dg_srv.sock");
    unlink("/tmp/fp_dg_srv.sock");
    check(bind(ds, (void *)&dsa, sizeof dsa) == 0, "bind dgram server");
    int dc = socket(AF_UNIX, SOCK_DGRAM, 0);
    check(dc >= 0, "dgram client");
    struct sockaddr_un dca;
    unix_addr(&dca, "/short/fp_dg_cli.sock");
    unlink("/short/fp_dg_cli.sock");
    check(bind(dc, (void *)&dca, sizeof dca) == 0, "bind dgram client");
    check(sendto(dc, "Q", 1, 0, (void *)&dsa, sizeof dsa) == 1, "sendto");
    char q[4] = {0};
    struct sockaddr_un peer;
    memset(&peer, 0, sizeof peer);
    struct iovec qi = { q, 1 };
    struct msghdr qm;
    memset(&qm, 0, sizeof qm);
    qm.msg_iov = &qi;
    qm.msg_iovlen = 1;
    qm.msg_name = &peer;
    qm.msg_namelen = sizeof peer;
    check(recvmsg(ds, &qm, 0) == 1 && q[0] == 'Q', "recvmsg name");
    check(qm.msg_namelen == (socklen_t)(2 + strlen("/short/fp_dg_cli.sock") + 1),
          "recvmsg guest namelen");
    check(strcmp(peer.sun_path, "/short/fp_dg_cli.sock") == 0,
          "recvmsg guest path");
    check(sendto(dc, "R", 1, 0, (void *)&dsa, sizeof dsa) == 1, "sendto small");
    char *small2 = guard_end(4);
    q[0] = 0;
    qm.msg_name = small2;
    qm.msg_namelen = 4;
    errno = 0;
    check(recvmsg(ds, &qm, 0) == 1 && q[0] == 'R', "recvmsg small ncap");
    check(qm.msg_namelen >= 4 && qm.msg_namelen <= sizeof(struct sockaddr_un),
          "small ncap length sane");
    check(((struct sockaddr_un *)small2)->sun_family == AF_UNIX,
          "small ncap family");
    close(dc); close(ds);
    printf("SOCK_OK\n");
    return 0;
}

static int mode_chk(void) {
    char b[256];
    long n = __readlink_chk("/proc/self/exe", b, sizeof b - 1, sizeof b);
    check(n > 0, "__readlink_chk");
    b[n] = '\0';
    check(b[0] == '/' && strstr(b, "prog") != NULL, "chk exe guest path");
    long n2 = __readlinkat_chk(AT_FDCWD, "/proc/self/cwd", b, sizeof b - 1,
                               sizeof b);
    check(n2 > 0, "__readlinkat_chk");
    b[n2] = '\0';
    check(strcmp(b, "/work") == 0, "chk cwd guest path");
    char *c = __getcwd_chk(b, sizeof b, sizeof b);
    check(c != NULL && strcmp(c, "/work") == 0, "__getcwd_chk");
    printf("CHK_OK\n");
    return 0;
}

static int mode_execmarker(void) {
    printf("REL_PATH_OK\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "blocked") == 0) return mode_blocked();
    if (strcmp(argv[1], "ids") == 0) return mode_ids();
    if (strcmp(argv[1], "chroot_denied") == 0) return mode_chroot_denied();
    if (strcmp(argv[1], "chroot_root") == 0) return mode_chroot_root();
    if (strcmp(argv[1], "paths") == 0) return mode_paths();
    if (strcmp(argv[1], "sock") == 0) return mode_sock();
    if (strcmp(argv[1], "chk") == 0) return mode_chk();
    if (strcmp(argv[1], "execmarker") == 0) return mode_execmarker();
    return 2;
}
EOF
clang -O2 -D_FORTIFY_SOURCE=2 "$TD/prog.c" -o "$TD/root/work/prog"
echo "HELLO" > "$TD/root/work/hello.txt"
printf 'FDPAYLOAD\n' > "$TD/root/work/fd_payload"
ln -sf "$TD/root/work/fd_payload" "$TD/root/work/emp_host_link"
LONGDIR="$TD/$(printf 'x%.0s' {1..80})"
SHORTDIR="$TD/short"
mkdir -p "$LONGDIR" "$SHORTDIR" "$TD/vp_dir"
HM=$(mktemp "$HOME/.fp_host_marker.XXXXXX")
echo HOST > "$HM"
FPB=("$FP" -r "$TD/root" "${BINDS[@]}" \
     -b "$LONGDIR:/tmp" -b "$SHORTDIR:/short" -b "$TD/vp_dir:/vp_parent/child" -w /work)

out=$(FP_TMP_DIR="$TD/root/tmp" "${FPB[@]}" -0 /work/prog blocked)
[ "$out" = "BLOCKED_OK" ] || fail "blocked syscalls got: $out"
out=$(FP_TMP_DIR="$TD/root/tmp" "${FPB[@]}" -0 --no-svc-patch /work/prog blocked)
[ "$out" = "BLOCKED_OK" ] || fail "blocked syscalls (SIGSYS) got: $out"

out=$("${FPB[@]}" -0 /work/prog ids)
case "$out" in "IDS=0:0:0:0"*IDS_OK) ;; *) fail "root ids got: $out" ;; esac
out=$("${FPB[@]}" -i 1000:2000 /work/prog ids)
case "$out" in "IDS=1000:1000:2000:2000"*IDS_OK) ;; *) fail "change-id ids got: $out" ;; esac

out=$("${FPB[@]}" -i 1000:2000 /work/prog chroot_denied)
[ "$out" = "CHROOT_DENIED_OK" ] || fail "chroot non-root got: $out"
out=$("${FPB[@]}" -0 /work/prog chroot_root)
[ "$out" = "CHROOT_ROOT_OK" ] || fail "chroot root got: $out"

out=$(FP_HOST_MARKER="..${HM}" "${FPB[@]}" -0 /work/prog paths)
[ "$out" = "PATHS_OK" ] || fail "dirfd/readlink/proc got: $out"
out=$("${FPB[@]}" -0 /work/prog sock)
[ "$out" = "SOCK_OK" ] || fail "socket syscalls got: $out"

out=$("${FPB[@]}" -0 /work/prog chk)
[ "$out" = "CHK_OK" ] || fail "fortify chk symbols got: $out"


# Zero-bind compat chdir (/proc, /dev/shm, /linkerconfig) & >16 synthetic child binds
ZROOT="$TD/zroot"
mkdir -p "$ZROOT/work" "$ZROOT/tmp"
cp "$TD/root/work/prog" "$ZROOT/work/prog"
out=$(env -i PATH="$PREFIX/bin:/system/bin" "$FP" -r "$ZROOT" "${LIBBINDS[@]}" -w /work \
  "$PREFIX/bin/sh" -c 'cd /proc && cd /dev/shm && cd /linkerconfig && echo ZERO_BIND_CHDIR_OK')
[ "$out" = "ZERO_BIND_CHDIR_OK" ] || fail "zero-bind chdir got: $out"

BIND20=()
for n in $(seq -w 1 20); do
  BIND20+=(-b "$SHORTDIR:/vp20/d$n")
done
cnt=$("$FP" -r "$ZROOT" "${BIND20[@]}" "${LIBBINDS[@]}" -w / \
  "$PREFIX/bin/ls" -1 /vp20 | wc -l)
[ "$cnt" = "20" ] || fail "20 synthetic child binds count got: $cnt"

# Over-long #! shebang (>255 bytes) must fail with ENOEXEC (non-zero exit), not truncate
printf '#!/%0260d/sh\n' 0 > "$ZROOT/work/long_shebang"
chmod +x "$ZROOT/work/long_shebang"
if "$FP" -r "$ZROOT" -w /work /work/long_shebang >/dev/null 2>&1; then
  fail "over-long shebang unexpectedly succeeded"
fi

# link2symlink hides .fp.l2s.* in getdents64 and cleans orphan .fp.l2s.* on rmdir
out=$("$FP" -0 -L -r "$ZROOT" "${LIBBINDS[@]}" -w /work \
  "$PREFIX/bin/sh" -c '
    set -e
    mkdir -p /work/l2sd
    echo X > /work/l2sd/a
    ln /work/l2sd/a /work/l2sd/b
    if ls -la /work/l2sd | grep -q "\.fp\.l2s\."; then exit 1; fi
    rm /work/l2sd/a /work/l2sd/b
    rmdir /work/l2sd
    echo L2S_CLEAN_OK
  ')
[ "$out" = "L2S_CLEAN_OK" ] || fail "l2s getdents/rmdir got: $out"

out=$(cd "$TD" && env -i PATH=. FP_TMP_DIR="$TD/root/tmp" "$FP" -r "$TD/root" \
  "${BINDS[@]}" \
  -b "$LONGDIR:/tmp" -b "$SHORTDIR:/short" -w /work prog execmarker)
[ "$out" = "REL_PATH_OK" ] || fail "relative PATH=. execve got: $out"
pass "creds/fds + blocked syscalls + accept4/recvmsg + relative PATH + fortify chk"

