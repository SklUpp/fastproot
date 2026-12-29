
cat > "$TD/edge.c" << 'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void assert_true(int cond, const char *msg) {
    if (!cond) { fprintf(stderr, "ASSERT FAIL: %s (errno=%d)\n", msg, errno); exit(1); }
}


int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--child-null-env") == 0) {
        printf("NULL_ENV_CHILD_OK\n");
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "--child-many-args") == 0) {
        assert_true(argc == 352 && strcmp(argv[351], "arg349") == 0, "350+ argv preserved");
        char *nargv[] = { "/work/edge", "--child-null-env", NULL };
        syscall(SYS_execve, "/work/edge", nargv, NULL);
        return 2;
    }
    char cwd[PATH_MAX];
    assert_true(getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, "/work") == 0, "initial cwd /work");

    /* Nested bind mount precedence */
    char buf[64] = {0};
    int fd = open("/opt/tag.txt", O_RDONLY);
    assert_true(fd >= 0 && read(fd, buf, sizeof(buf) - 1) > 0, "read /opt/tag.txt");
    close(fd);
    assert_true(strncmp(buf, "FROM_OPT", 8) == 0, "outer bind /opt");

    memset(buf, 0, sizeof(buf));
    fd = open("/opt/sub/tag.txt", O_RDONLY);
    assert_true(fd >= 0 && read(fd, buf, sizeof(buf) - 1) > 0, "read /opt/sub/tag.txt");
    close(fd);
    assert_true(strncmp(buf, "FROM_SUB", 8) == 0, "inner nested bind /opt/sub");

    /* Mountpoint unlink/rename must return EBUSY */
    errno = 0;
    assert_true(unlink("/opt") == -1 && errno == EBUSY, "unlink mountpoint EBUSY");
    errno = 0;
    assert_true(rename("/opt", "/opt2") == -1 && errno == EBUSY, "rename mountpoint EBUSY");

    /* Root escape clamping */
    struct stat st;
    assert_true(stat("/../../../../etc_file", &st) == 0, "root escape clamp");

    /* Symlink ELOOP */
    assert_true(symlink("/work/loop_b", "/work/loop_a") == 0, "symlink loop_a");
    assert_true(symlink("/work/loop_a", "/work/loop_b") == 0, "symlink loop_b");
    errno = 0;
    assert_true(stat("/work/loop_a", &st) == -1 && errno == ELOOP, "ELOOP detected");

    /* Symlink to guest absolute path + openat O_NOFOLLOW fallback */
    assert_true(symlink("/etc_file", "/work/abs_link") == 0, "symlink abs_link");
    memset(buf, 0, sizeof(buf));
    fd = open("/work/abs_link", O_RDONLY);
    assert_true(fd >= 0 && read(fd, buf, sizeof(buf) - 1) > 0, "open guest abs symlink");
    close(fd);
    assert_true(strncmp(buf, "ROOT_ETC", 8) == 0, "guest abs symlink content");

    errno = 0;
    assert_true(open("/work/abs_link", O_RDONLY | O_NOFOLLOW) == -1 && errno == ELOOP, "O_NOFOLLOW ELOOP");

    /* Relative clean path fastpath + ENOENT fastpath */
    errno = 0;
    assert_true(stat("nonexistent_file_123", &st) == -1 && errno == ENOENT, "relative ENOENT");
    assert_true(stat("abs_link", &st) == 0, "relative symlink stat");

    /* /proc/self/{exe,root,cwd,fd} */
    char rl[PATH_MAX] = {0};
    ssize_t rn = readlink("/proc/self/exe", rl, sizeof(rl) - 1);
    assert_true(rn > 0, "/proc/self/exe");
    rl[rn] = '\0';
    assert_true(strcmp(rl, "/work/edge") == 0, "/proc/self/exe == /work/edge");

    rn = readlink("/proc/self/cwd", rl, sizeof(rl) - 1);
    assert_true(rn > 0, "/proc/self/cwd");
    rl[rn] = '\0';
    assert_true(strcmp(rl, "/work") == 0, "/proc/self/cwd == /work");

    fd = open("/etc_file", O_RDONLY);
    assert_true(fd >= 0, "open /etc_file for /proc/self/fd");
    char fdp[64];
    snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", fd);
    rn = readlink(fdp, rl, sizeof(rl) - 1);
    close(fd);
    assert_true(rn > 0, "/proc/self/fd readlink");
    rl[rn] = '\0';
    assert_true(strcmp(rl, "/etc_file") == 0, "/proc/self/fd detranslation");

    /* fchdir + chdir */
    int dfd = open("/opt/sub", O_RDONLY | O_DIRECTORY);
    assert_true(dfd >= 0 && fchdir(dfd) == 0, "fchdir /opt/sub");
    close(dfd);
    assert_true(getcwd(cwd, sizeof(cwd)) != NULL && strcmp(cwd, "/opt/sub") == 0, "cwd after fchdir");
    assert_true(chdir("/work") == 0, "chdir back to /work");

    /* Clean guest environ (no __FP_* / FP_CFG_* leak) */
    for (char **e = environ; e && *e; e++) {
        assert_true(strncmp(*e, "__FP_", 5) != 0 && strncmp(*e, "FP_CFG_", 7) != 0,
                    "no internal fastproot env vars in guest");
    }

    /* PR_GET_SECCOMP virtualized as 0 */
    assert_true(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 0, "PR_GET_SECCOMP == 0");

    /* futimens(fd, NULL) + utimensat(AT_FDCWD, path, NULL, 0) */
    int tfd = open("/work/utime_t", O_CREAT | O_RDWR | O_TRUNC, 0644);
    assert_true(tfd >= 0 && futimens(tfd, NULL) == 0, "futimens");
    close(tfd);
    assert_true(utimensat(AT_FDCWD, "/work/utime_t", NULL, 0) == 0, "utimensat path");
    unlink("/work/utime_t");

    /* close_range safety against O_PATH dirfd cache + <5.9 emulation */
    register long x0 __asm__("x0") = 500;
    register long x1 __asm__("x1") = 10000;
    register long x2 __asm__("x2") = 0;
    register long x8 __asm__("x8") = 436;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    assert_true(x0 == 0, "close_range returns 0");
    assert_true(stat("/etc_file", &st) == 0, "stat after close_range");
    /* link2symlink: link + unlink(src) + lstat(dst) + open(dst) */
    int lfd = open("/work/lsrc", O_CREAT | O_RDWR | O_TRUNC, 0644);
    assert_true(lfd >= 0 && write(lfd, "L2S_OK", 6) == 6, "write lsrc");
    close(lfd);
    unlink("/work/ldst");
    assert_true(link("/work/lsrc", "/work/ldst") == 0, "link lsrc -> ldst");
    assert_true(unlink("/work/lsrc") == 0, "unlink lsrc");
    assert_true(lstat("/work/ldst", &st) == 0 && S_ISREG(st.st_mode), "lstat ldst S_ISREG");
    char lbuf[16] = {0};
    lfd = open("/work/ldst", O_RDONLY);
    assert_true(lfd >= 0 && read(lfd, lbuf, 6) == 6 && strcmp(lbuf, "L2S_OK") == 0, "read ldst");
    close(lfd);
    unlink("/work/ldst");

    /* 350-argument execve -> chroot -> NULL envp chain */
    char *margv[354];
    char abuf[350][12];
    margv[0] = "/work/edge";
    margv[1] = "--child-many-args";
    for (int i = 0; i < 350; i++) {
        snprintf(abuf[i], sizeof(abuf[i]), "arg%d", i);
        margv[2 + i] = abuf[i];
    }
    margv[352] = NULL;
    execv("/work/edge", margv);
    return 2;
}
EOF
clang -O2 "$TD/edge.c" -o "$TD/root/work/edge"
cat > "$TD/chroot_exec.c" << 'EOF'
static long sc3(long n, long a, long b, long c) {
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}
static long sc4(long n, long a, long b, long c, long d) {
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}
void _start(void) {
    char cwd[64];
    long n = sc3(17 /* getcwd */, (long)cwd, sizeof(cwd), 0);
    if (n == 2 && cwd[0] == '/' && cwd[1] == '\0') {
        /* Inside the chroot there is no /proc mounted: the lookup must fail with
         * ENOENT instead of leaking the host root prefix. */
        char lc[64];
        long mc = sc4(78 /* readlinkat */, -100, (long)"/proc/self/cwd", (long)lc, sizeof(lc));
        if (mc != -2) sc3(94, 21, 0, 0);
        sc3(64 /* write */, 1, (long)"CHROOT_EXEC_OK\n", 15);
        sc3(94, 0, 0, 0);
    }
    if (sc3(51 /* chroot */, (long)"/work", 0, 0) != 0) sc3(94, 12, 0, 0);
    const char *av[] = { "/chroot_exec", 0 };
    char *ev[] = { 0 };
    long er = sc3(221 /* execve */, (long)"/chroot_exec", (long)av, (long)ev);
    char msg[32] = "CHROOT_EXEC_ERR=??\n";
    msg[16] = (char)('0' + ((-er) / 10) % 10);
    msg[17] = (char)('0' + ((-er) % 10));
    sc3(64 /* write */, 1, (long)msg, 19);
    sc3(94, 13, 0, 0);
}
EOF
# Keep this a plain static ET_EXEC: a bare -nostdlib ET_DYN has no startup
# relocation code (real static PIE, e.g. glibc ldconfig, self-relocates).
clang -O2 -nostdlib -static -fno-pie -no-pie "$TD/chroot_exec.c" -o "$TD/root/work/chroot_exec"
for mode in "" "--no-svc-patch"; do
  # Keep the status: `out=$(...)` under `set -e` would abort silently.
  if out=$("$FP" -0 -L $mode -r "$TD/root" "${BINDS[@]}" \
        -b "$TD/bind_opt:/opt" -b "$TD/bind_sub:/opt/sub" -w /work /work/edge); then :; else
    rc=$?
    printf 'edge run failed rc=%s out=%q\n' "$rc" "$out" >&2
    fail "edge test ($mode) exited $rc"
  fi
  [ "$out" = "NULL_ENV_CHILD_OK" ] || fail "edge test ($mode) got: $out"
  trace=()
  [ "${FP_CHROOT_STRACE:-0}" = 1 ] && trace=(strace -f -s 200 -o "$TD/chroot.strace"
    -e trace=execve,execveat,openat,openat2,readlinkat,read,pread64,newfstatat)
  if cout=$("${trace[@]}" "$FP" -0 $mode -r "$TD/root" -w /work /work/chroot_exec 2>&1); then
    [ "$cout" = "CHROOT_EXEC_OK" ] || fail "chroot exec test ($mode) got: $cout"
  else
    rc=$?
    printf 'chroot exec failed rc=%s out=%q\n' "$rc" "$cout" >&2
    [ -f "$TD/chroot.strace" ] && grep -n "EFAULT\|execve" "$TD/chroot.strace" | tail -n 25 >&2
    fail "chroot exec test ($mode) exited $rc"
  fi
  # a missing bind source must be announced, not silently dropped
  warnout=$("$FP" -0 $mode -r "$TD/root" "${BINDS[@]}" \
      -b /definitely/missing:/gone -w /work /work/edge 2>&1 >/dev/null || true)
  printf '%s' "$warnout" | grep -q "bind source missing: /definitely/missing -> /gone" ||
      fail "missing bind source not reported ($mode): $warnout"
  rm -f "$TD/root/work/loop_a" "$TD/root/work/loop_b" "$TD/root/work/abs_link" "$TD/root/work"/.fp.l2s.*
done
pass "edge cases + /proc + nested binds + chroot + 350-arg execve + NULL envp (svc-patch & --no-svc-patch)"

echo "=== [2/6] Transports: Long AF_UNIX, Abstract Socket, 2MiB Pipe, FIFO, mmap ==="
cat > "$TD/transports.c" << 'EOF'
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <linux/stat.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/wait.h>
#include <unistd.h>

static void fail_exit(const char *m) { perror(m); exit(1); }

int main(void) {
    /* 1. AF_UNIX STREAM (>108 byte host path) + getsockname/getpeername */
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un su;
    memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    strcpy(su.sun_path, "/work/test.sock");
    unlink("/work/test.sock");
    if (bind(srv, (struct sockaddr *)&su, sizeof(su)) != 0) fail_exit("bind");
    if (listen(srv, 4) != 0) fail_exit("listen");

    pid_t pid = fork();
    if (pid == 0) {
        close(srv);
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        if (connect(c, (struct sockaddr *)&su, sizeof(su)) != 0) fail_exit("connect");
        struct sockaddr_un peer;
        socklen_t plen = sizeof(peer);
        if (getpeername(c, (struct sockaddr *)&peer, &plen) != 0) fail_exit("getpeername");
        if (strcmp(peer.sun_path, "/work/test.sock") != 0) _exit(3);
        write(c, "PING", 4);
        close(c);
        _exit(0);
    }
    int acc = accept(srv, NULL, NULL);
    char b[8] = {0};
    if (acc < 0 || read(acc, b, 4) != 4 || strcmp(b, "PING") != 0) fail_exit("accept/read");
    close(acc);
    close(srv);
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) fail_exit("unix child");

    /* 2. Abstract AF_UNIX socketpair + sendmsg AF_UNIX SOCK_DGRAM */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) fail_exit("socketpair");
    write(sv[0], "AB", 2);
    char ab[4] = {0};
    if (read(sv[1], ab, 2) != 2 || strcmp(ab, "AB") != 0) fail_exit("socketpair io");
    close(sv[0]); close(sv[1]);

    int dsrv = socket(AF_UNIX, SOCK_DGRAM, 0);
    int dcli = socket(AF_UNIX, SOCK_DGRAM, 0);
    mkdir("/work/long_dgram_dir_for_opath_pinning_exceeding_108_bytes", 0755);
    struct sockaddr_un dsu;
    memset(&dsu, 0, sizeof(dsu));
    dsu.sun_family = AF_UNIX;
    strcpy(dsu.sun_path, "/work/long_dgram_dir_for_opath_pinning_exceeding_108_bytes/dgram.sock");
    unlink(dsu.sun_path);
    if (bind(dsrv, (struct sockaddr *)&dsu, sizeof(dsu)) != 0) fail_exit("bind dgram");
    char mdata[4] = "MSG";
    struct iovec iov = { .iov_base = mdata, .iov_len = 3 };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_name = &dsu;
    mh.msg_namelen = sizeof(dsu);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    if (sendmsg(dcli, &mh, 0) != 3) fail_exit("sendmsg AF_UNIX");
    char mbuf[8] = {0};
    if (recv(dsrv, mbuf, sizeof(mbuf), 0) != 3 || strcmp(mbuf, "MSG") != 0) fail_exit("recv dgram");
    close(dcli); close(dsrv); unlink(dsu.sun_path);
    /* 3. 2 MiB Pipe streaming integrity */
    int pfd[2];
    if (pipe(pfd) != 0) fail_exit("pipe");
    pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        uint8_t blk[4096];
        for (int i = 0; i < 4096; i++) blk[i] = (uint8_t)(i * 13 + 7);
        for (int c = 0; c < 512; c++) {
            size_t off = 0;
            while (off < sizeof(blk)) {
                ssize_t w = write(pfd[1], blk + off, sizeof(blk) - off);
                if (w <= 0) _exit(4);
                off += (size_t)w;
            }
        }
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    size_t total = 0;
    uint8_t rbuf[4096];
    while (1) {
        ssize_t r = read(pfd[0], rbuf, sizeof(rbuf));
        if (r == 0) break;
        if (r < 0) fail_exit("pipe read");
        for (ssize_t i = 0; i < r; i++) {
            uint8_t exp = (uint8_t)(((total + (size_t)i) & 4095) * 13 + 7);
            if (rbuf[i] != exp) fail_exit("pipe corrupt");
        }
        total += (size_t)r;
    }
    close(pfd[0]);
    waitpid(pid, &st, 0);
    if (total != 512 * 4096 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) fail_exit("pipe size");

    /* 4. FIFO + MAP_SHARED */
    unlink("/work/test.fifo");
    if (mkfifo("/work/test.fifo", 0644) != 0) fail_exit("mkfifo");
    int ffd = open("/work/test.fifo", O_RDWR);
    if (ffd < 0) fail_exit("open fifo");
    write(ffd, "FI", 2);
    char fb[4] = {0};
    if (read(ffd, fb, 2) != 2 || strcmp(fb, "FI") != 0) fail_exit("fifo io");
    close(ffd);

    int mfd = open("/work/mmap.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (mfd < 0 || ftruncate(mfd, 4096) != 0) fail_exit("mmap file");
    char *mp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (mp == MAP_FAILED) fail_exit("mmap");
    strcpy(mp, "MMAP_OK");
    munmap(mp, 4096);
    lseek(mfd, 0, SEEK_SET);
    char mb[16] = {0};
    read(mfd, mb, 7);
    close(mfd);
    if (strcmp(mb, "MMAP_OK") != 0) fail_exit("mmap verify");

    printf("TRANSPORTS_OK\n");
    return 0;
}
EOF
clang -O2 "$TD/transports.c" -o "$TD/root/work/transports"
out=$("$FP" -r "$TD/root" "${BINDS[@]}" -w /work /work/transports)
[ "$out" = "TRANSPORTS_OK" ] || fail "transports got: $out"
pass "AF_UNIX >108B, socketpair, 2MiB pipe, FIFO, MAP_SHARED"

