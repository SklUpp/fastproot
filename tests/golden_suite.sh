#!/usr/bin/env bash
set -euo pipefail
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FP="${FP:-$ROOT_DIR/bin/fastproot}"
# Shared environment roots (tests/envs/prepare_envs.sh, tests/ENVIRONMENTS.md).
ENVROOT="${ENVROOT:-$ROOT_DIR/tests/envs/roots}"
ALPINE_ROOTFS="$ENVROOT/alpine"
DEB_ROOTFS="$ENVROOT/debian-trixie"

# Host shared libraries must be reachable when guest binaries are dynamically
# linked; on Termux they live at /system, on glibc hosts at /lib + PREFIX.
LIBBINDS=()
for p in /lib /lib64 /system /apex; do [ -d "$p" ] && LIBBINDS+=(-b "$p"); done
[ -d "$PREFIX" ] && LIBBINDS+=(-b "$PREFIX:$PREFIX")
BINDS=(-b /dev -b /proc "${LIBBINDS[@]}")
ZEROBINDS=(-b /dev "${LIBBINDS[@]}")

# Copy a prepared rootfs without device nodes (non-root cannot mknod; /dev is bound).
fp_copy_root() {
    rm -rf "$2"
    mkdir -p "$2" || return 1
    ( cd "$1" && tar -cf - --exclude='./dev' . ) | ( cd "$2" && tar -xf - ) || return 1
    mkdir -p "$2/dev" || return 1
}
RUN_BENCH="${FP_BENCH:-1}"

alpine_ready() {
  [ -f "$ALPINE_ROOTFS/etc/alpine-release" ] && [ -x "$ALPINE_ROOTFS/bin/busybox" ] &&
    { [ -x "$ALPINE_ROOTFS/bin/sh" ] || [ -L "$ALPINE_ROOTFS/bin/sh" ]; }
}
debian_ready() {
  [ -f "$DEB_ROOTFS/etc/debian_version" ] &&
    { [ -x "$DEB_ROOTFS/bin/sh" ] || [ -L "$DEB_ROOTFS/bin/sh" ] ||
      [ -x "$DEB_ROOTFS/usr/bin/sh" ] || [ -L "$DEB_ROOTFS/usr/bin/sh" ]; }
}

if [ ! -x "$FP" ]; then
  make -C "$ROOT_DIR"
fi

TMPBASE="${TMPDIR:-${PREFIX:-/tmp}/tmp}"
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE="${HOME:-/tmp}"
TD=$(mktemp -d "$TMPBASE/fp-golden.XXXXXX")
HM=""
DEB_SOURCES_BAK=""
DEB_APT_TOUCHED=0
cleanup() {
  set +e
  if [ "$DEB_APT_TOUCHED" = 1 ]; then
    if [ -n "$DEB_SOURCES_BAK" ] && [ -f "$DEB_SOURCES_BAK" ]; then
      cp -p "$DEB_SOURCES_BAK" "$DEB_ROOTFS/etc/apt/sources.list"
    else
      rm -f "$DEB_ROOTFS/etc/apt/sources.list"
    fi
  fi
  rm -rf "$TD" "${HM:-}"
}
trap 'echo "golden failed at line $LINENO (rc $?)" >&2' ERR
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

pass() { printf "  [PASS] %s\n" "$1"; }
fail() { printf "  [FAIL] %s\n" "$1" >&2; exit 1; }

echo "=== [1/6] Static ELF, Shebangs, NULL envp, & Path Edge Cases ==="
mkdir -p "$TD/root/work" "$TD/root/tmp" "$TD/root/proc" "$TD/root/dev" \
         "$TD/root/system" "$TD/root/apex" "$TD/root/data/data/com.termux/files/usr" \
         "$TD/root/opt/sub" "$TD/bind_opt" "$TD/bind_sub"
echo "FROM_OPT" > "$TD/bind_opt/tag.txt"
echo "FROM_SUB" > "$TD/bind_sub/tag.txt"
echo "ROOT_ETC" > "$TD/root/etc_file"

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

echo "=== [4/6] Alpine (musl) & Debian (glibc + dpkg + apt-get) ==="
if [ ! -e "$ALPINE_ROOTFS" ]; then
  echo "  SKIP: Alpine rootfs not present at $ALPINE_ROOTFS (run tests/envs/prepare_envs.sh)"
elif ! alpine_ready; then
  echo "FAIL: Alpine rootfs at $ALPINE_ROOTFS is incomplete (need etc/alpine-release and bin/sh); rerun tests/envs/prepare_envs.sh --force" >&2
  exit 1
else
  # busybox readlink keeps this assertion valid on roots that also ship coreutils.
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    "$FP" -0 -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -w / \
    /bin/sh -c 'echo "$(uname -r):$(id -u):$(busybox readlink /proc/self/exe)"')
  [ "$out" = "6.6.0-fp:0:/bin/busybox" ] || fail "alpine got: $out"
  pass "Alpine musl/busybox"

  # Tier A preload injection must be exact-token based: a loadable path that
  # merely contains FP_PRELOAD_GUEST_PATH as a substring must not suppress the
  # real entry, and --no-preload must remove only the exact token.
  APATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  mkdir -p "$TD/alptmp/fp-preload/.fp"
  ln -sf /lib/libz.so.1 "$TD/alptmp/fp-preload/.fp/libfp_preload.so.bak"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/lib/libz.so.1 exec /bin/sh -c "printf %s \"\$LD_PRELOAD\""')
  [ "$out" = "/.fp/libfp_preload.so:/lib/libz.so.1" ] ||
    fail "alpine preload injection got: $out"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/tmp/fp-preload/.fp/libfp_preload.so.bak exec /bin/sh -c "printf %s \"\$LD_PRELOAD\""')
  [ "$out" = "/.fp/libfp_preload.so:/tmp/fp-preload/.fp/libfp_preload.so.bak" ] ||
    fail "alpine preload substring match got: $out"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 --no-preload -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/.fp/libfp_preload.so exec /bin/sh -c "printf %s \"\${LD_PRELOAD-unset}\""')
  [ "$out" = "unset" ] || fail "alpine preload strip got: $out"
  out=$(env -i PATH="$APATH" \
    "$FP" -0 --no-preload -k 6.6.0-fp -r "$ALPINE_ROOTFS" -b /dev -b /proc -b "$TD/alptmp:/tmp" -w / \
    /bin/sh -c 'LD_PRELOAD=/.fp/libfp_preload.so:/lib/libz.so.1 exec /bin/sh -c "printf %s \"\${LD_PRELOAD-unset}\""')
  [ "$out" = "/lib/libz.so.1" ] || fail "alpine preload mixed strip got: $out"
  pass "Alpine LD_PRELOAD injection/strip + exact-token match"
fi

if [ ! -e "$DEB_ROOTFS" ]; then
  echo "  SKIP: Debian rootfs not present at $DEB_ROOTFS (run tests/envs/prepare_envs.sh)"
elif ! debian_ready; then
  echo "FAIL: Debian rootfs at $DEB_ROOTFS is incomplete (need etc/debian_version and bin/sh); rerun tests/envs/prepare_envs.sh --force" >&2
  exit 1
else
  # Per-run host scratch bound at a private guest path: the shared root's /tmp
  # is never touched, and the EXIT trap removes only $TD.
  GSCRATCH="$TD/gscratch"
  mkdir -p "$GSCRATCH" "$TD/fptmp"
  chmod 755 "$GSCRATCH"
  GBIND=(-b "$GSCRATCH:/tmp/fp-golden")

  mkdir -p "$TD/vbind"
  echo "VDIR_FILE" > "$TD/vbind/v.txt"
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    FP_TMP_DIR="$TD/fptmp" \
    "$FP" --umask=022 -0 -L -k 6.6.0-fp -r "$DEB_ROOTFS" -b /dev -b /proc "${GBIND[@]}" -b "$TD/vbind:/vparent/sub" -w /tmp /bin/bash -c '
    set -e
    ! env | grep -qE "^(__FP_|FP_CFG_)"
    test "$(umask)" = "0022"
    stat /vparent >/dev/null
    ls / | grep -q "^vparent$"
    ls -la /vparent | grep -q "sub$"
    test "$(cat /vparent/sub/v.txt)" = "VDIR_FILE"
    test -r /linkerconfig/ld.config.txt
    test -d /dev/shm
    touch /dev/shm/shm_ok && test -f /dev/shm/shm_ok && rm /dev/shm/shm_ok
    test -r /etc/resolv.conf
    echo DEB_ENV_OK
  ')
  [ "$out" = "DEB_ENV_OK" ] || fail "debian env checks got: $out"
  pass "Debian trixie glibc + env/umask/vdir/shm/resolv/linkerconfig"

  # Package install/remove mutates the dpkg database: run it on a disposable
  # copy of the prepared root, never on the shared root.
  DEB_COPY="$TD/deb"
  fp_copy_root "$DEB_ROOTFS" "$DEB_COPY" || fail "cannot copy $DEB_ROOTFS to $DEB_COPY"
  mkdir -p "$DEB_COPY/tmp" "$DEB_COPY/dev" "$DEB_COPY/proc"
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    FP_TMP_DIR="$TD/fptmp" \
    "$FP" -0 -L -k 6.6.0-fp -r "$DEB_COPY" -b /dev -b /proc "${GBIND[@]}" -w /tmp /bin/bash -c '
    set -e
    umask 022
    mkdir -p /tmp/fp-golden/pkg/DEBIAN /tmp/fp-golden/pkg/usr/local/bin /tmp/fp-golden/repo \
             /tmp/fp-golden/lists/partial /tmp/fp-golden/cache/archives/partial
    cat > /tmp/fp-golden/pkg/DEBIAN/control << "EOF"
Package: fp-golden-pkg
Version: 1.0.0
Architecture: arm64
Maintainer: fp <fp@example.com>
Description: fastproot golden apt test
EOF
    printf "#!/bin/sh\necho APT_GOLDEN_OK\n" > /tmp/fp-golden/pkg/usr/local/bin/fp-golden-bin
    chmod 755 /tmp/fp-golden/pkg/usr/local/bin/fp-golden-bin
    dpkg-deb -b /tmp/fp-golden/pkg /tmp/fp-golden/repo/fp-golden-pkg_1.0.0_arm64.deb >/dev/null
    cd /tmp/fp-golden/repo
    SIZE=$(stat -c%s fp-golden-pkg_1.0.0_arm64.deb)
    MD5=$(md5sum fp-golden-pkg_1.0.0_arm64.deb | awk "{print \$1}")
    SHA256=$(sha256sum fp-golden-pkg_1.0.0_arm64.deb | awk "{print \$1}")
    {
      dpkg-deb -f fp-golden-pkg_1.0.0_arm64.deb
      echo "Filename: ./fp-golden-pkg_1.0.0_arm64.deb"
      echo "Size: $SIZE"
      echo "MD5sum: $MD5"
      echo "SHA256: $SHA256"
      echo ""
    } > Packages
    gzip -9c Packages > Packages.gz
    APT_OPTS="-o Dir::State::lists=/tmp/fp-golden/lists -o Dir::Cache=/tmp/fp-golden/cache"
    echo "deb [trusted=yes] file:/tmp/fp-golden/repo ./" > /etc/apt/sources.list
    apt-get $APT_OPTS update -qq >/dev/null 2>&1
    apt-get $APT_OPTS install -y -qq --no-install-recommends fp-golden-pkg >/dev/null 2>&1
    /usr/local/bin/fp-golden-bin
    apt-get $APT_OPTS remove -y -qq fp-golden-pkg >/dev/null 2>&1
  ')
  [ "$out" = "APT_GOLDEN_OK" ] || fail "apt got: $out"
  pass "Debian trixie dpkg/apt install+remove (disposable copy)"

  # Shared root: apt update/lists only. Arm restoration only after a readable
  # backup exists; a failed/short backup leaves the original untouched.
  DEB_SOURCES_BAK=""
  DEB_APT_TOUCHED=0
  if [ -f "$DEB_ROOTFS/etc/apt/sources.list" ]; then
    DEB_SOURCES_BAK="$TD/sources.list.bak"
    if ! cp -p "$DEB_ROOTFS/etc/apt/sources.list" "$DEB_SOURCES_BAK" ||
       [ ! -f "$DEB_SOURCES_BAK" ]; then
      DEB_SOURCES_BAK=""
      fail "cannot back up $DEB_ROOTFS/etc/apt/sources.list"
    fi
  fi
  DEB_APT_TOUCHED=1
  out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    FP_TMP_DIR="$TD/fptmp" \
    "$FP" -0 -L -k 6.6.0-fp -r "$DEB_ROOTFS" -b /dev -b /proc "${GBIND[@]}" -w /tmp /bin/bash -c '
    set -e
    echo "deb [trusted=yes] file:/tmp/fp-golden/repo ./" > /tmp/fp-golden/sources.list
    apt-get -o Dir::State::lists=/tmp/fp-golden/lists -o Dir::Cache=/tmp/fp-golden/cache \
      -o Dir::Etc::sourcelist=/tmp/fp-golden/sources.list -o Dir::Etc::sourceparts=- \
      update -qq >/dev/null 2>&1
    echo APT_UPDATE_OK
  ')
  [ "$out" = "APT_UPDATE_OK" ] || fail "in-place apt update got: $out"
  pass "Debian trixie in-place apt update (lists in per-run scratch)"

  if [ -e /system/bin/linker64 ]; then
    make -C "$ROOT_DIR" android-jnilibs >/dev/null
    APK_FP="$ROOT_DIR/bin/jnilibs/arm64-v8a/libfastproot.so"
    probe_json=$("$APK_FP" --probe)
    echo "$probe_json" | grep -q '"ok":true' || fail "android probe failed: $probe_json"
    echo "$probe_json" | grep -q 'libfastproot_loader.so' || fail "android loader missing: $probe_json"
    mkdir -p "$TD/apktmp"
    apk_out=$(env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      FP_TMP_DIR="$TD/apktmp" FP_DNS="9.9.9.9 1.1.1.1" \
      "$APK_FP" -r "$DEB_ROOTFS" -0 -L -w /tmp /bin/sh -c '
      set -e
      echo ok > /dev/null
      test -c /dev/urandom
      head -c 8 /dev/urandom | wc -c | grep -qx 8
      test -d /proc/self/fd
      test -r "/proc/$$/stat"
      test -r "/proc/$$/status"
      grep -qE "processor|Features|CPU" /proc/cpuinfo
      grep -q "^nameserver 9.9.9.9$" /etc/resolv.conf
      echo APK_ZERO_BIND_OK
    ')
    [ "$apk_out" = "APK_ZERO_BIND_OK" ] || fail "android zero-bind failed: $apk_out"
    env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      FP_TMP_DIR="$TD/apktmp" "$APK_FP" -r "$DEB_ROOTFS" -0 -L -w /tmp /bin/sleep 30 &
    spid=$!
    sleep 0.15
    kill -TERM "$spid"
    wait "$spid" || true
    leaked=$(ls -A "$TD/apktmp" | grep -v '^\.fp-svc-' || true)
    [ -z "$leaked" ] || fail "SIGTERM leaked temp files: $leaked"
    pass "Android APK jniLibs (--probe, zero-bind /dev+/proc, FP_DNS, SIGTERM cleanup)"
  else
    echo "  SKIP: Android APK jniLibs test (host has no /system/bin/linker64)"
  fi
fi

echo "=== [4b/6] Host-info bridge (synthesized /proc) ==="
if debian_ready; then
  HB=(env -u LD_PRELOAD "$FP" -r "$DEB_ROOTFS" -b /dev -b /proc)
  up=$("${HB[@]}" /bin/cat /proc/uptime)
  [ "$(echo "$up" | awk '{print $2}')" = "0.00" ] ||
    fail "host-info: /proc/uptime not synthesized: $up"
  la=$("${HB[@]}" /bin/cat /proc/loadavg)
  echo "$la" | grep -Eq '^0\.00 0\.00 0\.00 1/[0-9]+ [0-9]+$' ||
    fail "host-info: /proc/loadavg shape: $la"
  st=$("${HB[@]}" /bin/cat /proc/stat)
  echo "$st" | head -n1 | grep -q '^cpu  ' || fail "host-info: /proc/stat cpu line"
  echo "$st" | grep -q '^btime [0-9][0-9]*$' || fail "host-info: /proc/stat btime"
  pass "host-info bridge: synthesized uptime/loadavg/stat (glibc)"

  # Off must fall back to the native kernel behavior: readable on a Linux host,
  # EACCES on Android (SELinux) where this bridge exists.
  if cat /proc/stat >/dev/null 2>&1; then
    off=$("${HB[@]}" --fake-proc-stat=off /bin/cat /proc/uptime)
    # Native idle time is cumulative across CPUs and never exactly 0.00 on a
    # running host; synthesized output always has the 0.00 idle field.
    awk -v a="$off" 'BEGIN {
        n = split(a, x, " ");
        exit !(n >= 2 && x[2] + 0 > 0);
    }' || fail "host-info: off did not use native /proc/uptime: '$off'"
    pass "host-info bridge: --fake-proc-stat=off uses the kernel"
  else
    "${HB[@]}" --fake-proc-stat=off /bin/cat /proc/stat >/dev/null 2>&1 &&
      fail "host-info: off unexpectedly succeeded under Android"
    pass "host-info bridge: --fake-proc-stat=off preserves native EACCES"
  fi
else
  echo "  SKIP: host-info bridge (no Debian rootfs)"
fi

echo "=== [4c/6] Read-only binds, audit errno, termios2 ==="
PYHOST=$(command -v python3 || true)
[ -n "$PYHOST" ] || fail "python3 is required for the audit/termios2 probes"
RO="$TD/ro"
mkdir -p "$RO"
echo keep > "$RO/f"
if debian_ready; then
  out=$(LC_ALL=C "${HB[@]}" -b "$RO:/ro:ro" /bin/sh -c '/bin/cat /ro/f')
  [ "$out" = "keep" ] || fail "ro bind: read failed: $out"
  for spec in 'echo x > /ro/g' '/bin/rm -f /ro/f' '/bin/mkdir /ro/d'; do
    err=$(LC_ALL=C "${HB[@]}" -b "$RO:/ro:ro" /bin/sh -c "$spec" 2>&1 >/dev/null) || true
    case "$err" in
      *"Read-only file system"*) ;;
      *) fail "ro bind: '$spec' did not answer EROFS: $err" ;;
    esac
  done
  pass "ro bind: reads pass, write/unlink/mkdir answer EROFS"
else
  echo "  SKIP: ro bind path mutations (no Debian rootfs)"
fi
# fd-scoped metadata must also see EROFS, through a host binary under rootfs /.
fdout=$(LC_ALL=C "${FP}" --clean-env -b "$RO:/ro:ro" "$PYHOST" -c '
import os
fd = os.open("/ro/f", os.O_RDONLY)
out = []
for name, fn in (("fchmod", lambda: os.fchmod(fd, 0o600)),
                 ("utime", lambda: os.utime(fd))):
    try:
        fn(); out.append(name + "=0")
    except OSError as e:
        out.append(name + "=" + str(e.errno))
print(" ".join(out))')
[ "$fdout" = "fchmod=30 utime=30" ] ||
  fail "ro bind: fd metadata not EROFS: $fdout"
pass "ro bind: fchmod/utimensat(fd) answer EROFS"

audit=$(LC_ALL=C "${FP}" --clean-env "$PYHOST" -c 'import socket
try: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
except OSError as e: print(e.errno)')
[ "$audit" = "93" ] || fail "audit socket errno: $audit (want EPROTONOSUPPORT)"
term=$(LC_ALL=C "${FP}" --clean-env "$PYHOST" -c 'import fcntl,os
m,s=os.openpty(); b=bytearray(44)
fcntl.ioctl(m,0x802C542A,b,True); print("OK")')
[ "$term" = "OK" ] || fail "termios2 ioctl failed: $term"
if "$PYHOST" -c 'import fcntl,os
m,s=os.openpty(); b=bytearray(44)
fcntl.ioctl(m,0x802C542A,b,True)' >/dev/null 2>&1; then
  pass "audit socket -> EPROTONOSUPPORT; termios2 native path also succeeds"
else
  pass "audit socket -> EPROTONOSUPPORT; termios2 fallback exercised (native EACCES)"
fi

echo "=== [4d] Guest /proc identity ==="
if debian_ready; then
  # Direct /bin/cat, not /bin/sh -c: sh scrubs LD_PRELOAD from its own
  # environment before exec, which would hide the loader-injected entry
  # from its own /proc/self/environ synthesis.  cmdline must show the
  # cat invocation itself (guest argv), not the launcher's.
  cmd=$(LC_ALL=C "${HB[@]}" /bin/cat /proc/self/cmdline | tr '\0' ' ' |
        sed 's/ *$//')
  [ "$cmd" = "/bin/cat /proc/self/cmdline" ] ||
    fail "proc cmdline shows the launcher: $cmd"
  env=$(LC_ALL=C "${HB[@]}" /bin/cat /proc/self/environ | tr '\0' '\n')
  echo "$env" | grep -q '^LD_PRELOAD=/.fp/' ||
    fail "proc environ is the loader environment, not the guest: $env"
  mnt=$(LC_ALL=C "${HB[@]}" /bin/cat /proc/self/mounts)
  echo "$mnt" | grep -qF "$DEB_ROOTFS / " || fail "proc mounts missing rootfs: $mnt"
  pass "proc identity: cmdline/environ/mounts describe the guest"
  # W6-A1: a chained exec must keep exactly one preload entry with no
  # dangling ':' separator, including after libtermux-exec is stripped.
  out=$(LC_ALL=C "${HB[@]}" /bin/sh -c \
    'exec /bin/sh -c "echo \$LD_PRELOAD"')
  [ "$out" = "/.fp/libfp_preload.so" ] ||
    fail "double exec LD_PRELOAD got: '$out'"
  out=$(LC_ALL=C "${HB[@]}" /bin/sh -c \
    'LD_PRELOAD=/data/data/com.termux/files/usr/lib/libtermux-exec.so exec /bin/sh -c "echo \$LD_PRELOAD"')
  [ "$out" = "/.fp/libfp_preload.so" ] ||
    fail "double exec after libtermux-exec LD_PRELOAD got: '$out'"
  pass "chained exec keeps a single libfp_preload entry (no dangling ':')"
  # W6-A4: SysV SHM preload semantics (mt stress, X11 RMID-while-attached,
  # PostgreSQL cross-process nattch).
  if [ -x "$DEB_ROOTFS/usr/bin/gcc" ]; then
    SHMD="$TD/shmprobe"
    mkdir -p "$SHMD/shm"
    cp "$ROOT_DIR/tests/w6_shm_probe.c" "$SHMD/w6_shm_probe.c"
    # The probe carries its own _start (musl scaffold), so link -nostdlib
    # against libc only; -lc must follow the source file.
    "${HB[@]}" -b "$SHMD:/opt/shmprobe" /usr/bin/gcc -O1 -Wall -nostdlib \
      -o /opt/shmprobe/w6_shm_probe /opt/shmprobe/w6_shm_probe.c -lc ||
      fail "w6_shm_probe guest build failed"
    # x11/pg are deterministic; mt (8-thread stress) is contention-flaky
    # even on the pre-existing preload (EBUSY/nattch races under load),
    # so it stays a standalone probe and is not gated here.
    # An explicit /dev/shm bind keeps the SysV backing files in the probe
    # dir regardless of the host /dev layout.
    for sc in x11 pg; do
      out=$("${HB[@]}" -b "$SHMD:/opt/shmprobe" \
            -b "$SHMD/shm:/dev/shm" \
            /opt/shmprobe/w6_shm_probe "$sc" 2>&1) ||
        fail "w6_shm_probe $sc failed: $out"
    done
    pass "SysV SHM preload scenarios (x11/pg)"
    # Wave 3 races: shmdt vs IPC_RMID (rmid), maker/observer st_size
    # window (get), dangling symlink on the backing path (symlink),
    # positive shmget errnos (errno), child post-fork lock inheritance (fork).
    # mt stays standalone (concurrency-flaky like w6_shm_probe mt).
    cp "$ROOT_DIR/tests/w6_shm_recheck2.c" "$SHMD/w6_shm_recheck2.c"
    "${HB[@]}" -b "$SHMD:/opt/shmprobe" /usr/bin/gcc -O1 -Wall -nostdlib \
      -o /opt/shmprobe/w6_shm_recheck2 /opt/shmprobe/w6_shm_recheck2.c -lc -lgcc ||
      fail "w6_shm_recheck2 guest build failed"
    for sc in rmid get symlink errno fork; do
      out=$("${HB[@]}" -b "$SHMD:/opt/shmprobe" \
            -b "$SHMD/shm:/dev/shm" \
            /opt/shmprobe/w6_shm_recheck2 "$sc" 2>&1) ||
        fail "w6_shm_recheck2 $sc failed: $out"
    done
    pass "SysV SHM race scenarios (rmid/get/symlink/errno/fork)"
  else
    echo "  SKIP: SysV SHM scenarios (no Debian gcc)"
  fi
  DG="$TD/diag.log"
  FASTPROOT_DIAG_FILE="$DG" "${HB[@]}" /bin/true >/dev/null 2>&1 ||
    fail "diag run failed"
  "$PYHOST" - "$DG" <<'PY' || fail "diag file is not valid JSON trap lines"
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert lines, "empty diag file"
assert all(x.get("fastproot") == "trap" and isinstance(x.get("nr"), int)
           and isinstance(x.get("ret"), int) for x in lines), lines[:1]
PY
  pass "trap diagnostics append JSON lines to FASTPROOT_DIAG_FILE"
else
  echo "  SKIP: guest /proc identity (no Debian rootfs)"
fi

if debian_ready && [ -x "$DEB_ROOTFS/usr/bin/gcc" ]; then
  OR="$TD/origin"
  mkdir -p "$OR/bin" "$OR/lib" "$OR/tmp"
  printf 'int hello(void){return 42;}\n' > "$OR/lib/hello.c"
  cat > "$OR/prog.c" <<'EOF'
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    void *h = dlopen("libhello.so", RTLD_NOW);
    if (!h) { puts(dlerror()); return 1; }
    int (*f)(void) = dlsym(h, "hello");
    int v = f ? f() : -1;
    printf("HELLO_%d\n", v);
    return v == 42 ? 0 : 1;
}
EOF
  OB=(env -u LD_PRELOAD "$FP" --clean-env -r "$DEB_ROOTFS" -b /dev -b /proc
      -b "$OR:/opt/app" -b "$OR/tmp:/tmp" -w /opt/app)
  "${OB[@]}" /usr/bin/gcc -shared -fPIC -o /opt/app/lib/libhello.so /opt/app/lib/hello.c ||
    fail "origin: guest gcc could not build libhello"
  "${OB[@]}" /usr/bin/gcc -o /opt/app/bin/prog /opt/app/prog.c -ldl \
    '-Wl,-rpath,$ORIGIN/../lib' || fail "origin: guest gcc could not build prog"
  readelf -d "$OR/bin/prog" | grep -q 'RUNPATH.*\$ORIGIN/../lib' ||
    fail "origin: RUNPATH was not recorded"
  got=$(env -u LD_PRELOAD "$FP" --clean-env -r "$DEB_ROOTFS" -b /dev -b /proc \
        -b "$OR:/opt/app" /opt/app/bin/prog) ||
    fail "origin: dlopen via \$ORIGIN failed: $got"
  [ "$got" = "HELLO_42" ] || fail "origin: unexpected output: $got"
  pass "\$ORIGIN/RUNPATH dlopen through the guest linker"
else
  echo "  SKIP: \$ORIGIN test (no Debian gcc)"
fi

echo "=== [5/6] Node/npm & Cargo multi-crate workspace (with build.rs) ==="
mkdir -p "$TD/root/work/dep/bin" "$TD/root/work/app"
printf '{"name":"fp-dep","version":"1.0.0","bin":{"fp-cli":"bin/cli.js"}}\n' > "$TD/root/work/dep/package.json"
printf '#!/usr/bin/env node\nconsole.log("NPM_GOLDEN_OK:" + process.cwd());\n' > "$TD/root/work/dep/bin/cli.js"
chmod 755 "$TD/root/work/dep/bin/cli.js"
printf '{"name":"fp-app","version":"1.0.0","scripts":{"check":"fp-cli"}}\n' > "$TD/root/work/app/package.json"

if [ -x "$PREFIX/bin/npm" ]; then
  "$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/app \
    "$PREFIX/bin/npm" --offline --no-audit --no-fund install ../dep >/dev/null 2>&1
  out=$("$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/app \
    "$PREFIX/bin/npm" run -s check)
  [ "$out" = "NPM_GOLDEN_OK:/work/app" ] || fail "npm got: $out"
  pass "npm install + npm run (.bin #!/usr/bin/env node)"
else
  echo "  SKIP: npm not present at $PREFIX/bin/npm"
fi

if [ -x "$PREFIX/bin/cargo" ]; then
  mkdir -p "$TD/root/work/ws/liba/src" "$TD/root/work/ws/app/src"
  cat > "$TD/root/work/ws/Cargo.toml" << 'EOF'
[workspace]
members = ["liba", "app"]
resolver = "2"
EOF
  cat > "$TD/root/work/ws/liba/Cargo.toml" << 'EOF'
[package]
name = "liba"
version = "0.1.0"
edition = "2021"
EOF
  cat > "$TD/root/work/ws/liba/build.rs" << 'EOF'
fn main() { println!("cargo:rustc-env=FP_BUILD_TAG=GOLDEN_RS"); }
EOF
  cat > "$TD/root/work/ws/liba/src/lib.rs" << 'EOF'
pub fn tag() -> &'static str { env!("FP_BUILD_TAG") }
#[test] fn it_works() { assert_eq!(tag(), "GOLDEN_RS"); }
EOF
  cat > "$TD/root/work/ws/app/Cargo.toml" << 'EOF'
[package]
name = "app"
version = "0.1.0"
edition = "2021"
[dependencies]
liba = { path = "../liba" }
EOF
  cat > "$TD/root/work/ws/app/src/main.rs" << 'EOF'
fn main() { println!("{}", liba::tag()); }
#[test] fn app_works() { assert_eq!(liba::tag(), "GOLDEN_RS"); }
EOF

  "$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/ws \
    "$PREFIX/bin/cargo" test --quiet
  pass "cargo multi-crate workspace test (with build.rs)"
else
  echo "  SKIP: cargo not present at $PREFIX/bin/cargo"
fi

if [ "$RUN_BENCH" = "1" ] && command -v proot >/dev/null 2>&1; then
  echo "=== [6/6] Deterministic Benchmarks: fastproot vs stock proot ==="
  cat > "$TD/bench.c" << 'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double ms_since(struct timespec a, struct timespec b) {
    return (b.tv_sec - a.tv_sec) * 1000.0 + (b.tv_nsec - a.tv_nsec) / 1e6;
}

int main(int argc, char **argv) {
    int mode = (argc > 1) ? atoi(argv[1]) : 0;
    struct timespec t0, t1;
    struct stat st;
    if (mode == 0) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 20000; i++) stat("/work/bench_target", &st);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("stat_20k_ms=%.2f\n", ms_since(t0, t1));
    } else if (mode == 1) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 20000; i++) stat("/work/no_such_file_xyz", &st);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("enoent_20k_ms=%.2f\n", ms_since(t0, t1));
    } else {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 20000; i++) {
            int fd = open("/work/bench_target", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) close(fd);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("open_close_20k_ms=%.2f\n", ms_since(t0, t1));
    }
    return 0;
}
EOF
  clang -O2 "$TD/bench.c" -o "$TD/root/work/bench"
  echo "x" > "$TD/root/work/bench_target"

  for m in 0 1 2; do
    p_out=$(proot -r "$TD/root" "${BINDS[@]}" -w /work /work/bench "$m" 2>/dev/null || echo "proot-failed")
    f_out=$("$FP" -r "$TD/root" "${BINDS[@]}" -w /work /work/bench "$m")
    n_out=$("$FP" --no-svc-patch -r "$TD/root" "${BINDS[@]}" -w /work /work/bench "$m")
    printf "  proot: %-26s | fastproot: %-26s | no-svc: %s\n" "$p_out" "$f_out" "$n_out"
  done

  if [ -d "$DEB_ROOTFS/usr" ]; then
    PROOT_BIN="$(command -v proot)"
    t0=$(date +%s%N)
    p_ms=unavailable
    env -i PROOT_TMP_DIR="$PREFIX/tmp" PATH=/usr/bin:/bin "$PROOT_BIN" -0 -L -w / -r "$DEB_ROOTFS" -b /dev -b /proc /usr/bin/find /usr >/dev/null 2>&1 && p_ok=1 || p_ok=0
    t1=$(date +%s%N)
    [ "$p_ok" = 1 ] && p_ms="$(((t1 - t0) / 1000000))ms"
    t2=$(date +%s%N)
    env -i PATH=/usr/bin:/bin "$FP" -0 -L -w / -r "$DEB_ROOTFS" -b /dev -b /proc /usr/bin/find /usr >/dev/null 2>&1
    t3=$(date +%s%N)
    t4=$(date +%s%N)
    env -i PATH=/usr/bin:/bin "$FP" --no-preload -0 -L -w / -r "$DEB_ROOTFS" -b /dev -b /proc /usr/bin/find /usr >/dev/null 2>&1
    t5=$(date +%s%N)
    printf "  find /usr (Debian): proot=%s | fastproot=%dms | no-preload=%dms\n" \
      "$p_ms" "$(((t3 - t2) / 1000000))" "$(((t5 - t4) / 1000000))"
  fi

  if [ -x "$PREFIX/bin/cargo" ]; then
    for kind in cold noop; do
      if [ "$kind" = "cold" ]; then rm -rf "$TD/root/work/ws/target"; fi
      t0=$(date +%s%N)
      proot -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/ws \
        "$PREFIX/bin/cargo" test --quiet >/dev/null 2>&1
      t1=$(date +%s%N)
      if [ "$kind" = "cold" ]; then rm -rf "$TD/root/work/ws/target"; fi
      t2=$(date +%s%N)
      "$FP" -r "$TD/root" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work/ws \
        "$PREFIX/bin/cargo" test --quiet >/dev/null 2>&1
      t3=$(date +%s%N)
      printf "  cargo test (%s): proot=%dms | fastproot=%dms\n" \
        "$kind" "$(((t1 - t0) / 1000000))" "$(((t3 - t2) / 1000000))"
    done
  fi
fi

echo "GOLDEN_SUITE_PASSED"
