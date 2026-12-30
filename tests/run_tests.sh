#!/usr/bin/env bash
set -euo pipefail
if [ -z "${PREFIX:-}" ]; then
  if [ -d /data/data/com.termux/files/usr ]; then
    PREFIX=/data/data/com.termux/files/usr
  else
    PREFIX=/usr
  fi
fi
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FP="${FP:-$ROOT_DIR/bin/fastproot}"
# Shared environment roots (tests/envs/prepare_envs.sh, tests/ENVIRONMENTS.md).
ENVROOT="${ENVROOT:-$ROOT_DIR/tests/envs/roots}"
ALPINE_ROOTFS="$ENVROOT/alpine"
DEB_ROOTFS="$ENVROOT/debian-trixie"

# Dynamic guest binaries need host shared libs (/system on Termux, /lib+PREFIX on glibc).
LIBBINDS=()
for p in /lib /lib64 /system /apex; do [ -d "$p" ] && LIBBINDS+=(-b "$p"); done
[ -d "$PREFIX" ] && LIBBINDS+=(-b "$PREFIX:$PREFIX")
BINDS=(-b /dev -b /proc "${LIBBINDS[@]}")

# Copy a prepared rootfs without device nodes (non-root cannot mknod; /dev is bound).
fp_copy_root() {
    rm -rf "$2"
    mkdir -p "$2" || return 1
    ( cd "$1" && tar -cf - --exclude='./dev' . ) | ( cd "$2" && tar -xf - ) || return 1
    mkdir -p "$2/dev" || return 1
}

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
  echo "Building fastproot..."
  make -C "$ROOT_DIR"
fi

# $PREFIX/tmp is right on Termux; glibc CI hosts export TMPDIR or have /tmp.
TMPBASE="${TMPDIR:-${PREFIX:-/tmp}/tmp}"
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE="${HOME:-/tmp}"
TD=$(mktemp -d "$TMPBASE/fp-suite.XXXXXX")
trap 'rm -rf "$TD"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if alpine_ready; then
  echo "[0/11] Doctor preflight (Alpine)"
  "$FP" --doctor -r "$ALPINE_ROOTFS" >/dev/null
  FP="$FP" FP_ROOTFS_DIR="$ENVROOT" "$ROOT_DIR/scripts/fp-rootfs" run alpine /bin/true
fi

echo "[1/11] Static no-libc ELF test (getcwd, openat, execve chain)"
mkdir -p "$TD/sroot/work" "$TD/sroot/tmp" "$TD/sroot/proc" "$TD/sroot/dev"
cat > "$TD/static.c" << 'EOF'
#include <stdint.h>
static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5) : "memory","cc");
    return x0;
}
void _start(void) {
    char cwd[128] = {0};
    long n = sc6(17, (long)cwd, sizeof(cwd), 0, 0, 0, 0);
    if (n <= 0) sc6(94, 2, 0, 0, 0, 0, 0);
    sc6(64, 1, (long)"STATIC_CWD=", 11, 0, 0, 0);
    sc6(64, 1, (long)cwd, n - 1, 0, 0, 0);
    sc6(64, 1, (long)"\n", 1, 0, 0, 0);
    long fd = sc6(56, -100, (long)"/work/hello.txt", 0, 0, 0, 0);
    if (fd < 0) sc6(94, 3, 0, 0, 0, 0, 0);
    char buf[32] = {0};
    long rn = sc6(63, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (rn > 0) sc6(64, 1, (long)buf, rn, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
}
EOF
clang -O2 -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker "$TD/static.c" -o "$TD/sroot/work/static_bin"
echo "STATIC_READ_OK" > "$TD/sroot/work/hello.txt"
out=$("$FP" -r "$TD/sroot" -b /dev -b /proc -w /work /work/static_bin)
expected=$(printf 'STATIC_CWD=/work\nSTATIC_READ_OK')
[ "$out" = "$expected" ] || { printf "static_bin mismatch:\n%s\n" "$out" >&2; exit 1; }

echo "[2/11] Blocked syscalls fail closed (io_uring/handle/mount/ns/fanotify)"
cat > "$TD/blocked.c" << 'EOF'
static inline long sc(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5) : "memory","cc");
    return x0;
}
void _start(void) {
    long nrs[7] = {425, 265, 40, 97, 268, 263, 457};
    for (long i = 0; i < 7; i++) {
        long r = sc(nrs[i], 0, 0, 0, 0, 0, 0);
        if (r != -38) sc(94, 1, 0, 0, 0, 0, 0);
    }
    sc(94, 0, 0, 0, 0, 0, 0);
}
EOF
clang -O2 -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker "$TD/blocked.c" -o "$TD/sroot/work/blocked"
"$FP" -0 -r "$TD/sroot" -b /dev -b /proc -w /work /work/blocked
"$FP" -0 --no-svc-patch -r "$TD/sroot" -b /dev -b /proc -w /work /work/blocked

cat > "$TD/netlink.c" << 'EOF'
static inline long sc(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5) : "memory","cc");
    return x0;
}
void _start(void) {
    /* NETLINK_AUDIT must reach the kernel first.  A raw socket may succeed or
     * be denied (EACCES -> EPROTONOSUPPORT for shadow-utils); an invalid type
     * bit pattern (negative int) must yield the kernel's EINVAL, not a
     * synthetic EPROTONOSUPPORT. */
    long fd = sc(198, 16, 3, 9, 0, 0, 0);
    if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);
    long bad = sc(198, 16, 3 | 0xdead0000, 9, 0, 0, 0);
    if (bad != -22) sc(94, 2, 0, 0, 0, 0, 0);
    sc(94, 0, 0, 0, 0, 0, 0);
}
EOF
clang -O2 -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker "$TD/netlink.c" -o "$TD/sroot/work/netlink"
"$FP" -0 -r "$TD/sroot" -b /dev -b /proc -w /work /work/netlink
"$FP" -0 --no-svc-patch -r "$TD/sroot" -b /dev -b /proc -w /work /work/netlink

echo "[3/11] CLI flags, change-id credentials, relative PATH exec"
check_rc2() {
  set +e
  "$@" >/dev/null 2>&1
  local rc=$?
  set -e
  [ "$rc" -eq 2 ] || { echo "expected rc 2, got $rc: $*" >&2; exit 1; }
}
check_rc2 "$FP" --umask=8 -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --umask=0778 -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --umask=1000 -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --umask= -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --umask=0x1 -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" -i abc -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" -i 1000:x -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" -i 4294967296 -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --change-id= -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --change-id -1 -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" -i
"$FP" --umask=022 -r "$TD/sroot" -b /dev -b /proc -w /work /work/static_bin >/dev/null
out=$(printf 'echo SHELL_OK\n' | "$FP" -r /)
[ "$out" = "SHELL_OK" ] || { echo "-r / default shell got: $out" >&2; exit 1; }

FPB=("$FP" -r "$TD/sroot" "${BINDS[@]}" -w /work)
out=$("${FPB[@]}" -i 1000:2000 "$PREFIX/bin/id" -u)
[ "$out" = 1000 ] || { echo "-i uid got $out" >&2; exit 1; }
out=$("${FPB[@]}" -i 1000:2000 "$PREFIX/bin/id" -g)
[ "$out" = 2000 ] || { echo "-i gid got $out" >&2; exit 1; }
out=$("${FPB[@]}" --change-id=7:8 "$PREFIX/bin/id" -u)
[ "$out" = 7 ] || { echo "--change-id= uid got $out" >&2; exit 1; }
out=$("${FPB[@]}" --change-id=7:8 "$PREFIX/bin/id" -g)
[ "$out" = 8 ] || { echo "--change-id= gid got $out" >&2; exit 1; }
out=$("${FPB[@]}" --change-id 5 "$PREFIX/bin/id" -u)
[ "$out" = 5 ] || { echo "--change-id uid got $out" >&2; exit 1; }
out=$("${FPB[@]}" --change-id 5 "$PREFIX/bin/id" -g)
[ "$out" = 5 ] || { echo "--change-id gid got $out" >&2; exit 1; }
out=$("${FPB[@]}" -0 "$PREFIX/bin/id" -u)
[ "$out" = 0 ] || { echo "-0 uid got $out" >&2; exit 1; }

cat > "$TD/relprog.c" << 'EOF'
#include <stdio.h>
int main(void) { printf("REL_PATH_OK\n"); return 0; }
EOF
clang -O2 "$TD/relprog.c" -o "$TD/sroot/work/relprog"
out=$(cd "$TD" && env -i PATH=. "$FP" -r "$TD/sroot" "${BINDS[@]}" -w /work relprog)
[ "$out" = "REL_PATH_OK" ] || { echo "relative PATH exec got $out" >&2; exit 1; }

# --clean-env keeps allowlisted UI/locale vars; LD_PRELOAD must be a real lib or host loader aborts.
printf 'int fp_noop_preload;\n' > "$TD/noop_preload.c"
clang -shared -fPIC "$TD/noop_preload.c" -o "$TD/noop_preload.so"
out=$(env -i \
  LD_LIBRARY_PATH=/bad/termux/lib LD_PRELOAD="$TD/noop_preload.so" \
  PREFIX=/bad TMPDIR=/bad TERM=dumb-test \
  "$FP" -r "$TD/sroot" "${BINDS[@]}" -w /work \
  --clean-env "$PREFIX/bin/env")
grep -qx 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' <<<"$out" \
  || { echo "clean-env PATH wrong: $out" >&2; exit 1; }
grep -qx 'HOME=/' <<<"$out" || { echo "clean-env HOME wrong" >&2; exit 1; }
grep -qx 'TERM=dumb-test' <<<"$out" || { echo "clean-env dropped TERM" >&2; exit 1; }
for v in LD_LIBRARY_PATH PREFIX TMPDIR; do
  if grep -q "^$v=" <<<"$out"; then
    echo "clean-env leaked $v" >&2; exit 1
  fi
done
# Tier A injects its own guest preload into dynamic binaries; the host value
# must not survive, and that is the only acceptable LD_PRELOAD line.
lp=$(grep '^LD_PRELOAD=' <<<"$out" || true)
[ -z "$lp" ] || [ "$lp" = "LD_PRELOAD=/.fp/libfp_preload.so" ] \
  || { echo "clean-env leaked host LD_PRELOAD: $lp" >&2; exit 1; }

# --distro: invalid names / missing guest / valid fake proot-distro install
PD="$TD/pd"
DY="$PD/var/lib/proot-distro/installed-rootfs"
mkdir -p "$DY"
cp -R "$TD/sroot" "$DY/mydeb"
mkdir -p "$DY/mydeb/root"
check_rc2 "$FP" --distro= -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --distro=a/b -r "$TD/sroot" /work/static_bin
check_rc2 "$FP" --distro=.. -r "$TD/sroot" /work/static_bin
check_rc2 env PREFIX="$PD" "$FP" --distro=nope /work/static_bin

DB=( --distro=mydeb "${BINDS[@]}" )
out=$(env PREFIX="$PD" "$FP" "${DB[@]}" "$PREFIX/bin/uname" -r)
[ "$out" = "6.6.0-fastproot" ] || { echo "distro uname got $out" >&2; exit 1; }
out=$(env PREFIX="$PD" "$FP" "${DB[@]}" "$PREFIX/bin/id" -u)
[ "$out" = 0 ] || { echo "distro uid got $out" >&2; exit 1; }
out=$(env PREFIX="$PD" "$FP" "${DB[@]}" /work/static_bin)
expected=$(printf 'STATIC_CWD=/root\nSTATIC_READ_OK')
[ "$out" = "$expected" ] || { printf "distro cwd mismatch:\n%s\n" "$out" >&2; exit 1; }
out=$(env PREFIX="$PD" "$FP" "${DB[@]}" -w /work /work/static_bin)
expected=$(printf 'STATIC_CWD=/work\nSTATIC_READ_OK')
[ "$out" = "$expected" ] || { printf "distro -w override mismatch:\n%s\n" "$out" >&2; exit 1; }
out=$(env PREFIX="$PD" LD_LIBRARY_PATH=/bad LD_PRELOAD="$TD/noop_preload.so" TMPDIR=/bad \
  "$FP" "${DB[@]}" "$PREFIX/bin/env")
grep -qx 'HOME=/root' <<<"$out" || { echo "distro clean HOME wrong: $out" >&2; exit 1; }
grep -qx 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' <<<"$out" \
  || { echo "distro clean PATH wrong" >&2; exit 1; }
for v in LD_LIBRARY_PATH PREFIX TMPDIR; do
  if grep -q "^$v=" <<<"$out"; then
    echo "distro clean-env leaked $v" >&2; exit 1
  fi
done
lp=$(grep '^LD_PRELOAD=' <<<"$out" || true)
[ -z "$lp" ] || [ "$lp" = "LD_PRELOAD=/.fp/libfp_preload.so" ] \
  || { echo "distro clean-env leaked host LD_PRELOAD: $lp" >&2; exit 1; }

echo "[4/11] Unix socket accept4/recvmsg (guest addr, SCM_RIGHTS, >108B host path)"
cat > "$TD/unixsock.c" << 'EOF'
#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    const char *srv_path = "/tmp/fp_test.sock";
    const char *cli_path = "/short/fp_test_cli.sock";
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = {0}, cli = {0}, peer;
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, srv_path);
    unlink(srv_path);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) { perror("bind"); return 1; }
    if (listen(srv, 1) != 0) { perror("listen"); return 1; }
    int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
    cli.sun_family = AF_UNIX;
    strcpy(cli.sun_path, cli_path);
    unlink(cli_path);
    if (bind(cfd, (struct sockaddr *)&cli, sizeof(cli)) != 0) { perror("bind cli"); return 1; }
    if (connect(cfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { perror("connect"); return 1; }
    memset(&peer, 0, sizeof(peer));
    socklen_t plen = sizeof(peer);
    int acc = accept4(srv, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC);
    if (acc < 0) { perror("accept4"); return 1; }
    if (strcmp(peer.sun_path, cli_path) != 0) { fprintf(stderr, "accept peer=%s\n", peer.sun_path); return 1; }
    if (!(fcntl(acc, F_GETFD) & FD_CLOEXEC)) { fprintf(stderr, "accept4 lost CLOEXEC\n"); return 1; }
    int pfd = open("/work/fd_payload", O_RDONLY);
    if (pfd < 0) { perror("open payload"); return 1; }
    struct iovec iov = { (void *)"PING", 4 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr sm = {0};
    sm.msg_iov = &iov;
    sm.msg_iovlen = 1;
    sm.msg_control = cbuf;
    sm.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&sm);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &pfd, sizeof(pfd));
    if (sendmsg(cfd, &sm, 0) != 4) { perror("sendmsg"); return 1; }
    char buf[8] = {0};
    struct iovec riov = { buf, 4 };
    char rcbuf[CMSG_SPACE(sizeof(int))];
    memset(rcbuf, 0, sizeof(rcbuf));
    struct msghdr rm = {0};
    rm.msg_iov = &riov;
    rm.msg_iovlen = 1;
    rm.msg_control = rcbuf;
    rm.msg_controllen = sizeof(rcbuf);
    memset(&peer, 0, sizeof(peer));
    rm.msg_name = &peer;
    rm.msg_namelen = sizeof(peer);
    if (recvmsg(acc, &rm, 0) != 4) { perror("recvmsg"); return 1; }
    int got = -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&rm); c; c = CMSG_NXTHDR(&rm, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
            memcpy(&got, CMSG_DATA(c), sizeof(got));
    if (got < 0) { fprintf(stderr, "no SCM_RIGHTS fd\n"); return 1; }
    char payload[16] = {0};
    if (read(got, payload, sizeof(payload) - 1) <= 0) { perror("read fd"); return 1; }
    if (strcmp(payload, "FDPAYLOAD") != 0) { fprintf(stderr, "payload=%s\n", payload); return 1; }
    printf("UNIX_SOCK=%s\n", buf);
    close(got); close(pfd); close(acc); close(cfd); close(srv);
    unlink(cli_path); unlink(srv_path);
    if (strcmp(buf, "PING") != 0 || strcmp(peer.sun_path, cli_path) != 0) return 1;

    int d1 = socket(AF_UNIX, SOCK_DGRAM, 0), d2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (d1 < 0 || d2 < 0) { perror("dgram"); return 1; }
    struct sockaddr_un da1 = {0}, da2 = {0}, dpeer = {0};
    da1.sun_family = AF_UNIX; strcpy(da1.sun_path, "/tmp/fp_d1.sock");
    da2.sun_family = AF_UNIX; strcpy(da2.sun_path, "/short/fp_d2.sock");
    unlink(da1.sun_path); unlink(da2.sun_path);
    if (bind(d1, (struct sockaddr *)&da1, sizeof(da1)) != 0 ||
        bind(d2, (struct sockaddr *)&da2, sizeof(da2)) != 0) { perror("bind dgram"); return 1; }
    if (sendto(d2, "DG", 2, 0, (struct sockaddr *)&da1, sizeof(da1)) != 2) { perror("sendto"); return 1; }
    socklen_t dlen = sizeof(dpeer);
    char db[4] = {0};
    if (recvfrom(d1, db, sizeof(db), 0, (struct sockaddr *)&dpeer, &dlen) != 2) { perror("recvfrom"); return 1; }
    int dp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, dp) != 0) { perror("socketpair"); return 1; }
    if (send(dp[0], "SP", 2, 0) != 2) { perror("send sp"); return 1; }
    struct sockaddr_un speer;
    memset(&speer, 0xaa, sizeof(speer));
    socklen_t splen = sizeof(speer);
    if (recvfrom(dp[1], db, sizeof(db), 0, (struct sockaddr *)&speer, &splen) != 2) { perror("recvfrom sp"); return 1; }
    close(dp[0]); close(dp[1]); close(d1); close(d2);
    unlink(da1.sun_path); unlink(da2.sun_path);
    return strcmp(dpeer.sun_path, "/short/fp_d2.sock") == 0 ? 0 : 1;
}
EOF
clang -O2 "$TD/unixsock.c" -o "$TD/sroot/work/unixsock"
printf 'FDPAYLOAD' > "$TD/sroot/work/fd_payload"
LONGDIR="$TD/$(printf 'x%.0s' {1..80})"
SHORTDIR="$TD/short"
mkdir -p "$LONGDIR" "$SHORTDIR"
"$FP" -r "$TD/sroot" "${BINDS[@]}" \
  -b "$LONGDIR:/tmp" -b "$SHORTDIR:/short" -w /work /work/unixsock

echo "[5/11] Alpine (musl + busybox) built-in commands test"
if [ ! -e "$ALPINE_ROOTFS" ]; then
  echo "SKIP: Alpine rootfs not present at $ALPINE_ROOTFS (run tests/envs/prepare_envs.sh)"
elif ! alpine_ready; then
  echo "FAIL: Alpine rootfs at $ALPINE_ROOTFS is incomplete (need etc/alpine-release and bin/sh); rerun tests/envs/prepare_envs.sh --force" >&2
  exit 1
else
  env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm-256color \
    "$FP" -0 -L -k 6.6.0-fast -r "$ALPINE_ROOTFS" -b /dev -b /proc -w /tmp \
    /bin/sh -c '
      set -e
      echo "ALPINE_UNAME=$(uname -s -r -m) ID=$(id -u):$(id -g) EXE=$(readlink /proc/self/exe)"
      mkdir -p /tmp/fp_alp
      echo "line1" > /tmp/fp_alp/f
      ln -s /tmp/fp_alp/f /tmp/fp_alp/s
      ln /tmp/fp_alp/f /tmp/fp_alp/h
      [ "$(cat /tmp/fp_alp/s /tmp/fp_alp/h | wc -l)" -eq 2 ]
      rm -rf /tmp/fp_alp
    '
fi

echo "[6/11] Debian Trixie (glibc) built-in linux env & coreutils + find benchmark"
if [ ! -e "$DEB_ROOTFS" ]; then
  echo "SKIP: Debian rootfs not present at $DEB_ROOTFS (run tests/envs/prepare_envs.sh)"
elif ! debian_ready; then
  echo "FAIL: Debian rootfs at $DEB_ROOTFS is incomplete (need etc/debian_version and bin/sh); rerun tests/envs/prepare_envs.sh --force" >&2
  exit 1
else
  # Disposable copy: the account/hardlink checks below must not mutate the
  # shared prepared root.
  DEB="$TD/deb"
  fp_copy_root "$DEB_ROOTFS" "$DEB" || { echo "cannot copy $DEB_ROOTFS to $DEB" >&2; exit 1; }
  mkdir -p "$DEB/tmp" "$DEB/dev" "$DEB/proc"
  env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm-256color HOME=/root \
    "$FP" -0 -L -k 6.6.0-fastproot -r "$DEB" -b /dev -b /proc -w /root \
    /usr/bin/env bash -c '
      set -e
      echo "DEBIAN_ENV_TEST=$(/usr/bin/env | grep -c "^PATH=")"
      echo "DEBIAN_UNAME=$(uname -s -r -m) ID=$(id -u):$(id -g) ($(whoami))"
      echo "DEBIAN_EXE=$(readlink /proc/self/exe)"
      dpkg --version | head -n 1
      apt --version
      ldd /bin/ls | grep -E "vdso|libc\.so\.6"
      seq 1 100 | awk "{s+=\$1} END {print \"AWK_SUM=\" s}"
      # link2symlink must look like a real hardlink: useradd verifies
      # its lock with stat(lock).st_nlink == 2
      cd /root && rm -f hl hl2 && echo x > hl && ln hl hl2 && [ "$(stat -c %h hl2)" = 2 ] && echo "L2S_NLINK_OK"
      stat -c %h hl | grep -qx 2 && echo "L2S_NLINK_ORIG_OK"
      # Android denies NETLINK_AUDIT with EACCES; fastproot tries the kernel
      # first and maps only that EACCES to EPROTONOSUPPORT ("kernel without
      # audit"), while permissive kernels allow the socket natively.
      useradd -r -M -s /usr/sbin/nologin fp_probe && getent passwd fp_probe | cut -d: -f1-3
      userdel fp_probe
      groupadd -r fp_probe_grp && getent group fp_probe_grp | cut -d: -f1-3
      groupdel fp_probe_grp
      echo "ACCOUNT_TOOLS_OK"
    '
  PROOT_BIN="$(command -v proot || true)"
  if [ -n "$PROOT_BIN" ]; then
    t0=$(date +%s%N)
    n_proot=$(env -i PROOT_TMP_DIR="$PREFIX/tmp" PATH=/usr/bin:/bin "$PROOT_BIN" -0 -L -k 6.6.0-fastproot -r "$DEB" -b /dev -b /proc -w / /usr/bin/find /usr 2>/dev/null | wc -l) || n_proot=0
    t1=$(date +%s%N)
    echo "find /usr proot:     ms=$(( (t1 - t0) / 1000000 )) entries=$n_proot"
  else
    echo "SKIP: proot baseline not installed"
  fi

  t0=$(date +%s%N)
  n_fp=$(env -i PATH=/usr/bin:/bin "$FP" -0 -L -k 6.6.0-fastproot -r "$DEB" -b /dev -b /proc -w / /usr/bin/find /usr 2>/dev/null | wc -l)
  t1=$(date +%s%N)
  echo "find /usr fastproot: ms=$(( (t1 - t0) / 1000000 )) entries=$n_fp"
fi

echo "[7/11] External dev tools (node/npm & cargo --version) inside fastproot"
mkdir -p "$TD/devroot/tmp" "$TD/devroot/work" "$TD/devroot/dev" "$TD/devroot/proc" "$TD/devroot/system" "$TD/devroot/apex" "$TD/devroot/data/data/com.termux/files/usr"
if [ -x "$PREFIX/bin/node" ]; then
  "$FP" -r "$TD/devroot" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work \
    "$PREFIX/bin/node" -e "const fs=require('fs'); console.log('NODE_VER=' + process.version + ' WORK=' + fs.existsSync('/work'))"
else
  echo "SKIP: node not present at $PREFIX/bin/node"
fi
if [ -x "$PREFIX/bin/cargo" ]; then
  "$FP" -r "$TD/devroot" "${BINDS[@]}" -b "$PREFIX/tmp:/tmp" -w /work \
    "$PREFIX/bin/cargo" --version
else
  echo "SKIP: cargo not present at $PREFIX/bin/cargo"
fi

echo "[8/11] Two-path syscalls, link2symlink nlink and audit socket emulation"
cat > "$TD/twopath.c" << 'EOF'
static inline long sc6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5) : "memory","cc");
    return x0;
}
#define A_FDCWD   (-100)
#define O_PATH    0x200000
#define O_DIRECTORY 0x4000
#define O_CREAT   0x40
#define O_WRONLY  1
#define RENAME_NOREPLACE 1
static void fail(long code) { sc6(94, code, 0, 0, 0, 0, 0); for (;;) {} }
void _start(void) {
    /* dirfd-addressed rename: the translator must not clobber the first
     * translated path while resolving the second one */
    long d = sc6(56, A_FDCWD, (long)"/work", O_PATH | O_DIRECTORY, 0, 0, 0);
    if (d < 0) fail(1);
    sc6(35, d, (long)"tw_a", 0, 0, 0, 0);
    sc6(35, d, (long)"tw_b", 0, 0, 0, 0);
    sc6(35, d, (long)"tw_c", 0, 0, 0, 0);
    sc6(35, d, (long)"tw_d", 0, 0, 0, 0);
    long f = sc6(56, d, (long)"tw_a", O_CREAT | O_WRONLY, 0644, 0, 0);
    if (f < 0) fail(2);
    sc6(57, f, 0, 0, 0, 0, 0);
    f = sc6(56, d, (long)"tw_b", O_CREAT | O_WRONLY, 0644, 0, 0);
    if (f < 0) fail(3);
    sc6(57, f, 0, 0, 0, 0, 0);
    if (sc6(38, d, (long)"tw_a", d, (long)"tw_c", 0, 0) != 0) fail(4);
    if (sc6(276, d, (long)"tw_c", d, (long)"tw_d", RENAME_NOREPLACE, 0) != 0) fail(5);
    if (sc6(276, d, (long)"tw_d", d, (long)"tw_b", RENAME_NOREPLACE, 0) != -17) fail(6);
    if (sc6(79, d, (long)"tw_d", (long)(char[128]){0}, 0x100, 0, 0) != 0) fail(7);
    sc6(64, 1, (long)"TWOPATH_OK\n", 11, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
EOF
clang -O2 -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker "$TD/twopath.c" -o "$TD/sroot/work/twopath"
for mode in "" "--no-svc-patch"; do
  out=$("$FP" $mode -r "$TD/sroot" -b /dev -b /proc -w /work /work/twopath)
  [ "$out" = "TWOPATH_OK" ] || { echo "two-path rename got '$out' (mode=$mode)" >&2; exit 1; }
done

# Missing guest command must say why on stderr instead of a silent exit 127
rc=0
out=$("$FP" -r "$TD/sroot" -b /dev -b /proc /no/such/guest/bin 2>&1) || rc=$?
[ "$rc" = 127 ] || { echo "missing guest command rc=$rc" >&2; exit 1; }
grep -q "cannot execute '/no/such/guest/bin'" <<<"$out" \
  || { echo "missing exec diagnostic: $out" >&2; exit 1; }

#!/bin/sh
cat > "$TD/audit.c" << 'EOF'
static inline long sc6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5) : "memory","cc");
    return x0;
}
struct sockaddr_nl { unsigned short nl_family; unsigned short nl_pad; unsigned int nl_pid; unsigned int nl_groups; };
void _start(void) {
    /* Native parity: permissive kernels allow NETLINK_AUDIT; auditless or
     * SELinux-denied kernels surface the kernel-without-audit errno that
     * libaudit and shadow-utils expect (EACCES mapped by trap). */
    long fd = sc6(198 /*socket*/, 16 /*AF_NETLINK*/, 3 /*SOCK_RAW*/, 9 /*NETLINK_AUDIT*/, 0, 0, 0);
    if (fd >= 0) {
        sc6(57 /*close*/, fd, 0, 0, 0, 0, 0);
        sc6(64 /*write*/, 1, (long)"AUDIT_SOCK_OK\n", 14, 0, 0, 0);
    } else if (fd == -93 /* EPROTONOSUPPORT */) {
        sc6(64 /*write*/, 1, (long)"AUDIT_SOCK_EPROTONOSUPPORT\n", 27, 0, 0, 0);
    } else {
        sc6(94, 3, 0, 0, 0, 0, 0);
    }
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
EOF
clang -O2 -nostdlib -static -fPIE -Wl,-pie -Wl,--no-dynamic-linker "$TD/audit.c" -o "$TD/sroot/work/audit_sock"
out=$("$FP" -r "$TD/sroot" -b /dev -b /proc -w /work /work/audit_sock)
[ "$out" = "AUDIT_SOCK_EPROTONOSUPPORT" ] || [ "$out" = "AUDIT_SOCK_OK" ] \
  || { echo "audit socket emulation got '$out'" >&2; exit 1; }

echo "[8b/11] Compatibility: ftruncate RO, removed cwd, openat2 scope, memfd execveat"
out=$(bash "$ROOT_DIR/tests/compat_matrix.sh" "$FP") || { echo "compat_matrix failed: $out" >&2; exit 1; }
[ "$out" = "COMPAT_MATRIX_OK" ] || { echo "compat_matrix got '$out'" >&2; exit 1; }

echo "[9/11] Runtime syscall feature table matches native probe"
rc=0
bash "$ROOT_DIR/tests/features_test.sh" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 77 ] || exit "$rc"

echo "[9a/11] Probe JSON contract and svc metrics"
rc=0
bash "$ROOT_DIR/tests/probe_test.sh" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 77 ] || exit "$rc"

echo "[9b/11] Negative runtime regressions (overlay/RO bind/signal/launcher strict cases)"
rc=0
bash "$ROOT_DIR/tests/negative_runtime.sh" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 77 ] || exit "$rc"

echo "[9c/11] Differential overlay state-machine fuzzer (seeded, lower immutable)"
rc=0
bash "$ROOT_DIR/tests/overlay_fuzz.sh" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 77 ] || exit "$rc"

echo "[9d/11] Tier parity differential (default vs --no-preload vs Tier C only)"
rc=0
bash "$ROOT_DIR/tests/tier_parity.sh" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 77 ] || exit "$rc"

echo "[10/11] Runtime ENOSYS fallbacks (openat2/renameat2/statx/access/chmod/close_range)"
rc=0
bash "$ROOT_DIR/tests/fallback_runtime.sh" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 77 ] || exit "$rc"

echo "[11/11] Guest syscall coverage (unclassified nr fails; skip without root/strace)"
rc=0
bash "$ROOT_DIR/tests/syscall_coverage.sh" || rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -eq 77 ] || exit "$rc"

echo "ALL_TESTS_PASSED"
