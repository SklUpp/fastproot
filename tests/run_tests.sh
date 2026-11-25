#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FP="$ROOT_DIR/bin/fastproot"
ALPINE_ROOTFS="$ROOT_DIR/../lkl-probe/rootfs-prep/rootfs"
DEBIAN_TAR="/data/data/com.termux/files/usr/var/lib/proot-distro/dlcache/debian-trixie-aarch64-pd-v4.37.0.tar.xz"

if [ ! -x "$FP" ]; then
  echo "Building fastproot..."
  make -C "$ROOT_DIR"
fi

TD=$(mktemp -d "${TMPDIR:-$PREFIX/tmp}/fp-suite.XXXXXX")
trap 'rm -rf "$TD"' EXIT

echo "[1/5] Static no-libc ELF test (getcwd, openat, execve chain)"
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

echo "[2/5] Unix socket AF_UNIX bind/connect (>108 byte host path) test"
cat > "$TD/unixsock.c" << 'EOF'
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un addr = {0};
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, "/tmp/fp_test.sock");
    unlink("/tmp/fp_test.sock");
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) { perror("bind"); return 1; }
    if (listen(srv, 1) != 0) { perror("listen"); return 1; }
    int cli = socket(AF_UNIX, SOCK_STREAM, 0);
    if (connect(cli, (struct sockaddr *)&addr, sizeof(addr)) != 0) { perror("connect"); return 1; }
    int acc = accept(srv, NULL, NULL);
    write(cli, "PING", 4);
    char buf[8] = {0};
    read(acc, buf, 4);
    printf("UNIX_SOCK=%s\n", buf);
    close(acc); close(cli); close(srv);
    unlink("/tmp/fp_test.sock");
    return strcmp(buf, "PING") == 0 ? 0 : 1;
}
EOF
clang -O2 "$TD/unixsock.c" -o "$TD/sroot/work/unixsock"
"$FP" -r "$TD/sroot" -b /dev -b /proc -b "$PREFIX:$PREFIX" -b /system -b /apex -w /work /work/unixsock

echo "[3/5] Alpine (musl + busybox) built-in commands test"
if [ -d "$ALPINE_ROOTFS" ]; then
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
else
  echo "SKIP: Alpine rootfs not found at $ALPINE_ROOTFS"
fi

echo "[4/5] Debian Trixie (glibc) built-in linux env & coreutils + find benchmark"
if [ -f "$DEBIAN_TAR" ]; then
  mkdir -p "$TD/deb"
  tar -xJf "$DEBIAN_TAR" --strip-components=1 -C "$TD/deb" 2>/dev/null
  mkdir -p "$TD/deb/tmp" "$TD/deb/dev" "$TD/deb/proc"
  env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm-256color HOME=/root \
    "$FP" -0 -L -k 6.6.0-fastproot -r "$TD/deb" -b /dev -b /proc -w /root \
    /usr/bin/env bash -c '
      set -e
      echo "DEBIAN_ENV_TEST=$(/usr/bin/env | grep -c "^PATH=")"
      echo "DEBIAN_UNAME=$(uname -s -r -m) ID=$(id -u):$(id -g) ($(whoami))"
      echo "DEBIAN_EXE=$(readlink /proc/self/exe)"
      dpkg --version | head -n 1
      apt --version
      ldd /bin/ls | grep -E "vdso|libc\.so\.6"
      seq 1 100 | awk "{s+=\$1} END {print \"AWK_SUM=\" s}"
    '
  PROOT_BIN="$(command -v proot)"
  t0=$(date +%s%N)
  n_proot=$(env -i PROOT_TMP_DIR="$PREFIX/tmp" PATH=/usr/bin:/bin "$PROOT_BIN" -0 -L -k 6.6.0-fastproot -r "$TD/deb" -b /dev -b /proc -w / /usr/bin/find /usr 2>/dev/null | wc -l)
  t1=$(date +%s%N)
  echo "find /usr proot:     ms=$(( (t1 - t0) / 1000000 )) entries=$n_proot"

  t0=$(date +%s%N)
  n_fp=$(env -i PATH=/usr/bin:/bin "$FP" -0 -L -k 6.6.0-fastproot -r "$TD/deb" -b /dev -b /proc -w / /usr/bin/find /usr 2>/dev/null | wc -l)
  t1=$(date +%s%N)
  echo "find /usr fastproot: ms=$(( (t1 - t0) / 1000000 )) entries=$n_fp"
else
  echo "SKIP: Debian tarball not found at $DEBIAN_TAR"
fi

echo "[5/5] External dev tools (node/npm & cargo --version) inside fastproot"
mkdir -p "$TD/devroot/tmp" "$TD/devroot/work" "$TD/devroot/dev" "$TD/devroot/proc" "$TD/devroot/system" "$TD/devroot/apex" "$TD/devroot/data/data/com.termux/files/usr"
"$FP" -r "$TD/devroot" -b /dev -b /proc -b /system -b /apex -b "$PREFIX:$PREFIX" -b "$PREFIX/tmp:/tmp" -w /work \
  "$PREFIX/bin/node" -e "const fs=require('fs'); console.log('NODE_VER=' + process.version + ' WORK=' + fs.existsSync('/work'))"
"$FP" -r "$TD/devroot" -b /dev -b /proc -b /system -b /apex -b "$PREFIX:$PREFIX" -b "$PREFIX/tmp:/tmp" -w /work \
  "$PREFIX/bin/cargo" --version

echo "ALL_TESTS_PASSED"
