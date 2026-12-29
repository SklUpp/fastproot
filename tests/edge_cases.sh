#!/usr/bin/env bash
# Edge-case battery ported from device exploration (fastproot8 Wave 4 +
# follow-up hunts): real-workload corners — git/archives, mmap/fork/locks,
# fd passing, epoll/timerfd/eventfd/inotify, seccomp proxy limits, SysV
# caps, abstract sockets, PTY, argv/env exec limits, overlay copy-up and
# >512-thread overlay stress, closed-stdout launch, deep paths.
# Tool-gated: sections whose guest tool is absent SKIP (rc 77), never fail.
#
# Usage: tests/edge_cases.sh [rootfs...]
#   FP_EDGE_ROOT: single rootfs override (full local runs with an
#                 installed toolset, e.g. a prepared distro copy).
#   default roots: $ENVROOT/{alpine,debian-trixie,ubuntu-questing} present.
# Exit: 0 all executed cases pass, 1 a case failed, 2 setup problem.
set -u
SELF=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")
CALLER_PWD=$PWD
cd "$(dirname "$SELF")" && . ./lib.sh

case "${1:-}" in
-h|--help) sed -n '2,/^set -u/p' "$SELF" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
-*) echo "unknown option: $1" >&2; exit 2 ;;
esac

ROOTS=("$@")
for i in "${!ROOTS[@]}"; do
    case ${ROOTS[$i]} in /*) ;; *) ROOTS[$i]="$CALLER_PWD/${ROOTS[$i]}" ;; esac
done
if [ -n "${FP_EDGE_ROOT:-}" ]; then
    ROOTS=("$FP_EDGE_ROOT")
elif [ "${#ROOTS[@]}" -eq 0 ]; then
    for n in alpine debian-trixie ubuntu-questing; do
        [ -d "$ENVROOT/$n" ] && ROOTS+=("$ENVROOT/$n")
    done
    [ "${#ROOTS[@]}" -gt 0 ] || { echo "edge_cases: no rootfs under ENVROOT=$ENVROOT" >&2; exit 2; }
fi
for r in "${ROOTS[@]}"; do
    [ -d "$r" ] && [ -f "$r/etc/passwd" ] ||
        { echo "edge_cases: rootfs unavailable: $r" >&2; exit 2; }
done
[ -x "$FP" ] || { echo "edge_cases: missing fastproot: $FP" >&2; exit 2; }

TMPBASE=${PROOT_TMP_DIR:-${TMPDIR:-${PREFIX:-/tmp}}}
TD=$(mktemp -d "$TMPBASE/fp-edge.XXXXXX") || { echo "edge_cases: cannot create run dir" >&2; exit 2; }
trap 'rm -rf "$TD"' EXIT

PASS=0; FAIL=0; SKIP=0; declare -a FAILED
CASEW="$TD/case"
ROOT=""
run_guest() { # <label> <flags...> -- <argv...>
    local label="$1"; shift
    local flags=()
    while [ "$1" != "--" ]; do flags+=("$1"); shift; done; shift
    rm -rf "$CASEW"; mkdir -p "$CASEW/shm"
    local out rc
    out=$(timeout 300 "$FP" "${flags[@]}" -r "$ROOT" -b /dev -b /proc \
        -b "$CASEW:/work" -b "$CASEW/shm:/dev/shm" -w /work -- "$@" 2>&1)
    rc=$?
    LAST_RC=$rc; LAST_OUT="$out"
}
judge() { # <section> <marker>
    local sec="$ROOTNAME/$1"
    if [ "$LAST_RC" -eq 77 ] || printf '%s' "$LAST_OUT" | grep -q "EDGE_SKIP"; then
        SKIP=$((SKIP+1)); echo "SKIP $sec"
    elif [ "$LAST_RC" -eq 0 ] && printf '%s' "$LAST_OUT" | grep -q "$2"; then
        PASS=$((PASS+1)); echo "PASS $sec"
    else
        FAIL=$((FAIL+1)); FAILED+=("$sec")
        echo "FAIL $sec rc=$LAST_RC"
        printf '%s\n' "$LAST_OUT" | tail -4 | sed 's/^/    /'
    fi
}
PRE='export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin HOME=/work TMPDIR=/tmp; cd /work; '

T_GIT="$PRE"'
command -v git >/dev/null || { echo EDGE_SKIP; exit 77; }
set -e
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
git init -q repo; cd repo
echo one > f.txt; git add .; git commit -qm c1
echo two >> f.txt; git commit -aqm c2
git checkout -qb feat; echo feat > feat.txt; git add .; git commit -qm c3
git checkout -q -
git merge -q --no-edit feat
[ "$(git rev-list --count HEAD)" = 3 ] || exit 10
git worktree add -q ../wt1 HEAD || exit 11
[ -f ../wt1/f.txt ] || exit 12
cd ..; git clone -q repo clone1 || exit 13
[ -f clone1/f.txt ] || exit 14
echo EDGE_GIT_OK
'

T_ARCH="$PRE"'
set -e
mkdir -p src/sub && printf "one\n" > src/sub/one.txt && printf "two\n" > src/two.txt
tar czf a.tgz src; mkdir x1; tar xzf a.tgz -C x1
[ "$(cat x1/src/sub/one.txt)" = one ] || exit 30
if tar -J -cf /dev/null -T /dev/null 2>/dev/null; then tar cJf a.tar.xz src && mkdir x2 && tar xJf a.tar.xz -C x2 && [ "$(cat x2/src/two.txt)" = two ] || exit 31; else echo ARCH_SUBSKIP tar-no-J; fi
if command -v zip >/dev/null && command -v unzip >/dev/null; then zip -q -r a.zip src && mkdir x3 && unzip -q a.zip -d x3 && [ "$(cat x3/src/two.txt)" = two ] || exit 32; else echo ARCH_SUBSKIP no-zip; fi
echo EDGE_ARCH_OK
'

T_PYCORE="$PRE"'
command -v python3 >/dev/null || { echo EDGE_SKIP; exit 77; }
python3 << "PYEOF"
import os, socket, mmap, fcntl, array, subprocess, sys, errno, ctypes
# mmap + fork shared visibility + truncate SIGBUS in child
open("/work/mm.bin", "wb").write(b"A" * (2*1024*1024))
fd = os.open("/work/mm.bin", os.O_RDWR)
mm = mmap.mmap(fd, 0)
mm[100] = 66
pid = os.fork()
if pid == 0: os._exit(0 if mm[100] == 66 else 3)
_, st = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(st) == 0
code = ("import mmap, os\nfd = os.open(\"/work/mm.bin\", os.O_RDWR)\n"
        "mm = mmap.mmap(fd, 0)\nos.ftruncate(fd, 10)\n"
        "try:\n    x = mm[1000000]\n    print(\"NOERROR\")\n"
        "except Exception as e:\n    print(\"BUSERR\", type(e).__name__)\n")
r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
mm.close(); os.close(fd)
assert "BUSERR" in (r.stdout + r.stderr) or r.returncode < 0, (r.returncode, r.stdout, r.stderr)
# fork storm small
for i in range(100):
    pid = os.fork()
    if pid == 0: os._exit(i % 7)
    _, st = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(st) == i % 7
# flock contention in-process pairs
fd = os.open("/work/lockf", os.O_CREAT | os.O_RDWR)
fcntl.flock(fd, fcntl.LOCK_EX)
pid = os.fork()
if pid == 0:
    fd2 = os.open("/work/lockf", os.O_RDWR)
    try:
        fcntl.flock(fd2, fcntl.LOCK_EX | fcntl.LOCK_NB); os._exit(5)
    except BlockingIOError:
        os._exit(0)
_, st = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(st) == 0
fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
# rename errno edges + EXDEV onto a different filesystem (/proc)
open("/work/rn.txt", "w").write("x")
try:
    os.rename("/work/rn.txt", "/proc/rn.txt"); raise AssertionError("exdev missing")
except OSError as e:
    assert e.errno == errno.EXDEV, e
os.makedirs("/work/rd/sub", exist_ok=True)
try:
    os.rename("/work/rd", "/work/rd/sub/inner"); raise AssertionError("einval missing")
except OSError as e:
    assert e.errno == errno.EINVAL, e
# SCM_RIGHTS fd passing
open("/work/pass.txt", "w").write("FDPASS_DATA")
s1, s2 = socket.socketpair()
pid = os.fork()
if pid == 0:
    s1.close()
    msg, fds, flags, addr = socket.recv_fds(s2, 1, socket.CMSG_SPACE(4))
    s2.sendall(b"OK" if os.read(fds[0], 100) == b"FDPASS_DATA" else b"BAD")
    os._exit(0)
s2.close()
fd = os.open("/work/pass.txt", os.O_RDONLY)
socket.send_fds(s1, [b"D"], [fd]); os.close(fd)
assert s1.recv(2) == b"OK"
os.waitpid(pid, 0)
# abstract socket pair
name = "\0edge-suite-abs"
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(name); srv.listen(1)
pid = os.fork()
if pid == 0:
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect(name)
    c.sendall(b"ping"); os._exit(0 if c.recv(4) == b"pong" else 4)
conn, _ = srv.accept()
assert conn.recv(4) == b"ping"
conn.sendall(b"pong")
_, st = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(st) == 0
print("EDGE_PYCORE_OK")
PYEOF
'

T_CPROBE="$PRE"'
CC=$(command -v gcc || command -v cc || command -v clang) || { echo EDGE_SKIP; exit 77; }
cat > ep.c << "EOF"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
int main(void){
  int ep = epoll_create1(0); if(ep<0) return 1;
  int tf = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK); if(tf<0) return 2;
  struct itimerspec its; memset(&its,0,sizeof its); its.it_value.tv_nsec = 100000000L;
  timerfd_settime(tf, 0, &its, NULL);
  struct epoll_event ev; ev.events = EPOLLIN; ev.data.fd = tf;
  if(epoll_ctl(ep, EPOLL_CTL_ADD, tf, &ev) < 0) return 3;
  int efd = eventfd(0, EFD_NONBLOCK); if(efd<0) return 4;
  unsigned long long v = 1;
  if(write(efd, &v, sizeof v) < 0) return 5;
  int ino = inotify_init1(IN_NONBLOCK); if(ino<0) return 6;
  if(inotify_add_watch(ino, "/work", IN_CREATE) < 0) return 7;
  int t = open("/work/ep-created.txt", O_CREAT|O_WRONLY, 0644); if(t>=0) close(t);
  struct epoll_event out[4];
  int n = epoll_wait(ep, out, 4, 2000);
  if(n <= 0) return 8;
  char buf[256]; int gotf = 0;
  for(int i = 0; i < n; i++) if(out[i].data.fd == tf){ long long x = 0; if(read(tf, &x, sizeof x) > 0) gotf = 1; }
  int gotio = read(ino, buf, sizeof buf) > 0;
  unsigned long long y = 0; int gotef = read(efd, &y, sizeof y) > 0 && y == 1;
  printf("EPOLL t=%d e=%d i=%d\n", gotf, gotef, gotio);
  return (gotf && gotef && gotio) ? 0 : 9;
}
EOF
"$CC" -O2 -o ep ep.c || exit 50
./ep || exit 51
echo EDGE_CPROBE_OK
'

T_SECCOMP="$PRE"'
CC=$(command -v gcc || command -v cc || command -v clang) || { echo EDGE_SKIP; exit 77; }
cat > sc.c << "EOF"
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <stddef.h>
#include <stdint.h>
/* self-contained seccomp UAPI (musl toolsets may lack linux/*.h) */
struct sock_filter { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct sock_fprog { unsigned short len; struct sock_filter *filter; };
struct seccomp_data { int nr; uint32_t arch; };
#define SECCOMP_MODE_FILTER 2
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#define AUDIT_ARCH_AARCH64 0xC00000B7U
#define BPF_LD 0x00
#define BPF_JMP 0x05
#define BPF_RET 0x06
#define BPF_W 0x00
#define BPF_ABS 0x20
#define BPF_JEQ 0x10
#define BPF_K 0x00
#include <errno.h>
#include <sys/wait.h>
static int install_n(int n){
  struct sock_filter *f = calloc(n + 5, sizeof(struct sock_filter));
  if(!f) return -9;
  f[0] = (struct sock_filter){ BPF_LD|BPF_W|BPF_ABS, 0, 0, offsetof(struct seccomp_data, arch) };
  f[1] = (struct sock_filter){ BPF_JMP|BPF_JEQ|BPF_K, 1, 0, AUDIT_ARCH_AARCH64 };
  f[2] = (struct sock_filter){ BPF_RET|BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS };
  for(int i = 0; i < n; i++) f[3+i] = (struct sock_filter){ BPF_JMP|BPF_JEQ|BPF_K, 0, 1, 0x1000 + i };
  f[3+n] = (struct sock_filter){ BPF_RET|BPF_K, 0, 0, SECCOMP_RET_ALLOW };
  f[4+n] = (struct sock_filter){ BPF_RET|BPF_K, 0, 0, SECCOMP_RET_ALLOW };
  struct sock_fprog prog = { .len = (unsigned short)(n + 5), .filter = f };
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  errno = 0;
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}
int main(void){
  struct { int n; int want_ok; } cases[] = { {100, 1}, {4000, 1}, {4080, 0} };
  for(int i = 0; i < 3; i++){
    pid_t p = fork();
    if(p == 0){
      int r = install_n(cases[i].n);
      printf("SECCOMP_N %d rc=%d errno=%d\n", cases[i].n, r, errno);
      fflush(stdout);
      _exit(r == 0 ? 0 : 3);
    }
    int st; waitpid(p, &st, 0);
    int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    if(ok != cases[i].want_ok){ printf("SECCOMP_CASE_FAIL n=%d\n", cases[i].n); return 1; }
  }
  printf("EDGE_SECCOMP_OK\n");
  return 0;
}
EOF
"$CC" -O2 -o sc sc.c || exit 60
./sc || exit 61
'

T_SYSVLIB="$PRE"'
command -v python3 >/dev/null || { echo EDGE_SKIP; exit 77; }
python3 << "PYEOF"
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
libc.shmat.restype = ctypes.c_void_p
ids = []
last = None
for i in range(200):
    sid = libc.shmget(0, 4096, 0o1000 | 0o600)
    if sid < 0:
        last = ctypes.get_errno(); break
    ids.append(sid)
for sid in ids:
    libc.shmctl(sid, 0, None)
assert len(ids) == 64, len(ids)
assert last == errno.ENOSPC, last
print("EDGE_SYSVLIM_OK")
PYEOF
'

T_ARGVENV="$PRE"'
command -v python3 >/dev/null || { echo EDGE_SKIP; exit 77; }
python3 << "PYEOF"
import subprocess, os, sys, errno
args = [sys.executable, "-c", "import sys; print(len(sys.argv))"] + ["a%d" % i for i in range(1500)]
out = subprocess.run(args, capture_output=True, text=True)
assert out.stdout.strip() == "1501", out.stdout
env = dict(os.environ)
for i in range(400): env["FPV%d" % i] = "v" * 200
out2 = subprocess.run([sys.executable, "-c", "import os; print(len([k for k in os.environ if k.startswith(\"FPV\")]))"], capture_output=True, text=True, env=env)
assert out2.stdout.strip() == "400", out2.stdout
import resource
resource.setrlimit(resource.RLIMIT_STACK, (8*1024*1024, 8*1024*1024))
big = dict(os.environ); total = 0; i = 0
while total < 4*1024*1024:
    big["BIGE%d" % i] = "v" * 1000; total += 1000; i += 1
try:
    os.execve(sys.executable, [sys.executable, "-c", "print(1)"], big)
    raise AssertionError("e2big missing")
except OSError as e:
    assert e.errno == errno.E2BIG, e.errno
print("EDGE_ARGVENV_OK")
PYEOF
'

T_PTY_SOAK="$PRE"'
command -v python3 >/dev/null || { echo EDGE_SKIP; exit 77; }
python3 << "PYEOF"
import pty, os, select, time, resource
pid, fd = pty.fork()
if pid == 0:
    os.execv("/bin/sh", ["/bin/sh", "-c", "echo hello-pty"])
out = b""; deadline = time.time() + 15
while time.time() < deadline:
    r, _, _ = select.select([fd], [], [], 0.5)
    if fd in r:
        try: chunk = os.read(fd, 1024)
        except OSError: break
        if not chunk: break
        out += chunk
os.waitpid(pid, 0)
assert b"hello-pty" in out, out
errs = 0
for i in range(30000):
    try:
        f = os.open("/etc/hosts", os.O_RDONLY); os.close(f)
        os.stat("/etc/hostname")
    except OSError:
        errs += 1
assert errs == 0, errs
print("EDGE_PTY_SOAK_OK")
PYEOF
'

T_DEEPPATH="$PRE"'
command -v python3 >/dev/null || { echo EDGE_SKIP; exit 77; }
python3 << "PYEOF"
import os, errno
comp = "d" * 20
os.chdir("/work")
for i in range(150):
    try: os.mkdir(comp)
    except FileExistsError: pass
    os.chdir(comp)
open("leaf.txt", "w").write("leaf")
absleaf = "/work/" + "/".join([comp] * 150) + "/leaf.txt"
assert len(absleaf) < 4096
with open(absleaf) as f: assert f.read() == "leaf"
# guest path over the native 4095 limit must fail ENAMETOOLONG (not truncation)
toolong = "/work/" + "/".join([comp] * 195) + "/leaf.txt"
assert len(toolong) > 4095
try:
    open(toolong).read()
    raise AssertionError("toolong opened")
except OSError as e:
    assert e.errno == errno.ENAMETOOLONG, e.errno
print("EDGE_DEEPPATH_OK")
PYEOF
'

run_battery() {
    local root="$1"
    ROOT="$root"; ROOTNAME="$(basename "$root")"
    echo "===== edge_cases: $ROOTNAME ====="
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_GIT"; judge GIT EDGE_GIT_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_ARCH"; judge ARCH EDGE_ARCH_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_PYCORE"; judge PYCORE EDGE_PYCORE_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_CPROBE"; judge CPROBE EDGE_CPROBE_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_SECCOMP"; judge SECCOMP EDGE_SECCOMP_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_SYSVLIB"; judge SYSVLIM EDGE_SYSVLIM_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_ARGVENV"; judge ARGVENV EDGE_ARGVENV_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_PTY_SOAK"; judge PTY_SOAK EDGE_PTY_SOAK_OK
    CASEW="$TD/case"; run_guest x -- /bin/sh -c "$T_DEEPPATH"; judge DEEPPATH EDGE_DEEPPATH_OK

    # Overlay: whiteout lifecycle + copy-up content/mode (guest-visible)
    local U="$TD/upper-$ROOTNAME"; mkdir -p "$U"
    CASEW="$TD/case"
    run_guest x "--overlay=$U" -- /bin/sh -c "$PRE"'
command -v python3 >/dev/null || { echo EDGE_SKIP; exit 77; }
set -e
mkdir -p /tmp/ovt/sub
printf "lower-v1\n" > /tmp/ovt/sub/data.txt
chmod 0600 /tmp/ovt/sub/data.txt
cat /tmp/ovt/sub/data.txt | grep -q lower-v1
rm /tmp/ovt/sub/data.txt
if [ -e /tmp/ovt/sub/data.txt ]; then exit 20; fi
echo recreated > /tmp/ovt/sub/data.txt
[ "$(cat /tmp/ovt/sub/data.txt)" = recreated ] || exit 21
rm /tmp/ovt/sub/data.txt
if [ -e /tmp/ovt/sub/data.txt ]; then exit 22; fi
echo EDGE_OVLWH_OK
'
    judge OVLWH EDGE_OVLWH_OK

    # Overlay: >512-thread stress (regression: shared mode word corrupted
    # lower files via spurious copy-up). Errors must stay 0 and no empty
    # upper shadow of a read-only lower file may appear.
    U="$TD/upper700-$ROOTNAME"; mkdir -p "$U"
    CASEW="$TD/case"
    run_guest x "--overlay=$U" -- /bin/sh -c "$PRE"'
command -v python3 >/dev/null || { echo EDGE_SKIP; exit 77; }
python3 << "PYEOF"
import threading, os
N = 600
def worker(n, barrier, errs, lock):
    try:
        barrier.wait(timeout=120)
        for _ in range(10):
            with open("/etc/hostname") as f:
                if not f.read(): raise IOError("empty hostname")
            p = "/tmp/ovl-t%d.txt" % n
            with open(p, "w") as f: f.write("x")
            with open(p) as f:
                if f.read() != "x": raise IOError("content")
            os.unlink(p)
    except Exception as e:
        with lock: errs.append(repr(e))
barrier = threading.Barrier(N)
errs = []; lock = threading.Lock()
ts = [threading.Thread(target=worker, args=(i, barrier, errs, lock)) for i in range(N)]
for t in ts: t.start()
for t in ts: t.join()
print("OVL700_ERRORS", len(errs), errs[:2])
assert not errs, errs[:3]
print("EDGE_OVL700_OK")
PYEOF
'
    judge OVL700 EDGE_OVL700_OK
    if [ -e "$U/etc/hostname" ] && [ ! -s "$U/etc/hostname" ]; then
        FAIL=$((FAIL+1)); FAILED+=("$ROOTNAME/OVL700-empty-upper")
        echo "FAIL $ROOTNAME/OVL700-empty-upper (0-byte upper/etc/hostname)"
    fi
}

for r in "${ROOTS[@]}"; do run_battery "$r"; done

# Closed-stdout launch: guest file writes must not be polluted by stdout.
PYBIN=""
[ -x "${ROOTS[0]}/usr/bin/python3" ] && PYBIN=/usr/bin/python3
[ -z "$PYBIN" ] && [ -x "${ROOTS[0]}/bin/python3" ] && PYBIN=/bin/python3
if [ -n "$PYBIN" ]; then
    ROOT="${ROOTS[0]}"; ROOTNAME="$(basename "$ROOT")"
    CASEW="$TD/case"; rm -rf "$CASEW"; mkdir -p "$CASEW/shm"
    timeout 120 "$FP" -r "$ROOT" -b /dev -b /proc -b "$CASEW:/work" -b "$CASEW/shm:/dev/shm" -w /work \
        -- "$PYBIN" -c "
import os, sys
fd = os.open('/work/stdtest.txt', os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
os.write(fd, b'via_fd\n')
os.close(fd)
try:
    sys.stdout.write('SHOULD_NOT_APPEAR_IN_FILE\n'); sys.stdout.flush()
except OSError:
    pass
" 1>&- >/dev/null 2>&1
    rc=$?
    if [ "$rc" -eq 0 ] && [ "$(cat "$CASEW/stdtest.txt" 2>/dev/null)" = "via_fd" ]; then
        PASS=$((PASS+1)); echo "PASS $ROOTNAME/CLOSED_STDOUT"
    else
        FAIL=$((FAIL+1)); FAILED+=("$ROOTNAME/CLOSED_STDOUT")
        echo "FAIL $ROOTNAME/CLOSED_STDOUT rc=$rc content=[$(cat "$CASEW/stdtest.txt" 2>/dev/null)]"
    fi
else
    SKIP=$((SKIP+1)); echo "SKIP $(basename "${ROOTS[0]}")/CLOSED_STDOUT"
fi

echo "EDGE_CASES pass=$PASS fail=$FAIL skip=$SKIP"
if [ "$FAIL" -gt 0 ]; then printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1; fi
echo "EDGE_CASES_OK"
