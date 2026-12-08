#!/usr/bin/env bash
# Deep combination/stress tests: threads, deep paths, many entries, sockets,
# FIFOs, mmap, POSIX locks, signals, rlimits, exec ladders, svc-site cap.
# Usage: tests/deep.sh [roots...]
#   full set runs in admin mode (-0 -L); the heavy subset repeats in plain
#   (no -0/-L) and --no-svc-patch modes for debian-trixie and alpine.
set -u
cd "$(dirname "$0")" && . ./lib.sh

ROOTS=("$@")
if [ "${#ROOTS[@]}" -eq 0 ]; then
    for d in "$ENVROOT"/*/; do [ -d "$d" ] && ROOTS+=("${d%/}"); done
fi
[ "${#ROOTS[@]}" -gt 0 ] || { echo "no rootfs under $ENVROOT" >&2; exit 2; }

GPATH='PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH;'

run_mode() { # <mode> <root> <script>
    local mode=$1 R=$2 script=$3
    case "$mode" in
    admin) fp_sh "$R" "$script" ;;
    plain) "$FP" --clean-env -k "$FP_KREL" -r "$R" "${BINDS[@]}" /bin/sh -c "$GPATH $script" ;;
    nosvc) "$FP" --clean-env --no-svc-patch -k "$FP_KREL" -r "$R" "${BINDS[@]}" /bin/sh -c "$GPATH $script" ;;
    esac
}

fixtures() { # <root>
    local R=$1
    rm -rf "$R/work/deep"
    mkdir -p "$R/work/deep" "$R/tmp"
    cat > "$R/work/deep/threads.c" <<'EOF'
#include <pthread.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static void *w(void *arg) {
    long id = (long)arg, ok = 0;
    struct stat st;
    for (int i = 0; i < 1500; i++) {
        if (stat("/etc/passwd", &st) == 0) ok++;
        int fd = open("/etc/hostname", O_RDONLY);
        if (fd >= 0) { close(fd); ok++; }
        if (i % 100 == id % 100) sched_yield();
    }
    return (void *)ok;
}
int main(void) {
    pthread_t t[8]; long got = 0, sum = 0;
    for (long i = 0; i < 8; i++) pthread_create(&t[i], 0, w, (void *)i);
    for (int i = 0; i < 8; i++) { void *r; pthread_join(t[i], &r); got += (long)r; }
    sum = 8L * 3000;
    printf("threads=%ld/%ld\n", got, sum);
    return got == sum ? 0 : 1;
}
EOF
    cat > "$R/work/deep/mmap.c" <<'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    int fd = open("/tmp/deep.mmap", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 1;
    if (ftruncate(fd, 65536) != 0) return 2;
    char *p = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return 3;
    memcpy(p, "shared-data", 11);
    if (msync(p, 65536, MS_SYNC) != 0) return 4;
    int bad = strncmp(p, "shared-data", 11);
    if (fork() == 0) { close(fd); _exit(bad ? 5 : 0); }
    int st = 0; wait(&st);
    munmap(p, 65536); close(fd);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 6;
}
EOF
    cat > "$R/work/deep/sigs.c" <<'EOF'
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
static volatile sig_atomic_t got;
static void h(int s) { (void)s; got++; }
int main(void) {
    struct sigaction sa; sa.sa_handler = h; sigemptyset(&sa.sa_mask); sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, 0);
    pid_t p = fork();
    if (p == 0) _exit(7);
    int st = 0; waitpid(p, &st, 0);
    if (WEXITSTATUS(st) != 7) return 1;
    pid_t q = fork();
    if (q == 0) { pause(); _exit(0); }
    kill(q, SIGTERM);
    int st2 = 0; waitpid(q, &st2, 0);
    printf("sig-ok\n");
    return (got >= 1 && WIFSIGNALED(st2) && WTERMSIG(st2) == SIGTERM) ? 0 : 2;
}
EOF
    cat > "$R/work/deep/fcntl_lock.py" <<'EOF'
import fcntl, os, sys, time
path, n = sys.argv[1], int(sys.argv[2])
for _ in range(n):
    with open(path, "r+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        v = int(f.read() or "0")
        f.seek(0); f.write(str(v + 1)); f.flush()
        fcntl.flock(f, fcntl.LOCK_UN)
EOF
    cat > "$R/work/deep/unix_sock.py" <<'EOF'
import os, socket, threading
p = "/tmp/deep.sock"
try: os.unlink(p)
except FileNotFoundError: pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(p); srv.listen(1)
def serve():
    c, _ = srv.accept(); c.sendall(c.recv(64).upper()); c.close()
threading.Thread(target=serve, daemon=True).start()
c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect(p)
c.sendall(b"hello-unix"); assert c.recv(64) == b"HELLO-UNIX"
t = socket.socket(); t.bind(("127.0.0.1", 0)); t.listen(1)
port = t.getsockname()[1]
def tcp():
    c2, _ = t.accept(); c2.sendall(b"ok"); c2.close()
threading.Thread(target=tcp, daemon=True).start()
c2 = socket.create_connection(("127.0.0.1", port), timeout=5)
assert c2.recv(8) == b"ok"
print("sock-ok")
EOF
    cat > "$R/work/deep/exec_ladder.sh" <<'EOF'
#!/bin/sh
n=$1
f=/tmp/deep.ladder
[ "$n" = 40 ] && : > "$f"
case $n in ''|*[!0-9]*) exit 9;; esac
[ "$n" -le 0 ] && { echo "ladder-ok $(wc -l < "$f")"; exit 0; }
echo x >> "$f"
exec /bin/sh /work/deep/exec_ladder.sh $((n - 1))
EOF
    # binary with more supported svc sites than MAX_SVC_SITES (2048..8192)
    python3 - "$R/work/deep/svccap.c" <<'PY'
import sys
n = 8500
out = ["""static inline long sc6(long nr, long a, long b, long c, long d, long e, long f) {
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
"""]
for i in range(n):
    out.append("__attribute__((noinline)) static long f%d(void) {\n"
               "    long fd = sc6(56, -100, (long)\"/dev/null\", 0, 0, 0, 0);\n"
               "    if (fd >= 0) sc6(57, fd, 0,0,0,0,0);\n"
               "    return fd >= 0;\n}\n" % i)
out.append("void _start(void) {\n    long bad = 0;\n")
for i in range(n):
    out.append("    if (!f%d()) bad++;\n" % i)
out.append("""    char m[8]; int k = 0;
    if (!bad) { m[k++]='o'; m[k++]='k'; }
    else { m[k++]='b'; m[k++]='a'; m[k++]='d'; }
    m[k++]=(char)10;
    sc6(64, 1, (long)m, k, 0, 0, 0);
    sc6(94, bad ? 1 : 0, 0,0,0,0,0);
    for (;;) {}
}
""")
open(sys.argv[1], "w").write("".join(out))
PY
}

sc_threads() {
    check_eq "threads8_pthread" threads=24000/24000 \
        run_mode "$MODE" "$R" 'cd /work/deep && gcc -O2 -pthread -o th threads.c && ./th'
}

sc_pythreads() {
    have python3 && check_eq "threads8_python" py-ok run_mode "$MODE" "$R" \
        'python3 -c "
import threading
acc=[0]*8
def w(i):
    for _ in range(3000): acc[i]+=1
ts=[threading.Thread(target=w,args=(i,)) for i in range(8)]
[t.start() for t in ts]; [t.join() for t in ts]
print(\"py-ok\" if acc==[3000]*8 else \"py-bad\")"' \
    || skip threads8_python "python3 missing"
}

sc_deep_path() {
    check_eq deep_dirs 30 run_mode "$MODE" "$R" \
        'python3 -c "
import os,shutil
base=\"/tmp/deepdir\"; shutil.rmtree(base,ignore_errors=True); os.makedirs(base)
p=base
for i in range(30): p=os.path.join(p,\"d%02d\"%i); os.mkdir(p)
open(os.path.join(p,\"f\"),\"w\").write(\"x\")
assert os.path.getsize(os.path.join(p,\"f\"))==1
os.symlink(\"/tmp/deepdir\", base+\"/link30\")
assert open(os.path.join(base+\"/link30\", *[\"d%02d\"%i for i in range(30)], \"f\")).read()==\"x\"
print(30)
shutil.rmtree(base)"'
    check_eq deep_eloop ELOOP run_mode "$MODE" "$R" \
        'python3 -c "
import os,errno
p=\"/tmp/deeploop\"
shutil=__import__(\"shutil\"); shutil.rmtree(p,ignore_errors=True); os.makedirs(p)
for i in range(45): os.symlink(\"s%d\"%(i+1), os.path.join(p,\"s%d\"%i))
try: os.stat(p+\"/s0\")
except OSError as e: print(\"ELOOP\" if e.errno==errno.ELOOP else \"E%d\"%e.errno)
shutil.rmtree(p)"'
}

sc_long_names() {
    check_eq long_unicode ok run_mode "$MODE" "$R" \
        'python3 -c "
import os,shutil
d=\"/tmp/deepnames\"; shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
n1=\"ж\"*100 + \".txt\"; n2=\"é\"*127
open(os.path.join(d,n1),\"w\").write(\"a\")
open(os.path.join(d,n2),\"w\").write(\"b\")
os.rename(os.path.join(d,n1), os.path.join(d,\"r\"+n1))
assert sorted(os.listdir(d))==sorted([\"r\"+n1,n2])
assert open(os.path.join(d,\"r\"+n1)).read()==\"a\"
print(\"ok\"); shutil.rmtree(d)"'
}

sc_many_entries() {
    check_eq many_entries 5000 run_mode "$MODE" "$R" \
        'python3 -c "
import os,shutil
d=\"/tmp/deepmany\"; shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
for i in range(5000): open(os.path.join(d,\"f%05d\"%i),\"w\").close()
assert len(os.listdir(d))==5000
print(len(os.listdir(d))); shutil.rmtree(d)"'
}

sc_fifo() {
    check_eq fifo_chat fifo-ok run_mode "$MODE" "$R" \
        'rm -f /tmp/deep.fifo && mkfifo /tmp/deep.fifo
        ( printf "ping-through-fifo\n" > /tmp/deep.fifo ) &
        r=$(cat /tmp/deep.fifo); wait
        [ "$r" = ping-through-fifo ] && echo fifo-ok'
}

sc_sockets() {
    have python3 && check_eq sockets_af_unix_tcp sock-ok \
        run_mode "$MODE" "$R" 'python3 /work/deep/unix_sock.py' \
        || skip sockets_af_unix_tcp "python3 missing"
}

sc_mmap() {
    check_eq mmap_shared mmap-ok run_mode "$MODE" "$R" \
        'cd /work/deep && gcc -O2 -o mm mmap.c && ./mm && echo mmap-ok'
}

sc_locks() {
    check_eq fcntl_locks 200 run_mode "$MODE" "$R" \
        'printf 0 > /tmp/deep.lock
        python3 /work/deep/fcntl_lock.py /tmp/deep.lock 100 &
        p1=$!
        python3 /work/deep/fcntl_lock.py /tmp/deep.lock 100
        wait $p1
        cat /tmp/deep.lock'
}

sc_signals() {
    check_eq signals "sig-ok" run_mode "$MODE" "$R" \
        'cd /work/deep && gcc -O2 -o sg sigs.c && ./sg'
}

sc_rlimit() {
    check_eq rlimit_emfile EMFILE run_mode "$MODE" "$R" \
        'ulimit -n 64
        python3 -c "
import errno,resource
assert resource.getrlimit(resource.RLIMIT_NOFILE)[0]==64
try:
    fs=[open(\"/tmp/rl%d\"%i,\"w\") for i in range(200)]
    print(\"opened\")
except OSError as e:
    print(\"EMFILE\" if e.errno==errno.EMFILE else \"E%d\"%e.errno)"'
}

sc_exec_ladder() {
    check_eq exec_ladder "ladder-ok 40" run_mode "$MODE" "$R" \
        'chmod +x /work/deep/exec_ladder.sh && /bin/sh /work/deep/exec_ladder.sh 40'
}

sc_shebang_argv0() {
    # Native Linux passes the interpreter the execve filename string, not the
    # resolved target: a symlink keeps its spelling, a relative path stays
    # relative, symlinked directory components stay spelled, PATH passes the
    # candidate the shell opened, and a 2-level chain passes the parent's
    # shebang interpreter path to the next level. The guest asserts each case
    # against its own $d (pid-unique dir), so expected spellings are dynamic:
    #   abs=$d/abs rel=./abs dir=$d/dlink/x.sh arg=$d/arg.sh
    #   chain=$d/midlink.sh path=$d/pbin/p env=$d/envlink
    check_eq shebang_argv0 ok \
        run_mode "$MODE" "$R" '
        d=$(mktemp -d /tmp/sb0.XXXXXX) || { echo mktemp-failed; exit 1; }; mkdir -p "$d/real" "$d/realbin"
        cat > "$d/real/s.sh" <<\EOF
#!/bin/sh
echo "$0"
EOF
        chmod +x "$d/real/s.sh"
        ln -s "$d/real/s.sh" "$d/abs"
        ln -s "$d/real" "$d/dlink"
        cat > "$d/real/x.sh" <<\EOF
#!/bin/sh
echo "$0"
EOF
        chmod +x "$d/real/x.sh"
        cat > "$d/arg.sh" <<\EOF
#!/bin/sh -e
echo "$0"
EOF
        chmod +x "$d/arg.sh"
        cat > "$d/mid.sh" <<\EOF
#!/bin/sh
echo "$0"
EOF
        chmod +x "$d/mid.sh"
        ln -s "$d/mid.sh" "$d/midlink.sh"
        printf "#!%s/midlink.sh\n" "$d" > "$d/top.sh"
        chmod +x "$d/top.sh"
        cat > "$d/realbin/p" <<\EOF
#!/bin/sh
echo "$0"
EOF
        chmod +x "$d/realbin/p"
        ln -s "$d/realbin" "$d/pbin"
        cat > "$d/env.sh" <<\EOF
#!/usr/bin/env sh
echo "$0"
EOF
        chmod +x "$d/env.sh"
        ln -s "$d/env.sh" "$d/envlink"
        bad=
        [ "$("$d/abs")" = "$d/abs" ] || bad="$bad abs"
        [ "$(cd "$d" && ./abs)" = "./abs" ] || bad="$bad rel"
        [ "$("$d/dlink/x.sh")" = "$d/dlink/x.sh" ] || bad="$bad dir"
        [ "$("$d/arg.sh")" = "$d/arg.sh" ] || bad="$bad arg"
        [ "$("$d/top.sh")" = "$d/midlink.sh" ] || bad="$bad chain"
        [ "$(PATH="$d/pbin:$PATH" p)" = "$d/pbin/p" ] || bad="$bad path"
        [ "$("$d/envlink")" = "$d/envlink" ] || bad="$bad env"
        printf "%s\n" "${bad:-ok}"
        rm -rf "$d"'
}

sc_execveat_spelling() {
    # Descriptor-based exec under -L must not leak host paths or internal
    # /.fp.l2s.<pid>.<seq> backing names into the interpreter's argv[1].
    # cwd != dirfd forces the /proc/self/fd spelling (validated loader-side);
    # AT_EMPTY_PATH keeps the resolved guest path except for shadow entries,
    # where it uses the descriptor and clears FD_CLOEXEC only immediately
    # before the exec. The shadow precondition is decided by this harness on
    # the host filesystem (guest lstat hides the -L emulation), so a real
    # hardlink cannot make the CLOEXEC case pass vacuously.
    if ! have gcc; then
        skip execveat_spelling "gcc missing"
        skip execveat_spelling_cloexec "gcc missing"
        return
    fi
    local d hd shadow=no
    d=$(run_mode "$MODE" "$R" '
        d=$(mktemp -d /work/deep/ev.XXXXXX) || exit 1
        cat > "$d/s.sh" <<\EOF
#!/bin/sh
echo "RUN:$0"
EOF
        chmod +x "$d/s.sh"
        cat > "$d/t.c" <<\EOF
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
extern char **environ;
int main(int argc, char **argv) {
    const char *mode = argv[1], *dir = argv[2], *rel = argv[3];
    char p[2048];
    char *av[] = {(char *)rel, (char *)"x", NULL};
    snprintf(p, sizeof(p), "%s/%s", dir, rel);
    if (chdir("/") != 0) { perror("chdir"); return 3; }
    if (mode[0] == (char)100) {
        int fd = open(dir, O_RDONLY | O_DIRECTORY);
        if (fd < 0) { perror("open-dir"); return 4; }
        execveat(fd, rel, av, environ, 0);
        perror("execveat-dirfd"); return 5;
    }
    if (mode[0] == (char)114) {
        /* Post-clear failure injection: the script+interpreter resolve before
         * the deferred clear, then the only execve is <loader>. Strip execute
         * from the private loader copy bound at argv[4] so that execve fails
         * EACCES right after the clear, then check the fd flags were restored.
         * (ETXTBSY on the interpreter cannot be used: fastproot maps the
         * interpreter and never executes it with execve.) */
        int fd = open(p, O_RDONLY | O_CLOEXEC), err, fl;
        if (fd < 0) { perror("open-restore"); return 8; }
        printf("PRE:%d\n", fcntl(fd, F_GETFD));
        if (chmod(argv[4], 0644) != 0) { perror("chmod-loader"); return 9; }
        execveat(fd, "", av, environ, AT_EMPTY_PATH);
        err = errno;
        fl = fcntl(fd, F_GETFD) & FD_CLOEXEC;
        chmod(argv[4], 0755);
        printf("POST:%d RESTORE_FLAGS:%d\n", err, fl);
        return (err == EACCES && fl == FD_CLOEXEC) ? 0 : 1;
    }
    {
        int fd = open(p, O_RDONLY | (mode[0] == (char)99 ? O_CLOEXEC : 0));
        if (fd < 0) { perror("open-file"); return 6; }
        execveat(fd, "", av, environ, AT_EMPTY_PATH);
        perror("execveat-empty"); return 7;
    }
}
EOF
        gcc -O2 -o "$d/t" "$d/t.c" || exit 1
        printf "#!/bin/sh\necho \"RUN:\$0\"\n" > "$d/s2r.sh"
        chmod +x "$d/s2r.sh"
        ln "$d/s2r.sh" "$d/s2.sh" 2>/dev/null || cp -p "$d/s2r.sh" "$d/s2.sh"
        printf "#!/bin/sh\nn=\${0##*/}\nif [ -e \"/proc/self/fd/\$n\" ]; then echo \"RUN:\$0 FDOPEN\"; else echo \"RUN:\$0 FDCLOSED\"; fi\n" > "$d/s4r.sh"
        chmod +x "$d/s4r.sh"
        ln "$d/s4r.sh" "$d/s4.sh" 2>/dev/null || cp -p "$d/s4r.sh" "$d/s4.sh"
        echo "$d"') || d=
    if [ -z "$d" ] || [ "${d#/work/deep/ev.}" = "$d" ]; then
        FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("execveat_spelling")
        printf 'FAIL %-30s %s\n' execveat_spelling "fixture setup failed"
        skip execveat_spelling_cloexec "fixture setup failed"
        return
    fi
    hd="$R$d"
    if [ -L "$hd/s4.sh" ] && readlink "$hd/s4.sh" | grep -q '/\.fp\.l2s\.' &&
       [ -L "$hd/s2.sh" ] && readlink "$hd/s2.sh" | grep -q '/\.fp\.l2s\.'; then
        shadow=yes
    fi
    check_eq execveat_spelling ok run_mode "$MODE" "$R" "
        bad=
        o=\$(\"$d/t\" dirfd \"$d\" s.sh) || bad=\"\$bad dirfd-run\"
        case \"\$o\" in RUN:/proc/self/fd/*/s.sh) ;; *) bad=\"\$bad dirfd-spell\";; esac
        case \"\$o\" in */.fp.l2s.*|*/data/data/*) bad=\"\$bad dirfd-leak\";; esac
        o=\$(\"$d/t\" empty \"$d\" s.sh) || bad=\"\$bad empty-run\"
        [ \"\$o\" = \"RUN:$d/s.sh\" ] || bad=\"\$bad empty-spell\"
        case \"\$o\" in */data/data/*) bad=\"\$bad empty-host\";; esac
        o=\$(\"$d/t\" dirfd \"$d\" s2.sh) || bad=\"\$bad shadow-dirfd-run\"
        case \"\$o\" in RUN:/proc/self/fd/*/s2.sh) ;; *) bad=\"\$bad shadow-dirfd-spell\";; esac
        case \"\$o\" in */.fp.l2s.*|*/data/data/*) bad=\"\$bad shadow-dirfd-leak\";; esac
        o=\$(\"$d/t\" empty \"$d\" s2.sh) || bad=\"\$bad shadow-empty-run\"
        case \"\$o\" in RUN:/proc/self/fd/*|\"RUN:$d/s2.sh\") ;; *) bad=\"\$bad shadow-empty-spell\";; esac
        case \"\$o\" in */.fp.l2s.*|*/data/data/*) bad=\"\$bad shadow-empty-leak\";; esac
        printf \"%s\n\" \"\${bad:-ok}\""
    if [ "$shadow" = yes ]; then
        check execveat_spelling_cloexec run_mode "$MODE" "$R" "
            o=\$(\"$d/t\" cloexec \"$d\" s4.sh) || { echo run-failed; exit 1; }
            case \"\$o\" in RUN:/proc/self/fd/*\" FDOPEN\") ;; *) echo \"bad=\$o\"; exit 1;; esac
            case \"\$o\" in */.fp.l2s.*|*/data/data/*) echo \"leak=\$o\"; exit 1;; esac"
        local ldir ld_loader
        ldir=$(mktemp -d "${PROOT_TMP_DIR:-${TMPDIR:-/tmp}}/fp-inj.XXXXXX") || ldir=
        ld_loader=
        if [ -n "$ldir" ]; then
            ld_loader="$ldir/loader"
            cp "$(dirname "$FP")/fastproot-loader" "$ld_loader" 2>/dev/null &&
                chmod 755 "$ld_loader" || ld_loader=
        fi
        if [ -n "$ld_loader" ]; then
            check_eq execveat_spelling_restore "$(printf 'PRE:1\nPOST:13 RESTORE_FLAGS:1')" \
                fp_guest "$R" -b "$ld_loader:/run/fp-inj-loader" --loader="$ld_loader" \
                /bin/sh -c "$GPATH \"$d/t\" restore \"$d\" s2.sh /run/fp-inj-loader"
        else
            # Mandatory negative control: setup failure is a FAIL, never a skip.
            FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("execveat_spelling_restore")
            printf 'FAIL %-30s %s\n' execveat_spelling_restore "private loader copy unavailable (mktemp/cp/chmod failed)"
        fi
        [ -n "$ldir" ] && rm -rf "$ldir"
    else
        # Hardlink-capable filesystem: the fixture produced no l2s backing, so
        # the shadow-only checks cannot be exercised. That is a skip, not a
        # failure; the non-shadow assertions above stay mandatory.
        skip execveat_spelling_cloexec "no /.fp.l2s. shadow backing created (hardlink-capable filesystem)"
        skip execveat_spelling_restore "no /.fp.l2s. shadow backing created (hardlink-capable filesystem)"
    fi
    run_mode "$MODE" "$R" "rm -rf \"$d\"" >/dev/null 2>&1
}

sc_svc_cap() {
    local t="${FP_TMP_DIR:-${PROOT_TMP_DIR:-${TMPDIR:-${PREFIX:-/tmp}/tmp}}}"
    # fastproot picks tmp_dir from FP_TMP_DIR/PROOT_TMP_DIR/TMPDIR/hardcoded/rootfs/tmp;
    # clear both the resolved host dir and the rootfs tmp fallback.
    rm -f "$t"/.fp-svc-* "$R/tmp"/.fp-svc-* 2>/dev/null
    check svc_cap_sites_warn run_mode "$MODE" "$R" \
        'cd /work/deep && gcc -O1 -static -nostdlib -fPIE -Wl,-pie -Wl,--no-dynamic-linker -o sc svccap.c &&
         out=$(./sc 2>&1) &&
         printf "%s" "$out" | grep -qx ok &&
         printf "%s" "$out" | grep -q "svc patch limit"'
    rm -f "$t"/.fp-svc-* 2>/dev/null
    check_eq svc_cap_nosvc ok run_mode nosvc "$R" \
        'cd /work/deep && gcc -O1 -static -nostdlib -fPIE -Wl,-pie -Wl,--no-dynamic-linker -o sc svccap.c && ./sc'
}

sc_fork_chain() {
    check_eq fork_chain_depth 10 run_mode "$MODE" "$R" \
        'rm -f /tmp/deep.chain; n=10; while [ "$n" -gt 0 ]; do n=$((n-1)); sh -c "echo x >> /tmp/deep.chain"; done; wc -l < /tmp/deep.chain | tr -d " "'
}

run_root() {
    local R=$1 mode
    printf '\n===== %s (%s) =====\n' "${R##*/}" "$(fp_distro "$R")"
    fixtures "$R"
    fp_load_bins "$R"
    MODE=admin R="$R"
    sc_threads; sc_pythreads; sc_deep_path; sc_long_names; sc_many_entries
    sc_fifo; sc_sockets; sc_mmap; sc_locks; sc_signals; sc_rlimit
    sc_exec_ladder; sc_shebang_argv0; sc_execveat_spelling; sc_svc_cap; sc_fork_chain
    case "${R##*/}" in
    debian-trixie | alpine)
        for m in plain nosvc; do
            MODE=$m
            sc_threads; sc_many_entries; sc_exec_ladder; sc_fork_chain
        done ;;
    esac
}

for R in "${ROOTS[@]}"; do
    [ -f "$R/etc/os-release" ] || [ -f "$R/etc/alpine-release" ] || { echo "skip $R: not a rootfs" >&2; continue; }
    run_root "$R"
done
fp_summary
