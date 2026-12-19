#!/usr/bin/env bash
# Native Linux tool matrix inside a guest rootfs.
# Usage: tests/tools_matrix.sh [--all] [roots...]
#   default roots: managed roots from prepare_envs.sh --list
#   --all: also run checks that need the network / large payloads
STARTDIR=$PWD
set -u
cd "$(dirname "$0")" && . ./lib.sh

RUN_NET=0
[ "${1:-}" = "--all" ] && { RUN_NET=1; shift; }
ROOTS=()
for _r in "$@"; do
    case $_r in /*) ROOTS+=("$_r") ;; *) ROOTS+=("$STARTDIR/$_r") ;; esac
done
if [ "${#ROOTS[@]}" -eq 0 ]; then
    while IFS= read -r _r; do ROOTS+=("$_r"); done < <(fp_default_roots)
fi
[ "${#ROOTS[@]}" -gt 0 ] || { echo "no rootfs under $ENVROOT" >&2; exit 2; }

fp_net_probe

fixtures() { # <root>
    local R=$1
    mkdir -p "$R/work/tm/mk" "$R/work/tm/rsrc/sub" "$R/tmp" "$R/dev"
    cat > "$R/work/tm/hello.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("hello\n"); return 0; }
EOF
    cat > "$R/work/tm/pspawn.c" <<'EOF'
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
int main(void) {
    for (int i = 0; i < 8; i++) {
        pid_t p;
        char *av[] = {"/bin/echo", "SPAWN_OK", NULL};
        if (posix_spawn(&p, "/bin/echo", NULL, NULL, av, environ) != 0) return 1;
        int st = 0;
        if (waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 2;
    }
    puts("SPAWN_PARENT_OK");
    return 0;
}
EOF
    cat > "$R/work/tm/hi.cpp" <<'EOF'
#include <algorithm>
#include <vector>
#include <cstdio>
int main() { std::vector<int> v{3,1,2}; std::sort(v.begin(), v.end()); printf("%d\n", v[2]); }
EOF
    cat > "$R/work/tm/shlib.h" <<'EOF'
int foo(void);
EOF
    cat > "$R/work/tm/shlib.c" <<'EOF'
int foo(void) { return 41; }
EOF
    cat > "$R/work/tm/uselib.c" <<'EOF'
#include "shlib.h"
#include <stdio.h>
int main(void) { printf("foo=%d\n", foo() + 1); return 0; }
EOF
    cat > "$R/work/tm/liba.c" <<'EOF'
int bar(void) { return 7; }
EOF
    cat > "$R/work/tm/mk/Makefile" <<'EOF'
all: app
app: app.c
	$(CC) -O2 -o app app.c
EOF
    cat > "$R/work/tm/mk/app.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("MK=%d\n", 1 + 2); return 0; }
EOF
    printf 'alpha\nbeta\ngamma\n' > "$R/work/tm/words.txt"
    printf 'one\ntwo\n' > "$R/work/tm/rsrc/a.txt"
    printf 'three\n' > "$R/work/tm/rsrc/sub/b.txt"
    printf 'seed data for roundtrip tests\n' > "$R/work/tm/payload.bin"
    head -c 200000 /dev/urandom > "$R/work/tm/rand.bin" 2>/dev/null || true
    cat > "$R/work/tm/hello.go" <<'EOF'
package main

import (
	"fmt"
	"os/exec"
	"sync"
)

func main() {
	ch := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) { defer wg.Done(); ch <- n * n }(i)
	}
	go func() { wg.Wait(); close(ch) }()
	sum := 0
	for v := range ch {
		sum += v
	}
	out, err := exec.Command("echo", "go").Output()
	if err != nil {
		panic(err)
	}
	fmt.Printf("%d%s", sum, out)
}
EOF
    cat > "$R/work/tm/hello.rs" <<'EOF'
use std::process::Command;
use std::thread;

fn main() {
    let hs: Vec<_> = (0..4).map(|i| thread::spawn(move || i * i)).collect();
    let sum: i32 = hs.into_iter().map(|h| h.join().unwrap()).sum();
    let out = Command::new("echo").arg("rs").output().unwrap();
    print!("{}{}", sum, String::from_utf8_lossy(&out.stdout));
}
EOF
    cat > "$R/work/tm/Hello.java" <<'EOF'
public class Hello {
    public static void main(String[] args) throws Exception {
        Process p = new ProcessBuilder("echo", "jv").start();
        java.util.Scanner s = new java.util.Scanner(p.getInputStream()).useDelimiter("\\A");
        String out = s.hasNext() ? s.next().trim() : "";
        System.out.println(20 + 22 + out);
    }
}
EOF
    cat > "$R/work/tm/node.js" <<'EOF'
const fs = require("fs");
const cp = require("child_process");
fs.writeFileSync("/tmp/n", "node");
console.log(cp.execFileSync("cat", ["/tmp/n"], {encoding: "utf8"}).trim());
EOF
    mkdir -p "$R/work/tm/cm"
    cat > "$R/work/tm/cm/CMakeLists.txt" <<'EOF'
cmake_minimum_required(VERSION 3.10)
project(fpcm C)
add_executable(app main.c)
EOF
    cat > "$R/work/tm/cm/main.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("cm=%d\n", 3); return 0; }
EOF
}

run_matrix() {
    local R=$1 D
    D=$(fp_distro "$R")
    printf '\n===== %s (%s/%s pkg=%s) =====\n' "${R##*/}" "$D" \
        "$(fp_libc "$R")" "$(fp_pkg "$R")"
    fixtures "$R"
    fp_load_bins "$R"

    # ---- compilers / build chain
    if have gcc; then
        check_eq gcc_dynamic hello fp_sh "$R" 'gcc -O2 -o /work/tm/h /work/tm/hello.c && /work/tm/h'
        check_eq gcc_static hello fp_sh "$R" 'gcc -static -O2 -o /work/tm/hs /work/tm/hello.c && /work/tm/hs'
        check posix_spawn fp_sh "$R" \
            'gcc -O2 -o /work/tm/pspawn /work/tm/pspawn.c && /work/tm/pspawn > /tmp/ps.out && grep -qx SPAWN_PARENT_OK /tmp/ps.out && [ "$(grep -c SPAWN_OK /tmp/ps.out)" -ge 8 ]'
        check_eq gcc_shared_build foo=42 fp_sh "$R" \
            'cd /work/tm && gcc -shared -fPIC -o libfoo.so shlib.c && gcc -O2 -o uselib uselib.c -L. -lfoo -Wl,-rpath,/work/tm && ./uselib'
        if have ar; then
            check ar_link fp_sh "$R" \
                'cd /work/tm && gcc -c -o liba.o liba.c && printf "int bar(void); int main(void){return bar()==7?0:1;}\n" > amain.c && gcc -o amain amain.c liba.o && ./amain'
        fi
        check_eq make_build MK=3 fp_sh "$R" 'make -C /work/tm/mk -j2 >/dev/null && /work/tm/mk/app'
    else
        skip gcc_dynamic "gcc missing"
    fi
    if have g++; then
        check_eq gxx 3 fp_sh "$R" 'g++ -O2 -o /work/tm/hpp /work/tm/hi.cpp && /work/tm/hpp'
    else
        skip gxx "g++ missing"
    fi
    if have clang; then
        check_eq clang_build hello fp_sh "$R" 'clang -O2 -o /work/tm/hc /work/tm/hello.c && /work/tm/hc'
    elif have clang19; then
        check_eq clang_build hello fp_sh "$R" 'clang19 -O2 -o /work/tm/hc /work/tm/hello.c && /work/tm/hc'
    else
        skip clang_build "clang missing"
    fi
    if have clang++; then
        check_eq clangxx 3 fp_sh "$R" 'clang++ -O2 -o /work/tm/hpc /work/tm/hi.cpp && /work/tm/hpc'
    else
        skip clangxx "clang++ missing"
    fi
    if have cmake make; then
        check_eq cmake_build cm=3 fp_sh "$R" \
            'rm -rf /tmp/cmb && cmake -S /work/tm/cm -B /tmp/cmb -G "Unix Makefiles" >/dev/null &&
             cmake --build /tmp/cmb -j2 >/dev/null && /tmp/cmb/app'
    else
        skip cmake_build "cmake/make missing"
    fi
    if have gdb; then
        check gdb_version fp_sh "$R" 'gdb --version 2>/dev/null | grep -qi "gdb"'
        skip gdb_debug "seccomp RET_TRAP SIGSYS is consumed by a guest debugger"
    else
        skip gdb_version "gdb missing"
    fi
    if have pkg-config; then
        check pkgconfig fp_sh "$R" 'pkg-config --version | grep -q "^[0-9]"'
    fi
    if have patchelf gcc; then
        check patchelf fp_sh "$R" 'patchelf --print-interpreter /work/tm/h | grep -q "ld-"'
    fi
    if have ldd gcc; then
        check ldd_guest fp_sh "$R" 'ldd /work/tm/h 2>&1 | grep -qi "libc"'
    fi

    # ---- network clients
    if [ "$RUN_NET" = 1 ]; then
        if have curl; then
            check_eq curl_https 200 fp_sh "$R" 'curl -sS -o /dev/null -w "%{http_code}" https://example.com'
            check_eq curl_verify 0 fp_sh "$R" 'curl -sS -o /dev/null -w "%{ssl_verify_result}" https://example.com'
        else skip curl "curl missing"; fi
        if have wget; then
            check wget_https fp_sh "$R" 'wget -q -O - https://example.com | head -c 100 | grep -qi "<!doctype"'
        else skip wget_https "wget missing"; fi
    fi
    if have openssl; then
        check_eq openssl_sha256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad \
            fp_sh "$R" 'printf abc | openssl dgst -sha256 -r | cut -d" " -f1'
        check openssl_pki fp_sh "$R" 'cd /tmp && rm -rf pki && mkdir pki && cd pki &&
            openssl genpkey -algorithm ED25519 -out k.pem 2>/dev/null &&
            openssl req -new -x509 -key k.pem -subj /CN=t -days 1 -out c.pem 2>/dev/null &&
            openssl x509 -in c.pem -noout -subject | grep -q CN'
    else skip openssl "openssl missing"; fi

    # ---- remote/unix tools
    if have rsync; then
        check rsync_copy fp_sh "$R" 'rm -rf /work/tm/rdst && rsync -a /work/tm/rsrc/ /work/tm/rdst/ && diff -r /work/tm/rsrc /work/tm/rdst'
        check rsync_delete fp_sh "$R" 'touch /work/tm/rdst/stale && rsync -a --delete /work/tm/rsrc/ /work/tm/rdst/ && [ ! -e /work/tm/rdst/stale ]'
    else skip rsync_copy "rsync missing"; fi
    if have ssh; then
        check ssh_version fp_sh "$R" 'ssh -V 2>&1 | grep -q OpenSSH'
    else skip ssh_version "ssh missing"; fi
    if have ssh-keygen; then
        check ssh_keygen fp_sh "$R" 'rm -f /tmp/k /tmp/k.pub && ssh-keygen -q -t ed25519 -N "" -f /tmp/k && ssh-keygen -l -f /tmp/k.pub | grep -q ED25519'
    fi

    # ---- editors / inspection
    if have vim; then
        check vim_batch fp_sh "$R" 'cd /work/tm && printf "one two\n" > v.txt && vim -es -u NONE -c "%s/two/2/" -c wq v.txt && grep -qx "one 2" v.txt'
    elif have vim.tiny; then
        check vim_batch fp_sh "$R" 'cd /work/tm && printf "one two\n" > v.txt && vim.tiny -es -u NONE -c "%s/two/2/" -c wq v.txt && grep -qx "one 2" v.txt'
    else skip vim_batch "vim missing"; fi
    if have file; then check file_elf fp_sh "$R" 'file -b "$(command -v file)" | grep -qi elf'; fi
    if have strace; then
        check strace_chain fp_sh "$R" 'strace -f -qq -e trace=execve -o /tmp/st sh -c "true" 2>/dev/null; [ "$(grep -c execve /tmp/st)" -ge 1 ]'
    fi

    # ---- procfs / system
    if have ps; then check ps_list fp_sh "$R" 'ps -e 2>/dev/null | wc -l | grep -qv "^0$"'; fi
    if have free; then
        check free_mem fp_sh "$R" 'free 2>/dev/null | grep -qi mem'
    fi
    if have df; then check df_ok fp_sh "$R" 'df / | grep -q "%"'; fi
    if have uptime; then
        if [ -r /proc/uptime ]; then
            check uptime_ok fp_sh "$R" 'uptime | grep -q load'
        else
            skip uptime_ok "Android denies /proc/uptime natively"
        fi
    fi
    check procfs_self fp_sh "$R" 'grep -q "^Name:" /proc/self/status && tr "\0" " " < /proc/self/cmdline | grep -q .'
    check procfs_exe fp_sh "$R" '[ -L /proc/self/exe ] || readlink /proc/self/exe | grep -q .'

    # ---- text / file utilities
    check text_sort fp_sh "$R" 'sort /work/tm/words.txt | head -n1 | grep -qx alpha'
    check text_sed fp_sh "$R" 'sed -n "s/beta/BETA/p" /work/tm/words.txt | grep -qx BETA'
    check text_awk fp_sh "$R" 'awk "{n++} END{print n}" /work/tm/words.txt | grep -qx 3'
    check text_grep fp_sh "$R" 'grep -c . /work/tm/words.txt | grep -qx 3'
    check find_exec fp_sh "$R" 'find /work/tm -name "hello.c" -exec grep -l "printf" {} + | grep -q hello.c'
    check find_type fp_sh "$R" 'find /work/tm/mk -type f -name "*.c" | wc -l | grep -qx 1'
    if have xargs && have diff; then
        check xargs_chain fp_sh "$R" 'printf "1\n2\n3\n" | xargs -n1 -I{} echo x{} > /tmp/xa && printf "x1\nx2\nx3\n" > /tmp/xw && diff /tmp/xa /tmp/xw'
    fi
    if have base64 && have cmp; then check base64_rt fp_sh "$R" 'base64 /work/tm/payload.bin | base64 -d | cmp - /work/tm/payload.bin'; else skip base64_rt "base64/cmp missing"; fi
    if have tee && have cmp; then check tee_fanout fp_sh "$R" 'printf hi | tee /tmp/t1 /tmp/t2 >/dev/null && cmp /tmp/t1 /tmp/t2'; else skip tee_fanout "tee/cmp missing"; fi

    # ---- compression roundtrips
    if have tar && have diff; then check tar_rt fp_sh "$R" 'rm -rf /tmp/tx && mkdir /tmp/tx && tar cf - -C /work/tm rsrc | tar xf - -C /tmp/tx && diff -r /work/tm/rsrc /tmp/tx/rsrc'; else skip tar_rt "tar/diff missing"; fi
    if have gzip && have cmp; then check gzip_rt fp_sh "$R" 'gzip -c /work/tm/rand.bin | gzip -dc | cmp - /work/tm/rand.bin'; else skip gzip_rt "gzip/cmp missing"; fi
    if have xz && have cmp; then check xz_rt fp_sh "$R" 'xz -c /work/tm/rand.bin | xz -dc | cmp - /work/tm/rand.bin'; else skip xz_rt "xz/cmp missing"; fi
    if have zstd && have cmp; then check zstd_rt fp_sh "$R" 'zstd -q -c /work/tm/rand.bin | zstd -qdc | cmp - /work/tm/rand.bin'; else skip zstd_rt "zstd/cmp missing"; fi

    # ---- databases / scripting
    if have sqlite3; then
        check sqlite_rt fp_sh "$R" 'cd /tmp && rm -f s.db s2.db && sqlite3 s.db "create table t(a); insert into t values (1),(2),(3);" && sqlite3 s.db .dump | sqlite3 s2.db && [ "$(sqlite3 s2.db "select count(*)||sum(a) from t")" = 36 ]'
    fi
    if have lua5.4; then
        check_eq lua_ok 505 fp_sh "$R" 'lua5.4 -e "print(500+5)"'
    fi
    if have perl; then
        check_eq perl_ok ok fp_sh "$R" 'perl -e "print \"ok\" if \"abc\" =~ /b/"'
    fi
    if have git; then
        check_eq git_chain git-ok fp_sh "$R" 'cd /tmp && rm -rf g && mkdir g && cd g && git init -q &&
            git config user.email t@t && git config user.name t &&
            for i in 1 2 3; do echo $i > f; git add f; git commit -qm c$i; done &&
            git gc --quiet && git fsck --no-progress && [ "$(git rev-list --count HEAD)" = 3 ] && echo git-ok'
    fi
    if have python3; then
        check python_core fp_sh "$R" 'python3 -c "import json,ssl,sqlite3,ctypes,socket,multiprocessing,subprocess; print(\"pyok\")" | grep -qx pyok'
        check python_spawn fp_sh "$R" 'python3 -c "
import subprocess, multiprocessing as mp
assert subprocess.run([\"echo\",\"sp\"],capture_output=True).stdout.strip()==b\"sp\"
with mp.Pool(2) as p: assert p.map(abs, [-1,-2,-3])==[1,2,3]
print(\"pyok\")" | grep -qx pyok'
        check python_pipe fp_sh "$R" 'python3 -c "print(sum(range(1000)))" | tail -n1 | grep -qx 499500'
        check python_venv fp_sh "$R" \
            'rm -rf /tmp/venv && python3 -m venv --without-pip /tmp/venv >/dev/null 2>&1 &&
             /tmp/venv/bin/python -c "print(6*7)" | grep -qx 42'
        if have pip3; then
            check pip_version fp_sh "$R" 'pip3 --version | grep -q "^pip "'
        fi
    fi
    if have bash; then
        check bash_features fp_sh "$R" 'bash -c "a=(1 2 3); echo \${a[1]}; cat <(echo psub)" | grep -qx 2'
    fi
    if have node; then
        check_eq node_runtime node fp_sh "$R" 'node /work/tm/node.js'
    else
        skip node_runtime "node missing"
    fi
    if have npm; then
        check npm_version fp_sh "$R" 'npm --version | grep -q "^[0-9]"'
    else
        skip npm_version "npm missing"
    fi
    if have go; then
        check_eq go_runtime 14go fp_sh "$R" \
            'export GOCACHE=/tmp/gocache GOPATH=/tmp/gopath HOME=/tmp CGO_ENABLED=0;
             go run /work/tm/hello.go'
    else
        skip go_runtime "go missing"
    fi
    if have rustc; then
        check_eq rust_runtime 14rs fp_sh "$R" \
            'rustc -O -o /tmp/hrs /work/tm/hello.rs && /tmp/hrs'
    else
        skip rust_runtime "rustc missing"
    fi
    if have cc; then
        # A tight guest altstack makes the trap dispatcher block signals;
        # exec must restore the guest's mask before the new image starts.
        check_eq exec_mask 143 fp_sh "$R" '
            cat >/tmp/sigprobe.c <<EOF
#include <signal.h>
#include <unistd.h>
int main(void){ raise(SIGTERM); write(1,"ALIVE\n",6); return 0; }
EOF
            cat >/tmp/maskprobe.c <<EOF
#include <unistd.h>
#include <signal.h>
#include <sys/syscall.h>
#include <stdlib.h>
#include <fcntl.h>
extern char **environ;
int main(void){
  char *alt = malloc(8192);
  stack_t ss = { .ss_sp = alt, .ss_flags = 0, .ss_size = 8192 };
  if (sigaltstack(&ss, 0) != 0) return 2;
  syscall(452, AT_FDCWD, "/tmp/.fp-no-such", 0600);
  char *av[] = { "/tmp/sigprobe", 0 };
  execve("/tmp/sigprobe", av, environ);
  return 3;
}
EOF
            cc /tmp/sigprobe.c -o /tmp/sigprobe 2>/dev/null &&
            cc /tmp/maskprobe.c -o /tmp/maskprobe 2>/dev/null || { echo build-fail; exit 1; }
            /tmp/maskprobe >/dev/null 2>&1; st=$?; echo $st
        '
    else
        skip exec_mask "cc missing"
    fi
    if have cargo; then
        check cargo_build fp_sh "$R" \
            'export CARGO_HOME=/tmp/cargo-home HOME=/tmp; rm -rf /tmp/cr && cargo new --bin /tmp/cr >/dev/null 2>&1 &&
             cd /tmp/cr && cargo build --offline -q &&
             ./target/debug/cr | grep -qx "Hello, world!"'
    else
        skip cargo_build "cargo missing"
    fi
    if have javac java; then
        check java_runtime fp_sh "$R" \
            'rm -rf /tmp/jc && mkdir -p /tmp/jc && javac -d /tmp/jc /work/tm/Hello.java >/tmp/javac.log 2>&1 ||
               { echo "javac: $(head -3 /tmp/javac.log)"; exit 1; }
             java -cp /tmp/jc Hello >/tmp/jout 2>/tmp/jerr;
             rc=$?; [ "$rc" -eq 0 ] && [ "$(tr -d "[:space:]" </tmp/jout)" = 42jv ] ||
               { echo "java rc=$rc out=$(tr -d "[:space:]" </tmp/jout) err=$(tail -30 /tmp/jerr | tr "\n" " ")"; exit 1; }
             java -Djdk.lang.Process.launchMechanism=vfork -cp /tmp/jc Hello >/tmp/jv 2>/tmp/jverr;
             rc=$?; [ "$rc" -eq 0 ] && [ "$(tr -d "[:space:]" </tmp/jv)" = 42jv ] ||
               { echo "vfork rc=$rc out=$(tr -d "[:space:]" </tmp/jv) err=$(tail -30 /tmp/jverr | tr "\n" " ")"; exit 1; }'
    else
        skip java_runtime "javac/java missing"
    fi
    if have ruby; then
        check_eq ruby_runtime 3 fp_sh "$R" 'ruby -e "puts [1,2].inject(0,:+)"'
    else
        skip ruby_runtime "ruby missing"
    fi
    if have php; then
        check_eq php_runtime 4 fp_sh "$R" 'php -r "echo 2+2;"'
    elif have php83; then
        check_eq php_runtime 4 fp_sh "$R" 'php83 -r "echo 2+2;"'
    fi

    # ---- account management (addgroup is a symlink to adduser, which
    # dispatches on $0: exec must keep the invoked name, or it creates a user)
    if have addgroup adduser getent groupdel userdel; then
        local ah
        ah=$(fp_sh "$R" 'addgroup --help 2>&1' || true)
        if printf '%s' "$ah" | grep -q -- '--system' &&
           printf '%s' "$ah" | grep -q -- '--force-badname'; then
            check_eq addgroup_symlink "group=yes passwd=no" fp_sh "$R" '
                n=; i=0
                while [ "$i" -lt 20 ]; do
                    i=$((i+1)); c=_fp_probe_$$_$i
                    if ! getent group "$c" >/dev/null 2>&1 && ! getent passwd "$c" >/dev/null 2>&1; then
                        n=$c; break
                    fi
                done
                if [ -z "$n" ]; then
                    echo "name-exhaustion: 20 _fp_probe candidates already exist"
                    exit 1
                fi
                addgroup --system --quiet --force-badname "$n" >/dev/null 2>&1; rc=$?
                cg=no; cp=no
                getent group "$n" >/dev/null 2>&1 && cg=yes
                getent passwd "$n" >/dev/null 2>&1 && cp=yes
                g=$cg; p=$cp
                [ "$rc" -eq 0 ] || { g=no; p=no; }
                printf "group=%s passwd=%s\n" "$g" "$p"
                [ "$cg" = yes ] && { groupdel -f "$n" 2>/dev/null || groupdel "$n" 2>/dev/null; }
                [ "$cp" = yes ] && userdel "$n" 2>/dev/null
                true'
        else
            skip addgroup_symlink "addgroup lacks shadow-utils flags"
        fi
    else
        skip addgroup_symlink "adduser/shadow tools missing"
    fi

    # ---- package managers (read-only queries; capabilities, not distro names)
    if have dpkg; then
        check dpkg_db fp_sh "$R" 'dpkg -l bash >/dev/null 2>&1'
    fi
    if have apt-get; then
        check apt_simulate fp_sh "$R" 'apt-get install -s zlib1g 2>/dev/null | grep -q zlib1g'
    fi
    if have apk; then
        check apk_info fp_sh "$R" 'apk info -e alpine-baselayout || apk info -e busybox'
    fi
    if have pacman; then
        check pacman_db fp_sh "$R" 'pacman -Q >/dev/null 2>&1'
    fi
    if have rpm; then
        if ! fp_sh "$R" 'rpm -qa >/dev/null 2>&1'; then
            check rpm_db false
        elif ! fp_sh "$R" 'rpm -qa 2>/dev/null | grep -q .'; then
            skip rpm_db "rpm database empty"
        else
            check rpm_db fp_sh "$R" 'rpm -q filesystem >/dev/null 2>&1 || rpm -q bash >/dev/null 2>&1'
        fi
    fi
    if have dnf; then
        check dnf_db fp_sh "$R" 'dnf -q list --installed >/dev/null 2>&1'
    fi
    if have zypper; then
        check zypper_db fp_sh "$R" 'zypper --non-interactive --quiet packages --installed-only >/dev/null 2>&1'
    fi
    if have xbps-query; then
        check xbps_db fp_sh "$R" 'xbps-query -l 2>/dev/null | grep -q .'
    fi
}

for R in "${ROOTS[@]}"; do
    [ -f "$R/etc/os-release" ] || [ -f "$R/etc/alpine-release" ] || { echo "skip $R: not a rootfs" >&2; continue; }
    run_matrix "$R"
done

fp_summary
