#!/usr/bin/env bash
# Native Linux tool matrix inside a guest rootfs.
# Usage: tests/tools_matrix.sh [--all] [roots...]
#   default roots: every prepared dir under tests/envs/roots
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
    # Managed roots only: suites like apps_matrix leave disposable copies behind
    # (e.g. debian-upgrade) that lack the tool set.
    for _n in debian-trixie ubuntu-questing alpine; do
        [ -d "$ENVROOT/$_n" ] && ROOTS+=("$ENVROOT/$_n")
    done
    if [ "${#ROOTS[@]}" -eq 0 ]; then
        for d in "$ENVROOT"/*/; do [ -d "$d" ] && ROOTS+=("${d%/}"); done
    fi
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
}

run_matrix() {
    local R=$1 D
    D=$(fp_distro "$R")
    printf '\n===== %s (%s) =====\n' "${R##*/}" "$D"
    fixtures "$R"
    fp_load_bins "$R"

    # ---- compilers / build chain
    if have gcc; then
        check_eq gcc_dynamic hello fp_sh "$R" 'gcc -O2 -o /work/tm/h /work/tm/hello.c && /work/tm/h'
        check_eq gcc_static hello fp_sh "$R" 'gcc -static -O2 -o /work/tm/hs /work/tm/hello.c && /work/tm/hs'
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
    if have file; then check file_elf fp_sh "$R" 'file -b /work/tm/h | grep -qi elf'; fi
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
    check base64_rt fp_sh "$R" 'base64 /work/tm/payload.bin | base64 -d | cmp - /work/tm/payload.bin'
    if have tee; then check tee_fanout fp_sh "$R" 'printf hi | tee /tmp/t1 /tmp/t2 >/dev/null && cmp /tmp/t1 /tmp/t2'; fi

    # ---- compression roundtrips
    check tar_rt fp_sh "$R" 'rm -rf /tmp/tx && mkdir /tmp/tx && tar cf - -C /work/tm rsrc | tar xf - -C /tmp/tx && diff -r /work/tm/rsrc /tmp/tx/rsrc'
    check gzip_rt fp_sh "$R" 'gzip -c /work/tm/rand.bin | gzip -dc | cmp - /work/tm/rand.bin'
    if have xz; then check xz_rt fp_sh "$R" 'xz -c /work/tm/rand.bin | xz -dc | cmp - /work/tm/rand.bin'; fi
    if have zstd; then check zstd_rt fp_sh "$R" 'zstd -q -c /work/tm/rand.bin | zstd -qdc | cmp - /work/tm/rand.bin'; fi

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
    fi
    if have bash; then
        check bash_features fp_sh "$R" 'bash -c "a=(1 2 3); echo \${a[1]}; cat <(echo psub)" | grep -qx 2'
    fi

    # ---- account management (addgroup is a symlink to adduser, which
    # dispatches on $0: exec must keep the invoked name, or it creates a user)
    case "${R##*/}" in
    debian-trixie | ubuntu-questing)
        if have addgroup adduser getent groupdel userdel; then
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
            skip addgroup_symlink "adduser/shadow tools missing"
        fi ;;
    esac

    # ---- package managers (read-only queries)
    if have dpkg; then
        check dpkg_db fp_sh "$R" 'dpkg -l bash >/dev/null 2>&1'
    fi
    if have apt-get; then
        check apt_simulate fp_sh "$R" 'apt-get install -s zlib1g 2>/dev/null | grep -q zlib1g'
    fi
    if have apk; then
        check apk_info fp_sh "$R" 'apk info -e alpine-baselayout || apk info -e busybox'
    fi
}

for R in "${ROOTS[@]}"; do
    [ -f "$R/etc/os-release" ] || [ -f "$R/etc/alpine-release" ] || { echo "skip $R: not a rootfs" >&2; continue; }
    run_matrix "$R"
done

fp_summary
