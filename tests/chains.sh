#!/usr/bin/env bash
# Program chains / pipelines matrix inside a guest rootfs.
# Usage: tests/chains.sh [roots...]
#   default roots: every prepared dir under tests/envs/roots
#   full set runs in admin mode (-0 -L); pipes/compile/fork/tar/SIGPIPE
#   repeat in plain (no -0/-L) and --no-svc-patch modes for first glibc + first musl root.
STARTDIR=$PWD
set -u
cd "$(dirname "$0")" && . ./lib.sh

ROOTS=()
for _r in "$@"; do
    case $_r in /*) ROOTS+=("$_r") ;; *) ROOTS+=("$STARTDIR/$_r") ;; esac
done
if [ "${#ROOTS[@]}" -eq 0 ]; then
    for d in "$ENVROOT"/*/; do [ -d "$d" ] && ROOTS+=("${d%/}"); done
fi
[ "${#ROOTS[@]}" -gt 0 ] || { echo "no rootfs under $ENVROOT" >&2; exit 2; }

# Extra probes beyond lib.sh's fp_load_bins list.
fp_load_more() { # <root>
    local b
    declare -gA HAVE2=()
    while IFS= read -r b; do [ -n "$b" ] && HAVE2[$b]=1; done < <(fp_sh "$1" '
        for b in seq yes sha256sum cmp cut tr head tail sleep wc strip \
                 flock timeout gzip xargs diff rsync sqlite3 git openssl \
                 python3 perl tee base64 dd; do
            command -v "$b" >/dev/null 2>&1 && printf "%s\n" "$b"
        done' 2>/dev/null)
}

have2() { # every listed binary, from either probe
    local b
    for b in "$@"; do
        [ -n "${HAVE[$b]:-}" ] || [ -n "${HAVE2[$b]:-}" ] || return 1
    done
}

fixtures() { # <root>; wipes stale state so every run starts identical
    local R=$1
    rm -rf "$R/work/chain"
    mkdir -p "$R/work/chain/mk" "$R/work/chain/rsrc/sub" "$R/tmp"
    cat > "$R/work/chain/hello.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("hello\n"); return 0; }
EOF
    cat > "$R/work/chain/liba.c" <<'EOF'
int bar(void) { return 7; }
EOF
    cat > "$R/work/chain/amain.c" <<'EOF'
#include <stdio.h>
int bar(void);
int main(void) { printf("BAR=%d\n", bar()); return bar() == 7 ? 0 : 1; }
EOF
    cat > "$R/work/chain/shlib.h" <<'EOF'
int foo(void);
EOF
    cat > "$R/work/chain/shlib.c" <<'EOF'
int foo(void) { return 41; }
EOF
    cat > "$R/work/chain/uselib.c" <<'EOF'
#include <stdio.h>
#include "shlib.h"
int main(void) { printf("USELIB=%d\n", foo() + 1); return 0; }
EOF
    printf '%s\n' 'all: app' 'app: app.c' '	$(CC) -O2 -o app app.c' > "$R/work/chain/mk/Makefile"
    cat > "$R/work/chain/mk/app.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("MK=%d\n", 1 + 2); return 0; }
EOF
    printf 'one\n' > "$R/work/chain/rsrc/a.txt"
    printf 'three\n' > "$R/work/chain/rsrc/sub/b.txt"
    head -c 65536 /dev/urandom > "$R/work/chain/data.bin" 2>/dev/null ||
        printf 'fallback payload for chains\n' > "$R/work/chain/data.bin"
}

# Mode-aware guest shell runner.
run_sc() { # <mode> <root> <script>
    local mode=$1 R=$2 script=$3
    local pre='PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; '
    case $mode in
    admin) fp_sh "$R" "$script" ;;
    plain) fp_guest "$R" /bin/sh -c "$pre$script" ;;
    nosvc) fp_guest "$R" --no-svc-patch /bin/sh -c "$pre$script" ;;
    esac
}

check_sc() { local name=$1; shift; check "$name" run_sc "$@"; }
check_eq_sc() { local name=$1 want=$2; shift 2; check_eq "$name" "$want" run_sc "$@"; }
sn() { if [ -n "${TAG:-}" ]; then printf '%s@%s' "$1" "$TAG"; else printf '%s' "$1"; fi; }

# ---- scenarios (globals: R, MODE, TAG)

sc_pipe() {
    if have2 seq sort sed tr; then
        check_eq_sc "$(sn pipe_seq_sort_head)" "2000 1999 1998 " "$MODE" "$R" \
            'seq 1 2000 | sort -rn | sed -n "1,3p" | tr "\n" " "'
    else skip "$(sn pipe_seq_sort_head)" "seq/sort/sed/tr missing"; fi
}

sc_gzip_hash() {
    if have2 gzip sha256sum cut; then
        check_sc "$(sn pipe_gzip_sha256)" "$MODE" "$R" \
            'a=$(sha256sum /work/chain/data.bin | cut -d" " -f1); b=$(cat /work/chain/data.bin | gzip -c | gzip -dc | sha256sum | cut -d" " -f1); [ -n "$a" ] && [ "$a" = "$b" ]'
    else skip "$(sn pipe_gzip_sha256)" "gzip/sha256sum/cut missing"; fi
}

sc_tar_pipe() {
    if have2 tar diff; then
        check_sc "$(sn pipe_tar_roundtrip)" "$MODE" "$R" \
            'rm -rf /work/chain/out && mkdir -p /work/chain/out && tar cf - -C /work/chain rsrc | tar xf - -C /work/chain/out && diff -r /work/chain/rsrc /work/chain/out/rsrc'
    else skip "$(sn pipe_tar_roundtrip)" "tar/diff missing"; fi
}

sc_xargs() {
    if have2 xargs wc seq; then
        check_sc "$(sn pipe_xargs_fanout)" "$MODE" "$R" \
            'seq 1 100 | xargs -n5 echo | wc -l | grep -qx 20'
    else skip "$(sn pipe_xargs_fanout)" "xargs/wc/seq missing"; fi
}

sc_find_exec() {
    if have2 find grep wc; then
        check_sc "$(sn find_exec_plus)" "$MODE" "$R" \
            'find /work/chain/rsrc -type f -exec grep -l . {} + | wc -l | grep -qx 2'
    else skip "$(sn find_exec_plus)" "find/grep/wc missing"; fi
}

sc_fork() {
    check_sc "$(sn fork_storm)" "$MODE" "$R" \
        'rm -rf /work/chain/fork && mkdir -p /work/chain/fork; i=0; while [ "$i" -lt 50 ]; do ( echo "$i" > /work/chain/fork/f$i ) & i=$((i+1)); done; wait; [ "$(ls /work/chain/fork | wc -l)" = 50 ] && [ -f /work/chain/fork/f49 ]'
}

sc_subshell() {
    check_sc "$(sn subshell_cd_isolation)" "$MODE" "$R" \
        'cd /work/chain && (cd /tmp; pwd >/dev/null) && pwd | grep -qx /work/chain'
}

sc_nested_subst() {
    check_sc "$(sn nested_cmd_subst)" "$MODE" "$R" \
        '[ "$(echo $(echo $(echo deep)))" = deep ] && [ "$(( $(echo 2) * $(echo 3) ))" = 6 ] && [ "$(printf "%s%s" "$(echo a)" "$(echo b)")" = ab ]'
}

sc_sigpipe() {
    if have2 yes head; then
        check_sc "$(sn sigpipe_yes_head)" "$MODE" "$R" 'yes | head -n 1 | grep -qx y'
    else skip "$(sn sigpipe_yes_head)" "yes/head missing"; fi
}

sc_compile_chain() {
    if have2 gcc strip; then
        check_sc "$(sn compile_run_strip_run)" "$MODE" "$R" \
            'cd /work/chain && gcc -O2 -o hchain hello.c && ./hchain | grep -qx hello && strip hchain && ./hchain | grep -qx hello'
    else skip "$(sn compile_run_strip_run)" "gcc/strip missing"; fi
}

sc_gcc_pipe() {
    if have2 gcc grep; then
        check_sc "$(sn gcc_E_c_pipe)" "$MODE" "$R" \
            'cd /work/chain && gcc -E hello.c | gcc -x c -c -o e.o - && gcc -o epp e.o && ./epp | grep -qx hello'
    else skip "$(sn gcc_E_c_pipe)" "gcc/grep missing"; fi
}

sc_make() {
    if have2 make gcc; then
        check_sc "$(sn make_j2)" "$MODE" "$R" \
            'make -C /work/chain/mk -j2 >/dev/null && /work/chain/mk/app | grep -qx MK=3'
    else skip "$(sn make_j2)" "make/gcc missing"; fi
}

sc_ar() {
    if have2 gcc ar; then
        check_sc "$(sn ar_archive_link)" "$MODE" "$R" \
            'cd /work/chain && gcc -c -o liba.o liba.c && ar rcs liba.a liba.o && gcc -o amain amain.c liba.a && ./amain | grep -qx BAR=7'
    else skip "$(sn ar_archive_link)" "gcc/ar missing"; fi
}

sc_shared() {
    if have2 gcc; then
        check_sc "$(sn shared_rpath_run)" "$MODE" "$R" \
            'cd /work/chain && gcc -shared -fPIC -o libfoo.so shlib.c && gcc -o uselib uselib.c -L. -lfoo -Wl,-rpath,/work/chain && ./uselib | grep -qx USELIB=42'
    else skip "$(sn shared_rpath_run)" "gcc missing"; fi
}

sc_python_perl() {
    if have2 python3 tail; then
        check_sc "$(sn python_tail)" "$MODE" "$R" \
            'python3 -c "for i in range(5): print(i)" | tail -n1 | grep -qx 4'
    else skip "$(sn python_tail)" "python3/tail missing"; fi
    if have2 perl python3; then
        check_sc "$(sn perl_python_pipe)" "$MODE" "$R" \
            'perl -e "print 6,chr(10)" | python3 -c "import sys; print(int(sys.stdin.read())*7)" | grep -qx 42'
    else skip "$(sn perl_python_pipe)" "perl/python3 missing"; fi
}

sc_git() {
    if have2 git; then
        check_sc "$(sn git_history)" "$MODE" "$R" \
            'rm -rf /work/chain/git && mkdir -p /work/chain/git && cd /work/chain/git && git init -q && git config user.email t@t && git config user.name t && for i in 1 2 3; do echo "$i" > f; git add f; git commit -qm "c$i"; done && git gc -q && git fsck --no-progress && [ "$(git rev-list --count HEAD)" = 3 ]'
    else skip "$(sn git_history)" "git missing"; fi
}

sc_openssl() {
    if have2 openssl grep; then
        check_sc "$(sn openssl_pki_chain)" "$MODE" "$R" \
            'cd /work/chain && rm -rf pki && mkdir pki && cd pki && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key 2>/dev/null && openssl req -x509 -new -key ca.key -subj /CN=TestCA -days 1 -addext basicConstraints=critical,CA:TRUE -out ca.pem 2>/dev/null && openssl genpkey -algorithm ED25519 -out leaf.key 2>/dev/null && openssl req -new -key leaf.key -subj /CN=leaf -out leaf.csr 2>/dev/null && openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -out leaf.pem 2>/dev/null && openssl verify -CAfile ca.pem leaf.pem | grep -q OK'
    else skip "$(sn openssl_pki_chain)" "openssl/grep missing"; fi
}

sc_sqlite() {
    if have2 sqlite3; then
        check_sc "$(sn sqlite_dump_restore)" "$MODE" "$R" \
            'cd /work/chain && rm -f s.db s2.db && sqlite3 s.db "create table t(a); insert into t values (1),(2),(3);" && sqlite3 s.db .dump | sqlite3 s2.db && [ "$(sqlite3 s2.db "select count(*)||sum(a) from t")" = 36 ]'
    else skip "$(sn sqlite_dump_restore)" "sqlite3 missing"; fi
}

sc_rsync() {
    if have2 rsync diff; then
        check_sc "$(sn rsync_delete)" "$MODE" "$R" \
            'rm -rf /work/chain/rdst && rsync -a /work/chain/rsrc/ /work/chain/rdst/ && diff -r /work/chain/rsrc /work/chain/rdst && touch /work/chain/rdst/stale && rsync -a --delete /work/chain/rsrc/ /work/chain/rdst/ && [ ! -e /work/chain/rdst/stale ] && [ -f /work/chain/rdst/sub/b.txt ]'
    else skip "$(sn rsync_delete)" "rsync/diff missing"; fi
}

sc_tee() {
    if have2 tee cmp; then
        check_sc "$(sn tee_fanout)" "$MODE" "$R" \
            'printf hi | tee /work/chain/t1 /work/chain/t2 >/dev/null && cmp /work/chain/t1 /work/chain/t2 && [ "$(cat /work/chain/t1)" = hi ]'
    else skip "$(sn tee_fanout)" "tee/cmp missing"; fi
}

sc_base64() {
    if have2 base64 cmp; then
        check_sc "$(sn base64_roundtrip)" "$MODE" "$R" \
            'base64 /work/chain/data.bin | base64 -d | cmp - /work/chain/data.bin'
    else skip "$(sn base64_roundtrip)" "base64/cmp missing"; fi
}

sc_dd() {
    if have2 dd cmp; then
        check_sc "$(sn dd_copy)" "$MODE" "$R" \
            'dd if=/work/chain/data.bin of=/work/chain/dd.out bs=4096 2>/dev/null && cmp /work/chain/data.bin /work/chain/dd.out'
    else skip "$(sn dd_copy)" "dd/cmp missing"; fi
}

sc_timeout() {
    if have2 timeout sleep; then
        check_sc "$(sn timeout_rc124)" "$MODE" "$R" \
            'timeout 1 sleep 3; rc=$?; [ "$rc" -eq 124 ] || [ "$rc" -eq 143 ]'
    else skip "$(sn timeout_rc124)" "timeout/sleep missing"; fi
}

sc_flock() {
    if have2 flock sleep; then
        check_sc "$(sn flock_mutex)" "$MODE" "$R" \
            'rm -f /work/chain/cnt /work/chain/lock; echo 0 > /work/chain/cnt; ( flock -x 9; n=$(cat /work/chain/cnt); sleep 1; echo $((n+1)) > /work/chain/cnt ) 9>/work/chain/lock & ( flock -x 9; n=$(cat /work/chain/cnt); sleep 1; echo $((n+1)) > /work/chain/cnt ) 9>/work/chain/lock & wait; [ "$(cat /work/chain/cnt)" = 2 ]'
    else skip "$(sn flock_mutex)" "flock/sleep missing"; fi
}

sc_ulimit() {
    # dash/ash only redirect single-digit fds via exec, so loop with python3.
    if have2 python3; then
        check_eq_sc "$(sn ulimit_fd_loop)" 256 "$MODE" "$R" \
            'ulimit -n 256 || exit 1; python3 -c "import os,resource; assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == 256; fds=[os.open(\"/work/chain/data.bin\",os.O_RDONLY) for _ in range(200)]; assert len(set(fds)) == 200; [os.close(f) for f in fds]" && ulimit -n'
    else skip "$(sn ulimit_fd_loop)" "python3 missing"; fi
}

full_matrix() { # <root>
    sc_pipe; sc_gzip_hash; sc_tar_pipe; sc_xargs; sc_find_exec
    sc_fork; sc_subshell; sc_nested_subst; sc_sigpipe
    sc_compile_chain; sc_gcc_pipe; sc_make; sc_ar; sc_shared
    sc_python_perl; sc_git; sc_openssl; sc_sqlite; sc_rsync
    sc_tee; sc_base64; sc_dd; sc_timeout; sc_flock; sc_ulimit
}

core_matrix() { # <root> <mode> <tag>
    R=$1 MODE=$2 TAG=$3
    printf '\n----- %s (%s) [%s] -----\n' "${R##*/}" "$(fp_distro "$R")" "$TAG"
    fp_load_bins "$R"; fp_load_more "$R"
    sc_pipe; sc_compile_chain; sc_fork; sc_tar_pipe; sc_sigpipe
}

for R in "${ROOTS[@]}"; do
    [ -e "$R/bin/sh" ] || [ -L "$R/bin/sh" ] || [ -e "$R/usr/bin/sh" ] || [ -L "$R/usr/bin/sh" ] ||
        { echo "skip $R: not a rootfs" >&2; continue; }
    MODE=admin TAG=
    printf '\n===== %s (%s) [admin] =====\n' "${R##*/}" "$(fp_distro "$R")"
    fixtures "$R"; fp_load_bins "$R"; fp_load_more "$R"
    full_matrix
done

PLAIN_ROOTS=()
seen_g=0 seen_m=0
for R in "${ROOTS[@]}"; do
    [ -e "$R/bin/sh" ] || [ -L "$R/bin/sh" ] || [ -e "$R/usr/bin/sh" ] || [ -L "$R/usr/bin/sh" ] || continue
    case $(fp_libc "$R") in
        glibc) [ "$seen_g" = 1 ] || { PLAIN_ROOTS+=("$R"); seen_g=1; } ;;
        musl)  [ "$seen_m" = 1 ] || { PLAIN_ROOTS+=("$R"); seen_m=1; } ;;
    esac
done
for R in "${PLAIN_ROOTS[@]}"; do
    for MODE in plain nosvc; do
        TAG=$MODE
        # reuse the fixtures written by the admin pass
        fp_load_bins "$R"; fp_load_more "$R"
        printf '\n----- %s (%s) [%s] -----\n' "${R##*/}" "$(fp_distro "$R")" "$TAG"
        sc_pipe; sc_compile_chain; sc_fork; sc_tar_pipe; sc_sigpipe
    done
done

fp_summary
