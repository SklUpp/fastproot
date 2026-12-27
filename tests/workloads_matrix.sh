#!/usr/bin/env bash
# Universal workloads matrix: capability-gated checks for generic POSIX/glibc/musl
# behavior, overlay/snapshot modes, large directories, and whichever common tool
# families are present in a prepared rootfs.  No workload requires a fixed app set;
# each group skips independently when its tools are absent.
# Usage: tests/workloads_matrix.sh [rootfs-dir...]
set -u
STARTDIR=$PWD
cd "$(dirname "$0")" && . ./lib.sh

ROOTS=()
for _r in "$@"; do
    case $_r in /*) ROOTS+=("$_r") ;; *) ROOTS+=("$STARTDIR/$_r") ;; esac
done
if [ "${#ROOTS[@]}" -eq 0 ]; then
    while IFS= read -r _r; do ROOTS+=("$_r"); done < <(fp_default_roots)
fi
[ "${#ROOTS[@]}" -gt 0 ] || { echo "no rootfs under $ENVROOT" >&2; exit 2; }

TMPBASE=${TMPDIR:-${PREFIX:-/tmp}}
[ -d "$TMPBASE" ] && [ -w "$TMPBASE" ] || TMPBASE=/tmp
TD=$(mktemp -d "$TMPBASE/fp-workloads.XXXXXX") || exit 1
CLEANUP=("$TD")
cleanup() {
    local p
    for p in "${CLEANUP[@]}"; do rm -rf "$p"; done
}
trap cleanup EXIT INT TERM

rw_pass() { FP_PASS=$((FP_PASS + 1)); printf 'PASS %s\n' "$1"; }
rw_fail() {
    FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$1")
    printf 'FAIL %-42s %s\n' "$1" "${2:-}"
}
rw_check() { # <name> <cond-exit-status command...>
    local name=$1; shift
    if "$@" >/dev/null 2>&1; then rw_pass "$name"; else rw_fail "$name"; fi
}
rw_expect() { # <name> <out> <rc> <expected-line...>
    local name=$1 out=$2 rc=$3; shift 3
    local pat
    if [ "$rc" -ne 0 ]; then
        rw_fail "$name" "rc=$rc $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ')"
        return 1
    fi
    for pat in "$@"; do
        if ! printf '%s\n' "$out" | grep -qxF -- "$pat"; then
            rw_fail "$name" "missing line '$pat' $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ')"
            return 1
        fi
    done
    rw_pass "$name"
    return 0
}

run_overlay_script() { # <root> <overlay> <guest-script> [extra fp flags...]
    local R=$1 O=$2 S=$3; shift 3
    "$FP" --clean-env --overlay="$O" --track-close -0 -L -k "$FP_KREL" \
        -r "$R" -b /dev -b /proc "$@" /bin/sh "$S" 2>&1
}

run_overlay_cmd() { # <root> <overlay> <cmd...>
    local R=$1 O=$2; shift 2
    "$FP" --clean-env --overlay="$O" --track-close -0 -L -k "$FP_KREL" \
        -r "$R" -b /dev -b /proc "$@" 2>&1
}

# Raw getdents64 probe: lists /work/fp-rw/big with a tiny 256-byte buffer.
# This forces many paginated getdents64 calls to exercise overlay merge cursors.
write_getdents_probe() { # <out.c>
    cat > "$1" <<'EOF'
typedef unsigned short u16; typedef unsigned char u8;
static long sc6(long n,long a0,long a1,long a2,long a3,long a4,long a5){
 register long r8 __asm__("x8")=n; register long x0 __asm__("x0")=a0;
 register long x1 __asm__("x1")=a1; register long x2 __asm__("x2")=a2;
 register long x3 __asm__("x3")=a3; register long x4 __asm__("x4")=a4;
 register long x5 __asm__("x5")=a5;
 __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory");
 return x0;
}
struct de { unsigned long ino; long off; u16 reclen; u8 type; char name[]; };
static int eq(const char *a, const char *b) {
 while (*a && *a == *b) { a++; b++; }
 return *a == *b;
}
void _start(void) {
 long fd = sc6(56, -100, (long)"/work/fp-rw/big", 0x80000, 0, 0, 0);
 if (fd < 0) sc6(94, -fd, 0, 0, 0, 0, 0);
 char b[256]; long n; int count = 0, bad = 0, saw_new = 0, saw_sub = 0, saw_last = 0;
 while ((n = sc6(61, fd, (long)b, 256, 0, 0, 0)) > 0) {
  long off = 0;
  while (off + 20 <= n) {
   struct de *d = (struct de *)(b + off);
   if (d->reclen < 20 || off + d->reclen > n) sc6(94, 11, 0, 0, 0, 0, 0);
   if (!eq(d->name, ".") && !eq(d->name, "..")) count++;
   if (eq(d->name, "f00000.txt") || eq(d->name, "f00001.txt")) bad = 1;
   if (eq(d->name, "new3.txt")) saw_new = 1;
   if (eq(d->name, "subdir")) saw_sub = 1;
   if (eq(d->name, "f02999.txt")) saw_last = 1;
   off += d->reclen;
  }
 }
 sc6(57, fd, 0, 0, 0, 0, 0);
 if (count != 3004) sc6(94, 12, 0, 0, 0, 0, 0);
 if (bad || !saw_new || !saw_sub || !saw_last) sc6(94, 13, 0, 0, 0, 0, 0);
 sc6(94, 0, 0, 0, 0, 0, 0);
 for (;;) {}
}
EOF
}

# Minimal rootfs with read-only host tool binds, used by snapshot/diff checks
# so --ephemeral never copies a full distro root.
make_minroot() { # <root> <minroot>
    local R=$1 M=$2
    mkdir -p "$M/usr" "$M/etc" "$M/proc" "$M/dev" "$M/tmp" "$M/work/proj" \
             "$M/bin" "$M/sbin" "$M/lib" "$M/lib64"
    chmod 1777 "$M/tmp"
    printf 'a\n' > "$M/work/proj/a.txt"
    printf 'one\ntwo\n' > "$M/work/proj/b.txt"
    cat > "$M/work/proj/Makefile" <<'EOF'
all: app
app: main.c
	$(CC) -O2 -o app main.c
EOF
    cat > "$M/work/proj/main.c" <<'EOF'
#include <stdio.h>
int main(void) { printf("snap-ok\n"); return 0; }
EOF
    MN_BINDS=(-b "$R/usr:/usr:ro" -b "$R/etc:/etc:ro")
    [ -e "$R/bin" ] && MN_BINDS+=(-b "$R/bin:/bin:ro")
    [ -e "$R/sbin" ] && MN_BINDS+=(-b "$R/sbin:/sbin:ro")
    [ -e "$R/lib" ] && MN_BINDS+=(-b "$R/lib:/lib:ro")
    [ -e "$R/lib64" ] && MN_BINDS+=(-b "$R/lib64:/lib64:ro")
}

run_root() { # <root>
    local R=$1 tag
    tag=$(basename "$R")
    if [ ! -f "$R/etc/os-release" ] && [ ! -f "$R/etc/alpine-release" ] &&
       [ ! -f "$R/etc/debian_version" ]; then
        skip "$tag:root" "not a rootfs"
        return 0
    fi
    fp_load_bins "$R"

    local W="$R/work/fp-rw" G=/work/fp-rw
    CLEANUP+=("$W")
    rm -rf "$W"
    mkdir -p "$W/basic/dir" "$W/proj/src" "$W/proj/tests" "$W/proj/data" \
             "$W/mvsrc/sub" "$W/big/subdir" "$W/fastproot"
    printf 'lower\n' > "$W/basic/keep.txt"
    printf 'gone\n' > "$W/basic/remove_lower.txt"
    printf 'lower-file\n' > "$W/basic/dir/f"
    cp -R "$FPROOT_REPO/src" "$FPROOT_REPO/include" "$FPROOT_REPO/Makefile" \
        "$W/fastproot/"
    printf 'int add(int a, int b);\n' > "$W/proj/src/util.h"
    printf '#include "util.h"\nint add(int a, int b) { return a + b; }\n' > "$W/proj/src/util.c"
    printf '#include <stdio.h>\n#include "util.h"\nint main(void) { printf("%%d\\n", add(20, 22)); return 0; }\n' > "$W/proj/src/main.c"
    cat > "$W/proj/Makefile" <<'EOF'
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
build/app: src/main.c src/util.c src/util.h
	@mkdir -p build
	$(CC) $(CFLAGS) src/main.c src/util.c -o build/app
test: build/app
	@python3 tests/check.py
clean:
	rm -rf build
EOF
    cat > "$W/proj/tests/check.py" <<'EOF'
import subprocess
out = subprocess.check_output(["build/app"], text=True).strip()
assert out == "42", out
print("test_ok")
EOF
    local i name
    for ((i = 0; i < 800; i++)); do
        printf -v name 'f%04d.txt' "$i"
        printf '%s\n' "$i" > "$W/proj/data/$name"
    done
    printf 'moved-content\n' > "$W/mvsrc/sub/f"; printf 'top\n' > "$W/mvsrc/top"
    for ((i = 0; i < 3000; i++)); do
        printf -v name 'f%05d.txt' "$i"
        : > "$W/big/$name"
    done
    : > "$W/big/subdir/s.txt"

    # 1. Universal POSIX shell / coreutils workload (no optional tools).
    local Ush="$TD/up-shell-$tag" out rc
    mkdir -p "$Ush"
    cat > "$W/guest_shell.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd /work/fp-rw
test "$(cat basic/keep.txt)" = lower
test "$(cat basic/dir/f)" = lower-file
mkdir -p basic/newdir
printf 'one\ntwo\n' > basic/newdir/data
cp -R basic/dir basic/dircopy
mv basic/dircopy basic/dirrenamed
test "$(cat basic/dirrenamed/f)" = lower-file
ln -s dirrenamed basic/linkdir
test "$(cat basic/linkdir/f)" = lower-file
printf 'c\na\nb\n' | sort > basic/sorted
test "$(cat basic/sorted)" = "a
b
c"
printf 'alpha beta\n' | tr ' ' '\n' | grep -qx beta
rm -f basic/remove_lower.txt
test ! -e basic/remove_lower.txt
(printf '%s\n' subsh; exit 0) > basic/subsh
test "$(cat basic/subsh)" = subsh
exec 3> basic/fd3
printf 'fd3\n' >&3
exec 3>&-
test "$(cat basic/fd3)" = fd3
if cat < basic/keep.txt | tr '[:lower:]' '[:upper:]' | grep -qx LOWER; then :; else exit 1; fi
rc=0
(exit 7) || rc=$?
test "$rc" = 7
echo bg > basic/bg &
bgpid=$!
wait "$bgpid"
test "$(cat basic/bg)" = bg
echo shell=ok
EOF
    out=$(run_overlay_script "$R" "$Ush" "$G/guest_shell.sh"); rc=$?
    rw_expect "$tag:overlay-shell" "$out" "$rc" 'shell=ok'
    rw_check "$tag:overlay-shell-lower-untouched" \
        test "$(cat "$W/basic/remove_lower.txt")" = gone
    rw_check "$tag:overlay-shell-whiteout" \
        test -f "$Ush/.fp-wh/work/fp-rw/basic/remove_lower%2Etxt.wh"

    # 2. Git/build/interpreter project workload (only if its tools exist).
    local U1="$TD/up-git-$tag"
    mkdir -p "$U1"
    if have git make cc python3 find; then
        cat > "$W/guest_git.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd /work/fp-rw/proj
git init -q
git config user.email t@example.invalid
git config user.name tester
git add .
git commit -qm init
make -s
make -s test
echo '// change' >> src/util.c
make -s clean; make -s; make -s test
echo extra > data/new.txt
mv data/f0001.txt data/f0001moved.txt
rm -f data/f0002.txt
mkdir -p data/sub; echo z > data/sub/z
git add -A
git commit -qm second
git branch feature
git checkout -q feature
echo '/* feature */' >> src/main.c
git commit -qam feature
git checkout -q master 2>/dev/null || git checkout -q main
git merge --no-edit feature >/dev/null
git gc --prune=now -q
cd /work/fp-rw
cp -r mvsrc mvcopy
mv mvsrc mvdst
test "$(cat mvdst/sub/f)" = moved-content
test "$(cat mvdst/top)" = top
test ! -e mvsrc
mkdir -p e1/e2/e3/e4/e5
echo deep > e1/e2/e3/e4/e5/f
mv e1 e1moved
test "$(cat e1moved/e2/e3/e4/e5/f)" = deep
echo "commits=$(git -C proj log --oneline | wc -l)"
echo "count=$(find proj/data -type f | wc -l)"
echo "f1=$(cat proj/data/f0001moved.txt) extra=$(cat proj/data/new.txt)"
echo "main=$(./proj/build/app)"
echo "status=$(git -C proj status --porcelain | wc -l)"
echo "mvcopy=$(cat mvcopy/sub/f)"
echo "deep=$(cat e1moved/e2/e3/e4/e5/f)"
EOF
        out=$(run_overlay_script "$R" "$U1" "$G/guest_git.sh"); rc=$?
        rw_expect "$tag:overlay-git-project" "$out" "$rc" \
            'test_ok' 'commits=3' 'count=801' 'f1=1 extra=extra' 'main=42' \
            'status=0' 'mvcopy=moved-content' 'deep=deep'
        rw_check "$tag:overlay-git-lower-untouched" \
            test ! -e "$W/proj/.git"
        rw_check "$tag:overlay-lower-file-untouched" \
            grep -qxF 'int add(int a, int b) { return a + b; }' "$W/proj/src/util.c"
        rw_check "$tag:overlay-whiteout-markers" \
            test -f "$U1/.fp-wh/work/fp-rw/proj/data/f0001%2Etxt.wh" -a \
                 -f "$U1/.fp-wh/work/fp-rw/proj/data/f0002%2Etxt.wh" -a \
                 -f "$U1/.fp-wh/work/fp-rw/mvsrc.wh"
        local upper_tree
        upper_tree=$(find "$U1/work/fp-rw/proj/data" -maxdepth 1 -type f 2>/dev/null | wc -l)
        if [ "$upper_tree" -eq 2 ]; then
            rw_pass "$tag:overlay-no-full-copyup"
        else
            rw_fail "$tag:overlay-no-full-copyup" "upper files=$upper_tree"
        fi
        cat > "$W/guest_git2.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd /work/fp-rw/proj
test "$(git log --oneline | wc -l)" = 3
test ! -e data/f0002.txt
test "$(cat data/f0001moved.txt)" = 1
test "$(cat ../mvdst/sub/f)" = moved-content
echo again > data/new.txt
git add -A
git commit -qm third
echo "commits=$(git log --oneline | wc -l)"
echo "status=$(git status --porcelain | wc -l)"
EOF
        out=$("$FP" --clean-env --overlay="$U1" --no-svc-patch --track-close \
              -0 -L -k "$FP_KREL" -r "$R" -b /dev -b /proc /bin/sh \
              "$G/guest_git2.sh" 2>&1); rc=$?
        rw_expect "$tag:overlay-persist-no-svc-patch" "$out" "$rc" \
            'commits=4' 'status=0'
    else
        skip "$tag:overlay-git-project" "git/make/cc/python3/find missing"
        skip "$tag:overlay-persist-no-svc-patch" "git/make/cc/python3/find missing"
    fi

    # 3. Self-build of the real project inside the guest (make/cc only).
    local Uself="$TD/up-self-$tag"
    mkdir -p "$Uself"
    if have make cc; then
        cat > "$W/guest_self.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd /work/fp-rw/fastproot
if [ -f /usr/include/linux/audit.h ]; then
    make -j1 CC=cc
    test -x bin/fastproot
    ./bin/fastproot --help | head -n 1 | grep -q '^Usage:'
    echo selfbuild=ok
else
    echo selfbuild=skipped-no-linux-headers
fi
EOF
        if [ -f "$R/usr/include/linux/audit.h" ]; then
            self_exp='selfbuild=ok'
        else
            self_exp='selfbuild=skipped-no-linux-headers'
        fi
        out=$(run_overlay_script "$R" "$Uself" "$G/guest_self.sh"); rc=$?
        rw_expect "$tag:overlay-selfbuild" "$out" "$rc" "$self_exp"
        rw_check "$tag:overlay-selfbuild-lower-untouched" \
            test ! -e "$W/fastproot/bin/fastproot"
    else
        skip "$tag:overlay-selfbuild" "make/cc missing"
    fi

    # 4. Broad optional tool families, each skipped independently.
    local Ucat="$TD/up-tools-$tag"
    mkdir -p "$Ucat"
    if have awk sed sort grep find xargs; then
        cat > "$W/guest_text.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd /work/fp-rw
mkdir -p text
printf 'alpha\nbeta\ngamma\n' > text/a.txt
printf 'one\ntwo\n' > text/b.txt
awk '{print NR ":" $0}' text/a.txt > text/numbered
test "$(sed -n '2p' text/numbered)" = '2:beta'
sed 's/beta/BETA/' text/a.txt > text/upper
grep -qx 'BETA' text/upper
find text -name '*.txt' -print | sort > text/list
test "$(wc -l < text/list)" = 2
xargs -n1 basename < text/list | sort > text/names
test "$(cat text/names)" = 'a.txt
b.txt'
echo text=ok
EOF
        out=$(run_overlay_script "$R" "$Ucat" "$G/guest_text.sh"); rc=$?
        rw_expect "$tag:tools-text-pipeline" "$out" "$rc" 'text=ok'
    fi
    if have tar; then
        cat > "$W/guest_archive.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd /work/fp-rw
mkdir -p arc/src/sub arc/out
printf 'arc\n' > arc/src/a; printf 'sub\n' > arc/src/sub/b
tar -cf arc/plain.tar -C arc/src .
tar -xf arc/plain.tar -C arc/out
test "$(cat arc/out/a)" = arc
test "$(cat arc/out/sub/b)" = sub
echo tar=ok
if command -v gzip >/dev/null 2>&1; then
    rm -rf arc/out; mkdir arc/out
    gzip -c arc/plain.tar > arc/a.tgz
    gzip -dc arc/a.tgz | tar -xf - -C arc/out
    test "$(cat arc/out/sub/b)" = sub
    echo gzip=ok
fi
if command -v xz >/dev/null 2>&1; then
    rm -rf arc/out; mkdir arc/out
    xz -c arc/plain.tar > arc/a.txz
    xz -dc arc/a.txz | tar -xf - -C arc/out
    test "$(cat arc/out/a)" = arc
    echo xz=ok
fi
if command -v zstd >/dev/null 2>&1; then
    rm -rf arc/out; mkdir arc/out
    zstd -q -c arc/plain.tar > arc/a.tzst
    zstd -q -dc arc/a.tzst | tar -xf - -C arc/out
    test "$(cat arc/out/sub/b)" = sub
    echo zstd=ok
fi
EOF
        local arch_pats=('tar=ok')
        have gzip && arch_pats+=('gzip=ok')
        have xz && arch_pats+=('xz=ok')
        have zstd && arch_pats+=('zstd=ok')
        out=$(run_overlay_script "$R" "$Ucat" "$G/guest_archive.sh"); rc=$?
        rw_expect "$tag:tools-archive" "$out" "$rc" "${arch_pats[@]}"
    fi
    if have sqlite3; then
        cat > "$W/guest_db.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd /work/fp-rw
sqlite3 db.sqlite 'create table t(x); insert into t values(40),(2);'
test "$(sqlite3 db.sqlite 'select sum(x) from t;')" = 42
echo sqlite=42
EOF
        out=$(run_overlay_script "$R" "$Ucat" "$G/guest_db.sh"); rc=$?
        rw_expect "$tag:tools-sqlite" "$out" "$rc" 'sqlite=42'
    fi

    # 5. Available scripting runtimes: generic file + child-process + output.
    local interp code out rc
    for interp in python3 node perl ruby php; do
        have "$interp" || continue
        local flag=-e
        case $interp in
            python3) code='import subprocess
with open("/work/fp-rw/lang.txt","w") as f:
    f.write("ok")
assert subprocess.check_output(["echo","child"]).decode().strip()=="child"
print("ok")' ; flag=-c ;;
            node) code='const fs=require("fs"), cp=require("child_process"); fs.writeFileSync("/work/fp-rw/lang.txt","ok"); if(cp.execFileSync("echo",["child"],{encoding:"utf8"}).trim()!=="child") process.exit(1); console.log("ok")' ;;
            perl) code='open(my $f,">","/work/fp-rw/lang.txt") or die; print $f "ok"; close $f; my $o=`echo child`; chomp $o; die unless $o eq "child"; print "ok\n"' ;;
            ruby) code='File.write("/work/fp-rw/lang.txt","ok"); abort unless `echo child`.strip=="child"; puts "ok"' ;;
            php) code='file_put_contents("/work/fp-rw/lang.txt","ok"); if (trim(shell_exec("echo child")) !== "child") exit(1); echo "ok\n";' ; flag=-r ;;
        esac
        out=$(run_overlay_cmd "$R" "$Ucat" "$interp" "$flag" "$code"); rc=$?
        rw_expect "$tag:runtime-$interp" "$out" "$rc" 'ok'
        rw_check "$tag:runtime-$interp-file" \
            test -f "$Ucat/work/fp-rw/lang.txt"
    done
    if have lua5.4 || have lua; then
        local lua_bin=lua5.4
        have lua5.4 || lua_bin=lua
        code='local f=io.open("/work/fp-rw/lang.txt","w"); f:write("ok"); f:close(); local p=io.popen("echo child"); local o=p:read("*l"); p:close(); if o~="child" then os.exit(1) end; print("ok")'
        out=$(run_overlay_cmd "$R" "$Ucat" "$lua_bin" -e "$code"); rc=$?
        rw_expect "$tag:runtime-$lua_bin" "$out" "$rc" 'ok'
    fi

    # 6. Snapshot modes on a minimal root: shell-only diff plus optional build.
    local M="$W/minroot" MN_BINDS=()
    make_minroot "$R" "$M"
    local before_list="$TD/.rt-before" after_list="$TD/.rt-after" new_e
    find "$TMPBASE" -maxdepth 1 -name '.fp-rt-*' -printf '%f\n' 2>/dev/null | sort > "$before_list"
    out=$("$FP" --clean-env --ephemeral --diff -0 -L -k "$FP_KREL" -r "$M" \
          "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c '
          set -e; export PATH=/usr/bin:/bin:/usr/sbin:/sbin; cd /work/proj
          echo changed >> a.txt; mkdir -p d; echo x > d/x; rm -f b.txt' 2>&1)
    rc=$?
    find "$TMPBASE" -maxdepth 1 -name '.fp-rt-*' -printf '%f\n' 2>/dev/null | sort > "$after_list"
    new_e=$(comm -13 "$before_list" "$after_list" | wc -l)
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qxF 'M work/proj/a.txt' &&
       printf '%s\n' "$out" | grep -qxF 'A work/proj/d' &&
       printf '%s\n' "$out" | grep -qxF 'A work/proj/d/x' &&
       printf '%s\n' "$out" | grep -qxF 'D work/proj/b.txt' &&
       [ "$new_e" -eq 0 ]; then
        rw_pass "$tag:ephemeral-diff-shell"
    else
        rw_fail "$tag:ephemeral-diff-shell" "rc=$rc new_rt=$new_e $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi
    rw_check "$tag:ephemeral-lower-untouched" \
        test "$(cat "$M/work/proj/a.txt")" = a -a -f "$M/work/proj/b.txt"
    if have make cc; then
        out=$("$FP" --clean-env --ephemeral --diff -0 -L -k "$FP_KREL" -r "$M" \
              "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c '
              set -e; export PATH=/usr/bin:/bin:/usr/sbin:/sbin; cd /work/proj
              make -s >/dev/null; test "$(./app)" = snap-ok' 2>&1)
        rc=$?
        if [ "$rc" -eq 0 ] &&
           printf '%s\n' "$out" | grep -qxF 'A work/proj/app'; then
            rw_pass "$tag:ephemeral-diff-build"
        else
            rw_fail "$tag:ephemeral-diff-build" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
        fi
    else
        skip "$tag:ephemeral-diff-build" "make/cc missing"
    fi

    local SU="$TD/snapupper-$tag"
    out=$("$FP" --clean-env --upper="$SU" --diff -0 -L -k "$FP_KREL" -r "$M" \
          "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c '
          set -e; export PATH=/usr/bin:/bin; cd /work/proj
          echo added > new.txt; echo changed >> a.txt' 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qxF 'M work/proj/a.txt' &&
       printf '%s\n' "$out" | grep -qxF 'A work/proj/new.txt'; then
        rw_pass "$tag:upper-diff-first"
    else
        rw_fail "$tag:upper-diff-first" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi
    out=$("$FP" --clean-env --upper="$SU" --diff -0 -L -k "$FP_KREL" -r "$M" \
          "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c '
          set -e; export PATH=/usr/bin:/bin; cd /work/proj
          test "$(cat new.txt)" = added
          echo second >> new.txt
          rm -f a.txt' 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qxF 'A work/proj/new.txt' &&
       printf '%s\n' "$out" | grep -qxF 'D work/proj/a.txt'; then
        rw_pass "$tag:upper-diff-persist"
    else
        rw_fail "$tag:upper-diff-persist" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi

    # Overlay --diff: D under a subdir with no upper dir of its own
    # (only the .fp-wh marker subtree exists) and under opaque /
    # shadowed-.wh ancestors (P0-4).
    local SU2="$TD/ovdiffsub-$tag"
    mkdir -p "$SU2/.fp-wh/work/proj"
    : > "$SU2/.fp-wh/work/proj/b%2Etxt.wh"
    out=$("$FP" --clean-env --overlay="$SU2" --diff -0 -L -k "$FP_KREL" -r "$M" \
          "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c 'true' 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qxF 'D work/proj/b.txt' &&
       ! printf '%s\n' "$out" | grep -qxF 'D work/proj' &&
       ! printf '%s\n' "$out" | grep -qxF 'D work/proj/a.txt'; then
        rw_pass "$tag:overlay-diff-subdir"
    else
        rw_fail "$tag:overlay-diff-subdir" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi
    local L2="$TD/ovlow-$tag"
    cp -R "$M" "$L2"
    mkdir -p "$L2/od/sub"
    printf 'old\n' > "$L2/od/sub/old"
    for mk in opaque wh; do
        local SU3="$TD/ovdiff-$mk-$tag"
        mkdir -p "$SU3/.fp-wh" "$SU3/od/sub"
        : > "$SU3/.fp-wh/od.$mk"
        printf 'new\n' > "$SU3/od/sub/new"
        out=$("$FP" --clean-env --overlay="$SU3" --diff -0 -L -k "$FP_KREL" -r "$L2" \
              "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c 'true' 2>&1)
        rc=$?
        if [ "$rc" -eq 0 ] &&
           printf '%s\n' "$out" | grep -qxF 'D od/sub/old' &&
           printf '%s\n' "$out" | grep -qxF 'A od/sub/new' &&
           ! printf '%s\n' "$out" | grep -qxF 'D od/sub'; then
            rw_pass "$tag:overlay-diff-deep-$mk"
        else
            rw_fail "$tag:overlay-diff-deep-$mk" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
        fi
    done

    # 7. Large directory: 3000 lower files + 5 upper files + 2 whiteouts.
    local UB="$TD/bigup-$tag"
    mkdir -p "$UB/work/fp-rw/big" "$UB/.fp-wh/work/fp-rw/big"
    for ((i = 1; i <= 5; i++)); do
        echo new > "$UB/work/fp-rw/big/new$i.txt"
    done
    : > "$UB/.fp-wh/work/fp-rw/big/f00000%2Etxt.wh"
    : > "$UB/.fp-wh/work/fp-rw/big/f00001%2Etxt.wh"
    if have find; then
        out=$("$FP" --clean-env --overlay="$UB" --track-close -0 -L -k "$FP_KREL" \
              -r "$R" -b /dev -b /proc /bin/sh -c '
              set -e; export PATH=/usr/bin:/bin; cd /work/fp-rw
              test "$(find big -maxdepth 1 -type f | wc -l)" = 3003
              test "$(ls big | wc -l)" = 3004
              echo more > big/new6.txt
              rm -f big/f00010.txt
              test "$(find big -maxdepth 1 -type f | wc -l)" = 3003
              test ! -e big/f00000.txt
              test ! -e big/f00001.txt
              test ! -e big/f00010.txt
              test "$(cat big/new3.txt)" = new
              test "$(cat big/subdir/s.txt)" = ""' 2>&1)
        rc=$?
        if [ "$rc" -eq 0 ]; then
            rw_pass "$tag:large-dir-find-ls"
        else
            rw_fail "$tag:large-dir-find-ls" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
        fi

        local probe_src="$TD/getdents-$tag.c" probe_bin="$W/probe"
        write_getdents_probe "$probe_src"
        local probe_cc=${CC:-clang}
        if "$probe_cc" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
            -fno-stack-protector -fno-builtin -mgeneral-regs-only -Wl,-e,_start \
            "$probe_src" -o "$probe_bin" 2>/dev/null; then
            : > "$UB/.fp-wh/work/fp-rw/big/f00010%2Etxt.wh"
            "$FP" --clean-env --overlay="$UB" --track-close -0 -L -k "$FP_KREL" \
                  -r "$R" -b /dev -b /proc /work/fp-rw/probe >/dev/null 2>&1
            rc=$?
            if [ "$rc" -eq 0 ]; then
                rw_pass "$tag:large-dir-getdents-pagination"
            else
                rw_fail "$tag:large-dir-getdents-pagination" "probe rc=$rc"
            fi
        else
            skip "$tag:large-dir-getdents-pagination" "clang cross compile unavailable"
        fi
        rw_check "$tag:large-dir-lower-untouched" \
            test "$(find "$W/big" -maxdepth 1 -type f | wc -l)" -eq 3000
    else
        skip "$tag:large-dir" "find missing"
    fi
}

for _root in "${ROOTS[@]}"; do
    run_root "$_root"
done

fp_summary
