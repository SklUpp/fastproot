#!/usr/bin/env bash
# Workloads matrix: git/make projects, self-build, large-directory pagination
# and snapshot/overlay combinations inside prepared roots.
# Usage: tests/workloads_matrix.sh [rootfs-dir...]
#   default roots: managed roots from prepare_envs.sh (existing only)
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
TD=$(mktemp -d "$TMPBASE/fp-real-world.XXXXXX") || exit 1
CLEANUP=("$TD")
cleanup() {
    local p
    for p in "${CLEANUP[@]}"; do rm -rf "$p"; done
}
trap cleanup EXIT INT TERM

rw_pass() { FP_PASS=$((FP_PASS + 1)); printf 'PASS %s\n' "$1"; }
rw_fail() {
    FP_FAIL=$((FP_FAIL + 1)); FP_FAILED_NAMES+=("$1")
    printf 'FAIL %-40s %s\n' "$1" "${2:-}"
}
rw_check() { # <name> <cond-exit-status command...>
    local name=$1; shift
    if "$@" >/dev/null 2>&1; then rw_pass "$name"; else rw_fail "$name"; fi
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
 long fd = sc6(56, -100, (long)"/work/fp-rw/big", 0x10000 | 0x80000, 0, 0, 0);
 if (fd < 0) sc6(94, 10, 0, 0, 0, 0, 0);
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
# so --ephemeral never copies the multi-gigabyte distro root.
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
    if ! have git python3 make cc find; then
        skip "$tag:tools" "git/python3/make/cc missing"
        return 0
    fi

    local W="$R/work/fp-rw" G=/work/fp-rw
    CLEANUP+=("$W")
    rm -rf "$W"
    mkdir -p "$W/proj/src" "$W/proj/tests" "$W/proj/data" "$W/mvsrc/sub" \
             "$W/big/subdir" "$W/fastproot"
    cp -R "$FPROOT_REPO/src" "$FPROOT_REPO/include" "$FPROOT_REPO/Makefile" \
        "$W/fastproot/"
    printf 'lower-original\n' > "$W/proj/src/util.h"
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

    local U1="$TD/up1-$tag" U2="$TD/up2-$tag"
    mkdir -p "$U1" "$U2"
    cat > "$W/guest1.sh" <<'EOF'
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
if [ -f /usr/include/linux/audit.h ]; then
    cd /work/fp-rw/fastproot
    make -j1 CC=cc
    test -x bin/fastproot
    ./bin/fastproot --help | head -n 1 | grep -q '^Usage:'
    cd /work/fp-rw
    echo "selfbuild=ok"
else
    echo "selfbuild=skipped-no-linux-headers"
fi
echo "commits=$(git -C proj log --oneline | wc -l)"
echo "count=$(find proj/data -type f | wc -l)"
echo "f1=$(cat proj/data/f0001moved.txt) extra=$(cat proj/data/new.txt)"
echo "main=$(./proj/build/app)"
echo "status=$(git -C proj status --porcelain | wc -l)"
echo "mvcopy=$(cat mvcopy/sub/f)"
echo "deep=$(cat e1moved/e2/e3/e4/e5/f)"
EOF
    local out rc
    out=$("$FP" --clean-env --overlay="$U1" --track-close -0 -L -k "$FP_KREL" \
          -r "$R" -b /dev -b /proc /bin/sh "$G/guest1.sh" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qx 'test_ok' &&
       printf '%s\n' "$out" | grep -qx 'commits=3' &&
       printf '%s\n' "$out" | grep -qx 'count=801' &&
       printf '%s\n' "$out" | grep -qx 'f1=1 extra=extra' &&
       printf '%s\n' "$out" | grep -qx 'main=42' &&
       printf '%s\n' "$out" | grep -qx 'status=0' &&
       printf '%s\n' "$out" | grep -qx 'mvcopy=moved-content' &&
       printf '%s\n' "$out" | grep -qx 'deep=deep' &&
       printf '%s\n' "$out" | grep -qxE 'selfbuild=(ok|skipped-no-linux-headers)'; then
        rw_pass "$tag:overlay-git-project"
    else
        rw_fail "$tag:overlay-git-project" "rc=$rc $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ')"
    fi
    rw_check "$tag:overlay-lower-untouched" \
        test ! -e "$W/proj/.git"
    rw_check "$tag:overlay-selfbuild-lower-untouched" \
        test ! -e "$W/fastproot/bin/fastproot"
    rw_check "$tag:overlay-lower-file-untouched" \
        grep -qxF 'int add(int a, int b) { return a + b; }' \
        "$W/proj/src/util.c"
    rw_check "$tag:overlay-whiteout-markers" \
        test -f "$U1/.fp-wh/work/fp-rw/proj/data/f0001%2Etxt.wh" -a \
             -f "$U1/.fp-wh/work/fp-rw/proj/data/f0002%2Etxt.wh" -a \
             -f "$U1/.fp-wh/work/fp-rw/mvsrc.wh"
    rw_check "$tag:overlay-upper-only-modified" \
        bash -c '! test -e "$1/work/fp-rw/proj/data/f0003.txt"' _ "$U1"
    local upper_tree
    upper_tree=$(find "$U1/work/fp-rw/proj/data" -maxdepth 1 -type f 2>/dev/null | wc -l)
    if [ "$upper_tree" -eq 2 ]; then
        rw_pass "$tag:overlay-no-full-copyup"
    else
        rw_fail "$tag:overlay-no-full-copyup" "upper files=$upper_tree"
    fi

    cat > "$W/guest2.sh" <<'EOF'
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
    out=$("$FP" --clean-env --overlay="$U1" --no-svc-patch --track-close -0 -L \
          -k "$FP_KREL" -r "$R" -b /dev -b /proc /bin/sh "$G/guest2.sh" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qx 'commits=4' &&
       printf '%s\n' "$out" | grep -qx 'status=0'; then
        rw_pass "$tag:overlay-persist-no-svc-patch"
    else
        rw_fail "$tag:overlay-persist-no-svc-patch" "rc=$rc $(printf '%s' "$out" | tail -n 3 | tr '\n' ' ')"
    fi

    cat > "$W/guest_nol2s.sh" <<'EOF'
set -e
export PATH=/usr/bin:/bin
cd /work/fp-rw
echo x > nl.txt
mv nl.txt nl2.txt
test "$(cat nl2.txt)" = x
rm -f nl2.txt
test ! -e nl2.txt
echo ok
EOF
    out=$("$FP" --clean-env --overlay="$U2" --no-link2symlink --track-close \
          -0 -L -k "$FP_KREL" -r "$R" -b /dev -b /proc /bin/sh "$G/guest_nol2s.sh" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -qx 'ok'; then
        rw_pass "$tag:overlay-no-link2symlink"
    else
        rw_fail "$tag:overlay-no-link2symlink" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi

    # Snapshot combinations on a minimal rootfs + read-only tool binds.
    local M="$W/minroot" MN_BINDS=()
    make_minroot "$R" "$M"
    local before_e after_e
    before_e=$(find "$TMPBASE" -maxdepth 1 -name '.fp-rt-*' 2>/dev/null | wc -l)
    out=$("$FP" --clean-env --ephemeral --diff -0 -L -k "$FP_KREL" -r "$M" \
          "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c '
          set -e; export PATH=/usr/bin:/bin:/usr/sbin:/sbin; cd /work/proj
          echo changed >> a.txt
          mkdir -p d; echo x > d/x
          make -s >/dev/null; test "$(./app)" = snap-ok' 2>&1)
    rc=$?
    after_e=$(find "$TMPBASE" -maxdepth 1 -name '.fp-rt-*' 2>/dev/null | wc -l)
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qx 'M work/proj/a.txt' &&
       printf '%s\n' "$out" | grep -qx 'A work/proj/d' &&
       printf '%s\n' "$out" | grep -qx 'A work/proj/d/x' &&
       printf '%s\n' "$out" | grep -qx 'A work/proj/app' &&
       [ "$before_e" -eq "$after_e" ]; then
        rw_pass "$tag:ephemeral-diff-build"
    else
        rw_fail "$tag:ephemeral-diff-build" "rc=$rc before=$before_e after=$after_e $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi
    rw_check "$tag:ephemeral-lower-untouched" \
        test "$(cat "$M/work/proj/a.txt")" = a

    local SU="$TD/snapupper-$tag"
    out=$("$FP" --clean-env --upper="$SU" --diff -0 -L -k "$FP_KREL" -r "$M" \
          "${MN_BINDS[@]}" -b /dev -b /proc /bin/sh -c '
          set -e; export PATH=/usr/bin:/bin; cd /work/proj
          echo added > new.txt; echo changed >> a.txt' 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] &&
       printf '%s\n' "$out" | grep -qx 'M work/proj/a.txt' &&
       printf '%s\n' "$out" | grep -qx 'A work/proj/new.txt'; then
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
       printf '%s\n' "$out" | grep -qx 'A work/proj/new.txt' &&
       printf '%s\n' "$out" | grep -qx 'D work/proj/a.txt'; then
        rw_pass "$tag:upper-diff-persist"
    else
        rw_fail "$tag:upper-diff-persist" "rc=$rc $(printf '%s' "$out" | tail -n 2 | tr '\n' ' ')"
    fi

    # Large directory: 3000 lower files + 5 upper files + 2 whiteouts.
    local UB="$TD/bigup-$tag"
    mkdir -p "$UB/work/fp-rw/big" "$UB/.fp-wh/work/fp-rw/big"
    for ((i = 1; i <= 5; i++)); do
        echo new > "$UB/work/fp-rw/big/new$i.txt"
    done
    : > "$UB/.fp-wh/work/fp-rw/big/f00000%2Etxt.wh"
    : > "$UB/.fp-wh/work/fp-rw/big/f00001%2Etxt.wh"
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
}

for _root in "${ROOTS[@]}"; do
    run_root "$_root"
done

fp_summary
