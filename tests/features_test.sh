#!/usr/bin/env bash
# Feature-table parity gate.
#
# The loader measures host syscall availability at startup (features.c) and
# routes emulation from it.  This test validates the table structurally against
# a direct native probe (tests/envs/features_probe.c, the canonical oracle on
# this device), asserts --no-svc-patch does not change it, and proves every
# documented fail-closed nr returns ENOSYS with and without svc patching.
#
# Self-contained: the probe binary doubles as the guest command, so no distro
# root is needed.  Exit 0 = PASS, 1 = FAIL, 77 = SKIP (no compiler).
set -u

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FP=${FP:-$REPO/bin/fastproot}
SRC=$REPO/tests/envs/features_probe.c
FEATURES="openat2 faccessat2 fchmodat2 statx clone3 futex_waitv rseq set_robust_list
io_uring_setup memfd_create pidfd_open memfd_secret statmount listmount
landlock_create_ruleset landlock_add_rule landlock_restrict_self map_shadow_stack"

TMPBASE=${TMPDIR:-}
if [ -z "$TMPBASE" ] || [ ! -d "$TMPBASE" ]; then
    if [ -n "${PREFIX:-}" ] && [ -d "$PREFIX/tmp" ]; then TMPBASE=$PREFIX/tmp; else TMPBASE=/tmp; fi
fi
TD=$(mktemp -d "$TMPBASE/fp-features.XXXXXX") || exit 1
trap 'rm -rf "$TD"' EXIT

CC=${CC:-$(command -v clang || command -v gcc || command -v cc || true)}
if [ -z "$CC" ]; then
    echo "features_test: SKIP (no C compiler)"
    exit 77
fi

"$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only \
    -Wl,-e,_start "$SRC" -o "$TD/probe" 2>/dev/null || {
    echo "features_test: SKIP (cannot build freestanding probe)" >&2
    exit 77
}

mkdir -p "$TD/root"
cp "$TD/probe" "$TD/root/probe"

# Policy nrs are fail-closed by design: the loader reports them unavailable even
# when the host supports them, so exclude them from native parity and assert
# their ENOSYS behavior separately below.
POLICY_NRS='landlock_create_ruleset|landlock_add_rule|landlock_restrict_self|memfd_secret|map_shadow_stack|statmount|listmount|fanotify_mark'
norm() { printf '%s\n' "$1" | tr ' ' '\n' | grep -v '^$' |
         grep -vE "^(${POLICY_NRS})=[01]$" | sort; }
keys() { printf '%s\n' "${1#fastproot: features }" | tr ' ' '\n' |
         sed -n 's/^\([a-z_][a-z0-9_]*\)=[01]$/\1/p' | sort; }
fail() { echo "features_test: FAIL: $*" >&2; exit 1; }

native=$("$TD/probe") || fail "native probe failed"
expkeys=$(printf '%s\n' $FEATURES | sort)
[ "$(keys "$native")" = "$expkeys" ] ||
    fail "native oracle table incomplete or malformed: '$native'"

dump() { # loader diagnostics only: guest stdout is not the oracle
    "$FP" --clean-env "$@" -v -r "$TD/root" /probe 2>&1 >/dev/null |
        sed -n 's/^fastproot: features //p' | head -1
}

patched=$(dump)
unpatched=$(dump --no-svc-patch)
[ -n "$patched" ] || fail "loader printed no feature table"
[ -n "$unpatched" ] || fail "loader printed no feature table with --no-svc-patch"

# Compare every field both ways; feature values legitimately differ per host.
if ! diff -u <(norm "${native#fastproot: features }") <(norm "$patched"); then
    fail "loader table differs from native probe"
fi
if ! diff -u <(norm "$patched") <(norm "$unpatched"); then
    fail "--no-svc-patch changed feature detection"
fi

# The probe calls every policy nr once, so verbose mode must name each of the
# eight fail-closed syscalls exactly once (one diagnostic per nr per run).
warns=$("$FP" --clean-env -v -r "$TD/root" /probe 2>&1 >/dev/null |
        sed -n 's/.*warning: \([a-z_]*\) ([0-9]*) is not implemented.*/\1/p')
[ "$(printf '%s\n' "$warns" | wc -l)" -eq 8 ] ||
    fail "expected 8 fail-closed diagnostics, got: $(printf '%s ' $warns)"
[ "$(printf '%s\n' "$warns" | sort -u | wc -l)" -eq 8 ] ||
    fail "duplicate fail-closed diagnostics: $(printf '%s ' $warns)"

# Exact-ENOSYS check for the policy nrs, independent of the loader's table.
cat > "$TD/policy.c" <<'CEOF'
typedef long i64;
static inline long sc(long n, long a, long b, long c) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static char b[256]; static int n;
static void put(const char *s) { while (*s) b[n++] = *s++; }
static void num(long v) {
    char t[24]; int i = 0, m = v < 0;
    unsigned long u = m ? (unsigned long)-v : (unsigned long)v;
    if (m) b[n++] = '-';
    do { t[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) b[n++] = t[--i];
}
static void one(const char *name, long nr, long a, long b2, long c) {
    put(name); b[n++] = '='; num(sc(nr, a, b2, c)); b[n++] = '\n';
}
void _start(void) {
    one("landlock_create_ruleset", 444, 0, 8, 0);
    one("landlock_add_rule", 445, 0, 0, 0);
    one("landlock_restrict_self", 446, 0, 0, 0);
    one("memfd_secret", 447, 0xffffffffL, 0, 0);
    one("map_shadow_stack", 453, 0, 0, 0);
    one("statmount", 457, 0, 0, 0);
    one("listmount", 458, 0, 0, 0);
    one("fanotify_mark", 263, -1, 0, 0);
    sc(64, 1, (long)b, n);
    sc(94, 0, 0, 0);
    for (;;) {}
}
CEOF
"$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only \
    -Wl,-e,_start "$TD/policy.c" -o "$TD/root/policy" 2>/dev/null ||
    fail "cannot build policy probe"

for mode in "" "--no-svc-patch"; do
    out=$("$FP" --clean-env ${mode:+"$mode"} -0 -k 6.6.0-fastproot \
          -r "$TD/root" /policy 2>/dev/null) || fail "policy probe failed ($mode)"
    [ "$(printf '%s\n' "$out" | wc -l)" -eq 8 ] ||
        fail "policy probe output ($mode): '$out'"
    [ "$(printf '%s\n' "$out" | grep -c '=-38$')" -eq 8 ] ||
        fail "policy nrs not ENOSYS with ${mode:-svc-patch}: '$out'"
done

# statx fallback conformance: flags 0x2000/0x4000 are valid sync types,
# 0x6000 (both bits) and unknown bits are EINVAL.  A tiny seccomp launcher
# forces statx to ENOSYS for the whole tree, so the loader measures statx=0
# and the synthesizing path (newfstatat + validated copy-to-guest) runs.
cat > "$TD/statx.c" <<'SEOF'
static inline long sc(long n, long a, long b, long c, long d, long e) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4) : "memory");
    return x0;
}
static char b[512]; static int n;
static void put(const char *s) { while (*s) b[n++] = *s++; }
static void num(long v) {
    char t[24]; int i = 0, m = v < 0;
    unsigned long u = m ? (unsigned long)-v : (unsigned long)v;
    if (m) b[n++] = '-';
    do { t[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) b[n++] = t[--i];
}
static char stx[256];
static void one(const char *name, long flags, long mask) {
    put(name); b[n++] = '='; num(sc(291, -100, (long)"/", flags, mask, (long)stx));
    b[n++] = '\n';
}
void _start(void) {
    one("f0", 0, 0x7ff);
    one("f2000", 0x2000, 0x7ff);
    one("f4000", 0x4000, 0x7ff);
    one("f6000", 0x6000, 0x7ff);
    one("ffff", 0xffff, 0x7ff);
    one("maskres", 0, 0x80000000L);
    sc(64, 1, (long)b, n, 0, 0); sc(94, 0, 0, 0, 0, 0);
    for (;;) {}
}
SEOF
cat > "$TD/no_statx.c" <<'NEOF'
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned char u8;
struct sf { u16 code; u8 jt, jf; u32 k; };
struct sp { u16 len; void *filter; };
static inline long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
static struct sf filt[] = {
    { 0x20, 0, 0, 0 },             /* A = seccomp_data.nr */
    { 0x15, 1, 0, 291 },           /* statx -> ERRNO(ENOSYS), else ALLOW */
    { 0x06, 0, 0, 0x7fff0000 },
    { 0x06, 0, 0, 0x00050026 },
};
void _start(void) {
    long *sp; __asm__ volatile("mov %0, sp" : "=r"(sp));
    long argc = sp[0]; char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 2;
    struct sp prog = { 4, filt };
    if (sc(167, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0) < 0 ||
        sc(167, 22 /* PR_SET_SECCOMP */, 2, (long)&prog, 0, 0, 0) < 0)
        sc(94, 2, 0, 0, 0, 0, 0);
    sc(221, (long)argv[1], (long)(argv + 1), (long)envp, 0, 0, 0);
    sc(94, 2, 0, 0, 0, 0, 0);
    for (;;) {}
}
NEOF
for src in statx no_statx; do
    "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -mgeneral-regs-only \
        -Wl,-e,_start "$TD/$src.c" -o "$TD/$src" 2>/dev/null ||
        fail "cannot build $src probe"
done
mkdir -p "$TD/statxroot"
cp "$TD/statx" "$TD/statxroot/statx"

check_statx() { # <label> <output>
    printf '%s\n' "$2" | grep -qx 'f0=0'            || fail "statx $1: $2"
    printf '%s\n' "$2" | grep -qx 'f2000=0'         || fail "statx $1 sync=2000: $2"
    printf '%s\n' "$2" | grep -qx 'f4000=0'         || fail "statx $1 sync=4000: $2"
    printf '%s\n' "$2" | grep -qx 'f6000=-22'       || fail "statx $1 sync=6000 not EINVAL: $2"
    printf '%s\n' "$2" | grep -qx 'ffff=-22'        || fail "statx $1 unknown flags not EINVAL: $2"
    printf '%s\n' "$2" | grep -qx 'maskres=-22'     || fail "statx $1 reserved mask not EINVAL: $2"
}

plain=$("$FP" --clean-env --no-svc-patch -0 -k 6.6.0-fastproot \
        -r "$TD/statxroot" /statx 2>/dev/null) || fail "statx probe (native path) failed"
check_statx "native-path" "$plain"

fallback_err=$TD/statx.err
fallback=$("$TD/no_statx" "$FP" --clean-env --no-svc-patch -v -0 \
           -k 6.6.0-fastproot -r "$TD/statxroot" /statx 2>"$fallback_err") ||
    fail "statx probe (forced fallback) failed"
check_statx "fallback" "$fallback"
grep -q 'features .*statx=0' "$fallback_err" ||
    fail "forced-fallback run did not measure statx=0"

# faccessat2/fchmodat2 fallback conformance: force both syscalls to ENOSYS
# with a tiny seccomp launcher, then verify flag validation, no-follow,
# AT_EMPTY_PATH and the fchmodat fallback actually work.
cat > "$TD/access.c" <<'AEOF'
typedef unsigned long u64;
static inline long sc6(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
static char b[512]; static int n;
static void put(const char *s) { while (*s) b[n++] = *s++; }
static void num(long v) {
    char t[24]; int i = 0, m = v < 0;
    unsigned long u = m ? (unsigned long)-v : (unsigned long)v;
    if (m) b[n++] = '-';
    do { t[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) b[n++] = t[--i];
}
static void one(const char *name, long v) {
    put(name); b[n++] = '='; num(v); b[n++] = '\n';
}
void _start(void) {
    one("access_r", sc6(439, -100, (long)"/target", 4, 0, 0, 0));
    one("access_link", sc6(439, -100, (long)"/link", 0, 0x100, 0, 0));
    one("access_badmode", sc6(439, -100, (long)"/target", 8, 0, 0, 0));
    one("access_badflag", sc6(439, -100, (long)"/target", 4, 0x4000, 0, 0));
    one("access_null", sc6(439, -100, 0, 4, 0, 0, 0));
    one("access_empty", sc6(439, -100, (long)"", 4, 0, 0, 0));
    one("access_badfd", sc6(439, 999, (long)"", 4, 0x1000, 0, 0));
    long fd = sc6(56, -100, (long)"/target", 0, 0, 0, 0);
    one("access_fd", fd < 0 ? fd : sc6(439, fd, (long)"", 4, 0x1000, 0, 0));
    if (fd >= 0) sc6(57, fd, 0, 0, 0, 0, 0);
    long pfd = sc6(56, -100, (long)"/target", 0x200000 | 0x80000, 0, 0, 0);
    one("access_fd_path", pfd < 0 ? pfd : sc6(439, pfd, (long)"", 4, 0x1000, 0, 0));
    one("chmod_nofollow_link", sc6(452, -100, (long)"/link", 0600, 0x100, 0, 0));
    one("chmod_ok", sc6(452, -100, (long)"/target", 0600, 0, 0, 0));
    one("chmod_badflag", sc6(452, -100, (long)"/target", 0644, 0x4000, 0, 0));
    one("chmod_null", sc6(452, -100, 0, 0600, 0, 0, 0));
    one("chmod_empty", sc6(452, -100, (long)"", 0600, 0, 0, 0));
    one("chmod_badfd", sc6(452, 999, (long)"", 0600, 0x1000, 0, 0));
    long wfd = sc6(56, -100, (long)"/target", 2, 0, 0, 0);
    one("chmod_fd", wfd < 0 ? wfd : sc6(452, wfd, (long)"", 0644, 0x1000, 0, 0));
    if (wfd >= 0) sc6(57, wfd, 0, 0, 0, 0, 0);
    one("chmod_fd_path", pfd < 0 ? pfd : sc6(452, pfd, (long)"", 0600, 0x1000, 0, 0));
    if (pfd >= 0) sc6(57, pfd, 0, 0, 0, 0, 0);
    sc6(64, 1, (long)b, n, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
AEOF
cat > "$TD/no_access.c" <<'NEOF'
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned char u8;
struct sf { u16 code; u8 jt, jf; u32 k; };
struct sp { u16 len; void *filter; };
static inline long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
static struct sf filt[] = {
    { 0x20, 0, 0, 0 },             /* A = seccomp_data.nr */
    { 0x15, 0, 1, 439 },            /* faccessat2 -> ERRNO(ENOSYS), else skip */
    { 0x06, 0, 0, 0x00050026 },
    { 0x15, 0, 1, 452 },            /* fchmodat2 -> ERRNO(ENOSYS), else skip */
    { 0x06, 0, 0, 0x00050026 },
    { 0x06, 0, 0, 0x7fff0000 },     /* ALLOW */
};
void _start(void) {
    long *sp; __asm__ volatile("mov %0, sp" : "=r"(sp));
    long argc = sp[0]; char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 2;
    struct sp prog = { 6, filt };
    if (sc(167, 38 /* PR_SET_NO_NEW_PRIVS */, 1, 0, 0, 0, 0) < 0 ||
        sc(167, 22 /* PR_SET_SECCOMP */, 2, (long)&prog, 0, 0, 0) < 0)
        sc(94, 2, 0, 0, 0, 0, 0);
    sc(221, (long)argv[1], (long)(argv + 1), (long)envp, 0, 0, 0);
    sc(94, 2, 0, 0, 0, 0, 0);
    for (;;) {}
}
NEOF
for src in access no_access; do
    "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
        -fno-stack-protector -fno-builtin -mgeneral-regs-only \
        -Wl,-e,_start "$TD/$src.c" -o "$TD/$src" 2>/dev/null ||
        fail "cannot build $src probe"
done
mkdir -p "$TD/accessroot"
cp "$TD/access" "$TD/accessroot/access"
printf 'payload\n' > "$TD/accessroot/target"
chmod 0644 "$TD/accessroot/target"
ln -s target "$TD/accessroot/link"
access_err=$TD/access.err
access_out=$("$TD/no_access" "$FP" --clean-env --no-svc-patch -v -0 \
             -k 6.6.0-fastproot -r "$TD/accessroot" /access 2>"$access_err") ||
    fail "faccessat2/fchmodat2 fallback probe failed"
for want in access_r=0 access_link=0 access_badmode=-22 access_badflag=-22 \
            access_null=-14 access_empty=-2 access_badfd=-9 access_fd=0 access_fd_path=0 \
            chmod_nofollow_link=-95 chmod_ok=0 chmod_badflag=-22 \
            chmod_null=-14 chmod_empty=-2 chmod_badfd=-9 chmod_fd=0 chmod_fd_path=0; do
    printf '%s\n' "$access_out" | grep -qx "$want" ||
        fail "faccessat2/fchmodat2 fallback missing '$want': $access_out"
done
grep -q 'features .*faccessat2=0' "$access_err" ||
    fail "forced-fallback run did not measure faccessat2=0"
grep -q 'features .*fchmodat2=0' "$access_err" ||
    fail "forced-fallback run did not measure fchmodat2=0"

cat > "$TD/ovprobe.c" <<'EOF'
typedef unsigned short u16; typedef unsigned char u8;
static long sc6(long n,long a0,long a1,long a2,long a3,long a4,long a5){
 register long r8 __asm__("x8")=n; register long x0 __asm__("x0")=a0; register long x1 __asm__("x1")=a1;
 register long x2 __asm__("x2")=a2; register long x3 __asm__("x3")=a3; register long x4 __asm__("x4")=a4;
 register long x5 __asm__("x5")=a5; __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory"); return x0; }
struct de { unsigned long ino; long off; u16 reclen; u8 type; char name[]; };
void _start(void){
 long fd=sc6(56,-100,(long)"/etc/ovtest",1|0x40|0x200,0644,0,0); if(fd<0) sc6(94,10,0,0,0,0,0);
 if(sc6(64,fd,(long)"hi",2,0,0,0)!=2) sc6(94,11,0,0,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 char b[4]; fd=sc6(56,-100,(long)"/etc/ovtest",0,0,0,0); if(fd<0 || sc6(63,fd,(long)b,2,0,0,0)!=2 || b[0]!='h' || b[1]!='i') sc6(94,12,0,0,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 fd=sc6(56,-100,(long)"/etc",0x4000,0,0,0); if(fd<0) sc6(94,13,0,0,0,0,0);
 int sawlower=0, sawupper=0; char db[4096]; long n;
 while((n=sc6(61,fd,(long)db,4096,0,0,0))>0){
  long off=0; while(off+20<=n){ struct de *d=(struct de*)(db+off); if(d->reclen<20||off+d->reclen>n) break;
   const char *p=d->name; if(p[0]=='a'&&p[1]=='l'&&p[2]=='p'&&p[3]=='i'&&p[4]=='n'&&p[5]=='e'&&p[6]=='-') sawlower=1;
   if(p[0]=='o'&&p[1]=='v'&&p[2]=='t'&&p[3]=='e'&&p[4]=='s'&&p[5]=='t'&&p[6]==0) sawupper=1;
   off+=d->reclen; } }
 sc6(57,fd,0,0,0,0,0);
 if(!sawlower || !sawupper) sc6(94,14,0,0,0,0,0);
 sc6(35,-100,(long)"/etc/ovtest",0,0,0,0);
 fd=sc6(56,-100,(long)"/etc/ovtest",0,0,0,0); if(fd!=-2) sc6(94,15,0,0,0,0,0);
 /* openat2 write-create under overlay must copy up, not stay read-only. */
 { struct { unsigned long long flags; unsigned long long mode; unsigned resolve; unsigned pad; } how;
   how.flags=1|0x40; how.mode=0644; how.resolve=0; how.pad=0;
   long f2=sc6(437,-100,(long)"/etc/ov2",(long)&how,sizeof(how),0,0);
   if(f2<0) sc6(94,16,0,0,0,0,0);
   if(sc6(64,f2,(long)"ok",2,0,0,0)!=2) sc6(94,17,0,0,0,0,0);
   sc6(57,f2,0,0,0,0,0); }
 /* fchmodat on a whiteouted path stays ENOENT: no resurrection. */
 if(sc6(53,-100,(long)"/etc/ovtest",0644,0,0,0)!=-2) sc6(94,18,0,0,0,0,0);
 fd=sc6(56,-100,(long)"/etc/ovtest",0,0,0,0); if(fd!=-2) sc6(94,19,0,0,0,0,0);
 /* lseek(fd,0,SEEK_CUR) on a dirfd reports the offset, not a rewind. */
 fd=sc6(56,-100,(long)"/etc",0x4000,0,0,0); if(fd<0) sc6(94,20,0,0,0,0,0);
 { char sb[48]; if(sc6(61,fd,(long)sb,sizeof(sb),0,0,0)<=0) sc6(94,21,0,0,0,0,0); }
 if(sc6(62,fd,0,1,0,0,0)<=0) sc6(94,22,0,0,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 /* RESOLVE_BENEATH (0x08) allows sub/../file that stays under the dirfd. */
 { struct { unsigned long long flags; unsigned long long mode; unsigned resolve; unsigned pad; } how;
   long dfd=sc6(56,-100,(long)"/etc",0x4000,0,0,0); if(dfd<0) sc6(94,23,0,0,0,0,0);
   how.flags=0; how.mode=0; how.resolve=8; how.pad=0;
   long f3=sc6(437,dfd,(long)"sub/../alpine-release",(long)&how,sizeof(how),0,0);
   if(f3<0) sc6(94,24,0,0,0,0,0);
   char c1=0; if(sc6(63,f3,(long)&c1,1,0,0,0)!=1 || c1!='b') sc6(94,25,0,0,0,0,0); }
 sc6(94,0,0,0,0,0,0); for(;;){}
}
EOF
if ! "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only -Wl,-e,_start \
    "$TD/ovprobe.c" -o "$TD/ovprobe" 2>/dev/null; then
    fail "cannot build overlay probe"
fi
mkdir -p "$TD/accessroot/etc/sub" "$TD/ovupper" "$TD/accessroot/dev"
printf 'base\n' > "$TD/accessroot/etc/alpine-release"
printf 'lower\n' > "$TD/accessroot/etc/ovtest"
cp "$TD/ovprobe" "$TD/accessroot/ovprobe"
"$FP" --clean-env --overlay="$TD/ovupper" -0 -k 6.6.0-fastproot \
    -r "$TD/accessroot" /ovprobe 2>"$TD/ov.err" ||
    fail "overlay copy-up/read/merge/unlink probe failed: $(cat "$TD/ov.err")"
grep -q '^lower$' "$TD/accessroot/etc/ovtest" ||
    fail "overlay changed the lower file"
grep -q '^base$' "$TD/accessroot/etc/alpine-release" ||
    fail "overlay corrupted lower rootfs content"
[ -f "$TD/ovupper/.fp-wh/etc/ovtest.wh" ] ||
    fail "overlay deletion did not create a whiteout marker"
printf 'guestnull\n' > "$TD/accessroot/dev/null"
cat > "$TD/ovprobe2.c" <<'EOF'
typedef unsigned short u16; typedef unsigned char u8;
static long sc6(long n,long a0,long a1,long a2,long a3,long a4,long a5){
 register long r8 __asm__("x8")=n; register long x0 __asm__("x0")=a0; register long x1 __asm__("x1")=a1;
 register long x2 __asm__("x2")=a2; register long x3 __asm__("x3")=a3; register long x4 __asm__("x4")=a4;
 register long x5 __asm__("x5")=a5; __asm__ volatile("svc #0":"+r"(x0):"r"(r8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory"); return x0; }
struct iov { void *base; unsigned long len; };
struct mh { void *name; int namelen; int pad0; struct iov *iov; unsigned long iovlen;
            void *control; unsigned long controllen; int flags; int pad1; };
struct mm { struct mh h; unsigned int len; unsigned int pad2; };
void _start(void){
 char db[1024];
 long fd=sc6(56,-100,(long)"/etc",0x4000,0,0,0); if(fd<0) sc6(94,31,0,0,0,0,0);
 if(sc6(61,fd,(long)db,sizeof(db),0,0,0)<=0) sc6(94,32,0,0,0,0,0);
 sc6(57,fd,0,0,0,0,0);
 long f2=sc6(56,-100,(long)"/etc/alpine-release",0,0,0,0); if(f2<0) sc6(94,33,0,0,0,0,0);
 if(f2!=fd) { /* lowest-fd reuse did not happen; still must not replay */ }
 if(sc6(61,f2,(long)db,sizeof(db),0,0,0)!=-20) sc6(94,34,0,0,0,0,0);
 sc6(57,f2,0,0,0,0,0);
 long dn=sc6(56,-100,(long)"/dev/null",0,0,0,0); if(dn<0) sc6(94,35,0,0,0,0,0);
 { char c1=0; long rn=sc6(63,dn,(long)&c1,1,0,0,0); if(rn!=0) sc6(94,36,0,0,0,0,0); }
 sc6(57,dn,0,0,0,0,0);
 int sv[2]; sv[0]=sv[1]=-1;
 if(sc6(199,1,2,0,(long)sv,0,0)!=0) sc6(94,37,0,0,0,0,0);
 char b1[2]={'a','b'}, b2[3]={'c','d','e'}, r1[2]={0,0}, r2[3]={0,0,0};
 struct iov i1={b1,2}, i2={b2,3}, j1={r1,2}, j2={r2,3};
 struct mm s1={0}, s2={0}, t1={0}, t2={0};
 s1.h.iov=&i1; s1.h.iovlen=1; s2.h.iov=&i2; s2.h.iovlen=1;
 t1.h.iov=&j1; t1.h.iovlen=1; t2.h.iov=&j2; t2.h.iovlen=1;
 struct mm sms[2]; sms[0]=s1; sms[1]=s2;
 struct mm rms[2]; rms[0]=t1; rms[1]=t2;
 if(sc6(269,sv[0],(long)sms,2,0,0,0)!=2) sc6(94,38,0,0,0,0,0);
 if(sc6(243,sv[1],(long)rms,2,0,0,0)!=2) sc6(94,39,0,0,0,0,0);
 if(r1[0]!='a'||r1[1]!='b'||r2[0]!='c'||r2[2]!='e') sc6(94,40,0,0,0,0,0);
 if(rms[0].len!=2||rms[1].len!=3) sc6(94,41,0,0,0,0,0);
 sc6(94,0,0,0,0,0,0); for(;;){}
}
EOF
if ! "$CC" --target=aarch64-linux-gnu -O1 -static -nostdlib -ffreestanding \
    -fno-stack-protector -fno-builtin -mgeneral-regs-only -Wl,-e,_start \
    "$TD/ovprobe2.c" -o "$TD/ovprobe2" 2>/dev/null; then
    fail "cannot build overlay probe2"
fi
cp "$TD/ovprobe2" "$TD/accessroot/ovprobe2"
"$FP" --clean-env --track-close \
    -r "$TD/accessroot" /ovprobe2 2>"$TD/ov2.err" ||
    fail "track-close/dev-whitelist/mmsg probe failed: $(cat "$TD/ov2.err")"

echo "features_test: PASS (18 features match native probe; 8 policy nrs ENOSYS; statx/access/chmod fallbacks)"
