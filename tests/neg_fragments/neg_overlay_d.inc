# --------------------------------------------------------------- B2 nlink
# Overlay directories must report st_nlink=1 (OverlayFS contract): an
# upper dir without subdirs carries nlink=2, and GNU find's leaf
# optimization would then skip lower subdirectories entirely.
mkdir -p "$LOWER/finddir/sub" "$UPPER/finddir"
printf 'leaf\n' > "$LOWER/finddir/sub/leaf"
printf 'up\n' > "$UPPER/finddir/upfile"
cat > "$TD/neg_nlink.c" <<EOF
$PRELUDE
static unsigned int mode_at(char *b){ return *(unsigned int*)(b+16); }
static unsigned int nlink_at(char *b){ return *(unsigned int*)(b+20); }
static void check_path(const char *p, long badmode){
 char buf[144];
 if(sc6(79,-100,(long)p,(long)buf,0,0,0)!=0) ex(80);
 if((mode_at(buf)&0170000U)!=0040000U) ex(badmode);
 if(nlink_at(buf)!=1) ex(badmode+1);
 char xbuf[256];
 long i; for(i=0;i<256;i++) xbuf[i]=0;
 long sxr=sc6(332,-100,(long)p,0,0x7ff,(long)xbuf,0);
 if(sxr==-38) return; /* host without statx: newfstatat check above stands */
 if(sxr!=0) ex(badmode+2);
 if((*(unsigned short*)(xbuf+28)&0170000U)!=0040000U) ex(badmode+3);
 if(*(unsigned int*)(xbuf+16)!=1) ex(badmode+4);
}
void _start(void){
 check_path("/finddir",86);
 check_path("/finddir/sub",96);
 ex(0);
}
EOF
build_probe neg_nlink "$TD/neg_nlink.c"
cp "$TD/neg_nlink" "$LOWER/neg_nlink"
expect_rc "B2 overlay dir nlink=1 (fstatat/statx)" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_nlink
cat > "$TD/neg_nlinkfd.c" <<EOF
$PRELUDE
void _start(void){
 /* arm64 asm/fcntl.h: O_DIRECTORY=040000 (16384), O_NONBLOCK=04000 (2048);
  * 65536 would be O_DIRECT, which modern kernels reject with EINVAL on
  * directories (the original probe bug behind the Ubuntu CI failure). */
 long fd=sc6(56,-100,(long)"/finddir",16384|2048,0,0,0);
 if(fd<0) ex(100+(-fd<99?-fd:99)); /* encodes errno for CI diagnosis */
 char buf[144];
 if(sc6(80,fd,(long)buf,0,0,0,0)!=0) ex(91);
 if(*(unsigned int*)(buf+20)!=1) ex(92);
 ex(0);
}
EOF
build_probe neg_nlinkfd "$TD/neg_nlinkfd.c"
cp "$TD/neg_nlinkfd" "$LOWER/neg_nlinkfd"
expect_rc "B2 overlay dir fstat nlink=1 (-L)" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -L -k 6.6.0-fastproot -r "$LOWER" /neg_nlinkfd

# --------------------------------------------------------------- B3 O_TRUNC
# Metadata-only copy-up for O_TRUNC write-opens (0644 positive), with the
# can_trunc data-safety gate: a 0444 lower file without -0 must fail
# EACCES and keep its contents (never truncated by a doomed copy-up).
python3 -c "
import os
p='$LOWER/etc/truncok'
with open(p,'wb') as f: f.write(b'D'*4096)
os.truncate(p, 4*1024*1024)
os.chmod(p, 0o644)"
printf 'KEEP' > "$LOWER/etc/trunckeep"; chmod 0444 "$LOWER/etc/trunckeep"
cat > "$TD/neg_ovtrunc.c" <<EOF
$PRELUDE
void _start(void){
 long fd=sc6(56,-100,(long)"/etc/truncok",512|1|2048,0,0,0);
 if(fd<0) ex(61);
 if(sc6(64,fd,(long)"ok",2,0,0,0)!=2) ex(62);
 sc6(57,fd,0,0,0,0,0);
 if(rd1("/etc/truncok")!='o') ex(63);
 char buf[144];
 if(sc6(79,-100,(long)"/etc/truncok",(long)buf,0,0,0)!=0) ex(64);
 if(*(unsigned int*)(buf+16)!=0100644U) ex(65);
 if(*(long*)(buf+48)!=2) ex(66);
 ex(0);
}
EOF
build_probe neg_ovtrunc "$TD/neg_ovtrunc.c"
cp "$TD/neg_ovtrunc" "$LOWER/neg_ovtrunc"
LOWER_TRUNC_HASH_BEFORE=$(hash_of "$LOWER/etc/truncok")
expect_rc "B3 O_TRUNC metadata copy-up (0644)" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_ovtrunc
[ "$(hash_of "$LOWER/etc/truncok")" = "$LOWER_TRUNC_HASH_BEFORE" ] ||
    fail "B3 mutated the lower truncok file"
ok "B3 lower file untouched"
cat > "$TD/neg_ovkeep.c" <<EOF
$PRELUDE
void _start(void){
 long fd=sc6(56,-100,(long)"/etc/trunckeep",512|1|2048,0,0,0);
 if(fd!=-13) ex(66); /* EACCES without -0: no truncation may happen */
 char kb[8];
 long kfd=sc6(56,-100,(long)"/etc/trunckeep",0,0,0,0);
 if(kfd<0) ex(67);
 long n=sc6(63,kfd,(long)kb,4,0,0,0);
 if(n!=4 || kb[0]!='K' || kb[3]!='P') ex(68);
 ex(0);
}
EOF
build_probe neg_ovkeep "$TD/neg_ovkeep.c"
cp "$TD/neg_ovkeep" "$LOWER/neg_ovkeep"
expect_rc "B3 O_TRUNC 0444 without -0 keeps data" 0 \
    "$FP" --clean-env --overlay="$UPPER" -k 6.6.0-fastproot -r "$LOWER" /neg_ovkeep

# Tight stack rlimit: launcher and loader must either run the guest or
# exit cleanly (126) through their stack-floor guards -- never segfault
# or misplace the guest stack.  96 KiB sits below both 128 KiB floors
# but above the launcher main frame itself (64 KiB faults in libc-era
# launcher setup before main can guard).
trc=0
( ulimit -s 96; exec "$FP" --clean-env -0 -k 6.6.0-fastproot -r "$ROOT" /neg_w3_clone3 ) >/dev/null 2>&1 || trc=$?
if [ "$trc" -ne 0 ] && [ "$trc" -ne 126 ]; then
    echo "neg: waveA tight-stack rc=$trc (want 0 or 126)" >&2
    exit 1
fi
echo "neg: ok waveA tight-stack loader exit rc=$trc"

# P4d review: a guest open(O_CREAT) that forges a regular .wh marker under
# /.fp-wh/ must publish a new dir_epoch so sibling processes drop stale
# ANC_NONE ancestor-cache entries.  Parent warms the cache for a lower path,
# forked child creates /.fp-wh/p4d-anc/target.wh (marker for /p4d-anc/target),
# then parent must immediately see the lower subtree shadowed (-ENOENT).
mkdir -p "$LOWER/p4d-anc/target/sub"
printf 'lower\n' > "$LOWER/p4d-anc/target/sub/file"
printf 'del\n' > "$LOWER/p4d-anc/delete"
cat > "$TD/neg_p4d_anc.c" <<EOF
$PRELUDE
static unsigned char g_st[144];
static char g_dbuf[512];
static long st1(const char *p) {
    return sc6(79, -100, (long)p, (long)g_st, 0, 0, 0);
}
static int dbuf_has(const char *want, long n) {
    long off = 0;
    while (off + 20 <= n) {
        unsigned short rl = *(unsigned short *)(g_dbuf + off + 16);
        if (rl < 20 || off + rl > n) break;
        const char *nm = g_dbuf + off + 19;
        long i = 0;
        while (want[i] && nm[i] == want[i]) i++;
        if (want[i] == 0 && nm[i] == 0) return 1;
        off += rl;
    }
    return 0;
}
void _start(void) {
    /* Seed upper/.fp-wh/ (and its p4d-anc parent) with a real deletion. */
    if (sc6(35, -100, (long)"/p4d-anc/delete", 0, 0, 0, 0) != 0) ex(10);
    /* Hold a directory fd to the subtree before its ancestor is hidden;
       relative lookups from this fd do not re-walk the ancestor prefix. */
    long dfd = sc6(56, -100, (long)"/p4d-anc/target/sub",
                   040000 | 02000000, 0, 0, 0);
    if (dfd < 0) ex(11);
    /* Warm ancestor cache for /p4d-anc/target/sub twice (absolute walk and
       the dirfd-relative form share key /p4d-anc/target/sub). */
    if (st1("/p4d-anc/target/sub/file") != 0) ex(12);
    if (sc6(79, dfd, (long)"file", (long)g_st, 0, 0, 0) != 0) ex(13);
    long pid = sc6(220, 17, 0, 0, 0, 0, 0); /* clone(SIGCHLD) */
    if (pid < 0) ex(14);
    if (pid == 0) {
        long fd = sc6(56, -100, (long)"/.fp-wh/p4d-anc/target.wh",
                      1 | 0x40 | 0x80, 0644, 0, 0);
        if (fd < 0) ex(21);
        if (sc6(57, fd, 0, 0, 0, 0, 0) != 0) ex(22);
        sc6(94, 0, 0, 0, 0, 0, 0);
    }
    long status = 0;
    if (sc6(260, pid, (long)&status, 0, 0, 0, 0) != pid) ex(15);
    if ((status & 0x7f) != 0 || ((status >> 8) & 0xff) != 0) ex(16);
    /* The forged marker hides /p4d-anc/target and its lower children even
       through the pre-opened dirfd: stat, open and getdents all agree. */
    if (sc6(79, dfd, (long)"file", (long)g_st, 0, 0, 0) != -2) ex(17);
    if (sc6(56, dfd, (long)"file", 0, 0, 0, 0) != -2) ex(18);
    long gn = sc6(61, dfd, (long)g_dbuf, 512, 0, 0, 0);
    if (gn < 0) ex(19);
    if (dbuf_has("file", gn)) ex(20);
    /* Absolute lookup also sees the marker; positive control stays visible. */
    if (st1("/p4d-anc/target/sub/file") != -2) ex(23);
    if (rd1("/etc/alpine-release") != 'b') ex(24);
    ex(0);
}
EOF
build_probe neg_p4d_anc "$TD/neg_p4d_anc.c"
cp "$TD/neg_p4d_anc" "$LOWER/neg_p4d_anc"
expect_rc "P4d forged .wh marker invalidates sibling ancestor cache" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot \
    -r "$LOWER" /neg_p4d_anc
[ -f "$UPPER/.fp-wh/p4d-anc/target.wh" ] ||
    fail "P4d forged .wh marker was not created in upper/.fp-wh"
[ "$(cat "$LOWER/p4d-anc/target/sub/file")" = "lower" ] ||
    fail "P4d forged .wh marker test mutated lower fixture"

