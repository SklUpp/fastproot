# ---------------------------------------------------------------- neg_statx
# P0-3: with statx filtered to ENOSYS by the guest's own seccomp, the
# handler synthesis must publish via copy_to_guest: a bad buffer is
# -EFAULT, never a loader SIGSEGV from a direct fallback memcpy.
cat > "$TD/neg_statx.c" <<EOF
$PRELUDE
struct sfilter { unsigned short code; unsigned char jt, jf; unsigned int k; };
static const struct sfilter g_prog[] = {
 {0x20,0,0,0},            /* ld nr */
 {0x15,0,1,291},          /* jeq statx */
 {0x06,0,0,0x00050026},   /* SECCOMP_RET_ERRNO|ENOSYS */
 {0x06,0,0,0x7fff0000},   /* SECCOMP_RET_ALLOW */
};
struct sprog { unsigned short len; struct sfilter *filter; };
static unsigned char g_sx[256];
void _start(void){
 struct sprog pr; pr.len=4; pr.filter=(struct sfilter*)g_prog;
 if(sc6(167,38,1,0,0,0,0)!=0) ex(10);          /* prctl NO_NEW_PRIVS */
 if(sc6(277,1,0,(long)&pr,0,0,0)!=0) ex(11);   /* seccomp FILTER */
 { long xr=sc6(291,-100,(long)"/target.txt",0,0xfff,(long)g_sx,0);
   if(xr!=0) ex(60+(int)xr); }
 if(sc6(291,-100,(long)"/target.txt",0,0xfff,1,0)!=-14) ex(13);
 ex(0);
}
EOF
build_probe neg_statx "$TD/neg_statx.c"
cp "$TD/neg_statx" "$LOWER/neg_statx"
expect_rc "statx filtered fallback EFAULT" 0 \
    "$FP" --clean-env --overlay="$UPPER" -0 -k 6.6.0-fastproot -r "$LOWER" /neg_statx

# ---------------------------------------------------------------- neg_badptr
# Wave-11: handlers must never dereference guest pointers directly.
# A bad pointer is -EFAULT (kernel and fake-id0 paths alike), a NULL
# getresuid/gid argument is legal, and the process must survive every
# case (a loader SIGSEGV here exits 139 and fails the run).
cat > "$TD/neg_badptr.c" <<EOF
$PRELUDE
static unsigned char g_buf[512];
static unsigned int g_u32;
static unsigned char g_sa[32];
struct bsa { unsigned short fam; char path[108]; };
struct mh { void *name; unsigned int nlen; unsigned int pad0; void *iov;
            unsigned long iovlen; void *ctl; unsigned long clen;
            int flags; int pad1; };
struct iov1 { void *base; unsigned long len; };
static char g_ch = 'x';
static void z(struct bsa *b, const char *p) {
    unsigned long i;
    for(i=0;i<sizeof(*b);i++) ((unsigned char*)b)[i]=0;
    b->fam=1;
    for(i=0;p[i];i++) b->path[i]=p[i];
}
void _start(void){
    ((unsigned long*)g_sa)[0]=1; /* SIG_IGN: harmless install target */
    /* put_user semantics: a NULL argument faults in the kernel, so any
     * NULL is -EFAULT (golden contract); bad non-NULL is -EFAULT too. */
    if(sc6(148,0,0,0,0,0,0)!=-14) ex(10);
    if(sc6(148,(long)&g_u32,0,0,0,0,0)!=-14) ex(10);
    if(sc6(150,0,0,0,0,0,0)!=-14) ex(11);
    if(sc6(150,(long)&g_u32,(long)&g_u32,0,0,0,0)!=-14) ex(11);
    if(sc6(148,(long)&g_u32,(long)&g_u32,(long)&g_u32,0,0,0)!=0) ex(9);
    if(sc6(150,(long)&g_u32,(long)&g_u32,(long)&g_u32,0,0,0)!=0) ex(9);
    if(sc6(148,1,(long)&g_u32,(long)&g_u32,0,0,0)!=-14) ex(12);
    if(sc6(150,(long)&g_u32,1,(long)&g_u32,0,0,0)!=-14) ex(13);
    if(sc6(148,(long)&g_u32,1,(long)&g_u32,0,0,0)!=-14) ex(14);
    { long gc=sc6(158,0,0,0,0,0,0); if(gc<0) ex(15); }
    /* getgroups(1,NULL) is -EFAULT only when the process has at least one
     * supplementary group to put; zero groups returns 0 without writing.
     * Both are safe outcomes; a crash is not. */
    /* Native with >1 supplementary groups answers -EINVAL for a too-small
     * gidsetsize before touching the pointer; fake-id0 has one group and
     * answers -EFAULT.  Either is correct, a crash is not. */
    { long g1=sc6(158,1,0,0,0,0,0); if(g1!=-14 && g1!=-22 && g1!=0) ex(16); }
    { long g2=sc6(158,17,1,0,0,0,0); if(g2!=-14 && g2!=-22 && g2!=0) ex(16); }
    { long r=sc6(158,17,(long)g_buf,0,0,0,0); if(r<0) ex(17); }
    if(sc6(17,1,512,0,0,0,0)!=-14) ex(18);       /* getcwd bad buf */
    if(sc6(17,(long)g_buf,512,0,0,0,0)<=0) ex(19);
    if(sc6(78,-100,(long)"/proc/self/cwd",1,16,0,0)!=-14) ex(20);
    if(sc6(134,31,1,0,8,0,0)!=-14) ex(21);     /* SIGSYS bad act */
    if(sc6(134,31,0,1,8,0,0)!=-14) ex(22);     /* SIGSYS bad oldact */
    if(sc6(134,31,(long)g_sa,0,8,0,0)!=0) ex(23);
    if(sc6(134,10,1,0,8,0,0)!=-14) ex(24);     /* SIGUSR1 bad act */
    if(sc6(134,10,(long)g_sa,0,8,0,0)!=0) ex(25);
    {
        int sv[2]; sv[0]=sv[1]=-1; /* int[2]: kernel writes exactly two ints */
        struct mh m; struct iov1 iov; struct bsa ba, bu;
        unsigned long i;
        for(i=0;i<sizeof(m);i++) ((unsigned char*)&m)[i]=0;
        iov.base=&g_ch; iov.len=1;
        m.iov=&iov; m.iovlen=1;
        if(sc6(199,1,2,0,(long)sv,0,0)!=0) ex(30);   /* socketpair */
        if(sc6(211,sv[0],1,0,0,0,0)!=-14) ex(31);     /* sendmsg bad umsg */
        m.name=(void*)1; m.nlen=110;
        if(sc6(211,sv[0],(long)&m,0,0,0,0)!=-14) ex(32); /* bad msg_name */
        m.name=0; m.nlen=0;
        if(sc6(211,sv[0],(long)&m,0,0,0,0)!=1) ex(33);
        if(sc6(212,sv[1],1,0,0,0,0)!=-14) ex(34);     /* recvmsg bad umsg */
        if(sc6(207,sv[1],(long)g_buf,16,0,(long)g_buf,1)!=-14) ex(35); /* recvfrom: valid addr, bad len ptr */
        {
            long sfd=sc6(198,1,1,0,0,0,0); if(sfd<0) ex(40);
            z(&ba,"/neg.sock");
            sc6(35,-100,(long)"/neg.sock",0,0,0,0);   /* unlink stale bind */
            if(sc6(200,sfd,1,110,0,0,0)!=-14) ex(41); /* bind bad addr */
            { long br=sc6(200,sfd,(long)&ba,110,0,0,0); if(br!=0) ex(42-br); }
            if(sc6(201,sfd,4,0,0,0,0)!=0) ex(43);     /* listen */
            if(sc6(204,sfd,(long)g_buf,1,0,0,0)!=-14) ex(44);
            g_u32=512;
            if(sc6(204,sfd,1,(long)&g_u32,0,0,0)!=-14) ex(46);
            g_u32=512;
            if(sc6(204,sfd,(long)&bu,(long)&g_u32,0,0,0)!=0) ex(45);
            {
                long c1=sc6(198,1,1,0,0,0,0); if(c1<0) ex(47);
                if(sc6(203,c1,(long)&ba,110,0,0,0)!=0) ex(48);
                /* bad uaddrlen: EFAULT, connection consumed either way */
                /* accept4(242): Termux's app seccomp returns ENOSYS for
                 * raw accept(202), and libc always uses accept4. */
                if(sc6(242,sfd,(long)g_buf,1,0,0,0)!=-14) ex(49);
                {
                    long c2=sc6(198,1,1,0,0,0,0); if(c2<0) ex(51);
                    if(sc6(203,c2,(long)&ba,110,0,0,0)!=0) ex(52);
                    g_u32=512;
                    { long ar=sc6(242,sfd,(long)g_buf,(long)&g_u32,0,0,0);
                      if(ar<0) ex(50-ar); if(ar<0) ex(50); }
                }
            }
        }
    }
    ex(0);
}
EOF
build_probe neg_badptr "$TD/neg_badptr.c"
cp "$TD/neg_badptr" "$LOWER/neg_badptr"
expect_rc "badptr native kernel" 0 \
    "$FP" --clean-env -r "$LOWER" /neg_badptr
expect_rc "badptr fake-id0 handlers" 0 \
    "$FP" --clean-env -0 -r "$LOWER" /neg_badptr

