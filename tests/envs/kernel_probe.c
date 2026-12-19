/* Freestanding aarch64 Linux syscall/page-size probe.
 * Runs on any Linux arm64 kernel (Android/bionic included) without libc:
 *   clang --target=aarch64-linux-gnu -O2 -static -nostdlib -ffreestanding \
 *         -fno-stack-protector -fno-builtin -mgeneral-regs-only \
 *         -Wl,-e,_start tests/envs/kernel_probe.c -o kernel_probe
 * Output: "key value" lines, one probe per line; errno printed as number.
 * Usage: kernel_probe [writable-dir]   (default /tmp)
 */
typedef unsigned long u64;
typedef long i64;
typedef unsigned short u16;
typedef unsigned int u32;

#define SYS_fcntl         25
#define SYS_openat        56
#define SYS_close         57
#define SYS_read          63
#define SYS_write         64
#define SYS_uname         160
#define SYS_getpid        172
#define SYS_linkat        37
#define SYS_unlinkat      35
#define SYS_mkdirat       34
#define SYS_clone         220
#define SYS_wait4         260
#define SYS_execveat      281
#define SYS_memfd_create  279
#define SYS_statx         291
#define SYS_rseq          293
#define SYS_pidfd_open    434
#define SYS_clone3        435
#define SYS_openat2       437
#define SYS_faccessat2    439
#define SYS_landlock_create_ruleset 444
#define SYS_futex_waitv   449
#define SYS_fchmodat2     452
#define SYS_map_shadow_stack 453
#define SYS_io_uring_setup 425
#define SYS_socket        198

#define AT_FDCWD          (-100)
#define AT_EMPTY_PATH     0x1000
#define AT_REMOVEDIR      0x200
#define O_RDONLY          0
#define O_WRONLY          1
#define O_RDWR            2
#define O_CREAT           0100
#define O_TRUNC           01000
#define O_DIRECTORY       040000
#define O_CLOEXEC         02000000
#define O_TMPFILE         020040000
#define O_DIRECT          0200000
#define AF_NETLINK        16
#define NETLINK_AUDIT     9
#define SOCK_RAW          3

static char out[4096];
static int outn;

static void flush(void) {
    {
        register long x8 __asm__("x8") = SYS_write;
        register long x0 __asm__("x0") = 1;
        register long x1 __asm__("x1") = (long)out;
        register long x2 __asm__("x2") = outn;
        __asm__ volatile("svc #0" : "+r"(x0)
                         : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    }
    outn = 0;
}
static void pc(char c) { if (outn >= (int)sizeof(out) - 2) flush(); out[outn++] = c; }
static void ps(const char *s) { while (*s) pc(*s++); }
static void pn(u64 v) {
    char b[24]; int n = 0;
    if (!v) { pc('0'); return; }
    while (v) { b[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n) pc(b[--n]);
}
static void pnl(void) { pc('\n'); flush(); }

static long sc6(long nr, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}
static long sc1(long nr, long a) { return sc6(nr, a, 0, 0, 0, 0, 0); }
static long sc2(long nr, long a, long b) { return sc6(nr, a, b, 0, 0, 0, 0); }
static long sc3(long nr, long a, long b, long c) { return sc6(nr, a, b, c, 0, 0, 0); }
static long sc4(long nr, long a, long b, long c, long d) { return sc6(nr, a, b, c, d, 0, 0); }
static long sc5(long nr, long a, long b, long c, long d, long e) { return sc6(nr, a, b, c, d, e, 0); }

static void report(const char *name, long r) {
    ps(name);
    if (r < 0) { ps(" errno="); pn((u64)(-r)); }
    else { ps(" ok"); }
    pnl();
}
static void report_val(const char *name, long r) {
    ps(name);
    if (r < 0) { ps(" errno="); pn((u64)(-r)); }
    else { ps(" ok val="); pn((u64)r); }
    pnl();
}

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void cat(char *d, const char *s, int cap) {
    int i = 0, j = 0;
    while (d[i]) i++;
    while (s[j] && i < cap - 1) d[i++] = s[j++];
    d[i] = 0;
}

static char tmpdir[512] = "/tmp";

/* Private per-run directory. Every file the probe creates lives here; nothing
 * fixed-name is ever opened or truncated in the caller's tmpdir/cwd. */
static char workdir[512];
static int workdir_state; /* 0 = not tried, 1 = ready, <0 = -errno */

static void make_name(const char *base, char *dst, const char *suffix) {
    int cap = 512, i = 0, j = 0;
    while (base[i] && i < cap - 1) { dst[i] = base[i]; i++; }
    if (i && dst[i - 1] == '/') i--;
    while (suffix[j] && i < cap - 1) dst[i++] = suffix[j++];
    dst[i] = 0;
}

static void build_unique(char *dst, int cap, const char *base,
                         const char *prefix, int attempt) {
    int i = 0;
    while (base[i] && i < cap - 1) { dst[i] = base[i]; i++; }
    if (i && dst[i - 1] == '/') i--;
    while (*prefix && i < cap - 1) dst[i++] = *prefix++;
    u64 v = (u64)sc1(SYS_getpid, 0);
    char b[24]; int n = 0;
    if (!v) b[n++] = '0';
    while (v) { b[n++] = (char)('0' + (v % 10)); v /= 10; }
    while (n && i < cap - 1) dst[i++] = b[--n];
    if (i < cap - 1) dst[i++] = '-';
    if (i < cap - 1) dst[i++] = (char)('0' + attempt);
    dst[i] = 0;
}

static long ensure_workdir(void) {
    if (workdir_state == 1) return 0;
    if (workdir_state < 0) return workdir_state;
    for (int attempt = 0; attempt < 10; attempt++) {
        build_unique(workdir, 512, tmpdir, "/.fp-probe-", attempt);
        long r = sc3(SYS_mkdirat, AT_FDCWD, (long)workdir, 0700);
        if (r == 0) { workdir_state = 1; return 0; }
        if (r != -17 /* EEXIST */) { workdir_state = (int)r; return r; }
    }
    workdir_state = -17;
    return -17;
}

static void cleanup_workdir(void) {
    if (workdir_state != 1) return;
    char p[512];
    static const char *names[] = { "/a", "/b", "/tmpfile", "/d", 0 };
    for (int i = 0; names[i]; i++) {
        make_name(workdir, p, names[i]);
        sc3(SYS_unlinkat, AT_FDCWD, (long)p, 0);
    }
    sc3(SYS_unlinkat, AT_FDCWD, (long)workdir, AT_REMOVEDIR);
}

static void probe_uname(void) {
    char u[390];
    long r = sc2(SYS_uname, (long)u, 0);
    ps("uname");
    if (r < 0) { ps(" errno="); pn((u64)(-r)); pnl(); return; }
    ps(" sysname="); ps(u);            /* 6 x 65-byte fields */
    ps(" release=");  ps(u + 130);
    ps(" machine=");  ps(u + 260);
    pnl();
}

static void probe_auxv(u64 *auxv) {
    ps("auxv_pagesz");
    for (u64 *a = auxv; a[0] != 0; a += 2) {
        if (a[0] == 6) { ps(" "); pn(a[1]); pnl(); return; }
    }
    ps(" absent"); pnl();
}

static void probe_openat2(void) {
    /* struct open_how {u64 flags, mode, resolve}; resolve=0 keeps it 5.4-safe. */
    u64 how[3] = {0, 0, 0};
    long r = sc4(SYS_openat2, AT_FDCWD, (long)"/", (long)how, sizeof(how));
    if (r >= 0) { report("openat2", 0); sc1(SYS_close, r); }
    else report("openat2", r);
}

static void probe_statx(void) {
    char st[256];
    long r = sc5(SYS_statx, AT_FDCWD, (long)"/", 0, 0x7ff, (long)st);
    report("statx", r);
}
static void probe_faccessat2(void) {
    report("faccessat2", sc4(SYS_faccessat2, AT_FDCWD, (long)"/", 4 /*R_OK*/, 0));
}
static void probe_fchmodat2(void) {
    /* Path under a per-run parent that is deliberately never created: wired ->
     * ENOENT, unwired -> ENOSYS. Creates nothing, so a seccomp SIGSYS here
     * leaves no directory behind, and no pre-existing path is chmodded. */
    char p[512];
    build_unique(p, 512, tmpdir, "/.fp-probe-missing-", 0);
    cat(p, "/x", 512);
    report("fchmodat2", sc4(SYS_fchmodat2, AT_FDCWD, (long)p, 0755, 0));
}
static void probe_clone3(void) {
    report("clone3", sc2(SYS_clone3, 0, 0)); /* NULL+size0 -> EINVAL if wired */
}
static void probe_futex_waitv(void) {
    report("futex_waitv", sc5(SYS_futex_waitv, 0, 0, 0, 0, 0));
}
static void probe_rseq(void) {
    report("rseq", sc4(SYS_rseq, 0, 0, 0, 0));
}
static void probe_memfd(void) {
    long r = sc2(SYS_memfd_create, (long)"fp_probe", 0);
    if (r >= 0) { report("memfd_create", 0); sc1(SYS_close, r); }
    else report("memfd_create", r);
}
static void put16(unsigned char *p, u16 v) {
    p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
}
static void put32(unsigned char *p, u32 v) {
    for (int i = 0; i < 4; i++) p[i] = (unsigned char)(v >> (8 * i));
}
static void put64(unsigned char *p, u64 v) {
    for (int i = 0; i < 8; i++) p[i] = (unsigned char)(v >> (8 * i));
}
static void probe_memfd_exec(void) {
    /* A minimal static AArch64 ELF: _start runs exit_group(0).  It lives in a
     * sealed memfd and is executed via execveat(fd, "", ..., AT_EMPTY_PATH), so
     * this measures the real fexecve()/memfd path rather than just memfd_create.
     * errno is carried out through the child's exit code (100 + errno). */
    unsigned char elf[0x140];
    for (int i = 0; i < (int)sizeof(elf); i++) elf[i] = 0;
    elf[0] = 0x7f; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2; /* ELFCLASS64 */ elf[5] = 1; /* LSB */ elf[6] = 1;
    put16(elf + 16, 2);       /* ET_EXEC */
    put16(elf + 18, 183);     /* EM_AARCH64 */
    put32(elf + 20, 1);
    put64(elf + 24, 0x400100); /* e_entry */
    put64(elf + 32, 64);       /* e_phoff */
    put16(elf + 52, 64);       /* e_ehsize */
    put16(elf + 54, 56);       /* e_phentsize */
    put16(elf + 56, 1);        /* e_phnum */
    put32(elf + 64, 1);        /* PT_LOAD */
    put32(elf + 68, 5);        /* PF_R | PF_X */
    put64(elf + 72, 0);        /* p_offset */
    put64(elf + 80, 0x400000); /* p_vaddr */
    put64(elf + 88, 0x400000); /* p_paddr */
    put64(elf + 96, 0x110);    /* p_filesz */
    put64(elf + 104, 0x110);   /* p_memsz */
    put64(elf + 112, 0x1000);  /* p_align */
    /* movz x8,#94; movz x0,#0; svc #0; b . */
    put32(elf + 0x100, 0xD2800BC8U);
    put32(elf + 0x104, 0xD2800000U);
    put32(elf + 0x108, 0xD4000001U);
    put32(elf + 0x10c, 0x14000000U);

    long mfd = sc2(SYS_memfd_create, (long)"fp_exec", 0x0003 /* CLOEXEC|ALLOW_SEALING */);
    if (mfd < 0) { report("memfd_exec", mfd); return; }
    long wrote = sc3(SYS_write, mfd, (long)elf, (long)sizeof(elf));
    if (wrote != (long)sizeof(elf)) {
        report("memfd_exec", wrote < 0 ? wrote : -5);
        sc1(SYS_close, mfd);
        return;
    }
    (void)sc3(SYS_fcntl, mfd, 1033 /* F_ADD_SEALS */, 0x000f /* SEAL */);
    long pid = sc2(SYS_clone, 17 /* SIGCHLD */, 0);
    if (pid == 0) {
        static char *av[2] = { (char *)"fp_exec", 0 };
        static char *ev[1] = { 0 };
        long r = sc5(SYS_execveat, mfd, (long)"", (long)av, (long)ev, AT_EMPTY_PATH);
        long code = (r < 0 && -r < 100) ? 100 - r : 199;
        sc1(94 /* exit_group */, code);
        for (;;) {}
    }
    if (pid < 0) {
        report("memfd_exec", pid);
        sc1(SYS_close, mfd);
        return;
    }
    int status = 0;
    long wr = sc4(SYS_wait4, pid, (long)&status, 0, 0);
    sc1(SYS_close, mfd);
    if (wr < 0) { report("memfd_exec", wr); return; }
    if ((status & 0x7f) == 0) {
        int code = (status >> 8) & 0xff;
        if (code == 0) report("memfd_exec", 0);
        else if (code >= 100 && code < 200) {
            ps("memfd_exec errno="); pn((u64)(code - 100)); pnl();
        } else {
            ps("memfd_exec status="); pn((u64)code); pnl();
        }
    } else {
        ps("memfd_exec signal="); pn((u64)(status & 0x7f)); pnl();
    }
}

static void probe_pidfd(void) {
    long r = sc2(SYS_pidfd_open, sc1(SYS_getpid, 0), 0);
    if (r >= 0) { report("pidfd_open", 0); sc1(SYS_close, r); }
    else report("pidfd_open", r);
}
static void probe_io_uring(void) {
    report("io_uring_setup", sc2(SYS_io_uring_setup, 1, 0));
}
static void probe_landlock(void) {
    report_val("landlock_create_ruleset", sc3(SYS_landlock_create_ruleset, 0, 0, 1));
}
static void probe_shadow_stack(void) {
    report("map_shadow_stack", sc3(SYS_map_shadow_stack, 0, 4096, 0));
}
static void probe_netlink(void) {
    report("netlink_audit_socket", sc3(SYS_socket, AF_NETLINK, SOCK_RAW | O_CLOEXEC, NETLINK_AUDIT));
}
static void probe_uptime(void) {
    long fd = sc4(SYS_openat, AT_FDCWD, (long)"/proc/uptime", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) { report("proc_uptime", fd); return; }
    char b[64];
    long r = sc3(SYS_read, fd, (long)b, sizeof(b));
    sc1(SYS_close, fd);
    report("proc_uptime", r > 0 ? 0 : r);
}
static void probe_devshm(void) {
    long fd = sc4(SYS_openat, AT_FDCWD, (long)"/dev/shm", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd >= 0) { report("dev_shm", 0); sc1(SYS_close, fd); }
    else report("dev_shm", fd);
}

static void probe_hardlink(void) {
    char a[512], b[512];
    long de = ensure_workdir();
    if (de < 0) { report("hardlink", de); return; }
    make_name(workdir, a, "/a");
    make_name(workdir, b, "/b");
    long fd = sc4(SYS_openat, AT_FDCWD, (long)a,
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) { report("hardlink", fd); return; }
    sc1(SYS_close, fd);
    long r = sc5(SYS_linkat, AT_FDCWD, (long)a, AT_FDCWD, (long)b, 0);
    report("hardlink", r);
    sc3(SYS_unlinkat, AT_FDCWD, (long)a, 0);
    sc3(SYS_unlinkat, AT_FDCWD, (long)b, 0);
}

static void probe_otmpfile(void) {
    char dst[512];
    long de = ensure_workdir();
    if (de < 0) { report("otmpfile_open", de); return; }
    make_name(workdir, dst, "/tmpfile");
    long fd = sc4(SYS_openat, AT_FDCWD, (long)workdir,
                  O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) { report("otmpfile_open", fd); ps("otmpfile_linkat skipped\n"); return; }
    report("otmpfile_open", 0);
    long r = sc5(SYS_linkat, fd, (long)"", AT_FDCWD, (long)dst, AT_EMPTY_PATH);
    report("otmpfile_linkat", r);
    sc1(SYS_close, fd);
    sc3(SYS_unlinkat, AT_FDCWD, (long)dst, 0);
}

static void probe_odirect(void) {
    char a[512];
    long de = ensure_workdir();
    if (de < 0) { report("odirect_open", de); return; }
    make_name(workdir, a, "/d");
    long fd = sc4(SYS_openat, AT_FDCWD, (long)a,
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) { report("odirect_open", fd); return; }
    sc1(SYS_close, fd);
    long d = sc4(SYS_openat, AT_FDCWD, (long)a, O_RDONLY | O_DIRECT | O_CLOEXEC, 0);
    if (d >= 0) { report("odirect", 0); sc1(SYS_close, d); }
    else report("odirect", d);
    sc3(SYS_unlinkat, AT_FDCWD, (long)a, 0);
}

static int cmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

__attribute__((noreturn)) void probe_start(u64 *sp) {
    u64 argc = sp[0];
    char **argv = (char **)&sp[1];
    char **envp = argv + argc + 1;
    while (*envp) envp++;
    u64 *auxv = (u64 *)(envp + 1);

    if (argc > 1 && argv[1] && argv[1][0]) {
        int i = 0;
        while (argv[1][i] && i < (int)sizeof(tmpdir) - 1) { tmpdir[i] = argv[1][i]; i++; }
        tmpdir[i] = 0;
    }
    (void)slen;

    const char *which = (argc > 2 && argv[2]) ? argv[2] : "all";
    int all = (which[0] == 'a' && which[1] == 'l' && which[2] == 'l');
    if (all || !cmp(which, "uname")) probe_uname();
    if (all || !cmp(which, "auxv")) probe_auxv(auxv);
    if (all || !cmp(which, "openat2")) probe_openat2();
    if (all || !cmp(which, "statx")) probe_statx();
    if (all || !cmp(which, "faccessat2")) probe_faccessat2();
    if (all || !cmp(which, "fchmodat2")) probe_fchmodat2();
    if (all || !cmp(which, "clone3")) probe_clone3();
    if (all || !cmp(which, "futex_waitv")) probe_futex_waitv();
    if (all || !cmp(which, "rseq")) probe_rseq();
    if (all || !cmp(which, "memfd_create")) probe_memfd();
    if (all || !cmp(which, "memfd_exec")) probe_memfd_exec();
    if (all || !cmp(which, "pidfd_open")) probe_pidfd();
    if (all || !cmp(which, "io_uring_setup")) probe_io_uring();
    if (all || !cmp(which, "landlock")) probe_landlock();
    if (all || !cmp(which, "map_shadow_stack")) probe_shadow_stack();
    if (all || !cmp(which, "netlink_audit_socket")) probe_netlink();
    if (all || !cmp(which, "proc_uptime")) probe_uptime();
    if (all || !cmp(which, "dev_shm")) probe_devshm();
    if (all || !cmp(which, "hardlink")) probe_hardlink();
    if (all || !cmp(which, "otmpfile")) probe_otmpfile();
    if (all || !cmp(which, "odirect")) probe_odirect();
    cleanup_workdir();
    flush();
    sc1(94 /* exit_group */, 0);
    for (;;) {}
}

__asm__(
".global _start\n"
"_start:\n"
"  mov x0, sp\n"
"  bl probe_start\n"
"1: b 1b\n");
