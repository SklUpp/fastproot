/* W1.6 overlay regression probe (freestanding aarch64, raw svc).
 *
 * Fixtures expected under the overlay lower rootfs:
 *   /work/rofd   mode 0644, content "data\n"
 *   /work/repl   mode 0644, content "old\n"
 *   /work/<60 x 'ж'>  (120 UTF-8 bytes), content "c"
 *   /work/<250 x 'A'> content "L"
 *   /ovdir       lower-only directory (no upper counterpart)
 * Run as: bin/fastproot --clean-env --overlay=UPPER -0 -k 6.6.0-fastproot \
 *            -r LOWER /w1_overlay_probe
 * Exit 0 on success; non-zero identifies the failing scenario.
 */
static long sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(r8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}
static void ex(long c) {
    sc6(94, c, 0, 0, 0, 0, 0);
    for (;;) {}
}
static long slen(const char *s) {
    long n = 0;
    while (s[n]) n++;
    return n;
}
static unsigned char stbuf[256];
static unsigned char stxbuf[256];
static long st_mode(const char *p) {
    long r = sc6(79, -100, (long)p, (long)stbuf, 0, 0, 0); /* newfstatat */
    if (r != 0) return r;
    return (long)(*(unsigned int *)(stbuf + 16) & 07777U);
}
static long rd1(const char *p) {
    long fd = sc6(56, -100, (long)p, 0, 0, 0, 0);
    if (fd < 0) return fd;
    char c = 0;
    long n = sc6(63, fd, (long)&c, 1, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    return n == 1 ? (long)(unsigned char)c : -1000 - n;
}
static long write_file(const char *p, long flags, long mode, const char *data, long n) {
    long fd = sc6(56, -100, (long)p, flags, mode, 0, 0);
    if (fd < 0) return fd;
    if (sc6(52, fd, mode, 0, 0, 0, 0) != 0) { /* beat the guest umask */
        sc6(57, fd, 0, 0, 0, 0, 0);
        return -3000;
    }
    long w = sc6(64, fd, (long)data, n, 0, 0, 0);
    sc6(57, fd, 0, 0, 0, 0, 0);
    return w == n ? 0 : -2000 - w;
}
static int bytes_eq(const char *a, const char *b, long n) {
    for (long i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}
static long rd_all(const char *p, char *out, long cap) {
    long fd = sc6(56, -100, (long)p, 0, 0, 0, 0);
    if (fd < 0) return fd;
    long total = 0;
    while (total < cap) {
        long n = sc6(63, fd, (long)(out + total), cap - total, 0, 0, 0);
        if (n < 0) {
            sc6(57, fd, 0, 0, 0, 0, 0);
            return n;
        }
        if (n == 0) break;
        total += n;
    }
    sc6(57, fd, 0, 0, 0, 0, 0);
    return total;
}
void _start(void) {
    char small[8];
    /* (p2-3) lower-only overlay dir opened by fd BEFORE any getdents64:
     * fstat, newfstatat(AT_EMPTY_PATH) and statx(AT_EMPTY_PATH) must all
     * publish the merged-view st_nlink=1 contract, matching path stat and
     * the post-getdents fd path. */
    long dfd = sc6(56, -100, (long)"/ovdir", 040000 | 02000000, 0, 0, 0);
    if (dfd < 0) ex(40);
    if (sc6(80, dfd, (long)stbuf, 0, 0, 0, 0) != 0) ex(41);
    if (*(unsigned int *)(stbuf + 20) != 1) ex(42);
    if (sc6(79, dfd, (long)"", (long)stbuf, 0x1000, 0, 0) != 0) ex(43);
    if (*(unsigned int *)(stbuf + 20) != 1) ex(44);
    long sxr = sc6(291, dfd, (long)"", 0x1000, 0x7ff, (long)stxbuf, 0);
    if (sxr == 0 && *(unsigned int *)(stxbuf + 16) != 1) ex(45);
    if (sxr != 0 && sxr != -38) ex(46);
    if (sc6(79, -100, (long)"/ovdir", (long)stbuf, 0, 0, 0) != 0) ex(47);
    if (*(unsigned int *)(stbuf + 20) != 1) ex(48);
    if (sc6(57, dfd, 0, 0, 0, 0, 0) != 0) ex(49);
    /* (a1) whiteouted lower fd: fchmod must not resurrect the removed name */
    long fd = sc6(56, -100, (long)"/work/rofd", 0, 0, 0, 0);
    if (fd < 0) ex(1);
    if (sc6(35, -100, (long)"/work/rofd", 0, 0, 0, 0) != 0) ex(2);
    if (st_mode("/work/rofd") != -2) ex(3);
    if (sc6(52, fd, 0600, 0, 0, 0, 0) != 0) ex(4);
    if (st_mode("/work/rofd") != -2) ex(5);
    if (sc6(63, fd, (long)small, 1, 0, 0, 0) != 1 || small[0] != 'd') ex(6);
    sc6(57, fd, 0, 0, 0, 0, 0);

    /* (a2) replaced object: fchmod via the old fd must not touch the new file */
    fd = sc6(56, -100, (long)"/work/repl", 0, 0, 0, 0);
    if (fd < 0) ex(10);
    if (sc6(35, -100, (long)"/work/repl", 0, 0, 0, 0) != 0) ex(11);
    if (write_file("/work/repl", 0x1 | 0x40 | 0x80, 0644, "new", 3) != 0) ex(12);
    if (sc6(52, fd, 0600, 0, 0, 0, 0) != 0) ex(13);
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (st_mode("/work/repl") != 0644) ex(15);
    if (rd1("/work/repl") != 'n') ex(16);

    /* (b1) 60-char Cyrillic lower name: whiteout marker stays NAME_MAX-safe */
    char cyr[192];
    const char *pre = "/work/";
    long n = 0;
    for (long i = 0; pre[i]; i++) cyr[n++] = pre[i];
    for (int i = 0; i < 60; i++) {
        cyr[n++] = (char)0xD0;
        cyr[n++] = (char)0xB6; /* U+0436 CYRILLIC SMALL LETTER ZHE */
    }
    cyr[n] = 0;
    if (st_mode(cyr) != 0644) ex(20);
    if (sc6(35, -100, (long)cyr, 0, 0, 0, 0) != 0) ex(21);
    if (st_mode(cyr) != -2) ex(22);
    if (write_file(cyr, 0x1 | 0x40, 0644, "cyr", 3) != 0) ex(23);
    if (rd1(cyr) != 'c') ex(24);

    /* (b2) 250-byte ASCII lower name: copy-up temp sibling is not name+suffix */
    char longn[300];
    n = 0;
    for (long i = 0; pre[i]; i++) longn[n++] = pre[i];
    for (int i = 0; i < 250; i++) longn[n++] = 'A';
    longn[n] = 0;
    if (st_mode(longn) != 0644) ex(30);
    long lfd = sc6(56, -100, (long)longn, 0x1 | 0x200, 0644, 0, 0);
    if (lfd < 0) ex(31);
    if (sc6(64, lfd, (long)"ok", 2, 0, 0, 0) != 2) ex(32);
    sc6(57, lfd, 0, 0, 0, 0, 0);
    if (rd1(longn) != 'o') ex(33);
    if (sc6(35, -100, (long)longn, 0, 0, 0, 0) != 0) ex(34);
    if (st_mode(longn) != -2) ex(35);

    /* (c1) mode-12 fd mutation after rmdir of the parent (ANC_WHITEOUT):
     * fchmod/utimensat/linkat on the still-open lower fd must succeed via a
     * detached copy-up with the full content, and the removed parent/name
     * must not be resurrected in upper. */
    long ts[4] = {100000000, 0, 100000000, 0};
    char cbuf[16];
    fd = sc6(56, -100, (long)"/work/wdir/f", 0, 0, 0, 0);
    if (fd < 0) ex(40);
    if (sc6(35, -100, (long)"/work/wdir/f", 0, 0, 0, 0) != 0) ex(41);
    if (sc6(35, -100, (long)"/work/wdir", 0x200, 0, 0, 0) != 0) ex(42);
    if (st_mode("/work/wdir/f") != -2) ex(43);
    if (st_mode("/work/wdir") != -2) ex(44);
    if (sc6(52, fd, 0600, 0, 0, 0, 0) != 0) ex(45);              /* fchmod */
    if (sc6(88, fd, 0, (long)ts, 0, 0, 0) != 0) ex(46);          /* futimens */
    {
        long xr = sc6(7, fd, (long)"user.w1ov", (long)"V", 1, 0, 0);
        if (xr == -2) ex(47); /* ENOENT from translation, not fs policy */
    }
    if (sc6(37, fd, (long)"", -100, (long)"/work/wlink", 0x1000, 0) != 0)
        ex(48); /* linkat AT_EMPTY_PATH */
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (rd_all("/work/wlink", cbuf, 16) != 6 ||
        !bytes_eq(cbuf, "wkeep\n", 6)) ex(49);
    if (st_mode("/work/wdir/f") != -2) ex(50);
    if (st_mode("/work/wdir") != -2) ex(51);

    /* (c2) mode-12 fd mutation after rmdir + mkdir of the parent (ANC_OPAQUE):
     * the recreated dir hides lower children, but the open fd still carries
     * the lower content; linkat must materialize that content (not an empty
     * temp) and the lower name must stay hidden. */
    fd = sc6(56, -100, (long)"/work/odir/g", 0, 0, 0, 0);
    if (fd < 0) ex(60);
    if (sc6(35, -100, (long)"/work/odir/g", 0, 0, 0, 0) != 0) ex(61);
    if (sc6(35, -100, (long)"/work/odir", 0x200, 0, 0, 0) != 0) ex(62);
    if (sc6(34, -100, (long)"/work/odir", 0755, 0, 0, 0) != 0) ex(63);
    if (st_mode("/work/odir/g") != -2) ex(64);
    if (sc6(52, fd, 0600, 0, 0, 0, 0) != 0) ex(65);              /* fchmod */
    if (sc6(88, fd, 0, (long)ts, 0, 0, 0) != 0) ex(66);          /* futimens */
    {
        long xr = sc6(7, fd, (long)"user.w1ov", (long)"V", 1, 0, 0);
        if (xr == -2) ex(67);
    }
    if (sc6(37, fd, (long)"", -100, (long)"/work/olink", 0x1000, 0) != 0)
        ex(68); /* linkat AT_EMPTY_PATH */
    sc6(57, fd, 0, 0, 0, 0, 0);
    if (rd_all("/work/olink", cbuf, 16) != 6 ||
        !bytes_eq(cbuf, "okeep\n", 6)) ex(69);
    if (st_mode("/work/odir/g") != -2) ex(70);

    ex(0);
}
