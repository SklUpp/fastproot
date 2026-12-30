/* Logic-level tests for src/fake_proc.c (#included for statics; small gate
 * implementing only the syscalls the synthesis path uses). */
#include "unit.h"
#include "stubs.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../src/fake_proc.c"

/* ---- trap.c globals referenced by fake_proc.c ---- */
uintptr_t fp_guest_argv_addr;
uintptr_t fp_guest_envp_addr;
uintptr_t fp_guest_auxv_addr;
uint32_t fp_guest_argc, fp_guest_envc, fp_guest_auxv_words;
int g_proc_pid;

long fp_copy_guest_safe(void *dst, const void *src, size_t len, int to_guest)
{
    (void)to_guest;
    /* Pointer-word copies (argv slots) are binary (NUL bytes must not truncate);
     * string chunks keep NUL-stop, avoiding ASan redzones past globals. */
    if (len == sizeof(uintptr_t)) {
        memcpy(dst, src, len);
        return 0;
    }
    unsigned char *d = dst;
    const unsigned char *p = src;
    size_t i = 0;
    while (i < len) {
        d[i] = p[i];
        if (p[i] == '\0') {
            i++;
            break;
        }
        i++;
    }
    for (; i < len; i++)
        d[i] = 0;
    return 0;
}

int fp_detranslate_path(const char *host_path, char *guest_out)
{
    (void)host_path;
    (void)guest_out;
    return -FP_ENOENT;
}

FpScratch *trap_scratch_get(FpScratch **prev_out, int *owned_out)
{
    if (prev_out)
        *prev_out = NULL;
    if (owned_out)
        *owned_out = 0;
    return NULL;
}

void trap_scratch_put(FpScratch *s, FpScratch *prev, int owned)
{
    (void)s;
    (void)prev;
    (void)owned;
}

/* ---- in-memory syscall gate ---- */
#define PF_MAX_FILES 8
#define PF_MAX_FDS 32
struct PfFile {
    int used;
    char path[256];
    char buf[8192];
    size_t len;
};
struct PfFd {
    int used;
    int fd;
    int slot;
    size_t off;
};
static struct PfFile pf_files[PF_MAX_FILES];
static struct PfFd pf_fds[PF_MAX_FDS];
static int pf_next_fd = 500;

static void pf_reset(void)
{
    memset(pf_files, 0, sizeof(pf_files));
    memset(pf_fds, 0, sizeof(pf_fds));
    pf_next_fd = 500;
}

static struct PfFd *pf_fd_lookup(int fd)
{
    for (int i = 0; i < PF_MAX_FDS; i++)
        if (pf_fds[i].used && pf_fds[i].fd == fd)
            return &pf_fds[i];
    return NULL;
}

static int pf_fd_new(int slot)
{
    for (int i = 0; i < PF_MAX_FDS; i++) {
        if (!pf_fds[i].used) {
            pf_fds[i].used = 1;
            pf_fds[i].fd = pf_next_fd++;
            pf_fds[i].slot = slot;
            pf_fds[i].off = 0;
            return pf_fds[i].fd;
        }
    }
    return -1;
}

static int pf_file_find(const char *path)
{
    for (int i = 0; i < PF_MAX_FILES; i++)
        if (pf_files[i].used && strcmp(pf_files[i].path, path) == 0)
            return i;
    return -1;
}

static long pf_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                    long nr)
{
    (void)a4;
    (void)a5;
    switch (nr) {
    case FP_NR_getpid:
        return 4321;
    case FP_NR_clock_gettime: {
        struct fp_timespec *ts = (struct fp_timespec *)a1;
        if (ts) {
            ts->tv_sec = 100;
            ts->tv_nsec = 250;
        }
        return 0;
    }
    case FP_NR_openat: {
        const char *path = (const char *)a1;
        long flags = a2;
        if (!path ||
            (strncmp(path, "/tmp/.fp-proc-", 14) != 0 &&
             strcmp(path, "/proc/self/maps") != 0 &&
             strcmp(path, "/proc/self/status") != 0))
            return -FP_ENOENT;
        if (flags & FP_O_CREAT) {
            if (pf_file_find(path) >= 0)
                return -FP_EEXIST;
            int slot = -1;
            for (int i = 0; i < PF_MAX_FILES; i++)
                if (!pf_files[i].used) {
                    slot = i;
                    break;
                }
            if (slot < 0)
                return -FP_ENOSPC;
            pf_files[slot].used = 1;
            snprintf(pf_files[slot].path, sizeof(pf_files[slot].path), "%s",
                     path);
            pf_files[slot].len = 0;
            return pf_fd_new(slot);
        }
        int slot = pf_file_find(path);
        if (slot < 0)
            return -FP_ENOENT;
        return pf_fd_new(slot);
    }
    case FP_NR_write: {
        struct PfFd *f = pf_fd_lookup((int)a0);
        if (!f)
            return -FP_EBADF;
        struct PfFile *file = &pf_files[f->slot];
        size_t n = (size_t)a2;
        if (file->len + n > sizeof(file->buf))
            return -FP_ENOSPC;
        memcpy(file->buf + file->len, (const void *)a1, n);
        file->len += n;
        return a2;
    }
    case FP_NR_read: {
        struct PfFd *f = pf_fd_lookup((int)a0);
        if (!f)
            return -FP_EBADF;
        struct PfFile *file = &pf_files[f->slot];
        if (f->off >= file->len)
            return 0;
        size_t n = file->len - f->off;
        if (n > (size_t)a2)
            n = (size_t)a2;
        memcpy((void *)a1, file->buf + f->off, n);
        f->off += n;
        return (long)n;
    }
    case FP_NR_close: {
        struct PfFd *f = pf_fd_lookup((int)a0);
        if (f)
            f->used = 0;
        return 0;
    }
    case FP_NR_fchmod:
        return 0;
    case FP_NR_unlinkat:
        return 0;
    default:
        return -FP_ENOSYS;
    }
}

static FpScratch fp_scratch;

static size_t read_all(long fd, char *out, size_t cap)
{
    size_t total = 0;
    for (;;) {
        char tmp[256];
        long n = fp_sc3(FP_NR_read, fd, (long)tmp, sizeof(tmp));
        if (n <= 0)
            break;
        if (total + (size_t)n + 1 > cap)
            break;
        memcpy(out + total, tmp, (size_t)n);
        total += (size_t)n;
    }
    out[total] = '\0';
    fp_sc1(FP_NR_close, fd);
    return total;
}

/* Preload a readable source file for the synthesis path (e.g. /proc/self/maps). */
static void pf_inject(const char *path, const char *data, size_t len)
{
    for (int i = 0; i < PF_MAX_FILES; i++) {
        if (pf_files[i].used)
            continue;
        pf_files[i].used = 1;
        snprintf(pf_files[i].path, sizeof(pf_files[i].path), "%s", path);
        if (len > sizeof(pf_files[i].buf))
            len = sizeof(pf_files[i].buf);
        memcpy(pf_files[i].buf, data, len);
        pf_files[i].len = len;
        return;
    }
}

static void open_env(void)
{
    stubs_reset_cfg();
    fp_strcpy(g_cfg->rootfs, "/");
    g_cfg->rootfs_len = 1;
    g_cfg->fake_proc_stat = 1;
    g_fp_gate = pf_gate;
    pf_reset();
    memset(&fp_scratch, 0, sizeof(fp_scratch));
    g_proc_pid = 4321;
    fp_guest_argv_addr = fp_guest_envp_addr = fp_guest_auxv_addr = 0;
    fp_guest_argc = fp_guest_envc = fp_guest_auxv_words = 0;
}

static size_t count_lines(const char *s, size_t n)
{
    size_t lines = 0;
    for (size_t i = 0; i < n; i++)
        if (s[i] == '\n')
            lines++;
    return lines;
}

int main(void)
{
    char out[8192];

    CASE("uptime and loadavg synthesis");
    open_env();
    long fd = fake_proc_open("/proc/uptime", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        read_all(fd, out, sizeof(out));
        EXPECT_STREQ(out, "100.00 0.00\n");
    }
    fd = fake_proc_open("/proc/loadavg", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        read_all(fd, out, sizeof(out));
        EXPECT_STREQ(out, "0.00 0.00 0.00 1/4321 4321\n");
    }
    ENDCASE();

    CASE("rejects non-proc, write opens and disabled stat");
    open_env();
    EXPECT(fake_proc_open("/etc/passwd", FP_O_RDONLY, &fp_scratch) == -1);
    EXPECT(fake_proc_open("/proc/uptime", FP_O_WRONLY, &fp_scratch) == -1);
    EXPECT(fake_proc_open(NULL, FP_O_RDONLY, &fp_scratch) == -1);
    g_cfg->fake_proc_stat = 0;
    EXPECT(fake_proc_open("/proc/uptime", FP_O_RDONLY, &fp_scratch) == -1);
    g_cfg->fake_proc_stat = 1;
    /* A non-root "/" rootfs means /proc resolves to the rootfs copy. */
    fp_strcpy(g_cfg->rootfs, "/r");
    g_cfg->rootfs_len = 2;
    EXPECT(fake_proc_open("/proc/uptime", FP_O_RDONLY, &fp_scratch) == -1);
    ENDCASE();

    CASE("compat_uname releases kernel release");
    open_env();
    g_cfg->compat_uname = 1;
    fp_strcpy(g_cfg->uts_release, "6.6.0-fp");
    fd = fake_proc_open("/proc/sys/kernel/osrelease", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        read_all(fd, out, sizeof(out));
        EXPECT_STREQ(out, "6.6.0-fp\n");
    }
    g_cfg->compat_uname = 0;
    EXPECT(fake_proc_open("/proc/sys/kernel/osrelease", FP_O_RDONLY,
                          &fp_scratch) == -1);
    ENDCASE();

    CASE("mounts lists rootfs and binds");
    open_env();
    g_cfg->nbinds = 1;
    fp_strcpy(g_cfg->binds[0].guest, "/data");
    fp_strcpy(g_cfg->binds[0].host, "/rdata");
    g_cfg->binds[0].ro = 1;
    fd = fake_proc_open("/proc/self/mounts", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        read_all(fd, out, sizeof(out));
        EXPECT_STREQ(out, "/ / ext4 rw 0 0\n/rdata /data none ro,bind 0 0\n");
    }
    fd = fake_proc_open("/proc/mounts", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        read_all(fd, out, sizeof(out));
        EXPECT_STREQ(out, "/ / ext4 rw 0 0\n/rdata /data none ro,bind 0 0\n");
    }
    ENDCASE();

    CASE("cmdline joins guest argv with NULs");
    open_env();
    static const char a_one[] = "one";
    static const char a_two[] = "two";
    uintptr_t v[2];
    v[0] = (uintptr_t)a_one;
    v[1] = (uintptr_t)a_two;
    fp_guest_argv_addr = (uintptr_t)v;
    fp_guest_argc = 2;
    fd = fake_proc_open("/proc/self/cmdline", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        size_t n = read_all(fd, out, sizeof(out));
        static const char want[] = "one\0two\0";
        EXPECT(n == 8);
        EXPECT(memcmp(out, want, 8) == 0);
    }
    ENDCASE();

    CASE("self pid spelling and meta/stat helpers");
    open_env();
    char spell[256];
    EXPECT_STREQ(proc_self_spelling("/proc/4321/status", spell,
                                     sizeof(spell)),
                 "/proc/self/status");
    EXPECT_STREQ(proc_self_spelling("/proc/999/status", spell,
                                     sizeof(spell)),
                 "/proc/999/status");
    EXPECT_STREQ(proc_self_spelling("/proc/thread-self/status", spell,
                                     sizeof(spell)),
                 "/proc/self/status");
    EXPECT_STREQ(proc_self_spelling("/proc/4321/task/4322/status", spell,
                                     sizeof(spell)),
                 "/proc/4321/task/4322/status");

    EXPECT(fake_proc_meta("/proc/uptime") == 1);
    EXPECT(fake_proc_meta("/etc/passwd") == 0);
    g_cfg->fake_proc_stat = 0;
    EXPECT(fake_proc_meta("/proc/uptime") == 0);
    g_cfg->fake_proc_stat = 1;

    struct fp_stat st;
    fake_proc_fill_stat("/proc/stat", &st);
    EXPECT(st.st_mode == 0100444);
    EXPECT(st.st_nlink == 1);
    EXPECT(st.st_size == 180);
    fake_proc_fill_stat("/proc/self/status", &st);
    EXPECT(st.st_size == 0);
    fake_proc_fill_stat("/proc/uptime", &st);
    EXPECT(st.st_size == 64);
    struct fp_statx sx;
    fake_proc_fill_statx("/proc/stat", &sx);
    EXPECT(sx.stx_mask == 0x7ffU);
    EXPECT(sx.stx_blksize == 4096U);
    EXPECT(sx.stx_mode == 0100444);
    EXPECT(sx.stx_size == 180);
    ENDCASE();

    CASE("maps overflow preserves line count");
    open_env();
    {
        char in[8192];
        size_t n = 0;
        const char *l1 = "1000-2000 r-xp 00000000 00:00 0 /short\n";
        const char *pre = "2000-3000 r-xp 00000000 00:00 0 /";
        const char *l3 = "4000-5000 r-xp 00000000 00:00 0 /tail\n";
        memcpy(in + n, l1, strlen(l1));
        n += strlen(l1);
        memcpy(in + n, pre, strlen(pre));
        n += strlen(pre);
        memset(in + n, 'x', 5000);
        n += 5000;
        in[n++] = '\n';
        memcpy(in + n, l3, strlen(l3));
        n += strlen(l3);
        pf_inject("/proc/self/maps", in, n);
    }
    fd = fake_proc_open("/proc/self/maps", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        size_t n = read_all(fd, out, sizeof(out));
        EXPECT(n > FP_PATH_MAX);
        EXPECT(count_lines(out, n) == 3);
    }
    ENDCASE();

    CASE("status overflow preserves line count");
    open_env();
    {
        char in[8192];
        size_t n = 0;
        const char *l1 = "Threads:\t1\n";
        const char *pre = "VmRSS:\t";
        const char *l3 = "SigQ:\t0/1\n";
        memcpy(in + n, l1, strlen(l1));
        n += strlen(l1);
        memcpy(in + n, pre, strlen(pre));
        n += strlen(pre);
        memset(in + n, '9', 5000);
        n += 5000;
        in[n++] = '\n';
        memcpy(in + n, l3, strlen(l3));
        n += strlen(l3);
        pf_inject("/proc/self/status", in, n);
    }
    fd = fake_proc_open("/proc/self/status", FP_O_RDONLY, &fp_scratch);
    EXPECT(fd >= 0);
    if (fd >= 0) {
        size_t n = read_all(fd, out, sizeof(out));
        EXPECT(n > FP_PATH_MAX);
        EXPECT(count_lines(out, n) == 3);
    }
    ENDCASE();

    SUMMARY("fake_proc");
}
