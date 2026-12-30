/* libFuzzer harness: /proc/self/maps + status synthesis in src/fake_proc.c.
 *
 * Includes src/fake_proc.c and links tests/unit/stubs.c.  Fuzz bytes are
 * injected as the readable host /proc/self/maps and /proc/self/status content
 * through an in-memory syscall gate (pf_inject pattern from
 * tests/unit/test_fake_proc.c); fake_proc_open detranslates/splits lines into
 * scratch files that are drained and closed.  The same bytes are also used as
 * a guest path for fake_proc_open/meta/stat entry points.
 *
 * Build: make fuzz-build or FUZZ_MODE=local.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "stubs.h"

#include "../../src/fake_proc.c"

/* ---- trap.c / loader.c globals referenced by fake_proc.c ---- */
uintptr_t fp_guest_argv_addr;
uintptr_t fp_guest_envp_addr;
uintptr_t fp_guest_auxv_addr;
uint32_t fp_guest_argc, fp_guest_envc, fp_guest_auxv_words;
int g_proc_pid;

long fp_copy_guest_safe(void *dst, const void *src, size_t len, int to_guest)
{
    (void)to_guest;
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

/* Deterministic stand-in for path.c's host->guest mapping (/r -> /). */
int fp_detranslate_path(const char *host_path, char *guest_out)
{
    if (!host_path || !guest_out)
        return -FP_ENOENT;
    if (host_path[0] != '/' || host_path[1] != 'r')
        return -FP_ENOENT;
    const char *rest = host_path + 2;
    if (rest[0] != '\0' && rest[0] != '/')
        return -FP_ENOENT;
    if (rest[0] == '\0') {
        fp_strcpy(guest_out, "/");
        return 0;
    }
    if (fp_strlen(rest) >= FP_PATH_MAX)
        return -FP_ENAMETOOLONG;
    fp_strcpy(guest_out, rest);
    return 0;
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

/* ---- in-memory syscall gate (test_fake_proc.c pf_gate pattern) ---- */
#define PF_MAX_FILES 16
#define PF_MAX_FDS 32
#define PF_FILE_CAP 65536
#define PF_INJECT_CAP 16384
struct PfFile {
    int used;
    char path[256];
    char buf[PF_FILE_CAP];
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
            fp_strcpy(pf_files[slot].path, path);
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
        if (n > PF_FILE_CAP - file->len)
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
    case FP_NR_unlinkat: {
        const char *path = (const char *)a1;
        int slot = pf_file_find(path);
        if (slot >= 0)
            pf_files[slot].used = 0;
        return 0;
    }
    default:
        return -FP_ENOSYS;
    }
}

static FpScratch fp_scratch;
static volatile long g_sink;

static void pf_inject(const char *path, const void *data, size_t len)
{
    if (len > PF_INJECT_CAP)
        len = PF_INJECT_CAP;
    for (int i = 0; i < PF_MAX_FILES; i++) {
        if (pf_files[i].used)
            continue;
        pf_files[i].used = 1;
        fp_strcpy(pf_files[i].path, path);
        if (len)
            memcpy(pf_files[i].buf, data, len);
        pf_files[i].len = len;
        return;
    }
}

static size_t drain(long fd)
{
    char tmp[1024];
    size_t total = 0;
    for (;;) {
        long n = fp_sc3(FP_NR_read, fd, (long)tmp, sizeof(tmp));
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    fp_sc1(FP_NR_close, fd);
    return total;
}

static void fuzz_env_reset(void)
{
    stubs_reset_cfg();
    fp_strcpy(g_cfg->rootfs, "/");
    g_cfg->rootfs_len = 1;
    g_cfg->fake_proc_stat = 1;
    g_cfg->compat_uname = 1;
    g_fp_gate = pf_gate;
    pf_reset();
    memset(&fp_scratch, 0, sizeof(fp_scratch));
    g_proc_pid = 4321;
    fp_guest_argv_addr = fp_guest_envp_addr = fp_guest_auxv_addr = 0;
    fp_guest_argc = fp_guest_envc = fp_guest_auxv_words = 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char upath[FP_PATH_MAX];
    struct fp_stat st;
    struct fp_statx sx;

    if (!data || size == 0)
        return 0;

    size_t pn = size < sizeof(upath) - 1 ? size : sizeof(upath) - 1;
    memcpy(upath, data, pn);
    upath[pn] = '\0';

    fuzz_env_reset();
    pf_inject("/proc/self/maps", data, size);
    pf_inject("/proc/self/status", data, size);

    static const char *const fixed_paths[] = {
        "/proc/self/maps",
        "/proc/self/status",
        "/proc/4321/maps",
    };
    for (size_t i = 0; i < sizeof(fixed_paths) / sizeof(fixed_paths[0]); i++) {
        long fd = fake_proc_open(fixed_paths[i], FP_O_RDONLY, &fp_scratch);
        if (fd >= 0)
            g_sink += (long)drain(fd);
    }
    long fd = fake_proc_open(upath, FP_O_RDONLY, &fp_scratch);
    if (fd >= 0)
        g_sink += (long)drain(fd);

    g_sink += fake_proc_meta(upath);
    fake_proc_fill_stat(upath, &st);
    fake_proc_fill_statx(upath, &sx);
    g_sink += st.st_size + (long)sx.stx_size;
    return 0;
}

#ifdef FP_FUZZ_LOCAL_MAIN
#include <stdio.h>
#include <stdlib.h>

static int run_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "fuzz_fake_proc: cannot open %s\n", path);
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 1;
    }
    long end = ftell(f);
    if (end < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 1;
    }
    size_t cap = (size_t)end > (1U << 20) ? (1U << 20) : (size_t)end;
    uint8_t *buf = malloc(cap ? cap : 1);
    if (!buf) {
        fclose(f);
        return 1;
    }
    size_t got = fread(buf, 1, cap, f);
    fclose(f);
    LLVMFuzzerTestOneInput(buf, got);
    free(buf);
    return 0;
}

int main(int argc, char **argv)
{
    int bad = 0;
    for (int i = 1; i < argc; i++)
        bad |= run_file(argv[i]);
    return bad;
}
#endif
