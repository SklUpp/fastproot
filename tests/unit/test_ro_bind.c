/* Logic-level unit tests for src/ro_bind.c with the real path predicates.
 *
 * src/path.c and src/ro_bind.c are #included so their pure helpers and the
 * read-only bind / inode registries are exercised directly.  tests/unit/
 * stubs.c is deliberately not linked: it hard-codes fp_overlay_map_guest()
 * and fp_vdir_guest() to no-op stubs, which would hide ro_bind's mode-12
 * handoff.  A small self-contained gate below models only the syscalls these
 * tests need (fstat, readlinkat, and a file-backed registry), plus a
 * controllable overlay mapper double whose caller-visible contract is the
 * same as overlay.c's.  Overlay copy-up itself is covered by test_overlay.c.
 */
#include "unit.h"

#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../../src/path.c"
#include "../../src/ro_bind.c"

/* ---- shared runtime globals normally owned by trap.c/loader.c ---- */
static FpConfig test_cfg;
FpConfig *g_cfg = &test_cfg;
FpProcState g_state;
uint64_t g_gate_addr = FP_GATE_ADDR;
uint64_t g_page_size = 4096;

/* ---- minimal libc-backed fp_snprintf for the test binary ---- */
int fp_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n < 0 ? 0 : n;
}

/* ---- scratch pool (path.c references these from untested walkers) ---- */
uintptr_t g_scratch_lo = 0, g_scratch_hi = 0;
long copy_from_guest(void *dst, const void *src, size_t len)
{
    if (!dst || !src)
        return -FP_EFAULT;
    memcpy(dst, src, len);
    return 0;
}
long copy_to_guest(void *dst, const void *src, size_t len)
{
    if (!dst || !src)
        return -FP_EFAULT;
    memcpy(dst, src, len);
    return 0;
}
static FpScratch scratch_store;
FpScratch *fp_scratch_acquire(void) { return &scratch_store; }
void fp_scratch_release(FpScratch *s) { (void)s; }
FpScratch *fp_scratch_acquire_save(FpScratch **prev_out)
{
    if (prev_out) *prev_out = NULL;
    return &scratch_store;
}
void fp_scratch_release_restore(FpScratch *s, FpScratch *prev)
{
    (void)s; (void)prev;
}

/* ---- lock/thread helpers (ro_bind uses the per-process + global locks) ---- */
static uint32_t test_tid = 1;
uint32_t fp_thread_token(void) { return test_tid; }
int tid_lock_acquire(volatile uint64_t *word, uint32_t tid)
{
    uint64_t expected = 0;
    return __atomic_compare_exchange_n(word, &expected, tid, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}
void tid_lock_release(volatile uint64_t *word)
{
    __atomic_store_n(word, 0, __ATOMIC_RELEASE);
}

static int vfork_child;
int fp_in_vfork_child(void) { return vfork_child; }

/* ---- path.c helper stubs not exercised here ---- */
int fp_vdir_guest(int fd, char *out, size_t out_sz)
{
    (void)fd; (void)out; (void)out_sz;
    return 0;
}

/* ---- controllable overlay double ---- */
static int ov_mode;
static int ov_map_rc;
static int ov_map_calls;
static char ov_map_host[FP_PATH_MAX];
static char ov_map_last_guest[FP_PATH_MAX];
static int ov_map_seen_mode;
static int ov_map_seen_id_valid;
static unsigned long ov_map_seen_id_dev, ov_map_seen_id_ino;
static int ov_id_calls;
static int ov_id_valid;
static unsigned long ov_id_dev, ov_id_ino;

void fp_overlay_set_write(int mode) { ov_mode = mode; }
int fp_overlay_mode(void) { return ov_mode; }
void fp_overlay_tmp_detached_clear(void) {}
void fp_overlay_set_fd_identity(int valid, unsigned long dev, unsigned long ino)
{
    ov_id_calls++;
    ov_id_valid = valid;
    ov_id_dev = dev;
    ov_id_ino = ino;
}
int fp_overlay_map_guest(const char *guest, char *host_out, FpScratch *s)
{
    (void)s;
    ov_map_calls++;
    fp_strcpy(ov_map_last_guest, guest);
    ov_map_seen_mode = ov_mode;
    ov_map_seen_id_valid = ov_id_valid;
    ov_map_seen_id_dev = ov_id_dev;
    ov_map_seen_id_ino = ov_id_ino;
    if (ov_map_host[0])
        fp_strcpy(host_out, ov_map_host);
    return ov_map_rc;
}
int fp_overlay_hidden(const char *dir_guest, const char *name)
{
    (void)dir_guest; (void)name;
    return 0;
}
int fp_overlay_gone(const char *guest) { (void)guest; return 0; }
int fp_overlay_is_opaque(const char *guest) { (void)guest; return 0; }
int fp_overlay_whiteout(const char *guest) { (void)guest; return 0; }
FpScratch *fp_overlay_bound_scratch(void) { return NULL; }
void fp_overlay_bind_scratch(FpScratch *s) { (void)s; }

/* ---- fd table + file-backed registry syscall gate ---- */
#define UFDS_MAX 16
struct UnitFd {
    int used;
    int fd;
    int ok;             /* fstat succeeds */
    unsigned long dev, ino;
    unsigned int mode;
    unsigned long fl;   /* F_GETFL result */
    char link[FP_PATH_MAX]; /* /proc/self/fd/<fd> target, empty = unlinked */
};
static struct UnitFd ufds[UFDS_MAX];

static struct UnitFd *ufd_find(int fd)
{
    for (int i = 0; i < UFDS_MAX; i++)
        if (ufds[i].used && ufds[i].fd == fd)
            return &ufds[i];
    return NULL;
}
static struct UnitFd *ufd_add(int fd, int ok, unsigned long dev,
                              unsigned long ino, unsigned int mode,
                              const char *link)
{
    for (int i = 0; i < UFDS_MAX; i++) {
        if (ufds[i].used)
            continue;
        ufds[i].used = 1;
        ufds[i].fd = fd;
        ufds[i].ok = ok;
        ufds[i].dev = dev;
        ufds[i].ino = ino;
        ufds[i].mode = mode;
        ufds[i].fl = 0;
        ufds[i].link[0] = '\0';
        if (link)
            snprintf(ufds[i].link, sizeof(ufds[i].link), "%s", link);
        return &ufds[i];
    }
    return NULL;
}

/* ---- registry/guest fd model ----
 * The raw registry open lands on a low fd (guest range) while the protected
 * cached copy lives at >= FP_FD_CACHE_MIN: the gate models both ranges plus
 * a guest file that can take over either number. */
#define REG_LOW_MAX 2
#define REG_HIGH_MAX 2
static const int reg_low_fd[REG_LOW_MAX] = { 77, 78 };
static const int reg_high_fd[REG_HIGH_MAX] = { FP_FD_CACHE_MIN,
                                               FP_FD_CACHE_MIN + 1 };
static int reg_low_used[REG_LOW_MAX];
static int reg_high_used[REG_HIGH_MAX];
static int guest_low_idx = -1;
static int guest_high_idx = -1;
static unsigned char guest_buf[4096];
static size_t guest_len;
static int reg_dup_fail;
static int reg_close_calls;
static int reg_close_guest;
static int reg_pread_calls;
static int reg_takeover_after;

static unsigned char reg_buf[4096];
static size_t reg_len;
static long reg_size_override = -1;
static int reg_writes;
static int reg_opens;

static int is_registry_path(const char *p)
{
    return fp_strstr(p, "/.fp-ro-") != NULL;
}

static uint64_t reg_seen_backing[2 * 128];

static int reg_fd_is_registry(int fd)
{
    for (int i = 0; i < REG_LOW_MAX; i++)
        if (fd == reg_low_fd[i] && reg_low_used[i] && guest_low_idx != i)
            return 1;
    for (int i = 0; i < REG_HIGH_MAX; i++)
        if (fd == reg_high_fd[i] && reg_high_used[i] && guest_high_idx != i)
            return 1;
    return 0;
}

static int reg_fd_is_guest(int fd)
{
    for (int i = 0; i < REG_LOW_MAX; i++)
        if (fd == reg_low_fd[i] && guest_low_idx == i)
            return 1;
    for (int i = 0; i < REG_HIGH_MAX; i++)
        if (fd == reg_high_fd[i] && guest_high_idx == i)
            return 1;
    return 0;
}

static int reg_fd_alloc_low(void)
{
    for (int i = 0; i < REG_LOW_MAX; i++) {
        if (!reg_low_used[i] && guest_low_idx != i) {
            reg_low_used[i] = 1;
            return reg_low_fd[i];
        }
    }
    return -FP_EMFILE;
}

static void guest_take_low(int idx)
{
    reg_low_used[idx] = 0;
    guest_low_idx = idx;
}

static void guest_take_high(int idx)
{
    reg_high_used[idx] = 0;
    guest_high_idx = idx;
}

static void guest_plant_record(uint64_t dev, uint64_t ino)
{
    uint64_t rec[2] = { dev, ino };
    memset(guest_buf, 0, sizeof(guest_buf));
    memcpy(guest_buf, rec, sizeof(rec));
    guest_len = sizeof(rec);
}

static long unit_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    (void)a4; (void)a5;
    switch (nr) {
    case FP_NR_fstat: {
        struct fp_stat st;
        memset(&st, 0, sizeof(st));
        if (reg_fd_is_guest((int)a0)) {
            st.st_dev = 9;
            st.st_ino = 9;
            st.st_mode = FP_S_IFREG | 0600;
            st.st_size = (long)guest_len;
            memcpy((void *)a1, &st, sizeof(st));
            return 0;
        }
        if (reg_fd_is_registry((int)a0)) {
            st.st_dev = 1;
            st.st_ino = 2;
            st.st_mode = FP_S_IFREG | 0600;
            st.st_size = reg_size_override >= 0
                             ? reg_size_override
                             : (long)reg_len;
            memcpy((void *)a1, &st, sizeof(st));
            return 0;
        }
        struct UnitFd *f = ufd_find((int)a0);
        if (!f || !f->ok)
            return -FP_EBADF;
        st.st_dev = f->dev;
        st.st_ino = f->ino;
        st.st_mode = f->mode;
        memcpy((void *)a1, &st, sizeof(st));
        return 0;
    }
    case FP_NR_fcntl: {
        if (a1 == FP_F_GETFL) {
            struct UnitFd *f = ufd_find((int)a0);
            return f ? (long)f->fl : -FP_EBADF;
        }
        if (a1 == FP_F_DUPFD_CLOEXEC) {
            if (!reg_fd_is_registry((int)a0))
                return -FP_EBADF;
            if (reg_dup_fail)
                return -FP_EMFILE;
            for (int i = 0; i < REG_HIGH_MAX; i++) {
                if (!reg_high_used[i] && guest_high_idx != i) {
                    reg_high_used[i] = 1;
                    return reg_high_fd[i];
                }
            }
            return -FP_EMFILE;
        }
        return -FP_EBADF;
    }
    case FP_NR_readlinkat: {
        const char *p = (const char *)a1;
        const char *pfx = "/proc/self/fd/";
        size_t pl = fp_strlen(pfx);
        if (fp_strncmp(p, pfx, pl) != 0)
            return -FP_ENOENT;
        p += pl;
        if (*p < '0' || *p > '9')
            return -FP_ENOENT;
        int fd = 0;
        while (*p >= '0' && *p <= '9')
            fd = fd * 10 + (*p++ - '0');
        if (*p)
            return -FP_ENOENT;
        struct UnitFd *f = ufd_find(fd);
        if (!f || !f->link[0])
            return -FP_ENOENT;
        size_t n = fp_strlen(f->link);
        if (n > (size_t)a3)
            n = (size_t)a3;
        memcpy((void *)a2, f->link, n);
        return (long)n;
    }
    case FP_NR_openat: {
        const char *p = (const char *)a1;
        if (!is_registry_path(p))
            return -FP_ENOENT;
        if (a2 & FP_O_TRUNC)
            reg_len = 0;
        reg_opens++;
        return reg_fd_alloc_low();
    }
    case FP_NR_write: {
        if (!reg_fd_is_registry((int)a0))
            return -FP_EBADF;
        size_t n = (size_t)a2;
        if (reg_len + n > sizeof(reg_buf))
            return -FP_ENOSPC;
        memcpy(reg_buf + reg_len, (const void *)a1, n);
        reg_len += n;
        reg_writes++;
        return (long)n;
    }
    case FP_NR_pread64: {
        reg_pread_calls++;
        int was_registry = reg_fd_is_registry((int)a0);
        const unsigned char *src = NULL;
        size_t slen = 0;
        if (reg_fd_is_guest((int)a0)) {
            src = guest_buf;
            slen = guest_len;
        } else if (was_registry) {
            src = reg_buf;
            slen = reg_len;
        } else {
            return -FP_EBADF;
        }
        size_t off = (size_t)a3;
        if (off >= slen)
            return 0;
        size_t n = slen - off;
        if (n > (size_t)a2)
            n = (size_t)a2;
        memcpy((void *)a1, src + off, n);
        if (was_registry && reg_takeover_after > 0 &&
            --reg_takeover_after == 0) {
            /* Guest reuses this fd number mid-sync: the same number now
             * serves a foreign file carrying attacker records. */
            int fd = (int)a0;
            for (int i = 0; i < REG_LOW_MAX; i++) {
                if (fd == reg_low_fd[i] && reg_low_used[i]) {
                    reg_low_used[i] = 0;
                    guest_low_idx = i;
                }
            }
            for (int i = 0; i < REG_HIGH_MAX; i++) {
                if (fd == reg_high_fd[i] && reg_high_used[i]) {
                    reg_high_used[i] = 0;
                    guest_high_idx = i;
                }
            }
            memset(guest_buf, 0, sizeof(guest_buf));
            guest_len = 0;
            for (uint64_t i = 0; i < 64; i++) {
                uint64_t rec[2] = { 0x900000 + i, 0xa00000 + i };
                memcpy(guest_buf + guest_len, rec, sizeof(rec));
                guest_len += sizeof(rec);
            }
        }
        return (long)n;
    }
    case FP_NR_close: {
        int fd = (int)a0;
        for (int i = 0; i < REG_LOW_MAX; i++) {
            if (fd != reg_low_fd[i])
                continue;
            if (guest_low_idx == i) { reg_close_guest++; return 0; }
            if (reg_low_used[i]) { reg_low_used[i] = 0; reg_close_calls++; return 0; }
            return -FP_EBADF;
        }
        for (int i = 0; i < REG_HIGH_MAX; i++) {
            if (fd != reg_high_fd[i])
                continue;
            if (guest_high_idx == i) { reg_close_guest++; return 0; }
            if (reg_high_used[i]) { reg_high_used[i] = 0; reg_close_calls++; return 0; }
            return -FP_EBADF;
        }
        return -FP_EBADF;
    }
    case FP_NR_mmap:
        return (long)(uintptr_t)reg_seen_backing;
    default:
        return -FP_ENOSYS;
    }
}
fp_gate_t g_fp_gate = unit_gate;

/* ---- fixtures ---- */
static void reset_overlay_double(void)
{
    ov_mode = 0;
    ov_map_rc = 0;
    ov_map_calls = 0;
    ov_map_host[0] = '\0';
    ov_map_last_guest[0] = '\0';
    ov_map_seen_mode = -1;
    ov_map_seen_id_valid = -1;
    ov_map_seen_id_dev = ov_map_seen_id_ino = 0;
    ov_id_calls = 0;
    ov_id_valid = 0;
    ov_id_dev = ov_id_ino = 0;
}

static void setup(void)
{
    memset(&test_cfg, 0, sizeof(test_cfg));
    test_cfg.magic = FP_MAGIC;
    test_cfg.version = FP_VERSION;
    test_cfg.page_size = 4096;
    test_cfg.gate_addr = FP_GATE_ADDR;
    fp_strcpy(test_cfg.rootfs, "/r");
    test_cfg.rootfs_len = 2;
    fp_strcpy(test_cfg.tmp_dir, "/tmp");
    g_cfg = &test_cfg;
    memset(&g_state, 0, sizeof(g_state));
    fp_strcpy(g_state.guest_cwd[0], "/");
    g_fp_gate = unit_gate;
    memset(ufds, 0, sizeof(ufds));
    reg_len = 0;
    reg_size_override = -1;
    reg_writes = 0;
    reg_opens = 0;
    memset(reg_low_used, 0, sizeof(reg_low_used));
    memset(reg_high_used, 0, sizeof(reg_high_used));
    guest_low_idx = guest_high_idx = -1;
    memset(guest_buf, 0, sizeof(guest_buf));
    guest_len = 0;
    reg_dup_fail = 0;
    reg_close_calls = 0;
    reg_close_guest = 0;
    reg_pread_calls = 0;
    reg_takeover_after = 0;
    memset(&scratch_store, 0, sizeof(scratch_store));
    memset(g_ro_ino, 0, sizeof(g_ro_ino));
    g_ro_ino_n = 0;
    g_ro_lock = 0;
    g_ro_global_lock = 0;
    g_ro_file[0] = '\0';
    g_ro_file_on = 0;
    g_has_ro_binds = 0;
    g_ro_rd_fd = -1;
    g_ro_seen = NULL;
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    vfork_child = 0;
    test_tid = 1;
    reset_overlay_double();
}

static void add_bind(const char *host, const char *guest, int ro)
{
    if (test_cfg.nbinds >= FP_MAX_BINDS)
        return;
    FpBind *b = &test_cfg.binds[test_cfg.nbinds++];
    memset(b, 0, sizeof(*b));
    fp_strcpy(b->host, host);
    fp_strcpy(b->guest, guest);
    b->hlen = (uint32_t)strlen(host);
    b->glen = (uint32_t)strlen(guest);
    b->ro = (uint32_t)(ro != 0);
}

static int hex16(const char *s)
{
    if (strlen(s) != 16)
        return 0;
    for (int i = 0; i < 16; i++) {
        char c = s[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                 (c >= 'A' && c <= 'F');
        if (!ok)
            return 0;
    }
    return 1;
}

static void t_ro_deny(void)
{
    CASE("ro-deny");
    setup();
    add_bind("/rw", "/rw", 0);
    add_bind("/ro", "/ro", 1);
    add_bind("/wr2/sub", "/ro/sub", 0); /* most-specific writable child */
    add_bind("/nested", "/a/b", 1);

    EXPECT(ro_deny("/ro") == -FP_EROFS);
    EXPECT(ro_deny("/ro/x") == -FP_EROFS);
    EXPECT(ro_deny("/ro/sub") == 0);
    EXPECT(ro_deny("/ro/sub/x") == 0);
    EXPECT(ro_deny("/rox") == 0);
    EXPECT(ro_deny("/rw/x") == 0);
    EXPECT(ro_deny("/a") == 0);
    EXPECT(ro_deny("/a/b") == -FP_EROFS);
    EXPECT(ro_deny("/a/b/c") == -FP_EROFS);
    EXPECT(ro_deny("/a/bc") == 0);
    EXPECT(ro_deny("/") == 0);
    EXPECT(ro_deny("/plain") == 0);

    EXPECT(ro_deny_open("/ro/x", 0) == 0);
    EXPECT(ro_deny_open("/ro/x", FP_O_WRONLY) == -FP_EROFS);
    EXPECT(ro_deny_open("/ro/x", FP_O_RDWR) == -FP_EROFS);
    EXPECT(ro_deny_open("/ro/x", FP_O_CREAT) == -FP_EROFS);
    EXPECT(ro_deny_open("/ro/x", FP_O_TRUNC) == -FP_EROFS);
    EXPECT(ro_deny_open("/ro/x", FP_O_APPEND) == 0);
    EXPECT(ro_deny_open("/ro/x", FP_O_WRONLY | FP_O_CREAT) == -FP_EROFS);
    EXPECT(ro_deny_open("/rw/x", FP_O_WRONLY | FP_O_CREAT) == 0);
    EXPECT(ro_deny_open("/ro/sub/x", FP_O_WRONLY) == 0);
    ENDCASE();
}

static void t_ino_table(void)
{
    CASE("ino-table");
    setup();
    struct UnitFd *a = ufd_add(30, 1, 7, 8, FP_S_IFREG | 0644, NULL);
    struct UnitFd *b = ufd_add(31, 1, 7, 8, FP_S_IFREG | 0644, NULL);
    struct UnitFd *c = ufd_add(32, 1, 7, 9, FP_S_IFREG | 0644, NULL);
    struct UnitFd *bad = ufd_add(33, 0, 0, 0, 0, NULL);
    EXPECT(a && b && c && bad);
    (void)a; (void)b; (void)c; (void)bad;

    EXPECT(ro_ino_has(30) == 0);
    ro_ino_add(33);                 /* fstat fails: no entry */
    EXPECT(g_ro_ino_n == 0);
    EXPECT(ro_ino_has(33) == 0);

    ro_ino_add(30);
    EXPECT(g_ro_ino_n == 1);
    EXPECT(ro_ino_has(30) == 1);
    EXPECT(ro_ino_has(31) == 1);    /* same (dev,ino) via another fd */
    EXPECT(ro_ino_has(32) == 0);
    ro_ino_add(31);                 /* duplicate must not add/evict */
    EXPECT(g_ro_ino_n == 1);
    ro_ino_add(32);
    EXPECT(g_ro_ino_n == 2);
    EXPECT(ro_ino_has(32) == 1);

    /* Capacity boundary: a full table is not overwritten. */
    g_ro_ino_n = FP_RO_INO_MAX;
    memset(&g_ro_ino[0], 0, sizeof(g_ro_ino[0]));
    g_ro_ino[0].dev = 1;
    g_ro_ino[0].ino = 1;
    ro_ino_add(30);                 /* would need a new slot */
    EXPECT(g_ro_ino_n == FP_RO_INO_MAX);

    /* Lock contention fails closed for has, and skips local add. */
    setup();
    ufd_add(30, 1, 7, 8, FP_S_IFREG | 0644, NULL);
    g_ro_lock = 0xdead;
    EXPECT(ro_ino_has(30) == 1);    /* fail closed */
    ro_ino_add(30);
    EXPECT(g_ro_ino_n == 0);
    g_ro_lock = 0;
    EXPECT(ro_ino_has(30) == 0);
    ENDCASE();
}

static void t_registry_init(void)
{
    CASE("registry-init");
    setup();
    /* No RO bind: registry file path is computed but stays disabled. */
    add_bind("/rw", "/rw", 0);
    fp_ro_registry_init();
    EXPECT(g_ro_file_on == 0);
    EXPECT(g_has_ro_binds == 0);
    EXPECT(g_ro_seen == NULL);
    EXPECT(strncmp(g_ro_file, "/tmp/.fp-ro-", 12) == 0);
    EXPECT(hex16(g_ro_file + 12));

    /* rt_dir takes precedence over tmp_dir. */
    fp_strcpy(test_cfg.rt_dir, "/rt");
    fp_ro_registry_init();
    EXPECT(strncmp(g_ro_file, "/rt/.fp-ro-", 11) == 0);
    EXPECT(hex16(g_ro_file + 11));

    /* Any RO bind enables it and allocates the mirror. */
    char path_rw[FP_PATH_MAX];
    fp_strcpy(path_rw, g_ro_file);
    add_bind("/ro", "/ro", 1);
    fp_ro_registry_init();
    EXPECT(g_ro_file_on == 1);
    EXPECT(g_has_ro_binds == 1);
    EXPECT(g_ro_seen != NULL);
    EXPECT(strncmp(g_ro_file, "/rt/.fp-ro-", 11) == 0);
    EXPECT(hex16(g_ro_file + 11));
    EXPECT(strcmp(g_ro_file, path_rw) != 0); /* ro flag changes hash */

    /* Same configuration is stable; rootfs change changes the key. */
    char path_a[FP_PATH_MAX];
    fp_strcpy(path_a, g_ro_file);
    fp_ro_registry_init();
    EXPECT(strcmp(g_ro_file, path_a) == 0);
    fp_strcpy(test_cfg.rootfs, "/r2");
    test_cfg.rootfs_len = 3;
    fp_ro_registry_init();
    EXPECT(strcmp(g_ro_file, path_a) != 0);
    EXPECT(strncmp(g_ro_file, "/rt/.fp-ro-", 11) == 0);
    EXPECT(hex16(g_ro_file + 11));

    /* Disabled registry never reports hits. */
    setup();
    EXPECT(ro_global_has_stat(1, 2) == 0);
    ENDCASE();
}

static void t_global_registry(void)
{
    CASE("global-registry");
    setup();
    add_bind("/ro", "/ro", 1);
    fp_ro_registry_init();
    EXPECT(g_ro_file_on == 1 && g_ro_seen != NULL);
    EXPECT(reg_len == 0);

    ro_global_add_stat(0x11, 0x22);
    EXPECT(reg_len == 16);
    EXPECT(reg_writes == 1);
    EXPECT(ro_global_has_stat(0x11, 0x22) == 1);
    EXPECT(ro_global_has_stat(0x33, 0x44) == 0);
    EXPECT(g_ro_seen_n == 1);

    /* Repeat add is deduplicated (no new file write). */
    int writes_before = reg_writes;
    ro_global_add_stat(0x11, 0x22);
    EXPECT(reg_writes == writes_before);
    EXPECT(reg_len == 16);

    ro_global_add_stat(0x33, 0x44);
    EXPECT(reg_len == 32);
    EXPECT(reg_writes == writes_before + 1);

    /* Simulate a fresh process: reset the mirror and re-scan the file. */
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    EXPECT(ro_global_has_stat(0x11, 0x22) == 1);
    EXPECT(ro_global_has_stat(0x33, 0x44) == 1);
    EXPECT(ro_global_has_stat(0x55, 0x66) == 0);
    EXPECT(g_ro_seen_n == 2);
    EXPECT(g_ro_scan_off == 32);

    /* After-fork resets the incremental cursor. */
    ro_global_after_fork();
    EXPECT(g_ro_seen_n == 0 && g_ro_scan_off == 0);

    /* Truncation (peer recreated file) drops stale mirror records. */
    EXPECT(ro_global_has_stat(0x11, 0x22) == 1);
    EXPECT(g_ro_seen_n == 2);
    reg_len = 0;
    EXPECT(ro_global_has_stat(0x11, 0x22) == 0);
    EXPECT(g_ro_seen_n == 0);
    EXPECT(g_ro_scan_off == 0);

    /* File-size overflow publishes the all-ones fail-closed sentinel. */
    setup();
    add_bind("/ro", "/ro", 1);
    fp_ro_registry_init();
    reg_size_override = (long)(FP_RO_GLOBAL_MAX * FP_RO_GLOBAL_REC);
    ro_global_add_stat(0x77, 0x88);
    EXPECT(g_ro_sentinel == 1);
    EXPECT(reg_len == 16);
    unsigned char all_ff[16];
    memset(all_ff, 0xff, sizeof(all_ff));
    EXPECT(memcmp(reg_buf, all_ff, sizeof(all_ff)) == 0);
    reg_size_override = -1;
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    EXPECT(ro_global_has_stat(0x99, 0xaa) == 1);
    EXPECT(g_ro_sentinel == 1);

    /* Missing mirror fails closed while the registry is enabled. */
    g_ro_seen = NULL;
    EXPECT(ro_global_has_stat(0x11, 0x22) == 1);
    ENDCASE();
}

static void t_global_partial_tail(void)
{
    CASE("global-partial-tail");
    setup();
    add_bind("/ro", "/ro", 1);
    fp_ro_registry_init();
    EXPECT(g_ro_file_on == 1 && g_ro_seen != NULL);

    ro_global_add_stat(0x11, 0x22);
    ro_global_add_stat(0x33, 0x44);
    EXPECT(reg_len == 32);
    unsigned char img[32];
    memcpy(img, reg_buf, 32);

    /* Peer crashed mid-write: 17-byte file (one whole record + 1 byte).
     * Sync must consume the whole record and stop, not spin forever
     * re-reading the partial tail at the same offset. alarm() turns a
     * regression into a loud suite failure instead of a hang. */
    memcpy(reg_buf, img, 17);
    reg_len = 17;
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    alarm(10);
    EXPECT(ro_global_has_stat(0x11, 0x22) == 1);
    EXPECT(ro_global_has_stat(0x33, 0x44) == 0);
    alarm(0);
    EXPECT(g_ro_seen_n == 1);
    EXPECT(g_ro_scan_off == 16);

    /* Peer completes the record: the next sync consumes it. */
    memcpy(reg_buf, img, 32);
    reg_len = 32;
    alarm(10);
    EXPECT(ro_global_has_stat(0x33, 0x44) == 1);
    alarm(0);
    EXPECT(g_ro_seen_n == 2);
    EXPECT(g_ro_scan_off == 32);
    ENDCASE();
}

static FpScratch *ts;

static void t_fd_guest_ro(void)
{
    CASE("fd-guest-ro");
    setup();
    ts = &scratch_store;
    add_bind("/ro", "/ro", 1);
    add_bind("/rw", "/rw", 0);
    add_bind("/elsewhere", "/mnt", 1);
    add_bind("/wr2/sub", "/mnt/sub", 0);
    fp_ro_registry_init();

    EXPECT(fd_guest_ro(-1, ts) == 0);
    EXPECT(fd_guest_ro(1, NULL) == 1); /* fail closed without scratch */

    ufd_add(40, 1, 10, 20, FP_S_IFREG | 0644, "/rw/file");
    ufd_add(41, 1, 10, 21, FP_S_IFREG | 0644, "/ro/file");
    ufd_add(42, 1, 10, 22, FP_S_IFREG | 0644, "/r/mnt/x");
    ufd_add(43, 1, 10, 23, FP_S_IFREG | 0644, "/r/mnt/sub/x");
    ufd_add(44, 1, 10, 24, FP_S_IFREG | 0644, "/r/plain");
    ufd_add(45, 1, 10, 25, FP_S_IFREG | 0644, NULL);
    ufd_add(46, 1, 10, 26, FP_S_IFREG | 0644, "/rw/other");
    ufd_add(47, 1, 10, 20, FP_S_IFREG | 0644, "/rw/same-inode");
    EXPECT(fd_guest_ro(40, ts) == 0);
    EXPECT(fd_guest_ro(41, ts) == 1); /* host RO prefix */
    EXPECT(fd_guest_ro(42, ts) == 1); /* detranslates into /mnt */
    EXPECT(fd_guest_ro(43, ts) == 0); /* writable most-specific child */
    EXPECT(fd_guest_ro(44, ts) == 0);
    EXPECT(fd_guest_ro(45, ts) == 0); /* readlink fails */

    /* Per-process inode registry wins over path spelling. */
    ro_ino_add(40);
    EXPECT(g_ro_ino_n == 1);
    EXPECT(fd_guest_ro(40, ts) == 1);
    EXPECT(fd_guest_ro(47, ts) == 1); /* same (dev,ino), different path */
    EXPECT(fd_guest_ro(46, ts) == 0); /* different inode, non-ro path */
    ENDCASE();
}

static void t_fd_guest_ro_registry(void)
{
    CASE("fd-guest-ro-registry");
    setup();
    ts = &scratch_store;
    add_bind("/ro", "/ro", 1);
    fp_ro_registry_init();
    EXPECT(g_ro_file_on == 1);

    ufd_add(40, 1, 10, 20, FP_S_IFREG | 0644, "/rw/file");
    ufd_add(46, 1, 10, 20, FP_S_IFREG | 0644, "/rw/file2");

    ro_ino_add(40); /* adds per-process + global record */
    EXPECT(g_ro_ino_n == 1);
    EXPECT(g_ro_file_on == 1);
    EXPECT(reg_len == 16);

    /* Drop the local table and mirror; the second fd with the same inode
     * must still be denied through the shared registry file. */
    g_ro_ino_n = 0;
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    EXPECT(fd_guest_ro(46, ts) == 1);
    EXPECT(g_ro_seen_n == 1);
    ENDCASE();
}

static void t_fd_guest_ro_no_ro(void)
{
    CASE("fd-guest-ro-no-ro");
    setup();
    ts = &scratch_store;
    add_bind("/rw", "/rw", 0);
    fp_ro_registry_init();
    EXPECT(g_has_ro_binds == 0);
    EXPECT(fd_guest_ro(40, ts) == 0); /* fast return, no fstat needed */
    EXPECT(fd_guest_ro(40, NULL) == 1);
    ENDCASE();
}

static void t_fd_overlay_upper(void)
{
    CASE("fd-overlay-upper");
    setup();
    ts = &scratch_store;
    ufd_add(50, 1, 0xaa, 0xbb, FP_S_IFREG | 0644, "/lo/dir/f");
    ufd_add(51, 1, 0xaa, 0xbc, FP_S_IFREG | 0644, "/lo");
    ufd_add(52, 1, 0xaa, 0xbd, FP_S_IFREG | 0644, "/lo/x (deleted)");
    ufd_add(53, 1, 0xaa, 0xbe, FP_S_IFREG | 0644, "/lox/file");
    ufd_add(54, 1, 0xaa, 0xbf, FP_S_IFLNK | 0777, "/lo/link");
    ufd_add(55, 0, 0, 0, 0, "/lo/no-stat");
    ufd_add(56, 1, 0xaa, 0xc0, FP_S_IFREG | 0644, "/r/file");
    EXPECT(ufd_find(50) && ufd_find(54) && ufd_find(56));

    /* Overlay inactive: always 0 and no overlay calls. */
    EXPECT(fd_overlay_upper_path(50, ts, 1) == 0);
    EXPECT(ov_id_calls == 0 && ov_map_calls == 0);
    EXPECT(fd_overlay_upper_path(-1, ts, 1) == 0);

    fp_strcpy(test_cfg.overlay_lower, "/lo");
    EXPECT(fd_overlay_upper_path(50, NULL, 1) == 0);
    EXPECT(fd_overlay_upper_path(-1, ts, 1) == 0);

    /* Non-lower path and prefix-lookalike must not invoke overlay. */
    EXPECT(fd_overlay_upper_path(56, ts, 1) == 0);
    EXPECT(fd_overlay_upper_path(53, ts, 1) == 0);
    EXPECT(ov_id_calls == 0 && ov_map_calls == 0);
    EXPECT(ov_mode == 0);

    /* "(deleted)" lower object is left on the raw fd. */
    fp_strcpy(ts->host1, "/stale");
    fp_strcpy(ts->guest1, "/stale-guest");
    EXPECT(fd_overlay_upper_path(52, ts, 1) == 0);
    EXPECT(strcmp(ts->host1, "/lo/x (deleted)") == 0);
    EXPECT(strcmp(ts->guest1, "/stale-guest") == 0);
    EXPECT(ov_id_calls == 0 && ov_map_calls == 0);

    /* Lower root itself maps directly to the upper rootfs without invoking
     * the overlay mapper or mode 12. */
    ov_map_host[0] = '\0';
    ov_map_rc = 0;
    ov_mode = 3;
    fp_strcpy(ts->host1, "/old");
    fp_strcpy(ts->guest1, "/old");
    EXPECT(fd_overlay_upper_path(51, ts, 1) == 1);
    EXPECT(strcmp(ts->guest1, "/") == 0);
    EXPECT(strcmp(ts->host1, "/r") == 0);
    EXPECT(ov_map_calls == 0 && ov_id_calls == 0);
    EXPECT(ov_mode == 3); /* untouched */

    /* Lower file: map success returns 1 and copies guest suffix. */
    ov_map_calls = 0;
    ov_id_calls = 0;
    ov_map_host[0] = '\0';
    fp_strcpy(ov_map_host, "/r/dir/f");
    ov_map_rc = 1;
    EXPECT(fd_overlay_upper_path(50, ts, 1) == 1);
    EXPECT(strcmp(ov_map_last_guest, "/dir/f") == 0);
    EXPECT(strcmp(ts->guest1, "/dir/f") == 0);
    EXPECT(strcmp(ts->host1, "/r/dir/f") == 0);
    EXPECT(ov_map_seen_id_dev == 0xaa && ov_map_seen_id_ino == 0xbb);
    EXPECT(ov_mode == 3);

    /* Map error is propagated unchanged and mode restored. */
    ov_map_host[0] = '\0';
    ov_map_rc = -FP_ENOENT;
    EXPECT(fd_overlay_upper_path(50, ts, 1) == -FP_ENOENT);
    EXPECT(ov_mode == 3);

    /* fstat failure still maps but reports invalid identity. */
    ov_map_calls = 0;
    ov_id_calls = 0;
    ov_map_host[0] = '\0';
    ov_map_rc = 1;
    EXPECT(fd_overlay_upper_path(55, ts, 1) == 1);
    EXPECT(ov_id_calls == 1 && ov_id_valid == 0);
    EXPECT(ov_map_seen_id_valid == 0);
    EXPECT(ov_map_seen_id_dev == 0 && ov_map_seen_id_ino == 0);

    /* O_PATH: fd-only callers stay native; allow_path maps and a symlink
     * reports 2 so callers do not follow the upper symlink. */
    struct UnitFd *lf = ufd_find(54);
    lf->fl = FP_O_PATH;
    ov_map_calls = 0;
    ov_id_calls = 0;
    EXPECT(fd_overlay_upper_path(54, ts, 0) == 0);
    EXPECT(ov_map_calls == 0 && ov_id_calls == 0);

    ov_map_host[0] = '\0';
    fp_strcpy(ov_map_host, "/r/link");
    ov_map_rc = 1;
    EXPECT(fd_overlay_upper_path(54, ts, 1) == 2);
    EXPECT(strcmp(ts->guest1, "/link") == 0);
    EXPECT(strcmp(ts->host1, "/r/link") == 0);
    EXPECT(ov_map_seen_mode == 12);

    /* O_PATH regular file returns 1 (not 2). */
    struct UnitFd *rf = ufd_find(50);
    rf->fl = FP_O_PATH;
    ov_map_host[0] = '\0';
    ov_map_rc = 1;
    EXPECT(fd_overlay_upper_path(50, ts, 1) == 1);
    rf->fl = 0;
    ENDCASE();
}

static void t_rd_fd_protection(void)
{
    CASE("rd-fd-protection");
    /* (1) RLIMIT too small: never cache a low fd; ephemeral per sync. */
    setup();
    add_bind("/ro", "/ro", 1);
    test_cfg.rlim_nofile = FP_FD_CACHE_MIN + FP_FD_CACHE_SZ - 1;
    fp_ro_registry_init();
    ro_global_add_stat(0xaa, 0xbb);
    EXPECT(reg_len == 16);
    EXPECT(g_ro_rd_fd == -1);
    int opens0 = reg_opens;
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    EXPECT(ro_global_has_stat(0xaa, 0xbb) == 1);
    EXPECT(g_ro_rd_fd == -1);
    EXPECT(reg_opens == opens0 + 1);
    EXPECT(reg_close_calls > 0);

    /* Guest takes the low fd number used by ephemeral opens and plants a
     * forged record: it must never enter the mirror. */
    guest_take_low(0);
    guest_plant_record(0x11, 0x22);
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    EXPECT(ro_global_has_stat(0x11, 0x22) == 0);
    EXPECT(ro_global_has_stat(0xaa, 0xbb) == 1);

    /* (2) Cached high fd: dup to >= FP_FD_CACHE_MIN, verify identity. */
    setup();
    add_bind("/ro", "/ro", 1);
    test_cfg.rlim_nofile = FP_FD_CACHE_MIN + FP_FD_CACHE_SZ;
    fp_ro_registry_init();
    ro_global_add_stat(0xaa, 0xbb);
    EXPECT(reg_len == 16);
    EXPECT(g_ro_rd_fd >= FP_FD_CACHE_MIN);
    long cached = g_ro_rd_fd;

    /* Guest reuses the low fd number: cached high fd still reads the real
     * registry; attacker bytes are ignored. */
    guest_take_low(0);
    guest_plant_record(0x11, 0x22);
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    EXPECT(ro_global_has_stat(0x11, 0x22) == 0);
    EXPECT(ro_global_has_stat(0xaa, 0xbb) == 1);
    EXPECT(g_ro_rd_fd == cached);

    /* Guest steals the cached high fd number (untracked reuse): fstat
     * identity mismatch drops the cache entry without closing it and
     * reopens the canonical registry path at a fresh high fd. */
    guest_take_high(0);
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    EXPECT(ro_global_has_stat(0x11, 0x22) == 0);
    EXPECT(ro_global_has_stat(0xaa, 0xbb) == 1);
    EXPECT(reg_close_guest == 0);
    EXPECT(g_ro_rd_fd >= FP_FD_CACHE_MIN);
    EXPECT(g_ro_rd_fd != cached);

    /* (3) Trap close/dup3/close_range hooks drop the cached high fd;
     * unrelated descriptors leave it alone. */
    setup();
    add_bind("/ro", "/ro", 1);
    test_cfg.rlim_nofile = FP_FD_CACHE_MIN + FP_FD_CACHE_SZ;
    fp_ro_registry_init();
    ro_global_add_stat(0xaa, 0xbb);
    long hfd = g_ro_rd_fd;
    EXPECT(hfd >= FP_FD_CACHE_MIN);
    ro_rd_fd_replaced(hfd + 1);
    EXPECT(g_ro_rd_fd == hfd);
    ro_rd_fd_replaced(hfd);
    EXPECT(g_ro_rd_fd == -1);
    EXPECT(ro_global_has_stat(0xaa, 0xbb) == 1);
    EXPECT(g_ro_rd_fd >= FP_FD_CACHE_MIN);
    long hfd2 = g_ro_rd_fd;
    ro_rd_fd_replaced_range(hfd2 + 1, hfd2 + 10);
    EXPECT(g_ro_rd_fd == hfd2);
    ro_rd_fd_replaced_range(hfd2 - 10, hfd2 + 10);
    EXPECT(g_ro_rd_fd == -1);

    /* (4) fcntl dup failure with a sufficient rlimit falls back to
     * ephemeral mode instead of caching a low fd. */
    setup();
    add_bind("/ro", "/ro", 1);
    test_cfg.rlim_nofile = FP_FD_CACHE_MIN + FP_FD_CACHE_SZ;
    reg_dup_fail = 1;
    fp_ro_registry_init();
    ro_global_add_stat(0xaa, 0xbb);
    EXPECT(reg_len == 16);
    EXPECT(g_ro_rd_fd == -1);
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    EXPECT(ro_global_has_stat(0xaa, 0xbb) == 1);
    EXPECT(g_ro_rd_fd == -1);
    ENDCASE();
}

static void t_rd_mid_sync_takeover(void)
{
    CASE("rd-mid-sync-takeover");
    setup();
    add_bind("/ro", "/ro", 1);
    /* Ephemeral path: RLIMIT too small so each sync opens a low fd. */
    test_cfg.rlim_nofile = FP_FD_CACHE_MIN + FP_FD_CACHE_SZ - 1;
    fp_ro_registry_init();
    memset(reg_buf, 0, sizeof(reg_buf));
    reg_len = 0;
    for (uint64_t i = 0; i < 64; i++) {
        uint64_t rec[2] = { 0x1000 + i, 0x2000 + i };
        memcpy(reg_buf + reg_len, rec, sizeof(rec));
        reg_len += sizeof(rec);
    }
    EXPECT(reg_len == 1024);       /* two 512-byte pread64 chunks */
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    /* Guest takes over the low fd number right after the first chunk. */
    reg_takeover_after = 1;
    EXPECT(ro_global_has_stat(0x1000, 0x2000) == 1);
    /* Sync stopped after the first chunk, ignored the foreign bytes, and
     * never closed the reused (guest-owned) descriptor. */
    EXPECT(g_ro_seen_n == 32);
    EXPECT(reg_close_guest == 0);
    EXPECT(g_ro_rd_fd == -1);
    /* The next sync opens a fresh low fd and completes the real tail; the
     * attacker records that sat at offset 512 of the foreign file were
     * never mirrored. */
    EXPECT(ro_global_has_stat(0x900000 + 32, 0xa00000 + 32) == 0);
    EXPECT(reg_close_guest == 0);
    EXPECT(ro_global_has_stat(0x1000 + 32, 0x2000 + 32) == 1);
    EXPECT(ro_global_has_stat(0x1000 + 63, 0x2000 + 63) == 1);
    EXPECT(g_ro_seen_n == 64);
    EXPECT(g_ro_rd_fd == -1);
    ENDCASE();
}

int main(void)
{
    t_ro_deny();
    t_ino_table();
    t_registry_init();
    t_global_registry();
    t_global_partial_tail();
    t_fd_guest_ro();
    t_fd_guest_ro_registry();
    t_fd_guest_ro_no_ro();
    t_fd_overlay_upper();
    t_rd_fd_protection();
    t_rd_mid_sync_takeover();
    SUMMARY("ro_bind");
}
