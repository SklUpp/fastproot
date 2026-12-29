/* Standalone W3.5 probe for src/ro_bind.c: partial-tail sync termination,
 * mirror dedup, hash-index path (distinct mmap regions), and per-process
 * (dev, ino) hash-table lookups.  Host C probe, run manually:
 *   cc -std=gnu11 -O1 -g -Wall -Wextra -Iinclude tests/manual/w3_overlay_probe.c \
 *      -o /tmp/w3_overlay_probe && /tmp/w3_overlay_probe
 */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../src/ro_bind.c"

static FpConfig test_cfg;
FpConfig *g_cfg = &test_cfg;
FpProcState g_state;
fp_gate_t g_fp_gate;

/* ro_bind.c references this overlay.c helper (detached-temp provenance);
 * stubbed like tests/unit/stubs.c. */
void fp_overlay_tmp_detached_clear(void) {}

int fp_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n < 0 ? 0 : n;
}

int fp_guest_is_ro_bind(const char *g) { (void)g; return 0; }
int fp_host_is_ro_prefix(const char *h) { (void)h; return 0; }
int fp_detranslate_path(const char *h, char *g) { (void)h; (void)g; return -1; }

void fp_overlay_set_write(int mode) { (void)mode; }
int fp_overlay_mode(void) { return 0; }
void fp_overlay_set_fd_identity(int valid, unsigned long dev,
                                unsigned long ino)
{
    (void)valid; (void)dev; (void)ino;
}
int fp_overlay_map_guest(const char *guest, char *host_out, FpScratch *s)
{
    (void)guest; (void)host_out; (void)s;
    return 0;
}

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

#define REG_FD 77
#define REG_BUF_CAP 65536
static unsigned char reg_buf[REG_BUF_CAP];
static size_t reg_len;
static int reg_opens;
static uint64_t seen_buf[2 * FP_RO_GLOBAL_MAX];
static uint32_t hidx_buf[FP_RO_GLOBAL_SLOTS];
static int mismatch;

/* Minimal /proc-fd-like identities for the per-process table tests. */
struct UnitFd { int used, fd, ok; unsigned long dev, ino; };
static struct UnitFd ufds[512];
static struct UnitFd *ufd_find(int fd)
{
    for (size_t i = 0; i < sizeof(ufds) / sizeof(ufds[0]); i++)
        if (ufds[i].used && ufds[i].fd == fd)
            return &ufds[i];
    return NULL;
}
static void ufd_add(int fd, int ok, unsigned long dev, unsigned long ino)
{
    for (size_t i = 0; i < sizeof(ufds) / sizeof(ufds[0]); i++) {
        if (ufds[i].used)
            continue;
        ufds[i].used = 1;
        ufds[i].fd = fd;
        ufds[i].ok = ok;
        ufds[i].dev = dev;
        ufds[i].ino = ino;
        return;
    }
}

static long probe_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                       long nr)
{
    (void)a4; (void)a5;
    switch (nr) {
    case FP_NR_fstat: {
        struct fp_stat st;
        memset(&st, 0, sizeof(st));
        if (a0 == REG_FD) {
            st.st_dev = 1;
            st.st_ino = 2;
            st.st_mode = FP_S_IFREG | 0600;
            st.st_size = (long)reg_len;
            memcpy((void *)a1, &st, sizeof(st));
            return 0;
        }
        struct UnitFd *f = ufd_find((int)a0);
        if (!f || !f->ok)
            return -FP_EBADF;
        st.st_dev = f->dev;
        st.st_ino = f->ino;
        st.st_mode = FP_S_IFREG | 0644;
        memcpy((void *)a1, &st, sizeof(st));
        return 0;
    }
    case FP_NR_openat: {
        const char *p = (const char *)a1;
        if (!strstr(p, "/.fp-ro-"))
            return -FP_ENOENT;
        reg_opens++;
        return REG_FD;
    }
    case FP_NR_pread64: {
        if (a0 != REG_FD)
            return -FP_EBADF;
        size_t off = (size_t)a3;
        if (off >= reg_len)
            return 0;
        size_t n = reg_len - off;
        if (n > (size_t)a2)
            n = (size_t)a2;
        memcpy((void *)a1, reg_buf + off, n);
        return (long)n;
    }
    case FP_NR_write: {
        if (a0 != REG_FD)
            return -FP_EBADF;
        size_t n = (size_t)a2;
        if (reg_len + n > sizeof(reg_buf))
            return -FP_ENOSPC;
        memcpy(reg_buf + reg_len, (const void *)a1, n);
        reg_len += n;
        return (long)n;
    }
    case FP_NR_close:
        return a0 == REG_FD ? 0 : -FP_EBADF;
    case FP_NR_mmap: {
        /* Distinct regions emulate the real two-mmap layout so the global
         * hash-index path stays enabled (unlike tests/unit's single buffer). */
        size_t want = (size_t)a1;
        if (want == 2 * (size_t)FP_RO_GLOBAL_MAX * sizeof(uint64_t))
            return (long)(uintptr_t)seen_buf;
        if (want == (size_t)FP_RO_GLOBAL_SLOTS * sizeof(uint32_t))
            return (long)(uintptr_t)hidx_buf;
        mismatch = 1;
        return -FP_ENOMEM;
    }
    default:
        return -FP_ENOSYS;
    }
}

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

static void put_rec(size_t off, uint64_t dev, uint64_t ino)
{
    memcpy(reg_buf + off, &dev, 8);
    memcpy(reg_buf + off + 8, &ino, 8);
}

static void setup(void)
{
    memset(&test_cfg, 0, sizeof(test_cfg));
    test_cfg.magic = FP_MAGIC;
    test_cfg.version = FP_VERSION;
    strcpy(test_cfg.rootfs, "/r");
    test_cfg.rootfs_len = 2;
    strcpy(test_cfg.tmp_dir, "/tmp");
    FpBind *b = &test_cfg.binds[0];
    memset(b, 0, sizeof(*b));
    strcpy(b->host, "/ro");
    strcpy(b->guest, "/ro");
    b->hlen = 3;
    b->glen = 3;
    b->ro = 1;
    test_cfg.nbinds = 1;
    memset(reg_buf, 0, sizeof(reg_buf));
    reg_len = 0;
    reg_opens = 0;
    mismatch = 0;
    memset(ufds, 0, sizeof(ufds));
    memset(&g_ro_ino, 0, sizeof(g_ro_ino));
    g_ro_ino_n = 0;
    g_ro_lock = 0;
    g_ro_global_lock = 0;
    g_ro_seen = NULL;
    g_ro_hidx = NULL;
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
    g_fp_gate = probe_gate;
    fp_ro_registry_init();
}

static void reset_mirror(void)
{
    ro_global_after_fork();
    g_ro_file_sz = 0;
    g_ro_sentinel = 0;
}

int main(void)
{
    /* 1. Partial tail record (size % 16 == 1) must not spin. */
    setup();
    CHECK(g_ro_file_on == 1);
    CHECK(g_ro_seen != NULL);
    CHECK(g_ro_hidx == hidx_buf); /* hash path active */
    CHECK(!mismatch);
    put_rec(0, 0x1111, 0x2222);
    reg_buf[16] = 0xAA;
    reg_len = 17;
    CHECK(ro_global_has_stat(0x1111, 0x2222) == 1);
    CHECK(g_ro_scan_off == 16);
    CHECK(ro_global_has_stat(0x3333, 0x4444) == 0);
    CHECK(g_ro_scan_off == 16);
    /* Peer completes the tail record: next sync consumes exactly one more. */
    put_rec(16, 0x3333, 0x4444);
    reg_len = 32;
    CHECK(ro_global_has_stat(0x3333, 0x4444) == 1);
    CHECK(g_ro_scan_off == 32);
    CHECK(ro_global_has_stat(0x1111, 0x2222) == 1);

    /* 2. Sub-record file (<16 bytes) waits without spinning. */
    setup();
    put_rec(0, 0xaaaa, 0xbbbb);
    reg_len = 7;
    CHECK(ro_global_has_stat(0xaaaa, 0xbbbb) == 0);
    CHECK(g_ro_scan_off == 0);

    /* 3. Dedup: repeated file records collapse to one mirror entry. */
    setup();
    put_rec(0, 0x5151, 0x6262);
    put_rec(16, 0x5151, 0x6262);
    put_rec(32, 0x7373, 0x8484);
    reg_len = 48;
    reset_mirror();
    CHECK(ro_global_has_stat(0x5151, 0x6262) == 1);
    CHECK(ro_global_has_stat(0x7373, 0x8484) == 1);
    CHECK(g_ro_seen_n == 2);
    CHECK(g_ro_scan_off == 48);
    CHECK(ro_global_has_stat(0x9999, 0xaaaa) == 0);

    /* 4. Hash-index path with many records and absent lookups. */
    setup();
    const int nrec = 300;
    for (int i = 0; i < nrec; i++)
        put_rec((size_t)i * 16, (uint64_t)(i + 1) * 17,
                (uint64_t)(i + 1) * 31 + 7);
    reg_len = (size_t)nrec * 16;
    reset_mirror();
    CHECK(ro_global_has_stat(17, 38) == 1);
    CHECK(ro_global_has_stat((uint64_t)nrec * 17,
                             (uint64_t)nrec * 31 + 7) == 1);
    CHECK(ro_global_has_stat(0xdeadbeef, 0xcafef00d) == 0);
    CHECK(g_ro_seen_n == (uint32_t)nrec);
    CHECK(g_ro_scan_off == reg_len);

    /* 5. Per-process open-addressing table: add, duplicate, absent, UTF. */
    setup();
    ufd_add(30, 1, 7, 8);
    ufd_add(31, 1, 7, 8);
    ufd_add(32, 1, 7, 9);
    ufd_add(33, 0, 0, 0);
    CHECK(ro_ino_has(30) == 0);
    ro_ino_add(33);
    CHECK(g_ro_ino_n == 0);
    ro_ino_add(30);
    CHECK(g_ro_ino_n == 1);
    CHECK(ro_ino_has(30) == 1);
    CHECK(ro_ino_has(31) == 1);
    CHECK(ro_ino_has(32) == 0);
    ro_ino_add(31);
    CHECK(g_ro_ino_n == 1);
    ro_ino_add(32);
    CHECK(g_ro_ino_n == 2);
    CHECK(ro_ino_has(32) == 1);
    g_ro_ino_n = 0;
    CHECK(ro_ino_has(30) == 0);

    if (failures) {
        fprintf(stderr, "SUMMARY w3_overlay_probe: %d FAILURES\n", failures);
        return 1;
    }
    printf("SUMMARY w3_overlay_probe: all checks passed\n");
    return 0;
}
