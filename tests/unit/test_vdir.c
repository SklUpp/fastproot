/* Logic-level unit tests for src/vdir.c.
 *
 * src/vdir.c is #included so the full directory-fd identity table (register,
 * snapshot/store, alias, clear/range, fork rebuild, dead-slot eviction,
 * allowlist fast rejection) is driven directly.  tests/unit/stubs.c is not
 * linked because it defines a fixed fp_vdir_guest() stub and no fstat; this
 * file supplies a small self-contained fstat gate and lock/scratch shims.
 */
#include "unit.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../src/vdir.c"

static FpConfig test_cfg;
FpConfig *g_cfg = &test_cfg;
fp_gate_t g_fp_gate;

int fp_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return n < 0 ? 0 : n;
}

/* ---- lock / thread / scratch / cache shims ---- */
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

static FpScratch scratch_store;
static int scratch_avail = 1;
FpScratch *trap_scratch_get(FpScratch **prev_out, int *owned_out)
{
    if (prev_out)
        *prev_out = NULL;
    if (owned_out)
        *owned_out = 0;
    return scratch_avail ? &scratch_store : NULL;
}
void trap_scratch_put(FpScratch *s, FpScratch *prev, int owned)
{
    (void)s; (void)prev; (void)owned;
}

static int drop_dirfd_calls;
static int drop_dirfd_last = -1;
void fp_fdcache_drop_dirfd(int fd)
{
    drop_dirfd_calls++;
    drop_dirfd_last = fd;
}

/* ---- synthetic fd -> stat gate ---- */
#define UFDS_MAX 128
struct UnitFd {
    int used;
    int fd;
    int ok;
    uint64_t dev, ino;
    unsigned int mode;
};
static struct UnitFd ufds[UFDS_MAX];

static struct UnitFd *ufd_find(int fd)
{
    for (int i = 0; i < UFDS_MAX; i++)
        if (ufds[i].used && ufds[i].fd == fd)
            return &ufds[i];
    return NULL;
}
static void ufd_set(int fd, int ok, uint64_t dev, uint64_t ino,
                    unsigned int mode)
{
    struct UnitFd *f = ufd_find(fd);
    if (!f) {
        for (int i = 0; i < UFDS_MAX; i++) {
            if (!ufds[i].used) {
                f = &ufds[i];
                f->used = 1;
                f->fd = fd;
                break;
            }
        }
    }
    if (!f)
        return;
    f->ok = ok;
    f->dev = dev;
    f->ino = ino;
    f->mode = mode;
}
static void ufd_dir(int fd, uint64_t dev, uint64_t ino)
{
    ufd_set(fd, 1, dev, ino, FP_S_IFDIR | 0755);
}
static void ufd_reg(int fd, uint64_t dev, uint64_t ino)
{
    ufd_set(fd, 1, dev, ino, FP_S_IFREG | 0644);
}
static void ufd_gone(int fd)
{
    struct UnitFd *f = ufd_find(fd);
    if (f)
        f->ok = 0;
}

static long vdir_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    (void)a2; (void)a3; (void)a4; (void)a5;
    if (nr == FP_NR_fstat) {
        struct UnitFd *f = ufd_find((int)a0);
        if (!f || !f->ok)
            return -FP_EBADF;
        struct fp_stat st;
        memset(&st, 0, sizeof(st));
        st.st_dev = (unsigned long)f->dev;
        st.st_ino = (unsigned long)f->ino;
        st.st_mode = f->mode;
        memcpy((void *)a1, &st, sizeof(st));
        return 0;
    }
    return -FP_ENOSYS;
}

/* ---- fixtures ---- */
static void add_bind(const char *guest)
{
    if (test_cfg.nbinds >= FP_MAX_BINDS)
        return;
    FpBind *b = &test_cfg.binds[test_cfg.nbinds++];
    memset(b, 0, sizeof(*b));
    fp_strcpy(b->guest, guest);
    b->glen = (uint32_t)strlen(guest);
}

static void setup(void)
{
    memset(&test_cfg, 0, sizeof(test_cfg));
    test_cfg.magic = FP_MAGIC;
    test_cfg.version = FP_VERSION;
    test_cfg.page_size = 4096;
    g_cfg = &test_cfg;
    g_fp_gate = vdir_gate;
    memset(&g_vdirs, 0, sizeof(g_vdirs));
    for (int i = 0; i < FP_MAX_VDIRS; i++)
        g_vdirs[i].fd = -1;
    g_vdir_mask = 0;
    g_vdir_word = 0;
    g_vdir_high_count = 0;
    memset(g_dirfd_safe, 0, sizeof(g_dirfd_safe));
    memset(g_vdir_probed, 0, sizeof(g_vdir_probed));
    memset(ufds, 0, sizeof(ufds));
    memset(&scratch_store, 0, sizeof(scratch_store));
    scratch_avail = 1;
    vfork_child = 0;
    test_tid = 1;
    drop_dirfd_calls = 0;
    drop_dirfd_last = -1;
}

static int slot_count(void)
{
    int n = 0;
    for (int i = 0; i < FP_MAX_VDIRS; i++)
        if (g_vdirs[i].used)
            n++;
    return n;
}

static int slot_fd_count(int fd)
{
    int n = 0;
    for (int i = 0; i < FP_MAX_VDIRS; i++)
        if (g_vdirs[i].used && g_vdirs[i].fd == fd)
            n++;
    return n;
}

static void t_has_bind_children(void)
{
    CASE("has-bind-children");
    setup();
    EXPECT(has_bind_children("/") == 0);
    EXPECT(has_bind_children("/a") == 0);

    test_cfg.android_compat = 1;
    EXPECT(has_bind_children("/") == 1);
    EXPECT(has_bind_children("/a") == 0);
    test_cfg.android_compat = 0;

    add_bind("/a/b");
    EXPECT(has_bind_children("/") == 1);  /* any non-root bind */
    EXPECT(has_bind_children("/a") == 1); /* child of bind parent */
    EXPECT(has_bind_children("/a/b") == 0);
    EXPECT(has_bind_children("/a/c") == 0);
    EXPECT(has_bind_children("/ab") == 0);
    EXPECT(has_bind_children("/b") == 0);

    setup();
    add_bind("/"); /* bind at guest root has glen 1: no children */
    EXPECT(has_bind_children("/") == 0);

    char big[FP_PATH_MAX + 2];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    EXPECT(has_bind_children(big) == 0);
    ENDCASE();
}

static void t_fd_identity(void)
{
    CASE("fd-identity");
    setup();
    uint64_t dev = 0x1122334455667788ULL;
    uint64_t ino = 0x99aabbccddeeff00ULL;
    ufd_dir(7, dev, ino);
    uint64_t d = 0, i = 0;
    int is_dir = -1;
    EXPECT(vdir_fd_identity(7, &d, &i, &is_dir) == 0);
    EXPECT(d == dev && i == ino && is_dir == 1);

    ufd_reg(8, 0x55, 0x66);
    d = i = 0;
    is_dir = -1;
    EXPECT(vdir_fd_identity(8, &d, &i, &is_dir) == 0);
    EXPECT(d == 0x55 && i == 0x66 && is_dir == 0);
    EXPECT(vdir_fd_identity(8, &d, &i, NULL) == 0);

    /* fstat failure leaves caller outputs untouched. */
    d = 0xdead;
    i = 0xbeef;
    is_dir = 7;
    EXPECT(vdir_fd_identity(9, &d, &i, &is_dir) == -1);
    EXPECT(d == 0xdead && i == 0xbeef && is_dir == 7);
    ENDCASE();
}

static void t_register_snapshot_store(void)
{
    CASE("register-snapshot-store");
    setup();
    ufd_dir(10, 0x1234, 0x5678);
    EXPECT(vdir_register(10, "/guest/dir", 0) == 1);
    EXPECT(slot_count() == 1);
    EXPECT((g_vdir_mask & (1ULL << 10)) != 0);
    EXPECT(g_vdir_high_count == 0);

    char guest[FP_PATH_MAX];
    EXPECT(fp_vdir_guest(10, guest, sizeof(guest)) == 1);
    EXPECT(strcmp(guest, "/guest/dir") == 0);

    char dir[FP_PATH_MAX];
    int is_syn = -1, done = -1, keof = -1;
    uint32_t emitted = 99;
    uint64_t eof_pos = 11, ov_off = 22, sdev = 0, sino = 0;
    EXPECT(vdir_snapshot(10, dir, sizeof(dir), &is_syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &sdev, &sino) == 1);
    EXPECT(strcmp(dir, "/guest/dir") == 0);
    EXPECT(is_syn == 0 && done == 0 && keof == 0 && emitted == 0);
    EXPECT(eof_pos == 0 && ov_off == 0 && sdev == 0x1234 && sino == 0x5678);

    vdir_store(10, 7, 1, 1, 0x55, 0x66);
    is_syn = done = keof = -1;
    emitted = 0;
    eof_pos = ov_off = 0;
    EXPECT(vdir_snapshot(10, dir, sizeof(dir), &is_syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &sdev, &sino) == 1);
    EXPECT(is_syn == 0 && done == 1 && keof == 1 && emitted == 7);
    EXPECT(eof_pos == 0x55 && ov_off == 0x66);

    /* Re-register replaces the slot and clears the cursor fields. */
    EXPECT(vdir_register(10, "/other", 1) == 1);
    EXPECT(slot_count() == 1);
    is_syn = done = -1;
    emitted = 99;
    eof_pos = ov_off = 9;
    EXPECT(vdir_snapshot(10, dir, sizeof(dir), &is_syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &sdev, &sino) == 1);
    EXPECT(strcmp(dir, "/other") == 0 && is_syn == 1);
    EXPECT(done == 0 && keof == 0 && emitted == 0 && eof_pos == 0 &&
           ov_off == 0);

    /* Rejections: negative, fstat failure, non-dir, too-long guest. */
    EXPECT(vdir_register(-1, "/x", 0) == 0);
    ufd_dir(11, 1, 2);
    EXPECT(vdir_register(11, "/x", 0) == 1);
    ufd_gone(11);
    EXPECT(vdir_register(11, "/y", 0) == 0);
    EXPECT(slot_count() == 1);
    EXPECT(slot_fd_count(11) == 0);
    EXPECT(fp_vdir_guest(11, guest, sizeof(guest)) == 0);

    ufd_reg(12, 1, 3);
    EXPECT(vdir_register(12, "/reg", 0) == 0);
    EXPECT(slot_count() == 1);

    char big[FP_PATH_MAX + 1];
    memset(big, 'a', FP_PATH_MAX);
    big[0] = '/';
    big[FP_PATH_MAX] = '\0';
    EXPECT(vdir_register(10, big, 0) == 0);
    EXPECT(fp_vdir_guest(10, guest, sizeof(guest)) == 1);
    EXPECT(strcmp(guest, "/other") == 0);

    /* vfork child skips registration. */
    vfork_child = 1;
    ufd_dir(13, 1, 4);
    EXPECT(vdir_register(13, "/vfork", 0) == 0);
    EXPECT(slot_count() == 1);
    vfork_child = 0;

    /* Identity mismatch makes a reused fd no longer resolve. */
    ufd_dir(14, 0x11, 0x22);
    EXPECT(vdir_register(14, "/id", 0) == 1);
    ufd_dir(14, 0x11, 0x23);
    EXPECT(fp_vdir_guest(14, guest, sizeof(guest)) == 0);

    /* Empty guest path registers but never resolves through fp_vdir_guest. */
    ufd_dir(15, 0x11, 0x24);
    EXPECT(vdir_register(15, "", 0) == 1);
    EXPECT(fp_vdir_guest(15, guest, sizeof(guest)) == 0);

    /* Untracked low/high fds are rejected by the fast masks. */
    EXPECT(fp_vdir_guest(16, guest, sizeof(guest)) == 0);
    EXPECT(fp_vdir_guest(70, guest, sizeof(guest)) == 0);
    EXPECT(fp_vdir_guest(-1, guest, sizeof(guest)) == 0);
    ENDCASE();
}

static void t_snapshot_edges(void)
{
    CASE("snapshot-edges");
    setup();
    ufd_dir(10, 1, 2);
    EXPECT(vdir_snapshot(10, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL,
                         NULL, NULL) == 0);
    char dir[8];
    EXPECT(vdir_snapshot(10, dir, 0, NULL, NULL, NULL, NULL, NULL, NULL,
                         NULL, NULL) == 0);
    EXPECT(vdir_register(10, "/d", 0) == 1);
    int is_syn = -1, done = -1, keof = -1;
    uint32_t emitted = 99;
    uint64_t eof_pos = 9, ov_off = 9, sdev = 0, sino = 0;
    char tiny[2];
    tiny[0] = 'x';
    tiny[1] = 'x';
    EXPECT(vdir_snapshot(10, tiny, 1, &is_syn, &done, &keof, &emitted,
                         &eof_pos, &ov_off, &sdev, &sino) == 1);
    EXPECT(tiny[0] == '\0');
    EXPECT(vdir_snapshot(10, dir, sizeof(dir), &is_syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &sdev, &sino) == 1);
    EXPECT(strcmp(dir, "/d") == 0);

    /* Store on unknown fd and under lock contention is a no-op. */
    vdir_store(99, 5, 1, 1, 1, 1);
    g_vdir_word = 0x55;
    vdir_store(10, 5, 1, 1, 1, 1);
    g_vdir_word = 0;
    done = -1;
    emitted = 99;
    EXPECT(vdir_snapshot(10, dir, sizeof(dir), &is_syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &sdev, &sino) == 1);
    EXPECT(done == 0 && emitted == 0);

    vfork_child = 1;
    vdir_store(10, 5, 1, 1, 1, 1);
    vfork_child = 0;
    EXPECT(vdir_snapshot(10, dir, sizeof(dir), &is_syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &sdev, &sino) == 1);
    EXPECT(done == 0 && emitted == 0);
    ENDCASE();
}

static void t_clear_range_afterfork(void)
{
    CASE("clear-range-afterfork");
    setup();
    ufd_dir(5, 1, 5);
    ufd_dir(10, 1, 10);
    ufd_dir(63, 1, 63);
    ufd_dir(65, 1, 65);
    ufd_dir(70, 1, 70);
    EXPECT(vdir_register(5, "/5", 0) == 1);
    EXPECT(vdir_register(10, "/10", 0) == 1);
    EXPECT(vdir_register(63, "/63", 0) == 1);
    EXPECT(vdir_register(65, "/65", 0) == 1);
    EXPECT(vdir_register(70, "/70", 0) == 1);
    EXPECT(slot_count() == 5);
    EXPECT(g_vdir_high_count == 2);
    EXPECT((g_vdir_mask & (1ULL << 63)) != 0);

    vdir_clear_range(5, 10); /* inclusive; 63/65/70 untouched */
    EXPECT(slot_fd_count(5) == 0 && slot_fd_count(10) == 0);
    EXPECT(slot_fd_count(63) == 1 && slot_fd_count(65) == 1);
    EXPECT(slot_fd_count(70) == 1);
    EXPECT(g_vdir_high_count == 2);
    EXPECT((g_vdir_mask & (1ULL << 5)) == 0);
    EXPECT((g_vdir_mask & (1ULL << 10)) == 0);
    EXPECT((g_vdir_mask & (1ULL << 63)) != 0);

    vdir_clear_range(63, 63);
    EXPECT(slot_fd_count(63) == 0);
    EXPECT((g_vdir_mask & (1ULL << 63)) == 0);

    vdir_clear_range(64, 69);
    EXPECT(slot_fd_count(65) == 0);
    EXPECT(slot_fd_count(70) == 1);
    EXPECT(g_vdir_high_count == 1);

    /* Low/high clears update their respective trackers. */
    vdir_clear(-1);
    vdir_clear(5); /* already clear: no change */
    vdir_clear(70);
    EXPECT(g_vdir_high_count == 0);
    EXPECT(slot_count() == 0);

    /* Clear under lock contention does nothing. */
    ufd_dir(6, 1, 6);
    EXPECT(vdir_register(6, "/6", 0) == 1);
    g_vdir_word = 0xdead;
    vdir_clear(6);
    vdir_clear_range(0, 100);
    EXPECT(slot_fd_count(6) == 1);
    g_vdir_word = 0;
    vdir_clear(6);
    EXPECT(slot_count() == 0);

    /* Fork rebuild: dropped half-initialized slots, recomputed mask/count. */
    setup();
    ufd_dir(5, 1, 5);
    ufd_dir(65, 1, 65);
    ufd_dir(66, 1, 66);
    EXPECT(vdir_register(5, "/a", 0) == 1);
    EXPECT(vdir_register(65, "/high", 0) == 1);
    EXPECT(vdir_register(66, "/high2", 0) == 1);
    /* Seed malformed slots (used=1, fd<0 or empty guest). */
    g_vdirs[10].used = 1;
    g_vdirs[10].fd = -1;
    fp_strcpy(g_vdirs[10].guest, "/bad");
    g_vdirs[11].used = 1;
    g_vdirs[11].fd = 7;
    g_vdirs[11].guest[0] = '\0';
    g_vdir_mask = 0xffffffffffffffffULL;
    g_vdir_high_count = 999;
    vdir_after_fork();
    EXPECT(g_vdir_high_count == 2);
    EXPECT((g_vdir_mask & (1ULL << 5)) != 0);
    EXPECT((g_vdir_mask & (1ULL << 7)) == 0);
    EXPECT((g_vdir_mask & ~(1ULL << 5)) == 0);
    EXPECT(g_vdirs[10].used == 0 && g_vdirs[10].fd == -1);
    EXPECT(g_vdirs[10].guest[0] == '\0');
    EXPECT(g_vdirs[11].used == 0 && g_vdirs[11].fd == -1);
    EXPECT(g_vdirs[11].guest[0] == '\0');
    EXPECT(slot_fd_count(5) == 1 && slot_fd_count(65) == 1 &&
           slot_fd_count(66) == 1);
    ENDCASE();
}

static void t_alias_forget(void)
{
    CASE("alias-forget");
    setup();
    ufd_dir(10, 0xaa, 0xbb);
    ufd_dir(11, 0xaa, 0xbb);
    EXPECT(vdir_register(10, "/old", 1) == 1);
    vdir_alias(10, 11);
    EXPECT(slot_fd_count(10) == 1 && slot_fd_count(11) == 1);
    EXPECT((g_vdir_mask & (1ULL << 11)) != 0);
    char guest[FP_PATH_MAX];
    EXPECT(fp_vdir_guest(11, guest, sizeof(guest)) == 1);
    EXPECT(strcmp(guest, "/old") == 0);
    int syn = -1, done = -1, keof = -1;
    uint32_t emitted = 0;
    uint64_t eof_pos = 0, ov_off = 0, dev = 0, ino = 0;
    EXPECT(vdir_snapshot(11, guest, sizeof(guest), &syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &dev, &ino) == 1);
    EXPECT(syn == 1 && dev == 0xaa && ino == 0xbb);

    /* Alias to a new fd with a different (dev,ino) records the new identity. */
    ufd_dir(12, 0xcc, 0xdd);
    vdir_alias(10, 12);
    EXPECT(slot_fd_count(12) == 1);
    EXPECT(fp_vdir_guest(12, guest, sizeof(guest)) == 1);
    EXPECT(strcmp(guest, "/old") == 0);
    EXPECT(vdir_snapshot(12, guest, sizeof(guest), &syn, &done, &keof,
                         &emitted, &eof_pos, &ov_off, &dev, &ino) == 1);
    EXPECT(dev == 0xcc && ino == 0xdd);

    /* Untracked old fd clears the destination slot and registers nothing. */
    ufd_dir(20, 1, 20);
    ufd_dir(21, 1, 21);
    EXPECT(vdir_register(21, "/victim", 0) == 1);
    vdir_alias(20, 21);
    EXPECT(slot_fd_count(21) == 0);

    /* Old slot identity no longer matches fd's object. */
    ufd_dir(22, 5, 6);
    ufd_dir(23, 5, 23);
    EXPECT(vdir_register(22, "/g", 0) == 1);
    ufd_dir(22, 5, 7);
    vdir_alias(22, 23);
    EXPECT(slot_fd_count(23) == 0);

    /* newfd fstat failure clears any existing destination slot. */
    ufd_dir(24, 7, 8);
    ufd_dir(25, 9, 9);
    EXPECT(vdir_register(24, "/g2", 0) == 1);
    EXPECT(vdir_register(25, "/victim2", 0) == 1);
    ufd_gone(25);
    vdir_alias(24, 25);
    EXPECT(slot_fd_count(25) == 0);
    EXPECT(fp_vdir_guest(24, guest, sizeof(guest)) == 1);

    /* Scratch unavailable: destination cleared, source untouched. */
    ufd_dir(30, 11, 30);
    ufd_dir(31, 11, 31);
    EXPECT(vdir_register(30, "/g3", 0) == 1);
    EXPECT(vdir_register(31, "/victim3", 0) == 1);
    scratch_avail = 0;
    vdir_alias(30, 31);
    scratch_avail = 1;
    EXPECT(slot_fd_count(31) == 0);
    EXPECT(fp_vdir_guest(30, guest, sizeof(guest)) == 1);

    /* vfork child leaves everything alone. */
    ufd_dir(32, 12, 32);
    ufd_dir(33, 12, 33);
    EXPECT(vdir_register(32, "/g4", 0) == 1);
    EXPECT(vdir_register(33, "/victim4", 0) == 1);
    vfork_child = 1;
    vdir_alias(32, 33);
    vfork_child = 0;
    EXPECT(slot_fd_count(33) == 1);

    /* guest_fd_forget clears allowlist flags, slot, and fdcache entry. */
    ufd_dir(40, 20, 40);
    EXPECT(vdir_register(40, "/forget", 0) == 1);
    g_dirfd_safe[40] = 1;
    g_vdir_probed[40] = 1;
    drop_dirfd_calls = 0;
    guest_fd_forget(40);
    EXPECT(g_dirfd_safe[40] == 0 && g_vdir_probed[40] == 0);
    EXPECT(slot_fd_count(40) == 0);
    EXPECT(drop_dirfd_calls == 1 && drop_dirfd_last == 40);

    /* fd outside FP_DIRFD_SAFE_SZ must not touch the byte arrays. */
    ufd_dir(5000, 30, 5000);
    EXPECT(vdir_register(5000, "/highfd", 0) == 1);
    EXPECT(g_vdir_high_count == 1);
    drop_dirfd_calls = 0;
    guest_fd_forget(5000);
    EXPECT(slot_fd_count(5000) == 0);
    EXPECT(g_vdir_high_count == 0);
    EXPECT(drop_dirfd_calls == 1 && drop_dirfd_last == 5000);

    drop_dirfd_calls = 0;
    guest_fd_forget(-1);
    EXPECT(drop_dirfd_calls == 0);
    vfork_child = 1;
    guest_fd_forget(40);
    EXPECT(drop_dirfd_calls == 0);
    vfork_child = 0;
    ENDCASE();
}

static void t_eviction(void)
{
    CASE("eviction");
    setup();
    /* Fill all 64 slots with live directories, mixing low and high fds. */
    for (int fd = 10; fd < 74; fd++) {
        ufd_dir(fd, 1, (uint64_t)fd);
        char path[32];
        snprintf(path, sizeof(path), "/d%d", fd);
        EXPECT(vdir_register(fd, path, 0) == 1);
    }
    EXPECT(slot_count() == FP_MAX_VDIRS);
    EXPECT(g_vdir_high_count == 10); /* fds 64..73 */
    EXPECT((g_vdir_mask & (1ULL << 10)) != 0);
    EXPECT((g_vdir_mask & (1ULL << 63)) != 0);

    /* Full table with no dead slots rejects the new registration. */
    ufd_dir(90, 1, 90);
    EXPECT(vdir_register(90, "/n90", 0) == 0);
    EXPECT(slot_count() == FP_MAX_VDIRS);
    EXPECT(slot_fd_count(90) == 0);

    /* Dead via fstat failure. */
    ufd_gone(20);
    ufd_dir(80, 1, 80);
    EXPECT(vdir_register(80, "/n80", 0) == 1);
    EXPECT(slot_count() == FP_MAX_VDIRS);
    EXPECT(slot_fd_count(20) == 0 && slot_fd_count(80) == 1);
    EXPECT((g_vdir_mask & (1ULL << 20)) == 0);
    EXPECT(g_vdir_high_count == 11);

    /* Dead via inode replacement. */
    ufd_dir(30, 1, 999);
    ufd_dir(81, 1, 81);
    EXPECT(vdir_register(81, "/n81", 0) == 1);
    EXPECT(slot_fd_count(30) == 0 && slot_fd_count(81) == 1);
    EXPECT(g_vdir_high_count == 12);

    /* Dead because fd no longer names a directory. */
    ufd_reg(40, 1, 40);
    ufd_dir(82, 1, 82);
    EXPECT(vdir_register(82, "/n82", 0) == 1);
    EXPECT(slot_fd_count(40) == 0 && slot_fd_count(82) == 1);
    EXPECT(g_vdir_high_count == 13);
    ENDCASE();
}

int main(void)
{
    t_has_bind_children();
    t_fd_identity();
    t_register_snapshot_store();
    t_snapshot_edges();
    t_clear_range_afterfork();
    t_alias_forget();
    t_eviction();
    SUMMARY("vdir");
}
