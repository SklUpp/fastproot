/* Logic-level unit tests for src/dac.c.
 *
 * src/dac.c is #included so the static refcount helpers are driven directly
 * against a small in-memory node/inode table and a fake syscall gate.
 * Covered: capability-override eligibility boundaries, refcounted widen
 * allocate/reuse/exhaustion/restore semantics, the legacy widen/restore
 * pairing, transient chmod failure retry, and the open/unlink wrapper
 * pairing.  The remaining override wrappers (rename/symlink/mknod/link/l2s)
 * share dac_parent_widen + dac_parent_restore_w and are exercised by the
 * integration suites.
 */
#include "unit.h"
#include "stubs.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../../src/dac.c"

/* ---- module doubles normally provided by path.c / l2s.c / scratch.c ---- */
static int fake_ro_bind;
static int fake_ro_prefix;

int fp_guest_is_ro_bind(const char *guest)
{
    (void)guest;
    return fake_ro_bind;
}

int fp_host_is_ro_prefix(const char *host)
{
    (void)host;
    return fake_ro_prefix;
}

int l2s_convert_and_link(FpScratch *s)
{
    (void)s;
    return -1;
}

uint32_t fp_thread_token(void)
{
    return 1U;
}

/* Single-process lock primitives with the production word semantics. */
int tid_lock_acquire(volatile uint64_t *word, uint32_t tid)
{
    uint64_t s = __atomic_load_n(word, __ATOMIC_RELAXED);
    if (s & 1U)
        return 0;
    uint64_t want = ((uint64_t)tid << 32) | (uint64_t)((uint32_t)s + 1U);
    return __atomic_compare_exchange_n(word, &s, want, 0, __ATOMIC_ACQUIRE,
                                       __ATOMIC_RELAXED);
}

void tid_lock_release(volatile uint64_t *word)
{
    uint64_t s = __atomic_load_n(word, __ATOMIC_RELAXED);
    __atomic_store_n(word, (uint64_t)(((uint32_t)s + 1U) & ~1U),
                     __ATOMIC_RELEASE);
}

/* ---- fake filesystem nodes ---- */
#define DAC_TEST_NODES 16
struct DacNode {
    int used;
    char path[512];
    uint64_t dev;
    uint64_t ino;
    unsigned int mode;
};
static struct DacNode dac_nodes[DAC_TEST_NODES];

static struct DacNode *dac_node_find(const char *path)
{
    for (int i = 0; i < DAC_TEST_NODES; i++) {
        if (dac_nodes[i].used && strcmp(dac_nodes[i].path, path) == 0)
            return &dac_nodes[i];
    }
    return NULL;
}

static struct DacNode *dac_node_add(const char *path, uint64_t dev,
                                    uint64_t ino, unsigned int mode)
{
    struct DacNode *n = dac_node_find(path);
    if (!n) {
        for (int i = 0; i < DAC_TEST_NODES; i++) {
            if (!dac_nodes[i].used) {
                n = &dac_nodes[i];
                break;
            }
        }
    }
    if (!n)
        return NULL;
    n->used = 1;
    snprintf(n->path, sizeof(n->path), "%s", path);
    n->dev = dev;
    n->ino = ino;
    n->mode = mode;
    return n;
}

static int dac_mode_of(const char *path)
{
    struct DacNode *n = dac_node_find(path);
    return n ? (int)(n->mode & 07777U) : -1;
}

/* ---- gate / observation state ---- */
static int fchmod_attempts;
static int fchmod_fail_next;
static unsigned int fchmod_modes[128];
static int fchmod_mode_n;
static int open_calls;
static char open_last_path[512];
static long open_ret;
static int unlink_calls;
static char unlink_last_path[512];
static int dac_unexpected_calls;

static long dac_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                     long nr);

static void dac_reset(void)
{
    stubs_reset_cfg();
    g_fp_gate = dac_gate;
    memset(g_dac_slots, 0, sizeof(g_dac_slots));
    g_dac_word = 0;
    memset(dac_nodes, 0, sizeof(dac_nodes));
    fake_ro_bind = 0;
    fake_ro_prefix = 0;
    fchmod_attempts = 0;
    fchmod_fail_next = 0;
    memset(fchmod_modes, 0, sizeof(fchmod_modes));
    fchmod_mode_n = 0;
    open_calls = 0;
    open_last_path[0] = '\0';
    open_ret = 77;
    unlink_calls = 0;
    unlink_last_path[0] = '\0';
    dac_unexpected_calls = 0;
}

static void dac_eligible_setup(void)
{
    dac_reset();
    g_cfg->fake_id0 = 1;
    snprintf(g_cfg->rootfs, sizeof(g_cfg->rootfs), "%s", "/host/root");
    g_state.euid = 0;
    g_state.fsuid = 0;
}

static long dac_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                     long nr)
{
    (void)a3;
    (void)a4;
    (void)a5;
    switch (nr) {
    case FP_NR_gettid:
        return 4242;
    case FP_NR_newfstatat: {
        if (a0 != FP_AT_FDCWD)
            return -FP_EBADF;
        struct DacNode *n = dac_node_find((const char *)a1);
        if (!n)
            return -FP_ENOENT;
        struct fp_stat *st = (struct fp_stat *)a2;
        memset(st, 0, sizeof(*st));
        st->st_dev = n->dev;
        st->st_ino = n->ino;
        st->st_mode = n->mode;
        return 0;
    }
    case FP_NR_fchmodat: {
        unsigned int mode = (unsigned int)a2 & 07777U;
        fchmod_attempts++;
        if (fchmod_mode_n < 128)
            fchmod_modes[fchmod_mode_n++] = mode;
        if (fchmod_fail_next > 0) {
            fchmod_fail_next--;
            return -FP_EACCES;
        }
        struct DacNode *n = dac_node_find((const char *)a1);
        if (!n)
            return -FP_ENOENT;
        n->mode = (n->mode & ~07777U) | mode;
        return 0;
    }
    case FP_NR_openat:
        open_calls++;
        snprintf(open_last_path, sizeof(open_last_path), "%s",
                 (const char *)a1);
        return open_ret;
    case FP_NR_openat2:
        return -FP_ENOSYS;
    case FP_NR_unlinkat:
        unlink_calls++;
        snprintf(unlink_last_path, sizeof(unlink_last_path), "%s",
                 (const char *)a1);
        return 0;
    default:
        dac_unexpected_calls++;
        return -FP_ENOSYS;
    }
}

static void t_eligible(void)
{
    CASE("override-eligible-boundaries");
    dac_reset();
    g_cfg->fake_id0 = 1;
    snprintf(g_cfg->rootfs, sizeof(g_cfg->rootfs), "%s", "/host/root");
    g_state.euid = 0;
    g_state.fsuid = 0;

    EXPECT(dac_override_eligible("/host/root/a", "/a") == 1);
    EXPECT(dac_override_eligible("/host/root", "/") == 1);
    EXPECT(dac_override_eligible("/host/root2/a", "/a") == 0);
    EXPECT(dac_override_eligible("/other/a", "/a") == 0);
    EXPECT(dac_override_eligible("/host/root/proc", "/proc") == 0);
    EXPECT(dac_override_eligible("/host/root/proc/x", "/proc/x") == 0);
    EXPECT(dac_override_eligible("/host/root/sys", "/sys") == 0);
    EXPECT(dac_override_eligible("/host/root/dev", "/dev") == 0);
    EXPECT(dac_override_eligible("/host/root/procx", "/procx") == 1);
    EXPECT(dac_override_eligible("/host/root/devx", "/devx") == 1);
    EXPECT(dac_override_eligible("relative", "/a") == 0);
    EXPECT(dac_override_eligible("/host/root/a", "relative") == 0);
    EXPECT(dac_override_eligible(NULL, "/a") == 0);
    EXPECT(dac_override_eligible("/host/root/a", NULL) == 0);

    fake_ro_bind = 1;
    EXPECT(dac_override_eligible("/host/root/a", "/a") == 0);
    fake_ro_bind = 0;
    fake_ro_prefix = 1;
    EXPECT(dac_override_eligible("/host/root/a", "/a") == 0);
    fake_ro_prefix = 0;

    g_cfg->fake_id0 = 0;
    EXPECT(dac_override_eligible("/host/root/a", "/a") == 0);
    g_cfg->fake_id0 = 1;
    g_state.euid = 1000;
    EXPECT(dac_override_eligible("/host/root/a", "/a") == 0);
    g_state.euid = 0;
    g_state.fsuid = 1000;
    EXPECT(dac_override_eligible("/host/root/a", "/a") == 0);
    g_state.fsuid = 0;

    snprintf(g_cfg->overlay_lower, sizeof(g_cfg->overlay_lower), "%s",
             "/host/root/low");
    EXPECT(dac_override_eligible("/host/root/low", "/low") == 0);
    EXPECT(dac_override_eligible("/host/root/low/x", "/low/x") == 0);
    EXPECT(dac_override_eligible("/host/root/lower/x", "/lower/x") == 1);
    g_cfg->overlay_lower[0] = '\0';

    g_cfg->rootfs[0] = '\0';
    EXPECT(dac_override_eligible("/host/root/a", "/a") == 0);
    snprintf(g_cfg->rootfs, sizeof(g_cfg->rootfs), "%s", "/host/root");

    FpConfig *saved = g_cfg;
    g_cfg = NULL;
    EXPECT(dac_override_eligible("/host/root/a", "/a") == 0);
    g_cfg = saved;
    ENDCASE();
}

static void t_refcount_slots(void)
{
    uint64_t dev = 0, ino = 0;
    CASE("widen-refcount-and-restore");
    {
    dac_eligible_setup();
    dac_node_add("/f", 1, 10, FP_S_IFREG | 0555);

    EXPECT(dac_widen_ref("/f", 0300, &dev, &ino) == 1);
    EXPECT(dev == 1 && ino == 10);
    EXPECT(g_dac_slots[0].used == 1);
    EXPECT(g_dac_slots[0].dev == 1 && g_dac_slots[0].ino == 10);
    EXPECT(g_dac_slots[0].orig == 0555 && g_dac_slots[0].refs == 1);
    EXPECT(fchmod_attempts == 1 && fchmod_modes[0] == 0755);
    EXPECT(dac_mode_of("/f") == 0755);

    EXPECT(dac_widen_ref("/f", 0300, &dev, &ino) == 1);
    EXPECT(g_dac_slots[0].refs == 2);
    EXPECT(fchmod_attempts == 1);

    dac_widen_unref_id(1, 10, "/f");
    EXPECT(g_dac_slots[0].used == 1 && g_dac_slots[0].refs == 1);
    EXPECT(fchmod_attempts == 1 && dac_mode_of("/f") == 0755);

    dac_widen_unref_id(1, 10, "/f");
    EXPECT(g_dac_slots[0].used == 0);
    EXPECT(fchmod_attempts == 2 && fchmod_modes[1] == 0555);
    EXPECT(dac_mode_of("/f") == 0555);

    /* Double drop of an already-restored identity is a no-op. */
    dac_widen_unref_id(1, 10, "/f");
    EXPECT(fchmod_attempts == 2);

    EXPECT(dac_widen_ref("/f", 0300, &dev, &ino) == 1);
    EXPECT(g_dac_slots[0].used == 1 && g_dac_slots[0].refs == 1);
    EXPECT(g_dac_slots[0].orig == 0555);
    EXPECT(fchmod_attempts == 3 && fchmod_modes[2] == 0755);
    dac_widen_unref_id(dev, ino, "/f");
    EXPECT(fchmod_attempts == 4 && fchmod_modes[3] == 0555);
    EXPECT(dac_mode_of("/f") == 0555);
    }
    ENDCASE();

    CASE("widen-disjoint-bits");
    {
    dac_eligible_setup();
    dac_node_add("/f", 2, 20, FP_S_IFREG | 0400);
    EXPECT(dac_widen_ref("/f", 0200, &dev, &ino) == 1);
    EXPECT(g_dac_slots[0].orig == 0400 && g_dac_slots[0].refs == 1);
    EXPECT(dac_mode_of("/f") == 0600);
    EXPECT(dac_widen_ref("/f", 0100, &dev, &ino) == 1);
    EXPECT(g_dac_slots[0].orig == 0400 && g_dac_slots[0].refs == 2);
    EXPECT(dac_mode_of("/f") == 0700);
    EXPECT(fchmod_attempts == 2 && fchmod_modes[1] == 0700);
    dac_widen_unref_id(2, 20, "/f");
    EXPECT(g_dac_slots[0].refs == 1 && fchmod_attempts == 2);
    dac_widen_unref_id(2, 20, "/f");
    EXPECT(!g_dac_slots[0].used && fchmod_attempts == 3);
    EXPECT(fchmod_modes[2] == 0400 && dac_mode_of("/f") == 0400);
    }
    ENDCASE();

    CASE("widen-chmod-failure-retry");
    {
    dac_eligible_setup();
    dac_node_add("/f", 3, 30, FP_S_IFREG | 0555);
    fchmod_fail_next = 1;
    EXPECT(dac_widen_ref("/f", 0300, &dev, &ino) == 1);
    EXPECT(fchmod_attempts == 2);
    EXPECT(fchmod_modes[0] == 0755 && fchmod_modes[1] == 0755);
    EXPECT(g_dac_slots[0].used == 1 && g_dac_slots[0].refs == 1);
    EXPECT(g_dac_slots[0].orig == 0555);
    EXPECT(dac_mode_of("/f") == 0755);
    dac_widen_unref_id(dev, ino, "/f");
    EXPECT(fchmod_attempts == 3 && fchmod_modes[2] == 0555);
    EXPECT(dac_mode_of("/f") == 0555);
    }
    ENDCASE();
}

static void fill_slots(uint64_t ino_base)
{
    dac_node_add("/same", 9, ino_base, FP_S_IFREG | 0555);
    for (int i = 0; i < FP_DAC_SLOTS; i++) {
        struct DacNode *n = dac_node_find("/same");
        n->ino = ino_base + (uint64_t)i;
        n->mode = FP_S_IFREG | 0555;
        uint64_t dev = 0, ino = 0;
        EXPECT(dac_widen_ref("/same", 0300, &dev, &ino) == 1);
        EXPECT(g_dac_slots[i].used == 1);
        EXPECT(g_dac_slots[i].ino == ino_base + (uint64_t)i);
        EXPECT(g_dac_slots[i].refs == 1);
    }
}

static void t_exhaustion_reuse(void)
{
    CASE("slot-exhaustion-and-reuse");
    dac_eligible_setup();
    fill_slots(1000);

    struct DacNode *n = dac_node_find("/same");
    n->ino = 9999;
    n->mode = FP_S_IFREG | 0555;
    uint64_t dev = 0, ino = 0;
    int attempts_before = fchmod_attempts;
    EXPECT(dac_widen_ref("/same", 0300, &dev, &ino) == -1);
    EXPECT(fchmod_attempts == attempts_before);

    /* Full table with the bits already present reports "no widen". */
    n->ino = 9998;
    n->mode = FP_S_IFREG | 0755;
    attempts_before = fchmod_attempts;
    EXPECT(dac_widen_ref("/same", 0300, &dev, &ino) == 0);
    EXPECT(fchmod_attempts == attempts_before);

    dac_widen_unref_id(9, 1005, "/same");
    EXPECT(g_dac_slots[5].used == 0);
    EXPECT(dac_mode_of("/same") == 0555);

    n->ino = 9999;
    n->mode = FP_S_IFREG | 0555;
    EXPECT(dac_widen_ref("/same", 0300, &dev, &ino) == 1);
    EXPECT(g_dac_slots[5].used == 1);
    EXPECT(g_dac_slots[5].ino == 9999 && g_dac_slots[5].orig == 0555);
    EXPECT(g_dac_slots[5].refs == 1);
    EXPECT(dev == 9 && ino == 9999);
    ENDCASE();
}

static void t_parent_pairing(void)
{
    CASE("parent-refcounted-pairing");
    {
    dac_eligible_setup();
    dac_node_add("/t", 2, 500, FP_S_IFDIR | 0555);
    dac_node_add("/t/x", 2, 501, FP_S_IFREG | 0644);
    char parent[64];
    uint32_t orig = 123;
    uint64_t dev = 0, ino = 0;

    int w = dac_parent_widen("/t/x", parent, sizeof(parent), &orig, &dev, &ino);
    EXPECT(w == 2);
    EXPECT(strcmp(parent, "/t") == 0);
    EXPECT(orig == 0555);
    EXPECT(dev == 2 && ino == 500);
    EXPECT(g_dac_slots[0].used == 1 && g_dac_slots[0].refs == 1);
    EXPECT(dac_mode_of("/t") == 0755);
    EXPECT(fchmod_attempts == 1 && fchmod_modes[0] == 0755);

    int w2 = dac_parent_widen("/t/x", parent, sizeof(parent), &orig, &dev, &ino);
    EXPECT(w2 == 2);
    EXPECT(g_dac_slots[0].refs == 2);
    EXPECT(fchmod_attempts == 1);

    dac_parent_restore_w(parent, orig, w2, dev, ino);
    EXPECT(g_dac_slots[0].refs == 1);
    EXPECT(fchmod_attempts == 1);
    EXPECT(dac_mode_of("/t") == 0755);

    dac_parent_restore_w(parent, orig, w, dev, ino);
    EXPECT(g_dac_slots[0].used == 0);
    EXPECT(fchmod_attempts == 2 && fchmod_modes[1] == 0555);
    EXPECT(dac_mode_of("/t") == 0555);

    /* w=0 restore is a no-op; unknown w=2 identity is ignored. */
    dac_parent_restore_w(parent, 0777, 0, 0, 0);
    dac_parent_restore_w(parent, 0777, 2, 12345, 67890);
    EXPECT(fchmod_attempts == 2);
    EXPECT(dac_mode_of("/t") == 0555);
    EXPECT((g_dac_word & 1U) == 0);
    }
    ENDCASE();

    CASE("parent-widen-guards");
    {
    dac_eligible_setup();
    dac_node_add("/t", 2, 500, FP_S_IFDIR | 0555);
    dac_node_add("/nd", 2, 600, FP_S_IFREG | 0555);
    dac_node_add("/", 2, 700, FP_S_IFDIR | 0755);
    char parent[64];
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;

    EXPECT(dac_parent_widen("noslash", parent, sizeof(parent), &orig, &dev,
                            &ino) == 0);
    EXPECT(dac_parent_widen("/missing/x", parent, sizeof(parent), &orig, &dev,
                            &ino) == 0);
    EXPECT(dac_parent_widen("/nd/x", parent, sizeof(parent), &orig, &dev,
                            &ino) == 0);
    EXPECT(dac_parent_widen("/t/x", parent, 2, &orig, &dev, &ino) == 0);
    EXPECT(dac_parent_widen("/x", parent, 1, &orig, &dev, &ino) == 0);
    char p1[2];
    EXPECT(dac_parent_widen("/x", p1, sizeof(p1), &orig, &dev, &ino) == 0);
    EXPECT(strcmp(p1, "/") == 0);
    EXPECT(fchmod_attempts == 0);
    }
    ENDCASE();

    CASE("parent-legacy-widen-and-restore");
    {
    dac_eligible_setup();
    fill_slots(2000);
    dac_node_add("/t", 2, 500, FP_S_IFDIR | 0555);

    char parent[64];
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int before = fchmod_attempts;
    int w = dac_parent_widen("/t/x", parent, sizeof(parent), &orig, &dev, &ino);
    EXPECT(w == 1);
    EXPECT(strcmp(parent, "/t") == 0);
    EXPECT(orig == 0555);
    EXPECT(fchmod_attempts == before + 1);
    EXPECT(fchmod_modes[fchmod_mode_n - 1] == 0755);
    EXPECT(dac_mode_of("/t") == 0755);

    before = fchmod_attempts;
    dac_parent_restore_w(parent, orig, w, dev, ino);
    EXPECT(fchmod_attempts == before + 1);
    EXPECT(fchmod_modes[fchmod_mode_n - 1] == 0555);
    EXPECT(dac_mode_of("/t") == 0555);

    /* Full table but bits already present: no legacy chmod. */
    dac_node_find("/t")->mode = FP_S_IFDIR | 0755;
    before = fchmod_attempts;
    EXPECT(dac_parent_widen("/t/x", parent, sizeof(parent), &orig, &dev,
                            &ino) == 0);
    EXPECT(fchmod_attempts == before);
    dac_parent_restore_w(parent, 0555, 0, 0, 0);
    EXPECT(fchmod_attempts == before);
    }
    ENDCASE();
}

static void t_wrappers(void)
{
    CASE("open-override-pairing");
    dac_eligible_setup();
    dac_node_add("/host/root/f", 4, 400, FP_S_IFREG | 0000);
    static FpScratch s;
    memset(&s, 0, sizeof(s));

    EXPECT(dac_open_override("/host/root/f", "/f", FP_O_RDONLY, 0, NULL,
                             -FP_ENOENT, &s) == -FP_ENOENT);
    EXPECT(fchmod_attempts == 0 && open_calls == 0);

    EXPECT(dac_open_override("/host/root/f", "/f", FP_O_RDONLY | FP_O_PATH, 0,
                             NULL, -FP_EACCES, &s) == -FP_EACCES);
    EXPECT(fchmod_attempts == 0 && open_calls == 0);

    EXPECT(dac_open_override("/other/f", "/f", FP_O_RDONLY, 0, NULL,
                             -FP_EACCES, &s) == -FP_EACCES);
    EXPECT(fchmod_attempts == 0 && open_calls == 0);

    long r = dac_open_override("/host/root/f", "/f", FP_O_RDONLY, 0, NULL,
                               -FP_EACCES, &s);
    EXPECT(r == 77);
    EXPECT(open_calls == 1);
    EXPECT(strcmp(open_last_path, "/host/root/f") == 0);
    EXPECT(fchmod_attempts == 2);
    EXPECT(fchmod_modes[0] == 0400 && fchmod_modes[1] == 0000);
    EXPECT(dac_mode_of("/host/root/f") == 0000);
    EXPECT(g_dac_slots[0].used == 0);
    ENDCASE();

    CASE("unlink-override-pairing");
    dac_eligible_setup();
    dac_node_add("/host/root/d", 5, 500, FP_S_IFDIR | 0555);
    dac_node_add("/host/root/d/f", 5, 501, FP_S_IFREG | 0644);
    static FpScratch u;
    memset(&u, 0, sizeof(u));
    snprintf(u.host1, sizeof(u.host1), "%s", "/host/root/d/f");
    snprintf(u.guest1, sizeof(u.guest1), "%s", "/d/f");

    EXPECT(dac_unlink_override(&u, -FP_ENOENT, 0) == -FP_ENOENT);
    EXPECT(unlink_calls == 0 && fchmod_attempts == 0);

    EXPECT(dac_unlink_override(&u, -FP_EACCES, 0) == 0);
    EXPECT(unlink_calls == 1);
    EXPECT(strcmp(unlink_last_path, "/host/root/d/f") == 0);
    EXPECT(fchmod_attempts == 2);
    EXPECT(fchmod_modes[0] == 0755 && fchmod_modes[1] == 0555);
    EXPECT(dac_mode_of("/host/root/d") == 0555);
    EXPECT(g_dac_slots[0].used == 0);
    EXPECT(dac_unexpected_calls == 0);
    ENDCASE();
}

int main(void)
{
    t_eligible();
    t_refcount_slots();
    t_exhaustion_reuse();
    t_parent_pairing();
    t_wrappers();
    SUMMARY("dac");
}
