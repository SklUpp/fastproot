/* ro_bind -- split from trap.c (Wave 4, behavior-preserving).
 * Read-only bind registry (dev,ino) plus ro_deny gating and fd->upper resolution.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* Internal to overlay.c (mode-12 identity check); not in the public ABI. */
void fp_overlay_set_fd_identity(int valid, unsigned long dev,
                                unsigned long ino);

long ro_deny(const char *guest) {
    return fp_guest_is_ro_bind(guest) ? -FP_EROFS : 0;
}
long ro_deny_open(const char *guest, int flags) {
    if ((flags & (FP_O_WRONLY | FP_O_RDWR | FP_O_CREAT | FP_O_TRUNC)) == 0)
        return 0;
    return ro_deny(guest);
}

/* Descriptor-scoped metadata calls carry no path; resolve the fd back to its
 * guest name so fchmod/fchownat/utimensat cannot edit a read-only bind. */
#define FP_RO_INO_MAX 1024
/* Fixed-size open-addressing table keyed (dev, ino): linear probing over
 * twice FP_RO_INO_MAX slots (load factor <= 1/2, no tombstones since entries
 * live for the process), no resizing because FP_RO_INO_MAX is the existing
 * fail-closed cap (beyond it only the shared registry is written). */
#define FP_RO_INO_SLOTS (FP_RO_INO_MAX * 2)
struct fp_ro_ino_slot {
    unsigned long dev, ino;
    uint32_t used;
};
static struct fp_ro_ino_slot g_ro_ino[FP_RO_INO_SLOTS];
static uint32_t g_ro_ino_n;
volatile uint64_t g_ro_lock;

static uint32_t ro_ino_hash(unsigned long dev, unsigned long ino) {
    uint64_t h = (uint64_t)dev * 0x9E3779B97F4A7C15ULL ^
                 (uint64_t)ino * 0xC2B2AE3D27D4EB4FULL;
    h ^= h >> 29;
    return (uint32_t)h & (FP_RO_INO_SLOTS - 1);
}

static int ro_ino_lookup_locked(unsigned long dev, unsigned long ino) {
    uint32_t h = ro_ino_hash(dev, ino);
    for (uint32_t i = 0; i < FP_RO_INO_SLOTS; i++) {
        uint32_t idx = (h + i) & (FP_RO_INO_SLOTS - 1);
        if (!g_ro_ino[idx].used) return 0;
        if (g_ro_ino[idx].dev == dev && g_ro_ino[idx].ino == ino)
            return 1;
    }
    return 0;
}

/* Cross-process read-only inode registry.  A descriptor can cross process
 * boundaries (SCM_RIGHTS) or change its pathname after a read-only open; the
 * per-process table alone cannot see that identity.  A small append-only file
 * in tmp_dir keyed by the rootfs + bind configuration is shared by every
 * process of the same runtime instance.  Each record is {dev, ino}; the
 * all-ones record is an overflow sentinel that denies metadata writes
 * fail-closed. */
#define FP_RO_GLOBAL_REC 16UL
#define FP_RO_GLOBAL_MAX 65536UL
/* Open-addressing index (record index + 1) over g_ro_seen, also lazily
 * mmap'd so the no-RO configuration keeps no BSS.  If a second mmap
 * aliases the mirror (unit-test syscall model returns one small buffer for
 * every mmap) the index stays off and lookups/dedup fall back to a linear
 * scan of the mirror. */
#define FP_RO_GLOBAL_SLOTS (FP_RO_GLOBAL_MAX * 2)
static char g_ro_file[FP_PATH_MAX + 80];
static int g_ro_file_on;
static int g_has_ro_binds;
/* In-memory mirror of the registry file, synced incrementally: each
 * sync fstats the file and reads only the records past the consumed
 * offset, so repeat lookups for absent inodes cost one tail read at
 * most instead of a full linear file scan (was O(1 MiB) per call).
 * Records are appended by this and peer processes; the consumed
 * offset only ever advances over bytes actually parsed, and a size
 * shrink (truncation/recreation) resets the mirror.  Own writes are
 * not cached directly: the next sync parses them exactly once, which
 * keeps concurrent appends from being skipped. */
volatile uint64_t g_ro_global_lock;
/* Lazily mmap'd mirror of the registry file (only when any RO bind exists),
 * so the common no-RO configuration does not carry 1 MiB of BSS. */
static uint64_t *g_ro_seen;
static uint32_t *g_ro_hidx;
static uint32_t g_ro_seen_n;
static uint64_t g_ro_scan_off;
static uint64_t g_ro_file_sz;
static int g_ro_sentinel;
static long g_ro_rd_fd = -1;

/* Cached descriptor for incremental registry reads.  It is moved above
 * FP_FD_CACHE_MIN so guest low-fd operations cannot name it, and its
 * (dev, ino) is re-verified before every pread64 so an untracked reuse of
 * the number never feeds foreign bytes into the mirror.  When no high fd
 * can be obtained (RLIMIT too small, dup failed), sync uses an ephemeral
 * open/fstat/pread/close and never caches the low descriptor. */
static uint64_t g_ro_rd_dev;
static uint64_t g_ro_rd_ino;
#define FP_RO_FILE_MAX_SZ ((uint64_t)FP_RO_GLOBAL_MAX * FP_RO_GLOBAL_REC * 4ULL)

struct ro_rd_stat {
    uint64_t dev, ino, sz;
    int size_ok;
};

static int ro_rd_fstat(long fd, struct ro_rd_stat *out) {
    struct fp_stat st;
    if (fp_sc2(FP_NR_fstat, fd, (long)&st) != 0) return 0;
    out->dev = (uint64_t)st.st_dev;
    out->ino = (uint64_t)st.st_ino;
    out->sz = st.st_size > 0 ? (uint64_t)st.st_size : 0;
    out->size_ok = st.st_size >= 0 && out->sz <= FP_RO_FILE_MAX_SZ;
    return 1;
}

/* Close an ephemeral low descriptor only if it still names the registry
 * identity captured at open; a reused number belongs to the guest and must
 * never be closed. */
static void ro_rd_ephemeral_close(long fd, const struct ro_rd_stat *id) {
    struct ro_rd_stat rst;
    if (ro_rd_fstat(fd, &rst) && rst.dev == id->dev && rst.ino == id->ino)
        fp_sc1(FP_NR_close, fd);
}

/* Open the canonical registry path and dup it to >= FP_FD_CACHE_MIN.  The
 * low raw descriptor is closed immediately and never cached. */
static long ro_rd_open(struct ro_rd_stat *id_out) {
    if (!g_cfg || g_cfg->rlim_nofile < FP_FD_CACHE_MIN + FP_FD_CACHE_SZ ||
        fp_in_vfork_child())
        return -1;
    long raw = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_ro_file,
                      FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (raw < 0) return -1;
    long fd = fp_sc3(FP_NR_fcntl, raw, FP_F_DUPFD_CLOEXEC, FP_FD_CACHE_MIN);
    fp_sc1(FP_NR_close, raw);
    if (fd < FP_FD_CACHE_MIN) return -1;
    if (!ro_rd_fstat(fd, id_out)) {
        fp_sc1(FP_NR_close, fd);
        return -1;
    }
    return fd;
}

/* Caller holds g_ro_global_lock (or is single-threaded). */
static long ro_rd_acquire(int *ephemeral, struct ro_rd_stat *id_out) {
    *ephemeral = 0;
    long fd = __atomic_load_n(&g_ro_rd_fd, __ATOMIC_ACQUIRE);
    uint64_t dev = g_ro_rd_dev, ino = g_ro_rd_ino;
    if (fd >= 0) {
        struct ro_rd_stat rst;
        if (ro_rd_fstat(fd, &rst) && rst.dev == dev && rst.ino == ino) {
            *id_out = rst;
            return fd;
        }
        /* Identity lost (untracked close or reuse): drop the cache entry
         * without closing - the guest owns that fd number now. */
        __atomic_store_n(&g_ro_rd_fd, -1, __ATOMIC_RELEASE);
        g_ro_rd_dev = 0;
        g_ro_rd_ino = 0;
    }
    fd = ro_rd_open(id_out);
    if (fd >= 0) {
        g_ro_rd_dev = id_out->dev;
        g_ro_rd_ino = id_out->ino;
        __atomic_store_n(&g_ro_rd_fd, fd, __ATOMIC_RELEASE);
        return fd;
    }
    /* Ephemeral low fd: capture dev/ino/size at open, never cache the
     * number, and close it only after re-verifying the captured identity. */
    *ephemeral = 1;
    fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_ro_file,
                FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (!ro_rd_fstat(fd, id_out)) {
        /* Cannot establish identity: leak the number rather than close a
         * descriptor that may already belong to the guest. */
        return -1;
    }
    return fd;
}

void ro_rd_fd_replaced(long fd) {
    if (fd >= 0 && __atomic_load_n(&g_ro_rd_fd, __ATOMIC_RELAXED) == fd) {
        __atomic_store_n(&g_ro_rd_fd, -1, __ATOMIC_RELEASE);
        g_ro_rd_dev = 0;
        g_ro_rd_ino = 0;
    }
}

void ro_rd_fd_replaced_range(long first, long last) {
    long fd = __atomic_load_n(&g_ro_rd_fd, __ATOMIC_RELAXED);
    if (fd >= 0 && fd >= first && fd <= last) {
        __atomic_store_n(&g_ro_rd_fd, -1, __ATOMIC_RELEASE);
        g_ro_rd_dev = 0;
        g_ro_rd_ino = 0;
    }
}

static uint32_t ro_global_hash(uint64_t dev, uint64_t ino) {
    uint64_t h = dev * 0x9E3779B97F4A7C15ULL ^
                 ino * 0xC2B2AE3D27D4EB4FULL;
    h ^= h >> 29;
    return (uint32_t)h & (uint32_t)(FP_RO_GLOBAL_SLOTS - 1);
}

static void ro_global_seen_clear(void) {
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    g_ro_sentinel = 0;
    if (g_ro_hidx)
        fp_memset(g_ro_hidx, 0, FP_RO_GLOBAL_SLOTS * sizeof(uint32_t));
}

static int ro_global_seen_has(uint64_t dev, uint64_t ino) {
    if (g_ro_hidx) {
        uint32_t h = ro_global_hash(dev, ino);
        for (uint32_t i = 0; i < FP_RO_GLOBAL_SLOTS; i++) {
            uint32_t slot =
                g_ro_hidx[((uint32_t)h + i) & (uint32_t)(FP_RO_GLOBAL_SLOTS - 1)];
            if (!slot) return 0;
            uint32_t idx = slot - 1;
            if (idx >= g_ro_seen_n) continue;
            if (g_ro_seen[2 * (size_t)idx] == dev &&
                g_ro_seen[2 * (size_t)idx + 1] == ino)
                return 1;
        }
        return 0;
    }
    for (uint32_t i = 0; i < g_ro_seen_n; i++)
        if (g_ro_seen[2 * i] == dev && g_ro_seen[2 * i + 1] == ino)
            return 1;
    return 0;
}

static void ro_global_seen_add(uint64_t dev, uint64_t ino) {
    if (g_ro_seen_n >= FP_RO_GLOBAL_MAX) {
        /* Mirror capacity reached: fail closed instead of silently
         * dropping the tail of the registry. */
        g_ro_sentinel = 1;
        return;
    }
    uint32_t idx = g_ro_seen_n++;
    g_ro_seen[2 * (size_t)idx] = dev;
    g_ro_seen[2 * (size_t)idx + 1] = ino;
    if (g_ro_hidx) {
        uint32_t h = ro_global_hash(dev, ino);
        for (uint32_t i = 0; i < FP_RO_GLOBAL_SLOTS; i++) {
            uint32_t pos =
                ((uint32_t)h + i) & (uint32_t)(FP_RO_GLOBAL_SLOTS - 1);
            if (!g_ro_hidx[pos]) {
                g_ro_hidx[pos] = idx + 1;
                break;
            }
        }
    }
}

void fp_ro_registry_init(void) {
    g_ro_file[0] = '\0';
    g_ro_file_on = 0;
    g_has_ro_binds = 0;
    if (g_ro_rd_fd >= 0) {
        struct ro_rd_stat rst;
        if (ro_rd_fstat(g_ro_rd_fd, &rst) && rst.dev == g_ro_rd_dev &&
            rst.ino == g_ro_rd_ino)
            fp_sc1(FP_NR_close, g_ro_rd_fd);
        g_ro_rd_fd = -1;
        g_ro_rd_dev = 0;
        g_ro_rd_ino = 0;
    }
    if (g_cfg) {
        uint32_t nb = g_cfg->nbinds;
        for (uint32_t i = 0; i < nb && i < FP_MAX_BINDS; i++)
            if (g_cfg->binds[i].ro) g_has_ro_binds = 1;
    }
    if (!g_cfg || !g_cfg->tmp_dir[0] || !g_cfg->rootfs[0])
        return;
    uint64_t h = 1469598103934665603ULL;
#define FP_RO_MIX_BYTE(c) do { h ^= (uint8_t)(c); h *= 1099511628211ULL; } while (0)
    for (const char *q = g_cfg->rootfs; *q; q++) FP_RO_MIX_BYTE(*q);
    FP_RO_MIX_BYTE(0);
    uint32_t nb = g_cfg->nbinds;
    int any_ro = g_has_ro_binds;
    for (uint32_t i = 0; i < nb && i < FP_MAX_BINDS; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (b->ro) any_ro = 1;
        for (const char *q = b->host; *q; q++) FP_RO_MIX_BYTE(*q);
        FP_RO_MIX_BYTE(1);
        for (const char *q = b->guest; *q; q++) FP_RO_MIX_BYTE(*q);
        FP_RO_MIX_BYTE(b->ro ? 2 : 3);
    }
#undef FP_RO_MIX_BYTE
    const char *ro_rt = g_cfg->rt_dir[0] ? g_cfg->rt_dir : g_cfg->tmp_dir;
    fp_snprintf(g_ro_file, sizeof(g_ro_file), "%s/.fp-ro-%016lx",
                ro_rt, (unsigned long)h);
    /* Without any RO bind no inode can ever enter the registry, so the
     * per-mutation file scan in fd_guest_ro is pure overhead: keep the
     * registry completely off in that configuration. */
    g_ro_file_on = any_ro;
    ro_global_seen_clear();
    g_ro_file_sz = 0;
    if (any_ro && !g_ro_seen) {
        long p = fp_sc6(FP_NR_mmap, 0,
                        (long)(2 * FP_RO_GLOBAL_MAX * sizeof(uint64_t)),
                        FP_PROT_READ | FP_PROT_WRITE,
                        FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        if (p > 0)
            g_ro_seen = (uint64_t *)p;
    }
    if (any_ro && g_ro_seen && !g_ro_hidx) {
        long p = fp_sc6(FP_NR_mmap, 0,
                        (long)(FP_RO_GLOBAL_SLOTS * sizeof(uint32_t)),
                        FP_PROT_READ | FP_PROT_WRITE,
                        FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        if (p > 0 && (uint64_t *)p != g_ro_seen)
            g_ro_hidx = (uint32_t *)p;
    }
}

/* Called in the single-threaded fork child after g_ro_global_lock was
 * cleared: a fork that interrupted ro_global_sync() in the parent may have
 * copied a half-updated cursor/mirror, so restart the tail scan from the
 * file start instead of appending on top of possibly duplicated records. */
void ro_global_after_fork(void) {
    g_ro_seen_n = 0;
    g_ro_scan_off = 0;
    if (g_ro_hidx)
        fp_memset(g_ro_hidx, 0, FP_RO_GLOBAL_SLOTS * sizeof(uint32_t));
}

static void ro_global_sync(void) {
    if (!g_ro_file_on || !g_ro_seen) return;
    int ephemeral = 0;
    struct ro_rd_stat id;
    long fd = ro_rd_acquire(&ephemeral, &id);
    if (fd < 0) return;
    struct ro_rd_stat rst;
    if (!ro_rd_fstat(fd, &rst) || !rst.size_ok || !id.size_ok ||
        rst.dev != id.dev || rst.ino != id.ino) {
        if (ephemeral) ro_rd_ephemeral_close(fd, &id);
        return;
    }
    uint64_t sz = rst.sz;
    if (sz < g_ro_scan_off) {
        /* Truncated/recreated by a peer: drop the stale mirror. */
        ro_global_seen_clear();
    }
    g_ro_file_sz = sz;
    char buf[512];
    int reopens = 0;
    while (g_ro_scan_off < sz) {
        uint64_t remaining = sz - g_ro_scan_off;
        /* Slow peer mid-append: wait for a whole record instead of
         * re-reading a partial tail forever. */
        if (remaining < FP_RO_GLOBAL_REC) break;
        /* Verify the descriptor before every pread64: a tracked guest
         * close/dup3/close_range invalidates the cache and the identity
         * check catches untracked fd-number reuse. */
        if (!ro_rd_fstat(fd, &rst) || !rst.size_ok ||
            rst.dev != id.dev || rst.ino != id.ino) {
            if (ephemeral) {
                /* Reused number may belong to the guest: close only if
                 * re-verification still proves the captured identity. */
                ro_rd_ephemeral_close(fd, &id);
                return;
            }
            __atomic_store_n(&g_ro_rd_fd, -1, __ATOMIC_RELEASE);
            g_ro_rd_dev = 0;
            g_ro_rd_ino = 0;
            if (++reopens > 2) return;
            fd = ro_rd_acquire(&ephemeral, &id);
            if (fd < 0) return;
            if (!ro_rd_fstat(fd, &rst) || !rst.size_ok || !id.size_ok ||
                rst.dev != id.dev || rst.ino != id.ino) {
                if (ephemeral) ro_rd_ephemeral_close(fd, &id);
                return;
            }
            if (rst.sz < g_ro_scan_off) ro_global_seen_clear();
            g_ro_file_sz = rst.sz;
            sz = rst.sz;
            continue;
        }
        uint64_t want = remaining;
        if (want > sizeof(buf)) want = sizeof(buf);
        long n = fp_sc4(FP_NR_pread64, fd, (long)buf, (long)want,
                        (long)g_ro_scan_off);
        if (n <= 0) break;
        size_t recs = (size_t)n / FP_RO_GLOBAL_REC;
        for (size_t i = 0; i < recs; i++) {
            uint64_t rec[2];
            fp_memcpy(rec, buf + i * FP_RO_GLOBAL_REC, sizeof(rec));
            if (rec[0] == ~(uint64_t)0 && rec[1] == ~(uint64_t)0) {
                g_ro_sentinel = 1;
            } else if (!ro_global_seen_has(rec[0], rec[1])) {
                ro_global_seen_add(rec[0], rec[1]);
            }
        }
        /* Advance over whole records only: a partial tail record (peer
         * crashed mid-write) is re-read once completed. */
        g_ro_scan_off += (uint64_t)recs * FP_RO_GLOBAL_REC;
        /* Short read with no whole record (or a sub-record tail) must not
         * re-read the same offset forever. */
        if (recs == 0 || n < (long)want) break;
    }
    if (ephemeral) ro_rd_ephemeral_close(fd, &id);
}

/* Caller holds g_ro_global_lock. */
static int ro_global_has_stat_locked(uint64_t dev, uint64_t ino) {
    ro_global_sync();
    if (g_ro_sentinel) return 1;
    return ro_global_seen_has(dev, ino);
}

static int ro_global_has_stat(uint64_t dev, uint64_t ino) {
    if (!g_ro_file_on) return 0;
    if (!g_ro_seen) return 1; /* mirror unavailable: fail closed */
    if (!tid_lock_acquire(&g_ro_global_lock, fp_thread_token()))
        return 1; /* concurrent holder interrupted by our signal: fail closed */
    int r = ro_global_has_stat_locked(dev, ino);
    tid_lock_release(&g_ro_global_lock);
    return r;
}

static void ro_global_write_rec(uint64_t dev, uint64_t ino) {
    if (!g_ro_file_on) return;
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_ro_file,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_APPEND | FP_O_CLOEXEC, 0600);
    if (fd < 0) return;
    uint64_t rec[2] = { dev, ino };
    if (fp_sc3(FP_NR_write, fd, (long)rec, (long)sizeof(rec)) ==
        (long)sizeof(rec))
        g_ro_file_sz += sizeof(rec);
    fp_sc1(FP_NR_close, fd);
}

static void ro_global_add_stat(uint64_t dev, uint64_t ino) {
    if (!g_ro_file_on || !g_ro_seen) return;
    if (!tid_lock_acquire(&g_ro_global_lock, fp_thread_token()))
        return;
    if (!ro_global_has_stat_locked(dev, ino)) {
        if (g_ro_seen_n >= FP_RO_GLOBAL_MAX ||
            g_ro_file_sz >= FP_RO_GLOBAL_MAX * FP_RO_GLOBAL_REC) {
            /* Bound growth; once full, publish the all-ones sentinel
             * once and fail closed for every later writer. */
            if (!g_ro_sentinel) {
                g_ro_sentinel = 1;
                ro_global_write_rec(~(uint64_t)0, ~(uint64_t)0);
            }
        } else {
            ro_global_write_rec(dev, ino);
        }
    }
    tid_lock_release(&g_ro_global_lock);
}

static int ro_ino_has_stat(const struct fp_stat *st) {
    if (!tid_lock_acquire(&g_ro_lock, fp_thread_token()))
        return 1; /* fail closed on self re-entry/contention */
    int found = g_ro_ino_n != 0 &&
                ro_ino_lookup_locked(st->st_dev, st->st_ino);
    tid_lock_release(&g_ro_lock);
    return found;
}

int ro_ino_has(long fd) {
    struct fp_stat st;
    if (fp_sc2(FP_NR_fstat, fd, (long)&st) != 0)
        return 0;
    return ro_ino_has_stat(&st);
}

void ro_ino_add(long fd) {
    struct fp_stat st;
    if (fp_sc2(FP_NR_fstat, fd, (long)&st) != 0)
        return;
    int added = 0;
    if (!tid_lock_acquire(&g_ro_lock, fp_thread_token())) {
        ro_global_add_stat(st.st_dev, st.st_ino);
        return;
    }
    uint32_t h = ro_ino_hash(st.st_dev, st.st_ino);
    uint32_t empty = (uint32_t)-1;
    int dup = 0;
    for (uint32_t i = 0; i < FP_RO_INO_SLOTS; i++) {
        uint32_t idx = (h + i) & (FP_RO_INO_SLOTS - 1);
        if (!g_ro_ino[idx].used) {
            empty = idx;
            break;
        }
        if (g_ro_ino[idx].dev == st.st_dev && g_ro_ino[idx].ino == st.st_ino) {
            /* repeated opens of one inode must not evict others */
            dup = 1;
            break;
        }
    }
    if (!dup) {
        if (g_ro_ino_n < FP_RO_INO_MAX && empty != (uint32_t)-1) {
            g_ro_ino[empty].dev = st.st_dev;
            g_ro_ino[empty].ino = st.st_ino;
            g_ro_ino[empty].used = 1;
            g_ro_ino_n++;
        }
        added = 1;
    }
    tid_lock_release(&g_ro_lock);
    if (added)
        ro_global_add_stat(st.st_dev, st.st_ino);
}

/* fd-based mutations must never touch overlay_lower through a plain
 * O_RDONLY descriptor: resolve the fd, and when it names a lower object
 * copy it up (mode 1) and hand the caller the upper host path in
 * s->host1.  Returns 1 on a copy-up hit, 2 when the copied-up object is
 * a symlink (host1 names the upper symlink; callers must not follow),
 * 0 when the fd is not a lower object (caller proceeds on the fd
 * itself), <0 errno (fail closed:
 * do not fall through to the raw fd).  Callers run fd_guest_ro first
 * with the same scratch, so a NULL scratch needs no extra guard here. */
int fd_overlay_upper_path(long fd, FpScratch *s, int allow_path) {
    if (!g_cfg->overlay_lower[0] || fd < 0 || !s) return 0;
    /* This mapping supersedes any earlier mode-12 result on the thread:
     * ov>=1 consumers must not fall back to a stale detached temp. */
    fp_overlay_tmp_detached_clear();
    /* O_PATH descriptors: the native fd syscalls have their own kernel
     * semantics (EBADF for fchmod/fsetxattr, EOPNOTSUPP for fchmodat2)
     * that a path translation would silently bypass, so fd-only callers
     * (allow_path=0) stay native.  Path-translating callers
     * (fchownat/utimensat/linkat) still need copy-up protection; an
     * O_PATH symlink must come back as 2 so the caller applies its
     * operation to the upper symlink itself (AT_SYMLINK_NOFOLLOW),
     * never to the readlink target. */
    int is_link = 0;
    long fl = fp_sc3(FP_NR_fcntl, fd, FP_F_GETFL, 0);
    if (fl >= 0 && (fl & FP_O_PATH)) {
        if (!allow_path) return 0;
        struct fp_stat fst;
        if (fp_sc2(FP_NR_fstat, fd, (long)&fst) == 0 && FP_S_ISLNK(fst.st_mode))
            is_link = 1;
    }
    char link[64];
    fp_snprintf(link, sizeof(link), "/proc/self/fd/%ld", fd);
    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)link,
                    (long)s->host1, FP_PATH_MAX - 1);
    if (n <= 0 || n >= FP_PATH_MAX) return 0;
    s->host1[n] = '\0';
    /* "path (deleted)": mutating an unlinked inode cannot hurt the
     * lower tree, and linkat may legitimately resurrect it. */
    if (n > 10 && fp_strcmp(s->host1 + n - 10, " (deleted)") == 0) return 0;
    size_t llen = fp_strlen(g_cfg->overlay_lower);
    if (fp_strncmp(s->host1, g_cfg->overlay_lower, llen) != 0) return 0;
    if (s->host1[llen] != '\0' && s->host1[llen] != '/') return 0;
    if (s->host1[llen] == '\0') {
        /* The lower root itself: mutations apply to the upper root. */
        fp_strcpy(s->host1, g_cfg->rootfs);
        s->guest1[0] = '/';
        s->guest1[1] = '\0';
        return 1;
    }
    fp_memcpy(s->guest1, s->host1 + llen, (size_t)n - llen + 1);
    struct fp_stat idst;
    int idok = fp_sc2(FP_NR_fstat, fd, (long)&idst) == 0;
    int saved = fp_overlay_mode();
    /* Mode 12: fd-based metadata mutation on a lower-backed descriptor.
     * overlay.c copies up only a genuine copy-up of this fd's inode and
     * uses a detached temp when the name was removed or replaced. */
    fp_overlay_set_write(FP_OV_MODE_FD_MUTATE);
    fp_overlay_set_fd_identity(idok ? 1 : 0,
                               idok ? (unsigned long)idst.st_dev : 0,
                               idok ? (unsigned long)idst.st_ino : 0);
    int rc = fp_overlay_map_guest(s->guest1, s->host1, s);
    fp_overlay_set_write(saved);
    if (rc < 0) return rc;
    return rc == 1 ? (is_link ? 2 : 1) : 0;
}

int fd_guest_ro(long fd, FpScratch *s) {
    if (fd < 0)
        return 0;
    if (!s)
        return 1; /* fail closed: never mutate when scratch is exhausted */
    if (!g_has_ro_binds)
        return 0; /* no read-only bind exists: nothing to deny */
    if (g_ro_ino_n != 0 || g_ro_file_on) {
        struct fp_stat st;
        if (fp_sc2(FP_NR_fstat, fd, (long)&st) == 0) {
            if (g_ro_ino_n != 0 && ro_ino_has_stat(&st))
                return 1;
            if (g_ro_file_on &&
                ro_global_has_stat(st.st_dev, st.st_ino))
                return 1;
        }
    }
    char link[64];
    fp_snprintf(link, sizeof(link), "/proc/self/fd/%ld", fd);
    long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)link,
                    (long)s->host1, FP_PATH_MAX - 1);
    if (n <= 0 || n >= FP_PATH_MAX)
        return 0;
    s->host1[n] = '\0';
    if (fp_host_is_ro_prefix(s->host1))
        return 1;
    if (fp_detranslate_path(s->host1, s->guest1) < 0)
        return 0;
    return fp_guest_is_ro_bind(s->guest1);
}
