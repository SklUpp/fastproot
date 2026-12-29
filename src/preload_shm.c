#include "fp_preload_internal.h"
#include "fp_config.h"
#include "fp_sys.h"

/* ---------- SysV shared memory (ADR 0010) ----------
 * File-backed emulation for guests whose libc links shmget/shmat/shmdt/
 * shmctl (PostgreSQL, X11 MIT-SHM).  Everything lives under the guest's
 * /dev/shm view, which the loader translates to g_cfg->shm_dir/.fp-sysv-<id>
 * (or the user's explicit /dev/shm bind).  Each call goes through the gate
 * so path translation and the runtime temp directory are honoured; no host
 * SysV IPC syscall is ever issued (Android's seccomp kills those).
 *
 * Limits (documented in ADR 0010): 64 live segments and 128 attachments per
 * process; requested attach addresses are ignored; permissions are recorded
 * in IPC_STAT but only 0600 host-file access is enforced; SHM_LOCK,
 * SHM_INFO/IPC_INFO and key collisions modulo 2^31 are unsupported. */
#define FP_SHM_IPC_CREAT   01000
#define FP_SHM_IPC_EXCL    02000
#define FP_SHM_IPC_RMID    0
#define FP_SHM_IPC_SET     1
#define FP_SHM_IPC_STAT    2
#define FP_SHM_SHM_RDONLY  010000
#define FP_SHM_SHM_RND     020000
#define FP_SHM_SHM_REMAP   040000
#define FP_SHM_EIDRM       43

/* aarch64 syscall numbers and flock(2) operations not needed by the rest of
 * the translation layer; raw numbers match asm-generic/unistd.h. */
#define FP_SHM_NR_FLOCK    32
#define FP_SHM_NR_YIELD    124
#define FP_SHM_LOCK_SH     1
#define FP_SHM_LOCK_EX     2
#define FP_SHM_LOCK_NB     4

#define FP_SYSV_MAX_SEGS   64
#define FP_SYSV_MAX_MAPS   128
#define FP_SYSV_PATH_MAX   96
#define FP_SYSV_PATH_PREFIX "/dev/shm/.fp-sysv-"

typedef struct {
    int used;
    int shmid;
    int key;
    int cpid;
    int deleted;
    int nattch;
    unsigned int mode;
    unsigned int uid;
    unsigned int gid;
    unsigned long size;
    long ctime;
} FpShmSeg;

typedef struct {
    void *addr;
    unsigned long len;
    int shmid;
    long lock_fd;   /* separate open() fd holding flock(LOCK_SH) until shmdt */
} FpShmMap;

/* 64-bit generic Linux shmid64_ds (musl and glibc both pass this ABI). */
struct fp_shmid64_ds {
    uint32_t key;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    uint32_t mode;
    uint16_t seq;
    uint16_t pad2;
    uint64_t unused1;
    uint64_t unused2;
    uint64_t segsz;
    long atime;
    long dtime;
    long ctime;
    int cpid;
    int lpid;
    unsigned long nattch;
    unsigned long unused4;
    unsigned long unused5;
};
_Static_assert(sizeof(struct fp_shmid64_ds) == 112, "shmid64_ds layout");

static FpShmSeg g_shm_segs[FP_SYSV_MAX_SEGS];
static FpShmMap g_shm_maps[FP_SYSV_MAX_MAPS];
static unsigned int g_shm_priv_seq;
static unsigned int g_shm_tmp_seq;
/* One process-local lock protects the segment/map tables and the private
 * sequence counter.  Critical sections are tiny and never issue syscalls or
 * call guest code.  The owner word encodes ((pid << 32) | tid) so a lock
 * inherited across fork (owner pid differs from ours) can be stolen instead
 * of wedging the child for the whole yield budget, while a same-thread
 * reentry (owner == self, e.g. from a signal handler) fails immediately.
 * Acquisition stays bounded so a thread killed mid-section cannot hang
 * every later shm call: after a short spin and up to 65536 sched_yield
 * turns the caller gets EBUSY. */
static uint64_t g_shm_lock;

static uint64_t shm_self_owner(void) {
    uint32_t pid = (uint32_t)raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
    uint32_t tid = (uint32_t)raw_sc(FP_NR_gettid, 0, 0, 0, 0, 0, 0);
    if (!pid) pid = 1;
    if (!tid) tid = pid;
    uint64_t owner = ((uint64_t)pid << 32) | tid;
    return owner ? owner : 1ULL;
}

static int shm_lock(void) {
    uint64_t self = shm_self_owner();
    uint32_t self_pid = (uint32_t)(self >> 32);
    for (unsigned attempt = 0; attempt < 64U + 65536U; attempt++) {
        uint64_t cur = __atomic_load_n(&g_shm_lock, __ATOMIC_RELAXED);
        if (cur == 0) {
            if (__atomic_compare_exchange_n(&g_shm_lock, &cur, self, 0,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return 1;
            continue;
        }
        if (cur == self) return 0; /* same-thread reentry: caller gets EBUSY */
        if ((uint32_t)(cur >> 32) != self_pid) {
            /* Owner is a different pid: a lock inherited across fork. */
            if (__atomic_compare_exchange_n(&g_shm_lock, &cur, self, 0,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return 1;
            continue;
        }
        /* Same pid, different thread.  After a short spin yield to let the
         * holder finish; 65536 yield turns keeps the bound comparable to
         * the previous behavior under heavy multi-thread contention. */
        if (attempt >= 64U)
            (void)raw_sc(FP_SHM_NR_YIELD, 0, 0, 0, 0, 0, 0);
    }
    return 0;
}

static void shm_unlock(void) {
    __atomic_store_n(&g_shm_lock, 0ULL, __ATOMIC_RELEASE);
}

static int shm_fail(int e) {
    set_err_int(e);
    return -1;
}

static void sysv_close_fd(long fd) {
    (void)fp_call(FP_NR_close, fd, 0, 0, 0, 0, 0);
}

static long sysv_now(void) {
    struct fp_timespec ts;
    long r = raw_sc(FP_NR_clock_gettime, 0, (long)&ts, 0, 0, 0, 0);
    return r == 0 ? ts.tv_sec : 0;
}

static int sysv_path(int shmid, char *out, size_t cap) {
    size_t o = 0;
    for (const char *p = FP_SYSV_PATH_PREFIX; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    if (shmid < 0) return -1;
    char digits[16];
    int n = 0;
    unsigned int v = (unsigned int)shmid;
    if (v == 0) digits[n++] = '0';
    while (v > 0) {
        digits[n++] = (char)('0' + (v % 10U));
        v /= 10U;
    }
    while (n > 0) {
        if (o + 1 >= cap) return -1;
        out[o++] = digits[--n];
    }
    out[o] = '\0';
    return 0;
}

static long sysv_open(const char *path, int flags, unsigned int mode) {
    return fp_call(FP_NR_openat, FP_AT_FDCWD, (long)path, flags, (long)mode, 0, 0);
}

static long shm_flock(long fd, int op) {
    return raw_sc(FP_SHM_NR_FLOCK, fd, op, 0, 0, 0, 0);
}

/* IPC_RMID deletion is persisted as a "<path>.del" marker file: the
 * segment record's deleted flag is process-local, so without this the
 * last detach in a process that never issued RMID would abandon the
 * unlink and leak the backing file across processes. */
static int sysv_deleted_marker(const char *path, char *out, size_t cap) {
    size_t o = 0;
    for (const char *p = path; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    for (const char *p = ".del"; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    out[o] = '\0';
    return 0;
}
static int sysv_is_deleted(const char *path) {
    char m[FP_SYSV_PATH_MAX];
    struct fp_stat st;
    if (sysv_deleted_marker(path, m, sizeof(m)) != 0) return 0;
    return fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)m, (long)&st,
                   FP_AT_SYMLINK_NOFOLLOW, 0, 0) == 0;
}
static int sysv_path_exists(const char *path) {
    struct fp_stat st;
    return fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path, (long)&st,
                   FP_AT_SYMLINK_NOFOLLOW, 0, 0) == 0;
}
static void sysv_mark_deleted(const char *path) {
    char m[FP_SYSV_PATH_MAX];
    if (sysv_deleted_marker(path, m, sizeof(m)) != 0) return;
    long fd = sysv_open(m, FP_O_WRONLY | FP_O_CREAT | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0600);
    if (fd < 0 && -fd == FP_ELOOP) {
        /* A dangling symlink pre-planted at the marker path: remove it and
         * retry once, or the reap never fires and the file leaks. */
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)m, 0, 0, 0, 0);
        fd = sysv_open(m, FP_O_WRONLY | FP_O_CREAT | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0600);
    }
    if (fd >= 0) sysv_close_fd(fd);
}
static void sysv_clear_deleted(const char *path) {
    char m[FP_SYSV_PATH_MAX];
    if (sysv_deleted_marker(path, m, sizeof(m)) == 0)
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)m, 0, 0, 0, 0);
}

static FpShmSeg *sysv_seg_find(int shmid) {
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++)
        if (g_shm_segs[i].used && g_shm_segs[i].shmid == shmid)
            return &g_shm_segs[i];
    return NULL;
}

static FpShmSeg *sysv_seg_add(int shmid, int key, unsigned long size,
                              unsigned int mode, unsigned int uid,
                              unsigned int gid, int cpid) {
    FpShmSeg *n = sysv_seg_find(shmid);
    if (n) {
        if (!n->deleted) return n;
        /* A stale deleted record whose last attachment is gone must not
         * wedge re-creation of the key (the backing file was reaped by
         * another process): reinitialize it for the new generation. */
        if (n->nattch != 0) return NULL;
    } else {
        for (int i = 0; i < FP_SYSV_MAX_SEGS; i++) {
            if (g_shm_segs[i].used) continue;
            n = &g_shm_segs[i];
            break;
        }
        if (!n) return NULL;
    }
    fp_memset(n, 0, sizeof(*n));
    n->used = 1;
    n->shmid = shmid;
    n->key = key;
    n->size = size;
    n->mode = mode;
    n->uid = uid;
    n->gid = gid;
    n->cpid = cpid;
    n->ctime = sysv_now();
    return n;
}

/* Named keys map deterministically to a positive shmid so separate
 * processes that compute the same key find the same backing file and
 * agree on the identifier passed through IPC. */
static int sysv_key_to_shmid(int key) {
    unsigned int u = (unsigned int)key & 0x7fffffffU;
    if (u == 0) u = 1;
    return (int)u;
}

static int sysv_record_map(void *addr, unsigned long len, int shmid, long lock_fd) {
    for (int i = 0; i < FP_SYSV_MAX_MAPS; i++) {
        if (g_shm_maps[i].addr) continue;
        g_shm_maps[i].addr = addr;
        g_shm_maps[i].len = len;
        g_shm_maps[i].shmid = shmid;
        g_shm_maps[i].lock_fd = lock_fd;
        return 0;
    }
    return -1;
}

static int sysv_append_uint(char *out, size_t cap, size_t *o, unsigned int v) {
    char d[16];
    int n = 0;
    if (v == 0) d[n++] = '0';
    while (v > 0) {
        d[n++] = (char)('0' + (v % 10U));
        v /= 10U;
    }
    while (n > 0) {
        if (*o + 1 >= cap) return -1;
        out[(*o)++] = d[--n];
    }
    return 0;
}

static int sysv_tmp_path(const char *path, char *out, size_t cap, unsigned int pid,
                         unsigned int seq) {
    size_t o = 0;
    for (const char *p = path; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    if (o + 1 >= cap) return -1;
    out[o++] = '.';
    if (o + 1 >= cap) return -1;
    out[o++] = 't';
    if (sysv_append_uint(out, cap, &o, pid) != 0) return -1;
    if (o + 1 >= cap) return -1;
    out[o++] = '.';
    if (sysv_append_uint(out, cap, &o, seq) != 0) return -1;
    out[o] = '\0';
    return 0;
}

/* Create the backing file fully sized and publish it atomically.  The
 * final name never appears with st_size == 0, so a concurrent shmget()
 * opening the same key can never observe a half-initialised segment. */
static long sysv_create_published(const char *path, long size, unsigned int mode) {
    char tmp[FP_SYSV_PATH_MAX];
    long pid = raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
    if (pid < 0) pid = 0;
    long tfd = -1;
    for (int attempt = 0; attempt < 8; attempt++) {
        unsigned int seq = __atomic_fetch_add(&g_shm_tmp_seq, 1U, __ATOMIC_RELAXED);
        if (sysv_tmp_path(path, tmp, sizeof(tmp), (unsigned int)pid, seq) != 0)
            return -FP_ENAMETOOLONG;
        tfd = sysv_open(
            tmp, FP_O_RDWR | FP_O_CREAT | FP_O_EXCL | FP_O_NOFOLLOW | FP_O_CLOEXEC, mode);
        if (tfd >= 0) break;
        if (-tfd == FP_EEXIST) continue;
        return tfd;
    }
    if (tfd < 0) return -FP_EEXIST;
    long tr = fp_call(FP_NR_ftruncate, tfd, size, 0, 0, 0, 0);
    sysv_close_fd(tfd);
    if (tr != 0) {
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0, 0, 0, 0);
        return tr < 0 ? tr : -FP_EIO;
    }
    /* RENAME_NOREPLACE keeps creation exclusive without exposing the
     * temporary file; fall back to a no-replace hardlink on filesystems
     * whose renameat2 lacks the flag. */
    long lr =
        fp_call(FP_NR_renameat2, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)path, 1, 0);
    if (lr == -FP_ENOSYS || lr == -FP_EINVAL || lr == -FP_EOPNOTSUPP) {
        lr = fp_call(FP_NR_linkat, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)path, 0, 0);
        if (lr == 0) (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0, 0, 0, 0);
    }
    if (lr != 0) {
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0, 0, 0, 0);
        return lr;
    }
    return 0;
}

static void sysv_seg_retired(int shmid) {
    if (!shm_lock()) return;
    FpShmSeg *seg = sysv_seg_find(shmid);
    if (seg && seg->nattch == 0) {
        seg->deleted = 1;
        seg->used = 0;
    }
    shm_unlock();
}

/* Complete a deferred IPC_RMID once no attachment holds its SH flock.  The
 * marker is checked while holding a short EX flock, then re-checked after
 * release because IPC_RMID writes the marker before probing EX: an RMID
 * whose probe lost to our transient EX lock expects us to notice its mark. */
/* Returns 1 only when the deleted backing path and its marker are gone. */
static int sysv_reap_deleted(int shmid, const char *path) {
    for (int round = 0; round < 4; round++) {
        if (!sysv_is_deleted(path)) {
            if (!sysv_path_exists(path)) {
                sysv_seg_retired(shmid);
                return 1;
            }
            return 0;
        }
        long fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd < 0) {
            if (-fd == FP_ENOENT) {
                sysv_clear_deleted(path);
                sysv_seg_retired(shmid);
                return 1;
            }
            return 0;
        }
        long lr = shm_flock(fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
        if (lr == -FP_EAGAIN) {
            sysv_close_fd(fd);
            return 0;
        }
        int marker = sysv_is_deleted(path);
        if (lr == 0) {
            if (marker) {
                long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                sysv_close_fd(fd);
                if (ur == 0 || ur == -FP_ENOENT) {
                    sysv_clear_deleted(path);
                    sysv_seg_retired(shmid);
                    return 1;
                }
                return 0;
            }
            sysv_close_fd(fd);
            continue;
        }
        /* flock unavailable: fall back to marker-only deletion as HEAD did. */
        if (marker) {
            long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            sysv_close_fd(fd);
            if (ur == 0 || ur == -FP_ENOENT) {
                sysv_clear_deleted(path);
                sysv_seg_retired(shmid);
                return 1;
            }
            return 0;
        }
        sysv_close_fd(fd);
        return 0;
    }
    return 0;
}

int shmget(int key, size_t size, int shmflg) {
    char path[FP_SYSV_PATH_MAX];
    unsigned int mode = (unsigned int)shmflg & 0777U;
    if (key == 0) {
        if (size == 0 || size > 0x7fffffffUL) return shm_fail(FP_EINVAL);
        long pid = raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
        if (pid < 0) pid = 0;
        int shmid = 0;
        for (int tries = 0; tries < 256; tries++) {
            if (!shm_lock()) return shm_fail(FP_EBUSY);
            g_shm_priv_seq = (g_shm_priv_seq + 1U) & 0xfffU;
            unsigned int v = 0x40000000U |
                             (((unsigned int)pid & 0xffffU) << 12) |
                             (g_shm_priv_seq & 0xfffU);
            shm_unlock();
            int cand = (int)(v & 0x7fffffffU);
            if (sysv_path(cand, path, sizeof(path)) != 0)
                return shm_fail(FP_ENAMETOOLONG);
            long cr = sysv_create_published(path, (long)size, 0600);
            if (cr == 0) {
                shmid = cand;
                break;
            }
            if (cr == -FP_EEXIST) continue;
            return shm_fail((int)-cr);
        }
        if (!shmid) return shm_fail(FP_ENOSPC);
        if (!shm_lock()) {
            (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            return shm_fail(FP_EBUSY);
        }
        FpShmSeg *added = sysv_seg_add(shmid, 0, (unsigned long)size, mode, 0, 0, (int)pid);
        shm_unlock();
        if (!added) {
            (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            return shm_fail(FP_ENOSPC);
        }
        return shmid;
    }

    int shmid = sysv_key_to_shmid(key);
    if (sysv_path(shmid, path, sizeof(path)) != 0)
        return shm_fail(FP_ENAMETOOLONG);
    /* Bounded retry: a racing creator or a removed leaf must never recurse
     * through shmget() without limit (ELOOP for symlinked segment paths). */
    int saw_deleted = 0;
    for (int tries = 0; tries < 8; tries++) {
        long fd = sysv_open(path, FP_O_RDWR | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd >= 0) {
            /* Pin the backing file shared while checking deletion and
             * publishing the local record, mirroring shmat: a foreign
             * IPC_RMID's exclusive probe then fails and defers the unlink
             * instead of removing the file under a handed-out id. */
            long lr = shm_flock(fd, FP_SHM_LOCK_SH | FP_SHM_LOCK_NB);
            for (int tries = 0; lr == -FP_EAGAIN && tries < 4096; tries++) {
                (void)raw_sc(FP_SHM_NR_YIELD, 0, 0, 0, 0, 0, 0);
                lr = shm_flock(fd, FP_SHM_LOCK_SH | FP_SHM_LOCK_NB);
            }
            (void)lr; /* flock unsupported: keep legacy unprotected check */

            int marked = sysv_is_deleted(path);
            int local_deleted = 0;
            int unlinked = 0;
            struct fp_stat st;
            long fr = 0;
            if (!marked) {
                fr = fp_call(FP_NR_fstat, fd, (long)&st, 0, 0, 0, 0);
                if (fr != 0) {
                    sysv_close_fd(fd);
                    return shm_fail(fr < 0 ? (int)-fr : FP_EIO);
                }
                struct fp_stat pst;
                if (fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path,
                            (long)&pst, FP_AT_SYMLINK_NOFOLLOW, 0, 0) != 0 ||
                    pst.st_dev != st.st_dev || pst.st_ino != st.st_ino)
                    unlinked = 1;
            }
            if (unlinked) {
                sysv_close_fd(fd);
                continue;
            }
            if (!marked) {
                if ((shmflg & FP_SHM_IPC_CREAT) && (shmflg & FP_SHM_IPC_EXCL)) {
                    sysv_close_fd(fd);
                    return shm_fail(FP_EEXIST);
                }
                if (size != 0 && (unsigned long)size > (unsigned long)st.st_size) {
                    sysv_close_fd(fd);
                    return shm_fail(FP_EINVAL);
                }
                if (!shm_lock()) {
                    sysv_close_fd(fd);
                    return shm_fail(FP_EBUSY);
                }
                FpShmSeg *seg = sysv_seg_find(shmid);
                if (seg && seg->deleted) {
                    local_deleted = 1;
                    shm_unlock();
                } else {
                    if (!seg)
                        seg = sysv_seg_add(shmid, key, (unsigned long)st.st_size,
                                           (unsigned int)st.st_mode & 0777U, st.st_uid,
                                           st.st_gid, 0);
                    int ok = seg != NULL;
                    shm_unlock();
                    sysv_close_fd(fd);
                    if (!ok) return shm_fail(FP_ENOSPC);
                    return shmid;
                }
            }
            if (marked || local_deleted) {
                sysv_close_fd(fd);
                saw_deleted = 1;
                /* A removed key must never be handed out again, even while
                 * its backing file is still pinned by live attachments. */
                if (!(shmflg & FP_SHM_IPC_CREAT)) return shm_fail(FP_ENOENT);
                (void)sysv_reap_deleted(shmid, path);
                if (sysv_is_deleted(path)) return shm_fail(FP_EBUSY);
                continue;
            }
            sysv_close_fd(fd);
            continue;
        }
        int err = (int)-fd;
        if (err == FP_ELOOP) return shm_fail(FP_ELOOP);
        if (err != FP_ENOENT) return shm_fail(err);
        if (!(shmflg & FP_SHM_IPC_CREAT)) return shm_fail(FP_ENOENT);
        if (size == 0 || size > 0x7fffffffUL) return shm_fail(FP_EINVAL);
        /* A stale deletion marker from a previous generation must not make
         * the freshly published segment look removed. */
        sysv_clear_deleted(path);
        long cr = sysv_create_published(path, (long)size, 0600);
        if (cr == 0) {
            long pid = raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
            if (!shm_lock()) {
                (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                return shm_fail(FP_EBUSY);
            }
            FpShmSeg *added = sysv_seg_add(shmid, key, (unsigned long)size, mode, 0, 0,
                                           pid > 0 ? (int)pid : 0);
            shm_unlock();
            if (!added) {
                (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                return shm_fail(FP_ENOSPC);
            }
            return shmid;
        }
        if (cr == -FP_ELOOP) return shm_fail(FP_ELOOP);
        if (cr != -FP_EEXIST) return shm_fail((int)-cr);
        if (shmflg & FP_SHM_IPC_EXCL) {
            long pf = sysv_open(path, FP_O_RDWR | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
            if (pf >= 0) {
                sysv_close_fd(pf);
                return shm_fail(FP_EEXIST);
            }
            if (-pf == FP_ELOOP) return shm_fail(FP_ELOOP);
            if (-pf == FP_ENOENT) continue;
            return shm_fail((int)-pf);
        }
    }
    return shm_fail(saw_deleted ? FP_EBUSY : FP_EEXIST);
}

void *shmat(int shmid, const void *shmaddr, int shmflg) {
    (void)shmaddr;  /* requested address is accepted but not honoured */
    if (shmid < 0) {
        set_err_int(FP_EINVAL);
        return (void *)(uintptr_t)-1;
    }
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0) {
        set_err_int(FP_ENAMETOOLONG);
        return (void *)(uintptr_t)-1;
    }
    if (!shm_lock()) {
        set_err_int(FP_EBUSY);
        return (void *)(uintptr_t)-1;
    }
    FpShmSeg *seg = sysv_seg_find(shmid);
    /* A pending-removal segment with live attachments still accepts attaches
     * (X11 MIT-SHM ordering); only a removed segment with no attaches is
     * gone from the namespace. */
    int gone = seg && seg->deleted && seg->nattch == 0;
    shm_unlock();
    if (gone) {
        (void)sysv_reap_deleted(shmid, path);
        set_err_int(FP_SHM_EIDRM);
        return (void *)(uintptr_t)-1;
    }
    int oflags = ((shmflg & FP_SHM_SHM_RDONLY) ? FP_O_RDONLY : FP_O_RDWR) |
        FP_O_NOFOLLOW | FP_O_CLOEXEC;
    long fd = sysv_open(path, oflags, 0);
    if (fd < 0) {
        set_err_int((int)-fd);
        return (void *)(uintptr_t)-1;
    }
    struct fp_stat st;
    long fr = fp_call(FP_NR_fstat, fd, (long)&st, 0, 0, 0, 0);
    if (fr != 0 || st.st_size <= 0) {
        sysv_close_fd(fd);
        set_err_int(fr != 0 ? ((fr < 0 && fr >= -4095) ? (int)-fr : FP_EIO) : FP_EINVAL);
        return (void *)(uintptr_t)-1;
    }
    unsigned long len = (unsigned long)st.st_size;
    /* Keep the attachment lock on a distinct open file description: the
     * mapping fd itself is closed after mmap, and dup() would share one
     * description rather than create a per-attachment flock owner. */
    long lock_fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
    if (lock_fd >= 0) {
        long lr = shm_flock(lock_fd, FP_SHM_LOCK_SH | FP_SHM_LOCK_NB);
        /* A concurrent IPC_STAT/reap probe holds LOCK_EX for a few
         * instructions; retry without blocking unboundedly so a transient
         * probe cannot leave the attachment untracked by flock. */
        for (int tries = 0; lr == -FP_EAGAIN && tries < 4096; tries++) {
            (void)raw_sc(FP_SHM_NR_YIELD, 0, 0, 0, 0, 0, 0);
            lr = shm_flock(lock_fd, FP_SHM_LOCK_SH | FP_SHM_LOCK_NB);
        }
        if (lr != 0) {
            /* Backing fs without flock (or a stuck foreign exclusive lock):
             * keep the attachment working, just untracked by flock probes. */
            sysv_close_fd(lock_fd);
            lock_fd = -1;
        }
    }
    int prot = FP_PROT_READ | ((shmflg & FP_SHM_SHM_RDONLY) ? 0 : FP_PROT_WRITE);
    long m = raw_sc(FP_NR_mmap, 0, (long)len, prot, FP_MAP_SHARED, fd, 0);
    sysv_close_fd(fd);
    if (m < 0 && m >= -4095) {
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        set_err_int((int)-m);
        return (void *)(uintptr_t)-1;
    }
    void *addr = (void *)(uintptr_t)m;
    if (!shm_lock()) {
        (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        set_err_int(FP_EBUSY);
        return (void *)(uintptr_t)-1;
    }
    seg = sysv_seg_find(shmid);
    if (seg && seg->deleted && seg->nattch == 0) {
        shm_unlock();
        (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        (void)sysv_reap_deleted(shmid, path);
        set_err_int(FP_SHM_EIDRM);
        return (void *)(uintptr_t)-1;
    }
    if (!seg) {
        /* A missing local record is valid only for a live backing file
         * created by another process.  The last detach of a deleted segment
         * retires its record before reaping the path; do not resurrect it
         * from an in-flight open. */
        if (sysv_is_deleted(path) || !sysv_path_exists(path)) {
            shm_unlock();
            (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
            if (lock_fd >= 0) sysv_close_fd(lock_fd);
            (void)sysv_reap_deleted(shmid, path);
            set_err_int(FP_SHM_EIDRM);
            return (void *)(uintptr_t)-1;
        }
    }
    if (sysv_record_map(addr, len, shmid, lock_fd) != 0) {
        shm_unlock();
        (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        set_err_int(FP_ENOMEM);
        return (void *)(uintptr_t)-1;
    }
    if (!seg) {
        seg = sysv_seg_add(shmid, shmid, len, (unsigned int)st.st_mode & 0777U,
                           st.st_uid, st.st_gid, 0);
        if (!seg) {
            for (int i = 0; i < FP_SYSV_MAX_MAPS; i++)
                if (g_shm_maps[i].addr == addr) {
                    g_shm_maps[i].addr = NULL;
                    g_shm_maps[i].len = 0;
                    g_shm_maps[i].shmid = 0;
                    g_shm_maps[i].lock_fd = -1;
                }
            shm_unlock();
            (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
            if (lock_fd >= 0) sysv_close_fd(lock_fd);
            set_err_int(FP_ENOSPC);
            return (void *)(uintptr_t)-1;
        }
    }
    seg->nattch++;
    shm_unlock();
    return addr;
}

int shmdt(const void *shmaddr) {
    if (!shmaddr) return shm_fail(FP_EINVAL);
    if (!shm_lock()) return shm_fail(FP_EBUSY);
    FpShmMap *m = NULL;
    for (int i = 0; i < FP_SYSV_MAX_MAPS; i++) {
        if (g_shm_maps[i].addr && g_shm_maps[i].addr == shmaddr) {
            m = &g_shm_maps[i];
            break;
        }
    }
    if (!m) {
        shm_unlock();
        return shm_fail(FP_EINVAL);
    }
    void *addr = m->addr;
    unsigned long len = m->len;
    int shmid = m->shmid;
    long lock_fd = m->lock_fd;
    /* Clear the slot under the same lock that authorized this detach: a
     * concurrent shmdt(same addr) must observe EINVAL rather than a stale
     * copy whose munmap can hit a later mapping at the same address. */
    m->addr = NULL;
    m->len = 0;
    m->shmid = 0;
    m->lock_fd = -1;
    FpShmSeg *seg = sysv_seg_find(shmid);
    if (seg) {
        if (seg->nattch > 0) seg->nattch--;
        if (seg->deleted && seg->nattch == 0) {
            seg->deleted = 1;
            seg->used = 0;
        }
    }
    shm_unlock();
    long r = raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
    if (lock_fd >= 0) sysv_close_fd(lock_fd);
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) == 0) sysv_reap_deleted(shmid, path);
    if (r < 0) return shm_fail((int)-r);
    return 0;
}

int shmctl(int shmid, int cmd, void *buf) {
    if (shmid < 0) return shm_fail(FP_EINVAL);
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0)
        return shm_fail(FP_ENAMETOOLONG);
    if (cmd == FP_SHM_IPC_RMID) {
        if (!shm_lock()) return shm_fail(FP_EBUSY);
        FpShmSeg *seg = sysv_seg_find(shmid);
        int had_seg = seg != NULL;
        if (seg) seg->deleted = 1;
        int attached = seg && seg->nattch > 0;
        shm_unlock();
        sysv_mark_deleted(path);
        /* Live local attachments keep the backing file: unlink happens when
         * the last attach detaches.  Write the marker first, then probe EX:
         * if the probe loses to a transient EX holder, that holder rechecks
         * the marker after releasing and completes the deletion. */
        if (attached) {
            /* The last detach may already have passed the marker check
             * before the marker existed; reaping here is a no-op while
             * the SH flock is held and completes the deletion if that
             * detach already released it. */
            sysv_reap_deleted(shmid, path);
            return 0;
        }
        int removed = 0;
        long unlink_err = 0;
        long fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd >= 0) {
            long lr = shm_flock(fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
            if (lr == -FP_EAGAIN) {
                /* Foreign attachment (or transient probe holder) keeps the
                 * backing file alive under the marker. */
                sysv_close_fd(fd);
                return 0;
            }
            long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            sysv_close_fd(fd);
            if (ur == 0 || ur == -FP_ENOENT) {
                sysv_clear_deleted(path);
                removed = 1;
            } else {
                unlink_err = -ur;
            }
        } else {
            int e = (int)-fd;
            if (e == FP_ENOENT) {
                sysv_clear_deleted(path);
                removed = 1;
            } else {
                long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                if (ur == 0 || ur == -FP_ENOENT) {
                    sysv_clear_deleted(path);
                    removed = 1;
                } else {
                    unlink_err = -ur;
                }
            }
        }
        if (!shm_lock()) return shm_fail(FP_EBUSY);
        seg = sysv_seg_find(shmid);
        if (removed && seg && seg->nattch == 0) {
            seg->deleted = 1;
            seg->used = 0;
        }
        shm_unlock();
        if (!removed && unlink_err && !had_seg) return shm_fail((int)unlink_err);
        return 0;
    }
    if (cmd == FP_SHM_IPC_SET) {
        if (!buf) return shm_fail(FP_EFAULT);
        const struct fp_shmid64_ds *ds = (const struct fp_shmid64_ds *)buf;
        unsigned int want = ds->mode & 0777U;
        if (!shm_lock()) return shm_fail(FP_EBUSY);
        FpShmSeg *seg = sysv_seg_find(shmid);
        if (seg) {
            seg->mode = want;
            shm_unlock();
            return 0;
        }
        shm_unlock();
        /* Not in the local table: valid only if its backing file exists
         * (a segment created by another process).  A nonexistent shmid is
         * EINVAL per Linux shmctl(IPC_SET). */
        long fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd < 0)
            return shm_fail((int)-fd == FP_ENOENT ? FP_EINVAL : (int)-fd);
        struct fp_stat st;
        long fr = fp_call(FP_NR_fstat, fd, (long)&st, 0, 0, 0, 0);
        sysv_close_fd(fd);
        if (fr != 0)
            return shm_fail(fr < 0 && fr >= -4095 ? (int)-fr : FP_EIO);
        if (!shm_lock()) return shm_fail(FP_EBUSY);
        seg = sysv_seg_find(shmid);
        if (seg) {
            seg->mode = want;
        } else {
            seg = sysv_seg_add(shmid, shmid, (unsigned long)st.st_size, want, st.st_uid,
                               st.st_gid, 0);
            if (!seg) {
                shm_unlock();
                return shm_fail(FP_ENOSPC);
            }
        }
        shm_unlock();
        return 0;
    }
    if (cmd == FP_SHM_IPC_STAT) {
        if (!buf) return shm_fail(FP_EFAULT);
        long fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd < 0) {
            if (!shm_lock()) return shm_fail(FP_EBUSY);
            FpShmSeg *seg0 = sysv_seg_find(shmid);
            int deleted = seg0 && seg0->deleted;
            shm_unlock();
            if (deleted) return shm_fail(FP_SHM_EIDRM);
            return shm_fail((int)-fd);
        }
        struct fp_stat st;
        long fr = fp_call(FP_NR_fstat, fd, (long)&st, 0, 0, 0, 0);
        if (fr != 0) {
            sysv_close_fd(fd);
            return shm_fail(fr < 0 ? ((fr >= -4095) ? (int)-fr : FP_EIO) : FP_EIO);
        }
        if (!shm_lock()) {
            sysv_close_fd(fd);
            return shm_fail(FP_EBUSY);
        }
        FpShmSeg *seg = sysv_seg_find(shmid);
        unsigned int key = seg ? (unsigned int)seg->key : (unsigned int)shmid;
        unsigned int mode = seg ? seg->mode : ((unsigned int)st.st_mode & 0777U);
        long ctime = seg && seg->ctime ? seg->ctime : st.fp_st_ctime;
        int cpid = seg ? seg->cpid : 0;
        int local = seg ? seg->nattch : 0;
        unsigned long nattch = (unsigned long)local;
        shm_unlock();
        /* Foreign attachment detection: an exclusive non-blocking flock on a
         * fresh open fails EAGAIN while another attachment's SH lock lives.
         * Report at least one attacher (the PostgreSQL nattch check). */
        if (local == 0) {
            long lr = shm_flock(fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
            if (lr == -FP_EAGAIN) nattch = 1;
        }
        sysv_close_fd(fd);
        if (local == 0) sysv_reap_deleted(shmid, path);
        struct fp_shmid64_ds ds;
        fp_memset(&ds, 0, sizeof(ds));
        ds.key = (uint32_t)key;
        ds.uid = st.st_uid;
        ds.gid = st.st_gid;
        ds.cuid = st.st_uid;
        ds.cgid = st.st_gid;
        ds.mode = mode;
        ds.segsz = (uint64_t)st.st_size;
        ds.atime = st.fp_st_atime;
        ds.dtime = 0;
        ds.ctime = ctime;
        ds.cpid = cpid;
        ds.lpid = 0;
        ds.nattch = nattch;
        *((struct fp_shmid64_ds *)buf) = ds;
        return 0;
    }
    return shm_fail(FP_EINVAL);
}
