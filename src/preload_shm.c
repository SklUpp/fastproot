#include "fp_preload_internal.h"
#include "fp_config.h"
#include "fp_sys.h"

/* ---------- SysV shared memory (ADR 0010) ----------
 * File-backed emulation for guests whose libc links shmget/shmat/shmdt/
 * shmctl (PostgreSQL, X11 MIT-SHM).  Everything lives under the guest's
 * /dev/shm view, which the loader translates to g_cfg->shm_dir/.fp-sysv-*
 * (or the user's explicit /dev/shm bind).  Each call goes through the gate
 * so path translation and the runtime temp directory are honoured; no host
 * SysV IPC syscall is ever issued (Android's seccomp kills those).
 *
 * Generations: every shmget() creation (named or IPC_PRIVATE) allocates a
 * fresh positive shmid by atomically creating /dev/shm/.fp-sysv-<id> with
 * O_CREAT|O_EXCL.  A named key is represented by a separate index file
 * /dev/shm/.fp-sysv-k-<key> pointing at the live generation, and metadata
 * (key/mode/uid/gid/cpid/lpid/size/ctime) lives in .fp-sysv-<id>.meta.
 * Backing files always stay 0600.  An exclusive flock (LOCK_EX) on
 * /dev/shm/.fp-sysv.lock serialises namespace mutations; it is always taken
 * after the process-local
 * segment-table lock and is released before returning to guest code.
 *
 * Limits: 64 live segments and 128 attachments per process; requested attach
 * addresses are ignored; mode bits are enforced in shmget/shmat for the
 * owner/group/other class but the 0600 backing file still requires the
 * caller to be able to open it (cross-uid attaches remain limited);
 * SHM_LOCK, SHM_INFO/IPC_INFO and SHM_STAT are unsupported. */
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
#define FP_SHM_LOCK_UN     8
#define FP_SHM_FUTEX_WAIT_PRIVATE 128
#define FP_SHM_FUTEX_WAKE_PRIVATE 129
#define FP_SHM_ETIMEDOUT 110
#define FP_SHM_LOCK_SLICES 12U /* 12 x 5s timeout slices = ~60s total */
/* EINTR/EAGAIN and other negative futex returns share this bounded wait
 * budget (SLICES*1024), so the ~60s EBUSY failsafe still holds under a
 * periodic-signal EINTR storm instead of spinning forever. */
#define FP_SHM_LOCK_WAIT_BUDGET (FP_SHM_LOCK_SLICES * 1024U)

#define FP_SYSV_MAX_SEGS   64
#define FP_SYSV_MAX_MAPS   128
#define FP_SYSV_PATH_MAX   128
#define FP_SYSV_ALLOC_TRIES 1024
#define FP_SYSV_META_MAGIC 0x4650534dU /* "FPSM" */
#define FP_SYSV_META_VERSION 1U

#define FP_SYSV_PREFIX      "/dev/shm/.fp-sysv-"
#define FP_SYSV_INDEX_PREFIX "/dev/shm/.fp-sysv-k-"
#define FP_SYSV_LOCK_PATH   "/dev/shm/.fp-sysv.lock"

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

/* Binary .fp-sysv-<id>.meta payload, published atomically via tmp+rename. */
typedef struct {
    uint32_t magic;
    uint32_t version;
    int32_t key;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    int32_t cpid;
    int32_t lpid;
    uint32_t reserved;
    uint64_t size;
    int64_t ctime;
} FpShmMeta;
_Static_assert(sizeof(FpShmMeta) == 56, "FpShmMeta layout");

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
 * sequence counter.  Critical sections never call guest code, though they
 * do perform file I/O for namespace validation/publishing.  The owner word
 * encodes ((pid << 32) | tid) so a lock inherited across fork (owner pid
 * differs from ours) can be stolen instead of wedging the child, while a
 * same-thread reentry (owner == self, e.g. from a signal handler) fails
 * immediately with EBUSY.  Same-pid contention sleeps on a futex event
 * counter after a short spin (no yield-budget exhaustion while the holder
 * does trapped file I/O under single-CPU TCG); waits use 5s relative
 * timeout slices and a ~60s total budget, after which EBUSY is returned as
 * a failsafe for a holder that died mid-section. */
static uint64_t g_shm_lock;
/* Unlock event counter used as the futex word (32-bit aligned). */
static uint32_t g_shm_wake_seq;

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
    unsigned timeouts = 0;
    unsigned waits = 0;
    struct fp_timespec wait_ts;
    wait_ts.tv_sec = 5;
    wait_ts.tv_nsec = 0;
    for (unsigned spin = 0; ; spin++) {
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
        if (spin < 64U) continue;
        /* Same-pid contention: sample the unlock event counter, recheck the
         * owner, then sleep until an unlock bumps the counter.  Unlock stores
         * lock=0 before bumping the counter (release), so either the reload
         * above observes a free lock or FUTEX_WAIT sees the changed counter
         * and returns EAGAIN instead of losing the wakeup. */
        uint32_t seq = __atomic_load_n(&g_shm_wake_seq, __ATOMIC_ACQUIRE);
        cur = __atomic_load_n(&g_shm_lock, __ATOMIC_RELAXED);
        if (cur == 0) continue;
        if (cur == self) return 0;
        if ((uint32_t)(cur >> 32) != self_pid) continue;
        long fr = raw_sc(FP_NR_futex, (long)&g_shm_wake_seq,
                         FP_SHM_FUTEX_WAIT_PRIVATE, (long)seq,
                         (long)&wait_ts, 0, 0);
        if (fr == -FP_SHM_ETIMEDOUT) {
            if (++timeouts >= FP_SHM_LOCK_SLICES) return 0;
            continue;
        }
        if (fr == -FP_EINTR || fr == -FP_EAGAIN) {
            if (++waits >= FP_SHM_LOCK_WAIT_BUDGET) return 0;
            continue;
        }
        if (fr < 0) {
            if (++waits >= FP_SHM_LOCK_WAIT_BUDGET) return 0;
            (void)raw_sc(FP_SHM_NR_YIELD, 0, 0, 0, 0, 0, 0);
        }
    }
}

static void shm_unlock(void) {
    __atomic_store_n(&g_shm_lock, 0ULL, __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_shm_wake_seq, 1U, __ATOMIC_RELEASE);
    (void)raw_sc(FP_NR_futex, (long)&g_shm_wake_seq,
                 FP_SHM_FUTEX_WAKE_PRIVATE, 0x7fffffff, 0, 0, 0);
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

static unsigned int sysv_cur_euid(void) {
    long r = fp_call(FP_NR_geteuid, 0, 0, 0, 0, 0, 0);
    return r < 0 ? 0U : (unsigned int)r;
}

static unsigned int sysv_cur_egid(void) {
    long r = fp_call(FP_NR_getegid, 0, 0, 0, 0, 0, 0);
    return r < 0 ? 0U : (unsigned int)r;
}

static long sysv_open(const char *path, int flags, unsigned int mode) {
    return fp_call(FP_NR_openat, FP_AT_FDCWD, (long)path, flags, (long)mode, 0, 0);
}

static long shm_flock(long fd, int op) {
    long r;
    do {
        r = raw_sc(FP_SHM_NR_FLOCK, fd, op, 0, 0, 0, 0);
    } while (r == -FP_EINTR);
    return r;
}

/* ---------- path construction ---------- */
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

static int sysv_append_str(char *out, size_t cap, size_t *o, const char *s) {
    for (const char *p = s; *p; p++) {
        if (*o + 1 >= cap) return -1;
        out[(*o)++] = *p;
    }
    return 0;
}

static int sysv_path(int shmid, char *out, size_t cap) {
    size_t o = 0;
    int r = sysv_append_str(out, cap, &o, FP_SYSV_PREFIX);
    if (r != 0) return -1;
    if (shmid < 0) return -1;
    if (sysv_append_uint(out, cap, &o, (unsigned int)shmid) != 0) return -1;
    out[o] = '\0';
    return 0;
}

static int sysv_meta_path_from(const char *path, char *out, size_t cap) {
    size_t o = 0;
    if (sysv_append_str(out, cap, &o, path) != 0) return -1;
    if (sysv_append_str(out, cap, &o, ".meta") != 0) return -1;
    out[o] = '\0';
    return 0;
}

static int sysv_meta_path(int shmid, char *out, size_t cap) {
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0) return -1;
    return sysv_meta_path_from(path, out, cap);
}

static int sysv_deleted_marker(const char *path, char *out, size_t cap) {
    size_t o = 0;
    if (sysv_append_str(out, cap, &o, path) != 0) return -1;
    if (sysv_append_str(out, cap, &o, ".del") != 0) return -1;
    out[o] = '\0';
    return 0;
}

static int sysv_index_path(int key, char *out, size_t cap) {
    size_t o = 0;
    int r = sysv_append_str(out, cap, &o, FP_SYSV_INDEX_PREFIX);
    if (r != 0) return -1;
    if (sysv_append_uint(out, cap, &o, (unsigned int)key) != 0) return -1;
    out[o] = '\0';
    return 0;
}

static int sysv_tmp_path(const char *path, char *out, size_t cap, unsigned int pid,
                         unsigned int seq) {
    size_t o = 0;
    if (sysv_append_str(out, cap, &o, path) != 0) return -1;
    if (sysv_append_str(out, cap, &o, ".t") != 0) return -1;
    if (sysv_append_uint(out, cap, &o, pid) != 0) return -1;
    if (sysv_append_str(out, cap, &o, ".") != 0) return -1;
    if (sysv_append_uint(out, cap, &o, seq) != 0) return -1;
    out[o] = '\0';
    return 0;
}

/* ---------- RAII guards ---------- */
typedef struct { long fd; } FpShmFd;
static void sysv_fd_guard_cleanup(FpShmFd *f) {
    if (f->fd >= 0) {
        sysv_close_fd(f->fd);
        f->fd = -1;
    }
}

typedef struct { long fd; } FpShmCtl;
static void sysv_ctl_cleanup(FpShmCtl *c) {
    if (c->fd >= 0) {
        (void)shm_flock(c->fd, FP_SHM_LOCK_UN);
        sysv_close_fd(c->fd);
        c->fd = -1;
    }
}

/* Open and exclusively lock the cross-process control file.  EINTR is
 * retried; every error path closes the fd.  The fd is O_CLOEXEC. */
static long sysv_ctl_acquire(FpShmCtl *c) {
    c->fd = -1;
    long fd = sysv_open(FP_SYSV_LOCK_PATH,
                        FP_O_RDWR | FP_O_CREAT | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0666);
    if (fd < 0 && -fd == FP_EACCES)
        fd = sysv_open(FP_SYSV_LOCK_PATH,
                       FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
    if (fd < 0) return fd;
    for (;;) {
        long r = shm_flock(fd, FP_SHM_LOCK_EX);
        if (r == 0) {
            c->fd = fd;
            return 0;
        }
        if (r == -FP_EINTR) continue;
        sysv_close_fd(fd);
        return r;
    }
}

typedef struct { int held; } FpShmMu;
static void sysv_mu_cleanup(FpShmMu *m) {
    if (m->held) {
        shm_unlock();
        m->held = 0;
    }
}
static int sysv_mu_acquire(FpShmMu *m) {
    m->held = 0;
    if (!shm_lock()) return 0;
    m->held = 1;
    return 1;
}

#define FP_SHM_CLEANUP(fn) __attribute__((cleanup(fn)))

/* ---------- small file helpers ---------- */
static void sysv_unlink_path(const char *path) {
    (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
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

/* 1 = regular backing exists, 0 = absent or not regular, -ELOOP = symlink,
 * otherwise negative errno from newfstatat. */
static long sysv_backing_state(const char *path) {
    struct fp_stat st;
    long r = fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path, (long)&st,
                     FP_AT_SYMLINK_NOFOLLOW, 0, 0);
    if (r != 0) return r == -FP_ENOENT ? 0 : r;
    unsigned int type = st.st_mode & 0170000U;
    if (type == 0120000U) return -FP_ELOOP;
    if (type != 0100000U) return 0;
    return 1;
}

static void sysv_mark_deleted(const char *path) {
    char m[FP_SYSV_PATH_MAX];
    if (sysv_deleted_marker(path, m, sizeof(m)) != 0) return;
    long fd = sysv_open(m, FP_O_WRONLY | FP_O_CREAT | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0600);
    if (fd < 0 && -fd == FP_ELOOP) {
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)m, 0, 0, 0, 0);
        fd = sysv_open(m, FP_O_WRONLY | FP_O_CREAT | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0600);
    }
    if (fd >= 0) sysv_close_fd(fd);
}

static long sysv_read_full(long fd, void *buf, size_t len) {
    char *p = (char *)buf;
    size_t off = 0;
    while (off < len) {
        long r = fp_call(FP_NR_read, fd, (long)(p + off), (long)(len - off), 0, 0, 0);
        if (r < 0) {
            if (r == -FP_EINTR) continue;
            return r;
        }
        if (r == 0) return -FP_EIO;
        off += (size_t)r;
    }
    return 0;
}

static long sysv_write_full(long fd, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t off = 0;
    while (off < len) {
        long w = fp_call(FP_NR_write, fd, (long)(p + off), (long)(len - off), 0, 0, 0);
        if (w < 0) {
            if (w == -FP_EINTR) continue;
            return w;
        }
        if (w == 0) return -FP_EIO;
        off += (size_t)w;
    }
    return 0;
}

/* Write data to path via a same-directory temporary file so readers only
 * ever observe a complete file.  replace=1 (the existing meta update in
 * IPC_SET) publishes with a single atomic renameat().  replace=0 (meta and
 * key-index creation, always under the ctl EX flock) tries
 * renameat2(RENAME_NOREPLACE) first, falls back to linkat()+unlink() when
 * the kernel/filesystem lacks RENAME_NOREPLACE, and to renameat() when
 * linkat is denied (e.g. link2symlink/sdcard) and the target is absent.
 * Every failure path removes the temp file and never touches the target. */
static long sysv_publish_file(const char *path, const void *data, size_t len,
                              unsigned int mode, int replace) {
    char tmp[FP_SYSV_PATH_MAX];
    long pid = raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
    if (pid < 0) pid = 0;
    FpShmFd tf FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
    tf.fd = -1;
    for (int attempt = 0; attempt < 8; attempt++) {
        unsigned int seq = __atomic_fetch_add(&g_shm_tmp_seq, 1U, __ATOMIC_RELAXED);
        if (sysv_tmp_path(path, tmp, sizeof(tmp), (unsigned int)pid, seq) != 0)
            return -FP_ENAMETOOLONG;
        long f = sysv_open(tmp, FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL |
                                    FP_O_NOFOLLOW | FP_O_CLOEXEC, mode);
        if (f >= 0) {
            tf.fd = f;
            break;
        }
        if (-f == FP_EEXIST) continue;
        return f;
    }
    if (tf.fd < 0) return -FP_EEXIST;
    long fm = fp_call(FP_NR_fchmod, tf.fd, (long)mode, 0, 0, 0, 0);
    if (fm != 0) {
        sysv_fd_guard_cleanup(&tf);
        sysv_unlink_path(tmp);
        return fm < 0 ? fm : -FP_EIO;
    }
    long wr = sysv_write_full(tf.fd, data, len);
    if (wr != 0) {
        sysv_fd_guard_cleanup(&tf);
        sysv_unlink_path(tmp);
        return wr;
    }
    sysv_fd_guard_cleanup(&tf);
    if (replace) {
        long rr = fp_call(FP_NR_renameat, FP_AT_FDCWD, (long)tmp,
                          FP_AT_FDCWD, (long)path, 0, 0);
        if (rr == 0) return 0;
        sysv_unlink_path(tmp);
        return rr;
    }
    long nr = fp_call(FP_NR_renameat2, FP_AT_FDCWD, (long)tmp,
                      FP_AT_FDCWD, (long)path, 1 /* RENAME_NOREPLACE */, 0);
    if (nr == 0) return 0;
    if (nr == -FP_ENOSYS || nr == -FP_EINVAL || nr == -FP_EOPNOTSUPP) {
        long lr = fp_call(FP_NR_linkat, FP_AT_FDCWD, (long)tmp,
                          FP_AT_FDCWD, (long)path, 0, 0);
        if (lr == 0) {
            sysv_unlink_path(tmp);
            return 0;
        }
        if (lr == -FP_EACCES || lr == -FP_EPERM || lr == -FP_ENOSYS ||
            lr == -FP_EOPNOTSUPP || lr == -FP_EINVAL) {
            if (!sysv_path_exists(path)) {
                long rr = fp_call(FP_NR_renameat, FP_AT_FDCWD, (long)tmp,
                                  FP_AT_FDCWD, (long)path, 0, 0);
                if (rr == 0) return 0;
                sysv_unlink_path(tmp);
                return rr;
            }
            lr = -FP_EEXIST;
        }
        sysv_unlink_path(tmp);
        return lr;
    }
    sysv_unlink_path(tmp);
    return nr;
}

/* ---------- metadata sidecar ---------- */
static int sysv_meta_valid(const FpShmMeta *m) {
    return m->magic == FP_SYSV_META_MAGIC && m->version == FP_SYSV_META_VERSION &&
           (m->mode & ~0777U) == 0;
}

static long sysv_meta_read(int shmid, FpShmMeta *m) {
    char path[FP_SYSV_PATH_MAX];
    if (sysv_meta_path(shmid, path, sizeof(path)) != 0) return -FP_ENAMETOOLONG;
    FpShmFd f FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
    f.fd = -1;
    f.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
    if (f.fd < 0) {
        long e = f.fd;
        f.fd = -1;
        return e;
    }
    char buf[sizeof(FpShmMeta)];
    long r = sysv_read_full(f.fd, buf, sizeof(buf));
    if (r != 0) return r;
    fp_memcpy(m, buf, sizeof(*m));
    if (!sysv_meta_valid(m)) return -FP_EIO;
    return 0;
}

static long sysv_meta_write(int shmid, const FpShmMeta *m, int replace) {
    char path[FP_SYSV_PATH_MAX];
    if (sysv_meta_path(shmid, path, sizeof(path)) != 0) return -FP_ENAMETOOLONG;
    return sysv_publish_file(path, m, sizeof(*m), 0644, replace);
}

/* ---------- named key index ---------- */
static long sysv_index_read(int key, int *out_id) {
    char path[FP_SYSV_PATH_MAX];
    if (sysv_index_path(key, path, sizeof(path)) != 0) return -FP_ENAMETOOLONG;
    FpShmFd f FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
    f.fd = -1;
    f.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
    if (f.fd < 0) {
        long e = f.fd;
        f.fd = -1;
        return e;
    }
    char buf[32];
    size_t n = 0;
    while (n < sizeof(buf)) {
        long r = fp_call(FP_NR_read, f.fd, (long)(buf + n),
                         (long)(sizeof(buf) - n), 0, 0, 0);
        if (r == -FP_EINTR) continue;
        if (r < 0) return r;
        if (r == 0) break;
        n += (size_t)r;
    }
    if (n == 0) return -FP_EINVAL;
    unsigned long v = 0;
    for (size_t i = 0; i < n; i++) {
        char c = buf[i];
        if (c == '\n' && i + 1 == n) break;
        if (c < '0' || c > '9') return -FP_EINVAL;
        v = v * 10UL + (unsigned long)(c - '0');
        if (v > 0x7fffffffUL) return -FP_EINVAL;
    }
    if (v == 0) return -FP_EINVAL;
    *out_id = (int)v;
    return 0;
}

static long sysv_index_write(int key, int shmid) {
    char path[FP_SYSV_PATH_MAX];
    if (sysv_index_path(key, path, sizeof(path)) != 0) return -FP_ENAMETOOLONG;
    char num[16];
    size_t o = 0;
    if (sysv_append_uint(num, sizeof(num), &o, (unsigned int)shmid) != 0)
        return -FP_ENAMETOOLONG;
    return sysv_publish_file(path, num, o, 0644, 0);
}

static void sysv_index_unlink(int key) {
    char path[FP_SYSV_PATH_MAX];
    if (sysv_index_path(key, path, sizeof(path)) == 0) sysv_unlink_path(path);
}

/* ---------- local segment table ---------- */
static FpShmSeg *sysv_seg_find(int shmid) {
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++)
        if (g_shm_segs[i].used && g_shm_segs[i].shmid == shmid)
            return &g_shm_segs[i];
    return NULL;
}

static void sysv_seg_set(FpShmSeg *n, int shmid, int key, unsigned long size,
                         unsigned int mode, unsigned int uid, unsigned int gid,
                         int cpid, long ctime, int deleted) {
    fp_memset(n, 0, sizeof(*n));
    n->used = 1;
    n->shmid = shmid;
    n->key = key;
    n->size = size;
    n->mode = mode & 0777U;
    n->uid = uid;
    n->gid = gid;
    n->cpid = cpid;
    n->ctime = ctime;
    n->deleted = deleted ? 1 : 0;
}

static void sysv_seg_retire_if_zero(int shmid) {
    FpShmSeg *seg = sysv_seg_find(shmid);
    if (seg && seg->nattch == 0) {
        seg->deleted = 1;
        seg->used = 0;
    }
}

static int sysv_reap_locked(int shmid, const char *path);

/* Retire local records for segments that no longer have a backing file (a
 * foreign RMID may have destroyed them) or are deleted with no local
 * attachments.  Caller holds g_shm_mu and the control lock. */
static void sysv_seg_reclaim_stale(void) {
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++) {
        FpShmSeg *s = &g_shm_segs[i];
        if (!s->used || s->nattch != 0) continue;
        char path[FP_SYSV_PATH_MAX];
        if (sysv_path(s->shmid, path, sizeof(path)) != 0) continue;
        if (s->deleted) {
            (void)sysv_reap_locked(s->shmid, path);
            continue;
        }
        if (!sysv_path_exists(path)) {
            s->deleted = 1;
            s->used = 0;
        }
    }
}

/* Retry deferred reaps for this process's own deleted records (e.g. after a
 * forked child's inherited lock_fd closed).  Caller holds mu + ctl. */
static void sysv_reap_local_deleted_locked(void) {
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++) {
        FpShmSeg *s = &g_shm_segs[i];
        if (!s->used || !s->deleted || s->nattch != 0) continue;
        char path[FP_SYSV_PATH_MAX];
        if (sysv_path(s->shmid, path, sizeof(path)) != 0) continue;
        (void)sysv_reap_locked(s->shmid, path);
    }
}

static FpShmSeg *sysv_seg_take_slot(void) {
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++)
        if (!g_shm_segs[i].used) return &g_shm_segs[i];
    sysv_seg_reclaim_stale();
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++)
        if (!g_shm_segs[i].used) return &g_shm_segs[i];
    return NULL;
}

/* Insert/update the local record from validated metadata.  Caller holds
 * g_shm_mu and the control lock. */
static FpShmSeg *sysv_seg_register(int shmid, const FpShmMeta *m, int key_fallback) {
    int key = m ? m->key : key_fallback;
    unsigned long size = m ? (unsigned long)m->size : 0UL;
    unsigned int mode = m ? m->mode : 0U;
    unsigned int uid = m ? m->uid : 0U;
    unsigned int gid = m ? m->gid : 0U;
    int cpid = m ? m->cpid : 0;
    long ctime = (m && m->ctime) ? (long)m->ctime : sysv_now();
    FpShmSeg *n = sysv_seg_find(shmid);
    if (n) {
        if (n->deleted) {
            if (n->nattch != 0) return NULL;
            sysv_seg_set(n, shmid, key, size, mode, uid, gid, cpid, ctime, 0);
        } else {
            n->key = key;
            n->size = size;
            n->mode = mode & 0777U;
            n->uid = uid;
            n->gid = gid;
            n->cpid = cpid;
            if (ctime) n->ctime = ctime;
        }
        return n;
    }
    n = sysv_seg_take_slot();
    if (!n) return NULL;
    sysv_seg_set(n, shmid, key, size, mode, uid, gid, cpid, ctime, 0);
    return n;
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

/* ---------- permission checks from meta ---------- */
/* want is a 3-bit requested permission level (R=4, W=2, X=1) for the
 * caller's class; no caller may pass a full 9-bit POSIX mode here. */
static int sysv_perm_ok(const FpShmMeta *m, unsigned int want) {
    if (want == 0) return 1;
    unsigned int euid = sysv_cur_euid();
    if (euid == 0) return 1;
    unsigned int have;
    if (euid == m->uid)
        have = (m->mode >> 6) & 7U;
    else if (sysv_cur_egid() == m->gid)
        have = (m->mode >> 3) & 7U;
    else
        have = m->mode & 7U;
    return (want & ~have) == 0;
}

/* shmget() requests pass a full 9-bit POSIX mode on an existing segment:
 * all requested mode bits must exist in meta.mode and the caller's class
 * must grant every requested permission level. */
static int sysv_mode_perm_ok(const FpShmMeta *m, unsigned int req_mode) {
    req_mode &= 0777U;
    if (req_mode == 0) return 1;
    if ((req_mode & ~m->mode) != 0) return 0;
    unsigned int levels =
        ((req_mode >> 6) | (req_mode >> 3) | req_mode) & 7U;
    return sysv_perm_ok(m, levels);
}

static int sysv_can_modify(const FpShmMeta *m) {
    unsigned int euid = sysv_cur_euid();
    return euid == 0 || euid == m->uid;
}

/* ---------- deletion / reaping ---------- */
static long sysv_remove_all_for_path(const char *path) {
    long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
    char aux[FP_SYSV_PATH_MAX];
    if (sysv_deleted_marker(path, aux, sizeof(aux)) == 0) sysv_unlink_path(aux);
    if (sysv_meta_path_from(path, aux, sizeof(aux)) == 0) sysv_unlink_path(aux);
    return ur;
}

/* Caller holds g_shm_mu and the control lock.  Returns 1 when the backing
 * path and its marker/metadata are gone, 0 while live attachments hold it. */
static int sysv_reap_locked(int shmid, const char *path) {
    if (!sysv_is_deleted(path)) {
        if (!sysv_path_exists(path)) {
            sysv_seg_retire_if_zero(shmid);
            return 1;
        }
        return 0;
    }
    FpShmFd fd FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
    fd.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
    if (fd.fd < 0) {
        long e = fd.fd;
        fd.fd = -1;
        if (e == -FP_ENOENT) {
            char aux[FP_SYSV_PATH_MAX];
            if (sysv_deleted_marker(path, aux, sizeof(aux)) == 0) sysv_unlink_path(aux);
            if (sysv_meta_path_from(path, aux, sizeof(aux)) == 0) sysv_unlink_path(aux);
            sysv_seg_retire_if_zero(shmid);
            return 1;
        }
        return 0;
    }
    long lr = shm_flock(fd.fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
    if (lr == -FP_EAGAIN) return 0;
    if (lr != 0 && lr != -FP_ENOSYS && lr != -FP_EOPNOTSUPP && lr != -FP_EINVAL)
        return 0;
    long ur = sysv_remove_all_for_path(path);
    if (ur == 0 || ur == -FP_ENOENT) {
        sysv_seg_retire_if_zero(shmid);
        return 1;
    }
    return 0;
}

static void sysv_try_reap(int shmid) {
    FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
    mu.held = 0;
    if (!sysv_mu_acquire(&mu)) return;
    FpShmCtl ctl FP_SHM_CLEANUP(sysv_ctl_cleanup);
    ctl.fd = -1;
    if (sysv_ctl_acquire(&ctl) != 0) return;
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0) return;
    (void)sysv_reap_locked(shmid, path);
}

/* ---------- section helpers (caller holds mu + ctl) ---------- */
/* Resolve a named key index.  Returns 0 live (out_id and out_meta valid),
 * 1 absent (stale index removed), or negative errno. */
static long sysv_lookup_live_locked(int key, int *out_id, FpShmMeta *out_meta) {
    int id = 0;
    long ir = sysv_index_read(key, &id);
    if (ir == -FP_ENOENT) return 1;
    if (ir == -FP_ELOOP) return -FP_ELOOP;
    if (ir != 0) {
        if (ir == -FP_EINVAL) {
            sysv_index_unlink(key);
            return 1;
        }
        return ir;
    }
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(id, path, sizeof(path)) != 0) return -FP_ENAMETOOLONG;
    if (sysv_is_deleted(path)) {
        sysv_index_unlink(key);
        return 1;
    }
    long bs = sysv_backing_state(path);
    if (bs == 0) {
        sysv_index_unlink(key);
        char meta[FP_SYSV_PATH_MAX];
        if (sysv_meta_path(id, meta, sizeof(meta)) == 0) sysv_unlink_path(meta);
        return 1;
    }
    if (bs < 0) return bs;
    FpShmMeta m;
    long mr = sysv_meta_read(id, &m);
    if (mr != 0) {
        if (mr == -FP_ENOENT || mr == -FP_EIO) {
            sysv_index_unlink(key);
            return 1;
        }
        if (mr == -FP_ELOOP) return -FP_ELOOP;
        return mr;
    }
    if (m.key != key) {
        sysv_index_unlink(key);
        return 1;
    }
    *out_id = id;
    *out_meta = m;
    return 0;
}

/* Allocate a unique positive shmid by opening its backing path with
 * O_CREAT|O_EXCL, then publish meta (and key index for named keys). */
static long sysv_create_segment(int key, unsigned int mode, unsigned long size,
                                FpShmMeta *out_meta, int *out_id) {
    unsigned int pid_u = (unsigned int)raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
    if ((int)pid_u < 0) pid_u = 0;
    long now = sysv_now();
    unsigned int seq = __atomic_fetch_add(&g_shm_priv_seq, 1U, __ATOMIC_RELAXED);
    uint64_t mix = (uint64_t)pid_u * 0x9e3779b1ULL +
                   (uint64_t)now * 0x85ebca6bULL +
                   (uint64_t)seq * 0xc2b2ae35ULL;
    uint32_t base = (uint32_t)(mix & 0x7fffffffU);
    if (base == 0) base = 1;
    for (int tries = 0; tries < FP_SYSV_ALLOC_TRIES; tries++) {
        uint32_t cand = base + (uint32_t)tries;
        if (cand > 0x7fffffffU) cand -= 0x7fffffffU;
        if (cand == 0) cand = 1;
        char path[FP_SYSV_PATH_MAX];
        if (sysv_path((int)cand, path, sizeof(path)) != 0) return -FP_ENAMETOOLONG;
        long fd = sysv_open(path, FP_O_RDWR | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
        if (fd < 0) {
            int e = (int)-fd;
            if (e == FP_EEXIST) continue;
            return fd;
        }
        long fr = fp_call(FP_NR_fchmod, fd, 0600, 0, 0, 0, 0);
        long tr = fr == 0 ? fp_call(FP_NR_ftruncate, fd, (long)size, 0, 0, 0, 0)
                          : (fr < 0 ? fr : -FP_EIO);
        sysv_close_fd(fd);
        if (tr != 0) {
            sysv_unlink_path(path);
            return tr < 0 ? tr : -FP_EIO;
        }
        FpShmMeta m;
        fp_memset(&m, 0, sizeof(m));
        m.magic = FP_SYSV_META_MAGIC;
        m.version = FP_SYSV_META_VERSION;
        m.key = key;
        m.mode = mode & 0777U;
        m.uid = sysv_cur_euid();
        m.gid = sysv_cur_egid();
        m.cpid = (int)pid_u;
        m.lpid = 0;
        m.size = (uint64_t)size;
        m.ctime = (int64_t)now;
        long mr = sysv_meta_write((int)cand, &m, 0);
        if (mr != 0) {
            sysv_unlink_path(path);
            return mr;
        }
        if (key != 0) {
            long ir = sysv_index_write(key, (int)cand);
            if (ir != 0) {
                char meta[FP_SYSV_PATH_MAX];
                if (sysv_meta_path((int)cand, meta, sizeof(meta)) == 0)
                    sysv_unlink_path(meta);
                sysv_unlink_path(path);
                return ir;
            }
        }
        *out_meta = m;
        *out_id = (int)cand;
        return 0;
    }
    return -FP_ENOSPC;
}

static void sysv_abandon_generation(int key, int shmid) {
    if (key != 0) sysv_index_unlink(key);
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) == 0)
        (void)sysv_remove_all_for_path(path);
}

int shmget(int key, size_t size, int shmflg) {
    unsigned int mode = (unsigned int)shmflg & 0777U;
    FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
    mu.held = 0;
    if (!sysv_mu_acquire(&mu)) return shm_fail(FP_EBUSY);
    FpShmCtl ctl FP_SHM_CLEANUP(sysv_ctl_cleanup);
    ctl.fd = -1;
    long cr = sysv_ctl_acquire(&ctl);
    if (cr != 0) return shm_fail((int)-cr);
    sysv_reap_local_deleted_locked();

    if (key == 0) {
        if (size == 0 || size > 0x7fffffffUL) return shm_fail(FP_EINVAL);
        FpShmMeta meta;
        int id = 0;
        long r = sysv_create_segment(0, mode, (unsigned long)size, &meta, &id);
        if (r != 0) return shm_fail((int)-r);
        if (!sysv_seg_register(id, &meta, 0)) {
            char path[FP_SYSV_PATH_MAX];
            if (sysv_path(id, path, sizeof(path)) == 0)
                (void)sysv_remove_all_for_path(path);
            return shm_fail(FP_ENOSPC);
        }
        return id;
    }

    int live_id = 0;
    FpShmMeta meta;
    long lr = sysv_lookup_live_locked(key, &live_id, &meta);
    if (lr < 0) return shm_fail((int)-lr);
    if (lr == 0) {
        if ((shmflg & (FP_SHM_IPC_CREAT | FP_SHM_IPC_EXCL)) ==
            (FP_SHM_IPC_CREAT | FP_SHM_IPC_EXCL))
            return shm_fail(FP_EEXIST);
        if (size != 0 && (unsigned long)size > (unsigned long)meta.size)
            return shm_fail(FP_EINVAL);
        if (!sysv_mode_perm_ok(&meta, mode)) return shm_fail(FP_EACCES);
        if (!sysv_seg_register(live_id, &meta, key)) return shm_fail(FP_ENOSPC);
        return live_id;
    }

    if (!(shmflg & FP_SHM_IPC_CREAT)) return shm_fail(FP_ENOENT);
    if (size == 0 || size > 0x7fffffffUL) return shm_fail(FP_EINVAL);
    long r = sysv_create_segment(key, mode, (unsigned long)size, &meta, &live_id);
    if (r != 0) return shm_fail((int)-r);
    if (!sysv_seg_register(live_id, &meta, key)) {
        sysv_abandon_generation(key, live_id);
        return shm_fail(FP_ENOSPC);
    }
    return live_id;
}

void *shmat(int shmid, const void *shmaddr, int shmflg) {
    (void)shmaddr;  /* requested address is accepted but not honoured */
    if (shmid <= 0) {
        set_err_int(FP_EINVAL);
        return (void *)(uintptr_t)-1;
    }
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0) {
        set_err_int(FP_ENAMETOOLONG);
        return (void *)(uintptr_t)-1;
    }

    /* Open/fstat the backing file without holding the local table lock or
     * the cross-process control lock. */
    int oflags = ((shmflg & FP_SHM_SHM_RDONLY) ? FP_O_RDONLY : FP_O_RDWR) |
                 FP_O_NOFOLLOW | FP_O_CLOEXEC;
    FpShmFd backing FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
    backing.fd = -1;
    backing.fd = sysv_open(path, oflags, 0);
    if (backing.fd < 0) {
        long e = backing.fd;
        backing.fd = -1;
        if (e == -FP_ENOENT) {
            int err = FP_EINVAL;
            if (sysv_is_deleted(path)) {
                err = FP_SHM_EIDRM;
            } else {
                FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
                mu.held = 0;
                if (!sysv_mu_acquire(&mu)) {
                    set_err_int(FP_EBUSY);
                    return (void *)(uintptr_t)-1;
                }
                FpShmSeg *s = sysv_seg_find(shmid);
                if (s) {
                    if (s->deleted) err = FP_SHM_EIDRM;
                    if (s->nattch == 0) {
                        s->deleted = 1;
                        s->used = 0;
                    }
                }
            }
            set_err_int(err);
            return (void *)(uintptr_t)-1;
        }
        set_err_int((int)-e);
        return (void *)(uintptr_t)-1;
    }
    struct fp_stat st;
    fp_memset(&st, 0, sizeof(st));
    long fr = fp_call(FP_NR_fstat, backing.fd, (long)&st, 0, 0, 0, 0);
    if (fr != 0 || st.st_size <= 0) {
        set_err_int(fr != 0 ? ((fr < 0 && fr >= -4095) ? (int)-fr : FP_EIO) : FP_EINVAL);
        return (void *)(uintptr_t)-1;
    }
    unsigned long len = (unsigned long)st.st_size;

    int fresh = 1;
    int have_meta = 0;
    int deleted_flag = 0;
    int had_local_deleted = 0;
    FpShmMeta meta;
    fp_memset(&meta, 0, sizeof(meta));

    /* Validation under mu -> ctl: local table lookup, meta/permission,
     * deleted state.  Both locks are released before lock-probe and mmap. */
    {
        FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
        mu.held = 0;
        if (!sysv_mu_acquire(&mu)) {
            set_err_int(FP_EBUSY);
            return (void *)(uintptr_t)-1;
        }
        FpShmSeg *seg = sysv_seg_find(shmid);
        if (seg && seg->deleted) had_local_deleted = 1;
        if (seg && seg->deleted && seg->nattch == 0) {
            seg->used = 0;
            seg = NULL;
        }
        fresh = (seg == NULL);
        FpShmCtl ctl FP_SHM_CLEANUP(sysv_ctl_cleanup);
        ctl.fd = -1;
        if (fresh) {
            long cr = sysv_ctl_acquire(&ctl);
            if (cr != 0) {
                set_err_int((int)-cr);
                return (void *)(uintptr_t)-1;
            }
            seg = sysv_seg_find(shmid);
            if (seg && seg->deleted) had_local_deleted = 1;
            if (seg && seg->deleted && seg->nattch == 0) {
                seg->used = 0;
                seg = NULL;
            }
            fresh = (seg == NULL);
        }
        long mr = sysv_meta_read(shmid, &meta);
        if (mr == 0) {
            have_meta = 1;
        } else if (mr == -FP_ENOENT) {
            if (fresh) {
                set_err_int((sysv_is_deleted(path) || had_local_deleted)
                                ? FP_SHM_EIDRM : FP_EINVAL);
                return (void *)(uintptr_t)-1;
            }
            if (seg) {
                fp_memset(&meta, 0, sizeof(meta));
                meta.magic = FP_SYSV_META_MAGIC;
                meta.version = FP_SYSV_META_VERSION;
                meta.key = seg->key;
                meta.mode = seg->mode;
                meta.uid = seg->uid;
                meta.gid = seg->gid;
                meta.cpid = seg->cpid;
                meta.size = seg->size;
                meta.ctime = seg->ctime;
                have_meta = 1;
            }
        } else {
            set_err_int((int)-mr);
            return (void *)(uintptr_t)-1;
        }
        if (have_meta) {
            unsigned int want = 4U | ((shmflg & FP_SHM_SHM_RDONLY) ? 0U : 2U);
            if (!sysv_perm_ok(&meta, want)) {
                set_err_int(FP_EACCES);
                return (void *)(uintptr_t)-1;
            }
        }
        if (fresh) {
            if (sysv_is_deleted(path)) {
                FpShmFd probe FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
                probe.fd = -1;
                probe.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
                if (probe.fd < 0) {
                    long e = probe.fd;
                    probe.fd = -1;
                    set_err_int((int)-e);
                    return (void *)(uintptr_t)-1;
                }
                long er = shm_flock(probe.fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
                if (er == 0) {
                    /* No live attachments: remove the dead generation. */
                    (void)sysv_remove_all_for_path(path);
                    sysv_seg_retire_if_zero(shmid);
                    set_err_int(FP_SHM_EIDRM);
                    return (void *)(uintptr_t)-1;
                }
                if (er != -FP_EAGAIN && er != -FP_ENOSYS &&
                    er != -FP_EOPNOTSUPP && er != -FP_EINVAL) {
                    set_err_int((int)-er);
                    return (void *)(uintptr_t)-1;
                }
                deleted_flag = 1;
            }
        } else {
            deleted_flag = (seg && seg->deleted) || sysv_is_deleted(path);
        }
    }

    /* Keep the attachment lock on a distinct open file description: the
     * mapping fd itself is closed after mmap, and dup() would share one
     * description rather than create a per-attachment flock owner. */
    FpShmFd lockf FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
    lockf.fd = -1;
    lockf.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
    if (lockf.fd >= 0) {
        /* Blocking SH: every LOCK_EX on a backing file is non-blocking, so
         * no cycle is possible; the earlier EX|NB probe under ctl already
         * cleared the deleted-with-attachments case.  Filesystems without
         * flock support simply skip the attachment marker. */
        long lr = shm_flock(lockf.fd, FP_SHM_LOCK_SH);
        if (lr == -FP_ENOSYS || lr == -FP_EOPNOTSUPP || lr == -FP_EINVAL ||
            lr == -FP_ENOLCK) {
            sysv_fd_guard_cleanup(&lockf);
        } else if (lr != 0) {
            sysv_fd_guard_cleanup(&lockf);
            set_err_int((int)-lr);
            return (void *)(uintptr_t)-1;
        }
    }

    int prot = FP_PROT_READ | ((shmflg & FP_SHM_SHM_RDONLY) ? 0 : FP_PROT_WRITE);
    long m = raw_sc(FP_NR_mmap, 0, (long)len, prot, FP_MAP_SHARED, backing.fd, 0);
    sysv_fd_guard_cleanup(&backing);
    if (m < 0 && m >= -4095) {
        set_err_int((int)-m);
        return (void *)(uintptr_t)-1;
    }
    void *addr = (void *)(uintptr_t)m;

    /* Publish under re-acquired mu -> ctl after re-validating that the
     * generation still exists and the deleted marker matches the decision
     * made before lock-probe/mmap. */
    {
        FpShmMu mu2 FP_SHM_CLEANUP(sysv_mu_cleanup);
        mu2.held = 0;
        if (!sysv_mu_acquire(&mu2)) {
            (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
            set_err_int(FP_EBUSY);
            return (void *)(uintptr_t)-1;
        }
        FpShmCtl ctl2 FP_SHM_CLEANUP(sysv_ctl_cleanup);
        ctl2.fd = -1;
        long cr2 = sysv_ctl_acquire(&ctl2);
        if (cr2 != 0) {
            (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
            set_err_int((int)-cr2);
            return (void *)(uintptr_t)-1;
        }
        FpShmMeta meta2;
        fp_memset(&meta2, 0, sizeof(meta2));
        long mr2 = sysv_meta_read(shmid, &meta2);
        int valid = 1;
        if (have_meta) {
            if (mr2 != 0) valid = 0;
        } else {
            if (mr2 != 0 && mr2 != -FP_ENOENT) valid = 0;
        }
        if (valid && sysv_backing_state(path) != 1) valid = 0;
        int now_deleted = sysv_is_deleted(path);
        if (valid && now_deleted != deleted_flag) valid = 0;
        if (!valid) {
            sysv_fd_guard_cleanup(&lockf);
            if (now_deleted) (void)sysv_reap_locked(shmid, path);
            (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
            set_err_int(FP_SHM_EIDRM);
            return (void *)(uintptr_t)-1;
        }
        FpShmSeg *seg = sysv_seg_find(shmid);
        if (seg && seg->deleted && seg->nattch == 0) {
            seg->used = 0;
            seg = NULL;
        }
        int seg_created = 0;
        if (!seg) {
            seg = sysv_seg_take_slot();
            if (!seg) {
                sysv_fd_guard_cleanup(&lockf);
                (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
                set_err_int(FP_ENOSPC);
                return (void *)(uintptr_t)-1;
            }
            const FpShmMeta *use = have_meta ? &meta2 : NULL;
            sysv_seg_set(seg, shmid,
                         use ? use->key : shmid,
                         (unsigned long)st.st_size,
                         use ? use->mode : ((unsigned int)st.st_mode & 0777U),
                         use ? use->uid : st.st_uid,
                         use ? use->gid : st.st_gid,
                         use ? use->cpid : 0,
                         (use && use->ctime) ? (long)use->ctime : st.fp_st_ctime,
                         deleted_flag);
            seg_created = 1;
        } else if (deleted_flag) {
            seg->deleted = 1;
        }
        if (sysv_record_map(addr, len, shmid, lockf.fd) != 0) {
            if (seg_created) seg->used = 0;
            sysv_fd_guard_cleanup(&lockf);
            (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
            set_err_int(FP_ENOMEM);
            return (void *)(uintptr_t)-1;
        }
        lockf.fd = -1; /* ownership transferred to the attachment table */
        seg->nattch++;
        return addr;
    }
}

int shmdt(const void *shmaddr) {
    if (!shmaddr) return shm_fail(FP_EINVAL);
    FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
    mu.held = 0;
    if (!sysv_mu_acquire(&mu)) return shm_fail(FP_EBUSY);
    FpShmMap *m = NULL;
    for (int i = 0; i < FP_SYSV_MAX_MAPS; i++) {
        if (g_shm_maps[i].addr && g_shm_maps[i].addr == shmaddr) {
            m = &g_shm_maps[i];
            break;
        }
    }
    if (!m) return shm_fail(FP_EINVAL);
    void *addr = m->addr;
    unsigned long len = m->len;
    int shmid = m->shmid;
    long lock_fd = m->lock_fd;
    m->addr = NULL;
    m->len = 0;
    m->shmid = 0;
    m->lock_fd = -1;
    FpShmSeg *seg = sysv_seg_find(shmid);
    int last_local = 0;
    int seg_deleted = 0;
    if (seg) {
        if (seg->nattch > 0) seg->nattch--;
        last_local = (seg->nattch == 0);
        seg_deleted = seg->deleted;
        if (seg->deleted && seg->nattch == 0) seg->used = 0;
    }
    long r = raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
    if (lock_fd >= 0) sysv_close_fd(lock_fd);
    char path[FP_SYSV_PATH_MAX];
    int have_path = (sysv_path(shmid, path, sizeof(path)) == 0);
    if (last_local && have_path && (seg_deleted || sysv_is_deleted(path))) {
        FpShmCtl ctl FP_SHM_CLEANUP(sysv_ctl_cleanup);
        ctl.fd = -1;
        if (sysv_ctl_acquire(&ctl) == 0)
            (void)sysv_reap_locked(shmid, path);
    }
    if (r < 0) return shm_fail((int)-r);
    return 0;
}

int shmctl(int shmid, int cmd, void *buf) {
    if (shmid <= 0) return shm_fail(FP_EINVAL);
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0)
        return shm_fail(FP_ENAMETOOLONG);

    if (cmd == FP_SHM_IPC_RMID) {
        FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
        mu.held = 0;
        if (!sysv_mu_acquire(&mu)) return shm_fail(FP_EBUSY);
        FpShmCtl ctl FP_SHM_CLEANUP(sysv_ctl_cleanup);
        ctl.fd = -1;
        long cr = sysv_ctl_acquire(&ctl);
        if (cr != 0) return shm_fail((int)-cr);

        FpShmMeta meta;
        int have_meta = 0;
        long mr = sysv_meta_read(shmid, &meta);
        if (mr == 0) {
            have_meta = 1;
        } else if (mr != -FP_ENOENT) {
            return shm_fail((int)-mr);
        }
        long bs = sysv_backing_state(path);
        if (bs < 0) return shm_fail((int)-bs);
        if (!have_meta && bs == 0) return shm_fail(FP_EINVAL);
        if (have_meta && !sysv_can_modify(&meta)) return shm_fail(FP_EPERM);
        /* A repeated RMID on a segment already marked for deletion
         * (deferred because attachments remain) is EINVAL. */
        if (sysv_is_deleted(path)) return shm_fail(FP_EINVAL);

        FpShmSeg *seg = sysv_seg_find(shmid);
        int key = have_meta ? meta.key : (seg ? seg->key : 0);
        if (key != 0) {
            int idx_id = 0;
            long ir = sysv_index_read(key, &idx_id);
            if (ir == 0 && idx_id == shmid) sysv_index_unlink(key);
        }
        sysv_mark_deleted(path);
        if (seg) seg->deleted = 1;

        int removed = 0;
        FpShmFd fd FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
        fd.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd.fd >= 0) {
            long lr = shm_flock(fd.fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
            int try_unlink = 0;
            if (lr == 0) try_unlink = 1;
            else if (lr == -FP_EAGAIN) try_unlink = 0;
            else if (lr == -FP_ENOSYS || lr == -FP_EOPNOTSUPP || lr == -FP_EINVAL)
                try_unlink = 1;
            if (try_unlink) {
                long ur = sysv_remove_all_for_path(path);
                if (ur == 0 || ur == -FP_ENOENT) removed = 1;
            }
        } else {
            long e = fd.fd;
            fd.fd = -1;
            if (e == -FP_ENOENT) {
                char aux[FP_SYSV_PATH_MAX];
                if (sysv_deleted_marker(path, aux, sizeof(aux)) == 0) sysv_unlink_path(aux);
                if (sysv_meta_path_from(path, aux, sizeof(aux)) == 0) sysv_unlink_path(aux);
                removed = 1;
            } else {
                return shm_fail((int)-e);
            }
        }
        seg = sysv_seg_find(shmid);
        if (removed && seg && seg->nattch == 0) {
            seg->deleted = 1;
            seg->used = 0;
        }
        (void)removed;
        return 0;
    }

    if (cmd == FP_SHM_IPC_SET) {
        if (!buf) return shm_fail(FP_EFAULT);
        const struct fp_shmid64_ds *ds = (const struct fp_shmid64_ds *)buf;
        unsigned int want = ds->mode & 0777U;
        FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
        mu.held = 0;
        if (!sysv_mu_acquire(&mu)) return shm_fail(FP_EBUSY);
        FpShmCtl ctl FP_SHM_CLEANUP(sysv_ctl_cleanup);
        ctl.fd = -1;
        long cr = sysv_ctl_acquire(&ctl);
        if (cr != 0) return shm_fail((int)-cr);
        FpShmMeta meta;
        long mr = sysv_meta_read(shmid, &meta);
        if (mr != 0) {
            if (mr == -FP_ENOENT) {
                long bs = sysv_backing_state(path);
                if (bs <= 0) return shm_fail(bs < 0 ? (int)-bs : FP_EINVAL);
                struct fp_stat bst;
                fp_memset(&bst, 0, sizeof(bst));
                int have_bst = 0;
                FpShmFd bf FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
                bf.fd = -1;
                bf.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
                if (bf.fd >= 0) {
                    if (fp_call(FP_NR_fstat, bf.fd, (long)&bst, 0, 0, 0, 0) == 0)
                        have_bst = 1;
                } else if (-bf.fd == FP_EACCES) {
                    if (fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path,
                                (long)&bst, FP_AT_SYMLINK_NOFOLLOW, 0, 0) == 0)
                        have_bst = 1;
                } else {
                    long e = bf.fd;
                    bf.fd = -1;
                    return shm_fail((int)-e);
                }
                if (!have_bst) return shm_fail(FP_EIO);
                FpShmSeg *s0 = sysv_seg_find(shmid);
                fp_memset(&meta, 0, sizeof(meta));
                meta.magic = FP_SYSV_META_MAGIC;
                meta.version = FP_SYSV_META_VERSION;
                meta.key = s0 ? s0->key : 0;
                meta.mode = s0 ? s0->mode : ((unsigned int)bst.st_mode & 0777U);
                meta.uid = bst.st_uid;
                meta.gid = bst.st_gid;
                meta.cpid = s0 ? s0->cpid : 0;
                meta.size = (unsigned long)bst.st_size;
                meta.ctime = bst.fp_st_ctime;
            } else {
                return shm_fail((int)-mr);
            }
        }
        if (!sysv_can_modify(&meta)) return shm_fail(FP_EPERM);
        meta.mode = want;
        long wr = sysv_meta_write(shmid, &meta, 1);
        if (wr != 0) return shm_fail((int)-wr);
        FpShmSeg *seg = sysv_seg_find(shmid);
        if (seg) seg->mode = want;
        return 0;
    }

    if (cmd == FP_SHM_IPC_STAT) {
        if (!buf) return shm_fail(FP_EFAULT);
        FpShmSeg local;
        int have_seg = 0;
        {
            FpShmMu mu FP_SHM_CLEANUP(sysv_mu_cleanup);
            mu.held = 0;
            if (!sysv_mu_acquire(&mu)) return shm_fail(FP_EBUSY);
            FpShmSeg *seg = sysv_seg_find(shmid);
            if (seg) {
                local = *seg;
                have_seg = 1;
            }
        }
        FpShmMeta meta;
        int have_meta = 0;
        long mr = sysv_meta_read(shmid, &meta);
        if (mr == 0) {
            have_meta = 1;
        } else if (mr != -FP_ENOENT) {
            return shm_fail((int)-mr);
        }
        FpShmFd fd FP_SHM_CLEANUP(sysv_fd_guard_cleanup);
        fd.fd = -1;
        fd.fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        int fd_eaccess = 0;
        if (fd.fd < 0) {
            long e = fd.fd;
            fd.fd = -1;
            if (e == -FP_ENOENT) {
                if (have_seg && local.deleted) return shm_fail(FP_SHM_EIDRM);
                return shm_fail(FP_EINVAL);
            }
            if (e == -FP_EACCES) {
                if (!have_meta) return shm_fail(FP_EACCES);
                fd_eaccess = 1;
            } else {
                return shm_fail((int)-e);
            }
        }
        struct fp_stat st;
        int have_st = 0;
        if (!fd_eaccess) {
            long fr = fp_call(FP_NR_fstat, fd.fd, (long)&st, 0, 0, 0, 0);
            if (fr != 0)
                return shm_fail(fr < 0 && fr >= -4095 ? (int)-fr : FP_EIO);
            have_st = 1;
        }
        unsigned long local_nattch = have_seg ? (unsigned long)local.nattch : 0UL;
        unsigned long nattch = local_nattch;
        if (have_st && local_nattch == 0) {
            long lr = shm_flock(fd.fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
            if (lr == -FP_EAGAIN) nattch = 1;
        }
        sysv_fd_guard_cleanup(&fd);

        struct fp_shmid64_ds ds;
        fp_memset(&ds, 0, sizeof(ds));
        /* local is only fully populated on the have_seg path; zero the
         * fields read below on the other paths (compiler-visible). */
        if (!have_seg) {
            local.ctime = 0;
            local.key = 0;
            local.uid = 0;
            local.gid = 0;
            local.mode = 0;
            local.size = 0;
            local.cpid = 0;
        }
        ds.key = have_meta ? (uint32_t)meta.key
                           : (have_seg ? (uint32_t)local.key : (uint32_t)shmid);
        ds.uid = have_meta ? meta.uid
                           : (have_seg ? local.uid : (have_st ? st.st_uid : 0U));
        ds.gid = have_meta ? meta.gid
                           : (have_seg ? local.gid : (have_st ? st.st_gid : 0U));
        ds.cuid = ds.uid;
        ds.cgid = ds.gid;
        ds.mode = have_meta ? meta.mode
                            : (have_seg ? local.mode
                                        : (have_st ? ((unsigned int)st.st_mode & 0777U) : 0U));
        ds.segsz = have_st ? (uint64_t)st.st_size
                           : (have_meta ? meta.size : (have_seg ? local.size : 0UL));
        ds.atime = have_st ? st.fp_st_atime : 0;
        ds.dtime = 0;
        ds.ctime = (have_meta && meta.ctime) ? (long)meta.ctime
                                             : (have_seg && local.ctime
                                                    ? local.ctime
                                                    : (have_st ? st.fp_st_ctime : 0));
        ds.cpid = have_meta ? meta.cpid : (have_seg ? local.cpid : 0);
        ds.lpid = have_meta ? meta.lpid : 0;
        ds.nattch = nattch;
        *((struct fp_shmid64_ds *)buf) = ds;

        if (local_nattch == 0 && sysv_is_deleted(path)) sysv_try_reap(shmid);
        return 0;
    }

    return shm_fail(FP_EINVAL);
}
