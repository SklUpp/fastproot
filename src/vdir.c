/* vdir -- split from trap.c (Wave 4, behavior-preserving).
 * Directory-fd identity table: (dev,ino) slots, probed flags, aliasing on dup.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

FpVdirSlot g_vdirs[FP_MAX_VDIRS];
volatile uint64_t g_vdir_mask = 0;
volatile uint64_t g_vdir_word = 0;

static int vdir_lock_acquire(void) {
    return tid_lock_acquire(&g_vdir_word, fp_thread_token());
}

static void vdir_lock_release(void) {
    tid_lock_release(&g_vdir_word);
}

int has_bind_children(const char *guest_dir) {
    size_t glen = fp_strlen(guest_dir);
    if (glen >= FP_PATH_MAX) return 0;
    if (g_cfg->android_compat && fp_strcmp(guest_dir, "/") == 0)
        return 1;
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        if (glen == 1 && guest_dir[0] == '/') {
            if (b->glen > 1 && b->guest[0] == '/')
                return 1;
        } else if (b->glen > glen && fp_memcmp(b->guest, guest_dir, glen) == 0 && b->guest[glen] == '/') {
            return 1;
        }
    }
    return 0;
}

volatile uint32_t g_vdir_high_count = 0;
uint8_t g_dirfd_safe[FP_DIRFD_SAFE_SZ];
uint8_t g_vdir_probed[FP_DIRFD_SAFE_SZ];
int vdir_fd_identity(int fd, uint64_t *dev, uint64_t *ino, int *is_dir) {
    unsigned char st[256];
    if (fp_sc2(FP_NR_fstat, fd, (long)st) != 0)
        return -1;
    fp_memcpy(dev, st, 8);       /* struct stat: st_dev lo, st_ino lo */
    fp_memcpy(ino, st + 8, 8);
    if (is_dir) {
        unsigned int m = 0;
        fp_memcpy(&m, st + 16, 4); /* struct stat: st_mode follows dev+ino */
        *is_dir = FP_S_ISDIR(m);
    }
    return 0;
}

static void vdir_clear_slot_unlocked(int i) {
    int fd = g_vdirs[i].fd;
    g_vdirs[i].fd = -1;
    g_vdirs[i].done = 0;
    g_vdirs[i].synthetic = 0;
    g_vdirs[i].kernel_eof = 0;
    g_vdirs[i].emitted = 0;
    g_vdirs[i].eof_pos = 0;
    g_vdirs[i].ov_off = 0;
    g_vdirs[i].dev = 0;
    g_vdirs[i].ino = 0;
    g_vdirs[i].guest[0] = '\0';
    __atomic_store_n(&g_vdirs[i].used, 0, __ATOMIC_RELEASE);
    if (fd >= 64) __atomic_sub_fetch(&g_vdir_high_count, 1U, __ATOMIC_RELEASE);
    else if (fd >= 0) __atomic_and_fetch(&g_vdir_mask, ~(1ULL << fd), __ATOMIC_RELEASE);
}

static void vdir_clear_unlocked(int fd) {
    if (fd < 0) return;
    if (fd < 64) {
        if (!(__atomic_load_n(&g_vdir_mask, __ATOMIC_RELAXED) & (1ULL << fd))) return;
    } else if (__atomic_load_n(&g_vdir_high_count, __ATOMIC_RELAXED) == 0) {
        return;
    }
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        vdir_clear_slot_unlocked(i);
    }
    if (fd < 64) __atomic_and_fetch(&g_vdir_mask, ~(1ULL << fd), __ATOMIC_RELEASE);
}

void vdir_clear(int fd) {
    if (fp_in_vfork_child()) return;
    if (!vdir_lock_acquire()) return;
    vdir_clear_unlocked(fd);
    vdir_lock_release();
}

/* Range clear under one lock acquisition: close_range used to read
 * slot fds unlocked and re-enter the lock per fd through vdir_clear. */
void vdir_clear_range(uint32_t first, uint32_t last) {
    if (fp_in_vfork_child()) return;
    if (!vdir_lock_acquire()) return;
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used) continue;
        int fd = g_vdirs[i].fd;
        if (fd >= 0 && (uint32_t)fd >= first && (uint32_t)fd <= last)
            vdir_clear_slot_unlocked(i);
    }
    vdir_lock_release();
}

/* Fork child is single-threaded and inherits a by-value copy of the
 * table.  Rebuild mask/high-count from the slots that survived whole;
 * a slot caught mid-clear/mid-register at fork (used=1 with fd<0 or an
 * empty guest path) is dropped instead of leaking a phantom entry that
 * would underflow g_vdir_high_count on a later clear. */
void vdir_after_fork(void) {
    __atomic_store_n(&g_vdir_mask, 0ULL, __ATOMIC_RELEASE);
    __atomic_store_n(&g_vdir_high_count, 0U, __ATOMIC_RELEASE);
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used) continue;
        int fd = g_vdirs[i].fd;
        if (fd < 0 || g_vdirs[i].guest[0] == '\0') {
            g_vdirs[i].fd = -1;
            g_vdirs[i].guest[0] = '\0';
            __atomic_store_n(&g_vdirs[i].used, 0, __ATOMIC_RELEASE);
            continue;
        }
        if (fd < 64) __atomic_or_fetch(&g_vdir_mask, 1ULL << fd, __ATOMIC_RELEASE);
        else __atomic_add_fetch(&g_vdir_high_count, 1U, __ATOMIC_RELEASE);
    }
}

static int vdir_register_unlocked(int fd, const char *guest_dir, int synthetic,
                                   uint64_t dev, uint64_t ino) {
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (g_vdirs[i].used) continue;
        g_vdirs[i].fd = fd;
        g_vdirs[i].done = 0;
        g_vdirs[i].synthetic = (uint8_t)(synthetic != 0);
        g_vdirs[i].kernel_eof = 0;
        g_vdirs[i].emitted = 0;
        g_vdirs[i].eof_pos = 0;
        g_vdirs[i].ov_off = 0;
        g_vdirs[i].dev = dev;
        g_vdirs[i].ino = ino;
        fp_strcpy(g_vdirs[i].guest, guest_dir);
        __atomic_store_n(&g_vdirs[i].used, 1, __ATOMIC_RELEASE);
        if (fd < 64) __atomic_or_fetch(&g_vdir_mask, (1ULL << fd), __ATOMIC_RELEASE);
        else __atomic_add_fetch(&g_vdir_high_count, 1U, __ATOMIC_RELEASE);
        return 1;
    }
    return 0;
}

/* close() is native, so a closed or reused fd leaves a stale slot behind.
 * When the table is full, evict one slot whose fd is gone (fcntl fails)
 * or no longer names the registered directory.  Identity checks run
 * WITHOUT the vdir lock; the slot is revalidated under the lock before
 * clearing, so a live re-registration is never evicted by mistake. */
static int vdir_evict_one_dead(void) {
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        int fd;
        uint64_t dev = 0, ino = 0;
        if (!vdir_lock_acquire()) return 0;
        if (!g_vdirs[i].used) { vdir_lock_release(); continue; }
        fd = g_vdirs[i].fd;
        dev = g_vdirs[i].dev;
        ino = g_vdirs[i].ino;
        vdir_lock_release();
        int dead = 0;
        if (fp_sc3(FP_NR_fcntl, fd, FP_F_GETFD, 0) < 0) {
            dead = 1;
        } else {
            uint64_t d2 = 0, i2 = 0;
            int is_dir = 0;
            if (vdir_fd_identity(fd, &d2, &i2, &is_dir) != 0 || !is_dir ||
                d2 != dev || i2 != ino)
                dead = 1;
        }
        if (!dead) continue;
        if (!vdir_lock_acquire()) return 0;
        if (g_vdirs[i].used && g_vdirs[i].fd == fd &&
            g_vdirs[i].dev == dev && g_vdirs[i].ino == ino) {
            vdir_clear_slot_unlocked(i);
            vdir_lock_release();
            return 1;
        }
        vdir_lock_release();
    }
    return 0;
}

int vdir_register(int fd, const char *guest_dir, int synthetic) {
    if (fd < 0 || fp_in_vfork_child()) return 0;
    size_t glen = fp_strlen(guest_dir);
    if (glen >= FP_PATH_MAX) return 0;
    uint64_t dev = 0, ino = 0;
    int is_dir = 0;
    if (vdir_fd_identity(fd, &dev, &ino, &is_dir) != 0 || !is_dir) {
        /* A reused fd must not keep the previous directory's slot. */
        vdir_clear(fd);
        return 0;
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!vdir_lock_acquire()) return 0;
        vdir_clear_unlocked(fd);
        int ok = vdir_register_unlocked(fd, guest_dir, synthetic, dev, ino);
        vdir_lock_release();
        if (ok) return 1;
        if (!vdir_evict_one_dead()) return 0;
    }
    return 0;
}
/* Synthetic entries are handed out with d_off in [FP_SYNTH_BASE, +items); once
 * the kernel part reported EOF it is never consulted again (some Android
 * kernels restart a directory at f_pos 0 after EOF, which would loop forever),
 * the repertoire is resumed from the stored cursor instead.  rewinddir() is not
 * intercepted, so a second listing pass sees only the kernel part. */

void vdir_store(int fd, uint32_t emitted, int kernel_eof, int done,
                       uint64_t eof_pos, uint64_t ov_off) {
    if (fp_in_vfork_child() || !vdir_lock_acquire()) return;
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        g_vdirs[i].emitted = emitted;
        g_vdirs[i].kernel_eof = (uint8_t)kernel_eof;
        g_vdirs[i].done = (uint8_t)done;
        g_vdirs[i].eof_pos = eof_pos;
        g_vdirs[i].ov_off = ov_off;
        break;
    }
    vdir_lock_release();
}

int vdir_snapshot(int fd, char *dir_guest, size_t dir_guest_sz,
                         int *is_syn, int *already_done, int *kernel_eof,
                         uint32_t *emitted, uint64_t *eof_pos, uint64_t *ov_off,
                         uint64_t *slot_dev, uint64_t *slot_ino) {
    int found = 0;
    if (dir_guest_sz == 0 || !vdir_lock_acquire()) return 0;
    dir_guest[0] = '\0';
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        fp_snprintf(dir_guest, dir_guest_sz, "%s", g_vdirs[i].guest);
        *is_syn = g_vdirs[i].synthetic;
        *already_done = g_vdirs[i].done;
        *kernel_eof = g_vdirs[i].kernel_eof;
        *emitted = g_vdirs[i].emitted;
        *eof_pos = g_vdirs[i].eof_pos;
        *ov_off = g_vdirs[i].ov_off;
        *slot_dev = g_vdirs[i].dev;
        *slot_ino = g_vdirs[i].ino;
        found = 1;
        break;
    }
    vdir_lock_release();
    return found;
}

/* A duplicated descriptor shares the file description, so it must keep the
 * same guest identity: otherwise a synthetic dir would leak the host tmp_dir
 * listing and a tracked dir would lose every bind entry on the duplicate. */
/* Guest name of a tracked directory fd, if the number still names the same
 * object; lets the path walker resolve /proc/self/fd/<N>/<rest> for synthetic
 * and bound-parent directories. */
int fp_vdir_guest(int fd, char *out, size_t out_sz) {
    if (fd < 0) return 0;
    /* Fast reject per class: a low fd with no mask bit, or any high fd
     * while no high slot exists, cannot have a vdir entry. */
    if (fd < 64) {
        if (!((__atomic_load_n(&g_vdir_mask, __ATOMIC_ACQUIRE) >> fd) & 1U))
            return 0;
    } else if (__atomic_load_n(&g_vdir_high_count, __ATOMIC_ACQUIRE) == 0) {
        return 0;
    }
    uint64_t dev = 0, ino = 0;
    if (vdir_fd_identity(fd, &dev, &ino, NULL) != 0) return 0;
    if (!vdir_lock_acquire()) return 0;
    int rc = 0;
    for (int i = 0; i < FP_MAX_VDIRS; i++) {
        if (!g_vdirs[i].used || g_vdirs[i].fd != fd) continue;
        if (g_vdirs[i].guest[0] && g_vdirs[i].dev == dev && g_vdirs[i].ino == ino) {
            fp_snprintf(out, out_sz, "%s", g_vdirs[i].guest);
            rc = 1;
        }
        break;
    }
    vdir_lock_release();
    return rc;
}

void vdir_alias(int oldfd, int newfd) {
    if (fp_in_vfork_child()) return;
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    char *guest = ss ? ss->ov_tmp1 : NULL;
    int syn = 0, found = 0;
    if (guest) guest[0] = '\0';
    uint64_t old_dev = 0, old_ino = 0, new_dev = 0, new_ino = 0;
    int old_ok = 0, new_ok = 0;
    if (oldfd >= 0 &&
        ((oldfd < 64 && (__atomic_load_n(&g_vdir_mask, __ATOMIC_RELAXED) & (1ULL << oldfd))) ||
         (oldfd >= 64 && __atomic_load_n(&g_vdir_high_count, __ATOMIC_RELAXED) > 0))) {
        old_ok = (vdir_fd_identity(oldfd, &old_dev, &old_ino, NULL) == 0);
    }
    new_ok = (vdir_fd_identity(newfd, &new_dev, &new_ino, NULL) == 0);
    if (!vdir_lock_acquire()) {
        trap_scratch_put(ss, prev, owned);
        return;
    }
    if (old_ok && guest) {
        for (int i = 0; i < FP_MAX_VDIRS; i++) {
            if (!g_vdirs[i].used || g_vdirs[i].fd != oldfd) continue;
            if (old_dev == g_vdirs[i].dev && old_ino == g_vdirs[i].ino) {
                fp_strcpy(guest, g_vdirs[i].guest);
                syn = g_vdirs[i].synthetic;
                found = 1;
            }
            break;
        }
    }
    vdir_clear_unlocked(newfd);
    int reg_ok = 1;
    if (found && new_ok && guest)
        reg_ok = vdir_register_unlocked(newfd, guest, syn, new_dev, new_ino);
    if (!reg_ok) {
        /* Full table: evict one dead slot and retry once, mirroring
         * vdir_register.  The evictor takes the lock itself, so release
         * ours first; guest[] lives in the caller's scratch, untouched
         * by the eviction probes. */
        vdir_lock_release();
        if (vdir_evict_one_dead() && vdir_lock_acquire()) {
            vdir_clear_unlocked(newfd);
            vdir_register_unlocked(newfd, guest, syn, new_dev, new_ino);
            vdir_lock_release();
        }
        trap_scratch_put(ss, prev, owned);
        return;
    }
    vdir_lock_release();
    trap_scratch_put(ss, prev, owned);
}

/* Forget all guest bookkeeping for an fd number that now names a different
 * object (accepted, duplicated or SCM_RIGHTS-received descriptor). */
void guest_fd_forget(int fd) {
    if (fd < 0 || fp_in_vfork_child()) return;
    if (fd < FP_DIRFD_SAFE_SZ) {
        __atomic_store_n(&g_dirfd_safe[fd], 0, __ATOMIC_RELAXED);
        __atomic_store_n(&g_vdir_probed[fd], 0, __ATOMIC_RELAXED);
    }
    vdir_clear(fd);
    fp_fdcache_drop_dirfd(fd);
}

/* accept/accept4: rewrite the returned guest sockaddr; the accepted fd is a
 * brand-new number with no guest identity of its own. */
