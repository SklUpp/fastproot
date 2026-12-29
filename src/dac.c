/* dac -- split from trap.c (Wave 4, behavior-preserving).
 * Fake-id0 CAP_DAC_OVERRIDE emulation: eligibility, parent widening,
 * refcounted per-inode widen slots, and EACCES retry wrappers.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* W5.1: CAP_DAC_OVERRIDE emulation under fake_id0 (-0).  Only host paths
 * inside the rootfs upper layer are considered; read-only binds,
 * overlay_lower and /proc, /sys, /dev stay untouched. */
static int dac_path_prefix(const char *prefix, const char *path) {
    size_t plen = fp_strlen(prefix);
    if (plen == 0) return 0;
    if (fp_strncmp(prefix, path, plen) != 0) return 0;
    if (plen == 1 && prefix[0] == '/') return 1;
    return path[plen] == '\0' || path[plen] == '/';
}

int dac_override_eligible(const char *host, const char *guest) {
    if (!g_cfg || !g_cfg->fake_id0 || g_state.euid != 0 || g_state.fsuid != 0)
        return 0;
    if (!host || !guest || host[0] != '/' || guest[0] != '/') return 0;
    if (dac_path_prefix("/proc", guest) || dac_path_prefix("/sys", guest) ||
        dac_path_prefix("/dev", guest))
        return 0;
    if (fp_guest_is_ro_bind(guest) || fp_host_is_ro_prefix(host)) return 0;
    if (g_cfg->overlay_lower[0] &&
        dac_path_prefix(g_cfg->overlay_lower, host))
        return 0;
    if (!g_cfg->rootfs[0] || !dac_path_prefix(g_cfg->rootfs, host)) return 0;
    return 1;
}

/* C4: per-inode refcount for temporary DAC-override widenings.  The
 * first thread to widen an inode records its true original mode;
 * concurrent threads on the same (dev,ino) bump refs and only the
 * last drop restores the original.  Without this, thread A's restore
 * clobbers thread B's in-flight widen (EACCES mid-retry) or B records
 * the already-widened mode as "original" and leaves 0755 behind.
 * Table overflow or lock self-reentry degrades to the legacy
 * widen/restore pair (best-effort, never deadlock: all syscalls run
 * outside the slot lock).  Reset wholesale after fork (clone child). */
struct fp_dac_slot g_dac_slots[FP_DAC_SLOTS];
volatile uint64_t g_dac_word;

/* Owner token for the DAC slot lock: the real gettid, not
 * fp_thread_token().  Threads cloned without CLONE_SETTLS inherit
 * the parent's tpidr_el0 and would all present the same token,
 * making tid_lock_acquire report self-reentry and silently degrade
 * every widen to the racy legacy path. */
static uint32_t dac_lock_token(void) {
    long tid = fp_sc0(FP_NR_gettid);
    return tid > 0 ? (uint32_t)tid : fp_thread_token();
}

/* Drop one widen reference by slot identity (dev,ino) handed back by
 * dac_widen_ref; host is only the final-restore chmod path.  Keyed by
 * identity, not by a fresh pathname stat: a concurrent rename/delete
 * of the parent must not leak the reference (slot exhaustion would
 * degrade every later widen to legacy).  Lock acquisition retries a
 * bounded number of times; persistent failure leaks the one
 * reference rather than corrupting a peer's count. */
static void dac_widen_unref_id(uint64_t dev, uint64_t ino, const char *host) {
    uint32_t tok = dac_lock_token();
    int locked = 0;
    for (int tries = 0; tries < 3 && !locked; tries++)
        locked = tid_lock_acquire(&g_dac_word, tok);
    if (!locked) return;
    struct fp_dac_slot *hit = NULL;
    for (int i = 0; i < FP_DAC_SLOTS; i++) {
        struct fp_dac_slot *sl = &g_dac_slots[i];
        if (sl->used && sl->dev == dev && sl->ino == ino) { hit = sl; break; }
    }
    if (hit && --hit->refs == 0) {
        /* Restore while still holding the slot lock: releasing the
         * slot first would expose a (no slot + still widened) window
         * in which peers conclude "already widened" on a stale stat
         * and skip their own widen, then fail EACCES after our
         * restore lands.  fchmodat on a local dir does not block. */
        (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host,
                     (long)hit->orig, 0);
        hit->used = 0;
    }
    tid_lock_release(&g_dac_word);
}

/* Take a widen reference on host for want_bits.  Returns 1 = ref held
 * (caller must dac_widen_unref_id(*dev_out, *ino_out, host)),
 * 0 = no widen needed (bits already present and no slot, or stat
 * failed), -1 = table full / lock contention (caller degrades to the
 * legacy widen/restore pair).  Decisions and the widen chmod run
 * under the slot lock on a fresh re-stat, so a peer's disjoint widen
 * bits are never clobbered by a stale chmod target and slot->orig
 * is never a peer's widened mode. */
static int dac_widen_ref(const char *host, uint32_t want_bits,
                         uint64_t *dev_out, uint64_t *ino_out) {
    /* Restat loop: a peer may widen+restore between our stat and lock,
     * leaving bits-sufficient with no slot -- re-stat a few times
     * before reporting "no widen needed" (0). */
    for (int attempt = 0; attempt < 3; attempt++) {
        struct fp_stat st;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0) != 0)
            return 0;
        uint32_t tok = dac_lock_token();
        if (!tid_lock_acquire(&g_dac_word, tok)) return -1;
        /* Refresh under the lock: the pre-lock stat may be stale. */
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, 0) != 0) {
            tid_lock_release(&g_dac_word);
            return 0;
        }
        uint32_t cur = (uint32_t)st.st_mode & 07777U;
        struct fp_dac_slot *slot = NULL, *free_slot = NULL;
        for (int i = 0; i < FP_DAC_SLOTS; i++) {
            struct fp_dac_slot *sl = &g_dac_slots[i];
            if (sl->used && sl->dev == (uint64_t)st.st_dev &&
                sl->ino == (uint64_t)st.st_ino) { slot = sl; break; }
            if (!sl->used && !free_slot) free_slot = sl;
        }
        if (!slot && (cur & want_bits) == want_bits) {
            tid_lock_release(&g_dac_word);
            continue; /* restat: peer may have just restored */
        }
        if (!slot && !free_slot) {
            tid_lock_release(&g_dac_word);
            return -1;
        }
        if (!slot) {
            slot = free_slot;
            slot->used = 1;
            slot->dev = (uint64_t)st.st_dev;
            slot->ino = (uint64_t)st.st_ino;
            slot->orig = cur;
            slot->refs = 0;
        }
        slot->refs++;
        if ((cur & want_bits) != want_bits &&
            fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host,
                   (long)(cur | want_bits), 0) != 0) {
            if (--slot->refs == 0) slot->used = 0;
            tid_lock_release(&g_dac_word);
            /* Transient chmod failure (e.g. EINTR): re-stat and retry
             * instead of reporting "no widen needed", which would send
             * the caller down a bare retry that re-fails EACCES once a
             * peer's restore lands in the window. */
            continue;
        }
        *dev_out = (uint64_t)st.st_dev;
        *ino_out = (uint64_t)st.st_ino;
        tid_lock_release(&g_dac_word);
        return 1;
    }
    return 0;
}

/* Temporarily add owner write+search bits to the parent directory of host
 * under -0 (CAP_DAC_OVERRIDE emulation for creations/deletions in 0555
 * directories).  Returns 2 = refcounted widen (restore via
 * dac_parent_restore_w with the dev/ino identity), 1 = legacy widen
 * (restore chmods *orig), 0 = nothing widened by us (caller retries
 * bare -- bits may be present via a peer).  Parent receives the
 * directory path and orig the pre-widen mode. */
int dac_parent_widen(const char *host, char *parent, size_t cap,
                     uint32_t *orig, uint64_t *dev_out, uint64_t *ino_out) {
    const char *sl = fp_strrchr(host, '/');
    if (!sl) return 0;
    size_t plen = (size_t)(sl - host);
    if (plen == 0) {
        if (cap < 2) return 0;
        parent[0] = '/';
        parent[1] = '\0';
    } else {
        if (plen >= cap) return 0;
        fp_memcpy(parent, host, plen);
        parent[plen] = '\0';
    }
    struct fp_stat st;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)parent, (long)&st, 0) != 0)
        return 0;
    if (!FP_S_ISDIR(st.st_mode)) return 0;
    uint32_t o = (uint32_t)st.st_mode & 07777U;
    uint32_t want = o | 0300U;
    /* No want==o shortcut here: when another thread's widen is in
     * flight the bits are already present, but the caller still needs
     * a refcounted retry window -- dac_widen_ref decides (slot hit
     * takes a ref even when bits are sufficient). */
    uint64_t dev = 0, ino = 0;
    int wr = dac_widen_ref(parent, 0300U, &dev, &ino);
    /* Transient lock contention must not drop us into the legacy
     * chmod/restore pair: a legacy restore can land inside a peer's
     * refcounted retry window and re-deny its open.  Retry the
     * refcounted path first; legacy remains the last resort. */
    for (int tries = 0; wr < 0 && tries < 8; tries++) {
        __asm__ __volatile__("yield" ::: "memory");
        wr = dac_widen_ref(parent, 0300U, &dev, &ino);
    }
    if (wr > 0) { *orig = o; *dev_out = dev; *ino_out = ino; return 2; }
    if (wr == 0) return 0;
    /* Table full / lock contention: legacy widen/restore pair, but
     * only when the bits are actually missing -- if a peer already
     * widened, our recorded orig would be the widened mode and the
     * legacy restore would leave the directory widened forever.
     * Return 0 instead and let the caller's bare retry proceed. */
    if ((o & 0300U) == 0300U) return 0;
    if (fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)parent, (long)want, 0) != 0)
        return 0;
    *orig = o;
    return 1;
}

/* Pairing-exact restore: the kind returned by dac_parent_widen (or
 * dac_widen_ref) decides ownership -- never guess via slot probing,
 * which could consume a peer's reference or chmod a stale orig. */
void dac_parent_restore_w(const char *parent, uint32_t orig, int w,
                          uint64_t dev, uint64_t ino) {
    if (w == 2) {
        dac_widen_unref_id(dev, ino, parent);
        return;
    }
    if (w == 1)
        (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)parent, (long)orig, 0);
}

static long dac_open_retry(const char *host, int fl, long mode,
                           const struct fp_open_how *open2) {
    if (open2) {
        long r = fp_sc4(FP_NR_openat2, FP_AT_FDCWD, (long)host,
                        (long)open2, (long)sizeof(*open2));
        if (r != -FP_ENOSYS) return r;
    }
    return fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)host, fl, mode);
}

/* C4: exact-match helper for the security.capability xattr name.
 * Copies at most 23 bytes through the guest-safe path; a fault or a
 * longer name simply does not match. */
int guest_xattr_is_security_capability(long uname) {
    char nb[24];
    fp_memset(nb, 0, sizeof(nb));
    /* 21 bytes = name + NUL: a name+terminator ending exactly at a
     * page boundary must not fault the copy (C4-6). */
    if (copy_from_guest(nb, (void *)uname, 21) != 0) return 0;
    return fp_strcmp(nb, "security.capability") == 0;
}

/* On -EACCES for an open-family call under -0, temporarily add the owner
 * permission bits the open needs, retry once, and unconditionally restore
 * the original mode.  The returned fd keeps the access it was granted.
 * O_CREAT also widens a parent directory lacking owner write/search (0555
 * etc.) and restores it after the retry. */
long dac_open_override(const char *host, const char *guest, int fl,
                              long mode, const struct fp_open_how *open2,
                              long res, FpScratch *s) {
    if (res != -FP_EACCES || !dac_override_eligible(host, guest)) return res;
    if (fl & FP_O_PATH) return res;
    struct fp_stat st;
    int stflags = (fl & FP_O_NOFOLLOW) ? FP_AT_SYMLINK_NOFOLLOW : 0;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)host, (long)&st, stflags) == 0 &&
        !FP_S_ISLNK(st.st_mode)) {
        uint32_t need = 0;
        int acc = fl & FP_O_ACCMODE;
        if (acc != FP_O_WRONLY) need |= 0400U;
        if (acc != FP_O_RDONLY || (fl & (FP_O_TRUNC | FP_O_APPEND))) need |= 0200U;
        if (FP_S_ISDIR(st.st_mode) || (st.st_mode & 0111)) need |= 0100U;
        uint32_t orig = (uint32_t)st.st_mode & 07777U;
        uint32_t want = orig | need;
        if (need != 0) {
            /* C4: refcounted widen -- concurrent threads on this inode
             * share one recorded original; only the last drop restores. */
            uint64_t dev = 0, ino = 0;
            int wr = dac_widen_ref(host, need, &dev, &ino);
            if (wr > 0) {
                long r2 = dac_open_retry(host, fl, mode, open2);
                dac_widen_unref_id(dev, ino, host);
                return r2;
            }
            if (wr == 0) {
                /* Bits already present (concurrent widen in flight):
                 * retry once without touching modes. */
                return dac_open_retry(host, fl, mode, open2);
            }
            /* Table full / lock contention: legacy pair, best-effort --
             * only when bits are actually missing (see parent widen). */
            if ((orig & need) == need)
                return dac_open_retry(host, fl, mode, open2);
            if (fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host, (long)want, 0) == 0) {
                long r2 = dac_open_retry(host, fl, mode, open2);
                (void)fp_sc4(FP_NR_fchmodat, FP_AT_FDCWD, (long)host, (long)orig, 0);
                return r2;
            }
        }
    }
    if ((fl & FP_O_CREAT) && s) {
        uint32_t orig = 0;
        uint64_t dev = 0, ino = 0;
        int w = dac_parent_widen(host, s->scratch, FP_PATH_MAX, &orig,
                                 &dev, &ino);
        long r2 = dac_open_retry(host, fl, mode, open2);
        dac_parent_restore_w(s->scratch, orig, w, dev, ino);
        return r2;
    }
    return res;
}

/* Retry a rename after widening eligible parent directories, restoring both
 * modes unconditionally.  Host1/host2 stay untouched; parents live in the
 * overlay work buffers (dead at this point in the rename dispatch). */
long dac_rename_override(long nr, long a4, FpScratch *s, long res) {
    if (res != -FP_EACCES) return res;
    int w1 = 0, w2 = 0;
    uint32_t o1 = 0, o2 = 0;
    uint64_t d1 = 0, i1 = 0, d2 = 0, i2 = 0;
    if (dac_override_eligible(s->host1, s->guest1))
        w1 = dac_parent_widen(s->host1, s->ov_up, FP_PATH_MAX, &o1, &d1, &i1);
    if (dac_override_eligible(s->host2, s->guest2))
        w2 = dac_parent_widen(s->host2, s->ov_lo, FP_PATH_MAX, &o2, &d2, &i2);
    /* Attempt once even when neither parent needed widening (bits may
     * be present via a peer's in-flight widen whose slot just freed);
     * on a genuine EACCES this simply returns res again. */
    long r;
    if (nr == FP_NR_renameat2) {
        r = fp_sc5(FP_NR_renameat2, FP_AT_FDCWD, (long)s->host1,
                   FP_AT_FDCWD, (long)s->host2, a4);
        if (r == -FP_ENOSYS && a4 == 0)
            r = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
                       FP_AT_FDCWD, (long)s->host2);
    } else {
        r = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
                   FP_AT_FDCWD, (long)s->host2);
    }
    dac_parent_restore_w(s->ov_lo, o2, w2, d2, i2);
    dac_parent_restore_w(s->ov_up, o1, w1, d1, i1);
    return r;
}

long dac_unlink_override(FpScratch *s, long res, long flags) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, flags);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

long dac_mkdir_override(FpScratch *s, long res, long mode) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)s->host1, mode);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

long dac_symlink_override(long target, FpScratch *s, long res) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc3(FP_NR_symlinkat, target, FP_AT_FDCWD, (long)s->host1);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

long dac_mknod_override(FpScratch *s, long res, long mode, long dev) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host1, s->guest1))
        return res;
    uint32_t orig = 0;
    uint64_t ddev = 0, dino = 0;
    int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig, &ddev,
                             &dino);
    long r = fp_sc4(FP_NR_mknodat, FP_AT_FDCWD, (long)s->host1, mode, dev);
    dac_parent_restore_w(s->scratch, orig, w, ddev, dino);
    return r;
}

long dac_link_override(FpScratch *s, long res, long src_fd,
                              long src_path, long flags) {
    if (res != -FP_EACCES || !dac_override_eligible(s->host2, s->guest2))
        return res;
    uint32_t orig = 0;
    uint64_t dev = 0, ino = 0;
    int w = dac_parent_widen(s->host2, s->scratch, FP_PATH_MAX, &orig, &dev,
                             &ino);
    long r = fp_sc5(FP_NR_linkat, src_fd, src_path, FP_AT_FDCWD,
                    (long)s->host2, flags);
    dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    return r;
}

/* Link2symlink conversion creates backing files and symlinks in the
 * source/destination parents; under fake-id0 those parents may be 0555.
 * Parent paths live in ov_up/ov_lo (unused by l2s_convert_and_link) and
 * are restored on every return from the conversion. */
long dac_l2s_convert(FpScratch *s) {
    int w1 = 0, w2 = 0;
    uint32_t o1 = 0, o2 = 0;
    uint64_t d1 = 0, i1 = 0, d2 = 0, i2 = 0;
    if (dac_override_eligible(s->host1, s->guest1))
        w1 = dac_parent_widen(s->host1, s->ov_up, FP_PATH_MAX, &o1, &d1, &i1);
    if (dac_override_eligible(s->host2, s->guest2))
        w2 = dac_parent_widen(s->host2, s->ov_lo, FP_PATH_MAX, &o2, &d2, &i2);
    long r = l2s_convert_and_link(s);
    dac_parent_restore_w(s->ov_lo, o2, w2, d2, i2);
    dac_parent_restore_w(s->ov_up, o1, w1, d1, i1);
    return r;
}
