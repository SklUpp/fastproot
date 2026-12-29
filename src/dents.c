/* dents -- split from trap.c (Wave 4 R3b, behavior-preserving).
 * getdents64 filtering, synthetic dirent emission, overlay merge,
 * and /dev whitelist splices.  Cross-file declarations live in
 * fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* dev/ino (and optionally dir-ness) of an fd, so a reused descriptor
 * number can be recognised.  Only directories may occupy vdir slots. */
long read_dents_filtered(int fd, void *buf, size_t sz, const char *dir_guest) {
    /* Markers hide lower entries only: an upper descriptor lists its real
     * files even when stale markers name them.  Identify the side by
     * comparing the fd identity with the upper dir path. */
    int own_is_lower = 1;
    if (g_cfg->overlay_lower[0] && dir_guest && dir_guest[0]) {
        /* Identity probe uses the bound scratch, not a 4 KiB stack path:
         * this runs inside dispatch on the altstack. */
        FpScratch *bs = fp_overlay_bound_scratch();
        int bacq = 0;
        if (!bs) { bs = fp_scratch_acquire(); bacq = bs != NULL; }
        if (bs) {
            struct fp_stat fst, ust;
            char *up = bs->ov_up;
            if (fp_sc2(FP_NR_fstat, fd, (long)&fst) == 0 &&
                fp_snprintf(up, FP_PATH_MAX, "%s%s", g_cfg->rootfs, dir_guest) < FP_PATH_MAX &&
                fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)up, (long)&ust,
                       FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                fst.st_dev == ust.st_dev && fst.st_ino == ust.st_ino)
                own_is_lower = 0;
            if (bacq) fp_scratch_release(bs);
        }
    }
    for (;;) {
        long r = fp_sc3(FP_NR_getdents64, fd, (long)buf, (long)sz);
        if (r <= 0 || (!g_cfg->link2symlink && !g_cfg->overlay_lower[0])) return r;
        size_t off = 0, out = 0;
        int moved = 0;
        while (off + 20 <= (size_t)r) {
            struct fp_linux_dirent64 *de = (struct fp_linux_dirent64 *)((char *)buf + off);
            size_t rl = de->d_reclen;
            if (rl < 20 || off + rl > (size_t)r) break;
            int hide = (g_cfg->link2symlink && rl >= 28 && de->d_name[0] == '.' &&
                        fp_strncmp(de->d_name, ".fp.l2s.", 8) == 0) ||
                       (g_cfg->overlay_lower[0] && own_is_lower && dir_guest &&
                        fp_overlay_hidden(dir_guest, de->d_name)) ||
                       (dir_guest && fp_strcmp(dir_guest, "/") == 0 &&
                        (fp_strcmp(de->d_name, ".fp-wh") == 0 ||
                         fp_strcmp(de->d_name, ".fp-cu") == 0));
            if (hide) {
                moved = 1;
            } else {
                if (moved) {
                    char *dst = (char *)buf + out;
                    const char *src = (const char *)de;
                    for (size_t k = 0; k < rl; k++) dst[k] = src[k];
                }
                out += rl;
            }
            off += rl;
        }
        if (!moved) return r;
        if (out > 0) return (long)out;
    }
}

static unsigned char dirent_type_from_mode(unsigned mode) {
    switch (mode & 0170000U) {
    case 0010000U: return 1;  /* FIFO */
    case 0020000U: return 2;  /* CHR */
    case 0040000U: return 4;  /* DIR */
    case 0060000U: return 6;  /* BLK */
    case 0100000U: return 8;  /* REG */
    case 0120000U: return 10; /* LNK */
    case 0140000U: return 12; /* SOCK */
    default: return 0;        /* DT_UNKNOWN */
    }
}

static const char *const g_dev_whitelist[] = {
    "null", "zero", "full", "random", "urandom", "tty", "ptmx", "console",
    "pts", "shm", "fd", "stdin", "stdout", "stderr"
};
#define FP_DEV_WHITELIST_N (sizeof(g_dev_whitelist) / sizeof(g_dev_whitelist[0]))

/* Host object currently backing a whitelisted /dev leaf, or NULL when this
 * host does not offer it.  This mirrors android_compat_host_override() so the
 * listing agrees with what an open of the same name resolves to. */
static const char *dev_whitelist_host(const char *name, char *buf, size_t bufsz) {
    if (fp_strcmp(name, "pts") == 0) { fp_strcpy(buf, "/dev/pts"); return buf; }
    if (fp_strcmp(name, "shm") == 0) {
        if (g_cfg->shm_dir[0]) { fp_strcpy(buf, g_cfg->shm_dir); return buf; }
        fp_strcpy(buf, "/dev/shm");
        return buf;
    }
    if (fp_strcmp(name, "fd") == 0) { fp_strcpy(buf, "/proc/self/fd"); return buf; }
    if (fp_strcmp(name, "stdin") == 0) { fp_strcpy(buf, "/proc/self/fd/0"); return buf; }
    if (fp_strcmp(name, "stdout") == 0) { fp_strcpy(buf, "/proc/self/fd/1"); return buf; }
    if (fp_strcmp(name, "stderr") == 0) { fp_strcpy(buf, "/proc/self/fd/2"); return buf; }
    if (fp_strcmp(name, "console") == 0) { fp_strcpy(buf, "/dev/tty"); return buf; }
    if (fp_snprintf(buf, bufsz, "/dev/%s", name) < 0) return NULL;
    return buf;
}


static int dev_has_explicit_bind(void) {
    for (uint32_t i = 0; i < g_cfg->nbinds; i++)
        if (g_cfg->binds[i].glen == 4 &&
            fp_strcmp(g_cfg->binds[i].guest, "/dev") == 0)
            return 1;
    return 0;
}


static long emit_guest_dirent(char *buf, size_t off, uint64_t ino, int64_t doff,
                              uint16_t reclen, uint8_t dtype, const char *name,
                              size_t nlen) {
    struct fp_linux_dirent64 *de;
    if (19 + nlen + 1 > reclen) return -FP_EINVAL;
    de = (struct fp_linux_dirent64 *)(buf + off);
    de->d_ino = ino;
    de->d_off = doff;
    de->d_reclen = reclen;
    de->d_type = dtype;
    fp_memcpy(de->d_name, name, nlen);
    de->d_name[nlen] = '\0';
    return 0;
}

/* Build one dirent in the scratch staging buffer and publish it with
 * copy_to_guest: a guest buffer whose later pages are unmapped answers
 * -EFAULT (or a short partial count) instead of faulting the loader. */
static long emit_dirent_to_guest(void *buf, size_t off, FpScratch *s,
                                 uint64_t ino, int64_t doff, uint16_t reclen,
                                 uint8_t dtype, const char *name, size_t nlen) {
    long er = emit_guest_dirent(s->dent_stage, 0, ino, doff, reclen, dtype,
                                name, nlen);
    if (er < 0) return er;
    return copy_to_guest((char *)buf + off, s->dent_stage, reclen) < 0
               ? -FP_EFAULT
               : 0;
}

struct fp_seen_ent { const char *p; size_t n; };

/* Overlay directory merge is kept out of handle_getdents64's own frame:
 * the dispatch stack is 32 KiB and the merge needs several path buffers.
 * Callers only enter here when --overlay is active. */
int fp_overlay_merge_precheck(const char *dir_guest, FpScratch *s,
                              int *wh_dir_exists);
static __attribute__((noinline)) long overlay_merge_dirents(
        int fd, char *buf, size_t sz, const char *dir_guest, size_t dlen,
        struct fp_seen_ent *seen, int nseen, uint32_t *idx, uint32_t emitted,
        size_t *out_off, uint32_t *cursor, int *truncated,
        const char *cand_guest, const char *cand_rootfs, uint64_t *ov_off,
        FpScratch *s) {
    /* Path/dir buffers live in the scratch slot, not on the 32 KiB
     * altstack: up+lo+dbuf alone were 12 KiB before this frame. */
    char *up = s->ov_up, *lo = s->ov_lo;
    struct fp_stat fst, ust, lst, st;
    if (fp_snprintf(up, FP_PATH_MAX, "%s%s", g_cfg->rootfs, dir_guest) >= FP_PATH_MAX ||
        fp_snprintf(lo, FP_PATH_MAX, "%s%s", g_cfg->overlay_lower, dir_guest) >= FP_PATH_MAX ||
        fp_sc4(FP_NR_newfstatat, fd, (long)"", (long)&fst, FP_AT_EMPTY_PATH) != 0)
        return 0;
    int ustat = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)up, (long)&ust,
                       FP_AT_SYMLINK_NOFOLLOW) == 0;
    int lstat = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)lo, (long)&lst,
                       FP_AT_SYMLINK_NOFOLLOW) == 0;
    const char *other = NULL, *own = NULL;
    if (ustat && fst.st_dev == ust.st_dev && fst.st_ino == ust.st_ino && lstat) {
        other = lo; own = up;
    } else if (lstat && fst.st_dev == lst.st_dev && fst.st_ino == lst.st_ino && ustat) {
        other = up; own = lo;
    }
    if (!other) return 0;
    /* W3.5: walk dir_guest's ancestors + check its marker dir once before
     * the getdents loop.  A hidden/opaque dir means the lower side
     * contributes nothing; with no upper/.fp-wh/<dir_guest> dir no
     * per-child whiteout can exist, so fp_overlay_hidden() is skipped. */
    int wh_dir_exists = 0;
    int dir_hidden = fp_overlay_merge_precheck(dir_guest, s, &wh_dir_exists);
    if (other == lo && dir_hidden) return 0;
    long ofd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)other,
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (ofd < 0) return 0;
    int use_off = 0;
    if (*ov_off) {
        long sr = fp_sc3(FP_NR_lseek, ofd, (long)*ov_off, 0 /* SEEK_SET */);
        if (sr >= 0) use_off = 1;
        else *ov_off = 0;
    }
    uint64_t next_off = use_off ? *ov_off : 0;
    /* Continuation pass: idx must carry the previously emitted total,
     * not just this pass's synth entries -- otherwise the /dev
     * whitelist loop after this merge skips entries that were never
     * emitted (idx < emitted stays true for the first items).  Raise
     * only (B2): the bind loop above already advanced *idx over bind
     * candidates that are part of `emitted`, so += double-counts them
     * and the /dev loop would skip entries never emitted. */
    if (use_off && *idx < emitted) *idx = emitted;
    char *dbuf = s->ov_data;
    int done = 0;
    int lower_eof = 0;
    while (!done && !*truncated) {
        long dn = fp_sc3(FP_NR_getdents64, ofd, (long)dbuf, FP_PATH_MAX);
        if (dn < 0) { *ov_off = 0; fp_sc1(FP_NR_close, ofd); return 0; }
        if (dn == 0) { lower_eof = 1; break; }
        size_t doff = 0;
        while (doff + 20 <= (size_t)dn) {
            struct fp_linux_dirent64 *d2 = (struct fp_linux_dirent64 *)(dbuf + doff);
            size_t rl = d2->d_reclen;
            if (rl < 20 || doff + rl > (size_t)dn) break;
            doff += rl;
            const char *nm = d2->d_name;
            size_t nlen = fp_strlen(nm);
            uint64_t cur_off = (uint64_t)d2->d_off;
            if (nlen == 0 || nlen >= 256 || fp_strcmp(nm, ".") == 0 ||
                fp_strcmp(nm, "..") == 0 ||
                (fp_strcmp(dir_guest, "/") == 0 &&
                 (fp_strcmp(nm, ".fp-wh") == 0 ||
                  fp_strcmp(nm, ".fp-cu") == 0)) ||
                (other == lo && wh_dir_exists &&
                 fp_overlay_hidden(dir_guest, nm))) {
                next_off = cur_off;
                continue;
            }
            int dup = 0;
            for (int si = 0; si < nseen; si++)
                if (seen[si].n == nlen && fp_memcmp(seen[si].p, nm, nlen) == 0) {
                    dup = 1; break;
                }
            if (dup) { next_off = cur_off; continue; }
            if (dlen + 1 + nlen >= FP_PATH_MAX) {
                done = 1;
                break;
            }
            char *cg = (char *)cand_guest;
            char *cr = (char *)cand_rootfs;
            if (dlen == 1) {
                fp_memcpy(cg + 1, nm, nlen);
                cg[0] = '/';
                cg[1 + nlen] = '\0';
            } else {
                fp_memcpy(cg, dir_guest, dlen);
                cg[dlen] = '/';
                fp_memcpy(cg + dlen + 1, nm, nlen);
                cg[dlen + 1 + nlen] = '\0';
            }
            if (fp_snprintf(cr, FP_PATH_MAX, "%s/%s", own, nm) >= FP_PATH_MAX) {
                done = 1;
                break;
            }
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                       (long)cr, (long)&st,
                       FP_AT_SYMLINK_NOFOLLOW) == 0) {
                /* other == up: skip only a visible own entry.  A hidden
                 * own name (whiteout/opaque over lower) must not suppress
                 * the upper file being merged. */
                if (other != up || (!dir_hidden && !wh_dir_exists) ||
                    !fp_overlay_hidden(dir_guest, nm)) {
                    next_off = cur_off;
                    continue;
                }
            }
            if (!use_off) {
                if ((*idx)++ < emitted) {
                    next_off = cur_off;
                    continue;
                }
            } else {
                (*idx)++;
            }
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (*out_off + reclen > sz) { *truncated = 1; break; }
            long er = emit_dirent_to_guest(buf, *out_off, s, d2->d_ino,
                                           (int64_t)(FP_SYNTH_BASE + 0x100000 + *cursor),
                                           (uint16_t)reclen,
                                           d2->d_type ? d2->d_type : 0, nm, nlen);
            if (er < 0) {
                if (er == -FP_EFAULT && *out_off > 0) { *truncated = 1; break; }
                fp_sc1(FP_NR_close, ofd);
                return er;
            }
            *out_off += reclen;
            (*cursor)++;
            next_off = cur_off;
        }
    }
    fp_sc1(FP_NR_close, ofd);
    if (*truncated) *ov_off = next_off;
    else if (lower_eof || done) *ov_off = 0;
    else *ov_off = next_off;
    return 0;
}

/* Reconstruct a directory fd's guest identity (inherited across exec or
 * evicted from a full table) and re-register it, then refresh the
 * snapshot outputs.  Shared by the first-probe and identity-mismatch
 * paths so both re-probe in the same getdents64 call. */
static int vdir_reprobe(int fd, char *dir_guest, size_t dir_guest_sz,
                        int *is_syn, int *already_done, int *kernel_eof,
                        uint32_t *emitted, uint64_t *eof_pos, uint64_t *ov_off,
                        uint64_t *slot_dev, uint64_t *slot_ino) {
    int ok = 0;
    FpScratch *dprev = NULL;
    FpScratch *ds = fp_scratch_acquire_save(&dprev);
    if (!ds) return 0;
    if (guest_dirfd_guest(fd, ds->guest1, FP_PATH_MAX, ds) == 0 &&
        (has_bind_children(ds->guest1) ||
         g_cfg->overlay_lower[0] ||
         (g_cfg->android_compat && fp_strcmp(ds->guest1, "/dev") == 0))) {
        ok = vdir_register(fd, ds->guest1, 0);
        if (ok)
            ok = vdir_snapshot(fd, dir_guest, dir_guest_sz, is_syn,
                               already_done, kernel_eof, emitted, eof_pos,
                               ov_off, slot_dev, slot_ino);
        if (!ok && dir_guest && dir_guest_sz) {
            /* g_vdirs full: still return the reconstructed guest path so
             * read_dents_filtered can filter whiteouts without a slot. */
            size_t n = fp_strlen(ds->guest1);
            if (n < dir_guest_sz) fp_memcpy(dir_guest, ds->guest1, n + 1);
            else dir_guest[0] = '\0';
        }
    }
    fp_scratch_release_restore(ds, dprev);
    return ok;
}

static long handle_getdents64_buf(int fd, void *buf, size_t sz, char *dir_guest) {
    int is_syn = 0;
    int already_done = 0;
    int kernel_eof = 0;
    uint32_t emitted = 0;
    uint64_t eof_pos = 0;
    uint64_t ov_off = 0;
    uint64_t slot_dev = 0, slot_ino = 0;
    dir_guest[0] = 0;

    int have_slot = vdir_snapshot(fd, dir_guest, FP_PATH_MAX, &is_syn,
                                  &already_done, &kernel_eof, &emitted,
                                  &eof_pos, &ov_off, &slot_dev, &slot_ino);
    if (!have_slot && fd >= 0 && !fp_in_vfork_child())
        have_slot = vdir_reprobe(fd, dir_guest, FP_PATH_MAX, &is_syn,
                                 &already_done, &kernel_eof, &emitted,
                                 &eof_pos, &ov_off, &slot_dev, &slot_ino);
    if (have_slot && fd >= 0 && fd < FP_DIRFD_SAFE_SZ)
        __atomic_store_n(&g_vdir_probed[fd], 1, __ATOMIC_RELAXED);

    if (!have_slot || !dir_guest[0]) {
        long r = read_dents_filtered(fd, buf, sz, dir_guest);
        if (r < 0) { vdir_clear(fd); return r; }
        return r;
    }
    if (dir_guest[0]) {
        /* close() is native, so the fd number may be reused by a socket, pipe
         * or another directory: answer with the kernel's own result for a
         * stranger instead of a stale guest identity. */
        uint64_t dev = 0, ino = 0;
        if (vdir_fd_identity(fd, &dev, &ino, NULL) != 0 || dev != slot_dev || ino != slot_ino) {
            vdir_clear(fd);
            if (fd >= 0 && fd < FP_DIRFD_SAFE_SZ && g_cfg->overlay_lower[0])
                __atomic_store_n(&g_vdir_probed[fd], 0, __ATOMIC_RELAXED);
            /* Re-probe in the same call: the whole directory may fit in
             * this buffer, so deferring to the next call would lose the
             * merged view for this listing. */
            dir_guest[0] = '\0'; /* reprobe must not inherit the stale identity */
            have_slot = 0;
            if (!fp_in_vfork_child())
                have_slot = vdir_reprobe(fd, dir_guest, FP_PATH_MAX, &is_syn,
                                         &already_done, &kernel_eof, &emitted,
                                         &eof_pos, &ov_off, &slot_dev,
                                         &slot_ino);
            if (!have_slot)
                return read_dents_filtered(fd, buf, sz, dir_guest);
            if (fd >= 0 && fd < FP_DIRFD_SAFE_SZ)
                __atomic_store_n(&g_vdir_probed[fd], 1, __ATOMIC_RELAXED);
        }
    }
    if (!is_syn && (kernel_eof || already_done)) {
        /* A seek/rewind moves f_pos away from the position where the kernel
         * reported EOF; restart the whole listing then.  Kernels that reset a
         * directory's f_pos to 0 at EOF make this indistinguishable from a
         * rewind, so a second pass may still come back empty there. */
        long pos = fp_sc3(FP_NR_lseek, fd, 0, FP_SEEK_CUR);
        if (pos >= 0 && (uint64_t)pos != eof_pos) {
            emitted = 0;
            ov_off = 0;
            already_done = 0;
            kernel_eof = 0;
        }
    }
    if (already_done) return 0;
    if (!is_syn && !kernel_eof) {
        long r = read_dents_filtered(fd, buf, sz, dir_guest);
        if (r < 0) { vdir_clear(fd); return r; }
        if (r > 0) return r;
        kernel_eof = 1;
        long pos = fp_sc3(FP_NR_lseek, fd, 0, FP_SEEK_CUR);
        eof_pos = pos > 0 ? (uint64_t)pos : 0;
        vdir_store(fd, emitted, 1, 0, eof_pos, ov_off);
    }


    size_t dlen = fp_strlen(dir_guest);
    size_t out_off = 0;
    struct fp_seen_ent *seen = NULL;  /* bound to s->guest1 after acquire below */
    int nseen = 0;
    struct fp_stat st;

    uint32_t idx = 0, cursor = emitted;
    int truncated = 0;
    /* Synthetic entries are built in s->dent_stage and published one by
     * one with copy_to_guest (see emit_dirent_to_guest): no up-front
     * zero-fill probe of the guest buffer, and a buffer that faults
     * part-way answers -EFAULT or a partial count, never a loader
     * SIGSEGV.  The slot is taken before the dots loop for the same
     * reason. */
    FpScratch *sprev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&sprev);
    if (!s) return -FP_ENOMEM;
    char *cand_guest = s->scratch;
    char *cand_rootfs = s->host2;
    seen = (struct fp_seen_ent *)s->guest1;

    if (is_syn) {
        static const char *dots[2] = { ".", ".." };
        for (int d = 0; d < 2; d++) {
            size_t nlen = (size_t)(d + 1);
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (idx++ < emitted) continue;
            if (out_off + reclen > sz) { truncated = 1; break; }
            long er = emit_dirent_to_guest(buf, out_off, s, (uint64_t)(d + 1),
                                           (int64_t)(d + 1), (uint16_t)reclen, 4,
                                           dots[d], nlen);
            if (er < 0) {
                if (er == -FP_EFAULT && out_off > 0) { truncated = 1; break; }
                fp_scratch_release_restore(s, sprev);
                return er;
            }
            out_off += reclen;
            cursor++;
        }
    }


    uint32_t total_items = g_cfg->nbinds + (g_cfg->android_compat ? 1U : 0U);
    for (uint32_t i = 0; i < total_items && !truncated; i++) {
        const char *bg = (i < g_cfg->nbinds) ? g_cfg->binds[i].guest : "/linkerconfig";
        size_t bglen = fp_strlen(bg);
        const char *sub = NULL;
        if (dlen == 1 && dir_guest[0] == '/') {
            if (bglen > 1 && bg[0] == '/') sub = bg + 1;
        } else if (bglen > dlen && fp_memcmp(bg, dir_guest, dlen) == 0 && bg[dlen] == '/') {
            sub = bg + dlen + 1;
        }
        if (!sub || !sub[0]) continue;
        const char *sl = fp_strchr(sub, '/');
        size_t nlen = sl ? (size_t)(sl - sub) : fp_strlen(sub);
        if (nlen == 0 || nlen >= 256) continue;

        int dup = 0;
        for (int si = 0; si < nseen; si++) {
            if (seen[si].n == nlen && fp_memcmp(seen[si].p, sub, nlen) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;
        if (nseen < 256) {
            seen[nseen].p = sub;
            seen[nseen].n = nlen;
            nseen++;
        }

        if (dlen == 1) {
            cand_guest[0] = '/';
            fp_memcpy(cand_guest + 1, sub, nlen);
            cand_guest[1 + nlen] = '\0';
        } else {
            fp_memcpy(cand_guest, dir_guest, dlen);
            cand_guest[dlen] = '/';
            fp_memcpy(cand_guest + dlen + 1, sub, nlen);
            cand_guest[dlen + 1 + nlen] = '\0';
        }
        if (!is_syn) {
            int r_ok = 0;
            if (g_cfg->rootfs_len == 1 && g_cfg->rootfs[0] == '/') {
                r_ok = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cand_guest,
                               (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0);
            } else if (g_cfg->rootfs_len + fp_strlen(cand_guest) < FP_PATH_MAX) {
                fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s%s", g_cfg->rootfs, cand_guest);
                r_ok = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cand_rootfs,
                               (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0);
            }
            if (r_ok) continue;
        }

        size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
        if (idx++ < emitted) continue;
        if (out_off + reclen > sz) { truncated = 1; break; }
        long er = emit_dirent_to_guest(buf, out_off, s, 0x46500000ULL + i,
                                       (int64_t)(FP_SYNTH_BASE + i + 1),
                                       (uint16_t)reclen, 4, sub, nlen);
        if (er < 0) {
            if (er == -FP_EFAULT && out_off > 0) { truncated = 1; break; }
            fp_scratch_release_restore(s, sprev);
            return er;
        }
        out_off += reclen;
        cursor++;
    }

    /* --overlay: merge the other tree into the directory listing. */
    if (!truncated && g_cfg->overlay_lower[0] && dir_guest[0] == '/') {
        long oer = overlay_merge_dirents(fd, (char *)buf, sz, dir_guest, dlen,
                                         seen, nseen, &idx, emitted,
                                         &out_off, &cursor, &truncated,
                                         cand_guest, cand_rootfs, &ov_off, s);
        if (oer < 0) { fp_scratch_release_restore(s, sprev); return oer; }
    }

    /* /dev is a whitelist zone unless an explicit -b SRC:/dev was supplied:
     * the rootfs (or the synthetic fallback) owns the directory, and entries
     * that exist only as compat path-resolution overlays are spliced in at
     * EOF.  Names already present in the rootfs are skipped below. */
    if (!truncated && g_cfg->android_compat && dlen == 4 &&
        fp_memcmp(dir_guest, "/dev", 4) == 0 && !dev_has_explicit_bind()) {
        char *hostbuf = s->ov_tmp1;
        for (size_t di = 0; di < FP_DEV_WHITELIST_N && !truncated; di++) {
            const char *name = g_dev_whitelist[di];
            size_t nlen = fp_strlen(name);
            const char *hostp = dev_whitelist_host(name, hostbuf, FP_PATH_MAX);
            if (!hostp) continue;
            if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)hostp,
                       (long)&st, FP_AT_SYMLINK_NOFOLLOW) != 0)
                continue;
            int dup = 0;
            for (int si = 0; si < nseen; si++)
                if (seen[si].n == nlen && fp_memcmp(seen[si].p, name, nlen) == 0) {
                    dup = 1;
                    break;
                }
            if (dup) continue;
            if (g_cfg->overlay_lower[0]) {
                struct fp_stat rst;
                int present = 0;
                if (g_cfg->rootfs_len + 5 + nlen < FP_PATH_MAX) {
                    fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s/dev/%s",
                                g_cfg->rootfs, name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_rootfs, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                }
                if (!present && !fp_overlay_hidden("/dev", name) &&
                    fp_strlen(g_cfg->overlay_lower) + 5 + nlen < FP_PATH_MAX) {
                    fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s/dev/%s",
                                g_cfg->overlay_lower, name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_rootfs, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                }
                if (present) continue;
            } else if (!is_syn) {
                /* A real rootfs /dev entry is listed by the kernel already;
                 * only absent names are spliced in. */
                struct fp_stat rst;
                int present = 0;
                if (g_cfg->rootfs_len == 1 && g_cfg->rootfs[0] == '/') {
                    fp_snprintf(cand_guest, FP_PATH_MAX, "/dev/%s", name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_guest, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                } else if (g_cfg->rootfs_len + 5 + nlen < FP_PATH_MAX) {
                    fp_snprintf(cand_rootfs, FP_PATH_MAX, "%s/dev/%s",
                                g_cfg->rootfs, name);
                    present = (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                      (long)cand_rootfs, (long)&rst,
                                      FP_AT_SYMLINK_NOFOLLOW) == 0);
                }
                if (present) continue;
                if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)hostp,
                           (long)&st, FP_AT_SYMLINK_NOFOLLOW) != 0)
                    continue;
            }
            if (nseen < 256) {
                seen[nseen].p = name;
                seen[nseen].n = nlen;
                nseen++;
            }
            size_t reclen = (19 + nlen + 1 + 7) & ~7ULL;
            if (idx++ < emitted) continue;
            if (out_off + reclen > sz) { truncated = 1; break; }
            long er = emit_dirent_to_guest(buf, out_off, s, 0x46510000ULL + (uint64_t)di,
                                           (int64_t)(FP_SYNTH_BASE + total_items + di + 1),
                                           (uint16_t)reclen,
                                           dirent_type_from_mode((unsigned)st.st_mode),
                                           name, nlen);
            if (er < 0) {
                if (er == -FP_EFAULT && out_off > 0) { truncated = 1; break; }
                fp_scratch_release_restore(s, sprev);
                return er;
            }
            out_off += reclen;
            cursor++;
        }
    }

    vdir_store(fd, cursor, kernel_eof, truncated ? 0 : 1, eof_pos, ov_off);
    fp_scratch_release_restore(s, sprev);
    if (out_off == 0 && truncated) return -FP_EINVAL;
    return (long)out_off;
}

long handle_getdents64(int fd, void *buf, size_t sz) {
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    if (!ss) return -FP_ENOMEM;
    long r = handle_getdents64_buf(fd, buf, sz, ss->ov_guest);
    trap_scratch_put(ss, prev, owned);
    return r;
}
