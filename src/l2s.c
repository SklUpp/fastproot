/* l2s -- split from trap.c (Wave 4, behavior-preserving).
 * Link2symlink verdict cache, hardlink conversion, and backing-file GC.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* Per-fd link2symlink verdict cache for FP_NR_fstat.  `known` says the fd
 * has been probed via /proc/self/fd/N, `is` records whether that path is an
 * l2s backing; a hit skips readlink+strstr on every later fstat.  Every path
 * that replaces/installs a descriptor clears the affected bits. */
uint64_t g_l2s_fd_known[FP_L2S_FD_WORDS];
uint64_t g_l2s_fd_is[FP_L2S_FD_WORDS];
/* close(2) is Tier 0 unless --track-close, so a closed fd can be reused by
 * an untrapped syscall before any clear hook runs: validate the cached
 * verdict against the descriptor's (dev, ino) identity too. */
uint64_t g_l2s_fd_dev[FP_L2S_FD_MAX];
uint64_t g_l2s_fd_ino[FP_L2S_FD_MAX];

void l2s_fd_clear(long fd) {
    if (fd < 0 || fd >= FP_L2S_FD_MAX) return;
    uint32_t w = (uint32_t)fd >> 6;
    uint64_t bit = 1ULL << ((uint32_t)fd & 63U);
    __atomic_fetch_and(&g_l2s_fd_known[w], ~bit, __ATOMIC_RELAXED);
    __atomic_fetch_and(&g_l2s_fd_is[w], ~bit, __ATOMIC_RELAXED);
}

void l2s_fd_clear_range(uint32_t first, uint32_t last) {
    if (first > last || first >= FP_L2S_FD_MAX) return;
    if (last >= FP_L2S_FD_MAX) last = FP_L2S_FD_MAX - 1;
    uint32_t w0 = first >> 6, w1 = last >> 6;
    for (uint32_t w = w0; w <= w1; w++) {
        uint64_t mask = ~0ULL;
        if (w == w0) mask &= ~0ULL << (first & 63U);
        if (w == w1) {
            uint32_t hi = last & 63U;
            if (hi != 63U) mask &= (1ULL << (hi + 1U)) - 1ULL;
        }
        __atomic_fetch_and(&g_l2s_fd_known[w], ~mask, __ATOMIC_RELAXED);
        __atomic_fetch_and(&g_l2s_fd_is[w], ~mask, __ATOMIC_RELAXED);
    }
}

void l2s_fd_clear_all(void) {
    for (uint32_t w = 0; w < FP_L2S_FD_WORDS; w++) {
        __atomic_store_n(&g_l2s_fd_known[w], 0ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&g_l2s_fd_is[w], 0ULL, __ATOMIC_RELAXED);
    }
}

/* Resolve a link2symlink target to the host path of its backing file.
 * Supports relative "./.fp.l2s.*" targets (next to link_host) and absolute
 * guest targets containing "/.fp.l2s." (e.g. "/work/.fp.l2s.<id>"). */
int l2s_resolve_target(const char *link_host, const char *target,
                              char *out_host) {
    if (!target || !target[0]) return -1;
    if (fp_strncmp(target, "./.fp.l2s.", 10) == 0) {
        const char *sl = fp_strrchr(link_host, '/');
        if (!sl) return -1;
        size_t dlen = (size_t)(sl - link_host);
        size_t tlen = fp_strlen(target);
        if (dlen == 0) {
            if (1 + tlen >= FP_PATH_MAX) return -1;
            out_host[0] = '/';
            fp_memcpy(out_host + 1, target, tlen + 1);
        } else {
            if (dlen + 1 + tlen >= FP_PATH_MAX) return -1;
            fp_memcpy(out_host, link_host, dlen);
            out_host[dlen] = '/';
            fp_memcpy(out_host + dlen + 1, target, tlen + 1);
        }
        return 0;
    }
    if (target[0] == '/' && fp_strstr(target, "/.fp.l2s.") != NULL &&
        fp_guest_to_host(target, out_host) == 0)
        return 0;
    return -1;
}

static volatile uint32_t g_l2s_seq;

/* -L hardlink emulation for a regular source file: move the source to a
 * hidden sibling, then point both names at it as symlinks, so stat NOFOLLOW
 * on either swaps to the target (l2s postprocessing) and the pair reads as
 * one regular file with nlink >= 2.  Same-directory pairs use a relative
 * "./.fp.l2s.<pid>.<seq>" target so a later rename of the directory keeps
 * the links valid; cross-directory pairs use a ".fp.l2s.x.<pid>.<seq>"
 * backing and an absolute guest target.  Preflights the destination
 * directory before mutating the source and rolls back on failure. */
int l2s_convert_and_link(FpScratch *s) {
    const char *hsl = fp_strrchr(s->host1, '/');
    const char *gsl = fp_strrchr(s->guest1, '/');
    const char *tsl = fp_strrchr(s->host2, '/');
    const char *dgsl = fp_strrchr(s->guest2, '/');
    if (!hsl || !gsl || !tsl || !dgsl) return -1;
    size_t hdlen = (size_t)(hsl - s->host1);
    size_t gdlen = (size_t)(gsl - s->guest1);
    size_t tdlen = (size_t)(tsl - s->host2);
    size_t dgdlen = (size_t)(dgsl - s->guest2);
    int same_dir = gdlen == dgdlen &&
                   fp_memcmp(s->guest1, s->guest2, gdlen) == 0;
    uint32_t seq = __atomic_add_fetch(&g_l2s_seq, 1U, __ATOMIC_RELAXED);
    long pid = fp_sc0(FP_NR_getpid);
    char tag[64], probe[96];
    fp_snprintf(tag, sizeof(tag),
                same_dir ? ".fp.l2s.%ld.%u" : ".fp.l2s.x.%ld.%u", pid, seq);
    fp_snprintf(probe, sizeof(probe), ".fp.l2s.probe.%ld.%u", pid, seq);
    /* Preflight the target directory before mutating the source: a
     * permission error on link(2) must not turn the source into an l2s
     * symlink when the target directory cannot accept the replacement. */
    size_t td_ok = 0;
    if (tdlen + 1 + fp_strlen(probe) < FP_PATH_MAX) {
        fp_memcpy(s->scratch, s->host2, tdlen);
        if (tdlen == 0) {
            s->scratch[0] = '/';
            td_ok = 1;
        } else {
            s->scratch[tdlen] = '/';
            td_ok = 1;
        }
        fp_strcpy(s->scratch + tdlen + td_ok, probe);
        if (fp_sc3(FP_NR_symlinkat, (long)"x", FP_AT_FDCWD,
                   (long)s->scratch) == 0) {
            fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch, 0);
        } else {
            td_ok = 0;
        }
    }
    size_t taglen = fp_strlen(tag);
    if (!td_ok || hdlen + 1 + taglen >= FP_PATH_MAX) return -1;
    if (same_dir) {
        if (2 + taglen >= FP_PATH_MAX) return -1;
    } else if (gdlen + 1 + taglen >= FP_PATH_MAX) {
        return -1;
    }
    fp_memcpy(s->scratch, s->host1, hdlen);
    s->scratch[hdlen] = '/';
    fp_memcpy(s->scratch + hdlen + 1, tag, taglen + 1);
    if (same_dir) {
        s->scratch2[0] = '.';
        s->scratch2[1] = '/';
        fp_memcpy(s->scratch2 + 2, tag, taglen + 1);
    } else {
        fp_memcpy(s->scratch2, s->guest1, gdlen);
        s->scratch2[gdlen] = '/';
        fp_memcpy(s->scratch2 + gdlen + 1, tag, taglen + 1);
    }
    if (fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)s->host1,
               FP_AT_FDCWD, (long)s->scratch) != 0)
        return -1;
    if (fp_sc3(FP_NR_symlinkat, (long)s->scratch2,
               FP_AT_FDCWD, (long)s->host1) != 0) {
        (void)fp_sc4(FP_NR_renameat, FP_AT_FDCWD,
                     (long)s->scratch, FP_AT_FDCWD, (long)s->host1);
        return -1;
    }
    if (fp_sc3(FP_NR_symlinkat, (long)s->scratch2,
               FP_AT_FDCWD, (long)s->host2) != 0) {
        /* Roll back the source conversion when the final link cannot
         * be created. */
        (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->host1, 0);
        (void)fp_sc4(FP_NR_renameat, FP_AT_FDCWD,
                     (long)s->scratch, FP_AT_FDCWD, (long)s->host1);
        l2s_fd_clear_all();
        return -1;
    }
    l2s_fd_clear_all();
    return 0;
}

/* A relative local target "./.fp.l2s.<id>" (not a cross-dir backing or a
 * marker-suffixed name) is eligible for reference-counted GC. */
int l2s_local_base(const char *target) {
    if (!target || fp_strncmp(target, "./.fp.l2s.", 10) != 0) return 0;
    const char *b = target + 2;
    if (fp_strncmp(b, ".fp.l2s.", 8) != 0) return 0;
    if (fp_strncmp(b, ".fp.l2s.x.", 10) == 0) return 0;
    size_t bl = fp_strlen(b);
    if (bl > 2 && b[bl - 2] == '.' && b[bl - 1] == 'x') return 0;
    return 1;
}

/* Try to remove a local backing file after an unlink (or a rename replacing
 * a -L symlink) left a directory with no remaining "./.fp.l2s.<id>" link.
 * A ".fp.l2s.<id>.x" marker pins the backing while a cross-directory link
 * references it.  link_host is the path whose directory is scanned; target
 * is the symlink target text read from that directory entry. */
void l2s_gc_for_target(FpScratch *s, const char *link_host,
                              const char *target) {
    if (!l2s_local_base(target)) return;
    const char *base = target + 2;
    size_t blen = fp_strlen(base);
    const char *hsl = fp_strrchr(link_host, '/');
    if (!hsl) return;
    size_t hdlen = (size_t)(hsl - link_host);
    size_t plen;
    if (hdlen == 0) {
        s->guest2[0] = '/';
        s->guest2[1] = '\0';
        plen = 1;
    } else {
        if (hdlen >= FP_PATH_MAX) return;
        fp_memcpy(s->guest2, link_host, hdlen);
        s->guest2[hdlen] = '\0';
        plen = hdlen;
    }
    if (plen + 1 + blen + 2 >= FP_PATH_MAX) return;
    fp_memcpy(s->scratch, s->guest2, plen);
    s->scratch[plen] = '/';
    fp_memcpy(s->scratch + plen + 1, base, blen);
    s->scratch[plen + 1 + blen] = '.';
    s->scratch[plen + 1 + blen + 1] = 'x';
    s->scratch[plen + 1 + blen + 2] = '\0';
    struct fp_stat mst;
    if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch, (long)&mst,
               FP_AT_SYMLINK_NOFOLLOW) == 0)
        return;
    long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->guest2,
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (dfd < 0) return;
    int ref = 0;
    for (;;) {
        long dn = fp_sc3(FP_NR_getdents64, dfd, (long)s->scratch, FP_PATH_MAX);
        if (dn < 0) { ref = 1; break; }
        if (dn == 0) break;
        size_t off = 0;
        while (off + 20 <= (size_t)dn) {
            struct fp_linux_dirent64 *de =
                (struct fp_linux_dirent64 *)(s->scratch + off);
            size_t rl = de->d_reclen;
            if (rl < 20 || off + rl > (size_t)dn) { ref = 1; break; }
            /* Only symlinks (or DT_UNKNOWN, where the fs did not report
             * a type) can reference a local l2s backing. */
            if ((de->d_type == 10 /* DT_LNK */ || de->d_type == 0 /* DT_UNKNOWN */) &&
                fp_strcmp(de->d_name, ".") != 0 &&
                fp_strcmp(de->d_name, "..") != 0) {
                long tn = fp_sc4(FP_NR_readlinkat, dfd, (long)de->d_name,
                                 (long)s->scratch2, FP_PATH_MAX - 1);
                if (tn > 0) {
                    s->scratch2[tn] = '\0';
                    if (fp_strcmp(s->scratch2, target) == 0) {
                        ref = 1;
                        break;
                    }
                }
            }
            off += rl;
        }
        if (ref) break;
    }
    fp_sc1(FP_NR_close, dfd);
    if (ref) return;
    if (plen + 1 + blen >= FP_PATH_MAX) return;
    fp_memcpy(s->scratch, s->guest2, plen);
    s->scratch[plen] = '/';
    fp_memcpy(s->scratch + plen + 1, base, blen + 1);
    (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch, 0);
}

void l2s_gc_after_unlink(FpScratch *s) {
    l2s_gc_for_target(s, s->host1, s->host2);
}

/* rmdir cleanup may delete local l2s backing files, but never cross-dir
 * ".fp.l2s.x.*" backings or marker ".x" files: those pin a cross-directory
 * link that survives the source directory. */
int l2s_rmdir_removable(const char *name) {
    if (fp_strncmp(name, ".fp.l2s.", 8) != 0) return 0;
    if (fp_strncmp(name, ".fp.l2s.x.", 10) == 0) return 0;
    size_t l = fp_strlen(name);
    if (l > 2 && name[l - 2] == '.' && name[l - 1] == 'x') return 0;
    return 1;
}
