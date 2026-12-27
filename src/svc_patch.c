#include "fp_runtime.h"
#include "fp_nr_table.h"
#include "fp_limits.h"
#include <elf.h>

#define AARCH64_SVC_0       0xd4000001U
#define AARCH64_B_RANGE     0x08000000LL
#define MAX_SVC_SITES       FP_SVC_MAX_SITES
#define SVC_CACHE_MAGIC     0x354356535046ULL
/* Bumped whenever the set of sites or their encoding changes; a cache written
 * by a different algorithm is rejected exactly like a magic mismatch. */
#define FP_SVC_CACHE_GEN    2U
/* Self-describing header: capacity lets a newer build reject an older cache
 * that the magic bump alone would not cover, gen catches algorithm changes
 * within the same format, and count keeps the read to the bytes actually used
 * instead of the full 64 KiB offset table. */
typedef struct {
    uint64_t magic;
    uint32_t count;
    uint32_t flags;
    uint32_t capacity;
    uint32_t gen;
} FpSvcCacheHdr;
_Static_assert(sizeof(FpSvcCacheHdr) == 24, "svc cache header layout");
typedef struct {
    uint32_t *site;
    uint32_t branch;
} FpSvcSite;

/* Cache observability and bounded growth.  The counters are per-process and
 * published to tmp_dir for --probe; eviction trims .fp-svc-* files by mtime so
 * the cache cannot grow without bound across unrelated guest binaries. */
static uint32_t g_cache_hits, g_cache_misses, g_cache_evictions;

static void svc_stats_evict(void);
/* Bound-or-acquire scratch for path buffers (loader frame limit). */
static FpScratch *svc_scratch_get(FpScratch **prev_out, int *owned_out) {
    *prev_out = NULL;
    *owned_out = 0;
    FpScratch *s = fp_overlay_bound_scratch();
    if (s) return s;
    s = fp_scratch_acquire_save(prev_out);
    if (s) *owned_out = 1;
    return s;
}
static void svc_scratch_put(FpScratch *s, FpScratch *prev, int owned) {
    if (owned) fp_scratch_release_restore(s, prev);
}

static void __attribute__((noinline)) svc_stats_write(void) {
    /* Eviction scans the stats directory (opendir + per-file stat/unlink);
     * doing it on every publish costs ~a dozen syscalls per guest execve
     * (interpreter image + main image).  The stats file itself is per-pid
     * and rewritten each publish, so only the eviction scan is done once
     * per loader process; the launcher's own per-pid unlink bounds the
     * rest between processes. */
    static int evicted_once = 0;
    int do_evict = !__atomic_exchange_n(&evicted_once, 1, __ATOMIC_RELAXED);
    (void)do_evict;
    if (!g_cfg || !g_cfg->tmp_dir[0]) return;
    char buf[48];
    int n = fp_snprintf(buf, sizeof(buf), "%u %u %u\n",
                        g_cache_hits, g_cache_misses, g_cache_evictions);
    if (n <= 0) return;
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = svc_scratch_get(&prev, &owned);
    if (!ss) return;
    char *path = ss->ov_data;
    /* Stats live in their own subdirectory so the per-publish eviction
     * scan lists only our files, not the whole shared tmp_dir. */
    fp_snprintf(path, FP_PATH_MAX, "%s/.fp-svc-stats", g_cfg->tmp_dir);
    (void)fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)path, 0700);
    fp_snprintf(path, FP_PATH_MAX, "%s/.fp-svc-stats/%ld", g_cfg->tmp_dir, fp_sc0(FP_NR_getpid));
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)path,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_TRUNC | FP_O_CLOEXEC | FP_O_NOFOLLOW, 0644);
    if (fd >= 0) {
        fp_sc3(FP_NR_write, fd, (long)buf, n);
        fp_sc1(FP_NR_close, fd);
    }
    svc_scratch_put(ss, prev, owned);
    /* Bound cumulative stats files here, on the write path itself: on a
     * warm cache hit svc_cache_evict never runs, and subprocess pids are
     * unknown to the launcher's reap-time unlink, so without this every
     * short-lived guest (make/dpkg/sh) would strand one file forever.
     * Runs on every publish: an evicted still-running process recreates
     * its file on the next publish, so thinning would let the count
     * drift past FP_SVC_STATS_KEEP between scans (CI stats-bounded). */
    if (do_evict) svc_stats_evict();
}

typedef struct {
    long mtime;
    char name[96];
} FpSvcCacheEnt;

/* Oldest-first eviction shared by cache files and per-pid stats files:
 * sort by mtime ascending, unlink all but the newest `keep`. */
static void svc_evict_oldest(long dfd, FpSvcCacheEnt *ents, size_t n, size_t keep,
                             int count_evictions) {
    if (n <= keep) return;
    for (size_t i = 1; i < n; i++) {
        FpSvcCacheEnt v = ents[i];
        size_t j = i;
        while (j > 0 && ents[j - 1].mtime > v.mtime) {
            ents[j] = ents[j - 1];
            j--;
        }
        ents[j] = v;
    }
    size_t drop = n - keep;
    for (size_t i = 0; i < drop; i++) {
        if (fp_sc3(FP_NR_unlinkat, dfd, (long)ents[i].name, 0) == 0 && count_evictions)
            g_cache_evictions++;
    }
}

#define FP_SVC_STATS_KEEP 32U

static void svc_cache_evict(void) {
    static unsigned writes;
    if (!g_cfg || !g_cfg->tmp_dir[0]) return;
    writes++;
    if (writes != 1U && (writes & 15U) != 0U) return;
    long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_cfg->tmp_dir,
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (dfd < 0) return;
    static FpSvcCacheEnt ents[FP_SVC_CACHE_MAX_FILES + 64];
    size_t nent = 0;
    FpScratch *eprev = NULL;
    int eowned = 0;
    FpScratch *es = svc_scratch_get(&eprev, &eowned);
    if (!es) { fp_sc1(FP_NR_close, dfd); return; }
    char *dbuf = es->ov_data;
    for (;;) {
        long r = fp_sc3(FP_NR_getdents64, dfd, (long)dbuf, (long)FP_PATH_MAX);
        if (r <= 0) break;
        for (size_t off = 0; off + sizeof(struct fp_linux_dirent64) <= (size_t)r;) {
            struct fp_linux_dirent64 *de =
                (struct fp_linux_dirent64 *)(dbuf + off);
            if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                off + de->d_reclen > (size_t)r)
                break;
            const char *nm = de->d_name;
            /* Cache files only: per-pid stats are trimmed on the
             * svc_stats_write path (count-first scan).  Scanning and
             * stat'ing them here too made every miss pay two full
             * tmp_dir walks. */
            if (fp_strncmp(nm, ".fp-svc-", 8) == 0 &&
                fp_strncmp(nm, ".fp-svc-stats", 13) != 0 &&
                nent < sizeof(ents) / sizeof(ents[0])) {
                struct fp_stat st;
                if (fp_sc4(FP_NR_newfstatat, dfd, (long)nm,
                           (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
                    ents[nent].mtime = st.fp_st_mtime;
                    fp_snprintf(ents[nent].name, sizeof(ents[nent].name), "%s", nm);
                    nent++;
                }
            }
            off += de->d_reclen;
        }
    }
    svc_evict_oldest(dfd, ents, nent, FP_SVC_CACHE_MAX_FILES, 1);
    svc_scratch_put(es, eprev, eowned);
    fp_sc1(FP_NR_close, dfd);
}


/* Trim per-pid stats files to the newest FP_SVC_STATS_KEEP.  Runs on every
 * svc_stats_write so warm-cache subprocesses cannot accumulate files when
 * svc_cache_evict (miss path only) never runs.  Listing is bounded by the
 * trim itself: after the first pass at most KEEP+1 entries exist.
 * Count first (names only, no fstatat): the common ≤KEEP case costs one
 * getdents pass and zero stats.  Note: eviction is by mtime, so a
 * long-lived guest's file may be dropped while it runs; its next write
 * recreates it (only --probe aggregation loses the stale counters). */
static void svc_stats_evict(void) {
    if (!g_cfg || !g_cfg->tmp_dir[0]) return;
    long tdfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_cfg->tmp_dir,
                       FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (tdfd < 0) return;
    long dfd = fp_sc4(FP_NR_openat, tdfd, (long)".fp-svc-stats",
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC |
                      FP_O_NOFOLLOW, 0);
    fp_sc1(FP_NR_close, tdfd);
    if (dfd < 0) return;
    static FpSvcCacheEnt sents[256];
    size_t nstats = 0;
    FpScratch *eprev = NULL;
    int eowned = 0;
    FpScratch *es = svc_scratch_get(&eprev, &eowned);
    if (!es) { fp_sc1(FP_NR_close, dfd); return; }
    char *dbuf = es->ov_data;
    for (;;) {
        long r = fp_sc3(FP_NR_getdents64, dfd, (long)dbuf, (long)FP_PATH_MAX);
        if (r <= 0) break;
        for (size_t off = 0; off + sizeof(struct fp_linux_dirent64) <= (size_t)r;) {
            struct fp_linux_dirent64 *de =
                (struct fp_linux_dirent64 *)(dbuf + off);
            if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                off + de->d_reclen > (size_t)r)
                break;
            const char *nm = de->d_name;
            if (nm[0] >= '0' && nm[0] <= '9' &&
                nstats < sizeof(sents) / sizeof(sents[0])) {
                fp_snprintf(sents[nstats].name, sizeof(sents[nstats].name),
                            "%s", nm);
                sents[nstats].mtime = 0;
                nstats++;
            }
            off += de->d_reclen;
        }
    }
    if (nstats <= FP_SVC_STATS_KEEP) {
        svc_scratch_put(es, eprev, eowned);
        fp_sc1(FP_NR_close, dfd);
        return;
    }
    size_t kept = 0;
    for (size_t i = 0; i < nstats; i++) {
        struct fp_stat st;
        if (fp_sc4(FP_NR_newfstatat, dfd, (long)sents[i].name,
                   (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0) {
            if (kept != i) {
                fp_memcpy(sents[kept].name, sents[i].name,
                          sizeof(sents[kept].name));
            }
            sents[kept].mtime = st.fp_st_mtime;
            kept++;
        }
    }
    svc_evict_oldest(dfd, sents, kept, FP_SVC_STATS_KEEP, 0);
    svc_scratch_put(es, eprev, eowned);
    fp_sc1(FP_NR_close, dfd);
}
/* Supported-nr membership as four 512-bit maps keyed by
 * (fake_id0, compat_uname): SVC_FAKE_ID0 rows need fake0 (and win over
 * uname, matching the old scan's precedence), SVC_UNAME rows need uname.
 * Built lazily with atomic ORs like the ENOSYS policy map. */
static uint32_t g_svc_maps[4][FP_NR_BITMAP_WORDS];
static unsigned g_svc_maps_ready;

static void svc_build_maps(void) {
    static const FpNrDesc nr_table[] = { FP_NR_TABLE_ROWS };
    for (size_t i = 0; i < sizeof(nr_table) / sizeof(nr_table[0]); i++) {
        const FpNrDesc *d = &nr_table[i];
        if (!(d->tiers & FP_TIER_SVC)) continue;
        int need_f = (d->tiers & FP_TIER_SVC_FAKE_ID0) != 0;
        int need_u = (d->tiers & FP_TIER_SVC_UNAME) &&
                     !(d->tiers & FP_TIER_SVC_FAKE_ID0);
        for (unsigned combo = 0; combo < 4; combo++) {
            if (need_f && !(combo & 2U)) continue;
            if (need_u && !(combo & 1U)) continue;
            fp_nr_bitmap_set(g_svc_maps[combo], (unsigned)d->nr);
        }
    }
    __atomic_store_n(&g_svc_maps_ready, 1U, __ATOMIC_RELEASE);
}

static const uint32_t *svc_supported_map(void) {
    if (!__atomic_load_n(&g_svc_maps_ready, __ATOMIC_ACQUIRE))
        svc_build_maps();
    unsigned idx = ((g_cfg && g_cfg->fake_id0) ? 2U : 0U) |
                   ((g_cfg && g_cfg->compat_uname) ? 1U : 0U);
    return g_svc_maps[idx];
}

int fp_svc_is_supported_nr(int nr) {
    if (nr < 0) return 0;
    return fp_nr_bitmap_test(svc_supported_map(), (unsigned)nr);
}

unsigned fp_svc_supported_count(void) {
    const uint32_t *map = svc_supported_map();
    unsigned n = 0;
    for (unsigned i = 0; i < FP_NR_BITMAP_WORDS; i++) {
        uint32_t w = __atomic_load_n(&map[i], __ATOMIC_RELAXED);
        while (w) { w &= w - 1; n++; }
    }
    return n;
}

unsigned fp_svc_cache_gen(void) {
    return FP_SVC_CACHE_GEN;
}

static int svc_movz_x8(uint32_t insn) {
    if ((insn & 0xffe0001fU) == 0xd2800008U ||
        (insn & 0xffe0001fU) == 0x52800008U)
        return (int)((insn >> 5) & 0xffffU);
    return -1;
}

static int svc_arg_insn(uint32_t insn) {
    if (insn == 0xd503201fU) return 1; /* nop */
    if ((insn & 31U) == 8U) return 0;  /* modifies x8 */
    /* ldp/ldpsw/ldnp: L=1 pair loads. Rt2 may also clobber x8; with
     * writeback (pre/post-index) Rn is updated too. */
    if ((insn & 0x3a400000U) == 0x28400000U) {
        if (((insn >> 10) & 31U) == 8U) return 0;
        if (((insn >> 23) & 3U) & 1U && ((insn >> 5) & 31U) == 8U) return 0;
        return 1;
    }
    {
        uint32_t rn = (insn >> 5) & 31U;
        int wb = (insn & 0xffc00000U) == 0xa9800000U ||
                 (insn & 0xffc00000U) == 0xa8800000U ||
                 (insn & 0xffc00c00U) == 0xf8000c00U ||
                 (insn & 0xffc00c00U) == 0xf8000400U ||
                 (insn & 0xffc00c00U) == 0xb8000c00U ||
                 (insn & 0xffc00c00U) == 0xb8000400U ||
                 (insn & 0xffc00c00U) == 0xf8400c00U ||
                 (insn & 0xffc00c00U) == 0xf8400400U ||
                 (insn & 0xffc00c00U) == 0xb8400c00U ||
                 (insn & 0xffc00c00U) == 0xb8400400U;
        if (wb && rn == 8U) return 0;
    }
    /* mov/sxtw/uxtw/add/sub/ldr/stp/movk/movz */
    if ((insn & 0xffc00000U) == 0x29000000U ||
        (insn & 0xffc00000U) == 0xa9000000U ||
        (insn & 0xffc00000U) == 0xb9000000U ||
        (insn & 0xffc00000U) == 0xf9000000U ||
        (insn & 0xffc00000U) == 0xa9800000U ||  /* stp pre-index */
        (insn & 0xffc00000U) == 0xa8800000U ||  /* stp post-index */
        (insn & 0xffc00000U) == 0xb8000000U ||  /* stur */
        (insn & 0xffc00000U) == 0xf8000000U ||  /* stur x */
        (insn & 0xffc00000U) == 0x39400000U ||  /* ldrb */
        (insn & 0xffc00000U) == 0x79400000U)    /* ldrh */
        return 1;
    /* adrp/literal loads: dest is bits 0..4, so the x8 check above covers them */
    if ((insn & 0x9f000000U) == 0x90000000U ||
        (insn & 0xff000000U) == 0x58000000U ||
        (insn & 0xff000000U) == 0x18000000U)
        return 1;
    /* add/sub shifted register (32/64 bit): compiler hoists x8 before the
     * argument setup, so the marshal sequence between them must be walked. */
    if ((insn & 0xff000000U) == 0x8b000000U ||
        (insn & 0xff000000U) == 0xcb000000U ||
        (insn & 0xff000000U) == 0x0b000000U ||
        (insn & 0xff000000U) == 0x4b000000U ||
        (insn & 0x7f800000U) == 0x72800000U) /* movk */
        return 1;
    return (insn & 0xffe0ffe0U) == 0xaa0003e0U ||
           (insn & 0xffe0ffe0U) == 0x2a0003e0U ||
           (insn & 0xfffffc00U) == 0x93407c00U ||
           (insn & 0x7f800000U) == 0x52800000U ||
           (insn & 0x7f800000U) == 0x12800000U ||
           (insn & 0xffc00000U) == 0xb9400000U ||
           (insn & 0xffc00000U) == 0xf9400000U ||
           (insn & 0xffc00000U) == 0xb9800000U ||
           (insn & 0xff000000U) == 0x91000000U ||
           (insn & 0xff000000U) == 0xd1000000U ||
           (insn & 0xff000000U) == 0x11000000U ||
           (insn & 0xff000000U) == 0x51000000U;
}

static int svc_site_nr(const uint32_t *text, size_t at) {
    for (size_t back = 1; back <= 12 && back <= at; back++) {
        uint32_t insn = text[at - back];
        int nr = svc_movz_x8(insn);
        if (nr >= 0) return nr;
        if (!svc_arg_insn(insn)) break;
    }
    return -1;
}

static int encode_b(uintptr_t from, uintptr_t to, uint32_t *out) {
    int64_t delta = (int64_t)to - (int64_t)from;
    if ((delta & 3) || delta < -AARCH64_B_RANGE || delta >= AARCH64_B_RANGE)
        return 0;
    *out = 0x14000000U | ((uint32_t)(delta >> 2) & 0x03ffffffU);
    return 1;
}

static int emit_relay(uint32_t *code, uint32_t *site, uint32_t *branch_out) {
    uint32_t back = 0;
    if (!encode_b((uintptr_t)site, (uintptr_t)code, branch_out) ||
        !encode_b((uintptr_t)(code + 5), (uintptr_t)(site + 1), &back))
        return 0;

    code[0] = 0xa9bf47f0U; /* stp x16, x17, [sp, #-16]! */
    code[1] = 0x580000f0U; /* ldr x16, [pc, #28] -> code[8] */
    code[2] = 0x10000051U; /* adr x17, #8 -> code[4] */
    code[3] = 0xd61f0200U; /* br  x16 */
    code[4] = 0xa8c147f0U; /* ldp x16, x17, [sp], #16 */
    code[5] = back;        /* b   site + 1 */
    uint64_t resume = (uint64_t)(uintptr_t)(site + 1);
    uint64_t entry  = (uint64_t)(uintptr_t)fp_svc_entry;
    fp_memcpy(code + 6, &resume, sizeof(resume));
    fp_memcpy(code + 8, &entry, sizeof(entry));
    return 1;
}

static uintptr_t parse_hex(const char **pp) {
    uintptr_t v = 0;
    const char *p = *pp;
    while (*p) {
        char c = *p;
        if (c >= '0' && c <= '9') v = (v << 4) | (uintptr_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (uintptr_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (uintptr_t)(c - 'A' + 10);
        else break;
        p++;
    }
    *pp = p;
    return v;
}

static uint32_t *try_map_relay(uintptr_t addr, size_t page) {
    long p = fp_sc6(FP_NR_mmap, (long)addr, (long)page,
                    FP_PROT_READ | FP_PROT_WRITE,
                    FP_MAP_PRIVATE | FP_MAP_ANONYMOUS | FP_MAP_FIXED_NOREPLACE, -1, 0);
    if (p == (long)addr) return (uint32_t *)p;
    if (p > 0) fp_sc2(FP_NR_munmap, p, (long)page);
    return NULL;
}

static uint32_t *alloc_relay_page(uintptr_t near_addr, size_t page, uintptr_t relay_hint) {
    uintptr_t base = near_addr & ~(uintptr_t)(page - 1);
    uintptr_t min_addr = (base > 0x7800000ULL) ? (base - 0x7800000ULL) : 0x100000ULL;
    if (min_addr < 0x100000ULL) min_addr = 0x100000ULL;
    uintptr_t max_addr = base + 0x7800000ULL;

    if (relay_hint >= min_addr && relay_hint + page <= max_addr) {
        uint32_t *r = try_map_relay(relay_hint & ~(uintptr_t)(page - 1), page);
        if (r) return r;
    }

    /* The hint often lands on a just-mapped segment. A plain mmap usually
     * returns a gap in the same neighbourhood; use it when it stays in branch
     * range so the /proc/self/maps scan below is skipped. */
    long any = fp_sc6(FP_NR_mmap, 0, (long)page,
                      FP_PROT_READ | FP_PROT_WRITE,
                      FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if (any > 0) {
        if ((uintptr_t)any >= min_addr && (uintptr_t)any + page <= max_addr)
            return (uint32_t *)any;
        fp_sc2(FP_NR_munmap, any, (long)page);
    }

    long mfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                      FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (mfd >= 0) {
        char mbuf[512];  /* carry logic below handles short reads; a maps line over 511 bytes just ends the scan (brute-force fallback after) */
        size_t len = 0;
        uintptr_t prev_end = 0x100000ULL;
        int done = 0;
        while (!done) {
            long n = fp_sc3(FP_NR_read, mfd, (long)(mbuf + len), (long)(sizeof(mbuf) - 1 - len));
            if (n <= 0) break;
            len += (size_t)n;
            mbuf[len] = '\0';
            char *cur = mbuf;
            char *nl;
            while ((nl = (char *)fp_strchr(cur, '\n')) != NULL) {
                *nl = '\0';
                const char *s = cur;
                uintptr_t lo = parse_hex(&s);
                if (*s == '-') {
                    s++;
                    uintptr_t hi = parse_hex(&s);
                    uintptr_t cand = (prev_end > min_addr) ? prev_end : min_addr;
                    cand = (cand + page - 1) & ~(uintptr_t)(page - 1);
                    if (cand >= min_addr && cand + page <= lo && cand + page <= max_addr) {
                        uint32_t *r = try_map_relay(cand, page);
                        if (r) { fp_sc1(FP_NR_close, mfd); return r; }
                    }
                    if (hi > prev_end) prev_end = hi;
                    if (prev_end > max_addr) { done = 1; break; }
                }
                cur = nl + 1;
            }
            size_t rem = len - (size_t)(cur - mbuf);
            if (rem > 0 && cur != mbuf) fp_memcpy(mbuf, cur, rem);
            len = rem;
        }
        fp_sc1(FP_NR_close, mfd);
        uintptr_t cand = (prev_end > min_addr) ? prev_end : min_addr;
        cand = (cand + page - 1) & ~(uintptr_t)(page - 1);
        if (cand >= min_addr && cand + page <= max_addr) {
            uint32_t *r = try_map_relay(cand, page);
            if (r) return r;
        }
    }

    for (uintptr_t off = page; off < 0x7000000ULL; off += 0x10000ULL) {
        if (base + off > g_gate_addr + 0x100000ULL) {
            uint32_t *r = try_map_relay(base + off, page);
            if (r) return r;
        }
        if (base > off + 0x100000ULL) {
            uint32_t *r = try_map_relay(base - off, page);
            if (r) return r;
        }
    }
    return NULL;
}

static int g_known_mt = 0;
static int g_known_st = 0;

static int is_single_threaded(void) {
    if (__atomic_load_n(&g_known_mt, __ATOMIC_RELAXED))
        return 0;
    /* svc patching runs in the loader before guest code, so one positive
     * check covers both the interpreter and the main ELF. */
    if (__atomic_load_n(&g_known_st, __ATOMIC_RELAXED))
        return 1;
    char buf[512];
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/stat",
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    /* No /proc/self/stat (unmounted proc, SELinux denial): do not disable
     * Tier B wholesale.  The only caller is fp_svc_patch_elf from
     * fp_loader_main before guest entry, and execve guarantees exactly
     * one thread in this process at that point. */
    if (fd < 0) return 1;
    long n = fp_sc3(FP_NR_read, fd, (long)buf, sizeof(buf) - 1);
    fp_sc1(FP_NR_close, fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char *p = fp_strrchr(buf, ')');
    if (!p) return 0;
    p++;
    int field = 2;
    while (*p && field < 20) {
        while (*p == ' ') p++;
        if (!*p) break;
        field++;
        if (field == 20) break;
        while (*p && *p != ' ') p++;
    }
    if (field != 20) return 0;
    long threads = 0;
    while (*p >= '0' && *p <= '9') { threads = threads * 10 + (*p - '0'); p++; }
    if (threads != 1) {
        if (threads > 1) __atomic_store_n(&g_known_mt, 1, __ATOMIC_RELAXED);
        return 0;
    }
    __atomic_store_n(&g_known_st, 1, __ATOMIC_RELAXED);
    return 1;
}

static uint32_t page_restore_prot(const Elf64_Phdr *ph, uint16_t phnum,
                                  uintptr_t load_bias, uintptr_t pg, size_t page) {
    uint64_t pv = (uint64_t)(pg - load_bias);
    uint64_t s = pv & ~(uint64_t)(page - 1);
    uint32_t prot = 0;
    for (uint16_t i = 0; i < phnum; i++) {
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uint64_t ps = ph[i].p_vaddr & ~(uint64_t)(page - 1);
        uint64_t pe = (ph[i].p_vaddr + ph[i].p_memsz + page - 1) &
                      ~(uint64_t)(page - 1);
        if (s < ps || s >= pe) continue;
        if (ph[i].p_flags & PF_R) prot |= FP_PROT_READ;
        if (ph[i].p_flags & PF_W) prot |= FP_PROT_WRITE;
        if (ph[i].p_flags & PF_X) prot |= FP_PROT_EXEC;
    }
    /* The page holds a patched instruction, so it must stay executable even
     * if the program headers are malformed. */
    return prot ? prot : (FP_PROT_READ | FP_PROT_EXEC);
}

static void __attribute__((noinline)) publish_sites(FpSvcSite *sites, size_t n, uintptr_t relay_hint,
                          const Elf64_Phdr *ph, uint16_t phnum,
                          uintptr_t load_bias) {
    if (n == 0) return;
    if (!is_single_threaded()) return;

    size_t page = (size_t)g_page_size;
    long mem = -1;
    uintptr_t hint = relay_hint;

    for (size_t first = 0; first < n;) {
        uint32_t *relay = alloc_relay_page((uintptr_t)sites[first].site, page, hint);
        hint = 0;
        if (!relay) { first++; continue; }

        size_t end = first;
        for (; end < n && (end - first + 1) * 40 <= page; end++) {
            uint32_t *code = relay + (end - first) * 10;
            if (!emit_relay(code, sites[end].site, &sites[end].branch))
                break;
        }
        __builtin___clear_cache((char *)relay, (char *)relay + page);
        if (end == first || fp_sc3(FP_NR_mprotect, (long)relay, (long)page,
                                   FP_PROT_READ | FP_PROT_EXEC) < 0) {
            fp_sc2(FP_NR_munmap, (long)relay, (long)page);
            first++;
            continue;
        }

        size_t patched = 0;
        for (size_t i = first; i < end;) {
            uintptr_t pg = (uintptr_t)sites[i].site & ~(uintptr_t)(page - 1);
            uint32_t restore_prot = page_restore_prot(ph, phnum, load_bias, pg, page);
            size_t j = i + 1;
            uintptr_t run_end = pg + page;
            /* Adjacent pages with the same original protection share one RW
             * window; a page that also holds writable data must not be made
             * read-only just because it contains text. */
            while (j < end) {
                uintptr_t pj = (uintptr_t)sites[j].site & ~(uintptr_t)(page - 1);
                if (pj >= pg && pj < run_end) { j++; continue; }
                if (pj == run_end &&
                    page_restore_prot(ph, phnum, load_bias, pj, page) == restore_prot) {
                    run_end += page;
                    j++;
                    continue;
                }
                break;
            }

            if (fp_sc3(FP_NR_mprotect, (long)pg, (long)(run_end - pg),
                       FP_PROT_READ | FP_PROT_WRITE | FP_PROT_EXEC) == 0) {
                for (size_t k = i; k < j; k++)
                    *sites[k].site = sites[k].branch;
                __builtin___clear_cache((char *)pg, (char *)run_end);
                fp_sc3(FP_NR_mprotect, (long)pg, (long)(run_end - pg), (long)restore_prot);
                patched += (j - i);
            } else {
                /* mprotect may have partially applied across VMAs; drop W again. */
                fp_sc3(FP_NR_mprotect, (long)pg, (long)(run_end - pg), (long)restore_prot);
                if (mem < 0)
                    mem = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/mem",
                                 FP_O_RDWR | FP_O_CLOEXEC, 0);
                if (mem >= 0) {
                    for (size_t k = i; k < j; k++) {
                        long w = fp_sc4(FP_NR_pwrite64, mem, (long)&sites[k].branch,
                                        sizeof(uint32_t), (long)(uintptr_t)sites[k].site);
                        if (w == sizeof(uint32_t)) {
                            __builtin___clear_cache((char *)sites[k].site,
                                                    (char *)(sites[k].site + 1));
                            patched++;
                        }
                    }
                }
            }
            i = j;
        }
        if (patched == 0)
            fp_sc2(FP_NR_munmap, (long)relay, (long)page);
        first = end;
    }

    if (mem >= 0)
        fp_sc1(FP_NR_close, mem);
}

static int build_id_cache_path(uintptr_t load_bias, const Elf64_Ehdr *eh,
                               char *out, size_t out_sz) {
    if (!g_cfg || !g_cfg->tmp_dir[0]) return 0;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)((const char *)eh + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_NOTE) continue;
        /* Non-allocatable PT_NOTE is not mapped at load_bias + p_vaddr. */
        if (ph[i].p_memsz < sizeof(Elf64_Nhdr)) continue;
        int covered = 0;
        for (uint16_t j = 0; j < eh->e_phnum && !covered; j++) {
            if (ph[j].p_type != PT_LOAD) continue;
            /* An unreadable LOAD is mapped PROT_NONE: reading the note faults. */
            if ((ph[j].p_flags & PF_R) == 0) continue;
            if (ph[i].p_vaddr < ph[j].p_vaddr) continue;
            uint64_t off = ph[i].p_vaddr - ph[j].p_vaddr;
            /* Bound the difference before subtracting, or a NOTE far beyond the
             * LOAD wraps the comparison and "covers" an unmapped address. */
            if (off <= ph[j].p_memsz && ph[i].p_memsz <= ph[j].p_memsz - off)
                covered = 1;
        }
        if (!covered) continue;
        const unsigned char *note = (const unsigned char *)(load_bias + ph[i].p_vaddr);
        size_t memsz = ph[i].p_memsz;
        for (size_t off = 0; off + sizeof(Elf64_Nhdr) <= memsz;) {
            Elf64_Nhdr nh;
            fp_memcpy(&nh, note + off, sizeof(nh));
            off += sizeof(nh);
            uint64_t nsz = ((uint64_t)nh.n_namesz + 3U) & ~(uint64_t)3U;
            uint64_t dsz = ((uint64_t)nh.n_descsz + 3U) & ~(uint64_t)3U;
            if (nsz > memsz - off || dsz > memsz - off - nsz) break;
            if (nsz + dsz == 0) break;   /* no progress: never spin here */
            if (nh.n_type == NT_GNU_BUILD_ID && nh.n_namesz == 4 &&
                fp_memcmp(note + off, "GNU", 4) == 0 &&
                nh.n_descsz > 0 && nh.n_descsz <= 32) {
                char hex[65];
                static const char hx[] = "0123456789abcdef";
                for (uint32_t j = 0; j < nh.n_descsz; j++) {
                    unsigned char b = note[off + nsz + j];
                    hex[2 * j] = hx[b >> 4];
                    hex[2 * j + 1] = hx[b & 15];
                }
                hex[2 * nh.n_descsz] = '\0';
                fp_snprintf(out, out_sz, "%s/.fp-svc-%s", g_cfg->tmp_dir, hex);
                return 1;
            }
            off += nsz + dsz;
        }
    }
    return 0;
}

void fp_svc_patch_elf(uintptr_t load_bias, const void *ehdr_ptr, const char *path_hint, uintptr_t relay_hint) {
    if (!g_cfg || !g_cfg->svc_patch) return;
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = svc_scratch_get(&prev, &owned);
    char *cache_path = ss ? ss->ov_tmp1 : NULL;

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)ehdr_ptr;
    static FpSvcSite sites[MAX_SVC_SITES];
    static uint64_t svc_offsets[MAX_SVC_SITES];
    static FpSvcCacheHdr cache_hdr;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)((const char *)eh + eh->e_phoff);
    size_t nsites = 0;
    uint32_t cache_flags = (g_cfg->fake_id0 ? 1U : 0U) |
                           (g_cfg->compat_uname ? 2U : 0U) | (3U << 8);

    int has_cache = cache_path &&
        build_id_cache_path(load_bias, eh, cache_path, FP_PATH_MAX);
    if (has_cache) {
        long cfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)cache_path,
                          FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        int valid = 0;
        if (cfd >= 0) {
            long rd = fp_sc3(FP_NR_read, cfd, (long)&cache_hdr, sizeof(cache_hdr));
            if (rd == (long)sizeof(cache_hdr) && cache_hdr.magic == SVC_CACHE_MAGIC &&
                cache_hdr.gen == FP_SVC_CACHE_GEN &&
                cache_hdr.flags == cache_flags && cache_hdr.capacity == MAX_SVC_SITES &&
                cache_hdr.count > 0 && cache_hdr.count <= MAX_SVC_SITES) {
                size_t nbytes = (size_t)cache_hdr.count * sizeof(uint64_t);
                rd = fp_sc3(FP_NR_read, cfd, (long)svc_offsets, (long)nbytes);
                valid = (rd == (long)nbytes);
            }
            fp_sc1(FP_NR_close, cfd);
        }
        if (valid) {
            for (uint32_t i = 0; i < cache_hdr.count && valid; i++) {
                uint64_t off = svc_offsets[i];
                int in_text = 0;
                for (uint16_t j = 0; j < eh->e_phnum; j++) {
                    if (ph[j].p_type != PT_LOAD ||
                        (ph[j].p_flags & (PF_X | PF_R)) != (PF_X | PF_R))
                        continue;
                    uint64_t base = ph[j].p_vaddr, fsz = ph[j].p_filesz;
                    if (fsz >= 4 && off >= base && off - base <= fsz - 4) {
                        in_text = 1;
                        break;
                    }
                }
                if (!in_text) { valid = 0; break; }
                sites[i].site = (uint32_t *)(load_bias + off);
                if (*sites[i].site != AARCH64_SVC_0) { valid = 0; break; }
            }
            if (valid) {
                g_cache_hits++;
                svc_stats_write();
                publish_sites(sites, cache_hdr.count, relay_hint, ph, eh->e_phnum, load_bias);
                svc_scratch_put(ss, prev, owned);
                return;
            }
        }
    }
    for (uint16_t i = 0; i < eh->e_phnum && nsites < MAX_SVC_SITES; i++) {
        /* PF_X without PF_R maps execute-only: scanning it would fault. */
        if (ph[i].p_type != PT_LOAD || (ph[i].p_flags & (PF_X | PF_R)) != (PF_X | PF_R))
            continue;
        uint32_t *text = (uint32_t *)(load_bias + ph[i].p_vaddr);
        size_t nwords = ph[i].p_filesz / 4;
        for (size_t j = 1; j < nwords && nsites < MAX_SVC_SITES; j++) {
            if (text[j] != AARCH64_SVC_0) continue;
            int nr = svc_site_nr(text, j);
            if (!fp_svc_is_supported_nr(nr)) continue;
            sites[nsites++].site = &text[j];
        }
    }

    if (has_cache) {
        g_cache_misses++;
    }
    if (nsites >= MAX_SVC_SITES) {
        /* Trailing svc sites stay unpatched: their syscalls still hit the
         * seccomp SIGSYS trap (path translation intact), only slower.
         * Loud once, because the degradation is otherwise silent. */
        static int warned = 0;
        if (!__atomic_exchange_n(&warned, 1, __ATOMIC_RELAXED)) {
            char msg[256];
            int n = fp_snprintf(msg, sizeof(msg),
                                "fastproot: warning: svc patch limit (%d) reached in '%s'; "
                                "remaining syscalls use the slower seccomp trap path\n",
                                MAX_SVC_SITES, path_hint ? path_hint : "?");
            if (n > 0)
                fp_sc3(FP_NR_write, 2, (long)msg,
                       n < (int)sizeof(msg) ? (long)n : (long)sizeof(msg) - 1);
        }
    }
    if (nsites > 0 && has_cache) {
        fp_memset(&cache_hdr, 0, sizeof(cache_hdr));
        cache_hdr.magic = SVC_CACHE_MAGIC;
        cache_hdr.count = (uint32_t)nsites;
        cache_hdr.flags = cache_flags;
        cache_hdr.capacity = MAX_SVC_SITES;
        cache_hdr.gen = FP_SVC_CACHE_GEN;
        for (size_t i = 0; i < nsites; i++)
            svc_offsets[i] = (uint64_t)((uintptr_t)sites[i].site - load_bias);
        char *tmp = ss ? ss->ov_tmp2 : NULL;
        fp_snprintf(tmp, FP_PATH_MAX, "%s.tmp.%ld", cache_path, fp_sc0(FP_NR_getpid));
        long cfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                          FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0600);
        if (cfd >= 0) {
            long w1 = fp_sc3(FP_NR_write, cfd, (long)&cache_hdr, sizeof(cache_hdr));
            long w2 = -1;
            if (w1 == (long)sizeof(cache_hdr))
                w2 = fp_sc3(FP_NR_write, cfd, (long)svc_offsets,
                            (long)(nsites * sizeof(uint64_t)));
            fp_sc1(FP_NR_close, cfd);
            if (w1 == (long)sizeof(cache_hdr) &&
                w2 == (long)(nsites * sizeof(uint64_t))) {
                fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)cache_path);
                svc_cache_evict();
            }
            else
                fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
        }
    }
    /* Write stats once, after eviction, so g_cache_evictions is current. */
    if (has_cache) svc_stats_write();
    svc_scratch_put(ss, prev, owned);

    publish_sites(sites, nsites, relay_hint, ph, eh->e_phnum, load_bias);
}

