#include "fp_runtime.h"
#include "fp_nr_table.h"
#include "fp_limits.h"
#include "fp_icache.h"
#include <elf.h>

#define AARCH64_SVC_0       0xd4000001U
#define AARCH64_B_RANGE     0x08000000LL
#define RELAY_SLOT_BYTES    40U
#define RELAY_GATE_GUARD    0x100000ULL
/* Worst case: two ELFs x MAX_SVC_SITES, one relay page per ~102 slots on a
 * 4 KiB page (40-byte slots).  Bounding the registry here means every
 * allocated relay page is covered by fp_svc_seal_relays()' RX pass. */
#define RELAY_MAX_PAGES     256U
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
 * published to tmp_dir for --probe in 32 fixed pid buckets so the stats file
 * count is bounded by construction; cache eviction trims .fp-svc-* files by
 * mtime so the cache cannot grow without bound across unrelated binaries. */
static uint32_t g_cache_hits, g_cache_misses, g_cache_evictions;

static int svc_path_within(const char *child, const char *parent) {
    if (!child || !parent || !child[0] || !parent[0]) return 0;
    size_t plen = fp_strlen(parent);
    if (plen == 1 && parent[0] == '/') return 1;
    if (fp_strncmp(child, parent, plen) != 0) return 0;
    return child[plen] == '/' || child[plen] == '\0';
}

/* Shared base for all svc-cache artifacts (stats + patch cache).  The
 * shared tmp_dir is the cross-launch cache home, but it may point inside
 * the guest rootfs/upper tree (explicit FP_TMP_DIR), which would leak
 * .fp-svc-* into the guest; only then fall back to the private runtime
 * dir (already guaranteed guest-invisible).  Must stay consistent across
 * write/evict/read paths. */
static const char *svc_base_dir(void) {
    if (g_cfg->rootfs[0] && svc_path_within(g_cfg->tmp_dir, g_cfg->rootfs) &&
        g_cfg->rt_dir[0])
        return g_cfg->rt_dir;
    return g_cfg->tmp_dir;
}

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
    if (!g_cfg || !g_cfg->tmp_dir[0]) return;
    char buf[48];
    int n = fp_snprintf(buf, sizeof(buf), "%u %u %u\n",
                        g_cache_hits, g_cache_misses, g_cache_evictions);
    if (n <= 0) return;
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = svc_scratch_get(&prev, &owned);
    if (!ss) return;
    char *dir = ss->ov_data;
    char *path = ss->ov_tmp1;
    char *tmp = ss->ov_tmp2;
    /* Stats live in their own subdirectory so the cache eviction scan lists
     * only cache files, not the whole shared tmp_dir. */
    fp_snprintf(dir, FP_PATH_MAX, "%s/.fp-svc-stats", svc_base_dir());
    (void)fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)dir, 0700);
    long pid = fp_sc0(FP_NR_getpid);
    unsigned bucket = (unsigned)pid & 31U;
    fp_snprintf(path, FP_PATH_MAX, "%s/%u", dir, bucket);
    fp_snprintf(tmp, FP_PATH_MAX, "%s/%u.tmp.%ld", dir, bucket, pid);
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_TRUNC | FP_O_CLOEXEC | FP_O_NOFOLLOW, 0644);
    if (fd >= 0) {
        long w = fp_sc3(FP_NR_write, fd, (long)buf, n);
        fp_sc1(FP_NR_close, fd);
        if (w == n) {
            if (fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)tmp,
                       FP_AT_FDCWD, (long)path) != 0)
                fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
        } else {
            fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
        }
    }
    svc_scratch_put(ss, prev, owned);
}

typedef struct {
    long mtime;
    char name[96];
} FpSvcCacheEnt;

/* Oldest-first cache eviction: sort by mtime ascending, unlink all but the
 * newest `keep`. */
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

static void svc_cache_evict(void) {
    static unsigned writes;
    if (!g_cfg || !g_cfg->tmp_dir[0]) return;
    writes++;
    if (writes != 1U && (writes & 15U) != 0U) return;
    long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)svc_base_dir(),
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (dfd < 0) return;
    size_t page = (size_t)g_page_size ? (size_t)g_page_size : 4096U;
    size_t ents_cap = FP_SVC_CACHE_MAX_FILES + 64U;
    size_t ents_len = ((ents_cap * sizeof(FpSvcCacheEnt)) + page - 1U) & ~(page - 1U);
    FpSvcCacheEnt *ents = (FpSvcCacheEnt *)fp_sc6(FP_NR_mmap, 0, (long)ents_len,
        FP_PROT_READ | FP_PROT_WRITE, FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if ((long)ents < 0) { fp_sc1(FP_NR_close, dfd); return; }
    size_t nent = 0;
    FpScratch *eprev = NULL;
    int eowned = 0;
    FpScratch *es = svc_scratch_get(&eprev, &eowned);
    if (!es) {
        fp_sc2(FP_NR_munmap, (long)ents, (long)ents_len);
        fp_sc1(FP_NR_close, dfd);
        return;
    }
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
                nent < ents_cap) {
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
    fp_sc2(FP_NR_munmap, (long)ents, (long)ents_len);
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
        /* Load/store register immediate with writeback: loads (64-bit
         * f840..., 32-bit b840...) and stores (64-bit f800..., 32-bit
         * b800...), pre-index (bits 11:10 = 11 -> 0xc00) and post-index
         * (01 -> 0x400); imm9 bits 20:12 are masked out.  All eight combos
         * are needed: b800 is 32-bit STR writeback, b840 is 32-bit LDR. */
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

typedef struct {
    uintptr_t base;
    size_t page;
    size_t used;
    int sealed;
} FpRelayPage;

static FpRelayPage g_relay_pages[RELAY_MAX_PAGES];
static size_t g_relay_page_count;

/* AArch64 B/BL imm26 encodes a signed word offset: [-128 MiB, +128 MiB). */
static int relay_branch_ok(uintptr_t from, uintptr_t to) {
    if (to >= from)
        return (to - from) < (uintptr_t)AARCH64_B_RANGE;
    return (from - to) <= (uintptr_t)AARCH64_B_RANGE;
}

/* Pure address predicate for a candidate relay page [cand, cand + page):
 * excludes only the gate window [g_gate_addr, g_gate_addr + 1 MiB), saturating
 * the interval without uint64 wrap, and requires the trampoline to be inside
 * B/BL reach of the patched site. */
static int relay_candidate_ok(uintptr_t cand, uintptr_t near_addr, size_t page) {
    if (page == 0 || cand < 0x100000ULL)
        return 0;
    const uintptr_t umax = ~(uintptr_t)0;
    if (cand > umax - page)
        return 0;
    const uintptr_t gate = (uintptr_t)g_gate_addr;
    const uintptr_t gate_end =
        (gate > umax - RELAY_GATE_GUARD) ? umax : gate + RELAY_GATE_GUARD;
    if (cand < gate_end && cand + page > gate)
        return 0;
    return relay_branch_ok(near_addr, cand);
}

static int encode_b(uintptr_t from, uintptr_t to, uint32_t *out) {
    if (!relay_branch_ok(from, to))
        return 0;
    int64_t delta = (to >= from) ? (int64_t)(to - from) : -(int64_t)(from - to);
    if (delta & 3)
        return 0;
    *out = 0x14000000U | ((uint32_t)(delta >> 2) & 0x03ffffffU);
    return 1;
}

static int emit_relay(uint32_t *code, uint32_t *site, uint32_t *branch_out) {
    uint32_t back = 0;
    if (!encode_b((uintptr_t)site, (uintptr_t)code, branch_out) ||
        !encode_b((uintptr_t)(code + 5), (uintptr_t)(site + 1), &back))
        return 0;

    /* Assemble the fixed prologue locally and copy it to the relay page the
     * same way as the pointers below (the page address is an integer-backed
     * mmap result; direct stores trigger a false analyzer fixed-address
     * finding). */
    uint32_t pro[6];
    pro[0] = 0xa9bf47f0U; /* stp x16, x17, [sp, #-16]! */
    pro[1] = 0x580000f0U; /* ldr x16, [pc, #28] -> code[8] */
    pro[2] = 0x10000051U; /* adr x17, #8 -> code[4] */
    pro[3] = 0xd61f0200U; /* br  x16 */
    pro[4] = 0xa8c147f0U; /* ldp x16, x17, [sp], #16 */
    pro[5] = back;        /* b   site + 1 */
    uint64_t resume = (uint64_t)(uintptr_t)(site + 1);
    uint64_t entry  = (uint64_t)(uintptr_t)fp_svc_entry;
    fp_memcpy(code, pro, sizeof(pro));
    fp_memcpy(code + 6, &resume, sizeof(resume));
    fp_memcpy(code + 8, &entry, sizeof(entry));
    return 1;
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

    if (relay_hint >= min_addr && relay_hint <= max_addr - page) {
        uintptr_t hint = relay_hint & ~(uintptr_t)(page - 1);
        if (relay_candidate_ok(hint, near_addr, page)) {
            uint32_t *r = try_map_relay(hint, page);
            if (r) return r;
        }
    }

    /* The hint often lands on a just-mapped segment. A plain mmap usually
     * returns a gap in the same neighbourhood; use it when it stays in branch
     * range so the /proc/self/maps scan below is skipped. */
    long any = fp_sc6(FP_NR_mmap, 0, (long)page,
                      FP_PROT_READ | FP_PROT_WRITE,
                      FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if (any > 0) {
        uintptr_t a = (uintptr_t)any;
        if (a >= min_addr && a <= max_addr - page &&
            relay_candidate_ok(a, near_addr, page))
            return (uint32_t *)any;
        fp_sc2(FP_NR_munmap, any, (long)page);
    }

    long mfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                      FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (mfd >= 0) {
        char mbuf[512];
        /* Parse "lo-hi " incrementally across read chunks; once hi is
         * complete the rest of the line (arbitrarily long) is skipped to
         * the newline instead of aborting the scan on a >511-byte line. */
        enum { MAPS_LO = 0, MAPS_HI, MAPS_TAIL, MAPS_SKIP };
        int state = MAPS_LO;
        uintptr_t lo = 0, hi = 0, prev_end = 0x100000ULL;
        int done = 0;
        while (!done) {
            long n = fp_sc3(FP_NR_read, mfd, (long)mbuf, (long)sizeof(mbuf));
            if (n <= 0) break;
            for (long i = 0; i < n && !done; i++) {
                unsigned char c = (unsigned char)mbuf[i];
                if (c == '\n') {
                    if (state == MAPS_HI || state == MAPS_TAIL) {
                        uintptr_t cand = (prev_end > min_addr) ? prev_end : min_addr;
                        cand = (cand + page - 1) & ~(uintptr_t)(page - 1);
                        if (cand >= min_addr && cand + page <= lo &&
                            cand + page <= max_addr &&
                            relay_candidate_ok(cand, near_addr, page)) {
                            uint32_t *r = try_map_relay(cand, page);
                            if (r) { fp_sc1(FP_NR_close, mfd); return r; }
                        }
                        if (hi > prev_end) prev_end = hi;
                        if (prev_end > max_addr) done = 1;
                    }
                    state = MAPS_LO;
                    lo = 0;
                    hi = 0;
                    continue;
                }
                if (state == MAPS_TAIL || state == MAPS_SKIP) continue;
                int hv = -1;
                if (c >= '0' && c <= '9') hv = c - '0';
                else if (c >= 'a' && c <= 'f') hv = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') hv = c - 'A' + 10;
                if (state == MAPS_LO) {
                    if (hv >= 0) lo = (lo << 4) | (uintptr_t)hv;
                    else if (c == '-') state = MAPS_HI;
                    else state = MAPS_SKIP;
                } else {
                    if (hv >= 0) hi = (hi << 4) | (uintptr_t)hv;
                    else state = MAPS_TAIL;
                }
            }
        }
        fp_sc1(FP_NR_close, mfd);
        uintptr_t cand = (prev_end > min_addr) ? prev_end : min_addr;
        cand = (cand + page - 1) & ~(uintptr_t)(page - 1);
        if (cand >= min_addr && cand + page <= max_addr &&
            relay_candidate_ok(cand, near_addr, page)) {
            uint32_t *r = try_map_relay(cand, page);
            if (r) return r;
        }
    }

    for (uintptr_t off = page; off < 0x7000000ULL; off += 0x10000ULL) {
        if (base <= ~(uintptr_t)0 - off) {
            uintptr_t cand = base + off;
            if (relay_candidate_ok(cand, near_addr, page)) {
                uint32_t *r = try_map_relay(cand, page);
                if (r) return r;
            }
        }
        if (base >= off) {
            uintptr_t cand = base - off;
            if (relay_candidate_ok(cand, near_addr, page)) {
                uint32_t *r = try_map_relay(cand, page);
                if (r) return r;
            }
        }
    }
    return NULL;
}

/* Reserve a slot in a relay page mapped RW for the current batch (pages
 * [base_index, g_relay_page_count)).  Every relay page of the batch stays RW
 * from phase A until fp_svc_seal_relays() runs, so reuse never mprotects a
 * sealed page back to RW (sealed pages are skipped; a later batch maps fresh
 * pages).  The returned slot is unaccounted until emit_relay succeeds;
 * `fresh_out` lets the caller drop an empty new page. */
static uint32_t *relay_take_slot(size_t base_index, uintptr_t near_addr,
                                 size_t page, uintptr_t use_hint,
                                 size_t *index_out, int *fresh_out) {
    for (size_t i = base_index; i < g_relay_page_count; i++) {
        FpRelayPage *rp = &g_relay_pages[i];
        if (rp->sealed || rp->page != page ||
            rp->used + RELAY_SLOT_BYTES > page)
            continue;
        uintptr_t code = rp->base + rp->used;
        if (!relay_branch_ok(near_addr, code))
            continue;
        *index_out = i;
        *fresh_out = 0;
        return (uint32_t *)code;
    }
    if (g_relay_page_count >= RELAY_MAX_PAGES)
        return NULL;
    uint32_t *base = alloc_relay_page(near_addr, page, use_hint);
    if (!base)
        return NULL;
    FpRelayPage *rp = &g_relay_pages[g_relay_page_count];
    rp->base = (uintptr_t)base;
    rp->page = page;
    rp->used = 0;
    rp->sealed = 0;
    *index_out = g_relay_page_count++;
    *fresh_out = 1;
    return base;
}

/* Phase A (Emit): write one relay per planned site into RW relay pages and
 * compact the list to the sites that actually got a relay.  A site that
 * cannot be placed within branch range is dropped and stays on the seccomp
 * trap path.  Guest .text is only read here, never written. */
static size_t relay_emit_sites(size_t base_index, FpSvcSite *sites, size_t n,
                               uintptr_t relay_hint, size_t page) {
    size_t out = 0;
    uintptr_t hint = relay_hint;
    for (size_t i = 0; i < n; i++) {
        size_t idx = 0;
        int fresh = 0;
        uint32_t *slot = relay_take_slot(base_index, (uintptr_t)sites[i].site,
                                         page, hint, &idx, &fresh);
        hint = 0;
        if (!slot)
            continue;
        uint32_t br = 0;
        if (!emit_relay(slot, sites[i].site, &br)) {
            if (fresh) {
                fp_sc2(FP_NR_munmap, (long)slot, (long)page);
                g_relay_page_count--;
            }
            continue;
        }
        g_relay_pages[idx].used += RELAY_SLOT_BYTES;
        sites[out].site = sites[i].site;
        sites[out].branch = br;
        out++;
    }
    return out;
}

static void relay_pool_disarm(size_t base_index) {
    for (size_t i = base_index; i < g_relay_page_count; i++) {
        FpRelayPage *rp = &g_relay_pages[i];
        if (rp->base)
            fp_sc2(FP_NR_munmap, (long)rp->base, (long)rp->page);
        rp->base = 0;
        rp->page = 0;
        rp->used = 0;
        rp->sealed = 0;
    }
    g_relay_page_count = base_index;
}

/* Phase B (Seal): switch this batch's relay pages [base_index, count)
 * PROT_READ|PROT_EXEC and flush the I-cache for the bytes written in phase
 * A.  Any mprotect failure rolls the whole batch pool back (munmap those
 * pages, restore the registry length) so the caller skips phase C with
 * guest .text still pristine and zero RW relay pages left behind.  Relay
 * pages sealed by earlier batches are neither re-mprotected nor unmapped. */
static int fp_svc_seal_relays(size_t base_index) {
    for (size_t i = base_index; i < g_relay_page_count; i++) {
        FpRelayPage *rp = &g_relay_pages[i];
        if (fp_sc3(FP_NR_mprotect, (long)rp->base, (long)rp->page,
                   FP_PROT_READ | FP_PROT_EXEC) < 0) {
            relay_pool_disarm(base_index);
            return -1;
        }
    }
    for (size_t i = base_index; i < g_relay_page_count; i++) {
        FpRelayPage *rp = &g_relay_pages[i];
        rp->sealed = 1;
        if (rp->used)
            fp_icache_flush((char *)rp->base,
                            (char *)(rp->base + rp->used));
    }
    return 0;
}

static int g_known_mt = 0;
static int g_known_st = 0;

static int is_single_threaded(int guaranteed_st) {
    /* execve guarantees exactly one thread, and the loader calls the batch
     * before any guest code exists: skip the /proc/self/stat read. */
    if (guaranteed_st)
        return 1;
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
     * Tier B wholesale.  The only caller is fp_svc_patch_batch from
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

/* Phase C (Publish) for file-backed ELF mappings: SELinux execmod denies
 * restoring PROT_EXEC after an mprotect RW window, so page protections are
 * never changed and each branch word is written through /proc/self/mem,
 * which breaks COW for the private mapping.  An open failure skips this ELF
 * entirely (.text stays pristine and its svc sites fall back to SIGSYS); a
 * mid-ELF write failure stops publishing because every branch already
 * written still targets a valid sealed relay. */
static void __attribute__((noinline)) publish_sites_mem(FpSvcSite *sites,
                                                        size_t n) {
    long mem = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/mem",
                      FP_O_RDWR | FP_O_CLOEXEC, 0);
    if (mem < 0)
        return;
    for (size_t k = 0; k < n; k++) {
        char *dst = (char *)sites[k].site;
        const char *src = (const char *)&sites[k].branch;
        size_t done = 0;
        while (done < sizeof(uint32_t)) {
            long w = fp_sc4(FP_NR_pwrite64, mem, (long)(src + done),
                            (long)(sizeof(uint32_t) - done),
                            (long)(uintptr_t)(dst + done));
            if (w == -FP_EINTR)
                continue; /* done unchanged: retry the same remainder */
            if (w <= 0)
                break;
            done += (size_t)w;
        }
        if (done != sizeof(uint32_t))
            break;
        fp_icache_flush((char *)sites[k].site, (char *)(sites[k].site + 1));
    }
    fp_sc1(FP_NR_close, mem);
}

/* Phase C (Publish): branch words were already emitted into sealed relay
 * pages.  Anonymous copy mappings briefly take PROT_READ|PROT_WRITE (never
 * RWX), patch, and restore their ELF protection; file-backed mappings use
 * publish_sites_mem() so no mprotect ever touches their executable pages. */
static void __attribute__((noinline)) publish_sites(FpSvcSite *sites, size_t n,
                          const Elf64_Phdr *ph, uint16_t phnum,
                          uintptr_t load_bias, int is_file_backed) {
    if (n == 0) return;
    if (is_file_backed) {
        publish_sites_mem(sites, n);
        return;
    }
    size_t page = (size_t)g_page_size;
    long mem = -1;

    for (size_t i = 0; i < n;) {
        uintptr_t pg = (uintptr_t)sites[i].site & ~(uintptr_t)(page - 1);
        uint32_t restore_prot = page_restore_prot(ph, phnum, load_bias, pg, page);
        size_t j = i + 1;
        uintptr_t run_end = pg + page;
        /* Adjacent pages with the same original protection share one RW
         * window; a page that also holds writable data must not be made
         * read-only just because it contains text. */
        while (j < n) {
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
                   FP_PROT_READ | FP_PROT_WRITE) == 0) {
            for (size_t k = i; k < j; k++)
                *sites[k].site = sites[k].branch;
            fp_icache_flush((char *)pg, (char *)run_end);
            fp_sc3(FP_NR_mprotect, (long)pg, (long)(run_end - pg), (long)restore_prot);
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
                    if (w == sizeof(uint32_t))
                        fp_icache_flush((char *)sites[k].site,
                                        (char *)(sites[k].site + 1));
                }
            }
        }
        i = j;
    }

    if (mem >= 0)
        fp_sc1(FP_NR_close, mem);
}

static int build_id_cache_path(uintptr_t load_bias, const Elf64_Ehdr *eh,
                               const Elf64_Phdr *ph,
                               char *out, size_t out_sz) {
    if (!g_cfg || !g_cfg->tmp_dir[0]) return 0;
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
                fp_snprintf(out, out_sz, "%s/.fp-svc-%s", svc_base_dir(), hex);
                return 1;
            }
            off += nsz + dsz;
        }
    }
    return 0;
}

/* Phase A (Plan): resolve one ELF's svc sites, either from a valid build-id
 * cache or by scanning executable segments, and (on a miss) write the cache.
 * No guest text is modified and no relay is allocated yet. */
static size_t svc_plan_elf(const FpSvcPatchReq *req, FpSvcSite *sites,
                           uint64_t *svc_offsets, FpScratch *ss) {
    const Elf64_Ehdr *eh = req->ehdr;
    const Elf64_Phdr *ph = req->phdrs;
    uintptr_t load_bias = req->load_bias;
    const char *path_hint = req->path_hint;
    char *cache_path = ss ? ss->ov_tmp1 : NULL;
    FpSvcCacheHdr cache_hdr;
    size_t nsites = 0;
    uint32_t cache_flags = (g_cfg->fake_id0 ? 1U : 0U) |
                           (g_cfg->compat_uname ? 2U : 0U) |
                           ((uint32_t)FP_VERSION << 8);

    int has_cache = cache_path &&
        build_id_cache_path(load_bias, eh, ph, cache_path, FP_PATH_MAX);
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
                /* Cache-hit stats writes are opt-in: FASTPROOT_SVC_STATS=1
                 * sets the launcher's cfg.svc_patch byte to 2, and --verbose
                 * sets verbose.  Default cache hits avoid disk I/O. */
                if (g_cfg->verbose || g_cfg->svc_patch >= 2)
                    svc_stats_write();
                return cache_hdr.count;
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
    return nsites;
}

/* 3-step svc patching pipeline for a batch of ELFs (interpreter + main):
 *   A plan & emit relays into shared RW anon relay pages (guest .text
 *     untouched; cache-hit and cache-miss take the identical path),
 *   B seal every relay page RX once (on any mprotect failure the whole
 *     relay pool is unmapped and C is skipped: guest .text stays pristine
 *     and syscalls fall back to the seccomp trap),
 *   C publish branch words into guest .text: anonymous copy mappings use
 *     a temporary RW window without X then restore their ELF protection;
 *     file-backed mappings write through /proc/self/mem without mprotect
 *     (SELinux execmod denies restoring PROT_EXEC on those). */
void fp_svc_patch_batch(const FpSvcPatchReq *reqs, size_t nreqs, int guaranteed_st) {
    if (!g_cfg || !g_cfg->svc_patch || !reqs || nreqs == 0) return;
    if (nreqs > FP_SVC_PATCH_BATCH_MAX) nreqs = FP_SVC_PATCH_BATCH_MAX;
    if (!is_single_threaded(guaranteed_st)) return;

    /* Per-ELF site arrays plus one shared offset scratch for cache I/O; all
     * mapped, never on the loader stack or in BSS. */
    size_t page = (size_t)g_page_size ? (size_t)g_page_size : 4096U;
    size_t sites_bytes = (size_t)MAX_SVC_SITES * sizeof(FpSvcSite);
    size_t offs_bytes = (size_t)MAX_SVC_SITES * sizeof(uint64_t);
    size_t tables_len = ((nreqs * sites_bytes + offs_bytes) + page - 1U) &
                        ~(page - 1U);
    char *tables = (char *)fp_sc6(FP_NR_mmap, 0, (long)tables_len,
        FP_PROT_READ | FP_PROT_WRITE, FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if ((long)tables < 0) return;

    uint64_t *svc_offsets = (uint64_t *)(tables + nreqs * sites_bytes);
    size_t counts[FP_SVC_PATCH_BATCH_MAX];
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = svc_scratch_get(&prev, &owned);
    for (size_t i = 0; i < nreqs; i++) {
        FpSvcSite *sites = (FpSvcSite *)(tables + i * sites_bytes);
        counts[i] = svc_plan_elf(&reqs[i], sites, svc_offsets, ss);
    }
    svc_scratch_put(ss, prev, owned);

    /* Phase A (Emit): relays for every ELF share the same RW relay pool
     * slice [pool_start, g_relay_page_count) owned by this batch. */
    size_t pool_start = g_relay_page_count;
    for (size_t i = 0; i < nreqs; i++) {
        FpSvcSite *sites = (FpSvcSite *)(tables + i * sites_bytes);
        counts[i] = relay_emit_sites(pool_start, sites, counts[i],
                                     reqs[i].relay_hint, page);
    }

    /* Phase B (Seal): either every this-batch relay page is RX or none
     * exist; earlier batches' sealed pages are untouched. */
    if (fp_svc_seal_relays(pool_start) == 0) {
        /* Phase C (Publish): only reached with a sealed relay pool. */
        for (size_t i = 0; i < nreqs; i++) {
            FpSvcSite *sites = (FpSvcSite *)(tables + i * sites_bytes);
            publish_sites(sites, counts[i], reqs[i].phdrs,
                          reqs[i].ehdr->e_phnum, reqs[i].load_bias,
                          reqs[i].is_file_backed);
        }
    }
    fp_sc2(FP_NR_munmap, (long)tables, (long)tables_len);
}

void fp_svc_patch_elf(uintptr_t load_bias, const Elf64_Ehdr *ehdr,
                      const Elf64_Phdr *phdrs, const char *path_hint,
                      uintptr_t relay_hint) {
    FpSvcPatchReq req;
    req.load_bias = load_bias;
    req.ehdr = ehdr;
    req.phdrs = phdrs;
    req.path_hint = path_hint;
    req.relay_hint = relay_hint;
    req.is_file_backed = 0;
    fp_svc_patch_batch(&req, 1, 0);
}

