/* sock_unix -- AF_UNIX address translation, abstract-namespace aliasing, fd passing. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

static const char unix_hex[] = "0123456789abcdef";
static const char unix_b64u[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int unix_alias_dir_prefix(char *out, size_t out_sz) {
    if (!g_cfg->unix_dir[0]) return -FP_ENOENT;
    int n = fp_snprintf(out, out_sz, "%s/", g_cfg->unix_dir);
    if (n < 0 || (size_t)n >= out_sz) return -FP_ENAMETOOLONG;
    return n;
}

static uint64_t unix_parent_hash(const char *parent) {
    uint64_t h = 1469598103934665603ULL;
    for (const char *q = parent; *q; q++) {
        h ^= (unsigned char)*q;
        h *= 1099511628211ULL;
    }
    return h;
}

/* Short alias: prefix + 11 base64url chars (64-bit hash), 12 bytes vs legacy 23. */
static void unix_hash_name_pfx(uint64_t h, char pfx, char out[13]) {
    out[0] = pfx;
    for (int i = 0; i < 11; i++) {
        int shift = 64 - 6 * (i + 1);
        unsigned v = shift >= 0 ? (unsigned)((h >> shift) & 63U)
                                : (unsigned)((h << (-shift)) & 63U);
        out[1 + i] = unix_b64u[v];
    }
    out[12] = '\0';
}

static void unix_hash_name_new(uint64_t h, char out[13]) {
    unix_hash_name_pfx(h, 'u', out);
}

/* Hashed leaf for overlong basenames: "l" + 11 base64url chars. */
static void unix_leaf_name_new(uint64_t h, char out[13]) {
    unix_hash_name_pfx(h, 'l', out);
}

/* Legacy alias component kept for older processes' directories. */
static void unix_hash_name_old(uint64_t h, char out[24]) {
    fp_memcpy(out, ".fp-ux-", 7);
    for (int i = 0; i < 16; i++)
        out[7 + i] = unix_hex[(h >> (60 - 4 * i)) & 15ULL];
    out[23] = '\0';
}

/* Ensure unix_dir/u<hash> is a symlink to parent; put its path in s->scratch. */
static int unix_parent_alias(const char *parent, FpScratch *s) {
    int pn = unix_alias_dir_prefix(s->scratch, FP_PATH_MAX);
    if (pn < 0) return pn;
    if ((size_t)pn + 13 > FP_PATH_MAX) return -FP_ENAMETOOLONG;
    uint64_t h = unix_parent_hash(parent);
    char name[13];
    unix_hash_name_new(h, name);
    fp_memcpy(s->scratch + pn, name, 13);
    struct fp_stat st;
    long lr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                     (long)&st, FP_AT_SYMLINK_NOFOLLOW);
    if (lr == 0) {
        if (!FP_S_ISLNK(st.st_mode)) return -FP_EEXIST;
        long rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->scratch,
                         (long)s->scratch2, FP_PATH_MAX - 1);
        if (rl < 0) return (int)rl;
        if ((size_t)rl != fp_strlen(parent) ||
            fp_memcmp(s->scratch2, parent, (size_t)rl) != 0)
            return -FP_EEXIST;
        return 0;
    }
    if (lr != -FP_ENOENT) return (int)lr;
    long sr = fp_sc3(FP_NR_symlinkat, (long)parent, FP_AT_FDCWD, (long)s->scratch);
    if (sr == 0) return 0;
    if (sr != -FP_EEXIST) return (int)sr;
    /* Another process won the race: recheck its target. */
    lr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)s->scratch,
                (long)&st, FP_AT_SYMLINK_NOFOLLOW);
    if (lr != 0 || !FP_S_ISLNK(st.st_mode)) return -FP_EEXIST;
    long rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->scratch,
                     (long)s->scratch2, FP_PATH_MAX - 1);
    if (rl < 0) return (int)rl;
    return ((size_t)rl == fp_strlen(parent) &&
            fp_memcmp(s->scratch2, parent, (size_t)rl) == 0) ? 0 : -FP_EEXIST;
}

/* Sidecar symlink in unix_dir mapping a hashed leaf back to its host path:
 * <unix_dir>/s<phash12><leaf12> -> absolute host path. Its length matches
 * aliasdir/<leaf> so it fits sun_path whenever the bind alias does. */
static int unix_sidecar_path(const char *alias_dir, const char *leaf,
                             char *out, size_t out_sz) {
    size_t alen = fp_strlen(alias_dir);
    if (alen < 12 || alias_dir[alen - 12] != 'u') return -FP_EINVAL;
    int pn = unix_alias_dir_prefix(out, out_sz);
    if (pn < 0) return pn;
    size_t total = (size_t)pn + 25;
    if (total >= sizeof(((struct fp_sockaddr_un *)0)->sun_path) ||
        total >= out_sz)
        return -FP_ENAMETOOLONG;
    out[pn] = 's';
    fp_memcpy(out + pn + 1, alias_dir + alen - 12, 12);
    fp_memcpy(out + pn + 13, leaf, 12);
    out[total] = '\0';
    return (int)total;
}

/* Map a bound alias path back to the long host path; returns 0 on success. */
static int unix_alias_to_host(const char *path, FpScratch *s) {
    int pn = unix_alias_dir_prefix(s->scratch, FP_PATH_MAX);
    if (pn < 0) return -1;
    if (fp_strncmp(path, s->scratch, (size_t)pn) != 0) return -1;
    const char *q = path + pn;
    const char *slash = q;
    while (*slash && *slash != '/') slash++;
    if (*slash != '/') return -1;
    size_t nlen = (size_t)(slash - q);
    int legacy = 0;
    if (nlen == 12 && q[0] == 'u') legacy = 0;
    else if (nlen == 23 && fp_memcmp(q, ".fp-ux-", 7) == 0) legacy = 1;
    else return -1;
    size_t alen = (size_t)(slash - path);
    if (alen >= FP_PATH_MAX) return -1;
    fp_memcpy(s->scratch, path, alen);
    s->scratch[alen] = '\0';
    long rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->scratch,
                     (long)s->host2, FP_PATH_MAX - 1);
    if (rl <= 0) return -1;
    s->host2[rl] = '\0';
    /* Alias symlink must match the hash in its name; else fail closed rather
     * than redirect bind/connect. */
    if (s->host2[0] != '/') return -1;
    uint64_t want = unix_parent_hash(s->host2);
    char expect[24];
    if (legacy) {
        unix_hash_name_old(want, expect);
        if (fp_memcmp(q, expect, 23) != 0) return -1;
    } else {
        unix_hash_name_new(want, expect);
        if (fp_memcmp(q, expect, 12) != 0) return -1;
    }
    /* Hashed leaf: aliasdir/<l<hash>> detranslates through the private sidecar. */
    if (slash[1] == 'l' && fp_strlen(slash + 1) == 12) {
        char leaf[13];
        fp_memcpy(leaf, slash + 1, 13);
        int sn = unix_sidecar_path(s->scratch, leaf, s->xguest1, FP_PATH_MAX);
        if (sn > 0) {
            long tl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                             (long)s->xguest1, (long)s->xhost1, FP_PATH_MAX - 1);
            if (tl > 0) {
                s->xhost1[tl] = '\0';
                const char *tsl = fp_strrchr(s->xhost1, '/');
                size_t plen = tsl ? (tsl == s->xhost1 ? 1U : (size_t)(tsl - s->xhost1)) : 0;
                if (tsl && tsl[1] && fp_strcmp(tsl + 1, ".") != 0 &&
                    fp_strcmp(tsl + 1, "..") != 0 && plen == (size_t)rl &&
                    fp_memcmp(s->host2, s->xhost1, (size_t)rl) == 0) {
                    char want[13];
                    unix_leaf_name_new(unix_parent_hash(tsl + 1), want);
                    if (fp_memcmp(want, leaf, 12) == 0) {
                        fp_memcpy(s->host2, s->xhost1, (size_t)tl + 1);
                        return 0;
                    }
                }
            }
        }
    }
    size_t blen = (size_t)rl;
    size_t rest = fp_strlen(slash);
    if (blen + rest >= FP_PATH_MAX) return -1;
    if (blen == 1 && s->host2[0] == '/' && slash[1]) {
        fp_memcpy(s->host2, slash, rest + 1);
    } else {
        fp_memcpy(s->host2 + blen, slash, rest + 1);
    }
    return 0;
}

static int prepare_unix_sock_addr(const struct fp_sockaddr_un *addr, long path_len,
                                  struct fp_sockaddr_un *kaddr, uint32_t *klen_out,
                                  int *pin_fd_out, FpScratch *s, int is_bind,
                                  int *hashed_out) {
    *pin_fd_out = -1;
    if (hashed_out) *hashed_out = 0;
    /* Local copy: fp_translate_path() may use s->scratch for cwd lookup. */
    char sun_copy[sizeof(addr->sun_path)];
    size_t maxp = (size_t)path_len;
    fp_memcpy(sun_copy, addr->sun_path, maxp);
    sun_copy[maxp] = '\0';

    int rc;
    if (is_bind) {
        /* bind creates the node: no follow final symlink, honour ro binds, overlay
         * parents in upper; existing lower surfaces as EEXIST -> EADDRINUSE. */
        int ov_saved = fp_overlay_mode();
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(FP_OV_MODE_CREATE_DST);
        rc = fp_translate_path(FP_AT_FDCWD, sun_copy, 0, s->host1, s->guest1, NULL, s);
        if (g_cfg->overlay_lower[0]) fp_overlay_set_write(ov_saved);
        if (rc == -FP_EEXIST) return -FP_EADDRINUSE;
        if (rc == 0) {
            long ro = ro_deny(s->guest1);
            if (ro) return (int)ro;
        }
    } else {
        rc = fp_translate_path(FP_AT_FDCWD, sun_copy, 1, s->host1, s->guest1, NULL, s);
    }
    if (rc < 0) return rc;

    fp_memset(kaddr, 0, sizeof(*kaddr));
    kaddr->sun_family = FP_AF_UNIX;
    size_t hlen = fp_strlen(s->host1);
    if (fp_sockaddr_host_path_fits(hlen)) {
        fp_memcpy(kaddr->sun_path, s->host1, hlen + 1);
    } else {
        const char *sl = fp_strrchr(s->host1, '/');
        if (!sl || !sl[1]) return -FP_ENAMETOOLONG;
        size_t plen = (size_t)(sl - s->host1);
        fp_memcpy(s->host2, s->host1, plen ? plen : 1);
        s->host2[plen ? plen : 1] = '\0';
        /* Prefer a persistent symlink alias so the bound name resolves in
         * another process; O_PATH pin only when it cannot fit in sun_path. */
        int ar = unix_parent_alias(s->host2, s);
        if (ar == 0) {
            int n = fp_snprintf(kaddr->sun_path, sizeof(kaddr->sun_path),
                                "%s/%s", s->scratch, sl + 1);
            if (n > 0 && (size_t)n < sizeof(kaddr->sun_path)) {
                *klen_out = (uint32_t)(2 + (size_t)n + 1);
                return 0;
            }
            /* Basename itself overflows the alias path: bind through a hashed
             * short leaf and keep a private sidecar symlink for connect/readback. */
            char leaf[13];
            unix_leaf_name_new(unix_parent_hash(sl + 1), leaf);
            int hn = fp_snprintf(kaddr->sun_path, sizeof(kaddr->sun_path),
                                 "%s/%s", s->scratch, leaf);
            if (hn > 0 && (size_t)hn < sizeof(kaddr->sun_path)) {
                int sn = unix_sidecar_path(s->scratch, leaf, s->scratch2,
                                           FP_PATH_MAX);
                if (sn > 0) {
                    if (is_bind) {
                        struct fp_stat pst;
                        long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD,
                                         (long)s->host1, (long)&pst,
                                         FP_AT_SYMLINK_NOFOLLOW);
                        if (sr == 0) return -FP_EADDRINUSE;
                        /* EACCES (no-x parent) must reach handle_unix_sock_addr
                         * so the dac widen retry can bind and finalize. */
                        if (sr != -FP_ENOENT && sr != -FP_EACCES)
                            return (int)sr;
                        if (hashed_out) *hashed_out = 1;
                        *klen_out = (uint32_t)(2 + (size_t)hn + 1);
                        return 0;
                    }
                    /* Only trust the sidecar when it resolves to this exact
                     * host path; otherwise fall through to the O_PATH pin. */
                    long tl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD,
                                     (long)s->scratch2, (long)s->xhost1,
                                     FP_PATH_MAX - 1);
                    size_t hl = fp_strlen(s->host1);
                    if (tl == (long)hl &&
                        fp_memcmp(s->xhost1, s->host1, hl) == 0) {
                        int cn = fp_snprintf(kaddr->sun_path,
                                             sizeof(kaddr->sun_path), "%s",
                                             s->scratch2);
                        if (cn > 0 && (size_t)cn < sizeof(kaddr->sun_path)) {
                            *klen_out = (uint32_t)(2 + (size_t)cn + 1);
                            return 0;
                        }
                    }
                }
            }
        }
        int pfd = (int)fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)s->host2,
                              FP_O_PATH | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
        if (pfd < 0) return ar < 0 ? ar : pfd;
        int n = fp_snprintf(kaddr->sun_path, sizeof(kaddr->sun_path),
                            "/proc/self/fd/%d/%s", pfd, sl + 1);
        if (n < 0 || (size_t)n >= sizeof(kaddr->sun_path)) {
            fp_sc1(FP_NR_close, pfd);
            return -FP_ENAMETOOLONG;
        }
        *pin_fd_out = pfd;
    }
    *klen_out = (uint32_t)(2 + fp_strlen(kaddr->sun_path) + 1);
    return 0;
}

/* Abstract AF_UNIX names have no filesystem node. In isolation mode host name
 * is NUL + ".fp-abs-" + 8-hex-config-hash + ":" + guest-name (same-rootfs
 * rendezvous, views separate); guest spelling restored on readback. */
#define FP_ABS_PREFIX_LEN 17U
#define FP_ABS_MAX_NAME   (sizeof(((struct fp_sockaddr_un *)0)->sun_path) - 1U - FP_ABS_PREFIX_LEN)

static void abstract_prefix(char out[FP_ABS_PREFIX_LEN + 1]) {
    uint64_t h = 1469598103934665603ULL;
    const char *r = g_cfg->rootfs;
    for (size_t i = 0; r[i]; i++) {
        h ^= (unsigned char)r[i];
        h *= 1099511628211ULL;
    }
    h ^= 0xff;
    h *= 1099511628211ULL;
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        const char *parts[3] = { b->guest, b->host, b->ro ? "1" : "0" };
        for (int k = 0; k < 3; k++) {
            for (size_t j = 0; parts[k][j]; j++) {
                h ^= (unsigned char)parts[k][j];
                h *= 1099511628211ULL;
            }
            h ^= 0x1f;
            h *= 1099511628211ULL;
        }
    }
    static const char hex[] = "0123456789abcdef";
    fp_memcpy(out, ".fp-abs-", 8);
    for (int i = 0; i < 8; i++)
        out[8 + i] = hex[(h >> (uint32_t)(28 - 4 * i)) & 0xfU];
    out[16] = ':';
    out[17] = '\0';
}

/* 1 when addr is abstract; *name_len gets bytes after the leading NUL. */
static int guest_abstract_name(const struct fp_sockaddr_un *addr, long addrlen,
                               size_t *name_len) {
    if (!addr || addrlen <= 3 || addr->sun_family != FP_AF_UNIX ||
        addr->sun_path[0] != '\0')
        return 0;
    size_t n = (size_t)addrlen - 3;
    /* At most FP_ABS_MAX_NAME bytes (tag prefix must fit sun_path). */
    if (n > FP_ABS_MAX_NAME) n = FP_ABS_MAX_NAME;
    *name_len = n;
    return 1;
}

static long prepare_abstract_addr(const struct fp_sockaddr_un *addr, long addrlen,
                                  struct fp_sockaddr_un *kaddr, uint32_t *klen) {
    size_t n = 0;
    if (!g_cfg->isolate_abstract ||
        !guest_abstract_name(addr, addrlen, &n))
        return 0; /* not isolated abstract: pass through or handled as path */
    if ((size_t)addrlen - 3 > FP_ABS_MAX_NAME) return -FP_ENAMETOOLONG;
    char pref[FP_ABS_PREFIX_LEN + 1];
    abstract_prefix(pref);
    fp_memset(kaddr, 0, sizeof(*kaddr));
    kaddr->sun_family = FP_AF_UNIX;
    kaddr->sun_path[0] = '\0';
    fp_memcpy(kaddr->sun_path + 1, pref, FP_ABS_PREFIX_LEN);
    fp_memcpy(kaddr->sun_path + 1 + FP_ABS_PREFIX_LEN, addr->sun_path + 1, n);
    *klen = (uint32_t)(2 + 1 + FP_ABS_PREFIX_LEN + n);
    return 1;
}

static uint32_t g_abs_autobind_seq;

/* Linux autobinds unbound AF_UNIX dgram sockets to an untagged host abstract
 * name; in isolate mode bind tagged "auto-<pid>-<seq>" first. */
long abstract_autobind(long sockfd) {
    if (!g_cfg->isolate_abstract) return 0;
    struct fp_sockaddr_storage sa;
    uint32_t sl = (uint32_t)sizeof(sa);
    fp_memset(&sa, 0, sizeof(sa));
    long gr = fp_sc3(FP_NR_getsockname, sockfd, (long)&sa, (long)&sl);
    if (gr < 0) return gr;
    if (sl < 2 || sa.ss_family != FP_AF_UNIX) return 0;
    if (sl > 2) return 0; /* already bound (pathname or abstract) */
    char pref[FP_ABS_PREFIX_LEN + 1];
    abstract_prefix(pref);
    long pid = fp_sc1(FP_NR_getpid, 0);
    if (pid <= 0) pid = 1;
    for (int attempt = 0; attempt < 8; attempt++) {
        uint32_t seq = __atomic_fetch_add(&g_abs_autobind_seq, 1U, __ATOMIC_RELAXED);
        char gname[48];
        int n = fp_snprintf(gname, sizeof(gname), "auto-%ld-%u", pid, (unsigned)seq);
        if (n <= 0 || (size_t)n > FP_ABS_MAX_NAME) return -FP_ENAMETOOLONG;
        struct fp_sockaddr_un k;
        fp_memset(&k, 0, sizeof(k));
        k.sun_family = FP_AF_UNIX;
        k.sun_path[0] = '\0';
        fp_memcpy(k.sun_path + 1, pref, FP_ABS_PREFIX_LEN);
        fp_memcpy(k.sun_path + 1 + FP_ABS_PREFIX_LEN, gname, (size_t)n);
        uint32_t klen = (uint32_t)(2 + 1 + FP_ABS_PREFIX_LEN + (size_t)n);
        long br = fp_sc3(FP_NR_bind, sockfd, (long)&k, (long)klen);
        if (br == 0) return 0;
        if (br != -98 /* EADDRINUSE */) return br;
    }
    return -98;
}

/* Explicit family-only bind asks for autobind; do the same isolated so no raw
 * host abstract name appears. Repeated binds stay accepted while keeping tag. */
static long explicit_abstract_bind(long sockfd) {
    struct fp_sockaddr_storage sa;
    uint32_t sl = (uint32_t)sizeof(sa);
    fp_memset(&sa, 0, sizeof(sa));
    long gr = fp_sc3(FP_NR_getsockname, sockfd, (long)&sa, (long)&sl);
    if (gr < 0) return gr;
    if (sl >= 2 && sa.ss_family != FP_AF_UNIX) return -FP_EINVAL;
    if (sl > 2) return 0;
    return abstract_autobind(sockfd);
}

static long prepare_unix_addr_common(const struct fp_sockaddr_un *addr, long addrlen,
                                     struct fp_sockaddr_un *kaddr, uint32_t *klen_out,
                                     int *pin_fd_out, FpScratch *s, int is_bind,
                                     int *hashed_out) {
    if (hashed_out) *hashed_out = 0;
    *pin_fd_out = -1;
    if (!addr || addrlen <= 2) return 0;
    if (addr->sun_family == FP_AF_UNIX && addr->sun_path[0] == '\0') {
        return prepare_abstract_addr(addr, addrlen, kaddr, klen_out);
    }
    long path_len = fp_sockaddr_guest_name_len(addr, addrlen);
    if (path_len < 0) return 0;
    int rc = prepare_unix_sock_addr(addr, path_len, kaddr, klen_out, pin_fd_out, s,
                                    is_bind, hashed_out);
    return rc < 0 ? rc : 1;
}

/* Translate guest AF_UNIX address we own: 1 = kaddr, 0 = pass through, <0 = fail closed. */
long prepare_unix_sock_addr_any(const struct fp_sockaddr_un *addr, long addrlen,
                                       struct fp_sockaddr_un *kaddr, uint32_t *klen_out,
                                       int *pin_fd_out, FpScratch *s, int is_bind) {
    return prepare_unix_addr_common(addr, addrlen, kaddr, klen_out, pin_fd_out, s,
                                    is_bind, NULL);
}

static int unix_rename_noreplace(const char *oldp, const char *newp) {
    long r = fp_sc5(FP_NR_renameat2, FP_AT_FDCWD, (long)oldp,
                    FP_AT_FDCWD, (long)newp, 1 /* RENAME_NOREPLACE */);
    if (r == -FP_ENOSYS || r == -FP_EINVAL || r == -FP_EOPNOTSUPP) {
        /* 4.4 fallback: verify destination absent, then plain renameat. */
        struct fp_stat st;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)newp,
                   (long)&st, FP_AT_SYMLINK_NOFOLLOW) == 0)
            return -FP_EEXIST;
        r = fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)oldp,
                   FP_AT_FDCWD, (long)newp);
    }
    return (int)r;
}

/* After a hashed-leaf bind succeeds, move the socket node from aliasdir/<leaf>
 * to the real host path and publish its private sidecar symlink. */
static int unix_hash_bind_finalize(FpScratch *s) {
    const char *base = fp_strrchr(s->host1, '/');
    if (!base || !base[1]) return -FP_ENAMETOOLONG;
    size_t plen = (size_t)(base - s->host1);
    fp_memcpy(s->host2, s->host1, plen ? plen : 1);
    s->host2[plen ? plen : 1] = '\0';
    char leaf[13], phash[13];
    unix_leaf_name_new(unix_parent_hash(base + 1), leaf);
    unix_hash_name_new(unix_parent_hash(s->host2), phash);
    int pn = unix_alias_dir_prefix(s->scratch, FP_PATH_MAX);
    if (pn < 0) return pn;
    if ((size_t)pn + 13 > FP_PATH_MAX) return -FP_ENAMETOOLONG;
    fp_memcpy(s->scratch + pn, phash, 13);
    int tn = fp_snprintf(s->scratch2, FP_PATH_MAX, "%s/%s", s->scratch, leaf);
    if (tn < 0 || tn >= FP_PATH_MAX) return -FP_ENAMETOOLONG;
    int sn = unix_sidecar_path(s->scratch, leaf, s->xhost1, FP_PATH_MAX);
    if (sn < 0) {
        (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch2, 0);
        return sn;
    }
    int created = 0;
    long rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->xhost1,
                     (long)s->xguest1, FP_PATH_MAX - 1);
    if (rl > 0) {
        if ((size_t)rl != fp_strlen(s->host1) ||
            fp_memcmp(s->xguest1, s->host1, (size_t)rl) != 0) {
            (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch2, 0);
            return -FP_EEXIST;
        }
    } else if (rl == -FP_ENOENT) {
        long slr = fp_sc3(FP_NR_symlinkat, (long)s->host1, FP_AT_FDCWD,
                          (long)s->xhost1);
        if (slr == 0) {
            created = 1;
        } else if (slr == -FP_EEXIST) {
            rl = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)s->xhost1,
                        (long)s->xguest1, FP_PATH_MAX - 1);
            if (rl <= 0 || (size_t)rl != fp_strlen(s->host1) ||
                fp_memcmp(s->xguest1, s->host1, (size_t)rl) != 0) {
                (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch2, 0);
                return -FP_EEXIST;
            }
        } else {
            (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch2, 0);
            return (int)slr;
        }
    } else {
        (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch2, 0);
        return (int)rl;
    }
    int rr = unix_rename_noreplace(s->scratch2, s->host1);
    if (rr < 0) {
        if (created)
            (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->xhost1, 0);
        (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)s->scratch2, 0);
        return rr == -FP_EEXIST ? -FP_EADDRINUSE : rr;
    }
    return 0;
}

/* Copy guest sockaddr local before reading; validates pointer even when
 * addrlen exceeds sizeof(*kua) so bad pointer answers -EFAULT. */
int sock_addr_localize(const struct fp_sockaddr_un *addr, long addrlen,
                       struct fp_sockaddr_un *kua) {
    if (!addr || addrlen <= 0) return 0;
    fp_memset(kua, 0, sizeof(*kua));
    size_t cpy = addrlen < (long)sizeof(*kua) ? (size_t)addrlen : sizeof(*kua);
    return copy_from_guest(kua, addr, cpy) < 0 ? -FP_EFAULT : 0;
}

long handle_unix_sock_addr(long nr, long sockfd, const struct fp_sockaddr_un *addr,
                                  long addrlen, FpScratch *s) {
    const struct fp_sockaddr_un *orig = addr;
    struct fp_sockaddr_un kua;
    int have_local = 0;
    if (addr && addrlen > 0) {
        int cr = sock_addr_localize(addr, addrlen, &kua);
        if (cr < 0) return cr;
        addr = &kua;
        have_local = 1;
    }
    if (nr == FP_NR_bind && g_cfg->isolate_abstract && addr && addrlen == 2 &&
        addr->sun_family == FP_AF_UNIX)
        return explicit_abstract_bind(sockfd);
    struct fp_sockaddr_un kaddr;
    uint32_t klen = 0;
    int pin_fd = -1;
    int hashed = 0;
    long tr = prepare_unix_addr_common(addr, addrlen, &kaddr, &klen, &pin_fd, s,
                                       nr == FP_NR_bind, &hashed);
    if (tr < 0) return tr;
    if (tr == 0) {
        long r0 = fp_sc3(nr, sockfd,
                         (have_local && addrlen <= (long)sizeof(kua))
                             ? (long)&kua : (long)orig,
                         addrlen);
        if (r0 == 0 && nr == FP_NR_bind) fp_dircache_invalidate();
        return r0;
    }
    if (nr == FP_NR_connect) {
        long ab = abstract_autobind(sockfd);
        if (ab < 0) {
            if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
            return ab;
        }
    }
    long r = fp_sc3(nr, sockfd, (long)&kaddr, (long)klen);
    int finalized = 0;
    if (r == -FP_EACCES && nr == FP_NR_bind &&
        dac_override_eligible(s->host1, s->guest1)) {
        /* Retry bind even when widening was a no-op (peer may hold bits). */
        uint32_t orig = 0;
        uint64_t dev = 0, ino = 0;
        int w = dac_parent_widen(s->host1, s->scratch, FP_PATH_MAX, &orig,
                                 &dev, &ino);
        r = fp_sc3(nr, sockfd, (long)&kaddr, (long)klen);
        if (r == 0 && nr == FP_NR_bind && hashed) {
            /* rename/symlink also need the widened parent; save its path. */
            fp_strcpy(s->guest2, s->scratch);
            r = unix_hash_bind_finalize(s);
            fp_strcpy(s->scratch, s->guest2);
            finalized = 1;
        }
        dac_parent_restore_w(s->scratch, orig, w, dev, ino);
    }
    if (r == 0 && nr == FP_NR_bind && hashed && !finalized)
        r = unix_hash_bind_finalize(s);
    if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
    if (r == 0 && nr == FP_NR_bind) {
        if (g_cfg->overlay_lower[0])
            (void)fp_overlay_clear_whiteout(s->guest1);
        fp_dircache_invalidate();
    }
    return r;
}

/* Rewrite kernel non-abstract AF_UNIX address into guest space. */
static void unix_sock_addr_to_guest(struct fp_sockaddr_un *kaddr, uint32_t *klen, FpScratch *s) {
    /* Strip our abstract-name tag so the guest gets back the name it bound. */
    if (g_cfg->isolate_abstract && *klen > 2 && kaddr->sun_family == FP_AF_UNIX &&
        kaddr->sun_path[0] == '\0' && *klen > 2 + 1 + FP_ABS_PREFIX_LEN) {
        char pref[FP_ABS_PREFIX_LEN + 1];
        abstract_prefix(pref);
        if (fp_memcmp(kaddr->sun_path + 1, pref, FP_ABS_PREFIX_LEN) == 0) {
            size_t n = (size_t)(*klen - 2) - 1U - FP_ABS_PREFIX_LEN;
            if (n > sizeof(kaddr->sun_path) - 1U) n = sizeof(kaddr->sun_path) - 1U;
            for (size_t i = 0; i < n; i++)
                kaddr->sun_path[1 + i] =
                    kaddr->sun_path[1 + FP_ABS_PREFIX_LEN + i];
            if (n < sizeof(kaddr->sun_path)) kaddr->sun_path[1 + n] = '\0';
            *klen = (uint32_t)(2 + 1 + n);
            return;
        }
    }
    long sl = fp_sockaddr_host_name_len(kaddr, *klen);
    if (sl < 0) return;
    size_t slen = (size_t)sl;
    fp_memcpy(s->host1, kaddr->sun_path, slen);
    s->host1[slen] = '\0';
    if (unix_alias_to_host(s->host1, s) == 0)
        fp_strcpy(s->host1, s->host2);
    if (fp_detranslate_path(s->host1, s->guest1) == 0) {
        size_t glen = fp_strlen(s->guest1);
        if (fp_sockaddr_guest_path_fits(glen)) {
            fp_memcpy(kaddr->sun_path, s->guest1, glen + 1);
            *klen = (uint32_t)(2 + glen + 1);
        }
    }
}

/* Detranslate kernel address (if AF_UNIX) and copy up to guest capacity. */
static long copy_out_sock_addr(void *uaddr, uint32_t orig_len, uint32_t *uaddrlen_out,
                               struct fp_sockaddr_storage *kaddr, uint32_t klen, FpScratch *s) {
    if (klen >= 2 && kaddr->ss_family == FP_AF_UNIX)
        unix_sock_addr_to_guest((struct fp_sockaddr_un *)kaddr, &klen, s);
    uint32_t cpy = fp_sockaddr_copy_len(klen, orig_len);
    if (cpy && copy_to_guest(uaddr, kaddr, cpy) < 0) return -FP_EFAULT;
    if (copy_to_guest(uaddrlen_out, &klen, sizeof(klen)) < 0) return -FP_EFAULT;
    return 0;
}

long handle_get_sock_name(long nr, long sockfd, struct fp_sockaddr_un *addr,
                                 uint32_t *addrlen, FpScratch *s) {
    if (!addr || !addrlen) return -FP_EFAULT;
    uint32_t orig_len = 0;
    if (copy_from_guest(&orig_len, addrlen, sizeof(orig_len)) < 0)
        return -FP_EFAULT;
    /* Negative length is EINVAL before any copy. */
    if ((int32_t)orig_len < 0) return -FP_EINVAL;
    struct fp_sockaddr_storage kaddr;
    kaddr.ss_family = 0;
    uint32_t klen = sizeof(kaddr);
    long r = fp_sc3(nr, sockfd, (long)&kaddr, (long)&klen);
    if (r < 0) return r;
    return copy_out_sock_addr(addr, orig_len, addrlen, &kaddr, klen, s);
}

long handle_accept(long nr, long sockfd, long uaddr, long uaddrlen, long flags, FpScratch *s) {
    struct fp_sockaddr_storage kaddr;
    kaddr.ss_family = 0;
    uint32_t klen = sizeof(kaddr);
    uint32_t orig_len = 0;
    long r;
    if (uaddr && !uaddrlen) return -FP_EFAULT;
    /* Validate before syscall: bad pointer leaves pending connection queued. */
    if (uaddr && copy_from_guest(&orig_len, (void *)uaddrlen,
                                 sizeof(orig_len)) < 0)
        return -FP_EFAULT;
    if (uaddr && (int32_t)orig_len < 0) return -FP_EINVAL;
    if (!uaddr)
        r = (nr == FP_NR_accept4) ? fp_sc4(nr, sockfd, 0, 0, flags)
                                  : fp_sc3(nr, sockfd, 0, 0);
    else if (nr == FP_NR_accept4)
        r = fp_sc4(nr, sockfd, (long)&kaddr, (long)&klen, flags);
    else
        r = fp_sc3(nr, sockfd, (long)&kaddr, (long)&klen);
    if (r < 0) return r;
    guest_fd_forget((int)r);
    if (uaddr && copy_out_sock_addr((void *)uaddr, orig_len, (uint32_t *)uaddrlen,
                                    &kaddr, klen, s) < 0) {
        fp_sc1(FP_NR_close, r);
        return -FP_EFAULT;
    }
    return r;
}

/* Detranslate the host AF_UNIX source sockaddr before the guest sees it. */
long handle_recvfrom(long sockfd, long buf, long len, long flags, long uaddr,
                            long uaddrlen, FpScratch *s) {
    if (!uaddr)
        return fp_sc6(FP_NR_recvfrom, sockfd, buf, len, flags, 0, 0);
    if (!uaddrlen) return -FP_EFAULT;
    /* Validate length BEFORE consuming the datagram so failure leaves it queued. */
    uint32_t orig_len = 0;
    if (copy_from_guest(&orig_len, (void *)uaddrlen, sizeof(orig_len)) < 0)
        return -FP_EFAULT;
    if ((int32_t)orig_len < 0) return -FP_EINVAL;
    struct fp_sockaddr_storage kaddr;
    kaddr.ss_family = 0;
    uint32_t klen = sizeof(kaddr);
    long r = fp_sc6(FP_NR_recvfrom, sockfd, buf, len, flags, (long)&kaddr, (long)&klen);
    if (r >= 0) {
        if (copy_out_sock_addr((void *)uaddr, orig_len, (uint32_t *)uaddrlen,
                               &kaddr, klen, s) < 0)
            return -FP_EFAULT;
    }
    return r;
}


/* SCM_RIGHTS fds inherit no guest identity; clear stale pins on reuse. */
void sock_rights_forget(const struct fp_msghdr *msg, FpScratch *s) {
    if (!msg->msg_control || msg->msg_controllen == 0) return;
    size_t off = 0;
    while (off + sizeof(struct fp_cmsghdr) <= msg->msg_controllen) {
        /* msg is local copy; msg_control is guest memory, read in chunks. */
        struct fp_cmsghdr hdr;
        if (copy_from_guest(&hdr, (const char *)msg->msg_control + off,
                            sizeof(hdr)) < 0)
            return;
        if (hdr.cmsg_len < sizeof(struct fp_cmsghdr)) break;
        if (hdr.cmsg_len > msg->msg_controllen - off) break;
        if (hdr.cmsg_level == FP_SOL_SOCKET && hdr.cmsg_type == FP_SCM_RIGHTS) {
            size_t n = (hdr.cmsg_len - sizeof(struct fp_cmsghdr)) / sizeof(int);
            const char *fbase = (const char *)msg->msg_control + off +
                                sizeof(struct fp_cmsghdr);
            for (size_t i = 0; i < n;) {
                int fds[16];
                size_t chunk = n - i < 16 ? n - i : 16;
                if (copy_from_guest(fds, fbase + i * sizeof(int),
                                    chunk * sizeof(int)) < 0)
                    return;
                for (size_t j = 0; j < chunk; j++) {
                    guest_fd_forget(fds[j]);
                    /* Received fd still names same inode; pin identity if under a ro bind. */
                    if (fds[j] >= 0 && fd_guest_ro(fds[j], s))
                        ro_ino_add(fds[j]);
                }
                i += chunk;
            }
        }
        off += (hdr.cmsg_len + 7UL) & ~7UL;
    }
}

/* Hide internal .fp.l2s.* backing files from listings when -L is active. */
long sock_sendmsg_one(long fd, long umsg_ptr, long flags, FpScratch *s,
                      int umsg_local) {
    /* umsg is guest memory except sendmmsg's local struct; never call copy_from_guest on local. */
    struct fp_msghdr lumsg;
    if (!umsg_ptr)
        return fp_sc3(FP_NR_sendmsg, fd, umsg_ptr, flags);
    if (umsg_local)
        lumsg = *(const struct fp_msghdr *)umsg_ptr;
    else if (copy_from_guest(&lumsg, (const void *)umsg_ptr,
                             sizeof(lumsg)) < 0)
        return -FP_EFAULT;
    const struct fp_msghdr *umsg = &lumsg;
    if (lumsg.msg_name) {
        struct fp_sockaddr_un kua;
        fp_memset(&kua, 0, sizeof(kua));
        size_t cpy = lumsg.msg_namelen < (uint32_t)sizeof(kua)
                     ? (size_t)lumsg.msg_namelen : sizeof(kua);
        if (cpy && copy_from_guest(&kua, lumsg.msg_name, cpy) < 0)
            return -FP_EFAULT;
        struct fp_sockaddr_un kaddr;
        uint32_t klen = 0;
        int pin_fd = -1;
        long tr = prepare_unix_sock_addr_any(&kua, (long)lumsg.msg_namelen,
                                             &kaddr, &klen, &pin_fd, s, 0);
        if (tr < 0) return tr;
        if (tr > 0) {
            struct fp_msghdr kmsg = *umsg;
            kmsg.msg_name = &kaddr;
            kmsg.msg_namelen = klen;
            long ab = abstract_autobind(fd);
            if (ab < 0) {
                if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
                return ab;
            }
            long r = fp_sc3(FP_NR_sendmsg, fd, (long)&kmsg, flags);
            if (pin_fd >= 0) fp_sc1(FP_NR_close, pin_fd);
            return r;
        }
    }
    return fp_sc3(FP_NR_sendmsg, fd, umsg_ptr, flags);
}

long sock_recvmsg_one(long fd, long umsg_ptr, long flags, FpScratch *s,
                             int umsg_local) {
    struct fp_msghdr *orig_umsg = (struct fp_msghdr *)umsg_ptr;
    if (!orig_umsg)
        return fp_sc3(FP_NR_recvmsg, fd, umsg_ptr, flags);
    /* Work on local copy; recvmmsg's umsg_local is already local. */
    struct fp_msghdr lumsg;
    if (umsg_local)
        lumsg = *orig_umsg;
    else if (copy_from_guest(&lumsg, orig_umsg, sizeof(lumsg)) < 0)
        return -FP_EFAULT;
    struct fp_msghdr *umsg = &lumsg;
    uint32_t orig_ncap = umsg->msg_name ? umsg->msg_namelen : 0;
    int local_name = (umsg->msg_name != NULL && orig_ncap > 0);
    struct fp_msghdr kmsg = lumsg;
    struct fp_sockaddr_storage kaddr;
    if (local_name) {
        fp_memset(&kaddr, 0, sizeof(kaddr));
        kmsg.msg_name = &kaddr;
        kmsg.msg_namelen = (uint32_t)sizeof(kaddr);
    }
    long r = fp_sc3(FP_NR_recvmsg, fd, local_name ? (long)&kmsg : umsg_ptr, flags);
    if (r >= 0) {
        if (local_name) {
            struct fp_msghdr cm = lumsg;
            cm.msg_controllen = kmsg.msg_controllen;
            sock_rights_forget(&cm, s);
            uint32_t new_namelen = kmsg.msg_namelen;
            if (kmsg.msg_namelen > 0) {
                if (kaddr.ss_family == FP_AF_UNIX) {
                    unix_sock_addr_to_guest((struct fp_sockaddr_un *)&kaddr,
                                            &new_namelen, s);
                    uint32_t cpy = fp_sockaddr_copy_len(new_namelen, orig_ncap);
                    if (cpy > 0) {
                        long cw = copy_to_guest(umsg->msg_name, &kaddr, cpy);
                        if (cw < 0) return cw;
                    }
                } else {
                    uint32_t cpy = kmsg.msg_namelen < orig_ncap
                                       ? kmsg.msg_namelen : orig_ncap;
                    if (cpy > 0) {
                        long cw = copy_to_guest(umsg->msg_name, &kaddr, cpy);
                        if (cw < 0) return cw;
                    }
                }
            }
            if (umsg_local) {
                /* umsg is local (recvmmsg): write fields directly. */
                orig_umsg->msg_namelen = new_namelen;
                orig_umsg->msg_controllen = kmsg.msg_controllen;
                orig_umsg->msg_flags = kmsg.msg_flags;
            } else if (copy_to_guest(&orig_umsg->msg_namelen, &new_namelen,
                              sizeof(new_namelen)) < 0 ||
                copy_to_guest(&orig_umsg->msg_controllen, &kmsg.msg_controllen,
                              sizeof(kmsg.msg_controllen)) < 0 ||
                copy_to_guest(&orig_umsg->msg_flags, &kmsg.msg_flags,
                              sizeof(kmsg.msg_flags)) < 0)
                return -FP_EFAULT;
        } else {
            /* Refresh local controllen/flags before scanning SCM_RIGHTS. */
            if (umsg_local)
                lumsg = *orig_umsg;
            else if (copy_from_guest(&lumsg, orig_umsg, sizeof(lumsg)) < 0)
                return -FP_EFAULT;
            sock_rights_forget(&lumsg, s);
        }
    }
    return r;
}
