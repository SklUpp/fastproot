/* Userspace lazy overlay support for --overlay=DIR. */
#include "fp_runtime.h"
#include "fp_sys.h"

/* Lazy --overlay: the upper tree starts empty.  Reads fall back to the lower
 * rootfs; the first write (or open, so fd-based metadata syscalls are safe)
 * copies the object into the upper tree.  Deletions create whiteout markers
 * under upper/.fp-wh so the lower entry stays hidden. */
static int g_overlay_write_mode;
void fp_overlay_set_write(int on) { g_overlay_write_mode = on; }

static size_t ov_join(char *out, size_t cap, const char *a, const char *b) {
    size_t al = fp_strlen(a), bl = fp_strlen(b);
    if (al + bl + 1 > cap) return 0;
    fp_memcpy(out, a, al);
    fp_memcpy(out + al, b, bl + 1);
    return al + bl;
}

static int ov_stat(const char *p, struct fp_stat *st, int follow) {
    return fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)p, (long)st,
                  follow ? 0 : FP_AT_SYMLINK_NOFOLLOW) == 0;
}

static int ov_whiteout_path(const char *guest, char *out, size_t cap) {
    size_t ul = fp_strlen(g_cfg->rootfs);
    if (ul + 8 + fp_strlen(guest) + 1 > cap) return 0;
    fp_memcpy(out, g_cfg->rootfs, ul);
    fp_memcpy(out + ul, "/.fp-wh", 7);
    fp_strcpy(out + ul + 7, guest);
    return 1;
}

static int ov_is_whiteout(const char *guest) {
    char p[FP_PATH_MAX];
    struct fp_stat st;
    if (!ov_whiteout_path(guest, p, sizeof(p))) return 0;
    return fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)p, (long)&st,
                  FP_AT_SYMLINK_NOFOLLOW) == 0;
}


int fp_overlay_hidden(const char *dir_guest, const char *name) {
    if (!g_cfg->overlay_lower[0] || !dir_guest || !name) return 0;
    char full[FP_PATH_MAX];
    size_t dl = fp_strlen(dir_guest), nl = fp_strlen(name);
    if (dl + nl + 2 >= sizeof(full)) return 0;
    if (dl == 1 && dir_guest[0] == '/') {
        full[0] = '/';
        fp_memcpy(full + 1, name, nl + 1);
    } else {
        fp_memcpy(full, dir_guest, dl);
        full[dl] = '/';
        fp_memcpy(full + dl + 1, name, nl + 1);
    }
    return ov_is_whiteout(full);
}

int fp_overlay_whiteout(const char *guest) {
    if (!g_cfg->overlay_lower[0] || !guest || guest[0] != '/' ||
        fp_strcmp(guest, "/") == 0)
        return 0;
    char p[FP_PATH_MAX];
    if (!ov_whiteout_path(guest, p, sizeof(p))) return -FP_ENAMETOOLONG;
    /* create upper/.fp-wh/a/b as needed */
    char dir[FP_PATH_MAX];
    size_t ul = fp_strlen(g_cfg->rootfs);
    if (ul + 8 >= sizeof(dir)) return -FP_ENAMETOOLONG;
    fp_memcpy(dir, g_cfg->rootfs, ul);
    fp_strcpy(dir + ul, "/.fp-wh");
    long r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)dir, 0700);
    if (r < 0 && r != -FP_EEXIST) return r;
    size_t dl = fp_strlen(dir);
    const char *p0 = guest + 1;
    while (*p0) {
        const char *sl = fp_strchr(p0, '/');
        size_t n = sl ? (size_t)(sl - p0) : fp_strlen(p0);
        if (dl + 1 + n + 1 >= sizeof(dir)) return -FP_ENAMETOOLONG;
        dir[dl] = '/';
        fp_memcpy(dir + dl + 1, p0, n);
        dir[dl + 1 + n] = '\0';
        if (sl) {
            r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)dir, 0700);
            if (r < 0 && r != -FP_EEXIST) return r;
        }
        if (!sl) break;
        dl += 1 + n;
        p0 = sl + 1;
    }
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)p,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (fd >= 0) { fp_sc1(FP_NR_close, fd); return 0; }
    return fd == -FP_EEXIST ? 0 : fd;
}

static int ov_remove_whiteout(const char *guest) {
    char p[FP_PATH_MAX];
    if (!ov_whiteout_path(guest, p, sizeof(p))) return 0;
    (void)fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)p, 0);
    return 0;
}

static int ov_copy_up_file(const char *lower, const char *upper, const struct fp_stat *st) {
    static uint32_t seq;
    uint32_t n = __atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED);
    long pid = fp_sc0(FP_NR_getpid);
    char tmp[FP_PATH_MAX];
    int tn = fp_snprintf(tmp, sizeof(tmp), "%s.fp-cu.%ld.%u", upper, pid, n);
    if (tn < 0 || tn >= (int)sizeof(tmp)) return -FP_ENAMETOOLONG;
    long in = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)lower,
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (in < 0) return (int)in;
    long out = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                      FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC, 0600);
    if (out < 0) { fp_sc1(FP_NR_close, in); return (int)out; }
    char buf[4096];
    int ok = 1;
    for (;;) {
        long r = fp_sc3(FP_NR_read, in, (long)buf, sizeof(buf));
        if (r == 0) break;
        if (r < 0) { if (r == -FP_EINTR) continue; ok = 0; break; }
        long off = 0;
        while (off < r) {
            long w = fp_sc3(FP_NR_write, out, (long)(buf + off), r - off);
            if (w < 0) { if (w == -FP_EINTR) continue; ok = 0; break; }
            off += w;
        }
        if (!ok) break;
    }
    fp_sc1(FP_NR_close, in);
    if (ok && fp_sc2(FP_NR_fchmod, out, (long)(st->st_mode & 07777)) != 0)
        ok = 0;
    fp_sc1(FP_NR_close, out);
    if (ok && fp_sc4(FP_NR_renameat, FP_AT_FDCWD, (long)tmp,
                     FP_AT_FDCWD, (long)upper) != 0)
        ok = 0;
    if (!ok) fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
    return ok ? 0 : -FP_EIO;
}

static int ov_copy_up(const char *lower, const char *upper,
                      const struct fp_stat *st) {
    /* create upper parent directories */
    char up[FP_PATH_MAX];
    size_t ul = fp_strlen(upper);
    if (ul + 1 >= sizeof(up)) return -FP_ENAMETOOLONG;
    const char *slash = fp_strrchr(upper, '/');
    size_t plen = slash ? (size_t)(slash - upper) : 0;
    if (plen > 0) {
        fp_memcpy(up, upper, plen);
        up[plen] = '\0';
        size_t base = fp_strlen(g_cfg->rootfs);
        if (plen > base && fp_strcmp(up, g_cfg->rootfs) != 0) {
            /* mkdir -p only under the upper root */
            for (size_t i = base + 1; i <= plen; i++) {
                if (up[i] == '/' || up[i] == '\0') {
                    char save = up[i];
                    up[i] = '\0';
                    (void)fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)up, 0700);
                    up[i] = save;
                }
            }
        }
    }
    if ((st->st_mode & 0170000U) == 0040000U) {
        long r = fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)upper, 0700);
        if (r == 0 || r == -FP_EEXIST) {
            (void)fp_sc3(FP_NR_fchmodat, FP_AT_FDCWD, (long)upper,
                         (long)(st->st_mode & 07777) | 0700);
            return 0;
        }
        return (int)r;
    }
    if ((st->st_mode & 0170000U) == 0100000U)
        return ov_copy_up_file(lower, upper, st);
    if ((st->st_mode & 0170000U) == 0120000U) {
        char tgt[FP_PATH_MAX];
        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)lower,
                        (long)tgt, sizeof(tgt) - 1);
        if (n <= 0) return -FP_EIO;
        tgt[n] = '\0';
        long r = fp_sc3(FP_NR_symlinkat, (long)tgt, FP_AT_FDCWD, (long)upper);
        return r == 0 || r == -FP_EEXIST ? 0 : (int)r;
    }
    return 0;
}

/* Returns 1 when it replaced *host_out, 0 for default, negative errno. */
int fp_overlay_map_guest(const char *guest, char *host_out) {
    if (!g_cfg->overlay_lower[0] || guest[0] != '/') return 0;
    if (fp_strcmp(guest, "/") == 0) {
        /* Keep the merged root listed from the lower tree; writes still build
         * their upper path directly. */
        if (g_cfg->overlay_lower[0]) {
            fp_strcpy(host_out, g_cfg->overlay_lower);
            return 1;
        }
    }
    char up[FP_PATH_MAX], lo[FP_PATH_MAX];
    if (!ov_join(up, sizeof(up), g_cfg->rootfs, guest) ||
        !ov_join(lo, sizeof(lo), g_cfg->overlay_lower, guest))
        return -FP_ENAMETOOLONG;
    struct fp_stat su, sl;
    int ue = ov_stat(up, &su, 0);
    if (ov_is_whiteout(guest)) {
        if (g_overlay_write_mode != 1)
            return -FP_ENOENT;
        ov_remove_whiteout(guest);
        ue = 0;
    }
    int le = ov_stat(lo, &sl, 0);
    if (g_overlay_write_mode) {
        if (!ue && le) {
            int r = ov_copy_up(lo, up, &sl);
            if (r < 0) return r;
        } else if (!ue && !le && g_overlay_write_mode == 1) {
            /* ensure upper parents so creation lands in the upper tree */
            char tmp[FP_PATH_MAX];
            const char *slash = fp_strrchr(guest, '/');
            size_t base = fp_strlen(g_cfg->rootfs);
            size_t gl = fp_strlen(guest);
            size_t cast = slash ? (size_t)(slash - guest) : 0;
            if (base + cast + 1 < sizeof(tmp)) {
                fp_memcpy(tmp, g_cfg->rootfs, base);
                if (cast) fp_memcpy(tmp + base, guest, cast);
                tmp[base + cast] = '\0';
                if (base + cast > base) {
                    for (size_t i = base + 1; i <= base + cast; i++) {
                        if (tmp[i] == '/' || tmp[i] == '\0') {
                            char save = tmp[i];
                            tmp[i] = '\0';
                            (void)fp_sc3(FP_NR_mkdirat, FP_AT_FDCWD, (long)tmp, 0700);
                            tmp[i] = save;
                        }
                    }
                }
            }
            (void)gl;
        }
        fp_strcpy(host_out, up);
        return 1;
    }
    if (ue) {
        /* For directories prefer the upper tree only if it has no lower
         * counterpart; the getdents merge handles the combined listing. */
        fp_strcpy(host_out, up);
        return 1;
    }
    if (le) {
        fp_strcpy(host_out, lo);
        return 1;
    }
    fp_strcpy(host_out, up);
    return 1;
}
