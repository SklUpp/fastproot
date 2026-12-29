#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include "fp_launcher_internal.h"
#include "fp_config.h"
#include "fp_overlay_enc.h"

#ifndef FICLONE
#define FICLONE 0x40049409UL
#endif

/* Snapshot helpers for --ephemeral/--upper/--diff.  A snapshot is a full
 * filesystem tree, not a kernel mount: regular files try FICLONE and
 * copy_file_range before a portable read/write fallback.  This gives cheap
 * copy-on-run isolation on filesystems that support reflinks without adding a
 * second path engine to the trap layer. */
static void copy_snapshot_owner(const char *dst, const struct stat *st, int symlink) {
    /* Ownership is identity metadata but often unprivileged: rootfs trees may
     * contain ids the launcher cannot set.  Preserve it when permitted. */
    int r = symlink ? lchown(dst, st->st_uid, st->st_gid)
                    : chown(dst, st->st_uid, st->st_gid);
    (void)r;
}

static void copy_snapshot_xattrs(const char *src, const char *dst) {
    ssize_t n = llistxattr(src, NULL, 0);
    if (n <= 0 || n > 64 * 1024) return;
    char *list = malloc((size_t)n);
    if (!list) return;
    ssize_t got = llistxattr(src, list, (size_t)n);
    if (got <= 0) { free(list); return; }
    ssize_t off = 0;
    while (off < got) {
        const char *name = list + off;
        const char *end = memchr(name, '\0', (size_t)(got - off));
        if (!end) break;
        off += (end - name) + 1;
        if (!name[0]) continue;
        ssize_t vs = lgetxattr(src, name, NULL, 0);
        if (vs < 0 || vs > 1024 * 1024) continue;
        void *val = NULL;
        if (vs > 0) {
            val = malloc((size_t)vs);
            if (!val) continue;
            if (lgetxattr(src, name, val, (size_t)vs) != vs) { free(val); continue; }
        }
        /* ACLs/security labels are best-effort; unsupported filesystems or
         * unprivileged ids must not make a snapshot unusable. */
        (void)lsetxattr(dst, name, val, (size_t)vs, 0);
        free(val);
    }
    free(list);
}

struct snap_hardlink {
    dev_t dev;
    ino_t ino;
    char *dst;
};
/* Open-addressing table keyed (dev, ino), power-of-two slots, load <= 1/2;
 * entries live until snap_hardlinks_free(), so no tombstones are needed. */
static struct snap_hardlink *g_snap_hardlinks;
static size_t g_snap_hardlinks_n;
static size_t g_snap_hardlinks_cap;

static uint64_t snap_hardlink_hash(dev_t dev, ino_t ino) {
    uint64_t h = (uint64_t)dev * 0x9E3779B97F4A7C15ULL ^
                 (uint64_t)ino * 0xC2B2AE3D27D4EB4FULL;
    h ^= h >> 29;
    h *= 0x9E3779B97F4A7C15ULL;
    h ^= h >> 32;
    return h;
}

void snap_hardlinks_free(void) {
    if (g_snap_hardlinks) {
        for (size_t i = 0; i < g_snap_hardlinks_cap; i++)
            free(g_snap_hardlinks[i].dst);
        free(g_snap_hardlinks);
    }
    g_snap_hardlinks = NULL;
    g_snap_hardlinks_n = 0;
    g_snap_hardlinks_cap = 0;
}

static int snap_hardlinks_rehash(size_t newcap) {
    struct snap_hardlink *p = calloc(newcap, sizeof(*p));
    if (!p) return -1;
    size_t mask = newcap - 1;
    for (size_t i = 0; i < g_snap_hardlinks_cap; i++) {
        struct snap_hardlink *e = &g_snap_hardlinks[i];
        if (!e->dst) continue;
        size_t idx = (size_t)snap_hardlink_hash(e->dev, e->ino) & mask;
        while (p[idx].dst)
            idx = (idx + 1) & mask;
        p[idx] = *e;
    }
    free(g_snap_hardlinks);
    g_snap_hardlinks = p;
    g_snap_hardlinks_cap = newcap;
    return 0;
}

static int snap_hardlink_try(const struct stat *st, const char *dst) {
    if (st->st_nlink <= 1 || !g_snap_hardlinks_cap) return 0;
    size_t mask = g_snap_hardlinks_cap - 1;
    size_t idx = (size_t)snap_hardlink_hash(st->st_dev, st->st_ino) & mask;
    for (size_t i = 0; i < g_snap_hardlinks_cap; i++) {
        struct snap_hardlink *e = &g_snap_hardlinks[idx];
        if (!e->dst) return 0;
        if (e->dev == st->st_dev && e->ino == st->st_ino) {
            if (link(e->dst, dst) == 0) return 1;
            return 0;   /* unsupported/failed hardlink: copy the file */
        }
        idx = (idx + 1) & mask;
    }
    return 0;
}

static void snap_hardlink_remember(const struct stat *st, const char *dst) {
    if (st->st_nlink <= 1) return;
    if (g_snap_hardlinks_n >= g_snap_hardlinks_cap / 2) {
        size_t cap = g_snap_hardlinks_cap ? g_snap_hardlinks_cap * 2 : 64;
        if (snap_hardlinks_rehash(cap) != 0) return;
    }
    size_t mask = g_snap_hardlinks_cap - 1;
    size_t idx = (size_t)snap_hardlink_hash(st->st_dev, st->st_ino) & mask;
    for (;;) {
        struct snap_hardlink *e = &g_snap_hardlinks[idx];
        if (!e->dst) {
            char *copy = strdup(dst);
            if (!copy) return;
            e->dev = st->st_dev;
            e->ino = st->st_ino;
            e->dst = copy;
            g_snap_hardlinks_n++;
            return;
        }
        if (e->dev == st->st_dev && e->ino == st->st_ino)
            return;
        idx = (idx + 1) & mask;
    }
}

/* Rootfs trees built as an unprivileged user can contain execute-only files
 * (e.g. distro helpers left at 0110 with the setuid bit stripped).  The host
 * cannot read their bytes, so an ephemeral/upper snapshot preserves the path,
 * size, mode, owner and timestamps as an empty placeholder instead of making
 * every snapshot of that rootfs fail with EACCES. */
static int copy_unreadable_placeholder(const char *src, const char *dst,
                                       const struct stat *st) {
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) return -1;
    int ok = 1;
    int saved = 0;
    if (fchmod(out, 0600) != 0) {
        saved = errno;
        ok = 0;
    }
    if (ok && ftruncate(out, st->st_size) != 0) {
        saved = errno;
        ok = 0;
    }
    if (ok) {
        copy_snapshot_owner(dst, st, 0);
        copy_snapshot_xattrs(src, dst);
        if (fchmod(out, (mode_t)(st->st_mode & 07777)) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    close(out);
    if (ok) {
        struct timespec ts[2] = { st->st_atim, st->st_mtim };
        if (utimensat(AT_FDCWD, dst, ts, 0) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    if (!ok) {
        unlink(dst);
        errno = saved ? saved : EIO;
        return -1;
    }
    return 0;
}

static int copy_file_fast(const char *src, const char *dst, const struct stat *st) {
    if (g_snapshot_signal) { errno = EINTR; return -1; }
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return -1;
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) { int e = errno; close(in); errno = e; return -1; }
    if (fchmod(out, 0600) != 0) {
        int e = errno;
        close(out);
        close(in);
        unlink(dst);
        errno = e;
        return -1;
    }
    int ok = 0;
    int saved = 0;
    if (ioctl(out, FICLONE, in) == 0) {
        ok = 1;
    } else {
#ifdef __NR_copy_file_range
        off_t off_in = 0, off_out = 0;
        for (;;) {
            if (g_snapshot_signal) { break; }
            ssize_t n = syscall(__NR_copy_file_range, in, &off_in, out, &off_out,
                                (size_t)16 * 1024 * 1024, 0);
            if (n > 0) continue;
            if (n == 0) { ok = 1; break; }
            if (errno == EINTR) continue;
            break;
        }
        if (!ok && off_out > 0) {
            (void)ftruncate(out, 0);
            (void)lseek(in, 0, SEEK_SET);
        }
#endif
            /* The read/write fallback must report its own errno (e.g.
             * ENOSPC), not the copy_file_range errno that triggered it
             * (e.g. EXDEV/ENOSYS). */
            saved = 0;
        if (!ok) {
            /* Heap copy buffer: a 64 KiB stack frame here compounds with
             * copy_tree recursion depth under small ulimits. */
            char *buf = malloc(65536);
            if (!buf) {
                if (!saved) saved = ENOMEM;
            } else {
            for (;;) {
                if (g_snapshot_signal) { if (!saved) saved = EINTR; break; }
                ssize_t n = read(in, buf, 65536);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (!saved) saved = errno;
                    break;
                }
                if (n == 0) { ok = 1; break; }
                ssize_t done = 0;
                while (done < n) {
                    if (g_snapshot_signal) { if (!saved) saved = EINTR; break; }
                    ssize_t w = write(out, buf + done, (size_t)(n - done));
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        if (!saved) saved = errno;
                        break;
                    }
                    done += w;
                }
                if (done != n) break;
            }
            free(buf);
            }
        }
    }
    if (ok) {
        /* chown can clear setuid/setgid, so restore mode after it. */
        if (fchown(out, st->st_uid, st->st_gid) != 0) {
            /* Unprivileged owners cannot always be restored; keep copy. */
        }
        copy_snapshot_xattrs(src, dst);
        if (fchmod(out, (mode_t)(st->st_mode & 07777)) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    if (ok) {
        struct timespec ts[2] = { st->st_atim, st->st_mtim };
        if (utimensat(AT_FDCWD, dst, ts, 0) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    close(out);
    close(in);
    if (!ok) {
        unlink(dst);
        errno = saved ? saved : EIO;
        return -1;
    }
    errno = 0;
    return 0;
}

int copy_tree(const char *src, const char *dst) {
    if (g_snapshot_signal) { errno = EINTR; return -1; }
    struct stat st;
    if (lstat(src, &st) != 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        /* Keep the destination writable while copying children: rootfs trees
         * legitimately contain 0555/0500 directories with files inside, and
         * chmod-ing to the final mode before traversal would fail with EACCES. */
        if (mkdir(dst, 0700) != 0 && errno != EEXIST)
            return -1;
        if (chmod(dst, 0700) != 0) return -1;
        DIR *d = opendir(src);
        if (!d) return -1;
        /* Heap path buffers: stack arrays here cost 8 KiB per recursion
         * level and overflow small ulimits on deep trees. */
        char *sp = malloc(PATH_MAX), *dp = malloc(PATH_MAX);
        if (!sp || !dp) {
            free(sp); free(dp); closedir(d); errno = ENOMEM; return -1;
        }
        int rc = 0;
        struct dirent *de;
        while (rc == 0 && (de = readdir(d)) != NULL) {
            if (g_snapshot_signal) { errno = EINTR; rc = -1; break; }
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (snprintf(sp, PATH_MAX, "%s/%s", src, de->d_name) >= PATH_MAX ||
                snprintf(dp, PATH_MAX, "%s/%s", dst, de->d_name) >= PATH_MAX) {
                errno = ENAMETOOLONG; rc = -1; break;
            }
            if (copy_tree(sp, dp) != 0) rc = -1;
        }
        free(sp); free(dp);
        closedir(d);
        if (rc != 0) return -1;
        copy_snapshot_owner(dst, &st, 0);
        copy_snapshot_xattrs(src, dst);
        if (chmod(dst, (mode_t)(st.st_mode & 07777)) != 0) return -1;
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, 0);
        return 0;
    }
    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        ssize_t n = readlink(src, target, sizeof(target) - 1);
        if (n < 0) return -1;
        target[n] = '\0';
        if (symlink(target, dst) != 0) return -1;
        copy_snapshot_owner(dst, &st, 1);
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, AT_SYMLINK_NOFOLLOW);
        copy_snapshot_xattrs(src, dst);
        return 0;
    }
    if (S_ISREG(st.st_mode)) {
        if (snap_hardlink_try(&st, dst)) return 0;
        if (copy_file_fast(src, dst, &st) != 0) {
            int e = errno;
            if (e != EACCES && e != EPERM) return -1;
            if (copy_unreadable_placeholder(src, dst, &st) != 0) return -1;
        }
        snap_hardlink_remember(&st, dst);
        return 0;
    }
    if (S_ISFIFO(st.st_mode)) {
        if (mkfifo(dst, 0700) != 0)
            return -1;
        if (chmod(dst, 0700) != 0) {
            int e = errno;
            unlink(dst);
            errno = e;
            return -1;
        }
        copy_snapshot_owner(dst, &st, 0);
        copy_snapshot_xattrs(src, dst);
        if (chmod(dst, (mode_t)(st.st_mode & 07777)) != 0) return -1;
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, 0);
        return 0;
    }
    return 0; /* sockets/devices are runtime-only nodes */
}

int remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlink(path) == 0 ? 0 : -1;
    /* A guest under fake-id0 (or a hostile rootfs) can leave directories with
     * mode 000.  Restore owner rwx before descending so ephemeral cleanup
     * cannot silently leak the snapshot. */
    (void)chmod(path, 0700);
    DIR *d = opendir(path);
    if (!d) return -1;
    /* Heap path buffer: PATH_MAX on the stack per level overflows small
     * ulimits on deep trees. */
    char *p = malloc(PATH_MAX);
    if (!p) { closedir(d); return -1; }
    int failed = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(p, PATH_MAX, "%s/%s", path, de->d_name) >= PATH_MAX) {
            failed = 1;
            continue;
        }
        if (remove_tree(p) != 0) failed = 1;
    }
    closedir(d);
    free(p);
    if (failed) return -1;
    return rmdir(path) == 0 ? 0 : -1;
}

static int same_symlink_target(const char *op, const char *sp) {
    char a[PATH_MAX], b[PATH_MAX];
    ssize_t an = readlink(op, a, sizeof(a) - 1);
    ssize_t bn = readlink(sp, b, sizeof(b) - 1);
    if (an < 0 || bn < 0 || an != bn) return 0;
    a[an] = b[bn] = '\0';
    return memcmp(a, b, (size_t)an) == 0;
}

/* Report changed paths between the original rootfs and a snapshot.  The
 * comparison is metadata-first (type/mode/size/mtime); changed regular files
 * are reported as M, added entries as A, removed entries as D. */
static int path_join3(const char *root, const char *rel, const char *name,
                      char *out, size_t osz) {
    int n;
    if (rel && rel[0]) {
        if (name && name[0]) n = snprintf(out, osz, "%s/%s/%s", root, rel, name);
        else n = snprintf(out, osz, "%s/%s", root, rel);
    } else if (name && name[0]) {
        n = snprintf(out, osz, "%s/%s", root, name);
    } else {
        n = snprintf(out, osz, "%s", root);
    }
    return n >= 0 && (size_t)n < osz ? 0 : -1;
}

static void diff_list_side(const char *root, const char *rel, const char *tag) {
    /* Heap buffers: three PATH_MAX stack arrays cost ~12 KiB per
     * recursion level and overflow small ulimits on deep trees
     * (90+ levels); depth is bounded by allocation, not stack. */
    char *rp = malloc(PATH_MAX), *nr = malloc(PATH_MAX), *child = malloc(PATH_MAX);
    if (!rp || !nr || !child) {
        free(rp); free(nr); free(child);
        return;
    }
    if (path_join3(root, rel, NULL, rp, PATH_MAX) != 0) {
        free(rp); free(nr); free(child);
        return;
    }
    DIR *d = opendir(rp);
    if (!d) {
        free(rp); free(nr); free(child);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (rel[0]) {
            if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                continue;
        } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
            continue;
        }
        printf("%s %s\n", tag, nr);
        struct stat st;
        if (path_join3(root, nr, NULL, child, PATH_MAX) == 0 &&
            lstat(child, &st) == 0 && S_ISDIR(st.st_mode))
            diff_list_side(root, nr, tag);
    }
    closedir(d);
    free(rp); free(nr); free(child);
}

void diff_tree(const char *rel, const char *orig, const char *snap) {
    /* Heap path buffers: stack arrays cost 8-16 KiB per recursion level
     * and overflow small ulimits on deep trees (same fix as copy_tree). */
    char *op = malloc(PATH_MAX), *sp = malloc(PATH_MAX);
    char *nr = malloc(PATH_MAX), *och = malloc(PATH_MAX);
    if (!op || !sp || !nr || !och) {
        free(op); free(sp); free(nr); free(och);
        return;
    }
    if (path_join3(orig, rel, NULL, op, PATH_MAX) != 0 ||
        path_join3(snap, rel, NULL, sp, PATH_MAX) != 0)
        goto done;
    {
    struct stat os, ss;
    int oh = lstat(op, &os) == 0, sh = lstat(sp, &ss) == 0;
    if (!oh && !sh) goto done;
    if (oh && !sh) {
        printf("D %s\n", rel[0] ? rel : "/");
        if (S_ISDIR(os.st_mode)) diff_list_side(orig, rel, "D");
        goto done;
    }
    if (!oh && sh) {
        printf("A %s\n", rel[0] ? rel : "/");
        if (S_ISDIR(ss.st_mode)) diff_list_side(snap, rel, "A");
        goto done;
    }
    int changed = (os.st_mode & S_IFMT) != (ss.st_mode & S_IFMT) ||
                  (os.st_mode & 07777) != (ss.st_mode & 07777) ||
                  (S_ISREG(os.st_mode) &&
                   (os.st_size != ss.st_size ||
                    os.st_mtim.tv_sec != ss.st_mtim.tv_sec ||
                    os.st_mtim.tv_nsec != ss.st_mtim.tv_nsec)) ||
                  (S_ISLNK(os.st_mode) && !same_symlink_target(op, sp));
    if (changed) printf("M %s\n", rel[0] ? rel : "/");
    if (S_ISDIR(os.st_mode) && S_ISDIR(ss.st_mode)) {
        DIR *d = opendir(op);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (rel[0]) {
                    if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                        continue;
                } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
                    continue;
                }
                diff_tree(nr, orig, snap);
            }
            closedir(d);
        }
        d = opendir(sp);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (rel[0]) {
                    if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                        continue;
                } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
                    continue;
                }
                if (path_join3(orig, nr, NULL, och, PATH_MAX) != 0) continue;
                struct stat ost;
                if (lstat(och, &ost) != 0) diff_tree(nr, orig, snap);
            }
            closedir(d);
        }
    }
    }
done:
    free(op); free(sp); free(nr); free(och);
}

/* Overlay --diff: effective tree (upper over lower) against the lower
 * tree alone.  Upper entries are A/M, whiteout-covered lower entries
 * are D, and an opaque upper dir makes every lower-only child D.
 * Marker paths mirror ov_marker_path() in src/overlay.c (the launcher
 * cannot link it): upper/.fp-wh/<percent-encoded guest path><suffix>. */

static int ov_diff_marker(const char *upper, const char *rel, const char *suffix)
{
    char p[PATH_MAX];
    int n = snprintf(p, sizeof(p), "%s/.fp-wh", upper);
    if (n < 0 || (size_t)n >= sizeof(p)) return 0;
    size_t len = (size_t)n;
    const char *s = rel;
    while (*s) {
        while (*s == '/') s++;
        if (!*s) break;
        const char *e = s;
        while (*e && *e != '/') e++;
        const char *q = e;
        while (*q == '/') q++;
        int last = (*q == '\0');
        if (len + 1 >= sizeof(p)) return 0;
        p[len++] = '/';
        if (!fp_ov_enc_component(p, sizeof(p), &len, s, (size_t)(e - s))) return 0;
        if (last) {
            size_t sl = strlen(suffix);
            if (len + sl >= sizeof(p)) return 0;
            memcpy(p + len, suffix, sl);
            len += sl;
        }
        s = e;
    }
    p[len] = '\0';
    struct stat st;
    return lstat(p, &st) == 0;
}

void ov_diff_tree(const char *rel, const char *lower, const char *upper,
                  int parent_opaque);
static void ov_diff_children(const char *root, const char *rel, const char *lower,
                             const char *upper, int opaque, int upper_side)
{
    /* Heap buffers: see diff_tree (recursion depth vs ulimit). */
    char *rp = malloc(PATH_MAX), *nr = malloc(PATH_MAX);
    char *up = malloc(PATH_MAX), *lp = malloc(PATH_MAX);
    if (!rp || !nr || !up || !lp) {
        free(rp); free(nr); free(up); free(lp);
        return;
    }
    if (path_join3(root, rel, NULL, rp, PATH_MAX) != 0) goto done;
    {
    DIR *d = opendir(rp);
    if (!d) goto done;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (!rel[0] && upper_side && (strcmp(de->d_name, ".fp-wh") == 0 ||
                                     strcmp(de->d_name, ".fp-cu") == 0)) continue;
        if (rel[0]) {
            if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                continue;
        } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
            continue;
        }
        if (path_join3(upper, nr, NULL, up, PATH_MAX) != 0 ||
            path_join3(lower, nr, NULL, lp, PATH_MAX) != 0)
            continue;
        struct stat ust;
        int uh = lstat(up, &ust) == 0;
        if (upper_side) {
            struct stat ll;
            if (lstat(lp, &ll) == 0) continue; /* handled by the lower pass */
        }
        if (opaque && !upper_side && !uh) {
            printf("D %s\n", nr);
            struct stat lst;
            if (lstat(lp, &lst) == 0 && S_ISDIR(lst.st_mode))
                diff_list_side(lower, nr, "D");
            continue;
        }
        ov_diff_tree(nr, lower, upper, opaque);
    }
    closedir(d);
    }
done:
    free(rp); free(nr); free(up); free(lp);
}

/* Lower-only subtree under a directory that has no upper entry of its
 * own: deletions are posted per-file under upper/.fp-wh/<rel>/..., so
 * descend and print D only where a .wh marker actually stands. */
static void ov_diff_wh_tree(const char *rel, const char *lower, const char *upper)
{
    char *lp = malloc(PATH_MAX), *nr = malloc(PATH_MAX), *cp = malloc(PATH_MAX);
    if (!lp || !nr || !cp) {
        free(lp); free(nr); free(cp);
        return;
    }
    if (path_join3(lower, rel, NULL, lp, PATH_MAX) != 0) goto done;
    {
    DIR *d = opendir(lp);
    if (!d) goto done;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
            continue;
        if (path_join3(lower, nr, NULL, cp, PATH_MAX) != 0) continue;
        struct stat cst;
        if (lstat(cp, &cst) != 0) continue;
        if (ov_diff_marker(upper, nr, ".wh")) {
            printf("D %s\n", nr);
            if (S_ISDIR(cst.st_mode)) diff_list_side(lower, nr, "D");
        } else if (S_ISDIR(cst.st_mode) && ov_diff_marker(upper, nr, "")) {
            ov_diff_wh_tree(nr, lower, upper);
        }
    }
    closedir(d);
    }
done:
    free(lp); free(nr); free(cp);
}

void ov_diff_tree(const char *rel, const char *lower, const char *upper,
                  int parent_opaque)
{
    char *lp = malloc(PATH_MAX), *up = malloc(PATH_MAX);
    if (!lp || !up) {
        free(lp); free(up);
        return;
    }
    if (path_join3(lower, rel, NULL, lp, PATH_MAX) != 0 ||
        path_join3(upper, rel, NULL, up, PATH_MAX) != 0)
        goto done;
    {
    struct stat ls, us;
    int lh = lstat(lp, &ls) == 0, uh = lstat(up, &us) == 0;
    if (!lh && !uh) goto done;
    if (uh && !lh) {
        printf("A %s\n", rel[0] ? rel : "/");
        if (S_ISDIR(us.st_mode)) diff_list_side(upper, rel, "A");
        goto done;
    }
    if (!uh && lh) {
        /* A lower-only entry is a deletion only when a whiteout posts
         * it; otherwise it is an unchanged lower file visible through
         * the overlay.  (Opaque-covered children are printed by the
         * caller and never reach here.) */
        if (rel[0] && ov_diff_marker(upper, rel, ".wh")) {
            printf("D %s\n", rel);
            if (S_ISDIR(ls.st_mode)) diff_list_side(lower, rel, "D");
        } else if (parent_opaque) {
            printf("D %s\n", rel);
            if (S_ISDIR(ls.st_mode)) diff_list_side(lower, rel, "D");
        } else if (rel[0] && S_ISDIR(ls.st_mode) &&
                   ov_diff_marker(upper, rel, "")) {
            /* No upper/<rel>, but upper/.fp-wh/<rel>/ holds per-file
             * whiteouts for deletions inside this untouched subtree. */
            ov_diff_wh_tree(rel, lower, upper);
        }
        goto done;
    }
    int type_changed = (ls.st_mode & S_IFMT) != (us.st_mode & S_IFMT);
    int changed = type_changed ||
                  (ls.st_mode & 07777) != (us.st_mode & 07777) ||
                  (S_ISREG(ls.st_mode) &&
                   (ls.st_size != us.st_size ||
                    ls.st_mtim.tv_sec != us.st_mtim.tv_sec ||
                    ls.st_mtim.tv_nsec != us.st_mtim.tv_nsec)) ||
                  (S_ISLNK(ls.st_mode) && !same_symlink_target(lp, up));
    if (changed) printf("M %s\n", rel[0] ? rel : "/");
    if (type_changed) {
        if (S_ISDIR(us.st_mode)) diff_list_side(upper, rel, "A");
        if (S_ISDIR(ls.st_mode)) diff_list_side(lower, rel, "D");
    } else if (S_ISDIR(ls.st_mode) && S_ISDIR(us.st_mode)) {
        /* A shadowed .wh on an existing upper dir hides its lower
         * children exactly like .opaque; parent coverage propagates. */
        int opaque = parent_opaque ||
                     (rel[0] && (ov_diff_marker(upper, rel, ".opaque") ||
                                 ov_diff_marker(upper, rel, ".wh")));
        ov_diff_children(lower, rel, lower, upper, opaque, 0);
        ov_diff_children(upper, rel, lower, upper, opaque, 1);
    }
    }
done:
    free(lp); free(up);
}
