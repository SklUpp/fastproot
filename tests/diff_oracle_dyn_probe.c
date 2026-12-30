/* Dynamic (hosted-libc) parity probe for the Tier A differential oracle.
 *
 * Built with the host/system C compiler (dynamically linked, PLT calls into
 * the system libc), so libfp_preload.so can interpose the wrappers when the
 * interpreter is ld-linux-aarch64 / ld-musl-aarch64.  Unlike diff_oracle_probe.c
 * there are no raw svc instructions: every operation goes through a libc
 * wrapper, which is exactly the path Tier A intercepts.
 *
 * Output is deterministic key=value lines with semantic normalization:
 *   - no paths, fds, inodes, mtimes or device numbers are printed
 *   - failures print errno names (errno:ELOOP), successes print "ok" or the
 *     decoded value
 *   - stat/statx print only a symbolic file type, mode permission bits and
 *     size; statfs prints only booleans because host and guest filesystems
 *     legitimately differ
 *   - readlink prints the link target (fixtures use relative targets), never
 *     the absolute fixture path
 *   - directory listings are sorted by name and carry only d_type
 *   - AF_UNIX address checks print family/name-length booleans plus the
 *     echoed payload, never the translated socket path
 *
 * The probe creates its whole fixture tree under the current directory
 * (mkdtemp "fx.XXXXXX") and exits 0 even when individual calls fail: the
 * oracle diffs the output.  A fixture setup failure omits meta.done=1 so the
 * oracle fails on incomplete (vacuous) output instead of a silent diff.
 *
 * argv is ignored.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef STATX_TYPE
#define STATX_TYPE 0x0001U
#define STATX_MODE 0x0002U
#define STATX_SIZE 0x0200U
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#define RENAME_EXCHANGE  (1 << 1)
#endif
#ifndef SYS_statx
#define SYS_statx __NR_statx
#endif
#ifndef SYS_renameat2
#define SYS_renameat2 __NR_renameat2
#endif

/* renameat2 is __INTRODUCED_IN(30) in bionic headers; call the libc wrapper
 * only where it is declared, otherwise fall back to syscall() (still a libc
 * PLT call, not a raw svc). */
#if defined(__ANDROID__) && (!defined(__ANDROID_API__) || __ANDROID_API__ < 30)
#define USE_SYSCALL_RENAMEAT2 1
#endif

static const char *errname(int e, char *buf, size_t n) {
    switch (e) {
    case EPERM: return "EPERM";
    case ENOENT: return "ENOENT";
    case EINTR: return "EINTR";
    case EIO: return "EIO";
    case EBADF: return "EBADF";
    case EAGAIN: return "EAGAIN";
    case ENOMEM: return "ENOMEM";
    case EACCES: return "EACCES";
    case EBUSY: return "EBUSY";
    case EEXIST: return "EEXIST";
    case EXDEV: return "EXDEV";
    case ENODEV: return "ENODEV";
    case ENOTDIR: return "ENOTDIR";
    case EISDIR: return "EISDIR";
    case EINVAL: return "EINVAL";
    case ENFILE: return "ENFILE";
    case EMFILE: return "EMFILE";
    case EFBIG: return "EFBIG";
    case ENOSPC: return "ENOSPC";
    case EROFS: return "EROFS";
    case EMLINK: return "EMLINK";
    case EPIPE: return "EPIPE";
    case ERANGE: return "ERANGE";
    case ENAMETOOLONG: return "ENAMETOOLONG";
    case ENOSYS: return "ENOSYS";
    case ENOTEMPTY: return "ENOTEMPTY";
    case ELOOP: return "ELOOP";
    case EOVERFLOW: return "EOVERFLOW";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case ENOTSOCK: return "ENOTSOCK";
    case EDESTADDRREQ: return "EDESTADDRREQ";
    case EPROTOTYPE: return "EPROTOTYPE";
    case ENOTCONN: return "ENOTCONN";
    case EADDRINUSE: return "EADDRINUSE";
    case ENOBUFS: return "ENOBUFS";
    case EAFNOSUPPORT: return "EAFNOSUPPORT";
    default:
        snprintf(buf, n, "E%d", e);
        return buf;
    }
}

/* rc convention: 0 (or any non-negative) = ok, negative = errno in errno. */
static void kv_res(const char *key, int rc) {
    char b[32];
    if (rc >= 0) printf("%s=ok\n", key);
    else printf("%s=errno:%s\n", key, errname(errno, b, sizeof b));
}

static const char *ftype(mode_t mode) {
    switch (mode & S_IFMT) {
    case S_IFREG: return "reg";
    case S_IFDIR: return "dir";
    case S_IFLNK: return "lnk";
    case S_IFIFO: return "fifo";
    case S_IFSOCK: return "sock";
    case S_IFCHR: return "chr";
    case S_IFBLK: return "blk";
    default: return "other";
    }
}

static void put_stat(const char *key, const struct stat *st) {
    printf("%s.type=%s\n", key, ftype(st->st_mode));
    printf("%s.perm=%04o\n", key, (unsigned)(st->st_mode & 07777));
    /* Directory st_size is filesystem/allocation dependent; only regular
     * files and symlinks carry comparable sizes. */
    if ((st->st_mode & S_IFMT) != S_IFDIR)
        printf("%s.size=%lld\n", key, (long long)st->st_size);
}

static void st_res(const char *key, int rc, const struct stat *st) {
    char b[32];
    if (rc != 0) {
        printf("%s.rc=errno:%s\n", key, errname(errno, b, sizeof b));
        return;
    }
    printf("%s.rc=ok\n", key);
    put_stat(key, st);
}

static int write_file(const char *path, const char *data, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return -1;
    size_t len = strlen(data);
    ssize_t n = write(fd, data, len);
    int cr = close(fd);
    if (n != (ssize_t)len) return -1;
    return cr;
}

static int read_text(const char *path, char *out, size_t outsz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    memset(out, 0, outsz);
    ssize_t n = read(fd, out, outsz - 1);
    int cr = close(fd);
    if (n < 0) return -1;
    if (cr != 0) return -1;
    out[n] = '\0';
    return 0;
}

static void list_dir(const char *path, const char *key) {
    char b[32];
    DIR *d = opendir(path);
    if (!d) {
        printf("%s.rc=errno:%s\n", key, errname(errno, b, sizeof b));
        return;
    }
    char names[16][64];
    unsigned types[16];
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (n < 16) {
            snprintf(names[n], sizeof names[n], "%s", de->d_name);
            types[n] = (unsigned)(unsigned char)de->d_type;
            n++;
        }
    }
    closedir(d);
    /* insertion sort by name (stable, deterministic across filesystems) */
    for (int i = 1; i < n; i++) {
        char tn[64];
        unsigned tt = types[i];
        snprintf(tn, sizeof tn, "%s", names[i]);
        int j = i - 1;
        while (j >= 0 && strcmp(names[j], tn) > 0) {
            snprintf(names[j + 1], sizeof names[j + 1], "%s", names[j]);
            types[j + 1] = types[j];
            j--;
        }
        snprintf(names[j + 1], sizeof names[j + 1], "%s", tn);
        types[j + 1] = tt;
    }
    printf("%s.rc=ok\n", key);
    printf("%s.count=%d\n", key, n);
    for (int i = 0; i < n; i++)
        printf("%s.e%d=%s:%u\n", key, i, names[i], types[i]);
}


static void name_checks(const char *key, const struct sockaddr_un *a,
                        socklen_t len) {
    printf("%s.family_afunix=%d\n", key, a->sun_family == AF_UNIX ? 1 : 0);
    printf("%s.namelen_positive=%d\n", key,
           len > (socklen_t)offsetof(struct sockaddr_un, sun_path) ? 1 : 0);
}

static int renameat2_call(int olddfd, const char *oldp, int newdfd,
                          const char *newp, unsigned flags) {
#ifdef USE_SYSCALL_RENAMEAT2
    return (int)syscall(SYS_renameat2, olddfd, oldp, newdfd, newp, flags);
#else
    return renameat2(olddfd, oldp, newdfd, newp, flags);
#endif
}

static size_t sun_len(const struct sockaddr_un *a) {
    return offsetof(struct sockaddr_un, sun_path) + strlen(a->sun_path) + 1;
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    char eb[32];

    /* ---- identity (raw values; runs are without -0) ---- */
    printf("id.uid=%lu\n", (unsigned long)getuid());
    printf("id.euid=%lu\n", (unsigned long)geteuid());
    printf("id.gid=%lu\n", (unsigned long)getgid());
    printf("id.egid=%lu\n", (unsigned long)getegid());

    /* ---- Tier A injection marker (filtered before diff, asserted raw) ---- */
    const char *lp = getenv("LD_PRELOAD");
    printf("meta.preload_present=%d\n",
           lp && strstr(lp, "/.fp/libfp_preload.so") ? 1 : 0);

    /* ---- fixture tree under cwd ---- */
    umask(0);
    char fx[] = "fx.XXXXXX";
    if (!mkdtemp(fx)) {
        printf("fixture.error=mkdtemp:%s\n", errname(errno, eb, sizeof eb));
        return 0;
    }
    if (chdir(fx) != 0) {
        printf("fixture.error=chdir:%s\n", errname(errno, eb, sizeof eb));
        return 0;
    }
    if (write_file("reg", "hello", 0640) != 0 ||
        write_file("noperm", "secret", 0600) != 0 ||
        chmod("noperm", 0000) != 0) {
        printf("fixture.error=files\n");
        return 0;
    }
    if (mkdir("dir", 0750) != 0 || write_file("dir/inner", "z", 0600) != 0 ||
        mkdir("sub", 0755) != 0 || write_file("sub/child", "x", 0600) != 0 ||
        mkdir("nodir", 0755) != 0 || write_file("nodir/f", "n", 0600) != 0 ||
        chmod("nodir", 0000) != 0 ||
        mkdir("ents", 0755) != 0 ||
        write_file("ents/a_file", "a", 0644) != 0 ||
        mkdir("ents/b_dir", 0755) != 0 ||
        symlink("a_file", "ents/c_link") != 0 ||
        symlink("reg", "sym") != 0 ||
        symlink("nope", "dangling") != 0 ||
        write_file("h1", "hard", 0644) != 0) {
        printf("fixture.error=tree\n");
        return 0;
    }

    /* ---- stat / lstat / fstat / fstatat ---- */
    struct stat st;
    st_res("stat.reg", stat("reg", &st), &st);
    st_res("stat.dir", stat("dir", &st), &st);
    st_res("stat.noperm", stat("noperm", &st), &st);
    st_res("stat.sym", stat("sym", &st), &st);
    st_res("stat.dangling", stat("dangling", &st), &st);
    st_res("stat.missing", stat("missing", &st), &st);
    st_res("lstat.sym", lstat("sym", &st), &st);
    st_res("lstat.dangling", lstat("dangling", &st), &st);
    st_res("lstat.reg", lstat("reg", &st), &st);
    st_res("fstatat.reg", fstatat(AT_FDCWD, "reg", &st, 0), &st);
    st_res("fstatat.sym", fstatat(AT_FDCWD, "sym", &st, 0), &st);
    st_res("fstatat.sym_nofollow",
           fstatat(AT_FDCWD, "sym", &st, AT_SYMLINK_NOFOLLOW), &st);
    st_res("fstatat.missing", fstatat(AT_FDCWD, "missing", &st, 0), &st);

    int rfd = open("reg", O_RDONLY);
    kv_res("fstat.open", rfd);
    if (rfd >= 0) {
        st_res("fstat.reg", fstat(rfd, &st), &st);
        close(rfd);
    }
    st_res("fstat.badfd", fstat(-1, &st), &st);

    /* ---- statx via syscall(SYS_statx, ...) ---- */
    {
        struct statx sx;
        int rc = (int)syscall(SYS_statx, AT_FDCWD, "reg", 0,
                              STATX_TYPE | STATX_MODE | STATX_SIZE, &sx);
        if (rc != 0) {
            printf("statx.reg.rc=errno:%s\n", errname(errno, eb, sizeof eb));
        } else {
            printf("statx.reg.rc=ok\n");
            printf("statx.reg.type=%s\n", ftype((mode_t)sx.stx_mode));
            printf("statx.reg.perm=%04o\n", (unsigned)(sx.stx_mode & 07777));
            printf("statx.reg.size=%llu\n", (unsigned long long)sx.stx_size);
        }
        rc = (int)syscall(SYS_statx, AT_FDCWD, "sym", AT_SYMLINK_NOFOLLOW,
                          STATX_TYPE | STATX_MODE | STATX_SIZE, &sx);
        if (rc != 0) {
            printf("statx.sym_nofollow.rc=errno:%s\n",
                   errname(errno, eb, sizeof eb));
        } else {
            printf("statx.sym_nofollow.rc=ok\n");
            printf("statx.sym_nofollow.type=%s\n",
                   ftype((mode_t)sx.stx_mode));
            printf("statx.sym_nofollow.perm=%04o\n",
                   (unsigned)(sx.stx_mode & 07777));
            printf("statx.sym_nofollow.size=%llu\n",
                   (unsigned long long)sx.stx_size);
        }
        rc = (int)syscall(SYS_statx, AT_FDCWD, "dangling", 0,
                          STATX_TYPE | STATX_MODE | STATX_SIZE, &sx);
        if (rc != 0)
            printf("statx.dangling.rc=errno:%s\n",
                   errname(errno, eb, sizeof eb));
        else
            printf("statx.dangling.rc=ok\n");
    }

    /* ---- open / openat / read ---- */
    {
        char buf[64];
        int fd = open("reg", O_RDONLY);
        kv_res("open.reg", fd);
        if (fd >= 0) {
            memset(buf, 0, sizeof buf);
            ssize_t n = read(fd, buf, sizeof buf - 1);
            if (n < 0) {
                printf("open.reg.content=errno:%s\n",
                       errname(errno, eb, sizeof eb));
            } else {
                buf[n] = '\0';
                printf("open.reg.content=%s\n", buf);
            }
            close(fd);
        }
        int fd2 = open("sym", O_RDONLY);
        kv_res("open.sym", fd2);
        if (fd2 >= 0) close(fd2);
        int fd3 = open("sym", O_RDONLY | O_NOFOLLOW);
        kv_res("open.sym_nofollow", fd3);
        if (fd3 >= 0) close(fd3);
        int fd4 = open("sym", O_RDONLY | O_NOFOLLOW | O_PATH);
        kv_res("open.sym_nofollow_path", fd4);
        if (fd4 >= 0) close(fd4);
        int fd5 = open("reg", O_RDONLY | O_CREAT | O_EXCL, 0644);
        kv_res("open.creat_excl_existing", fd5);
        if (fd5 >= 0) close(fd5);
        int fd6 = open("reg", O_RDONLY | O_DIRECTORY);
        kv_res("open.file_directory", fd6);
        if (fd6 >= 0) close(fd6);
        int fd7 = open("dir", O_RDONLY | O_DIRECTORY);
        kv_res("open.dir_directory", fd7);
        if (fd7 >= 0) close(fd7);
        int fd8 = open("missing", O_RDONLY);
        kv_res("open.missing", fd8);
        if (fd8 >= 0) close(fd8);
        int fd9 = open("noperm", O_RDONLY);
        kv_res("open.noperm", fd9);
        if (fd9 >= 0) close(fd9);
        int fd10 = open("nodir/f", O_RDONLY);
        kv_res("open.nodir", fd10);
        if (fd10 >= 0) close(fd10);
        int fd11 = open("", O_RDONLY);
        kv_res("open.empty", fd11);
        if (fd11 >= 0) close(fd11);
        int fd12 = open("created", O_WRONLY | O_CREAT | O_EXCL, 0600);
        kv_res("open.creat_new", fd12);
        if (fd12 >= 0) close(fd12);
        st_res("stat.created", stat("created", &st), &st);
        int fd13 = open("reg", O_WRONLY);
        kv_res("open.wronly", fd13);
        if (fd13 >= 0) close(fd13);
        int fd14 = openat(AT_FDCWD, "reg", O_RDONLY);
        kv_res("openat.fdcwd", fd14);
        if (fd14 >= 0) close(fd14);
        int dfd = open("dir", O_RDONLY | O_DIRECTORY);
        kv_res("openat.dirfd_open", dfd);
        if (dfd >= 0) {
            int fd15 = openat(dfd, "inner", O_RDONLY);
            kv_res("openat.relative", fd15);
            if (fd15 >= 0) {
                memset(buf, 0, sizeof buf);
                ssize_t n = read(fd15, buf, sizeof buf - 1);
                if (n < 0)
                    printf("openat.relative.content=errno:%s\n",
                           errname(errno, eb, sizeof eb));
                else {
                    buf[n] = '\0';
                    printf("openat.relative.content=%s\n", buf);
                }
                close(fd15);
            }
            int fd16 = openat(dfd, "missing", O_RDONLY);
            kv_res("openat.relative_missing", fd16);
            if (fd16 >= 0) close(fd16);
            close(dfd);
        }
        kv_res("openat.missing", openat(AT_FDCWD, "missing", O_RDONLY));
    }

    /* ---- readlink / readlinkat ---- */
    {
        char lb[64];
        ssize_t n = readlink("sym", lb, sizeof lb - 1);
        if (n < 0)
            printf("readlink.sym=errno:%s\n", errname(errno, eb, sizeof eb));
        else {
            lb[n] = '\0';
            printf("readlink.sym=%s\n", lb);
        }
        n = readlink("dangling", lb, sizeof lb - 1);
        if (n < 0)
            printf("readlink.dangling=errno:%s\n",
                   errname(errno, eb, sizeof eb));
        else {
            lb[n] = '\0';
            printf("readlink.dangling=%s\n", lb);
        }
        n = readlink("reg", lb, sizeof lb - 1);
        if (n < 0) {
            printf("readlink.reg=errno:%s\n", errname(errno, eb, sizeof eb));
        } else {
            printf("readlink.reg=ERR:%s\n", "unexpected-ok");
        }
        n = readlink("missing", lb, sizeof lb - 1);
        if (n < 0)
            printf("readlink.missing=errno:%s\n", errname(errno, eb, sizeof eb));
        else
            printf("readlink.missing=ERR:unexpected-ok\n");
        memset(lb, 0, sizeof lb);
        n = readlink("sym", lb, 2);
        if (n < 0)
            printf("readlink.sym_trunc=errno:%s\n",
                   errname(errno, eb, sizeof eb));
        else {
            lb[n] = '\0';
            printf("readlink.sym_trunc=%s\n", lb);
        }
        n = readlinkat(AT_FDCWD, "sym", lb, sizeof lb - 1);
        if (n < 0)
            printf("readlinkat.fdcwd=errno:%s\n",
                   errname(errno, eb, sizeof eb));
        else {
            lb[n] = '\0';
            printf("readlinkat.fdcwd=%s\n", lb);
        }
        int edfd = open("ents", O_RDONLY | O_DIRECTORY);
        kv_res("readlinkat.dirfd_open", edfd);
        if (edfd >= 0) {
            n = readlinkat(edfd, "c_link", lb, sizeof lb - 1);
            if (n < 0)
                printf("readlinkat.relative=errno:%s\n",
                       errname(errno, eb, sizeof eb));
            else {
                lb[n] = '\0';
                printf("readlinkat.relative=%s\n", lb);
            }
            n = readlinkat(edfd, "a_file", lb, sizeof lb - 1);
            if (n < 0)
                printf("readlinkat.relative_reg=errno:%s\n",
                       errname(errno, eb, sizeof eb));
            else {
                lb[n] = '\0';
                printf("readlinkat.relative_reg=ERR:unexpected-ok\n");
            }
            close(edfd);
        }
    }

    /* ---- getcwd (the Tier A getcwd(buf,0)/ERANGE regression class) ---- */
    {
        char gb[4096];
        char *r;
        errno = 0;
        r = getcwd(gb, 0);
        if (r)
            printf("getcwd.buf0=ERR:unexpected-ok\n");
        else
            printf("getcwd.buf0=errno:%s\n", errname(errno, eb, sizeof eb));
        errno = 0;
        r = getcwd(gb, 1);
        if (r)
            printf("getcwd.buf1=ERR:unexpected-ok\n");
        else
            printf("getcwd.buf1=errno:%s\n", errname(errno, eb, sizeof eb));
        errno = 0;
        r = getcwd(NULL, 0);
        if (r) {
            printf("getcwd.alloc=ok\n");
            free(r);
        } else {
            printf("getcwd.alloc=errno:%s\n", errname(errno, eb, sizeof eb));
        }
        memset(gb, 0, sizeof gb);
        errno = 0;
        r = getcwd(gb, sizeof gb);
        if (!r) {
            printf("getcwd.buf4096=errno:%s\n", errname(errno, eb, sizeof eb));
        } else {
            printf("getcwd.buf4096=ok\n");
            printf("getcwd.buf4096.retbuf=%d\n", r == gb ? 1 : 0);
            printf("getcwd.buf4096.nonempty=%d\n", gb[0] != '\0' ? 1 : 0);
        }
    }

    /* ---- access / faccessat ---- */
    kv_res("access.reg_fok", access("reg", F_OK));
    kv_res("access.reg_rok", access("reg", R_OK));
    kv_res("access.reg_wok", access("reg", W_OK));
    kv_res("access.reg_xok", access("reg", X_OK));
    kv_res("access.noperm_fok", access("noperm", F_OK));
    kv_res("access.noperm_rok", access("noperm", R_OK));
    kv_res("access.dir_xok", access("dir", X_OK));
    kv_res("access.missing_fok", access("missing", F_OK));
    kv_res("faccessat.reg_fok", faccessat(AT_FDCWD, "reg", F_OK, 0));
    kv_res("faccessat.reg_rok", faccessat(AT_FDCWD, "reg", R_OK, 0));
    kv_res("faccessat.reg_wok", faccessat(AT_FDCWD, "reg", W_OK, 0));
    kv_res("faccessat.reg_xok", faccessat(AT_FDCWD, "reg", X_OK, 0));
    kv_res("faccessat.missing_fok", faccessat(AT_FDCWD, "missing", F_OK, 0));
    {
        int dfd = open("dir", O_RDONLY | O_DIRECTORY);
        kv_res("faccessat.dirfd_open", dfd);
        if (dfd >= 0) {
            kv_res("faccessat.relative_rok",
                   faccessat(dfd, "inner", R_OK, 0));
            close(dfd);
        }
    }

    /* ---- getdents64 via readdir on fixture dir ---- */
    list_dir("ents", "getdents.ents");

    /* ---- statfs (booleans only: host and guest fs legitimately differ) ---- */
    {
        struct statfs sf;
        memset(&sf, 0, sizeof sf);
        int rc = statfs(".", &sf);
        kv_res("statfs.cwd", rc);
        if (rc == 0) {
            printf("statfs.cwd.type_nonzero=%d\n", sf.f_type != 0 ? 1 : 0);
            printf("statfs.cwd.bsize_positive=%d\n", sf.f_bsize > 0 ? 1 : 0);
        }
        memset(&sf, 0, sizeof sf);
        rc = statfs("reg", &sf);
        kv_res("statfs.reg", rc);
        if (rc == 0) {
            printf("statfs.reg.type_nonzero=%d\n", sf.f_type != 0 ? 1 : 0);
            printf("statfs.reg.bsize_positive=%d\n", sf.f_bsize > 0 ? 1 : 0);
        }
        memset(&sf, 0, sizeof sf);
        rc = statfs("missing", &sf);
        kv_res("statfs.missing", rc);
    }

    /* ---- mkdir / mkdirat / rmdir / unlink / unlinkat ---- */
    kv_res("mkdir.nd1", mkdir("nd1", 0750));
    st_res("stat.nd1", stat("nd1", &st), &st);
    kv_res("mkdir.existing", mkdir("nd1", 0750));
    kv_res("mkdir.notdir", mkdir("reg/x", 0755));
    kv_res("mkdirat.nd2", mkdirat(AT_FDCWD, "nd2", 0700));
    st_res("stat.nd2", stat("nd2", &st), &st);
    kv_res("rmdir.nd2", rmdir("nd2"));
    st_res("stat.nd2_after_rmdir", stat("nd2", &st), &st);
    kv_res("rmdir.nd1", rmdir("nd1"));
    kv_res("rmdir.sub_nonempty", rmdir("sub"));
    kv_res("rmdir.reg", rmdir("reg"));
    kv_res("rmdir.missing", rmdir("missing"));
    kv_res("unlink.dir", unlink("dir"));
    kv_res("unlink.missing", unlink("missing"));
    kv_res("unlink.created", unlink("created"));
    st_res("stat.created_after_unlink", stat("created", &st), &st);
    kv_res("unlinkat.fdcwd_missing", unlinkat(AT_FDCWD, "missing", 0));
    if (write_file("ua", "u", 0600) == 0) {
        kv_res("unlinkat.fdcwd", unlinkat(AT_FDCWD, "ua", 0));
    } else {
        printf("fixture.error=ua\n");
    }
    if (mkdir("ud", 0700) == 0 && write_file("ud/f", "u", 0600) == 0) {
        kv_res("unlinkat.removedir_nonempty",
               unlinkat(AT_FDCWD, "ud", AT_REMOVEDIR));
        kv_res("unlinkat.ud_f", unlinkat(AT_FDCWD, "ud/f", 0));
        kv_res("unlinkat.removedir", unlinkat(AT_FDCWD, "ud", AT_REMOVEDIR));
    } else {
        printf("fixture.error=ud\n");
    }
    kv_res("unlinkat.removedir_file", unlinkat(AT_FDCWD, "reg", AT_REMOVEDIR));
    kv_res("unlinkat.removedir_sub", unlinkat(AT_FDCWD, "sub", AT_REMOVEDIR));

    /* ---- rename / renameat / renameat2 ---- */
    if (write_file("rn_a", "A", 0600) != 0 || write_file("rn_b", "B", 0600) != 0 ||
        write_file("rn_d", "D", 0600) != 0 || write_file("rn_e", "E", 0600) != 0 ||
        write_file("rn_t1", "1", 0600) != 0 || write_file("rn_t2", "2", 0600) != 0) {
        printf("fixture.error=rename_files\n");
    } else {
        char rb[64];
        kv_res("rename.a", rename("rn_a", "rn_a2"));
        st_res("rename.a_old", stat("rn_a", &st), &st);
        st_res("rename.a_new", stat("rn_a2", &st), &st);
        if (read_text("rn_a2", rb, sizeof rb) == 0)
            printf("rename.a_new.content=%s\n", rb);
        kv_res("rename.missing", rename("missing", "rn_x"));
        kv_res("rename.overwrite", rename("rn_t1", "rn_t2"));
        if (read_text("rn_t2", rb, sizeof rb) == 0)
            printf("rename.overwrite.content=%s\n", rb);
        st_res("rename.overwrite_old", stat("rn_t1", &st), &st);
        kv_res("renameat.b", renameat(AT_FDCWD, "rn_b", AT_FDCWD, "rn_b2"));
        st_res("renameat.b_new", stat("rn_b2", &st), &st);
        st_res("renameat.b_old", stat("rn_b", &st), &st);

        kv_res("renameat2.plain",
               renameat2_call(AT_FDCWD, "rn_d", AT_FDCWD, "rn_d2", 0));
        st_res("renameat2.plain_new", stat("rn_d2", &st), &st);
        kv_res("renameat2.noreplace_existing",
               renameat2_call(AT_FDCWD, "rn_d2", AT_FDCWD, "rn_e",
                              RENAME_NOREPLACE));
        st_res("renameat2.noreplace_existing_src", stat("rn_d2", &st), &st);
        st_res("renameat2.noreplace_existing_dst", stat("rn_e", &st), &st);
        if (read_text("rn_e", rb, sizeof rb) == 0)
            printf("renameat2.noreplace_existing_dst.content=%s\n", rb);
        kv_res("renameat2.noreplace_new",
               renameat2_call(AT_FDCWD, "rn_d2", AT_FDCWD, "rn_d3",
                              RENAME_NOREPLACE));
        kv_res("renameat2.exchange",
               renameat2_call(AT_FDCWD, "rn_e", AT_FDCWD, "rn_d3",
                              RENAME_EXCHANGE));
        if (read_text("rn_e", rb, sizeof rb) == 0)
            printf("renameat2.exchange.e.content=%s\n", rb);
        if (read_text("rn_d3", rb, sizeof rb) == 0)
            printf("renameat2.exchange.d3.content=%s\n", rb);
        kv_res("renameat2.invalid_flags",
               renameat2_call(AT_FDCWD, "rn_e", AT_FDCWD, "rn_b2", 8));
        kv_res("renameat2.exchange_noreplace",
               renameat2_call(AT_FDCWD, "rn_e", AT_FDCWD, "rn_d3",
                              RENAME_NOREPLACE | RENAME_EXCHANGE));
        kv_res("renameat2.missing_src",
               renameat2_call(AT_FDCWD, "missing", AT_FDCWD, "rn_x", 0));
    }

    /* ---- symlink / symlinkat / link / linkat ---- */
    {
        char lb[64];
        kv_res("symlink.sy2", symlink("reg", "sy2"));
        ssize_t n = readlink("sy2", lb, sizeof lb - 1);
        if (n < 0)
            printf("readlink.sy2=errno:%s\n", errname(errno, eb, sizeof eb));
        else {
            lb[n] = '\0';
            printf("readlink.sy2=%s\n", lb);
        }
        st_res("lstat.sy2", lstat("sy2", &st), &st);
        kv_res("symlink.existing", symlink("reg", "sy2"));
        kv_res("symlink.dangling", symlink("doesnotexist", "sy3"));
        st_res("lstat.sy3", lstat("sy3", &st), &st);
        st_res("stat.sy3", stat("sy3", &st), &st);
        kv_res("symlinkat.fdcwd", symlinkat("reg", AT_FDCWD, "sy4"));
        n = readlink("sy4", lb, sizeof lb - 1);
        if (n < 0)
            printf("readlink.sy4=errno:%s\n", errname(errno, eb, sizeof eb));
        else {
            lb[n] = '\0';
            printf("readlink.sy4=%s\n", lb);
        }
        int edfd = open("ents", O_RDONLY | O_DIRECTORY);
        kv_res("symlinkat.dirfd_open", edfd);
        if (edfd >= 0) {
            kv_res("symlinkat.relative",
                   symlinkat("target", edfd, "sy5"));
            n = readlinkat(edfd, "sy5", lb, sizeof lb - 1);
            if (n < 0)
                printf("readlinkat.sy5=errno:%s\n",
                       errname(errno, eb, sizeof eb));
            else {
                lb[n] = '\0';
                printf("readlinkat.sy5=%s\n", lb);
            }
            close(edfd);
        }

        struct stat h1st, h2st, h4st, h5st;
        kv_res("link.h2", link("h1", "h2"));
        int r1 = stat("h1", &h1st);
        int r2 = stat("h2", &h2st);
        kv_res("link.stat_h1", r1);
        kv_res("link.stat_h2", r2);
        if (r1 == 0 && r2 == 0) {
            printf("link.h1.nlink=%lu\n", (unsigned long)h1st.st_nlink);
            printf("link.h2.nlink=%lu\n", (unsigned long)h2st.st_nlink);
            printf("link.same_ino=%d\n",
                   (h1st.st_ino == h2st.st_ino &&
                    h1st.st_dev == h2st.st_dev) ? 1 : 0);
        }
        kv_res("link.existing", link("h1", "h2"));
        kv_res("link.missing", link("missing", "h3"));
        kv_res("link.dir", link("dir", "dirlink"));
        kv_res("linkat.h4", linkat(AT_FDCWD, "h1", AT_FDCWD, "h4", 0));
        int r4 = stat("h4", &h4st);
        kv_res("linkat.stat_h4", r4);
        if (r4 == 0 && r1 == 0) {
            printf("linkat.h4.nlink=%lu\n", (unsigned long)h4st.st_nlink);
            printf("linkat.same_ino=%d\n",
                   (h4st.st_ino == h1st.st_ino &&
                    h4st.st_dev == h1st.st_dev) ? 1 : 0);
        }
        int edfd2 = open("ents", O_RDONLY | O_DIRECTORY);
        if (edfd2 >= 0) {
            kv_res("linkat.relative",
                   linkat(edfd2, "a_file", AT_FDCWD, "h5", 0));
            int r5 = stat("h5", &h5st);
            kv_res("linkat.stat_h5", r5);
            if (r5 == 0)
                printf("linkat.h5.nlink=%lu\n",
                       (unsigned long)h5st.st_nlink);
            close(edfd2);
        }
    }

    /* ---- chmod / fchmod / fchmodat ---- */
    {
        kv_res("chmod.reg_0644", chmod("reg", 0644));
        st_res("stat.reg_chmod0644", stat("reg", &st), &st);
        kv_res("chmod.missing", chmod("missing", 0644));
        int fd = open("reg", O_RDONLY);
        kv_res("chmod.open_fd", fd);
        if (fd >= 0) {
            kv_res("fchmod.reg_0600", fchmod(fd, 0600));
            st_res("fstat.reg_fchmod0600", fstat(fd, &st), &st);
            close(fd);
        }
        kv_res("fchmod.badfd", fchmod(-1, 0600));
        kv_res("fchmodat.reg_0640", fchmodat(AT_FDCWD, "reg", 0640, 0));
        st_res("stat.reg_fchmodat0640", stat("reg", &st), &st);
        kv_res("fchmodat.missing",
               fchmodat(AT_FDCWD, "missing", 0640, 0));
        kv_res("chmod.symlink", chmod("sym", 0604));
        st_res("stat.sym_after_chmod", stat("sym", &st), &st);
        kv_res("chmod.restore", chmod("reg", 0640));
        st_res("stat.reg_restored", stat("reg", &st), &st);
    }

    /* ---- truncate / ftruncate ---- */
    {
        kv_res("truncate.reg_12", truncate("reg", 12));
        st_res("stat.reg_trunc12", stat("reg", &st), &st);
        int fd = open("reg", O_RDWR);
        kv_res("truncate.open_rw", fd);
        if (fd >= 0) {
            kv_res("ftruncate.reg_3", ftruncate(fd, 3));
            st_res("fstat.reg_ftrunc3", fstat(fd, &st), &st);
            close(fd);
        }
        int wfd = open("reg", O_WRONLY);
        kv_res("truncate.open_wronly", wfd);
        if (wfd >= 0) {
            kv_res("ftruncate.reg_grow7", ftruncate(wfd, 7));
            st_res("fstat.reg_ftrunc7", fstat(wfd, &st), &st);
            close(wfd);
        }
        kv_res("truncate.reg_0", truncate("reg", 0));
        st_res("stat.reg_trunc0", stat("reg", &st), &st);
        kv_res("truncate.missing", truncate("missing", 0));
        kv_res("truncate.negative", truncate("reg", -1));
        kv_res("ftruncate.badfd", ftruncate(-1, 0));
    }

    /* ---- dup / dup2 / dup3 ---- */
    {
        struct stat fst, dst;
        int fd = open("reg", O_RDONLY);
        kv_res("dup.open", fd);
        if (fd >= 0) {
            int r0 = fstat(fd, &fst);
            kv_res("dup.fstat_orig", r0);
            int d = dup(fd);
            kv_res("dup.dup", d);
            if (d >= 0) {
                int r1 = fstat(d, &dst);
                kv_res("dup.fstat_dup", r1);
                if (r0 == 0 && r1 == 0)
                    printf("dup.same_ino=%d\n",
                           (fst.st_ino == dst.st_ino &&
                            fst.st_dev == dst.st_dev) ? 1 : 0);
                close(d);
            }
            int r42 = dup2(fd, 42);
            printf("dup2.ret42=%d\n", r42 == 42 ? 1 : 0);
            if (r42 == 42) {
                int r2 = fstat(42, &dst);
                kv_res("dup2.fstat_42", r2);
                if (r0 == 0 && r2 == 0)
                    printf("dup2.same_ino=%d\n",
                           (fst.st_ino == dst.st_ino &&
                            fst.st_dev == dst.st_dev) ? 1 : 0);
                close(42);
            }
            int r43 = dup3(fd, 43, O_CLOEXEC);
            printf("dup3.ret43=%d\n", r43 == 43 ? 1 : 0);
            if (r43 == 43) {
                int fl = fcntl(43, F_GETFD);
                printf("dup3.cloexec=%d\n",
                       (fl >= 0 && (fl & FD_CLOEXEC)) ? 1 : 0);
                close(43);
            }
            int r44 = dup3(fd, 44, 0);
            printf("dup3.ret44=%d\n", r44 == 44 ? 1 : 0);
            if (r44 == 44) {
                int fl = fcntl(44, F_GETFD);
                printf("dup3.no_cloexec=%d\n",
                       (fl >= 0 && !(fl & FD_CLOEXEC)) ? 1 : 0);
                close(44);
            }
            int fl = fcntl(fd, F_GETFD);
            printf("dup.orig_cloexec=%d\n",
                   (fl >= 0 && (fl & FD_CLOEXEC)) ? 1 : 0);
            kv_res("dup3.same_fd", dup3(fd, fd, 0));
            int rself = dup2(fd, fd);
            printf("dup2.same_fd=%d\n", rself == fd ? 1 : 0);
            close(fd);
        }
        kv_res("dup.badold", dup(-1));
        kv_res("dup2.badold", dup2(-1, 45));
        kv_res("dup3.badold", dup3(-1, 45, 0));
    }

    /* ---- AF_UNIX: socketpair + pathname bind/listen/connect/accept4 ---- */
    {
        char pbuf[64];
        int sv[2];
        int rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        kv_res("unix.socketpair", rc);
        if (rc == 0) {
            ssize_t sn = send(sv[0], "sp", 2, 0);
            kv_res("unix.socketpair.send", (int)sn);
            memset(pbuf, 0, sizeof pbuf);
            ssize_t rn = recv(sv[1], pbuf, sizeof pbuf - 1, MSG_DONTWAIT);
            kv_res("unix.socketpair.recv", (int)rn);
            if (rn > 0) {
                pbuf[rn] = '\0';
                printf("unix.socketpair.payload=%s\n", pbuf);
            }
            close(sv[0]);
            close(sv[1]);
        }
        int dg[2];
        rc = socketpair(AF_UNIX, SOCK_DGRAM, 0, dg);
        kv_res("unix.socketpair_dgram", rc);
        if (rc == 0) {
            ssize_t sn = send(dg[0], "dg", 2, 0);
            kv_res("unix.socketpair_dgram.send", (int)sn);
            memset(pbuf, 0, sizeof pbuf);
            ssize_t rn = recv(dg[1], pbuf, sizeof pbuf - 1, MSG_DONTWAIT);
            kv_res("unix.socketpair_dgram.recv", (int)rn);
            if (rn > 0) {
                pbuf[rn] = '\0';
                printf("unix.socketpair_dgram.payload=%s\n", pbuf);
            }
            close(dg[0]);
            close(dg[1]);
        }

        struct sockaddr_un sa, from;
        socklen_t salen, olen;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof sa.sun_path, "ssock");
        salen = (socklen_t)sun_len(&sa);

        int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
        kv_res("unix.stream.socket", ls);
        if (ls >= 0) {
            kv_res("unix.stream.bind", bind(ls, (struct sockaddr *)&sa, salen));
            kv_res("unix.stream.listen", listen(ls, 4));
            memset(&from, 0, sizeof from);
            olen = sizeof from;
            rc = getsockname(ls, (struct sockaddr *)&from, &olen);
            kv_res("unix.stream.getsockname", rc);
            if (rc == 0) name_checks("unix.stream.getsockname", &from, olen);

            int early = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
            kv_res("unix.stream.accept4_empty", early);
            if (early >= 0) close(early);

            int cs = socket(AF_UNIX, SOCK_STREAM, 0);
            kv_res("unix.stream.client_socket", cs);
            if (cs >= 0) {
                kv_res("unix.stream.connect",
                       connect(cs, (struct sockaddr *)&sa, salen));
                struct pollfd pfd;
                pfd.fd = ls;
                pfd.events = POLLIN;
                pfd.revents = 0;
                int pr = 0, tries = 0;
                for (tries = 0; tries < 20; tries++) {
                    pr = poll(&pfd, 1, 100);
                    if (pr > 0) break;
                    if (pr < 0) break;
                }
                printf("unix.stream.poll_ready=%d\n", pr > 0 ? 1 : 0);
                if (pr > 0) {
                    struct sockaddr_un peer;
                    socklen_t plen = sizeof peer;
                    memset(&peer, 0, sizeof peer);
                    int acc = accept4(ls, (struct sockaddr *)&peer, &plen,
                                      SOCK_CLOEXEC);
                    kv_res("unix.stream.accept4", acc);
                    if (acc >= 0) {
                        int fl = fcntl(acc, F_GETFD);
                        printf("unix.stream.accept4_cloexec=%d\n",
                               (fl >= 0 && (fl & FD_CLOEXEC)) ? 1 : 0);
                    }
                    if (acc >= 0) {
                        struct sockaddr_un pn;
                        socklen_t pnlen = sizeof pn;
                        memset(&pn, 0, sizeof pn);
                        rc = getpeername(cs, (struct sockaddr *)&pn, &pnlen);
                        kv_res("unix.stream.getpeername", rc);
                        if (rc == 0)
                            name_checks("unix.stream.getpeername", &pn, pnlen);
                        ssize_t sn = send(cs, "ping", 4, 0);
                        kv_res("unix.stream.send", (int)sn);
                        memset(pbuf, 0, sizeof pbuf);
                        ssize_t rn = recv(acc, pbuf, sizeof pbuf - 1,
                                          MSG_DONTWAIT);
                        kv_res("unix.stream.recv", (int)rn);
                        if (rn > 0) {
                            pbuf[rn] = '\0';
                            printf("unix.stream.payload=%s\n", pbuf);
                        }
                        close(acc);
                    }
                    close(cs);
                }
            }
            close(ls);
            kv_res("unix.stream.unlink", unlink("ssock"));
        }
    }

    /* ---- AF_UNIX datagrams: sendto/recvfrom/sendmsg/recvmsg msg_name ---- */
    {
        char pbuf[64];
        struct sockaddr_un a1, a2;
        socklen_t l1, l2;
        memset(&a1, 0, sizeof a1);
        memset(&a2, 0, sizeof a2);
        a1.sun_family = AF_UNIX;
        a2.sun_family = AF_UNIX;
        snprintf(a1.sun_path, sizeof a1.sun_path, "dg_a");
        snprintf(a2.sun_path, sizeof a2.sun_path, "dg_b");
        l1 = (socklen_t)sun_len(&a1);
        l2 = (socklen_t)sun_len(&a2);
        int d1 = socket(AF_UNIX, SOCK_DGRAM, 0);
        int d2 = socket(AF_UNIX, SOCK_DGRAM, 0);
        kv_res("unix.dgram.sock1", d1);
        kv_res("unix.dgram.sock2", d2);
        if (d1 >= 0 && d2 >= 0) {
            kv_res("unix.dgram.bind1",
                   bind(d1, (struct sockaddr *)&a1, l1));
            kv_res("unix.dgram.bind2",
                   bind(d2, (struct sockaddr *)&a2, l2));
            struct sockaddr_un my;
            socklen_t mylen = sizeof my;
            memset(&my, 0, sizeof my);
            int rc = getsockname(d1, (struct sockaddr *)&my, &mylen);
            kv_res("unix.dgram.getsockname", rc);
            if (rc == 0) name_checks("unix.dgram.getsockname", &my, mylen);

            ssize_t sn = sendto(d1, "dgp", 3, 0, (struct sockaddr *)&a2, l2);
            kv_res("unix.dgram.sendto", (int)sn);
            memset(&my, 0, sizeof my);
            mylen = sizeof my;
            memset(pbuf, 0, sizeof pbuf);
            ssize_t rn = recvfrom(d2, pbuf, sizeof pbuf - 1, MSG_DONTWAIT,
                                  (struct sockaddr *)&my, &mylen);
            kv_res("unix.dgram.recvfrom", (int)rn);
            if (rn > 0) {
                pbuf[rn] = '\0';
                printf("unix.dgram.recvfrom.payload=%s\n", pbuf);
            }
            if (rn >= 0)
                name_checks("unix.dgram.recvfrom.msg_name", &my, mylen);

            char msg_buf[] = "msp";
            memset(pbuf, 0, sizeof pbuf);
            sn = sendmsg(d1, &(struct msghdr){ .msg_name = &a2,
                                               .msg_namelen = l2,
                                               .msg_iov = &(struct iovec){ msg_buf, 3 },
                                               .msg_iovlen = 1 },
                         0);
            kv_res("unix.dgram.sendmsg", (int)sn);
            memset(&my, 0, sizeof my);
            mylen = sizeof my;
            struct msghdr rmh;
            memset(&rmh, 0, sizeof rmh);
            struct iovec riov;
            riov.iov_base = pbuf;
            riov.iov_len = sizeof pbuf - 1;
            rmh.msg_name = &my;
            rmh.msg_namelen = sizeof my;
            rmh.msg_iov = &riov;
            rmh.msg_iovlen = 1;
            rn = recvmsg(d2, &rmh, MSG_DONTWAIT);
            kv_res("unix.dgram.recvmsg", (int)rn);
            if (rn > 0)
                printf("unix.dgram.recvmsg.payload=%.*s\n", (int)rn, pbuf);
            if (rn >= 0)
                name_checks("unix.dgram.recvmsg.msg_name", &my,
                            rmh.msg_namelen);
        }
        if (d1 >= 0) close(d1);
        if (d2 >= 0) close(d2);
        kv_res("unix.dgram.unlink_a", unlink("dg_a"));
        kv_res("unix.dgram.unlink_b", unlink("dg_b"));
    }

    printf("meta.done=1\n");
    fflush(stdout);
    return 0;
}
