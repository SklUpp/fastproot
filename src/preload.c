#include "fp_config.h"
#include "fp_sys.h"

extern int *__errno_location(void) __attribute__((weak));
extern void *malloc(size_t) __attribute__((weak));
extern void __chk_fail(void) __attribute__((weak));

typedef long (*fp_dispatch_fn)(long a0, long a1, long a2, long a3, long a4, long a5, long nr);

static inline long fp_call(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    fp_dispatch_fn fn = (fp_dispatch_fn)(uintptr_t)(FP_GATE_ADDR + FP_GATE_DISPATCH_OFF);
    return fn(a0, a1, a2, a3, a4, a5, nr);
}

static inline int ret_int(long r) {
    if (r < 0 && r >= -4095L) {
        if (__errno_location) {
            int *ep = __errno_location();
            if (ep) *ep = (int)(-r);
        }
        return -1;
    }
    return (int)r;
}

static inline long ret_long(long r) {
    if (r < 0 && r >= -4095L) {
        if (__errno_location) {
            int *ep = __errno_location();
            if (ep) *ep = (int)(-r);
        }
        return -1;
    }
    return r;
}

static inline int set_err_int(int e) {
    if (__errno_location) {
        int *ep = __errno_location();
        if (ep) *ep = e;
    }
    return -1;
}

/* ---------- shared dispatch helpers ---------- */

static inline int open_host(int dirfd, const char *path, int flags, unsigned int mode) {
    return ret_int(fp_call(FP_NR_openat, dirfd, (long)path, flags, (long)mode, 0, 0));
}

static unsigned int open_mode(int flags, __builtin_va_list *ap) {
    if ((flags & FP_O_CREAT) || (flags & FP_O_TMPFILE) == FP_O_TMPFILE)
        return __builtin_va_arg(*ap, unsigned int);
    return 0;
}

static inline int statat_host(int dirfd, const char *path, void *buf, int flags) {
    return ret_int(fp_call(FP_NR_newfstatat, dirfd, (long)path, (long)buf, flags, 0, 0));
}

static inline int fstat_host(int fd, void *buf) {
    return ret_int(fp_call(FP_NR_fstat, fd, (long)buf, 0, 0, 0, 0));
}

static inline int chownat_host(int dirfd, const char *path, unsigned int owner,
                               unsigned int group, int flags) {
    return ret_int(fp_call(FP_NR_fchownat, dirfd, (long)path, owner, group, flags, 0));
}

static inline int truncate_host(const char *path, long length) {
    return ret_int(fp_call(FP_NR_truncate, (long)path, length, 0, 0, 0, 0));
}

static inline int statfs_host(const char *path, void *buf) {
    return ret_int(fp_call(FP_NR_statfs, (long)path, (long)buf, 0, 0, 0, 0));
}

static inline int dup3_host(int oldfd, int newfd, int flags) {
    return ret_int(fp_call(FP_NR_dup3, oldfd, newfd, flags, 0, 0, 0));
}

static int fortify_ok(size_t len, size_t buflen) {
    if (len <= buflen) return 1;
    if (__chk_fail) __chk_fail();
    set_err_int(FP_EINVAL);
    return 0;
}

/* ---------- open family ---------- */

int openat(int dirfd, const char *path, int flags, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, flags);
    unsigned int mode = open_mode(flags, &ap);
    __builtin_va_end(ap);
    return open_host(dirfd, path, flags, mode);
}

int openat2(int dirfd, const char *path, const void *how, size_t size) {
    return ret_int(fp_call(FP_NR_openat2, dirfd, (long)path, (long)how,
                           (long)size, 0, 0));
}

int openat64(int dirfd, const char *path, int flags, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, flags);
    unsigned int mode = open_mode(flags, &ap);
    __builtin_va_end(ap);
    return open_host(dirfd, path, flags, mode);
}

int open(const char *path, int flags, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, flags);
    unsigned int mode = open_mode(flags, &ap);
    __builtin_va_end(ap);
    return open_host(FP_AT_FDCWD, path, flags, mode);
}

int open64(const char *path, int flags, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, flags);
    unsigned int mode = open_mode(flags, &ap);
    __builtin_va_end(ap);
    return open_host(FP_AT_FDCWD, path, flags, mode);
}

int creat(const char *path, unsigned int mode) {
    return open_host(FP_AT_FDCWD, path, FP_O_WRONLY | FP_O_CREAT | FP_O_TRUNC, mode);
}

int creat64(const char *path, unsigned int mode) {
    return open_host(FP_AT_FDCWD, path, FP_O_WRONLY | FP_O_CREAT | FP_O_TRUNC, mode);
}

int __open_2(const char *path, int flags) {
    return open_host(FP_AT_FDCWD, path, flags, 0);
}

int __open64_2(const char *path, int flags) {
    return open_host(FP_AT_FDCWD, path, flags, 0);
}

int __openat_2(int dirfd, const char *path, int flags) {
    return open_host(dirfd, path, flags, 0);
}

int __openat64_2(int dirfd, const char *path, int flags) {
    return open_host(dirfd, path, flags, 0);
}

/* ---------- stat family ---------- */

int fstatat(int dirfd, const char *path, void *buf, int flags) {
    return statat_host(dirfd, path, buf, flags);
}

int fstatat64(int dirfd, const char *path, void *buf, int flags) {
    return statat_host(dirfd, path, buf, flags);
}

int stat(const char *path, void *buf) {
    return statat_host(FP_AT_FDCWD, path, buf, 0);
}

int stat64(const char *path, void *buf) {
    return statat_host(FP_AT_FDCWD, path, buf, 0);
}

int lstat(const char *path, void *buf) {
    return statat_host(FP_AT_FDCWD, path, buf, FP_AT_SYMLINK_NOFOLLOW);
}

int lstat64(const char *path, void *buf) {
    return statat_host(FP_AT_FDCWD, path, buf, FP_AT_SYMLINK_NOFOLLOW);
}

int fstat(int fd, void *buf) {
    return fstat_host(fd, buf);
}

int fstat64(int fd, void *buf) {
    return fstat_host(fd, buf);
}

static inline int stat_ver_ok(int ver) {
    return (ver == 0) ? 0 : set_err_int(FP_EINVAL);
}

int __fxstatat(int ver, int dirfd, const char *path, void *buf, int flags) {
    if (stat_ver_ok(ver)) return -1;
    return statat_host(dirfd, path, buf, flags);
}

int __fxstatat64(int ver, int dirfd, const char *path, void *buf, int flags) {
    if (stat_ver_ok(ver)) return -1;
    return statat_host(dirfd, path, buf, flags);
}

int __xstat(int ver, const char *path, void *buf) {
    if (stat_ver_ok(ver)) return -1;
    return statat_host(FP_AT_FDCWD, path, buf, 0);
}

int __xstat64(int ver, const char *path, void *buf) {
    if (stat_ver_ok(ver)) return -1;
    return statat_host(FP_AT_FDCWD, path, buf, 0);
}

int __lxstat(int ver, const char *path, void *buf) {
    if (stat_ver_ok(ver)) return -1;
    return statat_host(FP_AT_FDCWD, path, buf, FP_AT_SYMLINK_NOFOLLOW);
}

int __lxstat64(int ver, const char *path, void *buf) {
    if (stat_ver_ok(ver)) return -1;
    return statat_host(FP_AT_FDCWD, path, buf, FP_AT_SYMLINK_NOFOLLOW);
}

int statx(int dirfd, const char *path, int flags, unsigned int mask, void *buf) {
    return ret_int(fp_call(FP_NR_statx, dirfd, (long)path, flags, (long)mask, (long)buf, 0));
}

/* ---------- access / links / cwd ---------- */

int access(const char *path, int mode) {
    return ret_int(fp_call(FP_NR_faccessat, FP_AT_FDCWD, (long)path, mode, 0, 0, 0));
}

int faccessat(int dirfd, const char *path, int mode, int flags) {
    if (flags == 0)
        return ret_int(fp_call(FP_NR_faccessat, dirfd, (long)path, mode, 0, 0, 0));
    return ret_int(fp_call(FP_NR_faccessat2, dirfd, (long)path, mode, flags, 0, 0));
}

int faccessat2(int dirfd, const char *path, int mode, int flags) {
    return ret_int(fp_call(FP_NR_faccessat2, dirfd, (long)path, mode, flags, 0, 0));
}

long readlinkat(int dirfd, const char *path, char *buf, size_t bufsz) {
    return ret_long(fp_call(FP_NR_readlinkat, dirfd, (long)path, (long)buf, (long)bufsz, 0, 0));
}

long readlink(const char *path, char *buf, size_t bufsz) {
    return ret_long(fp_call(FP_NR_readlinkat, FP_AT_FDCWD, (long)path, (long)buf, (long)bufsz, 0, 0));
}

long __readlink_chk(const char *path, char *buf, size_t len, size_t buflen) {
    if (!fortify_ok(len, buflen)) return -1;
    return readlink(path, buf, len);
}

long __readlinkat_chk(int dirfd, const char *path, char *buf, size_t len, size_t buflen) {
    if (!fortify_ok(len, buflen)) return -1;
    return readlinkat(dirfd, path, buf, len);
}

char *getcwd(char *buf, size_t size) {
    if (buf) {
        long r = fp_call(FP_NR_getcwd, (long)buf, (long)size, 0, 0, 0, 0);
        if (r < 0) {
            ret_int(r);
            return NULL;
        }
        return buf;
    }
    char tmp[FP_PATH_MAX];
    long r = fp_call(FP_NR_getcwd, (long)tmp, sizeof(tmp), 0, 0, 0, 0);
    if (r <= 0) {
        ret_int(r < 0 ? r : -FP_ERANGE);
        return NULL;
    }
    size_t len = (size_t)r;
    if (size != 0 && size < len) {
        set_err_int(FP_ERANGE);
        return NULL;
    }
    size_t alloc_sz = size ? size : len;
    char *out = malloc ? (char *)malloc(alloc_sz) : NULL;
    if (!out) {
        set_err_int(FP_ENOMEM);
        return NULL;
    }
    fp_memcpy(out, tmp, len);
    return out;
}

char *__getcwd_chk(char *buf, size_t size, size_t buflen) {
    if (!fortify_ok(size, buflen)) return NULL;
    return getcwd(buf, size);
}

int chdir(const char *path) {
    return ret_int(fp_call(FP_NR_chdir, (long)path, 0, 0, 0, 0, 0));
}

int fchdir(int fd) {
    return ret_int(fp_call(FP_NR_fchdir, fd, 0, 0, 0, 0, 0));
}

int chroot(const char *path) {
    return ret_int(fp_call(FP_NR_chroot, (long)path, 0, 0, 0, 0, 0));
}

/* ---------- directory and namespace mutation ---------- */

int mkdir(const char *path, unsigned int mode) {
    return ret_int(fp_call(FP_NR_mkdirat, FP_AT_FDCWD, (long)path, (long)mode, 0, 0, 0));
}

int mkdirat(int dirfd, const char *path, unsigned int mode) {
    return ret_int(fp_call(FP_NR_mkdirat, dirfd, (long)path, (long)mode, 0, 0, 0));
}

int rmdir(const char *path) {
    return ret_int(fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, FP_AT_REMOVEDIR, 0, 0, 0));
}

int unlink(const char *path) {
    return ret_int(fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0));
}

int unlinkat(int dirfd, const char *path, int flags) {
    return ret_int(fp_call(FP_NR_unlinkat, dirfd, (long)path, flags, 0, 0, 0));
}

int rename(const char *oldpath, const char *newpath) {
    return ret_int(fp_call(FP_NR_renameat, FP_AT_FDCWD, (long)oldpath,
                           FP_AT_FDCWD, (long)newpath, 0, 0));
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    return ret_int(fp_call(FP_NR_renameat, olddirfd, (long)oldpath,
                           newdirfd, (long)newpath, 0, 0));
}

int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    return ret_int(fp_call(FP_NR_renameat2, olddirfd, (long)oldpath,
                           newdirfd, (long)newpath, (long)flags, 0));
}

int symlink(const char *target, const char *linkpath) {
    return ret_int(fp_call(FP_NR_symlinkat, (long)target, FP_AT_FDCWD, (long)linkpath, 0, 0, 0));
}

int symlinkat(const char *target, int newdirfd, const char *linkpath) {
    return ret_int(fp_call(FP_NR_symlinkat, (long)target, newdirfd, (long)linkpath, 0, 0, 0));
}

int link(const char *oldpath, const char *newpath) {
    return ret_int(fp_call(FP_NR_linkat, FP_AT_FDCWD, (long)oldpath,
                           FP_AT_FDCWD, (long)newpath, 0, 0));
}

int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    return ret_int(fp_call(FP_NR_linkat, olddirfd, (long)oldpath,
                           newdirfd, (long)newpath, flags, 0));
}

int mknod(const char *path, unsigned int mode, unsigned long dev) {
    return ret_int(fp_call(FP_NR_mknodat, FP_AT_FDCWD, (long)path, (long)mode, (long)dev, 0, 0));
}

int mknodat(int dirfd, const char *path, unsigned int mode, unsigned long dev) {
    return ret_int(fp_call(FP_NR_mknodat, dirfd, (long)path, (long)mode, (long)dev, 0, 0));
}

/* ---------- metadata ---------- */

int chmod(const char *path, unsigned int mode) {
    return ret_int(fp_call(FP_NR_fchmodat, FP_AT_FDCWD, (long)path, (long)mode, 0, 0, 0));
}

int fchmodat(int dirfd, const char *path, unsigned int mode, int flags) {
    if (flags == 0)
        return ret_int(fp_call(FP_NR_fchmodat, dirfd, (long)path, (long)mode, 0, 0, 0));
    return ret_int(fp_call(FP_NR_fchmodat2, dirfd, (long)path, (long)mode, flags, 0, 0));
}

int fchmodat2(int dirfd, const char *path, unsigned int mode, int flags) {
    return ret_int(fp_call(FP_NR_fchmodat2, dirfd, (long)path, (long)mode, flags, 0, 0));
}

int chown(const char *path, unsigned int owner, unsigned int group) {
    return chownat_host(FP_AT_FDCWD, path, owner, group, 0);
}

int lchown(const char *path, unsigned int owner, unsigned int group) {
    return chownat_host(FP_AT_FDCWD, path, owner, group, FP_AT_SYMLINK_NOFOLLOW);
}

int fchownat(int dirfd, const char *path, unsigned int owner, unsigned int group, int flags) {
    return chownat_host(dirfd, path, owner, group, flags);
}

int fchown(int fd, unsigned int owner, unsigned int group) {
    return ret_int(fp_call(FP_NR_fchown, fd, owner, group, 0, 0, 0));
}

int utimensat(int dirfd, const char *path, const void *times, int flags) {
    return ret_int(fp_call(FP_NR_utimensat, dirfd, (long)path, (long)times, flags, 0, 0));
}

int truncate(const char *path, long length) {
    return truncate_host(path, length);
}

int truncate64(const char *path, long length) {
    return truncate_host(path, length);
}

int ftruncate(int fd, long length) {
    return ret_int(fp_call(FP_NR_ftruncate, fd, length, 0, 0, 0, 0));
}

int ftruncate64(int fd, long length) {
    return ret_int(fp_call(FP_NR_ftruncate, fd, length, 0, 0, 0, 0));
}

long getdents64(int fd, void *buf, size_t len) {
    return ret_long(fp_call(FP_NR_getdents64, fd, (long)buf, (long)len, 0, 0, 0));
}

int statfs(const char *path, void *buf) {
    return statfs_host(path, buf);
}

int statfs64(const char *path, void *buf) {
    return statfs_host(path, buf);
}

/* ---------- descriptors ---------- */

int dup(int fd) {
    return ret_int(fp_call(FP_NR_dup, fd, 0, 0, 0, 0, 0));
}

int dup3(int oldfd, int newfd, int flags) {
    return dup3_host(oldfd, newfd, flags);
}

int fchmod(int fd, unsigned int mode) {
    return ret_int(fp_call(FP_NR_fchmod, fd, (long)mode, 0, 0, 0, 0));
}

/* Cancellation note: the blocking wrappers in this file (open family,
 * accept family, connect, send and recv families) dispatch straight
 * through the gate and hence do
 * not observe pthread cancellation points like the libc originals -- a
 * cancelled thread remains in the trapped syscall until it returns.
 * (See LIMITATIONS.md.) */
int dup2(int oldfd, int newfd) {
    if (oldfd == newfd) {
        long r = fp_call(FP_NR_fcntl, oldfd, FP_F_GETFD, 0, 0, 0, 0);
        if (r < 0) return ret_int(r);
        return newfd;
    }
    return dup3_host(oldfd, newfd, 0);
}

/* ---------- sockets ---------- */

int bind(int fd, const void *addr, unsigned int len) {
    return ret_int(fp_call(FP_NR_bind, fd, (long)addr, (long)len, 0, 0, 0));
}

int connect(int fd, const void *addr, unsigned int len) {
    return ret_int(fp_call(FP_NR_connect, fd, (long)addr, (long)len, 0, 0, 0));
}

int getsockname(int fd, void *addr, unsigned int *len) {
    return ret_int(fp_call(FP_NR_getsockname, fd, (long)addr, (long)len, 0, 0, 0));
}

int getpeername(int fd, void *addr, unsigned int *len) {
    return ret_int(fp_call(FP_NR_getpeername, fd, (long)addr, (long)len, 0, 0, 0));
}

long sendto(int fd, const void *buf, size_t len, int flags,
            const void *addr, unsigned int addrlen) {
    return ret_long(fp_call(FP_NR_sendto, fd, (long)buf, (long)len, flags, (long)addr, (long)addrlen));
}

long sendmsg(int fd, const void *msg, int flags) {
    return ret_long(fp_call(FP_NR_sendmsg, fd, (long)msg, flags, 0, 0, 0));
}

long recvmsg(int fd, void *msg, int flags) {
    return ret_long(fp_call(FP_NR_recvmsg, fd, (long)msg, flags, 0, 0, 0));
}

long recvfrom(int fd, void *buf, size_t len, int flags, void *addr, unsigned int *addrlen) {
    return ret_long(fp_call(FP_NR_recvfrom, fd, (long)buf, (long)len, flags, (long)addr, (long)addrlen));
}
int sendmmsg(int fd, void *msgvec, unsigned int vlen, int flags) {
    return ret_int(fp_call(FP_NR_sendmmsg, fd, (long)msgvec, (long)vlen, flags, 0, 0));
}

int recvmmsg(int fd, void *msgvec, unsigned int vlen, int flags, void *timeout) {
    return ret_int(fp_call(FP_NR_recvmmsg, fd, (long)msgvec, (long)vlen, flags, (long)timeout, 0));
}

int accept(int fd, void *addr, unsigned int *len) {
    return ret_int(fp_call(FP_NR_accept, fd, (long)addr, (long)len, 0, 0, 0));
}

int accept4(int fd, void *addr, unsigned int *len, int flags) {
    return ret_int(fp_call(FP_NR_accept4, fd, (long)addr, (long)len, flags, 0, 0));
}

/* ---------- xattrs ---------- */

long getxattr(const char *path, const char *name, void *value, size_t size) {
    return ret_long(fp_call(FP_NR_getxattr, (long)path, (long)name, (long)value, (long)size, 0, 0));
}

long lgetxattr(const char *path, const char *name, void *value, size_t size) {
    return ret_long(fp_call(FP_NR_lgetxattr, (long)path, (long)name, (long)value, (long)size, 0, 0));
}

int setxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
    return ret_int(fp_call(FP_NR_setxattr, (long)path, (long)name, (long)value, (long)size, flags, 0));
}

int lsetxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
    return ret_int(fp_call(FP_NR_lsetxattr, (long)path, (long)name, (long)value, (long)size, flags, 0));
}

long listxattr(const char *path, char *list, size_t size) {
    return ret_long(fp_call(FP_NR_listxattr, (long)path, (long)list, (long)size, 0, 0, 0));
}

long llistxattr(const char *path, char *list, size_t size) {
    return ret_long(fp_call(FP_NR_llistxattr, (long)path, (long)list, (long)size, 0, 0, 0));
}

int removexattr(const char *path, const char *name) {
    return ret_int(fp_call(FP_NR_removexattr, (long)path, (long)name, 0, 0, 0, 0));
}

int lremovexattr(const char *path, const char *name) {
    return ret_int(fp_call(FP_NR_lremovexattr, (long)path, (long)name, 0, 0, 0, 0));
}
int fsetxattr(int fd, const char *name, const void *value, size_t size, int flags) {
    return ret_int(fp_call(FP_NR_fsetxattr, fd, (long)name, (long)value, (long)size, flags, 0));
}

int fremovexattr(int fd, const char *name) {
    return ret_int(fp_call(FP_NR_fremovexattr, fd, (long)name, 0, 0, 0, 0));
}

/* ---------- misc ---------- */

int inotify_add_watch(int fd, const char *path, unsigned int mask) {
    return ret_int(fp_call(FP_NR_inotify_add_watch, fd, (long)path, (long)mask, 0, 0, 0));
}

int prctl(int option, unsigned long a1, unsigned long a2, unsigned long a3, unsigned long a4) {
    return ret_int(fp_call(FP_NR_prctl, option, (long)a1, (long)a2, (long)a3, (long)a4, 0));
}

unsigned int getuid(void)  { return (unsigned int)fp_call(FP_NR_getuid, 0, 0, 0, 0, 0, 0); }
unsigned int geteuid(void) { return (unsigned int)fp_call(FP_NR_geteuid, 0, 0, 0, 0, 0, 0); }
unsigned int getgid(void)  { return (unsigned int)fp_call(FP_NR_getgid, 0, 0, 0, 0, 0, 0); }
unsigned int getegid(void) { return (unsigned int)fp_call(FP_NR_getegid, 0, 0, 0, 0, 0, 0); }

int uname(void *buf) {
    return ret_int(fp_call(FP_NR_uname, (long)buf, 0, 0, 0, 0, 0));
}
