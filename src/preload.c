#include "fp_config.h"
#include "fp_sys.h"

extern int *__errno_location(void) __attribute__((weak));
extern void *malloc(size_t) __attribute__((weak));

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

int openat(int dirfd, const char *path, int flags, ...) {
    unsigned int mode = 0;
    if ((flags & FP_O_CREAT) || (flags & FP_O_TMPFILE) == FP_O_TMPFILE) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return ret_int(fp_call(FP_NR_openat, dirfd, (long)path, flags, (long)mode, 0, 0));
}

int openat64(int dirfd, const char *path, int flags, ...) {
    unsigned int mode = 0;
    if ((flags & FP_O_CREAT) || (flags & FP_O_TMPFILE) == FP_O_TMPFILE) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return ret_int(fp_call(FP_NR_openat, dirfd, (long)path, flags, (long)mode, 0, 0));
}

int open(const char *path, int flags, ...) {
    unsigned int mode = 0;
    if ((flags & FP_O_CREAT) || (flags & FP_O_TMPFILE) == FP_O_TMPFILE) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return ret_int(fp_call(FP_NR_openat, FP_AT_FDCWD, (long)path, flags, (long)mode, 0, 0));
}

int open64(const char *path, int flags, ...) {
    unsigned int mode = 0;
    if ((flags & FP_O_CREAT) || (flags & FP_O_TMPFILE) == FP_O_TMPFILE) {
        __builtin_va_list ap;
        __builtin_va_start(ap, flags);
        mode = __builtin_va_arg(ap, unsigned int);
        __builtin_va_end(ap);
    }
    return ret_int(fp_call(FP_NR_openat, FP_AT_FDCWD, (long)path, flags, (long)mode, 0, 0));
}

int __open_2(const char *path, int flags) {
    return ret_int(fp_call(FP_NR_openat, FP_AT_FDCWD, (long)path, flags, 0, 0, 0));
}

int __open64_2(const char *path, int flags) {
    return ret_int(fp_call(FP_NR_openat, FP_AT_FDCWD, (long)path, flags, 0, 0, 0));
}

int __openat_2(int dirfd, const char *path, int flags) {
    return ret_int(fp_call(FP_NR_openat, dirfd, (long)path, flags, 0, 0, 0));
}

int __openat64_2(int dirfd, const char *path, int flags) {
    return ret_int(fp_call(FP_NR_openat, dirfd, (long)path, flags, 0, 0, 0));
}

int fstatat(int dirfd, const char *path, void *buf, int flags) {
    return ret_int(fp_call(FP_NR_newfstatat, dirfd, (long)path, (long)buf, flags, 0, 0));
}

int fstatat64(int dirfd, const char *path, void *buf, int flags) {
    return ret_int(fp_call(FP_NR_newfstatat, dirfd, (long)path, (long)buf, flags, 0, 0));
}

int stat(const char *path, void *buf) {
    return ret_int(fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path, (long)buf, 0, 0, 0));
}

int stat64(const char *path, void *buf) {
    return ret_int(fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path, (long)buf, 0, 0, 0));
}

int lstat(const char *path, void *buf) {
    return ret_int(fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path, (long)buf,
                           FP_AT_SYMLINK_NOFOLLOW, 0, 0));
}

int lstat64(const char *path, void *buf) {
    return ret_int(fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)path, (long)buf,
                           FP_AT_SYMLINK_NOFOLLOW, 0, 0));
}

int fstat(int fd, void *buf) {
    return ret_int(fp_call(FP_NR_fstat, fd, (long)buf, 0, 0, 0, 0));
}

int fstat64(int fd, void *buf) {
    return ret_int(fp_call(FP_NR_fstat, fd, (long)buf, 0, 0, 0, 0));
}

int __fxstatat(int ver, int dirfd, const char *path, void *buf, int flags) {
    if (ver != 0) return set_err_int(FP_EINVAL);
    return fstatat(dirfd, path, buf, flags);
}

int __fxstatat64(int ver, int dirfd, const char *path, void *buf, int flags) {
    if (ver != 0) return set_err_int(FP_EINVAL);
    return fstatat(dirfd, path, buf, flags);
}

int __xstat(int ver, const char *path, void *buf) {
    if (ver != 0) return set_err_int(FP_EINVAL);
    return stat(path, buf);
}

int __xstat64(int ver, const char *path, void *buf) {
    if (ver != 0) return set_err_int(FP_EINVAL);
    return stat(path, buf);
}

int __lxstat(int ver, const char *path, void *buf) {
    if (ver != 0) return set_err_int(FP_EINVAL);
    return lstat(path, buf);
}

int __lxstat64(int ver, const char *path, void *buf) {
    if (ver != 0) return set_err_int(FP_EINVAL);
    return lstat(path, buf);
}

int statx(int dirfd, const char *path, int flags, unsigned int mask, void *buf) {
    return ret_int(fp_call(FP_NR_statx, dirfd, (long)path, flags, (long)mask, (long)buf, 0));
}

int access(const char *path, int mode) {
    return ret_int(fp_call(FP_NR_faccessat, FP_AT_FDCWD, (long)path, mode, 0, 0, 0));
}

int faccessat(int dirfd, const char *path, int mode, int flags) {
    if (flags == 0)
        return ret_int(fp_call(FP_NR_faccessat, dirfd, (long)path, mode, 0, 0, 0));
    return ret_int(fp_call(FP_NR_faccessat2, dirfd, (long)path, mode, flags, 0, 0));
}

long readlinkat(int dirfd, const char *path, char *buf, size_t bufsz) {
    return ret_long(fp_call(FP_NR_readlinkat, dirfd, (long)path, (long)buf, (long)bufsz, 0, 0));
}

long readlink(const char *path, char *buf, size_t bufsz) {
    return ret_long(fp_call(FP_NR_readlinkat, FP_AT_FDCWD, (long)path, (long)buf, (long)bufsz, 0, 0));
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

int chdir(const char *path) {
    return ret_int(fp_call(FP_NR_chdir, (long)path, 0, 0, 0, 0, 0));
}

int fchdir(int fd) {
    return ret_int(fp_call(FP_NR_fchdir, fd, 0, 0, 0, 0, 0));
}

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

int chmod(const char *path, unsigned int mode) {
    return ret_int(fp_call(FP_NR_fchmodat, FP_AT_FDCWD, (long)path, (long)mode, 0, 0, 0));
}

int fchmodat(int dirfd, const char *path, unsigned int mode, int flags) {
    if (flags == 0)
        return ret_int(fp_call(FP_NR_fchmodat, dirfd, (long)path, (long)mode, 0, 0, 0));
    return ret_int(fp_call(FP_NR_fchmodat2, dirfd, (long)path, (long)mode, flags, 0, 0));
}

int chown(const char *path, unsigned int owner, unsigned int group) {
    return ret_int(fp_call(FP_NR_fchownat, FP_AT_FDCWD, (long)path, owner, group, 0, 0));
}

int lchown(const char *path, unsigned int owner, unsigned int group) {
    return ret_int(fp_call(FP_NR_fchownat, FP_AT_FDCWD, (long)path, owner, group,
                           FP_AT_SYMLINK_NOFOLLOW, 0));
}

int fchownat(int dirfd, const char *path, unsigned int owner, unsigned int group, int flags) {
    return ret_int(fp_call(FP_NR_fchownat, dirfd, (long)path, owner, group, flags, 0));
}

int fchown(int fd, unsigned int owner, unsigned int group) {
    return ret_int(fp_call(FP_NR_fchown, fd, owner, group, 0, 0, 0));
}

int utimensat(int dirfd, const char *path, const void *times, int flags) {
    return ret_int(fp_call(FP_NR_utimensat, dirfd, (long)path, (long)times, flags, 0, 0));
}

int truncate(const char *path, long length) {
    return ret_int(fp_call(FP_NR_truncate, (long)path, length, 0, 0, 0, 0));
}

int truncate64(const char *path, long length) {
    return ret_int(fp_call(FP_NR_truncate, (long)path, length, 0, 0, 0, 0));
}

int statfs(const char *path, void *buf) {
    return ret_int(fp_call(FP_NR_statfs, (long)path, (long)buf, 0, 0, 0, 0));
}

int statfs64(const char *path, void *buf) {
    return ret_int(fp_call(FP_NR_statfs, (long)path, (long)buf, 0, 0, 0, 0));
}

unsigned int getuid(void)  { return (unsigned int)fp_call(FP_NR_getuid, 0, 0, 0, 0, 0, 0); }
unsigned int geteuid(void) { return (unsigned int)fp_call(FP_NR_geteuid, 0, 0, 0, 0, 0, 0); }
unsigned int getgid(void)  { return (unsigned int)fp_call(FP_NR_getgid, 0, 0, 0, 0, 0, 0); }
unsigned int getegid(void) { return (unsigned int)fp_call(FP_NR_getegid, 0, 0, 0, 0, 0, 0); }

int uname(void *buf) {
    return ret_int(fp_call(FP_NR_uname, (long)buf, 0, 0, 0, 0, 0));
}
