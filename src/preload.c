#include "fp_config.h"
#include "fp_sys.h"
#include "fp_preload_internal.h"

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

/* ---------- mmap with --wx-so-fallback (W6.5, ADR 0011) ---------- */

/* Preload exports its own mmap so an ld.so file-backed PROT_EXEC mapping
 * that the host refuses (W^X / execmod) can degrade to the anonymous-copy
 * path: map an anonymous read/write reservation at the requested address,
 * pread the file window directly into it, flush the I-cache, then mprotect
 * to the requested protections.  Only active under __FP_WXSO=1 (loader
 * adds it to the guest env only when --wx-so-fallback is set); otherwise
 * every call forwards untouched.  ld.so's own internal syscalls bypass the
 * PLT, so mmap interception covers guest code paths that call mmap/mmap64
 * through the dynamic symbol table. */
extern char **environ;

static int g_wxso_state; /* 0 unknown, 1 on, 2 off */
static int wxso_enabled(void) {
    int st = __atomic_load_n(&g_wxso_state, __ATOMIC_ACQUIRE);
    if (st) return st == 1;
    st = 2;
    if (environ) {
        for (char **e = environ; *e; e++) {
            if ((*e)[0] == '_' && (*e)[1] == '_' && (*e)[2] == 'F' &&
                (*e)[3] == 'P' && (*e)[4] == '_' && (*e)[5] == 'W' &&
                (*e)[6] == 'X' && (*e)[7] == 'S' && (*e)[8] == 'O' &&
                (*e)[9] == '=' && (*e)[10] == '1' && (*e)[11] == '\0') {
                st = 1;
                break;
            }
        }
    }
    __atomic_store_n(&g_wxso_state, st, __ATOMIC_RELEASE);
    return st == 1;
}

static void *ret_ptr(long r) {
    if (r < 0 && r >= -4095L) {
        if (__errno_location) {
            int *ep = __errno_location();
            if (ep) *ep = (int)(-r);
        }
        return (void *)(uintptr_t)-1;
    }
    return (void *)(uintptr_t)r;
}

static uintptr_t preload_ctr_line(unsigned shift) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uintptr_t line = 4ULL << ((ctr >> shift) & 0xfULL);
    /* Pre-4.6 kernels do not emulate CTR_EL0 across big.LITTLE cores; a
     * 64-byte report from one core could skip lines on a 32-byte core, so
     * never step more than 32 bytes per maintenance instruction. */
    if (!line || (line & (line - 1)) != 0 || line > 32)
        line = 32;
    return line;
}

static void preload_clear_cache(void *start, void *end) {
    /* Mirror loader.c __clear_cache: CTR_EL0 IminLine is bits [3:0],
     * DminLine is bits [19:16] (words); flush data to PoU, barrier, then
     * invalidate each I-cache line and synchronize. */
    uintptr_t dline = preload_ctr_line(16);
    uintptr_t iline = preload_ctr_line(0);
    uintptr_t s = (uintptr_t)start & ~(dline - 1) & ~(iline - 1);
    uintptr_t e = (uintptr_t)end;
    for (uintptr_t p = s; p < e; p += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (uintptr_t p = s; p < e; p += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

static void wxso_discard(long base, size_t len, int flags) {
    /* Under MAP_FIXED the caller owned the range (often a PROT_NONE
     * reservation): restore PROT_NONE instead of unmapping a foreign
     * range.  Other flags created a fresh mapping we own and can unmap. */
    if (flags & FP_MAP_FIXED)
        (void)raw_sc(FP_NR_mprotect, base, (long)len, FP_PROT_NONE, 0, 0, 0);
    else
        (void)raw_sc(FP_NR_munmap, base, (long)len, 0, 0, 0, 0);
}

void *mmap(void *addr, size_t len, int prot, int flags, int fd, long offset) {
    long r = raw_sc(FP_NR_mmap, (long)addr, (long)len, (long)prot,
                    (long)flags, (long)fd, (long)offset);
    if (!((r == -FP_EACCES || r == -FP_EPERM) && wxso_enabled() &&
          fd >= 0 && len > 0 && (prot & FP_PROT_EXEC) &&
          !(flags & (FP_MAP_ANONYMOUS | FP_MAP_SHARED))))
        return ret_ptr(r);
    /* Fallback (ADR 0011 copy path): anonymous read/write reservation
     * preserving FIXED/FIXED_NOREPLACE, direct pread into the mapping (EOF
     * tail stays zero), I-cache maintenance, then requested prot. */
    long aflags = FP_MAP_PRIVATE | FP_MAP_ANONYMOUS |
                  ((long)flags & (FP_MAP_FIXED | FP_MAP_FIXED_NOREPLACE));
    long base = raw_sc(FP_NR_mmap, (long)addr, (long)len,
                       FP_PROT_READ | FP_PROT_WRITE, aflags, -1, 0);
    if (base < 0 && base >= -4095L) return ret_ptr(base);
    size_t done = 0;
    while (done < len) {
        long n = raw_sc(FP_NR_pread64, (long)fd,
                        base + (long)done, (long)(len - done),
                        offset + (long)done, 0, 0);
        if (n == -FP_EINTR) continue;
        if (n == 0) break;
        if (n < 0) {
            wxso_discard(base, len, flags);
            return ret_ptr(n);
        }
        done += (size_t)n;
    }
    if (prot & FP_PROT_EXEC)
        preload_clear_cache((void *)(uintptr_t)base,
                            (void *)(uintptr_t)(base + (long)len));
    long mr = raw_sc(FP_NR_mprotect, base, (long)len, (long)prot, 0, 0, 0);
    if (mr < 0) {
        wxso_discard(base, len, flags);
        return ret_ptr(mr);
    }
    return (void *)(uintptr_t)base;
}

void *mmap64(void *addr, size_t len, int prot, int flags, int fd, long offset)
    __attribute__((weak, alias("mmap")));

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
    if (!addr) {
        /* Connected-socket sendto carries no sockaddr to rewrite: use the
         * raw gate stub (mov x8,x6; svc #0) instead of the full trap
         * dispatcher that every fp_call goes through. */
        fp_dispatch_fn raw = (fp_dispatch_fn)(uintptr_t)FP_GATE_ADDR;
        return ret_long(raw(fd, (long)buf, (long)len, flags, 0, (long)addrlen,
                            FP_NR_sendto));
    }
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
