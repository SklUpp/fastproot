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

/* Tier-0 syscalls never need path/credential translation: enter the raw
 * gate stub directly (mov x8,x6; svc #0) and skip dispatch_syscall. */
static inline long raw_sc(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    fp_dispatch_fn raw = (fp_dispatch_fn)(uintptr_t)FP_GATE_ADDR;
    return raw(a0, a1, a2, a3, a4, a5, nr);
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

/* ---------- SysV shared memory (ADR 0010) ----------
 * File-backed emulation for guests whose libc links shmget/shmat/shmdt/
 * shmctl (PostgreSQL, X11 MIT-SHM).  Everything lives under the guest's
 * /dev/shm view, which the loader translates to g_cfg->shm_dir/.fp-sysv-<id>
 * (or the user's explicit /dev/shm bind).  Each call goes through the gate
 * so path translation and the runtime temp directory are honoured; no host
 * SysV IPC syscall is ever issued (Android's seccomp kills those).
 *
 * Limits (documented in ADR 0010): 64 live segments and 128 attachments per
 * process; requested attach addresses are ignored; permissions are recorded
 * in IPC_STAT but only 0600 host-file access is enforced; SHM_LOCK,
 * SHM_INFO/IPC_INFO and key collisions modulo 2^31 are unsupported. */
#define FP_SHM_IPC_CREAT   01000
#define FP_SHM_IPC_EXCL    02000
#define FP_SHM_IPC_RMID    0
#define FP_SHM_IPC_SET     1
#define FP_SHM_IPC_STAT    2
#define FP_SHM_SHM_RDONLY  010000
#define FP_SHM_SHM_RND     020000
#define FP_SHM_SHM_REMAP   040000
#define FP_SHM_EIDRM       43

/* aarch64 syscall numbers and flock(2) operations not needed by the rest of
 * the translation layer; raw numbers match asm-generic/unistd.h. */
#define FP_SHM_NR_FLOCK    32
#define FP_SHM_NR_YIELD    124
#define FP_SHM_LOCK_SH     1
#define FP_SHM_LOCK_EX     2
#define FP_SHM_LOCK_NB     4

#define FP_SYSV_MAX_SEGS   64
#define FP_SYSV_MAX_MAPS   128
#define FP_SYSV_PATH_MAX   96
#define FP_SYSV_PATH_PREFIX "/dev/shm/.fp-sysv-"

typedef struct {
    int used;
    int shmid;
    int key;
    int cpid;
    int deleted;
    int nattch;
    unsigned int mode;
    unsigned int uid;
    unsigned int gid;
    unsigned long size;
    long ctime;
} FpShmSeg;

typedef struct {
    void *addr;
    unsigned long len;
    int shmid;
    long lock_fd;   /* separate open() fd holding flock(LOCK_SH) until shmdt */
} FpShmMap;

/* 64-bit generic Linux shmid64_ds (musl and glibc both pass this ABI). */
struct fp_shmid64_ds {
    uint32_t key;
    uint32_t uid;
    uint32_t gid;
    uint32_t cuid;
    uint32_t cgid;
    uint32_t mode;
    uint16_t seq;
    uint16_t pad2;
    uint64_t unused1;
    uint64_t unused2;
    uint64_t segsz;
    long atime;
    long dtime;
    long ctime;
    int cpid;
    int lpid;
    unsigned long nattch;
    unsigned long unused4;
    unsigned long unused5;
};
_Static_assert(sizeof(struct fp_shmid64_ds) == 112, "shmid64_ds layout");

static FpShmSeg g_shm_segs[FP_SYSV_MAX_SEGS];
static FpShmMap g_shm_maps[FP_SYSV_MAX_MAPS];
static unsigned int g_shm_priv_seq;
static unsigned int g_shm_tmp_seq;
/* One process-local lock protects the segment/map tables and the private
 * sequence counter.  Critical sections are tiny and never issue syscalls or
 * call guest code.  The owner word encodes ((pid << 32) | tid) so a lock
 * inherited across fork (owner pid differs from ours) can be stolen instead
 * of wedging the child for the whole yield budget, while a same-thread
 * reentry (owner == self, e.g. from a signal handler) fails immediately.
 * Acquisition stays bounded so a thread killed mid-section cannot hang
 * every later shm call: after a short spin and up to 65536 sched_yield
 * turns the caller gets EBUSY. */
static uint64_t g_shm_lock;

static uint64_t shm_self_owner(void) {
    uint32_t pid = (uint32_t)raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
    uint32_t tid = (uint32_t)raw_sc(FP_NR_gettid, 0, 0, 0, 0, 0, 0);
    if (!pid) pid = 1;
    if (!tid) tid = pid;
    uint64_t owner = ((uint64_t)pid << 32) | tid;
    return owner ? owner : 1ULL;
}

static int shm_lock(void) {
    uint64_t self = shm_self_owner();
    uint32_t self_pid = (uint32_t)(self >> 32);
    for (unsigned attempt = 0; attempt < 64U + 65536U; attempt++) {
        uint64_t cur = __atomic_load_n(&g_shm_lock, __ATOMIC_RELAXED);
        if (cur == 0) {
            if (__atomic_compare_exchange_n(&g_shm_lock, &cur, self, 0,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return 1;
            continue;
        }
        if (cur == self) return 0; /* same-thread reentry: caller gets EBUSY */
        if ((uint32_t)(cur >> 32) != self_pid) {
            /* Owner is a different pid: a lock inherited across fork. */
            if (__atomic_compare_exchange_n(&g_shm_lock, &cur, self, 0,
                                            __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
                return 1;
            continue;
        }
        /* Same pid, different thread.  After a short spin yield to let the
         * holder finish; 65536 yield turns keeps the bound comparable to
         * the previous behavior under heavy multi-thread contention. */
        if (attempt >= 64U)
            (void)raw_sc(FP_SHM_NR_YIELD, 0, 0, 0, 0, 0, 0);
    }
    return 0;
}

static void shm_unlock(void) {
    __atomic_store_n(&g_shm_lock, 0ULL, __ATOMIC_RELEASE);
}

static int shm_fail(int e) {
    set_err_int(e);
    return -1;
}

static void sysv_close_fd(long fd) {
    (void)fp_call(FP_NR_close, fd, 0, 0, 0, 0, 0);
}

static long sysv_now(void) {
    struct fp_timespec ts;
    long r = raw_sc(FP_NR_clock_gettime, 0, (long)&ts, 0, 0, 0, 0);
    return r == 0 ? ts.tv_sec : 0;
}

static int sysv_path(int shmid, char *out, size_t cap) {
    size_t o = 0;
    for (const char *p = FP_SYSV_PATH_PREFIX; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    if (shmid < 0) return -1;
    char digits[16];
    int n = 0;
    unsigned int v = (unsigned int)shmid;
    if (v == 0) digits[n++] = '0';
    while (v > 0) {
        digits[n++] = (char)('0' + (v % 10U));
        v /= 10U;
    }
    while (n > 0) {
        if (o + 1 >= cap) return -1;
        out[o++] = digits[--n];
    }
    out[o] = '\0';
    return 0;
}

static long sysv_open(const char *path, int flags, unsigned int mode) {
    return fp_call(FP_NR_openat, FP_AT_FDCWD, (long)path, flags, (long)mode, 0, 0);
}

static long shm_flock(long fd, int op) {
    return raw_sc(FP_SHM_NR_FLOCK, fd, op, 0, 0, 0, 0);
}

/* IPC_RMID deletion is persisted as a "<path>.del" marker file: the
 * segment record's deleted flag is process-local, so without this the
 * last detach in a process that never issued RMID would abandon the
 * unlink and leak the backing file across processes. */
static int sysv_deleted_marker(const char *path, char *out, size_t cap) {
    size_t o = 0;
    for (const char *p = path; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    for (const char *p = ".del"; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    out[o] = '\0';
    return 0;
}
static int sysv_is_deleted(const char *path) {
    char m[FP_SYSV_PATH_MAX];
    struct fp_stat st;
    if (sysv_deleted_marker(path, m, sizeof(m)) != 0) return 0;
    return fp_call(FP_NR_newfstatat, FP_AT_FDCWD, (long)m, (long)&st,
                   FP_AT_SYMLINK_NOFOLLOW, 0, 0) == 0;
}
static void sysv_mark_deleted(const char *path) {
    char m[FP_SYSV_PATH_MAX];
    if (sysv_deleted_marker(path, m, sizeof(m)) != 0) return;
    long fd = sysv_open(m, FP_O_WRONLY | FP_O_CREAT | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0600);
    if (fd < 0 && -fd == FP_ELOOP) {
        /* A dangling symlink pre-planted at the marker path: remove it and
         * retry once, or the reap never fires and the file leaks. */
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)m, 0, 0, 0, 0);
        fd = sysv_open(m, FP_O_WRONLY | FP_O_CREAT | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0600);
    }
    if (fd >= 0) sysv_close_fd(fd);
}
static void sysv_clear_deleted(const char *path) {
    char m[FP_SYSV_PATH_MAX];
    if (sysv_deleted_marker(path, m, sizeof(m)) == 0)
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)m, 0, 0, 0, 0);
}

static FpShmSeg *sysv_seg_find(int shmid) {
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++)
        if (g_shm_segs[i].used && g_shm_segs[i].shmid == shmid)
            return &g_shm_segs[i];
    return NULL;
}

static FpShmSeg *sysv_seg_add(int shmid, int key, unsigned long size,
                              unsigned int mode, unsigned int uid,
                              unsigned int gid, int cpid) {
    FpShmSeg *s = sysv_seg_find(shmid);
    if (s) return s;
    for (int i = 0; i < FP_SYSV_MAX_SEGS; i++) {
        if (g_shm_segs[i].used) continue;
        FpShmSeg *n = &g_shm_segs[i];
        fp_memset(n, 0, sizeof(*n));
        n->used = 1;
        n->shmid = shmid;
        n->key = key;
        n->size = size;
        n->mode = mode;
        n->uid = uid;
        n->gid = gid;
        n->cpid = cpid;
        n->ctime = sysv_now();
        return n;
    }
    return NULL;
}

/* Named keys map deterministically to a positive shmid so separate
 * processes that compute the same key find the same backing file and
 * agree on the identifier passed through IPC. */
static int sysv_key_to_shmid(int key) {
    unsigned int u = (unsigned int)key & 0x7fffffffU;
    if (u == 0) u = 1;
    return (int)u;
}

static int sysv_record_map(void *addr, unsigned long len, int shmid, long lock_fd) {
    for (int i = 0; i < FP_SYSV_MAX_MAPS; i++) {
        if (g_shm_maps[i].addr) continue;
        g_shm_maps[i].addr = addr;
        g_shm_maps[i].len = len;
        g_shm_maps[i].shmid = shmid;
        g_shm_maps[i].lock_fd = lock_fd;
        return 0;
    }
    return -1;
}

static int sysv_append_uint(char *out, size_t cap, size_t *o, unsigned int v) {
    char d[16];
    int n = 0;
    if (v == 0) d[n++] = '0';
    while (v > 0) {
        d[n++] = (char)('0' + (v % 10U));
        v /= 10U;
    }
    while (n > 0) {
        if (*o + 1 >= cap) return -1;
        out[(*o)++] = d[--n];
    }
    return 0;
}

static int sysv_tmp_path(const char *path, char *out, size_t cap, unsigned int pid,
                         unsigned int seq) {
    size_t o = 0;
    for (const char *p = path; *p; p++) {
        if (o + 1 >= cap) return -1;
        out[o++] = *p;
    }
    if (o + 1 >= cap) return -1;
    out[o++] = '.';
    if (o + 1 >= cap) return -1;
    out[o++] = 't';
    if (sysv_append_uint(out, cap, &o, pid) != 0) return -1;
    if (o + 1 >= cap) return -1;
    out[o++] = '.';
    if (sysv_append_uint(out, cap, &o, seq) != 0) return -1;
    out[o] = '\0';
    return 0;
}

/* Create the backing file fully sized and publish it atomically.  The
 * final name never appears with st_size == 0, so a concurrent shmget()
 * opening the same key can never observe a half-initialised segment. */
static long sysv_create_published(const char *path, long size, unsigned int mode) {
    char tmp[FP_SYSV_PATH_MAX];
    long pid = raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
    if (pid < 0) pid = 0;
    long tfd = -1;
    for (int attempt = 0; attempt < 8; attempt++) {
        unsigned int seq = __atomic_fetch_add(&g_shm_tmp_seq, 1U, __ATOMIC_RELAXED);
        if (sysv_tmp_path(path, tmp, sizeof(tmp), (unsigned int)pid, seq) != 0)
            return -FP_ENAMETOOLONG;
        tfd = sysv_open(
            tmp, FP_O_RDWR | FP_O_CREAT | FP_O_EXCL | FP_O_NOFOLLOW | FP_O_CLOEXEC, mode);
        if (tfd >= 0) break;
        if (-tfd == FP_EEXIST) continue;
        return tfd;
    }
    if (tfd < 0) return -FP_EEXIST;
    long tr = fp_call(FP_NR_ftruncate, tfd, size, 0, 0, 0, 0);
    sysv_close_fd(tfd);
    if (tr != 0) {
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0, 0, 0, 0);
        return tr < 0 ? tr : -FP_EIO;
    }
    /* RENAME_NOREPLACE keeps creation exclusive without exposing the
     * temporary file; fall back to a no-replace hardlink on filesystems
     * whose renameat2 lacks the flag. */
    long lr =
        fp_call(FP_NR_renameat2, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)path, 1, 0);
    if (lr == -FP_ENOSYS || lr == -FP_EINVAL || lr == -FP_EOPNOTSUPP) {
        lr = fp_call(FP_NR_linkat, FP_AT_FDCWD, (long)tmp, FP_AT_FDCWD, (long)path, 0, 0);
        if (lr == 0) (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0, 0, 0, 0);
    }
    if (lr != 0) {
        (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0, 0, 0, 0);
        return lr;
    }
    return 0;
}

static void sysv_seg_retired(int shmid) {
    if (!shm_lock()) return;
    FpShmSeg *seg = sysv_seg_find(shmid);
    if (seg && seg->nattch == 0) {
        seg->deleted = 1;
        seg->used = 0;
    }
    shm_unlock();
}

/* Complete a deferred IPC_RMID once no attachment holds its SH flock.  The
 * marker is checked while holding a short EX flock, then re-checked after
 * release because IPC_RMID writes the marker before probing EX: an RMID
 * whose probe lost to our transient EX lock expects us to notice its mark. */
static void sysv_reap_deleted(int shmid, const char *path) {
    for (int round = 0; round < 4; round++) {
        if (!sysv_is_deleted(path)) return;
        long fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd < 0) {
            if (-fd == FP_ENOENT) {
                sysv_clear_deleted(path);
                sysv_seg_retired(shmid);
            }
            return;
        }
        long lr = shm_flock(fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
        if (lr == -FP_EAGAIN) {
            sysv_close_fd(fd);
            return;
        }
        int marker = sysv_is_deleted(path);
        if (lr == 0) {
            if (marker) {
                long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                sysv_close_fd(fd);
                if (ur == 0 || ur == -FP_ENOENT) {
                    sysv_clear_deleted(path);
                    sysv_seg_retired(shmid);
                }
                return;
            }
            sysv_close_fd(fd);
            continue;
        }
        /* flock unavailable: fall back to marker-only deletion as HEAD did. */
        if (marker) {
            long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            sysv_close_fd(fd);
            if (ur == 0 || ur == -FP_ENOENT) {
                sysv_clear_deleted(path);
                sysv_seg_retired(shmid);
            }
            return;
        }
        sysv_close_fd(fd);
        return;
    }
}

int shmget(int key, size_t size, int shmflg) {
    char path[FP_SYSV_PATH_MAX];
    unsigned int mode = (unsigned int)shmflg & 0777U;
    if (key == 0) {
        if (size == 0 || size > 0x7fffffffUL) return shm_fail(FP_EINVAL);
        long pid = raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
        if (pid < 0) pid = 0;
        int shmid = 0;
        for (int tries = 0; tries < 256; tries++) {
            if (!shm_lock()) return shm_fail(FP_EBUSY);
            g_shm_priv_seq = (g_shm_priv_seq + 1U) & 0xfffU;
            unsigned int v = 0x40000000U |
                             (((unsigned int)pid & 0xffffU) << 12) |
                             (g_shm_priv_seq & 0xfffU);
            shm_unlock();
            int cand = (int)(v & 0x7fffffffU);
            if (sysv_path(cand, path, sizeof(path)) != 0)
                return shm_fail(FP_ENAMETOOLONG);
            long cr = sysv_create_published(path, (long)size, 0600);
            if (cr == 0) {
                shmid = cand;
                break;
            }
            if (cr == -FP_EEXIST) continue;
            return shm_fail((int)-cr);
        }
        if (!shmid) return shm_fail(FP_ENOSPC);
        if (!shm_lock()) {
            (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            return shm_fail(FP_EBUSY);
        }
        FpShmSeg *added = sysv_seg_add(shmid, 0, (unsigned long)size, mode, 0, 0, (int)pid);
        shm_unlock();
        if (!added) {
            (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            return shm_fail(FP_ENOSPC);
        }
        return shmid;
    }

    int shmid = sysv_key_to_shmid(key);
    if (sysv_path(shmid, path, sizeof(path)) != 0)
        return shm_fail(FP_ENAMETOOLONG);
    /* Bounded retry: a racing creator or a removed leaf must never recurse
     * through shmget() without limit (ELOOP for symlinked segment paths). */
    for (int tries = 0; tries < 8; tries++) {
        long fd = sysv_open(path, FP_O_RDWR | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd >= 0) {
            if ((shmflg & FP_SHM_IPC_CREAT) && (shmflg & FP_SHM_IPC_EXCL)) {
                sysv_close_fd(fd);
                return shm_fail(FP_EEXIST);
            }
            struct fp_stat st;
            long fr = fp_call(FP_NR_fstat, fd, (long)&st, 0, 0, 0, 0);
            sysv_close_fd(fd);
            if (fr != 0) return shm_fail(fr < 0 ? (int)-fr : FP_EIO);
            if (size != 0 && (unsigned long)size > (unsigned long)st.st_size)
                return shm_fail(FP_EINVAL);
            if (!shm_lock()) return shm_fail(FP_EBUSY);
            FpShmSeg *seg = sysv_seg_find(shmid);
            if (!seg)
                seg = sysv_seg_add(shmid, key, (unsigned long)st.st_size,
                                   (unsigned int)st.st_mode & 0777U, st.st_uid, st.st_gid,
                                   0);
            int ok = seg != NULL;
            shm_unlock();
            if (!ok) return shm_fail(FP_ENOSPC);
            return shmid;
        }
        int err = (int)-fd;
        if (err == FP_ELOOP) return shm_fail(FP_ELOOP);
        if (err != FP_ENOENT) return shm_fail(err);
        if (!(shmflg & FP_SHM_IPC_CREAT)) return shm_fail(FP_ENOENT);
        if (size == 0 || size > 0x7fffffffUL) return shm_fail(FP_EINVAL);
        long cr = sysv_create_published(path, (long)size, 0600);
        if (cr == 0) {
            long pid = raw_sc(FP_NR_getpid, 0, 0, 0, 0, 0, 0);
            if (!shm_lock()) {
                (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                return shm_fail(FP_EBUSY);
            }
            FpShmSeg *added = sysv_seg_add(shmid, key, (unsigned long)size, mode, 0, 0,
                                           pid > 0 ? (int)pid : 0);
            shm_unlock();
            if (!added) {
                (void)fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                return shm_fail(FP_ENOSPC);
            }
            return shmid;
        }
        if (cr == -FP_ELOOP) return shm_fail(FP_ELOOP);
        if (cr != -FP_EEXIST) return shm_fail((int)-cr);
        if (shmflg & FP_SHM_IPC_EXCL) {
            long pf = sysv_open(path, FP_O_RDWR | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
            if (pf >= 0) {
                sysv_close_fd(pf);
                return shm_fail(FP_EEXIST);
            }
            if (-pf == FP_ELOOP) return shm_fail(FP_ELOOP);
            if (-pf == FP_ENOENT) continue;
            return shm_fail((int)-pf);
        }
    }
    return shm_fail(FP_EEXIST);
}

void *shmat(int shmid, const void *shmaddr, int shmflg) {
    (void)shmaddr;  /* requested address is accepted but not honoured */
    if (shmid < 0) {
        set_err_int(FP_EINVAL);
        return (void *)(uintptr_t)-1;
    }
    if (!shm_lock()) {
        set_err_int(FP_EBUSY);
        return (void *)(uintptr_t)-1;
    }
    FpShmSeg *seg = sysv_seg_find(shmid);
    /* A pending-removal segment with live attachments still accepts attaches
     * (X11 MIT-SHM ordering); only a removed segment with no attaches is
     * gone from the namespace. */
    int gone = seg && seg->deleted && seg->nattch == 0;
    shm_unlock();
    if (gone) {
        set_err_int(FP_SHM_EIDRM);
        return (void *)(uintptr_t)-1;
    }
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0) {
        set_err_int(FP_ENAMETOOLONG);
        return (void *)(uintptr_t)-1;
    }
    int oflags = ((shmflg & FP_SHM_SHM_RDONLY) ? FP_O_RDONLY : FP_O_RDWR) |
        FP_O_NOFOLLOW | FP_O_CLOEXEC;
    long fd = sysv_open(path, oflags, 0);
    if (fd < 0) {
        set_err_int((int)-fd);
        return (void *)(uintptr_t)-1;
    }
    struct fp_stat st;
    long fr = fp_call(FP_NR_fstat, fd, (long)&st, 0, 0, 0, 0);
    if (fr != 0 || st.st_size <= 0) {
        sysv_close_fd(fd);
        set_err_int(fr != 0 ? ((fr < 0 && fr >= -4095) ? (int)-fr : FP_EIO) : FP_EINVAL);
        return (void *)(uintptr_t)-1;
    }
    unsigned long len = (unsigned long)st.st_size;
    /* Keep the attachment lock on a distinct open file description: the
     * mapping fd itself is closed after mmap, and dup() would share one
     * description rather than create a per-attachment flock owner. */
    long lock_fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
    if (lock_fd >= 0) {
        long lr = shm_flock(lock_fd, FP_SHM_LOCK_SH | FP_SHM_LOCK_NB);
        /* A concurrent IPC_STAT probe holds LOCK_EX for a few instructions;
         * retry briefly without ever blocking unboundedly. */
        for (int tries = 0; lr == -FP_EAGAIN && tries < 32; tries++) {
            (void)raw_sc(FP_SHM_NR_YIELD, 0, 0, 0, 0, 0, 0);
            lr = shm_flock(lock_fd, FP_SHM_LOCK_SH | FP_SHM_LOCK_NB);
        }
        if (lr != 0) {
            /* Backing fs without flock (or a stuck foreign exclusive lock):
             * keep the attachment working, just untracked by flock probes. */
            sysv_close_fd(lock_fd);
            lock_fd = -1;
        }
    }
    int prot = FP_PROT_READ | ((shmflg & FP_SHM_SHM_RDONLY) ? 0 : FP_PROT_WRITE);
    long m = raw_sc(FP_NR_mmap, 0, (long)len, prot, FP_MAP_SHARED, fd, 0);
    sysv_close_fd(fd);
    if (m < 0 && m >= -4095) {
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        set_err_int((int)-m);
        return (void *)(uintptr_t)-1;
    }
    void *addr = (void *)(uintptr_t)m;
    if (!shm_lock()) {
        (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        set_err_int(FP_EBUSY);
        return (void *)(uintptr_t)-1;
    }
    seg = sysv_seg_find(shmid);
    if (seg && seg->deleted && seg->nattch == 0) {
        shm_unlock();
        (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        set_err_int(FP_SHM_EIDRM);
        return (void *)(uintptr_t)-1;
    }
    if (sysv_record_map(addr, len, shmid, lock_fd) != 0) {
        shm_unlock();
        (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
        if (lock_fd >= 0) sysv_close_fd(lock_fd);
        set_err_int(FP_ENOMEM);
        return (void *)(uintptr_t)-1;
    }
    if (!seg) {
        seg = sysv_seg_add(shmid, shmid, len, (unsigned int)st.st_mode & 0777U,
                           st.st_uid, st.st_gid, 0);
        if (!seg) {
            for (int i = 0; i < FP_SYSV_MAX_MAPS; i++)
                if (g_shm_maps[i].addr == addr) {
                    g_shm_maps[i].addr = NULL;
                    g_shm_maps[i].len = 0;
                    g_shm_maps[i].shmid = 0;
                    g_shm_maps[i].lock_fd = -1;
                }
            shm_unlock();
            (void)raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
            if (lock_fd >= 0) sysv_close_fd(lock_fd);
            set_err_int(FP_ENOSPC);
            return (void *)(uintptr_t)-1;
        }
    }
    seg->nattch++;
    shm_unlock();
    return addr;
}

int shmdt(const void *shmaddr) {
    if (!shmaddr) return shm_fail(FP_EINVAL);
    if (!shm_lock()) return shm_fail(FP_EBUSY);
    FpShmMap *m = NULL;
    for (int i = 0; i < FP_SYSV_MAX_MAPS; i++) {
        if (g_shm_maps[i].addr && g_shm_maps[i].addr == shmaddr) {
            m = &g_shm_maps[i];
            break;
        }
    }
    if (!m) {
        shm_unlock();
        return shm_fail(FP_EINVAL);
    }
    void *addr = m->addr;
    unsigned long len = m->len;
    int shmid = m->shmid;
    long lock_fd = m->lock_fd;
    /* Clear the slot under the same lock that authorized this detach: a
     * concurrent shmdt(same addr) must observe EINVAL rather than a stale
     * copy whose munmap can hit a later mapping at the same address. */
    m->addr = NULL;
    m->len = 0;
    m->shmid = 0;
    m->lock_fd = -1;
    FpShmSeg *seg = sysv_seg_find(shmid);
    if (seg) {
        if (seg->nattch > 0) seg->nattch--;
        if (seg->deleted && seg->nattch == 0) {
            seg->deleted = 1;
            seg->used = 0;
        }
    }
    shm_unlock();
    long r = raw_sc(FP_NR_munmap, (long)(uintptr_t)addr, (long)len, 0, 0, 0, 0);
    if (lock_fd >= 0) sysv_close_fd(lock_fd);
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) == 0) sysv_reap_deleted(shmid, path);
    if (r < 0) return shm_fail((int)-r);
    return 0;
}

int shmctl(int shmid, int cmd, void *buf) {
    if (shmid < 0) return shm_fail(FP_EINVAL);
    char path[FP_SYSV_PATH_MAX];
    if (sysv_path(shmid, path, sizeof(path)) != 0)
        return shm_fail(FP_ENAMETOOLONG);
    if (cmd == FP_SHM_IPC_RMID) {
        if (!shm_lock()) return shm_fail(FP_EBUSY);
        FpShmSeg *seg = sysv_seg_find(shmid);
        int had_seg = seg != NULL;
        if (seg) seg->deleted = 1;
        int attached = seg && seg->nattch > 0;
        shm_unlock();
        sysv_mark_deleted(path);
        /* Live local attachments keep the backing file: unlink happens when
         * the last attach detaches.  Write the marker first, then probe EX:
         * if the probe loses to a transient EX holder, that holder rechecks
         * the marker after releasing and completes the deletion. */
        if (attached) {
            /* The last detach may already have passed the marker check
             * before the marker existed; reaping here is a no-op while
             * the SH flock is held and completes the deletion if that
             * detach already released it. */
            sysv_reap_deleted(shmid, path);
            return 0;
        }
        int removed = 0;
        long unlink_err = 0;
        long fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd >= 0) {
            long lr = shm_flock(fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
            if (lr == -FP_EAGAIN) {
                /* Foreign attachment (or transient probe holder) keeps the
                 * backing file alive under the marker. */
                sysv_close_fd(fd);
                return 0;
            }
            long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
            sysv_close_fd(fd);
            if (ur == 0 || ur == -FP_ENOENT) {
                sysv_clear_deleted(path);
                removed = 1;
            } else {
                unlink_err = -ur;
            }
        } else {
            int e = (int)-fd;
            if (e == FP_ENOENT) {
                sysv_clear_deleted(path);
                removed = 1;
            } else {
                long ur = fp_call(FP_NR_unlinkat, FP_AT_FDCWD, (long)path, 0, 0, 0, 0);
                if (ur == 0 || ur == -FP_ENOENT) {
                    sysv_clear_deleted(path);
                    removed = 1;
                } else {
                    unlink_err = -ur;
                }
            }
        }
        if (!shm_lock()) return shm_fail(FP_EBUSY);
        seg = sysv_seg_find(shmid);
        if (removed && seg && seg->nattch == 0) {
            seg->deleted = 1;
            seg->used = 0;
        }
        shm_unlock();
        if (!removed && unlink_err && !had_seg) return shm_fail((int)unlink_err);
        return 0;
    }
    if (cmd == FP_SHM_IPC_SET) {
        if (!buf) return shm_fail(FP_EFAULT);
        const struct fp_shmid64_ds *ds = (const struct fp_shmid64_ds *)buf;
        if (!shm_lock()) return shm_fail(FP_EBUSY);
        FpShmSeg *seg = sysv_seg_find(shmid);
        if (seg) seg->mode = ds->mode & 0777U;
        shm_unlock();
        return 0;
    }
    if (cmd == FP_SHM_IPC_STAT) {
        if (!buf) return shm_fail(FP_EFAULT);
        long fd = sysv_open(path, FP_O_RDONLY | FP_O_NOFOLLOW | FP_O_CLOEXEC, 0);
        if (fd < 0) {
            if (!shm_lock()) return shm_fail(FP_EBUSY);
            FpShmSeg *seg0 = sysv_seg_find(shmid);
            int deleted = seg0 && seg0->deleted;
            shm_unlock();
            if (deleted) return shm_fail(FP_SHM_EIDRM);
            return shm_fail((int)-fd);
        }
        struct fp_stat st;
        long fr = fp_call(FP_NR_fstat, fd, (long)&st, 0, 0, 0, 0);
        if (fr != 0) {
            sysv_close_fd(fd);
            return shm_fail(fr < 0 ? ((fr >= -4095) ? (int)-fr : FP_EIO) : FP_EIO);
        }
        if (!shm_lock()) {
            sysv_close_fd(fd);
            return shm_fail(FP_EBUSY);
        }
        FpShmSeg *seg = sysv_seg_find(shmid);
        unsigned int key = seg ? (unsigned int)seg->key : (unsigned int)shmid;
        unsigned int mode = seg ? seg->mode : ((unsigned int)st.st_mode & 0777U);
        long ctime = seg && seg->ctime ? seg->ctime : st.fp_st_ctime;
        int cpid = seg ? seg->cpid : 0;
        int local = seg ? seg->nattch : 0;
        unsigned long nattch = (unsigned long)local;
        shm_unlock();
        /* Foreign attachment detection: an exclusive non-blocking flock on a
         * fresh open fails EAGAIN while another attachment's SH lock lives.
         * Report at least one attacher (the PostgreSQL nattch check). */
        if (local == 0) {
            long lr = shm_flock(fd, FP_SHM_LOCK_EX | FP_SHM_LOCK_NB);
            if (lr == -FP_EAGAIN) nattch = 1;
        }
        sysv_close_fd(fd);
        if (local == 0) sysv_reap_deleted(shmid, path);
        struct fp_shmid64_ds ds;
        fp_memset(&ds, 0, sizeof(ds));
        ds.key = (uint32_t)key;
        ds.uid = st.st_uid;
        ds.gid = st.st_gid;
        ds.cuid = st.st_uid;
        ds.cgid = st.st_gid;
        ds.mode = mode;
        ds.segsz = (uint64_t)st.st_size;
        ds.atime = st.fp_st_atime;
        ds.dtime = 0;
        ds.ctime = ctime;
        ds.cpid = cpid;
        ds.lpid = 0;
        ds.nattch = nattch;
        *((struct fp_shmid64_ds *)buf) = ds;
        return 0;
    }
    return shm_fail(FP_EINVAL);
}
