/* Compile-time + smoke checks for include/fp_sys.h and include/fp_config.h;
 * asserts pin Linux UAPI values so constants cannot silently drift. */
#include "fp_config.h"
#include "fp_runtime.h"
#include "fp_sys.h"

#include <stdio.h>

/* Pinned AArch64 Linux syscall numbers (UAPI). */
_Static_assert(FP_NR_openat == 56, "openat nr");
_Static_assert(FP_NR_read == 63, "read nr");
_Static_assert(FP_NR_write == 64, "write nr");
_Static_assert(FP_NR_execve == 221, "execve nr");
_Static_assert(FP_NR_mmap == 222, "mmap nr");
_Static_assert(FP_NR_mprotect == 226, "mprotect nr");
_Static_assert(FP_NR_clone3 == 435, "clone3 nr");
_Static_assert(FP_NR_openat2 == 437, "openat2 nr");
_Static_assert(FP_NR_faccessat2 == 439, "faccessat2 nr");
_Static_assert(FP_NR_fchmodat2 == 452, "fchmodat2 nr");
_Static_assert(FP_NR_getpid == 172, "getpid nr");
_Static_assert(FP_NR_getsid == 156, "getsid nr");

/* Pinned errnos (UAPI). */
_Static_assert(FP_ENOENT == 2, "ENOENT");
_Static_assert(FP_EACCES == 13, "EACCES");
_Static_assert(FP_ENOTDIR == 20, "ENOTDIR");
_Static_assert(FP_ENAMETOOLONG == 36, "ENAMETOOLONG");
_Static_assert(FP_ELOOP == 40, "ELOOP");
_Static_assert(FP_ENOSYS == 38, "ENOSYS");
_Static_assert(FP_EPROTONOSUPPORT == 93, "EPROTONOSUPPORT");
_Static_assert(FP_O_DIRECTORY == 040000, "O_DIRECTORY");
_Static_assert(FP_O_NOFOLLOW == 0100000, "O_NOFOLLOW");
_Static_assert(FP_O_PATH == 010000000, "O_PATH");
_Static_assert((FP_O_TMPFILE & FP_O_DIRECTORY) == FP_O_DIRECTORY,
                "O_TMPFILE includes the O_DIRECTORY bit");
_Static_assert(FP_TCGETS2 == 0x802C542AU, "TCGETS2 layout");
_Static_assert(FP_TIOCGSID == 0x5429U, "TIOCGSID");

/* AT flag bits are pairwise disjoint. */
_Static_assert((FP_AT_SYMLINK_NOFOLLOW & FP_AT_SYMLINK_FOLLOW) == 0,
                "at follow bits disjoint");
_Static_assert((FP_AT_SYMLINK_NOFOLLOW & FP_AT_EMPTY_PATH) == 0,
                "at nofollow/empty disjoint");
_Static_assert((FP_AT_SYMLINK_FOLLOW & FP_AT_EMPTY_PATH) == 0,
                "at follow/empty disjoint");
_Static_assert((FP_AT_EMPTY_PATH & FP_AT_REMOVEDIR) == 0,
                "at empty/removedir disjoint");
_Static_assert(FP_AT_FDCWD == -100, "AT_FDCWD");

/* Open mode relationships. */
_Static_assert(FP_O_ACCMODE == 3, "O_ACCMODE");
_Static_assert((FP_O_TMPFILE & FP_O_DIRECTORY) != 0,
                "O_TMPFILE includes O_DIRECTORY");
_Static_assert((FP_O_PATH & FP_O_TMPFILE) == 0, "O_PATH/TMPFILE disjoint");
_Static_assert((FP_O_PATH & FP_O_CLOEXEC) == 0, "O_PATH/CLOEXEC disjoint");

/* File-type predicates agree with the mode bits. */
_Static_assert(FP_S_ISDIR(FP_S_IFDIR) && !FP_S_ISDIR(FP_S_IFREG) &&
                   !FP_S_ISDIR(FP_S_IFLNK),
               "S_ISDIR");
_Static_assert(FP_S_ISREG(FP_S_IFREG) && !FP_S_ISREG(FP_S_IFDIR) &&
                   !FP_S_ISREG(FP_S_IFLNK),
               "S_ISREG");
_Static_assert(FP_S_ISLNK(FP_S_IFLNK) && !FP_S_ISLNK(FP_S_IFDIR) &&
                   !FP_S_ISLNK(FP_S_IFREG),
               "S_ISLNK");

/* Protection / mapping / clone / sigaction bits are pairwise disjoint. */
_Static_assert(__builtin_popcountl((unsigned long)(FP_PROT_READ |
                                                     FP_PROT_WRITE |
                                                     FP_PROT_EXEC)) == 3,
                "prot bits disjoint");
_Static_assert(__builtin_popcountl((unsigned long)(FP_MAP_SHARED |
                                                     FP_MAP_PRIVATE |
                                                     FP_MAP_FIXED |
                                                     FP_MAP_ANONYMOUS |
                                                     FP_MAP_FIXED_NOREPLACE)) == 5,
                "map bits disjoint");
_Static_assert(__builtin_popcountl((unsigned long)(FP_CLONE_VM |
                                                     FP_CLONE_FS |
                                                     FP_CLONE_FILES |
                                                     FP_CLONE_SIGHAND |
                                                     FP_CLONE_VFORK |
                                                     FP_CLONE_THREAD)) == 6,
                "clone bits disjoint");
_Static_assert(__builtin_popcountl((unsigned long)(FP_SA_SIGINFO |
                                                     FP_SA_RESTORER |
                                                     FP_SA_ONSTACK |
                                                     FP_SA_NODEFER)) == 4,
                "sa bits disjoint");

/* Socket type mask actually masks the type values. */
_Static_assert(FP_SOCK_TYPE_MASK == 0xf, "sock type mask");
_Static_assert((FP_SOCK_RAW & ~FP_SOCK_TYPE_MASK) == 0, "sock raw masked");

/* Special-marker enum stays dense. */
_Static_assert(FP_SPECIAL_NONE == 0 && FP_SPECIAL_PROC_EXE == 1 &&
                   FP_SPECIAL_PROC_ROOT == 2 && FP_SPECIAL_PROC_CWD == 3 &&
                   FP_SPECIAL_PROC_FD == 4,
               "special markers dense");

/* Table sizing: masks assume powers of two; the fd floor is a real fd. */
_Static_assert(FP_PATH_MAX == 4096, "PATH_MAX");
_Static_assert((FP_DIR_CACHE_SZ & (FP_DIR_CACHE_SZ - 1)) == 0,
                "dir cache size is a power of two");
_Static_assert((FP_FD_CACHE_SZ & (FP_FD_CACHE_SZ - 1)) == 0,
                "fd cache size is a power of two");
_Static_assert(FP_FD_CACHE_MIN == 8192, "fd cache floor");
_Static_assert(FP_GATE_ADDR == 0x4000000000ULL, "gate addr");

int main(void)
{
    /* Runtime smoke: the headers link and the macros behave at runtime too. */
    if (!FP_S_ISDIR(FP_S_IFDIR) || FP_S_ISDIR(FP_S_IFREG))
        return 1;
    if (FP_AT_FDCWD != -100)
        return 1;
    /* statfs layout pins (C4): 120-byte struct, f_flags at offset 80. */
    _Static_assert(sizeof(struct fp_statfs) == 120, "fp_statfs size");
    _Static_assert(__builtin_offsetof(struct fp_statfs, f_flags) == 80,
                   "fp_statfs f_flags offset");
    /* rlim_t -> u32 must saturate; RLIM_INFINITY (~0ULL) maps to UINT32_MAX. */
    if (fp_clamp_u32(0) != 0 || fp_clamp_u32(4096) != 4096 ||
        fp_clamp_u32((uint64_t)UINT32_MAX) != UINT32_MAX ||
        fp_clamp_u32((uint64_t)UINT32_MAX + 1) != UINT32_MAX ||
        fp_clamp_u32(UINT64_MAX) != UINT32_MAX) {
        printf("FAIL abi-headers: fp_clamp_u32 did not saturate at UINT32_MAX\n");
        return 1;
    }
    printf("PASS abi-headers (all static asserts held at compile time)\n");
    printf("SUMMARY abi: cases 1 pass / 0 fail, checks 3 (0 failed)\n");
    return 0;
}
