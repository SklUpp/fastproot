#ifndef FP_SYS_H
#define FP_SYS_H

#if !defined(__aarch64__)
#error "fastproot targets aarch64 Linux only; this build would produce a non-functional loader"
#endif

/* Freestanding loader/preload TUs must be built -mgeneral-regs-only: with
 * FP/NEON codegen the compiler may use FP/SIMD registers that hold live
 * guest state across a trap.  Hosted includers are exempt. */
#if (defined(__ARM_FP) || defined(__ARM_NEON)) && defined(__STDC_HOSTED__) && __STDC_HOSTED__ == 0
#error "freestanding loader code requires -mgeneral-regs-only (no FP/NEON)"
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

/* ARM64 Linux syscall numbers */
#define FP_NR_setxattr          5
#define FP_NR_lsetxattr         6
#define FP_NR_fsetxattr         7
#define FP_NR_getxattr          8
#define FP_NR_lgetxattr         9
#define FP_NR_fgetxattr         10
#define FP_NR_listxattr         11
#define FP_NR_llistxattr        12
#define FP_NR_flistxattr        13
#define FP_NR_removexattr       14
#define FP_NR_lremovexattr      15
#define FP_NR_fremovexattr      16
#define FP_NR_getcwd            17
#define FP_NR_fcntl             25
#define FP_NR_inotify_add_watch 27
#define FP_NR_dup               23
#define FP_NR_dup3              24
#define FP_NR_mknodat           33
#define FP_NR_mkdirat           34
#define FP_NR_unlinkat          35
#define FP_NR_symlinkat         36
#define FP_NR_linkat            37
#define FP_NR_renameat          38
#define FP_NR_socket            198
#define FP_AF_NETLINK           16
#define FP_NETLINK_ROUTE        0
#define FP_NETLINK_AUDIT        9
#define FP_SOCK_RAW             3
#define FP_SOCK_TYPE_MASK       0xf
#define FP_NR_umount2           39
#define FP_NR_mount             40
#define FP_NR_pivot_root        41
#define FP_NR_statfs            43
#define FP_NR_truncate          45
#define FP_NR_ftruncate         46
#define FP_NR_faccessat         48
#define FP_NR_chdir             49
#define FP_NR_fchdir            50
#define FP_NR_chroot            51
#define FP_NR_fchmod            52
#define FP_NR_fchmodat          53
#define FP_NR_fchownat          54
#define FP_NR_fchown            55
#define FP_NR_openat            56
#define FP_NR_close             57
#define FP_NR_getdents64        61
#define FP_NR_lseek             62
#define FP_SEEK_SET             0
#define FP_SEEK_CUR             1
#define FP_SEEK_END             2
#define FP_NR_read              63
#define FP_NR_write             64
#define FP_NR_pread64           67
#define FP_NR_pwrite64          68
#define FP_NR_ppoll             73
#define FP_NR_epoll_pwait       22
#define FP_NR_ioctl             29
#define FP_NR_getsid            156

/* Android SELinux denies these ioctls on app ptys; emulated from the
 * termios/TCGETS family the policy allows. */
#define FP_TCGETS2              0x802C542AU
#define FP_TCSETS2              0x402C542BU
#define FP_TCSETSW2             0x402C542CU
#define FP_TCSETSF2             0x402C542DU
#define FP_TIOCGSID             0x5429U
#define FP_TCGETS               0x5401U
#define FP_TCSETS               0x5402U
#define FP_TCSETSW              0x5403U
#define FP_TCSETSF              0x5404U
#define FP_NR_readlinkat        78
#define FP_NR_newfstatat        79
#define FP_NR_fstat             80
#define FP_NR_utimensat         88
#define FP_NR_exit              93
#define FP_NR_exit_group        94
#define FP_NR_set_robust_list   99
#define FP_NR_get_robust_list   100
#define FP_NR_unshare           97
#define FP_NR_clock_gettime     113
#define FP_NR_sched_getaffinity 123
#define FP_NR_sched_yield       124
#define FP_NR_sigaltstack       132
#define FP_NR_rt_sigaction      134
#define FP_NR_rt_sigprocmask    135
#define FP_NR_rt_sigreturn      139
#define FP_NR_setregid          143
#define FP_NR_setgid            144
#define FP_NR_setreuid          145
#define FP_NR_setuid            146
#define FP_NR_setresuid         147
#define FP_NR_getresuid         148
#define FP_NR_setresgid         149
#define FP_NR_getresgid         150
#define FP_NR_setfsuid          151
#define FP_NR_setfsgid          152
#define FP_NR_getgroups         158
#define FP_NR_setgroups         159
#define FP_NR_uname             160
#define FP_NR_getrlimit         163
#define FP_NR_prctl             167
#define FP_NR_getpid            172
#define FP_NR_kill              129
#define FP_NR_tgkill            131
#define FP_NR_capget            90
#define FP_NR_getuid            174
#define FP_NR_geteuid           175
#define FP_NR_getgid            176
#define FP_NR_getegid           177
#define FP_NR_gettid            178
#define FP_NR_bind              200
#define FP_NR_connect           203
#define FP_NR_accept            202
#define FP_NR_getsockname       204
#define FP_NR_getpeername       205
#define FP_NR_sendto            206
#define FP_NR_recvfrom          207
#define FP_NR_sendmsg           211
#define FP_NR_recvmsg           212
#define FP_NR_recvmmsg          243
#define FP_NR_sendmmsg          269
#define FP_NR_accept4           242
#define FP_NR_name_to_handle_at 264
#define FP_NR_open_by_handle_at 265
#define FP_NR_setns             268
#define FP_NR_fanotify_mark     263
#define FP_NR_brk               214
#define FP_NR_munmap            215
#define FP_NR_clone             220
#define FP_CLONE_VM             0x00000100UL
#define FP_CLONE_FS             0x00000200UL
#define FP_CLONE_FILES          0x00000400UL
#define FP_CLONE_SIGHAND        0x00000800UL
#define FP_CLONE_VFORK          0x00004000UL
#define FP_CLONE_THREAD         0x00010000UL
#define FP_CLONE_SETTLS         0x00100000UL
#define FP_NR_execve            221
#define FP_NR_mmap              222
#define FP_NR_mprotect          226
#define FP_NR_madvise           233
#define FP_MADV_DONTNEED        4
#define FP_NR_renameat2         276
#define FP_NR_execveat          281
#define FP_NR_statx             291
#define FP_NR_copy_file_range   285
#define FP_NR_rseq              293
#define FP_NR_open_tree         428
#define FP_NR_io_uring_setup    425
#define FP_NR_io_uring_enter    426
#define FP_NR_io_uring_register 427
#define FP_NR_move_mount        429
#define FP_NR_fsopen            430
#define FP_NR_fsconfig          431
#define FP_NR_fsmount           432
#define FP_NR_fspick            433
#define FP_NR_mount_setattr     442
#define FP_NR_clone3            435
#define FP_NR_close_range       436
#define FP_NR_openat2           437
#define FP_NR_faccessat2        439
#define FP_NR_futex             98
#define FP_NR_process_vm_readv  270
#define FP_NR_process_vm_writev 271
#define FP_NR_seccomp           277
#define FP_NR_memfd_create      279
#define FP_NR_pidfd_open        434
#define FP_NR_futex_waitv       449
#define FP_NR_fchmodat2         452
/* Fail-closed introspection/sandboxing calls (policy table in trap.c). */
#define FP_NR_landlock_create_ruleset 444
#define FP_NR_landlock_add_rule       445
#define FP_NR_landlock_restrict_self  446
#define FP_NR_memfd_secret            447
#define FP_NR_map_shadow_stack        453
#define FP_NR_statmount               457
#define FP_NR_listmount               458

/* Errnos */
#define FP_EPERM        1
#define FP_ENOENT       2
#define FP_ESRCH        3
#define FP_EINTR        4
#define FP_EIO          5
#define FP_E2BIG        7
#define FP_ENOEXEC      8
#define FP_EBADF        9
#define FP_ENOMEM       12
#define FP_EACCES       13
#define FP_EFAULT       14
#define FP_EBUSY        16
#define FP_EEXIST       17
#define FP_EXDEV        18
#define FP_ENOTDIR      20
#define FP_EISDIR       21
#define FP_EINVAL       22
#define FP_EMFILE       24
#define FP_ENOSPC       28
#define FP_EROFS        30
#define FP_ERANGE       34
#define FP_ENAMETOOLONG 36
#define FP_ENOSYS       38
#define FP_EAGAIN       11
#define FP_EPROTONOSUPPORT 93
#define FP_ENOTEMPTY    39
#define FP_ELOOP        40
#define FP_EADDRINUSE   98
#define FP_EOPNOTSUPP   95
#define FP_ENOLCK       37
/* Open / AT flags (ARM64) */
#define FP_O_RDONLY     0
#define FP_O_WRONLY     1
#define FP_O_RDWR       2
#define FP_O_ACCMODE    3
#define FP_O_CREAT      0100
#define FP_O_EXCL       0200
#define FP_O_TRUNC      01000
#define FP_O_APPEND     02000
#define FP_O_NONBLOCK   04000
#define FP_O_DIRECTORY  040000
#define FP_O_NOFOLLOW   0100000
#define FP_O_CLOEXEC    02000000
#define FP_O_TMPFILE    020040000
#define FP_O_PATH       010000000

#define FP_AT_FDCWD             (-100)
#define FP_AT_SYMLINK_NOFOLLOW  0x100
#define FP_AT_EACCESS           0x200
#define FP_AT_REMOVEDIR         0x200
#define FP_AT_SYMLINK_FOLLOW    0x400
#define FP_AT_EMPTY_PATH        0x1000
#define FP_AT_NO_AUTOMOUNT      0x800
#define FP_AT_STATX_SYNC_TYPE   0x6000
#define FP_STATX_RESERVED       0x80000000U

#define FP_PROT_NONE    0
#define FP_PROT_READ    1
#define FP_PROT_WRITE   2
#define FP_PROT_EXEC    4
#define FP_MAP_SHARED   0x01
#define FP_MAP_PRIVATE  0x02
#define FP_MAP_FIXED    0x10
#define FP_MAP_ANONYMOUS 0x20
#define FP_MAP_FIXED_NOREPLACE 0x100000

#define FP_SIGSYS       31
#define FP_SIGKILL      9
#define FP_SIG_BLOCK    0
#define FP_SIG_UNBLOCK  1
#define FP_SIG_SETMASK  2
#define FP_SA_SIGINFO   0x00000004UL
#define FP_SA_RESTORER  0x04000000UL
#define FP_SA_ONSTACK   0x08000000UL
#define FP_SA_NODEFER   0x40000000UL
#define FP_SS_DISABLE   2
#define FP_SYS_SECCOMP  1

#define FP_S_IFMT       0170000
#define FP_S_IFDIR      0040000
#define FP_S_IFREG      0100000
#define FP_S_IFLNK      0120000
#define FP_S_ISDIR(m)   (((m) & FP_S_IFMT) == FP_S_IFDIR)
#define FP_S_ISREG(m)   (((m) & FP_S_IFMT) == FP_S_IFREG)
#define FP_S_ISLNK(m)   (((m) & FP_S_IFMT) == FP_S_IFLNK)

#define FP_PR_SET_NAME      15
#define FP_PR_GET_DUMPABLE  3
#define FP_PR_SET_DUMPABLE  4
#define FP_PR_GET_SECCOMP   21
#define FP_PR_SET_SECCOMP   22
#define FP_F_DUPFD          0
#define FP_F_DUPFD_CLOEXEC  1030
#define FP_F_GETFD          1
#define FP_F_GETFL          3
#define FP_F_SETFD          2
#define FP_FD_CLOEXEC       1
#define FP_CLOCK_MONOTONIC  1

struct fp_timespec {
    long tv_sec;
    long tv_nsec;
};

struct fp_stat {
    unsigned long st_dev;
    unsigned long st_ino;
    unsigned int  st_mode;
    unsigned int  st_nlink;
    unsigned int  st_uid;
    unsigned int  st_gid;
    unsigned long st_rdev;
    unsigned long __pad1;
    long          st_size;
    int           st_blksize;
    int           __pad2;
    long          st_blocks;
    long          fp_st_atime;
    unsigned long fp_st_atime_nsec;
    long          fp_st_mtime;
    unsigned long fp_st_mtime_nsec;
    long          fp_st_ctime;
    unsigned long fp_st_ctime_nsec;
    unsigned int  __unused4;
    unsigned int  __unused5;
};

struct fp_statx_ts {
    int64_t  tv_sec;
    uint32_t tv_nsec;
    int32_t  __reserved;
};

struct fp_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t __spare0[1];
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    struct fp_statx_ts stx_atime;
    struct fp_statx_ts stx_btime;
    struct fp_statx_ts stx_ctime;
    struct fp_statx_ts stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t stx_mnt_id;
    uint32_t stx_dio_mem_align;
    uint32_t stx_dio_offset_align;
    uint64_t __spare3[12];
};

/* aarch64 struct statfs (asm-generic): 120 bytes, f_flags at 80. */
struct fp_statfs {
    uint64_t f_type;
    uint64_t f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    uint64_t f_fsid;
    uint64_t f_namelen;
    uint64_t f_frsize;
    uint64_t f_flags;
    uint64_t f_spare[4];
};

struct fp_utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

struct fp_k_sigaction {
    void *sa_handler_fn;
    unsigned long sa_flags;
    void *sa_restorer;
    uint64_t sa_mask;
};

struct fp_siginfo {
    int si_signo;
    int si_errno;
    int si_code;
    int __pad0;
    uint64_t fp_si_call_addr;
    int fp_si_syscall;
    unsigned int fp_si_arch;
};

struct fp_ucontext {
    unsigned long uc_flags;
    void *uc_link;
    struct {
        void *ss_sp;
        int ss_flags;
        size_t ss_size;
    } uc_stack;
    uint64_t uc_sigmask[16]; /* 40..168 */
    uint64_t __mcontext_pad; /* 168..176 (sigcontext is 16-byte aligned) */
    uint64_t fault_address;  /* 176 */
    uint64_t regs[31];       /* 184 */
    uint64_t sp;             /* 432 */
    uint64_t pc;             /* 440 */
    uint64_t pstate;         /* 448 */
};
_Static_assert(offsetof(struct fp_ucontext, regs) == 184, "ucontext regs offset");
_Static_assert(offsetof(struct fp_ucontext, pc) == 440, "ucontext pc offset");

struct fp_linux_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    unsigned short d_reclen;
    unsigned char  d_type;
    char d_name[];
};

struct fp_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

#define FP_RESOLVE_NO_XDEV      0x01
#define FP_RESOLVE_NO_MAGICLINKS 0x02
#define FP_RESOLVE_NO_SYMLINKS  0x04
#define FP_RESOLVE_BENEATH      0x08
#define FP_RESOLVE_IN_ROOT      0x10
#define FP_RESOLVE_CACHED       0x20
#define FP_RESOLVE_VALID        0x3f

struct fp_msghdr {
    void         *msg_name;
    uint32_t      msg_namelen;
    uint32_t      __pad0;
    void         *msg_iov;
    size_t        msg_iovlen;
    void         *msg_control;
    size_t        msg_controllen;
    int           msg_flags;
    int           __pad1;
};

struct fp_mmsghdr {
    struct fp_msghdr msg_hdr;
    unsigned int msg_len;
};
_Static_assert(sizeof(struct fp_msghdr) == 56, "fp_msghdr layout");
_Static_assert(offsetof(struct fp_mmsghdr, msg_len) == 56,
               "fp_mmsghdr.msg_len offset");
_Static_assert(sizeof(struct fp_mmsghdr) == 64, "fp_mmsghdr layout");
#define FP_MSG_DONTWAIT 0x40
#define FP_MSG_WAITFORONE 0x10000

#define FP_SOL_SOCKET 1
#define FP_SCM_RIGHTS 1

struct fp_cmsghdr {
    size_t cmsg_len;
    int    cmsg_level;
    int    cmsg_type;
};
_Static_assert(sizeof(struct fp_cmsghdr) == 16, "cmsghdr size");
typedef long (*fp_gate_t)(long a0, long a1, long a2, long a3, long a4, long a5, long nr);
extern fp_gate_t g_fp_gate;

static inline long fp_sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    return g_fp_gate(a0, a1, a2, a3, a4, a5, nr);
}
static inline long fp_sc5(long nr, long a0, long a1, long a2, long a3, long a4) {
    return g_fp_gate(a0, a1, a2, a3, a4, 0, nr);
}
static inline long fp_sc4(long nr, long a0, long a1, long a2, long a3) {
    return g_fp_gate(a0, a1, a2, a3, 0, 0, nr);
}
static inline long fp_sc3(long nr, long a0, long a1, long a2) {
    return g_fp_gate(a0, a1, a2, 0, 0, 0, nr);
}
static inline long fp_sc2(long nr, long a0, long a1) {
    return g_fp_gate(a0, a1, 0, 0, 0, 0, nr);
}
static inline long fp_sc1(long nr, long a0) {
    return g_fp_gate(a0, 0, 0, 0, 0, 0, nr);
}
static inline long fp_sc0(long nr) {
    return g_fp_gate(0, 0, 0, 0, 0, 0, nr);
}

/* Raw pre-gate syscall (only for initial bootstrap before seccomp / gate page) */
static inline long fp_raw_sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

/* Minimal freestanding string/memory primitives */
static inline size_t fp_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static inline size_t fp_strnlen(const char *s, size_t max) {
    size_t n = 0;
    while (n < max && s[n]) n++;
    return n;
}

static inline int fp_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}

static inline int fp_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i])
            return (unsigned char)a[i] - (unsigned char)b[i];
    }
    return 0;
}

/* Clamp an rlim_t value (u64 on aarch64) into the launcher's u32 fd limit.
 * RLIM_INFINITY (~0ULL) saturates to UINT32_MAX rather than wrapping small. */
static inline uint32_t fp_clamp_u32(uint64_t v) {
    return v > UINT32_MAX ? UINT32_MAX : (uint32_t)v;
}

static inline char *fp_strcpy(char *dst, const char *src) {
    size_t i = 0;
    while ((dst[i] = src[i]) != '\0') i++;
    return dst;
}

static inline void *fp_memcpy(void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static inline void *fp_memset(void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (unsigned char)c;
    return dst;
}

static inline int fp_memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = (const unsigned char *)a;
    const unsigned char *y = (const unsigned char *)b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

static inline const char *fp_strchr(const char *s, int c) {
    for (; *s; s++) {
        if ((unsigned char)*s == (unsigned char)c) return s;
    }
    return c == 0 ? s : NULL;
}

static inline const char *fp_strrchr(const char *s, int c) {
    const char *last = NULL;
    for (; *s; s++) {
        if ((unsigned char)*s == (unsigned char)c) last = s;
    }
    return c == 0 ? s : last;
}

static inline const char *fp_strstr(const char *hay, const char *needle) {
    if (!needle[0]) return hay;
    for (; *hay; hay++) {
        const char *h = hay, *n = needle;
        while (*h && *n && *h == *n) { h++; n++; }
        if (!*n) return hay;
    }
    return NULL;
}
void __clear_cache(void *start, void *end);

int fp_snprintf(char *buf, size_t size, const char *fmt, ...);
void fp_log(const char *fmt, ...);

#endif
