/* Cross-file declarations for the modules split out of trap.c (Wave 4):
 * scratch.c, vdir.c, sock_unix.c, fake_proc.c, ro_bind.c, cred.c,
 * guest_mem.c, l2s.c, dac.c, clone.c, dents.c.
 * Behavior-preserving split: only linkage changed, no semantics. */
#ifndef FP_TRAP_INTERNAL_H
#define FP_TRAP_INTERNAL_H

#include "fp_runtime.h"

/* scratch.c */
extern int g_proc_pid;
extern volatile uint32_t g_vfork_active;
FpScratch *trap_scratch_get(FpScratch **prev_out, int *owned_out);
void trap_scratch_put(FpScratch *s, FpScratch *prev, int owned);

/* vdir.c */
int has_bind_children(const char *guest_dir);
int vdir_fd_identity(int fd, uint64_t *dev, uint64_t *ino, int *is_dir);
int vdir_register(int fd, const char *guest_dir, int synthetic);
void vdir_store(int fd, uint32_t emitted, int kernel_eof, int done,
                uint64_t eof_pos, uint64_t ov_off);
int vdir_snapshot(int fd, char *dir_guest, size_t dir_guest_sz,
                  int *is_syn, int *already_done, int *kernel_eof,
                  uint32_t *emitted, uint64_t *eof_pos, uint64_t *ov_off,
                  uint64_t *slot_dev, uint64_t *slot_ino);
void vdir_alias(int oldfd, int newfd);
void guest_fd_forget(int fd);

/* sock_unix.c */
int sock_addr_localize(const struct fp_sockaddr_un *addr, long addrlen,
                       struct fp_sockaddr_un *kua);
long handle_unix_sock_addr(long nr, long sockfd, const struct fp_sockaddr_un *addr,
                           long addrlen, FpScratch *s);
long handle_get_sock_name(long nr, long sockfd, struct fp_sockaddr_un *addr,
                          uint32_t *addrlen, FpScratch *s);
long handle_accept(long nr, long sockfd, long uaddr, long uaddrlen, long flags,
                   FpScratch *s);
long handle_recvfrom(long sockfd, long buf, long len, long flags, long uaddr,
                     long uaddrlen, FpScratch *s);
void sock_rights_forget(const struct fp_msghdr *msg, FpScratch *s);
long sock_sendmsg_one(long fd, long umsg_ptr, long flags, FpScratch *s,
                      int umsg_local);
long sock_recvmsg_one(long fd, long umsg_ptr, long flags, FpScratch *s,
                      int umsg_local);

/* fake_proc.c */
long fake_proc_open(const char *upath, int fl, FpScratch *s);
int fake_proc_meta(const char *upath);
void fake_proc_fill_stat(const char *upath, struct fp_stat *st);
void fake_proc_fill_statx(const char *upath, struct fp_statx *sx);

/* ro_bind.c */
long ro_deny(const char *guest);
long ro_deny_open(const char *guest, int flags);
int ro_ino_has(long fd);
void ro_ino_add(long fd);
int fd_overlay_upper_path(long fd, FpScratch *s, int allow_path);
/* Detached mode-12 temp fd from the latest fd_overlay_upper_path()==1 on
 * this thread, or -1 for a normal upper-path mapping.  When >= 0 the
 * mapping's host path is empty: operate on this fd directly. */
int fp_overlay_tmp_fd(void);
void fp_overlay_tmp_detached_clear(void);
/* Copy an anonymous/unlinked regular fd into upper `dst` without replacing
 * an existing destination (linkat AT_EMPTY_PATH fallback). */
int fp_overlay_link_fd(int fd, const char *dst, FpScratch *s);
int fd_guest_ro(long fd, FpScratch *s);

/* cred.c */
uint32_t guest_owner_uid(uint32_t host_uid);
uint32_t guest_owner_gid(uint32_t host_gid);
long fake_setuid(long uid);
long fake_setgid(long gid);
long fake_setreuid(long ruid, long euid);
long fake_setregid(long rgid, long egid);
long fake_setresuid(long ruid, long euid, long suid);
long fake_setresgid(long rgid, long egid, long sgid);
long fake_setfsuid(long uid);
long fake_setfsgid(long gid);
long fake_setgroups(void);
long fake_fchown(long fd);

/* trap.c helpers used by the split modules */
int guest_dirfd_guest(int dfd, char *out, size_t outsz, FpScratch *s);
extern volatile uint64_t g_brk_word;
extern volatile uint64_t g_sigact_word;

/* clone.c */
extern volatile uint32_t g_sigsys_kill_active;
long handle_clone3(long a0, long a1, long a2, long a3, long a4,
                   struct fp_ucontext *uc);
long handle_clone(long a0, long a1, long a2, long a3, long a4,
                  struct fp_ucontext *uc);

/* dents.c */
long read_dents_filtered(int fd, void *buf, size_t sz, const char *dir_guest);
long handle_getdents64(int fd, void *buf, size_t sz);

/* guest_mem.c */
extern volatile int g_safecopy_fd;
extern volatile uint64_t g_safecopy_word;
long copy_to_guest(void *dst, const void *src, size_t len);
long copy_from_guest(void *dst, const void *src, size_t len);
void safecopy_fd_replaced(long fd);
void ro_rd_fd_replaced(long fd);
void ro_rd_fd_replaced_range(long first, long last);
long stage_guest_path(const char *upath, FpScratch *s, const char **out);
long guest_path_empty(const char *upath);

/* l2s.c */
#define FP_L2S_FD_MAX 4096
#define FP_L2S_FD_WORDS (FP_L2S_FD_MAX / 64)
extern uint64_t g_l2s_fd_known[FP_L2S_FD_WORDS];
extern uint64_t g_l2s_fd_is[FP_L2S_FD_WORDS];
extern uint64_t g_l2s_fd_dev[FP_L2S_FD_MAX];
extern uint64_t g_l2s_fd_ino[FP_L2S_FD_MAX];
void l2s_fd_clear(long fd);
void l2s_fd_clear_range(uint32_t first, uint32_t last);
void l2s_fd_clear_all(void);
int l2s_resolve_target(const char *link_host, const char *target,
                       char *out_host);
int l2s_convert_and_link(FpScratch *s);
int l2s_local_base(const char *target);
void l2s_gc_for_target(FpScratch *s, const char *link_host,
                       const char *target);
void l2s_gc_after_unlink(FpScratch *s);
int l2s_rmdir_removable(const char *name);

/* dac.c */
#define FP_DAC_SLOTS 64
struct fp_dac_slot {
    uint64_t dev;
    uint64_t ino;
    uint32_t orig;
    uint32_t refs;
    uint32_t used;
};
extern struct fp_dac_slot g_dac_slots[FP_DAC_SLOTS];
extern volatile uint64_t g_dac_word;
int dac_override_eligible(const char *host, const char *guest);
int dac_parent_widen(const char *host, char *parent, size_t cap,
                     uint32_t *orig, uint64_t *dev_out, uint64_t *ino_out);
void dac_parent_restore_w(const char *parent, uint32_t orig, int w,
                          uint64_t dev, uint64_t ino);
long dac_open_override(const char *host, const char *guest, int fl,
                       long mode, const struct fp_open_how *open2,
                       long res, FpScratch *s);
long dac_rename_override(long nr, long a4, FpScratch *s, long res);
long dac_unlink_override(FpScratch *s, long res, long flags);
long dac_mkdir_override(FpScratch *s, long res, long mode);
long dac_symlink_override(long target, FpScratch *s, long res);
long dac_mknod_override(FpScratch *s, long res, long mode, long dev);
long dac_link_override(FpScratch *s, long res, long src_fd,
                       long src_path, long flags);
long dac_l2s_convert(FpScratch *s);
int guest_xattr_is_security_capability(long uname);

/* Shared vdir constants/globals (defined in vdir.c) */
#define FP_DIRFD_SAFE_SZ 4096
#define FP_SYNTH_BASE 0x7fff0000ULL
extern uint8_t g_dirfd_safe[FP_DIRFD_SAFE_SZ];
extern uint8_t g_vdir_probed[FP_DIRFD_SAFE_SZ];
void vdir_clear(int fd);
void vdir_clear_range(uint32_t first, uint32_t last);
void vdir_after_fork(void);

/* scratch.c bounds + lock primitives (defined in scratch.c) */
extern uintptr_t g_scratch_lo, g_scratch_hi;
uint32_t fp_thread_token(void);
int tid_lock_acquire(volatile uint64_t *word, uint32_t tid);
void tid_lock_release(volatile uint64_t *word);

/* trap.c guest argv/envp/auxv state */
extern uintptr_t fp_guest_argv_addr;
extern uintptr_t fp_guest_envp_addr;
extern uintptr_t fp_guest_auxv_addr;
extern uint32_t fp_guest_argc;
extern uint32_t fp_guest_envc;
extern uint32_t fp_guest_auxv_words;

/* Directory-fd identity slot type (defined in vdir.c) */
#define FP_MAX_VDIRS 64
typedef struct {
    volatile uint32_t lock;
    int fd;
    uint8_t done;
    uint8_t synthetic;
    uint8_t kernel_eof;
    uint8_t used;
    uint32_t emitted;
    uint64_t eof_pos;
    uint64_t ov_off;
    uint64_t dev;
    uint64_t ino;
    char guest[FP_PATH_MAX];
} FpVdirSlot;
extern FpVdirSlot g_vdirs[FP_MAX_VDIRS];
extern volatile uint64_t g_vdir_mask;
extern volatile uint64_t g_vdir_word;
extern volatile uint32_t g_vdir_high_count;

/* Termios layouts for ioctl_termios2 (trap.c) */
struct fp_termios {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[19];
};
struct fp_termios2 {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[19];
    uint32_t c_ispeed, c_ospeed;
};

/* scratch.c runtime altstack + post-fork pool reset */
extern unsigned char g_runtime_altstack[FP_RUNTIME_ALTSTACK_SIZE];
void runtime_altstack_install(void *sp, size_t size);
void fp_scratch_reset_all(void);

/* ro_bind.c lock words (fork reset needs them) */
extern volatile uint64_t g_ro_lock;
extern volatile uint64_t g_ro_global_lock;
void ro_global_after_fork(void);

/* trap.c lock/in-flight words (fork reset needs them) */
extern volatile uint64_t g_proxy_lock;
extern volatile uint32_t g_guest_seccomp_pending;

/* fake_proc.c / sock_unix.c helpers also used by trap.c dispatch */
int is_proc_leaf(const char *p);
long abstract_autobind(long sockfd);
long prepare_unix_sock_addr_any(const struct fp_sockaddr_un *addr, long addrlen,
                                struct fp_sockaddr_un *kaddr, uint32_t *klen_out,
                                int *pin_fd_out, FpScratch *s, int is_bind);

#endif
