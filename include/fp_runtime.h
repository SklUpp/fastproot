#ifndef FP_RUNTIME_H
#define FP_RUNTIME_H

#include "fp_config.h"
#include "fp_sys.h"
#include <elf.h>

/* Special path markers returned by fp_translate_path */
#define FP_SPECIAL_NONE      0
#define FP_SPECIAL_PROC_EXE  1
#define FP_SPECIAL_PROC_ROOT 2
#define FP_SPECIAL_PROC_CWD  3
#define FP_SPECIAL_PROC_FD   4

typedef struct {
    /* Altstack span FIRST (trigger: pool places a PROT_NONE guard page before
     * each slot).  128 KiB matches FP_RUNTIME_ALTSTACK_SIZE; the vfork-child
     * execve trap re-enters the loader on it and exceeds 32 KiB. */
    __attribute__((aligned(16))) char stack_pad[128 * 1024];
    char host1[FP_PATH_MAX];
    char guest1[FP_PATH_MAX];
    char host2[FP_PATH_MAX];
    char guest2[FP_PATH_MAX];
    char scratch[FP_PATH_MAX];
    char scratch2[FP_PATH_MAX];
    /* Saved src path: translate borrows host1/guest1/host2/guest2 as cursors. */
    char xhost1[FP_PATH_MAX];
    char xguest1[FP_PATH_MAX];
    /* Walker: final symlink resolved through l2s backing (stats as hardlink). */
    uint32_t l2s_hit;
    /* Overlay copy-up work buffers: off the altstack (see stack_pad). */
    char ov_up[FP_PATH_MAX];
    char ov_lo[FP_PATH_MAX];
    char ov_tmp1[FP_PATH_MAX];
    char ov_tmp2[FP_PATH_MAX];
    char ov_data[FP_PATH_MAX];
    char ov_guest[FP_PATH_MAX];
    /* Validated incoming user_path; dedicated because other buffers may alias
     * caller guest_out/host_out and survive nested validate translates. */
    char upath[FP_PATH_MAX];
    /* Synthetic dirent staging (<=512B); published via copy_to_guest, never direct. */
    char dent_stage[512];
    /* Overlay translation mode carried by slotless threads' dispatch scratch. */
    int ov_mode;
    /* Mode-12 fd identity (fd_overlay_upper_path / detached temp). */
    volatile int fd_id_valid;
    volatile unsigned long fd_dev;
    volatile unsigned long fd_ino;
} FpScratch;
_Static_assert(offsetof(FpScratch, stack_pad) % 16 == 0,
               "stack_pad (altstack ss_sp) must be 16-byte aligned");
_Static_assert(sizeof(((FpScratch *)0)->stack_pad) == 128 * 1024,
               "stack_pad must match FP_RUNTIME_ALTSTACK_SIZE (128 KiB): "
               "the vfork-child execve trap re-enters the loader on it");

extern FpConfig *g_cfg;
extern FpProcState g_state;
extern uint64_t g_gate_addr;
extern uint64_t g_page_size;

/* Syscall availability measured once at startup (features.c); bit i set means
 * the host resolves that nr.  Bit order follows FEATURE_PROBE in fp_nr_table.h
 * (test_registry.c pins the pairing). */
enum {
    FP_FEAT_STATX = 0,
    FP_FEAT_FCHMODAT2,
    FP_FEAT_OPENAT2,
    FP_FEAT_FACCESSAT2,
    FP_FEAT_RSEQ,
    FP_FEAT_FUTEX_WAITV,
    FP_FEAT_ROBUST_LIST,
    FP_FEAT_CLONE3,
    FP_FEAT_IO_URING_SETUP,
    FP_FEAT_LANDLOCK_CREATE_RULESET,
    FP_FEAT_LANDLOCK_ADD_RULE,
    FP_FEAT_LANDLOCK_RESTRICT_SELF,
    FP_FEAT_MEMFD_SECRET,
    FP_FEAT_MAP_SHADOW_STACK,
    FP_FEAT_STATMOUNT,
    FP_FEAT_LISTMOUNT,
    FP_FEAT_MEMFD_CREATE,
    FP_FEAT_PIDFD_OPEN,
    FP_FEAT_COUNT
};
extern uint32_t g_features;
#define fp_have(f) ((g_features >> (uint32_t)(f)) & 1U)
void fp_features_probe(void);
void fp_features_dump(void);
void fp_ro_registry_init(void);
/* Format table as "name=0/1 ..." (no prefix/newline) for --probe JSON; returns bytes written. */
int fp_features_format(char *buf, size_t size);

/* Scratch slot pool (async-signal-safe, zero heap locks) */
int fp_scratch_init(void);
FpScratch *fp_scratch_acquire(void);
/* Slotless overlay thread binding: the active FpScratch itself records its
 * thread key so >FP_OV_THREAD_SLOTS live threads still get per-thread mode. */
void fp_scratch_bind_key(FpScratch *s, uint64_t key);
void fp_scratch_unbind_key(uint64_t key);
FpScratch *fp_scratch_find_bound(uint64_t key);
/* Pool slot backing this thread's dispatch stack, or NULL on an external stack
 * or nested re-entry.  A successful claim marks data_busy; pair with
 * fp_scratch_unbusy() on the same thread. */
FpScratch *fp_scratch_from_sp(void);
void fp_scratch_unbusy(FpScratch *s);
void fp_scratch_release(FpScratch *s);
FpScratch *fp_scratch_acquire_save(FpScratch **prev_out);
void fp_scratch_release_restore(FpScratch *s, FpScratch *prev);
int fp_relocate_extra_context(char *resv, size_t resv_len,
                              char *dst, size_t dst_avail);

/* Path translation (path.c) */
#define FP_XLATE_NO_SYMLINKS 0x1U
#define FP_XLATE_NO_XDEV     0x2U
#define FP_XLATE_IN_ROOT     0x4U
#define FP_XLATE_FD_REOPEN   0x8U  /* open may follow an external fd/N magic link */
#define FP_XLATE_NO_MAGICLINKS 0x10U
int fp_path_has_magiclink(const char *path);
long fp_copy_guest_path(const char *user_path, FpScratch *s,
                        char *dst, size_t dst_sz);
int fp_translate_path(int dirfd, const char *user_path, int follow_final,
                      char *host_out, char *guest_out, int *special_out,
                      FpScratch *s);
int fp_translate_path_ex(int dirfd, const char *user_path, int follow_final,
                         char *host_out, char *guest_out, int *special_out,
                         unsigned flags, FpScratch *s);
int fp_translate_path_stat(int dirfd, const char *user_path, int follow_final,
                           char *host_out, char *guest_out, int *special_out,
                           struct fp_stat *st_out, int *st_valid, int *st_rc,
                           FpScratch *s);
int fp_translate_path_stat_ex(int dirfd, const char *user_path, int follow_final,
                              char *host_out, char *guest_out, int *special_out,
                              struct fp_stat *st_out, int *st_valid, int *st_rc,
                              unsigned flags, FpScratch *s);
int fp_translate_path_scoped_ex(int dirfd, const char *user_path, int follow_final,
                                char *host_out, char *guest_out, int *special_out,
                                unsigned flags, FpScratch *s,
                                const char *scope_base_guest);
int fp_translate_clean_fd(int dirfd, const char *user_path,
                          char *host_out, char *guest_out,
                          int *pinned_dirfd, int *pinned_slot,
                          const char **base_out, FpScratch *s);
void fp_fdcache_release(int slot);
void fp_dircache_drop_fd(const char *guest_dir);
void fp_dircache_drop_all_fds(void);
/* Block pin lookups across a non-CLOEXEC close_range sweep + kernel close. */
void fp_dircache_close_range_begin(void);
void fp_dircache_close_range_end(void);
/* Drop (never close) a cached O_PATH dirfd that a guest dup/dup3/fcntl just replaced. */
void fp_fdcache_drop_dirfd(int fd);
/* Copy `in` with the chroot prefix (virtual root) stripped. */
void fp_vroot_strip(const char *in, char *out, size_t out_sz);
void fp_cwd_get(char *out, size_t out_sz);
void fp_cwd_set(const char *cwd);
void fp_virtual_root_get(char *out, size_t out_sz);
void fp_virtual_root_set(const char *root);
int fp_is_virtual_bind_parent(const char *guest_path);
int fp_guest_to_host(const char *guest_path, char *host_out);
int fp_detranslate_path(const char *host_path, char *guest_out);
const char *fp_compat_guest_for_host(const char *h, char *out, size_t out_sz);
int fp_is_mountpoint(const char *guest_path);
/* 1 when the guest path lives on a bind mounted read-only. */
int fp_guest_is_ro_bind(const char *guest_path);
/* 1 when the guest path is covered by an explicit bind (including a file bind). */
int fp_guest_has_covering_bind(const char *guest_path);
int fp_host_is_ro_prefix(const char *host_path);
int fp_proc_escape_subpath(const char *guest_path);
int fp_vdir_guest(int fd, char *out, size_t out_sz);
void fp_dircache_invalidate(void);
/* Snapshot the directory invalidation epoch; *shared is 1 when the returned
 * snapshot is the cross-process shared word and 0 for the process-local
 * fallback. */
uint32_t fp_dir_epoch_snapshot(int *shared);
void fp_locks_reset_after_fork(void);
int fp_guest_range_ok(const void *ptr, size_t len, int want_write);
int fp_in_vfork_child(void);
/* Unified guest-memory copy (process_vm_* when allowed, else /proc/self/maps
 * validation or memfd fallback).  to_guest=1: host->guest; 0: guest->host.
 * Returns 0, -FP_EFAULT for a bad guest pointer, or -errno. */
long fp_copy_guest_safe(void *dst, const void *src, size_t len, int to_guest);
/* Syscall policy (nr_policy.c): pure decisions, lazily built fail-closed bitmap. */
#define FP_AF_UNIX 1
#define FP_SOCKADDR_PATH_MAX 108
#define FP_SOCKADDR_STORAGE_SIZE 128

struct fp_sockaddr_un {
    uint16_t sun_family;
    char sun_path[FP_SOCKADDR_PATH_MAX];
};

struct __attribute__((aligned(8))) fp_sockaddr_storage {
    uint16_t ss_family;
    char __data[FP_SOCKADDR_STORAGE_SIZE - 2];
};
_Static_assert(sizeof(struct fp_sockaddr_storage) == FP_SOCKADDR_STORAGE_SIZE,
               "sockaddr_storage");

/* 1 when nr is a fail-closed policy row; label_out (optional) gets its label.
 * Matches on the low 16 bits (required alias rule). */
int fp_nr_fail_closed(long nr, const char **label_out);

/* Recoverable open-path errors: compat-namespace retry / virtual-bind-parent retry. */
int fp_errno_compat_retry(long err);
int fp_errno_bind_parent_retry(long err);

/* AF_UNIX sockaddr lengths: guest->host max copy (1..107) or host->guest strlen,
 * -1 when not an AF_UNIX pathname; bounds include the terminating NUL. */
long fp_sockaddr_guest_name_len(const struct fp_sockaddr_un *addr, long addrlen);
long fp_sockaddr_host_name_len(const struct fp_sockaddr_un *kaddr, uint32_t klen);
int fp_sockaddr_host_path_fits(size_t len);
int fp_sockaddr_guest_path_fits(size_t len);
/* Bytes to copy from 128-byte kernel storage into guest_cap; length is kernel's real length. */
uint32_t fp_sockaddr_copy_len(uint32_t klen, uint32_t guest_cap);

/* Trap & dispatch (trap.c) */
void fp_trap_init(void);
int fp_guest_seccomp_active(void);
/* Kernel-mediated copies while guest seccomp is active: 0 ok, -EFAULT bad
 * pointer, -ENOSYS/-EPERM if memfd scratch unavailable (then direct copy ok). */
long fp_safe_copy_from_guest(void *dst, const void *src, size_t len);
long fp_safe_copy_to_guest(void *dst, const void *src, size_t len);
/* Overlay translation modes, stored per thread and consumed by fp_overlay_map_guest(). */
enum FpOverlayMode {
    FP_OV_MODE_READ = 0,          /* default/read-only syscall */
    FP_OV_MODE_MUTATE = 1,        /* other mutating syscalls (metadata, O_TMPFILE) */
    FP_OV_MODE_OPEN_READ = 2,     /* open read-only */
    FP_OV_MODE_OPEN_CREAT = 3,    /* open O_CREAT without O_EXCL */
    FP_OV_MODE_OPEN_WRITE = 4,    /* open for write without O_CREAT */
    FP_OV_MODE_OPEN_CREAT_EXCL = 5, /* open O_CREAT|O_EXCL */
    FP_OV_MODE_LOOKUP = 6,        /* path-walk lookup: ignore whiteouts */
    FP_OV_MODE_RMDIR = 7,         /* rmdir: lower children in merged view */
    FP_OV_MODE_RENAME = 8,        /* rename source/destination */
    FP_OV_MODE_UNLINK = 9,        /* unlink: lower-only delete by caller */
    FP_OV_MODE_CREATE_DST = 10,   /* mkdir/symlink/mknod/link destination */
    FP_OV_MODE_RENAME_DST = 11,   /* rename destination: never copy victim up */
    FP_OV_MODE_FD_MUTATE = 12,    /* fd-based metadata mutation */
    FP_OV_MODE_OPEN_CREAT_TRUNC = 13, /* O_CREAT + O_TRUNC metadata copy-up */
    FP_OV_MODE_OPEN_WRITE_TRUNC = 14  /* O_TRUNC without O_CREAT metadata copy-up */
};
void fp_overlay_set_write(int on);
int fp_overlay_mode(void);
void fp_overlay_after_fork(void);
void fp_overlay_invalidate_tls_key(uint64_t tp);
FpScratch *fp_overlay_bound_scratch(void);
void fp_overlay_bind_scratch(FpScratch *s);
int fp_overlay_whiteout(const char *guest);
int fp_overlay_map_guest(const char *guest, char *host_out, FpScratch *s);
int fp_overlay_hidden(const char *dir_guest, const char *name);
int fp_overlay_clear_whiteout(const char *guest);
int fp_overlay_gone(const char *guest);
int fp_overlay_mark_opaque(const char *guest);
int fp_overlay_clear_opaque(const char *guest);
int fp_overlay_is_opaque(const char *guest);
int fp_overlay_delete_lower(const char *guest, int flags);
int fp_overlay_dir_has_visible_children(const char *guest, FpScratch *s);
void fp_guest_seccomp_restore(int active, int has_trap);
int fp_guest_seccomp_has_trap(void);
void fp_sigsys_handler(int sig, struct fp_siginfo *info, void *uctx);
long fp_svc_dispatch(uint64_t *regs, uint64_t resume_pc);
long fp_preload_dispatch(long a0, long a1, long a2, long a3, long a4, long a5, long nr);
long fp_exec_in_process(const char *user_path, char *const argv[], char *const envp[],
                        int dirfd, int flags, uint64_t exec_mask, int has_mask);

/* Binary svc #0 patcher (svc_patch.c).  ehdr/phdrs must be the loader's safe
 * file-read copies (LoadedElf.ehdr_copy/phdrs), never guest-mapping pointers
 * that may be PROT_NONE.  Batch pipeline: emit relays, seal pool RX once,
 * publish into .text; seal failure unmaps and leaves .text untouched.
 * File-backed mappings publish via /proc/self/mem to avoid SELinux execmod. */
typedef struct {
    uintptr_t load_bias;
    const Elf64_Ehdr *ehdr;
    const Elf64_Phdr *phdrs;
    const char *path_hint;
    uintptr_t relay_hint;
    int is_file_backed; /* 1: map came from the file, publish via /proc/self/mem */
} FpSvcPatchReq;
#define FP_SVC_PATCH_BATCH_MAX 4
/* guaranteed_st=1 skips /proc/self/stat when single-threaded (loader post-execve). */
void fp_svc_patch_batch(const FpSvcPatchReq *reqs, size_t nreqs, int guaranteed_st);
void fp_svc_patch_elf(uintptr_t load_bias, const Elf64_Ehdr *ehdr,
                      const Elf64_Phdr *phdrs, const char *path_hint,
                      uintptr_t relay_hint);
int fp_svc_is_supported_nr(int nr);
/* Probe metrics: patchable registry rows, and cache format generation. */
unsigned fp_svc_supported_count(void);
unsigned fp_svc_cache_gen(void);

/* Assembly entry points (loader_entry.S) */
extern char fp_gate_code[];
extern char fp_gate_code_end[];
extern char fp_clone_child_resume[];
void fp_rt_sigreturn_trampoline(void);
void fp_jump_to_guest(uint64_t entry_pc, uint64_t guest_sp) __attribute__((noreturn));
void fp_svc_entry(void);

#endif
