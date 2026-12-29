/* Control / observation API for the unit-test syscall stubs. */
#ifndef FP_UNIT_STUBS_H
#define FP_UNIT_STUBS_H

#include <stddef.h>
#include <stdint.h>

/* Reset config/state, fake fds, mem-files, logs. Call before each case. */
void stubs_reset_cfg(void);

/* fd-2 (stderr) write recorder: warn-once assertions. */
void stub_write_reset(void);
int stub_write_calls_fd(int fd);
const char *stub_last_write(int fd, long *len_out);

/* mprotect call log. */
void stub_mprot_reset(void);
int stub_mprot_count(void);
void stub_mprot_get(int i, uintptr_t *addr, size_t *len, long *prot);
/* After stub_mprot_fail_prot(prot), calls whose requested prot matches
 * exactly fail with -EACCES (still logged). Used for seal-rollback tests. */
void stub_mprot_fail_prot(long prot);
void stub_mprot_clear_fail(void);
/* munmap call counter (relay pool rollback assertions). */
void stub_munmap_reset(void);
int stub_munmap_count(void);

/* Count of openat("/proc/self/stat") calls (svc_patch thread check). */
void stub_stat_reset(void);
int stub_stat_opens(void);

/* /proc/self/mem + pwrite64 recorder (file-backed svc publish). */
void stub_mem_reset(void);
int stub_mem_opens(void);
void stub_mem_open_fail(int fail);
void stub_pwrite_fail_after(int n); /* 0-based successful-write limit; <0 off */
void stub_pwrite_eintr(int count);  /* first count attempts return -EINTR */
void stub_pwrite_short_once(int n); /* next pwrite copies+returns n (<4 short write) */
int stub_pwrite_calls(void);
int stub_pwrite_ok(void);

/* In-memory file store backing cache-file openat/read/write/rename. */
void stub_cache_inject(const char *path, const void *data, size_t len);
int stub_cache_exists(const char *path);
size_t stub_cache_len(const char *path);
void stub_cache_clear(void);

/* Register a caller-held fd number (e.g. dirfd 3) resolving to a path. */
void stub_fd_alias(int num, const char *path);
long stub_unexpected(void);

/* copy_from_guest instrumentation: count calls and optionally reject a
 * source address range with -EFAULT without dereferencing it. */
int stub_copy_from_guest_calls(void);
void stub_copy_from_guest_fail_range(uintptr_t lo, uintptr_t hi);
#endif
