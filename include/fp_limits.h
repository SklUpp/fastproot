/* Runtime limits with their reason, in one place.  Every value is a hard
 * ceiling enforced by the loader: exceeding it degrades explicitly (warning,
 * E2BIG/ELOOP/ENOMEM) rather than silently truncating. */
#ifndef FP_LIMITS_H
#define FP_LIMITS_H

/* Tier B: patched `svc #0` sites per exec image.  The provenance table is a
 * static array in the loader; overflow keeps the trailing sites on SIGSYS. */
#define FP_SVC_MAX_SITES        8192

/* Tier B svc cache files kept in tmp_dir.  Older entries are evicted by mtime
 * when the directory grows past this; a rebuild of the cache costs one scan. */
#define FP_SVC_CACHE_MAX_FILES  256

/* execve resolution: shebang/interpreter chain length and recursion depth.
 * Deeper chains are refused with ELOOP. */
#define FP_EXEC_CHAIN_MAX       12
#define FP_EXEC_DEPTH_MAX       4

/* Stack-resident argv/envp block handed to the kernel by execve.  It must fit
 * the SIGSYS altstack frame budget below and the kernel's per-exec limits.
 * Larger blocks (up to FP_EXEC_BLOCK_HARD_MAX) are mmap'd instead. */
#define FP_EXEC_BLOCK_MAX       16384
#define FP_EXEC_BLOCK_HARD_MAX  (1024U * 1024U)

/* Anonymous pool that holds resolved exec paths and shebang words. */
#define FP_SHEBANG_POOL_MAX     32768

/* Absolute minimum alternate stack needed to run the dispatcher in place.
 * Below it, vfork children are demoted to fork rather than overflowing. */
#define FP_ALTSTACK_FRAME_MIN   24576

/* Private alternate signal stack installed by the runtime before guest entry.
 * SIGSYS frames must not land below the guest stack pointer: leaf functions
 * compiled with a red zone keep locals there and a signal frame would clobber
 * them.  Guest-installed altstacks are still honoured once the guest calls
 * sigaltstack(2). */
#define FP_RUNTIME_ALTSTACK_SIZE (128U * 1024U)

_Static_assert(FP_EXEC_BLOCK_MAX < FP_ALTSTACK_FRAME_MIN,
               "exec argv/envp block must fit the signal altstack frame");
_Static_assert(FP_EXEC_DEPTH_MAX > 0 && FP_EXEC_CHAIN_MAX >= FP_EXEC_DEPTH_MAX,
               "interpreter chain limits are inconsistent");
_Static_assert(FP_SHEBANG_POOL_MAX >= FP_EXEC_BLOCK_MAX,
               "path pool must hold the largest exec block");

#endif
