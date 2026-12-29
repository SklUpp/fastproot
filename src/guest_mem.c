/* guest_mem -- split from trap.c (Wave 4, behavior-preserving).
 * Guest-memory range validation and safe copy helpers.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* Validate a guest range against /proc/self/maps, streamed line by line
 * (a dynamic guest can have far more than 32 KiB of maps text, and the
 * stack/BSS VMAs sit near the end).  The gate open/read/close used here
 * are syscalls any workable sandbox must allow for the guest's own I/O,
 * unlike memfd_create/process_vm_* which kill-on-deny profiles (file(1)'s
 * libseccomp sandbox) reject with SECCOMP_RET_KILL_PROCESS: a kernel-copy
 * helper syscall there kills the process before it can fall back.
 * Returns 1 when [ptr, ptr+len) is fully covered by VMAs with the wanted
 * permission (contiguously — a PROT_NONE/unmapped hole in the middle is a
 * failure, not just bad endpoints), 0 when not fully covered, -1 when
 * unavailable (memfd fallback). */
/* Stack-local buffers: this leaf runs on the 128 KiB handler stack, so
 * per-call chunk/line arrays make the function fully reentrant — no
 * global busy flag for a signal-interrupted holder to strand (which
 * forced nested copies onto the memfd path), and no fork reset.  Only
 * the address-range + permission prefix of each maps line (<40 bytes)
 * is parsed, so a 128-byte line buffer suffices regardless of path
 * length.  W6-B4: the read chunk is 4 KiB from a fresh scratch slot when
 * one is available (fewer /proc/self/maps reads on Linux 4.4 without
 * process_vm_*), else a 1 KiB stack buffer. */
static int fp_guest_range_ok_chunk(const void *ptr, size_t len, int want_write,
                                   char *chunk, size_t chunk_sz) {
    if (len == 0) return 1;
    uintptr_t p0 = (uintptr_t)ptr;
    uintptr_t p1 = p0 + (uintptr_t)len;
    if (p1 < p0) return 0;
    char line[128];
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    while (fd == -FP_EINTR)
        fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (fd < 0) return -1;
    char want = want_write ? 'w' : 'r';
    int wi = want_write ? 1 : 0;
    uintptr_t next = p0;   /* coverage frontier: [p0, next) validated */
    int stop = 0;          /* covered, gap, or past-range: terminal */
    size_t llen = 0;
    while (!stop) {
        long n = fp_sc3(FP_NR_read, fd, (long)chunk, (long)chunk_sz);
        if (n == -FP_EINTR) continue;
        if (n <= 0) break;
        for (long k = 0; k < n && !stop; k++) {
            char c = chunk[k];
            if (c != '\n') {
                if (llen < sizeof(line)) line[llen++] = c;
                continue;
            }
            size_t i = 0;
            uintptr_t s = 0, e = 0;
            int bad = 0;
            while (i < llen) {
                char ch = line[i++];
                if (ch >= '0' && ch <= '9') s = (s << 4) | (uintptr_t)(ch - '0');
                else if (ch >= 'a' && ch <= 'f') s = (s << 4) | (uintptr_t)(ch - 'a' + 10);
                else if (ch >= 'A' && ch <= 'F') s = (s << 4) | (uintptr_t)(ch - 'A' + 10);
                else if (ch == '-') break;
                else { bad = 1; break; }
            }
            if (!bad) {
                while (i < llen) {
                    char ch = line[i++];
                    if (ch >= '0' && ch <= '9') e = (e << 4) | (uintptr_t)(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') e = (e << 4) | (uintptr_t)(ch - 'a' + 10);
                    else if (ch >= 'A' && ch <= 'F') e = (e << 4) | (uintptr_t)(ch - 'A' + 10);
                    else break;
                }
                while (i < llen && line[i] == ' ') i++;
                if (i + wi < llen && line[i + wi] == want && e > s) {
                    if (s <= next) {
                        if (e > next) next = e < p1 ? e : p1;
                        if (next >= p1) stop = 1;
                    } else {
                        /* s > next: a hole (or past the range).  Maps are
                         * sorted, so no later VMA can extend coverage. */
                        stop = 1;
                    }
                }
            }
            llen = 0;
        }
    }
    (void)fp_sc1(FP_NR_close, fd);
    return next >= p1 ? 1 : 0;
}

int fp_guest_range_ok(const void *ptr, size_t len, int want_write) {
    /* A fresh slot's scratch is not live caller state; bound dispatcher
     * scratch fields may hold path data, so never borrow those. */
    FpScratch *prev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&prev);
    if (s) {
        int r = fp_guest_range_ok_chunk(ptr, len, want_write,
                                        s->scratch, FP_PATH_MAX);
        fp_scratch_release_restore(s, prev);
        return r;
    }
    char chunk[1024];
    return fp_guest_range_ok_chunk(ptr, len, want_write, chunk, sizeof(chunk));
}

/* Unified guest-memory copy fallback.  process_vm_* on self needs no
 * privilege, but Linux 4.4 without CONFIG_CROSS_MEMORY_ATTACH (or a sandbox
 * filter) may return ENOSYS/EPERM/EACCES; latch that once and use the same
 * maps-validated direct copy + memfd fallback as the guest-seccomp path. */
static volatile int g_pvm_unavailable = 0;

/* W6-B4: one cached memfd at >= FP_FD_CACHE_MIN for safe copies once
 * process_vm_* is known unavailable (Linux 4.4) and no guest seccomp filter
 * is active.  pwrite/pread at offset 0 need no /proc/self/maps parse (two
 * syscalls per copy); the thread-token lock serializes the single backing
 * file so concurrent threads cannot overwrite each other's payload.  Self
 * re-entry (signal) and vfork children skip the cache. */
volatile int g_safecopy_fd = -1;
volatile uint64_t g_safecopy_word = 0;

/* Identity of the cached memfd, protected by g_safecopy_word alongside the
 * descriptor.  A stale descriptor number may have been reused by the guest
 * outside the tracked close/dup3 paths, so fstat catches that before any
 * pwrite into what would now be a foreign guest fd. */
static uint64_t g_safecopy_dev = 0;
static uint64_t g_safecopy_ino = 0;

static int safecopy_fd_create(uint64_t *dev_out, uint64_t *ino_out) {
    if (!g_cfg || g_cfg->rlim_nofile < FP_FD_CACHE_MIN + FP_FD_CACHE_SZ ||
        fp_in_vfork_child())
        return -1;
    long raw = fp_sc2(FP_NR_memfd_create, (long)"fp-copy", 1 /* MFD_CLOEXEC */);
    if (raw < 0) return -1;
    long fd = fp_sc3(FP_NR_fcntl, raw, FP_F_DUPFD_CLOEXEC, FP_FD_CACHE_MIN);
    fp_sc1(FP_NR_close, raw);
    if (fd < FP_FD_CACHE_MIN) return -1;
    struct fp_stat st;
    if (fp_sc2(FP_NR_fstat, fd, (long)&st) != 0) {
        fp_sc1(FP_NR_close, fd);
        return -1;
    }
    *dev_out = (uint64_t)st.st_dev;
    *ino_out = (uint64_t)st.st_ino;
    return (int)fd;
}

static long safecopy_cached(void *dst, const void *src, size_t len) {
    /* from_guest: pwrite(guest src) validates the guest range, pread(host dst)
     * copies out.  to_guest: pwrite(host src), then pread(guest dst) validates
     * the guest range on copy_to_user.  Same two syscalls either way. */
    if (fp_in_vfork_child()) return -FP_ENOSYS;
    uint32_t tok = fp_thread_token();
    if (!tid_lock_acquire(&g_safecopy_word, tok)) return -FP_ENOSYS;
    long ret = -FP_ENOSYS;
    for (int attempt = 0; attempt < 2; attempt++) {
        long fd = __atomic_load_n(&g_safecopy_fd, __ATOMIC_ACQUIRE);
        if (fd >= 0) {
            struct fp_stat st;
            if (fp_sc2(FP_NR_fstat, fd, (long)&st) != 0 ||
                (uint64_t)st.st_dev != g_safecopy_dev ||
                (uint64_t)st.st_ino != g_safecopy_ino) {
                /* Descriptor number no longer names our memfd: drop the
                 * cache entry without closing it (the guest owns it now)
                 * and create a fresh memfd below. */
                __atomic_store_n(&g_safecopy_fd, -1, __ATOMIC_RELEASE);
                fd = -1;
            }
        }
        if (fd < 0) {
            uint64_t dev, ino;
            int nfd = safecopy_fd_create(&dev, &ino);
            if (nfd < 0) { ret = -FP_ENOSYS; break; }
            g_safecopy_dev = dev;
            g_safecopy_ino = ino;
            __atomic_store_n(&g_safecopy_fd, nfd, __ATOMIC_RELEASE);
            fd = nfd;
        }
        long w = fp_sc4(FP_NR_pwrite64, fd, (long)src, (long)len, 0);
        if (w == (long)len) {
            long r = fp_sc4(FP_NR_pread64, fd, (long)dst, (long)len, 0);
            ret = (r == (long)len) ? 0 : (r < 0 ? r : -FP_EFAULT);
            break;
        }
        if (w == -FP_EBADF) {
            /* Guest closed or replaced the cached descriptor (close,
             * close_range, dup3): never close the number again, it may
             * belong to the guest now. */
            __atomic_store_n(&g_safecopy_fd, -1, __ATOMIC_RELEASE);
            continue;
        }
        ret = w < 0 ? w : -FP_EFAULT;
        break;
    }
    tid_lock_release(&g_safecopy_word);
    return ret;
}

/* Guest close/dup3/close_range on a cached-fd number must serialize with an
 * in-flight safecopy_cached() so the descriptor cannot be reused for a guest
 * file mid-copy; invalidation is checked under the same lock. */
void safecopy_fd_replaced(long fd) {
    if (fd >= 0 &&
        __atomic_load_n(&g_safecopy_fd, __ATOMIC_RELAXED) == (int)fd)
        __atomic_store_n(&g_safecopy_fd, -1, __ATOMIC_RELEASE);
}

long fp_copy_guest_safe(void *dst, const void *src, size_t len, int to_guest) {
    if (len == 0) return 0;
    if (!fp_guest_seccomp_active() &&
        !__atomic_load_n(&g_pvm_unavailable, __ATOMIC_RELAXED)) {
        struct { void *base; size_t len; } local;
        struct { void *base; size_t len; } remote;
        local.base = to_guest ? (void *)src : dst;
        local.len = len;
        remote.base = to_guest ? dst : (void *)src;
        remote.len = len;
        /* vfork children differ from g_proc_pid; fp_in_vfork_child is
         * syscall-free unless a vfork is actually active. */
        long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
        if (pid == 0) pid = fp_sc0(FP_NR_getpid);
        long r = fp_sc6(to_guest ? FP_NR_process_vm_writev
                                 : FP_NR_process_vm_readv,
                        pid, (long)&local, 1, (long)&remote, 1, 0);
        if (r == (long)len) return 0;
        if (r == -FP_ENOSYS || r == -FP_EPERM || r == -FP_EACCES)
            __atomic_store_n(&g_pvm_unavailable, 1, __ATOMIC_RELAXED);
        else
            return r < 0 ? r : -FP_EFAULT;
    }
    if (!fp_guest_seccomp_active() &&
        __atomic_load_n(&g_pvm_unavailable, __ATOMIC_RELAXED) &&
        fp_have(FP_FEAT_MEMFD_CREATE)) {
        long mr = safecopy_cached(dst, src, len);
        if (mr == 0) return 0;
        if (mr != -FP_ENOSYS && mr != -FP_EPERM && mr != -FP_EACCES)
            return mr;
    }
    int ok = fp_guest_range_ok(to_guest ? (const void *)dst : src, len,
                               to_guest ? 1 : 0);
    if (ok == 0) return -FP_EFAULT;
    if (ok > 0) { fp_memcpy(dst, src, len); return 0; }
    long r = to_guest ? fp_safe_copy_to_guest(dst, src, len)
                      : fp_safe_copy_from_guest(dst, src, len);
    if (r == 0) return 0;
    if (r != -FP_ENOSYS && r != -FP_EPERM && r != -FP_EACCES)
        return r;
    fp_memcpy(dst, src, len);
    return 0;
}

long copy_to_guest(void *dst, const void *src, size_t len) {
    return fp_copy_guest_safe(dst, src, len, 1);
}

long copy_from_guest(void *dst, const void *src, size_t len) {
    return fp_copy_guest_safe(dst, src, len, 0);
}

/* Stage a guest pathname into s->upath without dereferencing the guest
 * pointer in-process: every predicate below (fake-proc leaves, clean
 * fast paths, magic-link/empty checks, preload spelling) runs on this
 * copy, so a bad pointer answers -EFAULT (or -ENAMETOOLONG past
 * FP_PATH_MAX) instead of faulting the loader.  Callers keep the
 * original guest pointer for translate/native calls; s->scratch stays
 * free as the walker work buffer. */
long stage_guest_path(const char *upath, FpScratch *s, const char **out) {
    /* Stage into s->upath (translate's own field): predicates read it
     * immediately, and a later translate of the staged pointer hits
     * path_copy_user's self-copy fast path instead of re-copying.
     * s->scratch stays free for walker temporaries. */
    long n = fp_copy_guest_path(upath, s, s->upath, FP_PATH_MAX);
    if (n == -2) return -FP_ENAMETOOLONG;
    if (n < 0) return -FP_EFAULT;
    *out = s->upath;
    return 0;
}

/* Empty-string probe for AT_EMPTY_PATH branches: 1 empty, 0 nonempty,
 * -FP_EFAULT on a bad pointer.  One kernel-mediated byte, no staging. */
long guest_path_empty(const char *upath) {
    char c = 0;
    if (copy_from_guest(&c, upath, 1) != 0) return -FP_EFAULT;
    return c == '\0';
}
