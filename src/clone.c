/* clone -- split from trap.c (Wave 4 R3b, behavior-preserving).
 * clone3 translation, CLONE_VFORK snapshot/restore, and per-thread
 * shared-VM altstack pool for clone(CLONE_THREAD/CLONE_VM) children.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

/* CLONE_VFORK suspends only the calling task; sibling threads keep running and
 * can race the vfork snapshot/restore.  Demote vfork to a fork-like clone
 * whenever the thread group has more than one task.  /proc/self/task is the
 * authoritative view; if it is unavailable, a non-leader caller is still
 * detected with gettid != getpid. */
static int process_has_other_threads(void) {
    char buf[512];
    long dfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/task",
                      FP_O_RDONLY | FP_O_DIRECTORY | FP_O_CLOEXEC, 0);
    if (dfd >= 0) {
        int count = 0, bad = 0;
        for (;;) {
            long n = fp_sc3(FP_NR_getdents64, dfd, (long)buf, sizeof(buf));
            if (n == -FP_EINTR) continue;
            if (n < 0) { bad = 1; break; }
            if (n == 0) break;
            long pos = 0;
            while (pos < n) {
                struct fp_linux_dirent64 *de =
                    (struct fp_linux_dirent64 *)(buf + pos);
                if (de->d_reclen < sizeof(struct fp_linux_dirent64) ||
                    pos + (long)de->d_reclen > n) {
                    bad = 1;
                    break;
                }
                const char *nm = de->d_name;
                if (nm[0] >= '0' && nm[0] <= '9') {
                    const char *p = nm;
                    while (*p >= '0' && *p <= '9') p++;
                    if (*p == '\0' && ++count > 1) break;
                }
                pos += de->d_reclen;
            }
            if (bad || count > 1) break;
        }
        fp_sc1(FP_NR_close, dfd);
        if (!bad) return count > 1;
    }
    {
        long sfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/status",
                          FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (sfd >= 0) {
            /* Chunked scan for "Threads:" with a 15-byte carry so the
             * marker cannot hide across a 512-byte read boundary. */
            char buf[512];
            char scan[512 + 16];
            size_t carry = 0;
            for (;;) {
                long n = fp_sc3(FP_NR_read, sfd, (long)buf, sizeof(buf));
                if (n <= 0) break;
                size_t sl = carry;
                fp_memcpy(scan + sl, buf, (size_t)n);
                sl += (size_t)n;
                scan[sl] = '\0';
                const char *p = fp_strstr(scan, "Threads:");
                if (p) {
                    p += 8;
                    while (*p == ' ' || *p == '\t') p++;
                    if (*p >= '0' && *p <= '9') {
                        long threads = 0;
                        while (*p >= '0' && *p <= '9')
                            threads = threads * 10 + (*p++ - '0');
                        fp_sc1(FP_NR_close, sfd);
                        return threads > 1;
                    }
                    /* Marker at the very end: carry from it and continue. */
                }
                size_t keep = sl < 15 ? sl : 15;
                fp_memcpy(scan, scan + sl - keep, keep);
                carry = keep;
            }
            fp_sc1(FP_NR_close, sfd);
        }
    }
    long tid = fp_sc0(FP_NR_gettid);
    long pid = fp_sc0(FP_NR_getpid);
    if (tid < 0 || pid < 0) return 0;
    return tid != pid;
}

/* A vfork child runs translated syscalls in the parent's mm (CLONE_VM), so
 * chroot/setuid/prctl(dumpable) inside it would silently rewrite the frozen
 * parent's state. Snapshot before clone, restore once the parent resumes (it
 * is suspended for the child's whole life; single-threaded restore is
 * race-free; multithreaded callers are demoted to a fork-like clone above).
 * The snapshot lives in the vfork scratch slot's string fields; the child's
 * alternate stack is the separate stack_pad span above them. */
volatile uint32_t g_sigsys_kill_active;
struct fp_vfork_hdr {
    uint32_t id[8];
    uint8_t dumpable;
    uint8_t pad[3];
    uint32_t sigsys_kill_active;   /* shared-mm flag: see vfork_snapshot */
};
_Static_assert(FP_SCRATCH_SLOTS > 2, "vfork needs dispatch, Tier B and vfork slots");
_Static_assert(sizeof(((FpScratch *)0)->guest2) >= sizeof(struct fp_vfork_hdr),
               "vfork snapshot header must fit guest2");
_Static_assert(sizeof(((FpScratch *)0)->scratch) >= FP_DIRFD_SAFE_SZ,
               "vfork dirfd snapshot must fit scratch");
_Static_assert(sizeof(((FpScratch *)0)->stack_pad) >= FP_ALTSTACK_FRAME_MIN,
               "vfork child altstack must cover the dispatch frame");
_Static_assert(offsetof(FpScratch, stack_pad) +
                   sizeof(((FpScratch *)0)->stack_pad) <= sizeof(FpScratch),
               "stack_pad must be inside FpScratch");

static void vfork_snapshot(FpScratch *vs) {
    struct fp_vfork_hdr *h = (struct fp_vfork_hdr *)(void *)vs->guest2;
    h->id[0] = g_state.uid;   h->id[1] = g_state.euid;
    h->id[2] = g_state.suid;  h->id[3] = g_state.fsuid;
    h->id[4] = g_state.gid;   h->id[5] = g_state.egid;
    h->id[6] = g_state.sgid;  h->id[7] = g_state.fsgid;
    h->dumpable = g_state.dumpable;
    /* The vfork child shares this mm: if it dies via the guest-seccomp
     * SIGSYS kill path it sets g_sigsys_kill_active=1 in shared memory.
     * Without restore, the parent would keep answering later foreign
     * SIGSYS traps with silent success. */
    h->sigsys_kill_active =
        __atomic_load_n(&g_sigsys_kill_active, __ATOMIC_RELAXED);
    fp_virtual_root_get(vs->host1, FP_PATH_MAX);
    fp_cwd_get(vs->guest1, FP_PATH_MAX);
    fp_memcpy(vs->scratch, g_dirfd_safe, sizeof(g_dirfd_safe));
}

static void vfork_restore(const FpScratch *vs) {
    const struct fp_vfork_hdr *h = (const struct fp_vfork_hdr *)(const void *)vs->guest2;
    g_state.uid = h->id[0];   g_state.euid = h->id[1];
    g_state.suid = h->id[2];  g_state.fsuid = h->id[3];
    g_state.gid = h->id[4];   g_state.egid = h->id[5];
    g_state.sgid = h->id[6];  g_state.fsgid = h->id[7];
    g_state.dumpable = h->dumpable;
    __atomic_store_n(&g_sigsys_kill_active, h->sigsys_kill_active,
                     __ATOMIC_RELAXED);
    fp_virtual_root_set(vs->host1);
    fp_cwd_set(vs->guest1);
    fp_memcpy(g_dirfd_safe, vs->scratch, sizeof(g_dirfd_safe));
}

/* Per-thread altstacks for shared-VM clone children (CLONE_THREAD and raw
 * CLONE_VM).  Each pool slot records the child tid returned by clone; a
 * later allocation reuses the mapping once kill(tid, 0) answers -ESRCH, so
 * a long-lived process creating threads sequentially (pthread_create, Go,
 * Rust) does not leak 128 KiB of VA/RSS per thread.  States: 0 = free,
 * -1 = claim in progress, >0 = owner tid. */
#define FP_THR_ALT_SLOTS 256
static struct {
    unsigned char *asp;
    volatile long tgid;
    volatile long tid;
} g_thr_alts[FP_THR_ALT_SLOTS];
#define FP_UNPOOLED_ALT_SLOTS 128
static struct {
    unsigned char *asp;
    volatile long tgid;
    volatile long tid;
} g_unpooled_alts[FP_UNPOOLED_ALT_SLOTS];

static int thr_alt_owner_dead(long tg, long t, long my_tgid) {
    if (tg <= 0 || t <= 0) return 0;
    long r = fp_sc3(FP_NR_tgkill, tg, t, 0);
    return r == -FP_ESRCH || (r == -FP_EPERM && tg != my_tgid);
}

/* Calibrate tgkill against ourselves before trusting ESRCH/EPERM
 * verdicts from it: a guest seccomp filter that fakes tgkill errors
 * must never make live altstack owners look dead. */
static int thr_alt_kill_ok(long my_tgid) {
    long my_tid = fp_sc0(FP_NR_gettid);
    return fp_sc3(FP_NR_tgkill, my_tgid, my_tid, 0) == 0;
}

/* Release one unpooled slot: claim it (tid -> -1), unmap its altstack
 * and publish it empty.  Aborted/forked slots used to keep asp != NULL
 * with tid == 0, which neither claim nor track would ever reuse. */
static void unpooled_slot_release(int i) {
    long t = __atomic_load_n(&g_unpooled_alts[i].tid, __ATOMIC_ACQUIRE);
    if (!__atomic_compare_exchange_n(&g_unpooled_alts[i].tid, &t, -1L, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    unsigned char *a = g_unpooled_alts[i].asp;
    if (a) {
        fp_sc2(FP_NR_munmap, (long)a, FP_RUNTIME_ALTSTACK_SIZE);
        g_unpooled_alts[i].asp = NULL;
    }
    __atomic_store_n(&g_unpooled_alts[i].tgid, 0L, __ATOMIC_RELAXED);
    __atomic_store_n(&g_unpooled_alts[i].tid, 0L, __ATOMIC_RELEASE);
}

static void thr_altstack_track_unpooled(unsigned char *asp, long child_tid,
                                        long child_tgid) {
    if (!asp) return;
    long my_tgid = fp_sc0(FP_NR_getpid);
    int kill_ok = 0;
    for (int i = 0; i < FP_UNPOOLED_ALT_SLOTS; i++) {
        long t = __atomic_load_n(&g_unpooled_alts[i].tid, __ATOMIC_ACQUIRE);
        if (t < 0) continue;
        if (t > 0) {
            if (!kill_ok) kill_ok = thr_alt_kill_ok(my_tgid);
            if (!kill_ok) continue;
            long tg = __atomic_load_n(&g_unpooled_alts[i].tgid, __ATOMIC_RELAXED);
            if (!thr_alt_owner_dead(tg, t, my_tgid)) continue;
        }
        if (!__atomic_compare_exchange_n(&g_unpooled_alts[i].tid, &t, -1L, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        unsigned char *old = g_unpooled_alts[i].asp;
        if (old) fp_sc2(FP_NR_munmap, (long)old, FP_RUNTIME_ALTSTACK_SIZE);
        g_unpooled_alts[i].asp = asp;
        __atomic_store_n(&g_unpooled_alts[i].tgid, child_tgid, __ATOMIC_RELAXED);
        __atomic_store_n(&g_unpooled_alts[i].tid, child_tid, __ATOMIC_RELEASE);
        return;
    }
}

static unsigned char *thr_altstack_claim(int *slot_out) {
    *slot_out = -1;
    long my_tgid = fp_sc0(FP_NR_getpid);
    int kill_ok = 0;
    for (int i = 0; i < FP_THR_ALT_SLOTS; i++) {
        long t = __atomic_load_n(&g_thr_alts[i].tid, __ATOMIC_ACQUIRE);
        if (t == 0) {
            if (!__atomic_compare_exchange_n(&g_thr_alts[i].tid, &t, -1L, 0,
                                             __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
        } else if (t > 0) {
            if (!kill_ok) kill_ok = thr_alt_kill_ok(my_tgid);
            long tg = __atomic_load_n(&g_thr_alts[i].tgid, __ATOMIC_RELAXED);
            if (!kill_ok || !thr_alt_owner_dead(tg, t, my_tgid))
                continue; /* live, unknown, or seccomp-denied probe */
            if (!__atomic_compare_exchange_n(&g_thr_alts[i].tid, &t, -1L, 0,
                                             __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                continue;
        } else {
            continue; /* claim in progress */
        }
        unsigned char *a = g_thr_alts[i].asp;
        if (!a) {
            long m = fp_sc6(FP_NR_mmap, 0, FP_RUNTIME_ALTSTACK_SIZE,
                            FP_PROT_READ | FP_PROT_WRITE,
                            FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
            if (m <= 0) {
                __atomic_store_n(&g_thr_alts[i].tgid, 0L, __ATOMIC_RELAXED);
                __atomic_store_n(&g_thr_alts[i].tid, 0L, __ATOMIC_RELEASE);
                return NULL;
            }
            a = (unsigned char *)m;
            g_thr_alts[i].asp = a;
        }
        *slot_out = i;
        return a;
    }
    /* Pool full of live owners: reclaim a dead tracked unpooled mapping
     * (slot encodes FP_THR_ALT_SLOTS + index) instead of leaking a fresh
     * 128 KiB mapping per extra thread.  Ownerless burned slots
     * (tid == 0 with a mapping left by an abort/fork) are reused
     * directly -- the frame copy overwrites the stale contents. */
    for (int i = 0; i < FP_UNPOOLED_ALT_SLOTS; i++) {
        long t = __atomic_load_n(&g_unpooled_alts[i].tid, __ATOMIC_ACQUIRE);
        if (t < 0) continue;
        if (t > 0) {
            if (!kill_ok) kill_ok = thr_alt_kill_ok(my_tgid);
            long tg = __atomic_load_n(&g_unpooled_alts[i].tgid, __ATOMIC_RELAXED);
            if (!kill_ok || !thr_alt_owner_dead(tg, t, my_tgid)) continue;
        }
        /* Claim first, read asp only while holding tid == -1:
         * unpooled_slot_release() munmaps and NULLs asp under the
         * same claim (tid -> -1 ... -> 0), so a pre-CAS asp read
         * could return a mapping already unmapped by a concurrent
         * release.  A NULL under our claim means the slot was just
         * released: hand it back and move on. */
        if (!__atomic_compare_exchange_n(&g_unpooled_alts[i].tid, &t, -1L, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        unsigned char *a = g_unpooled_alts[i].asp;
        if (!a) {
            __atomic_store_n(&g_unpooled_alts[i].tgid, 0L, __ATOMIC_RELAXED);
            __atomic_store_n(&g_unpooled_alts[i].tid, 0L, __ATOMIC_RELEASE);
            continue;
        }
        *slot_out = FP_THR_ALT_SLOTS + i;
        return a;
    }
    return NULL;
}

static void thr_altstack_commit(int slot, long child_tid, long child_tgid) {
    if (slot >= 0 && slot < FP_THR_ALT_SLOTS) {
        __atomic_store_n(&g_thr_alts[slot].tgid, child_tgid, __ATOMIC_RELAXED);
        __atomic_store_n(&g_thr_alts[slot].tid, child_tid, __ATOMIC_RELEASE);
    } else if (slot >= FP_THR_ALT_SLOTS &&
               slot < FP_THR_ALT_SLOTS + FP_UNPOOLED_ALT_SLOTS) {
        int i = slot - FP_THR_ALT_SLOTS;
        __atomic_store_n(&g_unpooled_alts[i].tgid, child_tgid, __ATOMIC_RELAXED);
        __atomic_store_n(&g_unpooled_alts[i].tid, child_tid, __ATOMIC_RELEASE);
    }
}

static void thr_altstack_abort(int slot) {
    if (slot >= 0 && slot < FP_THR_ALT_SLOTS) {
        __atomic_store_n(&g_thr_alts[slot].tgid, 0L, __ATOMIC_RELAXED);
        __atomic_store_n(&g_thr_alts[slot].tid, 0L, __ATOMIC_RELEASE);
    } else if (slot >= FP_THR_ALT_SLOTS &&
               slot < FP_THR_ALT_SLOTS + FP_UNPOOLED_ALT_SLOTS) {
        /* Unmap and clear: leaving asp set with tid == 0 burned the
         * slot for both claim and track forever. */
        unpooled_slot_release(slot - FP_THR_ALT_SLOTS);
    }
}
static void thr_altstack_after_fork(void) {
    uintptr_t sp;
    __asm__ __volatile__("mov %0, sp" : "=r"(sp));
    for (int i = 0; i < FP_THR_ALT_SLOTS; i++) {
        __atomic_store_n(&g_thr_alts[i].tgid, 0L, __ATOMIC_RELAXED);
        __atomic_store_n(&g_thr_alts[i].tid, 0L, __ATOMIC_RELEASE);
    }
    for (int i = 0; i < FP_UNPOOLED_ALT_SLOTS; i++) {
        unsigned char *a = g_unpooled_alts[i].asp;
        if (a) {
            uintptr_t lo = (uintptr_t)a;
            uintptr_t hi = lo + FP_RUNTIME_ALTSTACK_SIZE;
            /* A forking thread >256 uses an unpooled altstack as its live
             * handler stack; the child resumes on it, so unmapping it would
             * fault.  Leave it mapped and ownerless (tid=0) so claim/track
             * can reuse the slot. */
            if (sp < lo || sp >= hi) {
                fp_sc2(FP_NR_munmap, (long)a, FP_RUNTIME_ALTSTACK_SIZE);
                g_unpooled_alts[i].asp = NULL;
            }
        }
        __atomic_store_n(&g_unpooled_alts[i].tgid, 0L, __ATOMIC_RELAXED);
        __atomic_store_n(&g_unpooled_alts[i].tid, 0L, __ATOMIC_RELEASE);
    }
}


/* Sizes above sizeof(clone_args) are accepted only when every trailing
 * byte is zero (kernel copy_struct_from_user returns E2BIG on a nonzero
 * extra byte).  Scan in FP_PATH_MAX chunks through a scratch slot that is
 * released before handle_clone runs, stopping at the first nonzero byte;
 * no arbitrary cap preserves kernel semantics for large all-zero tails.
 * A bad tail pointer reports EFAULT. */
static long clone3_tail_ok(long uargs, long size) {
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *s = trap_scratch_get(&prev, &owned);
    if (!s) return -FP_ENOMEM;
    long r = 0;
    unsigned long off = 88;
    unsigned long end = (unsigned long)size;
    while (off < end) {
        unsigned long rem = end - off;
        size_t chunk = rem > FP_PATH_MAX ? FP_PATH_MAX : (size_t)rem;
        long cr;
        do {
            cr = copy_from_guest(s->scratch2,
                                 (void *)((const char *)uargs + off),
                                 chunk);
        } while (cr == -FP_EINTR);
        if (cr < 0) {
            r = -FP_EFAULT;
            break;
        }
        for (size_t i = 0; i < chunk; i++) {
            if (s->scratch2[i] != 0) {
                r = -FP_E2BIG;
                break;
            }
        }
        if (r) break;
        off += chunk;
    }
    trap_scratch_put(s, prev, owned);
    return r;
}

long handle_clone3(long a0, long a1, long a2, long a3, long a4,
                   struct fp_ucontext *uc) {
        /* Basic clone3 -> clone translation for the plain shapes glibc
         * and Go actually use: no pidfd, no set_tid array, no cgroup.
         * Anything richer stays fail-closed ENOSYS.  The translated
         * arguments fall through into the clone case below, whose
         * ucontext/thread-frame handling a native forward cannot do.
         * clone_args layout (kernel UAPI): flags, pidfd, child_tid,
         * parent_tid, exit_signal, stack, stack_size, tls, set_tid,
         * set_tid_size, cgroup -- 64 bytes through tls (VER0 minimum). */
        unsigned long ca[11];
        for (int i = 0; i < 11; i++) ca[i] = 0;
        long cpy = a1 < 88 ? a1 : 88;
        if (cpy < 64) return -FP_EINVAL;
        if (copy_from_guest(ca, (void *)a0, (size_t)cpy) < 0)
            return -FP_EFAULT;
        if (a1 > 88) {
            long tr = clone3_tail_ok(a0, a1);
            if (tr < 0) return tr;
        }
        /* flags low byte carries exit_signal only in legacy clone;
         * clone3 keeps it separate (ca[4]).  CLONE_PIDFD (0x1000) with
         * ca[1] == 0 must not leak into the legacy parent_tid slot,
         * and bits >= 32 (CLEAR_SIGHAND, INTO_CGROUP) are not
         * translatable.  exit_signal must fit the legacy signal byte
         * and the kernel's <= 64 bound. */
        if (ca[0] & (0xffULL | 0x1000ULL | (~0ULL << 32)))
            return -FP_EINVAL;
        if ((ca[4] & ~0xffULL) || ca[4] > 64) return -FP_EINVAL;
        /* clone3 requires stack and stack_size to be both set or both
         * zero; a half-specified stack is EINVAL before stack setup. */
        if ((ca[5] == 0) != (ca[6] == 0)) return -FP_EINVAL;
        if (ca[1] || ca[8] || ca[9] || ca[10])
            return -FP_ENOSYS; /* pidfd / set_tid / cgroup: unsupported */
        {
            unsigned long top = ca[5];
            if (ca[5] && ca[6]) {
                top = ca[5] + ca[6];
                if (top < ca[5]) return -FP_EINVAL;
            }
            a0 = (long)(ca[0] | (ca[4] & 0xffUL));
            a1 = (long)top;
            a2 = (long)ca[3];
            a3 = (long)ca[7];
            a4 = (long)ca[2];
        }
    return handle_clone(a0, a1, a2, a3, a4, uc);
}

long handle_clone(long a0, long a1, long a2, long a3, long a4,
                  struct fp_ucontext *uc) {
        long cflags = a0;
        uint64_t orig_child_stack = (uint64_t)a1;
        int is_vfork = ((cflags & (FP_CLONE_VM | FP_CLONE_VFORK)) == (FP_CLONE_VM | FP_CLONE_VFORK)) &&
                       !(cflags & FP_CLONE_THREAD);
        int mt = is_vfork ? process_has_other_threads() : 0;
        FpScratch *vs = NULL, *vs_prev = NULL;
        if (is_vfork) {
            vs = fp_scratch_acquire_save(&vs_prev);
            if (vs) fp_overlay_bind_scratch(NULL);
        }
        int alt_ok = is_vfork && vs && uc &&
                     !(uc->uc_stack.ss_flags & FP_SS_DISABLE) &&
                     uc->uc_stack.ss_sp != NULL &&
                     uc->uc_stack.ss_size >= FP_ALTSTACK_FRAME_MIN;
        /* A vfork child resumes on the caller's stack, below the frozen
         * parent's frame. That is only safe when the parent's kernel frame
         * sits on an alternate stack big enough for our handler; without one
         * (SS_DISABLE, < 16 KiB, or no scratch slot) the child would clobber
         * the parent's resume state. Explicit-stack vfork (glibc posix_spawn)
         * keeps its shared-mm semantics by cloning with a NULL stack and
         * restoring the requested child SP in the child ucontext before
         * rt_sigreturn; other explicit-stack clones are demoted to a private-mm
         * fork-like clone with the same child-SP restoration. */
        int share_vfork = alt_ok && a1 != 0 && !(cflags & FP_CLONE_THREAD);
        if ((is_vfork && (!alt_ok || mt)) ||
            (a1 != 0 && !(cflags & FP_CLONE_THREAD) && !share_vfork)) {
            cflags &= ~(long)(FP_CLONE_VM | FP_CLONE_VFORK);
            a1 = 0;
            if (vs) fp_scratch_release_restore(vs, vs_prev);
            vs = NULL;
            is_vfork = 0;
        }
        int is_clone_vm = (cflags & FP_CLONE_VM) != 0;
        void *saved_sp = NULL;
        size_t saved_size = 0;
        int saved_flags = 0;
        uint64_t saved_uc_sp = 0;
        if (is_vfork) {
            __atomic_add_fetch(&g_vfork_active, 1U, __ATOMIC_SEQ_CST);
            vfork_snapshot(vs);
            saved_uc_sp = uc ? uc->sp : 0;
            if (share_vfork) a1 = 0;
            /* aarch64 rt_sigreturn re-installs uc_stack, so point it at a
             * child-private altstack before the vfork child returns.
             * Otherwise the child's later SIGSYS frames overwrite the
             * blocked parent's sigframe on the shared gsignal stack and
             * the parent resumes at the child's pc. The parent restores
             * uc_stack once clone returns (after the child execs). */
            saved_sp = uc->uc_stack.ss_sp;
            saved_flags = uc->uc_stack.ss_flags;
            saved_size = uc->uc_stack.ss_size;
            uc->uc_stack.ss_sp = vs->stack_pad;
            uc->uc_stack.ss_flags = 0;
            uc->uc_stack.ss_size = sizeof(vs->stack_pad);
        }
        /* Shared-VM child (CLONE_THREAD or raw CLONE_VM): the child must not
         * resume on the parent's handler stack (shared mm, concurrent use).
         * Prebuild a copy of the signal frame on a private mapping and call
         * clone through the gate's child-start entry: the child loads the
         * continuation from that private stack, switches SP, and rt_sigreturns
         * straight into the guest with x0=0, SP=orig_child_stack and its own
         * altstack (asp).  This also keeps every thread's SIGSYS frame off the
         * parent's altstack on kernels that inherit the altstack across
         * clone(CLONE_THREAD). */
        if ((cflags & FP_CLONE_SETTLS) && g_cfg->overlay_lower[0])
            fp_overlay_invalidate_tls_key((uint64_t)a3);
        if (is_clone_vm && !is_vfork) {
            if (!uc) return -FP_ENOSYS;
            int alt_slot = -1;
            unsigned char *asp = thr_altstack_claim(&alt_slot);
            if (!asp) {
                /* Every pooled slot is owned by a live thread (or its mmap
                 * failed): fall back to an unpooled mapping. */
                long m = fp_sc6(FP_NR_mmap, 0, FP_RUNTIME_ALTSTACK_SIZE,
                                FP_PROT_READ | FP_PROT_WRITE,
                                FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
                if (m <= 0) return (int)(m == 0 ? -FP_ENOMEM : m);
                asp = (unsigned char *)m;
                alt_slot = -1;
            }
            /* Keep the copied frame 8 KiB above the mapping base: the child
             * runs with SP=fbuf, so even an unexpected signal frame (4688
             * bytes) still lands inside the mapping instead of below it. */
            char *fbuf = (char *)asp + 8192;
            /* Copy the whole arm64 rt_sigframe: siginfo (128) + ucontext
             * including its 16-byte aligned 4096-byte __reserved area
             * (464 + 4096).  The kernel packs the fpsimd/sve/esr contexts
             * into __reserved; a truncated copy loses sve_context (VL=16
             * needs 1112 bytes after fpsimd_context) and rt_sigreturn kills
             * the child on SVE hardware. */
            fp_memcpy(fbuf, (const char *)uc - 128, 128 + 464 + 4096);
            /* SVE VL > 512 / SME extension state lives in extra_context
             * records inside __reserved whose datap points past the frame
             * (on the parent's stack).  Relocate that data behind the copy
             * so the child's rt_sigreturn never reads the parent's stack. */
            {
                char *resv = fbuf + 128 + 464;
                char *xend = resv + 4096;
                size_t avail = (size_t)((char *)asp + FP_RUNTIME_ALTSTACK_SIZE - xend);
                if (fp_relocate_extra_context(resv, 4096, xend, avail) < 0) {
                    if (alt_slot >= 0)
                        thr_altstack_abort(alt_slot);
                    else
                        (void)fp_sc2(FP_NR_munmap, (long)asp,
                                     FP_RUNTIME_ALTSTACK_SIZE);
                    return -FP_ENOMEM;
                }
            }
            struct fp_ucontext *cuc = (struct fp_ucontext *)(fbuf + 128);
            cuc->regs[0] = 0;
            if (orig_child_stack != 0) cuc->sp = orig_child_stack;
            cuc->uc_stack.ss_sp = (void *)asp;
            cuc->uc_stack.ss_flags = 0;
            cuc->uc_stack.ss_size = FP_RUNTIME_ALTSTACK_SIZE;
            uintptr_t *top = (uintptr_t *)(asp + FP_RUNTIME_ALTSTACK_SIZE - 16);
            top[0] = (uintptr_t)fp_clone_child_resume;
            top[1] = (uintptr_t)fbuf;
            long (*cg)(long, long, long, long, long, long, long) =
                (void *)(FP_GATE_ADDR + FP_GATE_CLONE_OFF);
            /* Block maskable signals (except SIGSYS) across clone: the child
             * reaches rt_sigreturn on its private stack before any handler
             * can run, and rt_sigreturn atomically restores cuc->uc_sigmask,
             * uc_stack and orig_child_stack. */
            uint64_t bset = ~(1ULL << (FP_SIGSYS - 1));
            uint64_t oset = 0;
            long smr = fp_sc4(FP_NR_rt_sigprocmask, FP_SIG_BLOCK,
                              (long)&bset, (long)&oset, 8);
            long r = cg(cflags, (long)top, a2, a3, a4, 0, FP_NR_clone);
            if (smr == 0)
                (void)fp_sc4(FP_NR_rt_sigprocmask, FP_SIG_SETMASK,
                             (long)&oset, 0, 8);
            if (r > 0) {
                /* CLONE_THREAD: the child joins our thread group (tgid ==
                 * g_proc_pid); raw CLONE_VM without CLONE_THREAD starts its
                 * own group whose tgid is the child's pid r. */
                long child_tgid = (cflags & FP_CLONE_THREAD) ? (long)fp_sc0(FP_NR_getpid) : r;
                if (alt_slot < 0)
                    thr_altstack_track_unpooled(asp, r, child_tgid);
                else
                    thr_altstack_commit(alt_slot, r, child_tgid);
            } else {
                if (alt_slot >= 0)
                    thr_altstack_abort(alt_slot);
                else
                    (void)fp_sc2(FP_NR_munmap, (long)asp,
                                 FP_RUNTIME_ALTSTACK_SIZE);
            }
            return (int)r;
        }
        uint64_t child_sp = (orig_child_stack != 0 && !(cflags & FP_CLONE_THREAD))
                                ? orig_child_stack : 0;
        long r = fp_sc5(FP_NR_clone, cflags, a1, a2, a3, a4);
        if (r == 0) {
            /* The kernel normally switches an explicit-stack clone child to
             * child_stack before returning from the syscall.  In the demoted
             * and shared-vfork-with-NULL-stack paths, restore the requested
             * child SP in the child's ucontext before rt_sigreturn.  This
             * keeps libc clone/posix_spawn wrappers (which read fn/arg from
             * the child stack) working while preserving CLONE_VM error-field
             * sharing for explicit-stack vfork. */
            if (uc && child_sp != 0)
                uc->sp = child_sp;
            if (is_vfork) {
                /* vfork shares the parent's mm, so this call chain runs on
                 * the parent's frozen handler/dispatch frames.  Unwinding
                 * through them or calling any helper that spills to the
                 * stack would clobber the parent's saved registers and return
                 * address.  Resume the guest straight from the saved
                 * sigframe (uc_stack already points at vs->stack_pad). */
                uc->regs[0] = 0;
                /* rt_sigreturn reads the frame from the current SP: arm64
                 * rt_sigframe is { struct siginfo info; struct ucontext uc; }
                 * with a 128-byte siginfo, so the frame starts 128 bytes
                 * before uc. */
                uintptr_t fsp = (uintptr_t)uc - 128;
                __asm__ __volatile__("mov sp, %0\n\tbr %1" ::
                                     "r"(fsp),
                                     "r"(fp_rt_sigreturn_trampoline) : "memory");
            }
            runtime_altstack_install(g_runtime_altstack,
                                     sizeof(g_runtime_altstack));
            if (!(cflags & FP_CLONE_VM)) {
                g_proc_pid = (int)fp_sc0(FP_NR_getpid);
                __atomic_store_n(&g_vfork_active, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&g_brk_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_sigact_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_proxy_lock, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_guest_seccomp_pending, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&g_vdir_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_ro_lock, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_ro_global_lock, 0ULL, __ATOMIC_RELEASE);
                ro_global_after_fork();
                {
                    int inherited = __atomic_exchange_n(&g_safecopy_fd, -1,
                                                        __ATOMIC_RELEASE);
                    if (inherited >= 0) fp_sc1(FP_NR_close, inherited);
                }
                __atomic_store_n(&g_safecopy_word, 0ULL, __ATOMIC_RELEASE);
                __atomic_store_n(&g_dac_word, 0ULL, __ATOMIC_RELEASE);
                fp_memset(g_dac_slots, 0, sizeof(g_dac_slots));
                fp_locks_reset_after_fork();
                vdir_after_fork();
                if (!is_vfork && g_cfg->overlay_lower[0])
                    fp_overlay_after_fork();
                fp_scratch_reset_all();
                thr_altstack_after_fork();
            }
        } else {
            if (is_vfork) {
                uc->uc_stack.ss_sp = saved_sp;
                uc->uc_stack.ss_flags = saved_flags;
                uc->uc_stack.ss_size = saved_size;
                if (uc) uc->sp = saved_uc_sp;
                vfork_restore(vs);
                __atomic_sub_fetch(&g_vfork_active, 1U, __ATOMIC_SEQ_CST);
            }
            if (vs)
                fp_scratch_release_restore(vs, vs_prev);
        }
        return r;
}
