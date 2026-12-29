#define _GNU_SOURCE
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "fp_launcher_internal.h"
#include "fp_config.h"
#include "fp_sys.h"
#include "fp_nr_table.h"

/* Dynamic BPF builder so jump offsets stay exact */
typedef struct {
    struct sock_filter insns[512];
    size_t len;
} BpfBuilder;

static void bpf_emit(BpfBuilder *b, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k) {
    if (b->len >= 512) {
        fprintf(stderr, "fastproot: BPF program overflow\n");
        exit(127);
    }
    b->insns[b->len++] = (struct sock_filter){ code, jt, jf, k };
}

/* Emit a binary-search tree over sorted traced nrs into the BPF program.
 * Two insns per node: JGE selects the side (nr < key falls into the left
 * subtree), JEQ takes an exact match to check_gate (jt patched by the
 * caller once check_gate's index is known) and everything greater into
 * the right subtree.  Falling off the tree reaches ret_allow, exactly
 * like the linear chain.  Jump offsets are
 * validated against the 8-bit BPF field; -1 aborts installation instead
 * of emitting a truncated jump. */
/* Binary-search emission over the sorted traced[] array.  A hit patches
 * the node's JEQ jt to check_gate (patch[]).  A miss that would enter
 * an empty subtree instead patches that branch straight to ret_allow:
 * for mid == lo the JGE jf (A < k, skips the JEQ) would land on the
 * right-sibling segment (patch_allow_jge), and for mid == hi the JEQ
 * jf (A > k, skips the left subtree) would land on whatever follows
 * the segment (patch_allow_jeq).  Falling through those positions
 * degrades every out-of-range miss (pipe2, nanosleep, kill, ...) to
 * O(n_traced); the patches keep misses at O(log n_traced) with zero
 * extra instructions.  Note JGE jt is the A >= k fallthrough into
 * the JEQ and must never be patched (it would break A == k hits). */
static int emit_bt_range(BpfBuilder *b, const int *srt, int lo, int hi,
                         int *patch, int *npatch,
                         int *patch_allow_jeq, int *npatch_allow_jeq,
                         int *patch_allow_jge, int *npatch_allow_jge) {
    if (lo > hi) return 0;
    int mid = lo + (hi - lo) / 2;
    int jge_idx = (int)b->len;
    bpf_emit(b, BPF_JMP | BPF_JGE | BPF_K, 0, 1, (uint32_t)srt[mid]);
    int jeq_idx = (int)b->len;
    bpf_emit(b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, (uint32_t)srt[mid]);
    if (*npatch >= 128) return -1;
    patch[(*npatch)++] = jeq_idx;
    if (mid == lo) { /* empty left subtree: A < k misses via JGE jf */
        if (*npatch_allow_jge >= 128) return -1;
        patch_allow_jge[(*npatch_allow_jge)++] = jge_idx;
    }
    if (mid == hi) { /* empty right subtree: A > k misses via JEQ jf */
        if (*npatch_allow_jeq >= 128) return -1;
        patch_allow_jeq[(*npatch_allow_jeq)++] = jeq_idx;
    }
    int left_start = (int)b->len;
    if (emit_bt_range(b, srt, lo, mid - 1, patch, npatch,
                      patch_allow_jeq, npatch_allow_jeq,
                      patch_allow_jge, npatch_allow_jge) < 0) return -1;
    int left_size = (int)b->len - left_start;
    if (left_size > 255) return -1;
    /* JEQ jf lands on the first right-subtree insn: jeq_idx + 1 + jf.
     * (For mid == hi it is allow-patched instead, overriding this.) */
    b->insns[jeq_idx].jf = (uint8_t)left_size;
    return emit_bt_range(b, srt, mid + 1, hi, patch, npatch,
                         patch_allow_jeq, npatch_allow_jeq,
                         patch_allow_jge, npatch_allow_jge);
}

#ifndef SECCOMP_FILTER_FLAG_SPEC_ALLOW
#define SECCOMP_FILTER_FLAG_SPEC_ALLOW 4U
#endif
#ifndef __NR_seccomp
#define __NR_seccomp 277 /* aarch64 */
#endif

int install_seccomp(const FpConfig *cfg) {
    /* Tier 0 fast-allow and traced arrays derive from the single registry. */
    static const FpNrDesc nr_table[] = { FP_NR_TABLE_ROWS };
    int fast_allow[32];
    int n_fast_allow = 0;
    int traced[128];
    int n_traced = 0;

    for (size_t i = 0; i < sizeof(nr_table) / sizeof(nr_table[0]); i++) {
        const FpNrDesc *d = &nr_table[i];
        if (d->tiers & FP_TIER_FAST_ALLOW) {
            if (d->nr == FP_NR_ioctl) continue;
            if (d->nr == FP_NR_close && cfg->track_close) {
                if (n_traced >= (int)(sizeof(traced) / sizeof(traced[0]))) {
                    fprintf(stderr, "fastproot: traced syscall table overflow\n");
                    return -1;
                }
                traced[n_traced++] = d->nr;
                continue;
            }
            /* Conditional fast-allow rows (identity handlers when the
             * condition is off) stay native only while it is off; with
             * fake_id0/compat_uname on they must trap like before.  The
             * swap keeps after_fast_to_allow + n_fast_allow invariant. */
            if (((d->tiers & FP_TIER_COND_FAKE_ID0) && cfg->fake_id0) ||
                ((d->tiers & FP_TIER_COND_UNAME) && cfg->compat_uname) ||
                ((d->tiers & FP_TIER_COND_L2S) && cfg->link2symlink)) {
                if (n_traced >= (int)(sizeof(traced) / sizeof(traced[0]))) {
                    fprintf(stderr, "fastproot: traced syscall table overflow\n");
                    return -1;
                }
                traced[n_traced++] = d->nr;
                continue;
            }
            if (n_fast_allow >= (int)(sizeof(fast_allow) / sizeof(fast_allow[0]))) {
                fprintf(stderr, "fastproot: fast-allow syscall table overflow\n");
                return -1;
            }
            fast_allow[n_fast_allow++] = d->nr;
            continue;
        }
        if (!(d->tiers & FP_TIER_BPF_TRACED)) continue;
        if ((d->tiers & FP_TIER_COND_UNAME) && !cfg->compat_uname) continue;
        if ((d->tiers & FP_TIER_COND_FAKE_ID0) && !cfg->fake_id0) continue;
        if ((d->tiers & FP_TIER_COND_L2S) && !cfg->link2symlink) continue;
        if (n_traced >= (int)(sizeof(traced) / sizeof(traced[0]))) {
            fprintf(stderr, "fastproot: traced syscall table overflow\n");
            return -1;
        }
        traced[n_traced++] = d->nr;
    }

    /* The traced dispatch below is a binary search, which needs
     * nr-sorted keys; the registry itself stays hot-first (fast-allow
     * emission below preserves table order).  Insertion sort: n <= 128,
     * runs once per launch. */
    for (int i = 1; i < n_traced; i++) {
        int v = traced[i], j = i - 1;
        while (j >= 0 && traced[j] > v) {
            traced[j + 1] = traced[j];
            j--;
        }
        traced[j + 1] = v;
    }

    BpfBuilder b = {0};

    /* 0..2: Check arch == AUDIT_ARCH_AARCH64 */
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, arch));
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_AARCH64);
    bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | FP_ENOSYS);

    /* 3: Load syscall nr */
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, nr));

    int early_sendto_insns = 6;
    int early_recvfrom_insns = 6;
    int early_clone_insns = 1;
    int early_prctl_insns = 1;
    int early_fcntl_insns = 5;
    int early_ioctl_insns = 8;
    int tramp_insns = 2;
    /* Traced binary tree size. */
    int dispatch_insns = 2 * n_traced;
    /* Hot native Tier 0 allow list (early exit in <=15 insns).  Matches
     * jump to a one-instruction JA trampoline right after the chain: a
     * direct jump to ret_allow would exceed the 8-bit offset once the
     * traced dispatch below is a binary tree.  The last JEQ skips the
     * trampoline on fallthrough via jf=1. */
    for (int i = 0; i < n_fast_allow; i++) {
        int rem = n_fast_allow - 1 - i;
        uint8_t jf = (i == n_fast_allow - 1) ? 1 : 0;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)rem, jf, (uint32_t)fast_allow[i]);
    }
    if (n_fast_allow > 0) {
        /* 32-bit BPF_JA offset: not limited to the 8-bit jt/jf field. */
        int to_allow = early_sendto_insns + early_recvfrom_insns +
                       early_clone_insns + early_prctl_insns +
                       early_fcntl_insns + early_ioctl_insns + tramp_insns +
                       dispatch_insns;
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_allow);
    }

    /* Early sendto check (6 insns): if dest_addr == NULL, allow natively.
     * The JEQ jt targets the trampoline's ret_allow JA (8-bit safe); the
     * JA targets check_gate directly with a 32-bit offset. */
    {
        int to_allow = 1 + early_recvfrom_insns + early_clone_insns +
                       early_prctl_insns + early_fcntl_insns +
                       early_ioctl_insns + 1; /* skip tramp_gate */
        int to_gate = early_recvfrom_insns + early_clone_insns +
                      early_prctl_insns + early_fcntl_insns +
                      early_ioctl_insns + tramp_insns + dispatch_insns + 1;
        if (to_allow > 255) {
            fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
            return -1;
        }
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 5, FP_NR_sendto);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[4]) + 4);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[4]));
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_allow, 0, 0);
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_gate);
    }
    /* Early recvfrom check (6 insns): tolerate the connected-socket form
     * (src_addr == NULL, identical to the trap handler fast path
     * regs[4]==0, which also skips guest fd bookkeeping) natively; a
     * non-NULL addr must reach the gate for sockaddr export/rewrite. */
    {
        int to_allow = 1 + early_clone_insns + early_prctl_insns + early_fcntl_insns +
                       early_ioctl_insns + 1; /* skip tramp_gate */
        int to_gate = early_clone_insns + early_prctl_insns + early_fcntl_insns +
                      early_ioctl_insns + tramp_insns + dispatch_insns + 1;
        if (to_allow > 255) {
            fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
            return -1;
        }
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 5, FP_NR_recvfrom);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[4]) + 4);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[4]));
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_allow, 0, 0);
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_gate);
    }
    /* Early clone check (1 insn): every clone is gated.  Non-thread clones
     * need post-clone state isolation; CLONE_THREAD clones are gated too so
     * the loader can hand each new thread a private altstack (kernels >= 6.x
     * inherit the parent's altstack across clone(CLONE_THREAD), so native
     * threads would share g_runtime_altstack and corrupt each other's SIGSYS
     * frames under concurrent trapped syscalls).  The equality jump lands
     * on the trampoline's check_gate JA; non-clone nrs fall through to
     * the prctl check below. */
    {
        int to_gate = early_prctl_insns + early_fcntl_insns + early_ioctl_insns;
        if (to_gate > 255) {
            fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
            return -1;
        }
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_gate, 0, FP_NR_clone);
    }
    /* Early prctl check (1 insn): every prctl (raw unpatched sites and JIT
     * stubs included) goes straight to check_gate via the trampoline,
     * exactly like clone.  nr==167 never descends the binary tree: on some
     * 6.x kernel BPF JITs that descent dies with SIGILL before the SIGSYS
     * handler runs (CI guests), while this short jump to the trampoline is
     * reliable.  The dispatch handler virtualizes the dumpable/seccomp
     * options for any prctl reaching the gate, so no post-tree prctl block
     * is needed.  Non-prctl nrs fall through to fcntl. */
    {
        int to_gate = early_fcntl_insns + early_ioctl_insns;
        if (to_gate > 255) {
            fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
            return -1;
        }
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_gate, 0, FP_NR_prctl);
    }

    /* Early fcntl check (5 insns): only trap F_DUPFD / F_DUPFD_CLOEXEC to clear g_dirfd_safe/vdir */
    {
        int to_allow = early_ioctl_insns + tramp_insns + dispatch_insns;
        int to_gate_dup = 2 + early_ioctl_insns;
        int to_gate_dup_cloexec = 1 + early_ioctl_insns;
        if (to_gate_dup > 255) {
            fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
            return -1;
        }
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 4, FP_NR_fcntl);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[1]));
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_gate_dup, 0, FP_F_DUPFD);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_gate_dup_cloexec, 0, FP_F_DUPFD_CLOEXEC);
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_allow);
    }
    /* Early ioctl check (8 insns): only the termios2/TIOCGSID requests Android
     * refuses on app ptys reach the gate; GPU and other ioctls stay native.
     * The non-ioctl jf skips the 2-insn trampoline and enters the tree. */
    {
        int to_allow = tramp_insns + dispatch_insns;
        int skip_block = 7 + tramp_insns;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, (uint8_t)skip_block, FP_NR_ioctl);
        bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, args[1]));
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 5, 0, FP_TCGETS2);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 4, 0, FP_TCSETS2);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 3, 0, FP_TCSETSW2);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 2, 0, FP_TCSETSF2);
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, FP_TIOCGSID);
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_allow);
    }
    /* 2-insn trampoline immediately before the binary tree: 8-bit early jt
     * fields target these JAs; their 32-bit k offsets are patched below. */
    int tramp_gate_idx = (int)b.len;
    bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 0);
    bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 0);
    /* Traced dispatch: binary search over the sorted nr set (2 insns per
     * node: JGE selects the side, JEQ takes matching nrs to check_gate).
     * Equality jumps are patched once check_gate's index is known; every
     * patched offset is validated against the 8-bit jump field. */
    int bt_patch[128];
    int n_bt_patch = 0;
    int bt_allow_jeq[128];
    int n_bt_allow_jeq = 0;
    int bt_allow_jge[128];
    int n_bt_allow_jge = 0;
    if (emit_bt_range(&b, traced, 0, n_traced - 1, bt_patch, &n_bt_patch,
                      bt_allow_jeq, &n_bt_allow_jeq,
                      bt_allow_jge, &n_bt_allow_jge) < 0) {
        fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
        return -1;
    }
    /* ret_allow: */
    {
        int gate_idx = (int)b.len + 1; /* first check_gate insn */
        int allow_idx = (int)b.len;    /* the RET_ALLOW emitted next */
        bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
        b.insns[tramp_gate_idx].k =
            (uint32_t)(gate_idx - (tramp_gate_idx + 1));
        b.insns[tramp_gate_idx + 1].k =
            (uint32_t)(allow_idx - (tramp_gate_idx + 2));
        for (int i = 0; i < n_bt_patch; i++) {
            int jt = gate_idx - bt_patch[i] - 1;
            if (jt < 0 || jt > 255) {
                fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
                return -1;
            }
            b.insns[bt_patch[i]].jt = (uint8_t)jt;
        }
        /* Empty-subtree misses land straight on ret_allow: JGE jf for
         * below-segment misses, JEQ jf for above-segment misses.  prctl
         * .nr==167 was already handled by the early check above, so no
         * post-tree prctl block is reachable or needed. */
        int miss_idx = allow_idx;
        for (int i = 0; i < n_bt_allow_jeq; i++) {
            int jt = miss_idx - bt_allow_jeq[i] - 1;
            if (jt < 0 || jt > 255) {
                fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
                return -1;
            }
            b.insns[bt_allow_jeq[i]].jf = (uint8_t)jt;
        }
        for (int i = 0; i < n_bt_allow_jge; i++) {
            int jt = miss_idx - bt_allow_jge[i] - 1;
            if (jt < 0 || jt > 255) {
                fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
                return -1;
            }
            b.insns[bt_allow_jge[i]].jf = (uint8_t)jt;
        }
    }

    /* check_gate (7 insns) */
    uint32_t hi = (uint32_t)(cfg->gate_addr >> 32);
    uint32_t lo = (uint32_t)(cfg->gate_addr & 0xffffffffU);
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, instruction_pointer) + 4);
    bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 3, hi);
    bpf_emit(&b, BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(struct seccomp_data, instruction_pointer));
    bpf_emit(&b, BPF_JMP | BPF_JGE | BPF_K, 0, 1, lo);
    bpf_emit(&b, BPF_JMP | BPF_JGE | BPF_K, 0, 1, lo + (uint32_t)cfg->page_size);
    bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRAP | cfg->trap_tag);
    bpf_emit(&b, BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    struct sock_fprog prog = {
        .len = (unsigned short)b.len,
        .filter = b.insns,
    };
    /* Phase 0.1: request SPEC_ALLOW so the kernel does not apply the
     * Spectre-v2 SSBD mitigation to this process; the BPF gate is a
     * fixed check_gate block and predictor attacks on it are outside
     * the threat model.  On ANY seccomp(2) failure (kernels < 4.17
     * reject the flag with EINVAL, ENOSYS if seccomp(2) itself is
     * missing, other policies may vary) fall back to the classic
     * prctl install, which is exactly flags=0 and fails closed on
     * its own if the filter itself is the problem. */
    long sr = syscall(__NR_seccomp, 1L /* SECCOMP_SET_MODE_FILTER */,
                      (unsigned int)SECCOMP_FILTER_FLAG_SPEC_ALLOW, &prog);
    if (sr == 0)
        return 0;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
        return -1;
    return 0;
}
