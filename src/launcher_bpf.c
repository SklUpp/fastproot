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

/* Binary-search emission over sorted traced[]: JGE side, JEQ match. Hits patch
 * JEQ jt to check_gate; empty-subtree misses patch straight to ret_allow (JGE
 * jf for mid==lo, JEQ jf for mid==hi). JGE jt must never be patched. Offsets
 * validated against 8-bit field; -1 aborts instead of a truncated jump. */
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
    /* JEQ jf lands on first right-subtree insn: jeq_idx + 1 + jf. */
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
            /* Conditional fast-allow rows stay native only while condition is off;
             * with it on they trap and swap into traced, preserving layout. */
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

    /* Traced dispatch is a binary search, so sort keys here (insertion sort,
     * n <= 128); the registry stays hot-first for fast-allow emission above. */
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
    int dispatch_insns = 2 * n_traced;
    /* Hot Tier 0 allow list: matches jump to 1-insn JA trampoline after chain
     * (direct ret_allow exceeds 8-bit offset); last JEQ skips it via jf=1. */
    for (int i = 0; i < n_fast_allow; i++) {
        int rem = n_fast_allow - 1 - i;
        uint8_t jf = (i == n_fast_allow - 1) ? 1 : 0;
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)rem, jf, (uint32_t)fast_allow[i]);
    }
    if (n_fast_allow > 0) {
        /* 32-bit BPF_JA offset, not limited to jt/jf. */
        int to_allow = early_sendto_insns + early_recvfrom_insns +
                       early_clone_insns + early_prctl_insns +
                       early_fcntl_insns + early_ioctl_insns + tramp_insns +
                       dispatch_insns;
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_allow);
    }

    /* Early sendto (6 insns): NULL dest_addr allows natively. */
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
    /* Early recvfrom (6 insns): NULL src_addr (connected socket) allows natively;
     * non-NULL reaches the gate for sockaddr export/rewrite. */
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
    /* Early clone (1 insn): every clone is gated, CLONE_THREAD too so threads
     * get private altstacks (kernels >= 6.x inherit parent's altstack across
     * clone, corrupting shared SIGSYS frames). */
    {
        int to_gate = early_prctl_insns + early_fcntl_insns + early_ioctl_insns;
        if (to_gate > 255) {
            fprintf(stderr, "fastproot: seccomp jump offset overflow\n");
            return -1;
        }
        bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)to_gate, 0, FP_NR_clone);
    }
    /* Early prctl (1 insn): all prctl go straight to check_gate. nr==167 skips
     * the tree: some 6.x BPF JITs die with SIGILL before SIGSYS; handler
     * virtualizes dumpable/seccomp for anything reaching the gate. */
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
    /* Early ioctl (8 insns): only termios2/TIOCGSID Android refuses on app ptys
     * reach the gate; GPU/other stay native. */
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
    /* 2-insn trampoline; 8-bit early jt fields target these JAs. */
    int tramp_gate_idx = (int)b.len;
    bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 0);
    bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, 0);
    /* Traced dispatch: binary search over sorted nrs; JEQ jumps patched below. */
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
        /* Empty-subtree misses land straight on ret_allow. */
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
    /* Request SPEC_ALLOW (skip Spectre-v2 SSBD; predictor attacks outside threat
     * model). On any seccomp(2) failure (kernels < 4.17, ENOSYS) fall back to
     * classic prctl, which fails closed. */
    long sr = syscall(__NR_seccomp, 1L /* SECCOMP_SET_MODE_FILTER */,
                      (unsigned int)SECCOMP_FILTER_FLAG_SPEC_ALLOW, &prog);
    if (sr == 0)
        return 0;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
        return -1;
    return 0;
}
