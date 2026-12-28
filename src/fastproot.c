#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/ioctl.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <time.h>
#include <utime.h>
#include <unistd.h>
#include "fp_config.h"
#include "fp_sys.h"
#include "fp_nr_table.h"
#include "fp_limits.h"
#ifndef FP_GIT_HASH
#define FP_GIT_HASH "unknown"
#endif

static volatile sig_atomic_t g_child_pid = -1;
static volatile sig_atomic_t g_snapshot_signal = 0;
static char g_unix_cleanup[PATH_MAX];
static char g_rt_cleanup[PATH_MAX];
static void forward_signal(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    pid_t p = (pid_t)g_child_pid;
    if (p > 0) {
        /* A kernel-generated signal addressed to our own process
         * group (e.g. terminal SIGINT) already reaches the child
         * directly when it shares the group; forwarding would
         * deliver it twice. */
        if (info && info->si_code == SI_KERNEL && getpgid(p) == getpgrp())
            return;
        kill(p, sig);
    } else if (sig != SIGWINCH) g_snapshot_signal = sig;
}
static void die(const char *msg) {
    fprintf(stderr, "fastproot: %s: %s\n", msg, strerror(errno));
    exit(127);
}

/* 0: no adopted children, 1: zombie/unsettled adopted children only,
 * 2: a live (State != Z) adopted descendant. */
static int adopted_descendants_state(void) {
    pid_t me = getpid();
    /* Reap adopted zombies first: they are dead, and counting them
     * as alive blocks --diff/--ephemeral cleanup forever. */
    int zst;
    pid_t zw;
    while ((zw = waitpid(-1, &zst, WNOHANG)) > 0) {}
    if (zw < 0 && errno == ECHILD) return 0; /* no children at all */
    int live = 0, zombie = 0;
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char sp[64], buf[4096];
        snprintf(sp, sizeof(sp), "/proc/%s/status", de->d_name);
        int fd = open(sp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        const char *pp = strstr(buf, "\nPPid:\t");
        if (!pp) continue;
        long ppid = strtol(pp + 7, NULL, 10);
        if (ppid == (long)me) {
            const char *st = strstr(buf, "\nState:\t");
            if (st && st[8] == 'Z') {
                zombie = 1;
                continue;
            }
            live = 1;
            break;
        }
    }
    closedir(d);
    return live ? 2 : zombie ? 1 : 0;
}

static int adopted_descendants_alive(void) {
    return adopted_descendants_state() == 2;
}

static void kill_adopted_descendants(void) {
    pid_t me = getpid();
    int status;
    for (int round = 0; round < 200; round++) {
        int found = 0;
        DIR *d = opendir("/proc");
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
                pid_t p = 0;
                int ok = 1;
                for (const char *q = de->d_name; *q; q++) {
                    if (*q < '0' || *q > '9') { ok = 0; break; }
                    if (p > 100000000) { ok = 0; break; }
                    p = p * 10 + (*q - '0');
                }
                if (!ok || p <= 1 || p == me) continue;
                char sp[64], buf[4096];
                snprintf(sp, sizeof(sp), "/proc/%s/status", de->d_name);
                int fd = open(sp, O_RDONLY | O_CLOEXEC);
                if (fd < 0) continue;
                ssize_t n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n <= 0) continue;
                buf[n] = '\0';
                const char *pp = strstr(buf, "\nPPid:\t");
                if (!pp) continue;
                long ppid = strtol(pp + 7, NULL, 10);
                if (ppid == (long)me) {
                    kill(p, SIGKILL);
                    found = 1;
                }
            }
            closedir(d);
        }
        while (waitpid(-1, &status, WNOHANG) > 0) {}
        if (!found) break;
        struct timespec ts = {0, 10 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    while (waitpid(-1, &status, WNOHANG) > 0) {}
}

static void trim_trailing_slashes(char *s) {
    size_t n = strlen(s);
    while (n > 1 && s[n - 1] == '/') s[--n] = '\0';
}

static void json_escape(char *out, size_t out_sz, const char *in) {
    size_t o = 0;
    if (out_sz == 0) return;
    for (const unsigned char *p = (const unsigned char *)(in ? in : ""); *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (o + 2 >= out_sz) break;
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            if (o + 6 >= out_sz) break;
            o += (size_t)snprintf(out + o, out_sz - o, "\\u%04x", c);
        } else {
            if (o + 1 >= out_sz) break;
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

static void __attribute__((noinline))
normalize_path(const char *in, char *out, size_t out_sz) {
    char tmp[PATH_MAX];
    char inbuf[PATH_MAX];
    snprintf(inbuf, sizeof(inbuf), "%s", in ? in : "");
    if (realpath(inbuf, tmp) != NULL) {
        snprintf(out, out_sz, "%s", tmp);
    } else {
        snprintf(out, out_sz, "%s", inbuf);
        trim_trailing_slashes(out);
    }
}

static void normalize_guest_path(const char *in, char *out, size_t out_sz) {
    if (in[0] != '/') {
        snprintf(out, out_sz, "/%s", in);
    } else {
        snprintf(out, out_sz, "%s", in);
    }
    trim_trailing_slashes(out);
}

static int cmp_bind_desc(const void *a, const void *b) {
    const FpBind *ba = (const FpBind *)a;
    const FpBind *bb = (const FpBind *)b;
    if (ba->glen != bb->glen)
        return (bb->glen > ba->glen) ? 1 : -1;
    int g = strcmp(ba->guest, bb->guest);
    /* Deterministic order for duplicate guests without an FpBind
     * index field (adding one would bump FP_LAUNCH_ABI). */
    return g != 0 ? g : strcmp(ba->host, bb->host);
}

static void __attribute__((noinline))
find_loader_and_preload(const char *cli_loader, const char *cli_preload,
                                    char *loader_out, size_t lsz,
                                    char *preload_out, size_t psz) {
    loader_out[0] = '\0';
    preload_out[0] = '\0';
    if (cli_loader && cli_loader[0] && access(cli_loader, X_OK) == 0) {
        normalize_path(cli_loader, loader_out, lsz);
    } else {
        const char *env = getenv("FASTPROOT_LOADER");
        if (env && env[0] && access(env, X_OK) == 0) {
            normalize_path(env, loader_out, lsz);
        } else {
            char self[PATH_MAX];
            ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
            if (n > 0) {
                self[n] = '\0';
                char *sl = strrchr(self, '/');
                if (sl) {
                    *sl = '\0';
                    static const char *const rels[] = {
                        "fastproot-loader",
                        "libfastproot_loader.so",
                        "../libexec/fastproot/fastproot-loader",
                    };
                    int found = 0;
                    for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]); i++) {
                        snprintf(loader_out, lsz, "%s/%s", self, rels[i]);
                        if (access(loader_out, X_OK) == 0) {
                            normalize_path(loader_out, loader_out, lsz);
                            found = 1;
                            break;
                        }
                    }
                    if (!found)
                        loader_out[0] = '\0';
                }
            }
        }
    }
    if (!loader_out[0]) {
        fprintf(stderr, "fastproot: cannot locate fastproot-loader or libfastproot_loader.so\n");
        exit(127);
    }

    if (cli_preload && cli_preload[0] && access(cli_preload, R_OK) == 0) {
        normalize_path(cli_preload, preload_out, psz);
        return;
    }
    const char *penv = getenv("FASTPROOT_PRELOAD");
    if (penv && penv[0] && access(penv, R_OK) == 0) {
        normalize_path(penv, preload_out, psz);
        return;
    }
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", loader_out);
    char *sl = strrchr(tmp, '/');
    if (sl) {
        *sl = '\0';
        snprintf(preload_out, psz, "%s/libfp_preload.so", tmp);
        if (access(preload_out, R_OK) == 0) return;
    }
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n > 0) {
        self[n] = '\0';
        char *ssl = strrchr(self, '/');
        if (ssl) {
            *ssl = '\0';
            snprintf(preload_out, psz, "%s/../libexec/fastproot/libfp_preload.so", self);
            if (access(preload_out, R_OK) == 0) {
                normalize_path(preload_out, preload_out, psz);
                return;
            }
        }
    }
    preload_out[0] = '\0';
}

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

static int install_seccomp(const FpConfig *cfg) {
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
        int to_allow = early_sendto_insns + early_clone_insns + early_prctl_insns +
                       early_fcntl_insns + early_ioctl_insns + tramp_insns +
                       dispatch_insns;
        bpf_emit(&b, BPF_JMP | BPF_JA, 0, 0, (uint32_t)to_allow);
    }

    /* Early sendto check (6 insns): if dest_addr == NULL, allow natively.
     * The JEQ jt targets the trampoline's ret_allow JA (8-bit safe); the
     * JA targets check_gate directly with a 32-bit offset. */
    {
        int to_allow = 1 + early_clone_insns + early_prctl_insns + early_fcntl_insns +
                       early_ioctl_insns + 1; /* skip tramp_gate */
        int to_gate = early_clone_insns + early_prctl_insns + early_fcntl_insns +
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
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)
        return -1;
    return 0;
}

/* Header + config payload shared by FP_CFG_FD and FP_CFG_FILE.  The loader
 * rejects the run unless this header's ABI/version/size match its own. */
static int write_cfg_payload(int fd, const FpConfig *cfg) {
    if (cfg->nbinds > FP_MAX_BINDS) return -1;
    FpCfgHeader h = {
        .magic = FP_CFG_HDR_MAGIC,
        .abi = FP_LAUNCH_ABI,
        .version = FP_VERSION,
        .size = (uint32_t)FP_CFG_PAYLOAD_SIZE_FOR(cfg->nbinds),
    };
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h)) return -1;
    if (write(fd, cfg, FP_CFG_FIXED_SIZE) != (ssize_t)FP_CFG_FIXED_SIZE) return -1;
    for (uint32_t i = 0; i < cfg->nbinds; i++) {
        if (write(fd, &cfg->binds[i], sizeof(cfg->binds[i])) !=
            (ssize_t)sizeof(cfg->binds[i]))
            return -1;
    }
    return 0;
}

/* Map the seccomp gate page at FP_GATE_ADDR and make it RX.  Both the real
 * launch path and the --probe measurement child need the exact same page. */
static void *map_gate_page(const FpConfig *cfg) {
    void *gp = mmap((void *)cfg->gate_addr, (size_t)cfg->page_size,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    /* The BPF gate check pins the trampoline to cfg->gate_addr; kernels
     * without MAP_FIXED_NOREPLACE treat the address as a hint and may
     * return another mapping, which the filter would never allow. */
    if (gp == MAP_FAILED || gp != (void *)cfg->gate_addr) {
        if (gp != MAP_FAILED) munmap(gp, (size_t)cfg->page_size);
        return NULL;
    }
    static const uint32_t gate_insns[3] = {
        0xaa0603e8U, /* mov x8, x6 */
        0xd4000001U, /* svc #0 */
        0xd65f03c0U  /* ret */
    };
    memcpy(gp, gate_insns, sizeof(gate_insns));
    __builtin___clear_cache((char *)gp, (char *)gp + sizeof(gate_insns));
    if (mprotect(gp, (size_t)cfg->page_size, PROT_READ | PROT_EXEC) != 0) {
        munmap(gp, (size_t)cfg->page_size);
        return NULL;
    }
    return gp;
}

/* Aggregate one numeric svc stats bucket file into the --probe totals. */
static void probe_agg_stats_file(const char *path, unsigned *h, unsigned *m,
                                 unsigned *e) {
    int sfd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    FILE *sf = sfd >= 0 ? fdopen(sfd, "r") : NULL;
    if (!sf) {
        if (sfd >= 0) close(sfd);
        return;
    }
    unsigned hh, mm, ee;
    if (fscanf(sf, "%u %u %u", &hh, &mm, &ee) == 3) {
        *h += hh;
        *m += mm;
        *e += ee;
    }
    fclose(sf);
}

/* Measure the runtime feature table in a real loader child (the table is only
 * meaningful under the installed seccomp filter).  The child never resolves
 * or executes a guest; the launcher-side temp config is unlinked before the
 * fork, so --probe leaves no artifact and touches no rootfs.  Returns 0 with
 * `feat` filled on success. */
static int probe_measure_features(FpConfig *cfg, char *feat, size_t feat_sz,
                                  char *stats, size_t stats_sz) {
    feat[0] = '\0';
    stats[0] = '\0';
    if (!cfg->loader_path[0] || !cfg->tmp_dir[0]) return -1;

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/.fp-probe-cfg-%d.bin",
             cfg->tmp_dir, (int)getpid());
    int cfd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (cfd < 0) return -1;
    int wr = write_cfg_payload(cfd, cfg);
    unlink(path); /* keep the fd; --probe must not leave files behind */
    if (wr != 0) { close(cfd); return -1; }

    char fd_env[32], abi_env[16];
    snprintf(fd_env, sizeof(fd_env), "%d", cfd);
    snprintf(abi_env, sizeof(abi_env), "%u", (unsigned)FP_LAUNCH_ABI);
    setenv("FP_CFG_FD", fd_env, 1);
    unsetenv("FP_CFG_FILE");
    setenv(FP_ABI_ENV, abi_env, 1);
    setenv(FP_PROBE_ENV, "1", 1);

    int p[2];
    if (pipe(p) != 0) { close(cfd); return -1; }
    pid_t c = fork();
    if (c < 0) {
        close(p[0]); close(p[1]); close(cfd);
        return -1;
    }
    if (c == 0) {
        close(p[0]);
        if (dup2(p[1], STDOUT_FILENO) < 0) _exit(126);
        close(p[1]);
        void *gp = map_gate_page(cfg);
        if (!gp) _exit(126);
        if (install_seccomp(cfg) != 0) _exit(1);
        char *pargv[3] = { cfg->loader_path, (char *)"probe", NULL };
        extern char **environ;
        ((fp_gate_t)gp)((long)cfg->loader_path, (long)pargv,
                        (long)environ, 0, 0, 0, FP_NR_execve);
        _exit(127);
    }
    close(p[1]);

    size_t n = 0;
    while (n + 1 < feat_sz) {
        ssize_t r = read(p[0], feat + n, feat_sz - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
    }
    feat[n] = '\0';
    close(p[0]);

    int status = 0;
    while (waitpid(c, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    close(cfd);
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0))
        return -1;
    while (n > 0 && (feat[n - 1] == '\n' || feat[n - 1] == ' '))
        feat[--n] = '\0';
    char *split = strchr(feat, '\n');
    if (split) {
        *split = '\0';
        snprintf(stats, stats_sz, "%s", split + 1);
        while (stats[0] && stats[strlen(stats) - 1] == ' ')
            stats[strlen(stats) - 1] = '\0';
    }
    return n > 0 ? 0 : -1;
}

/* Human-readable preflight.  Reuses the same gate/probe helpers as --probe so
 * doctor and the real launch cannot disagree about the kernel/runtime state. */
static int doctor_item(const char *name, int ok, const char *detail, int *fail) {
    printf("%-18s %-4s %s\n", name, ok ? "ok" : "FAIL", detail ? detail : "");
    if (!ok) (*fail)++;
    return ok;
}

static int doctor_shell_ok(const char *root, const char *guest_path) {
    char pending[PATH_MAX], resolved[PATH_MAX] = "/";
    snprintf(pending, sizeof(pending), "%s", guest_path);
    for (int depth = 0; pending[0] && depth < 16; depth++) {
        while (pending[0] == '/') memmove(pending, pending + 1, strlen(pending));
        if (!pending[0]) break;
        char *slash = strchr(pending, '/');
        size_t clen = slash ? (size_t)(slash - pending) : strlen(pending);
        char comp[PATH_MAX], remain[PATH_MAX];
        snprintf(comp, sizeof(comp), "%.*s", (int)clen, pending);
        snprintf(remain, sizeof(remain), "%s", slash ? slash + 1 : "");

        if (!strcmp(comp, ".") || !strcmp(comp, "..")) {
            if (!strcmp(comp, "..")) {
                if (!resolved[0]) { resolved[0] = '/'; resolved[1] = '\0'; }
                char *rs = strrchr(resolved, '/');
                if (rs == resolved) resolved[1] = '\0';
                else if (rs) *rs = '\0';
            }
            if (!slash) break;
            memmove(pending, remain, strlen(remain) + 1);
            continue;
        }

        size_t rl = strlen(resolved);
        if (rl == 0 || resolved[rl - 1] != '/') {
            if (rl + 1 >= sizeof(resolved)) return 0;
            resolved[rl++] = '/';
            resolved[rl] = '\0';
        }
        if (strlen(comp) >= sizeof(resolved) - rl) return 0;
        snprintf(resolved + rl, sizeof(resolved) - rl, "%s", comp);

        char host[PATH_MAX];
        struct stat st;
        snprintf(host, sizeof(host), "%s%s", root, resolved);
        if (lstat(host, &st) != 0) return 0;
        if (!S_ISLNK(st.st_mode)) {
            if (!slash) break; /* final component */
            memmove(pending, remain, strlen(remain) + 1);
            continue;
        }

        char target[PATH_MAX];
        ssize_t n = readlink(host, target, sizeof(target) - 1);
        if (n <= 0) return 0;
        target[n] = '\0';
        char parent[PATH_MAX];
        snprintf(parent, sizeof(parent), "%s", resolved);
        char *ps = strrchr(parent, '/');
        if (ps == parent) ps[1] = '\0';
        else if (ps) *ps = '\0';
        else parent[0] = '\0';
        if (target[0] == '/')
            snprintf(pending, sizeof(pending), "%s%s%s", target,
                     remain[0] ? "/" : "", remain);
        else
            snprintf(pending, sizeof(pending), "%s/%s%s%s", parent, target,
                     remain[0] ? "/" : "", remain);
        resolved[0] = '\0';
    }
    if (!resolved[0]) return 0;
    char host[PATH_MAX];
    struct stat st;
    snprintf(host, sizeof(host), "%s%s", root, resolved);
    return lstat(host, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111) != 0;
}

static int __attribute__((noinline)) doctor_report(FpConfig *cfg) {
    int fail = 0;
    char path[PATH_MAX];
    printf("fastproot doctor: aarch64 %s, ABI %u, page %llu\n",
           FP_GIT_HASH, (unsigned)FP_LAUNCH_ABI, (unsigned long long)cfg->page_size);
    if (!cfg->compat_uname) {
        struct utsname uts;
        if (uname(&uts) == 0) {
            unsigned maj = 0, min = 0;
            const char *p = uts.release;
            while (*p >= '0' && *p <= '9') maj = maj * 10 + (unsigned)(*p++ - '0');
            if (*p == '.') {
                p++;
                while (*p >= '0' && *p <= '9') min = min * 10 + (unsigned)(*p++ - '0');
            }
            if ((*p == '.' || *p == '\0' || *p == '-') &&
                (maj < 5 || (maj == 5 && min < 4)))
                printf("warning: host kernel %s is older than 5.4; pass -k REL to emulate a newer release\n",
                       uts.release);
        }
    }

    doctor_item("rootfs", cfg->rootfs[0] && access(cfg->rootfs, R_OK | X_OK) == 0,
                cfg->rootfs, &fail);
    const char *shell = "/bin/sh";
    if (!doctor_shell_ok(cfg->rootfs, shell)) shell = "/usr/bin/sh";
    snprintf(path, sizeof(path), "%s%s", cfg->rootfs, shell);
    doctor_item("guest-shell", doctor_shell_ok(cfg->rootfs, shell), path, &fail);
    snprintf(path, sizeof(path), "%s/etc/os-release", cfg->rootfs);
    doctor_item("os-release", access(path, R_OK) == 0, path, &fail);

    doctor_item("loader", cfg->loader_path[0] && access(cfg->loader_path, X_OK) == 0,
                cfg->loader_path[0] ? cfg->loader_path : "(not found)", &fail);
    if (cfg->use_preload)
        doctor_item("preload", cfg->preload_path[0] && access(cfg->preload_path, R_OK) == 0,
                    cfg->preload_path[0] ? cfg->preload_path : "(not found)", &fail);
    else
        doctor_item("preload", 1, "disabled", &fail);

    doctor_item("tmp-dir", cfg->tmp_dir[0] && access(cfg->tmp_dir, W_OK | X_OK) == 0,
                cfg->tmp_dir, &fail);
    int gate_ok = 0;
    void *gp = map_gate_page(cfg);
    if (gp) { gate_ok = 1; munmap(gp, (size_t)cfg->page_size); }
    doctor_item("gate-page", gate_ok, "seccomp trampoline", &fail);

    char feats[512], stats[96];
    int feat_ok = probe_measure_features(cfg, feats, sizeof(feats),
                                         stats, sizeof(stats)) == 0;
    doctor_item("seccomp-probe", feat_ok, feat_ok ? stats : "loader probe failed", &fail);
    doctor_item("svc-patch", 1, cfg->svc_patch ? "enabled" : "disabled", &fail);
    doctor_item("android-compat", 1,
                cfg->android_compat ? "enabled" : "disabled", &fail);
    doctor_item("fake-proc-stat", 1,
                cfg->fake_proc_stat ? "enabled" : "disabled", &fail);
    doctor_item("link2symlink", 1,
                cfg->link2symlink ? "auto (fallback enabled)" : "disabled", &fail);
    if (feat_ok) printf("features: %s\n", feats);
    printf("result: %s\n", fail ? "FAIL" : "ok");
    return fail ? 1 : 0;
}


#ifndef FICLONE
#define FICLONE 0x40049409UL
#endif

/* Snapshot helpers for --ephemeral/--upper/--diff.  A snapshot is a full
 * filesystem tree, not a kernel mount: regular files try FICLONE and
 * copy_file_range before a portable read/write fallback.  This gives cheap
 * copy-on-run isolation on filesystems that support reflinks without adding a
 * second path engine to the trap layer. */
static void copy_snapshot_owner(const char *dst, const struct stat *st, int symlink) {
    /* Ownership is identity metadata but often unprivileged: rootfs trees may
     * contain ids the launcher cannot set.  Preserve it when permitted. */
    int r = symlink ? lchown(dst, st->st_uid, st->st_gid)
                    : chown(dst, st->st_uid, st->st_gid);
    (void)r;
}

static void copy_snapshot_xattrs(const char *src, const char *dst) {
    ssize_t n = llistxattr(src, NULL, 0);
    if (n <= 0 || n > 64 * 1024) return;
    char *list = malloc((size_t)n);
    if (!list) return;
    ssize_t got = llistxattr(src, list, (size_t)n);
    if (got <= 0) { free(list); return; }
    ssize_t off = 0;
    while (off < got) {
        const char *name = list + off;
        const char *end = memchr(name, '\0', (size_t)(got - off));
        if (!end) break;
        off += (end - name) + 1;
        if (!name[0]) continue;
        ssize_t vs = lgetxattr(src, name, NULL, 0);
        if (vs < 0 || vs > 1024 * 1024) continue;
        void *val = NULL;
        if (vs > 0) {
            val = malloc((size_t)vs);
            if (!val) continue;
            if (lgetxattr(src, name, val, (size_t)vs) != vs) { free(val); continue; }
        }
        /* ACLs/security labels are best-effort; unsupported filesystems or
         * unprivileged ids must not make a snapshot unusable. */
        (void)lsetxattr(dst, name, val, (size_t)vs, 0);
        free(val);
    }
    free(list);
}

struct snap_hardlink {
    dev_t dev;
    ino_t ino;
    char *dst;
};
/* Open-addressing table keyed (dev, ino), power-of-two slots, load <= 1/2;
 * entries live until snap_hardlinks_free(), so no tombstones are needed. */
static struct snap_hardlink *g_snap_hardlinks;
static size_t g_snap_hardlinks_n;
static size_t g_snap_hardlinks_cap;

static uint64_t snap_hardlink_hash(dev_t dev, ino_t ino) {
    uint64_t h = (uint64_t)dev * 0x9E3779B97F4A7C15ULL ^
                 (uint64_t)ino * 0xC2B2AE3D27D4EB4FULL;
    h ^= h >> 29;
    h *= 0x9E3779B97F4A7C15ULL;
    h ^= h >> 32;
    return h;
}

static void snap_hardlinks_free(void) {
    if (g_snap_hardlinks) {
        for (size_t i = 0; i < g_snap_hardlinks_cap; i++)
            free(g_snap_hardlinks[i].dst);
        free(g_snap_hardlinks);
    }
    g_snap_hardlinks = NULL;
    g_snap_hardlinks_n = 0;
    g_snap_hardlinks_cap = 0;
}

static int snap_hardlinks_rehash(size_t newcap) {
    struct snap_hardlink *p = calloc(newcap, sizeof(*p));
    if (!p) return -1;
    size_t mask = newcap - 1;
    for (size_t i = 0; i < g_snap_hardlinks_cap; i++) {
        struct snap_hardlink *e = &g_snap_hardlinks[i];
        if (!e->dst) continue;
        size_t idx = (size_t)snap_hardlink_hash(e->dev, e->ino) & mask;
        while (p[idx].dst)
            idx = (idx + 1) & mask;
        p[idx] = *e;
    }
    free(g_snap_hardlinks);
    g_snap_hardlinks = p;
    g_snap_hardlinks_cap = newcap;
    return 0;
}

static int snap_hardlink_try(const struct stat *st, const char *dst) {
    if (st->st_nlink <= 1 || !g_snap_hardlinks_cap) return 0;
    size_t mask = g_snap_hardlinks_cap - 1;
    size_t idx = (size_t)snap_hardlink_hash(st->st_dev, st->st_ino) & mask;
    for (size_t i = 0; i < g_snap_hardlinks_cap; i++) {
        struct snap_hardlink *e = &g_snap_hardlinks[idx];
        if (!e->dst) return 0;
        if (e->dev == st->st_dev && e->ino == st->st_ino) {
            if (link(e->dst, dst) == 0) return 1;
            return 0;   /* unsupported/failed hardlink: copy the file */
        }
        idx = (idx + 1) & mask;
    }
    return 0;
}

static void snap_hardlink_remember(const struct stat *st, const char *dst) {
    if (st->st_nlink <= 1) return;
    if (g_snap_hardlinks_n >= g_snap_hardlinks_cap / 2) {
        size_t cap = g_snap_hardlinks_cap ? g_snap_hardlinks_cap * 2 : 64;
        if (snap_hardlinks_rehash(cap) != 0) return;
    }
    size_t mask = g_snap_hardlinks_cap - 1;
    size_t idx = (size_t)snap_hardlink_hash(st->st_dev, st->st_ino) & mask;
    for (;;) {
        struct snap_hardlink *e = &g_snap_hardlinks[idx];
        if (!e->dst) {
            char *copy = strdup(dst);
            if (!copy) return;
            e->dev = st->st_dev;
            e->ino = st->st_ino;
            e->dst = copy;
            g_snap_hardlinks_n++;
            return;
        }
        if (e->dev == st->st_dev && e->ino == st->st_ino)
            return;
        idx = (idx + 1) & mask;
    }
}

/* Rootfs trees built as an unprivileged user can contain execute-only files
 * (e.g. distro helpers left at 0110 with the setuid bit stripped).  The host
 * cannot read their bytes, so an ephemeral/upper snapshot preserves the path,
 * size, mode, owner and timestamps as an empty placeholder instead of making
 * every snapshot of that rootfs fail with EACCES. */
static int copy_unreadable_placeholder(const char *src, const char *dst,
                                       const struct stat *st) {
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) return -1;
    int ok = 1;
    int saved = 0;
    if (fchmod(out, 0600) != 0) {
        saved = errno;
        ok = 0;
    }
    if (ok && ftruncate(out, st->st_size) != 0) {
        saved = errno;
        ok = 0;
    }
    if (ok) {
        copy_snapshot_owner(dst, st, 0);
        copy_snapshot_xattrs(src, dst);
        if (fchmod(out, (mode_t)(st->st_mode & 07777)) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    close(out);
    if (ok) {
        struct timespec ts[2] = { st->st_atim, st->st_mtim };
        if (utimensat(AT_FDCWD, dst, ts, 0) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    if (!ok) {
        unlink(dst);
        errno = saved ? saved : EIO;
        return -1;
    }
    return 0;
}

static int copy_file_fast(const char *src, const char *dst, const struct stat *st) {
    if (g_snapshot_signal) { errno = EINTR; return -1; }
    int in = open(src, O_RDONLY | O_CLOEXEC);
    if (in < 0) return -1;
    int out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) { int e = errno; close(in); errno = e; return -1; }
    if (fchmod(out, 0600) != 0) {
        int e = errno;
        close(out);
        close(in);
        unlink(dst);
        errno = e;
        return -1;
    }
    int ok = 0;
    int saved = 0;
    if (ioctl(out, FICLONE, in) == 0) {
        ok = 1;
    } else {
#ifdef __NR_copy_file_range
        off_t off_in = 0, off_out = 0;
        for (;;) {
            if (g_snapshot_signal) { break; }
            ssize_t n = syscall(__NR_copy_file_range, in, &off_in, out, &off_out,
                                (size_t)16 * 1024 * 1024, 0);
            if (n > 0) continue;
            if (n == 0) { ok = 1; break; }
            if (errno == EINTR) continue;
            break;
        }
        if (!ok && off_out > 0) {
            (void)ftruncate(out, 0);
            (void)lseek(in, 0, SEEK_SET);
        }
#endif
            /* The read/write fallback must report its own errno (e.g.
             * ENOSPC), not the copy_file_range errno that triggered it
             * (e.g. EXDEV/ENOSYS). */
            saved = 0;
        if (!ok) {
            /* Heap copy buffer: a 64 KiB stack frame here compounds with
             * copy_tree recursion depth under small ulimits. */
            char *buf = malloc(65536);
            if (!buf) {
                if (!saved) saved = ENOMEM;
            } else {
            for (;;) {
                if (g_snapshot_signal) { if (!saved) saved = EINTR; break; }
                ssize_t n = read(in, buf, 65536);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (!saved) saved = errno;
                    break;
                }
                if (n == 0) { ok = 1; break; }
                ssize_t done = 0;
                while (done < n) {
                    if (g_snapshot_signal) { if (!saved) saved = EINTR; break; }
                    ssize_t w = write(out, buf + done, (size_t)(n - done));
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        if (!saved) saved = errno;
                        break;
                    }
                    done += w;
                }
                if (done != n) break;
            }
            free(buf);
            }
        }
    }
    if (ok) {
        /* chown can clear setuid/setgid, so restore mode after it. */
        if (fchown(out, st->st_uid, st->st_gid) != 0) {
            /* Unprivileged owners cannot always be restored; keep copy. */
        }
        copy_snapshot_xattrs(src, dst);
        if (fchmod(out, (mode_t)(st->st_mode & 07777)) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    if (ok) {
        struct timespec ts[2] = { st->st_atim, st->st_mtim };
        if (utimensat(AT_FDCWD, dst, ts, 0) != 0) {
            saved = errno;
            ok = 0;
        }
    }
    close(out);
    close(in);
    if (!ok) {
        unlink(dst);
        errno = saved ? saved : EIO;
        return -1;
    }
    errno = 0;
    return 0;
}

static int copy_tree(const char *src, const char *dst) {
    if (g_snapshot_signal) { errno = EINTR; return -1; }
    struct stat st;
    if (lstat(src, &st) != 0) return -1;
    if (S_ISDIR(st.st_mode)) {
        /* Keep the destination writable while copying children: rootfs trees
         * legitimately contain 0555/0500 directories with files inside, and
         * chmod-ing to the final mode before traversal would fail with EACCES. */
        if (mkdir(dst, 0700) != 0 && errno != EEXIST)
            return -1;
        if (chmod(dst, 0700) != 0) return -1;
        DIR *d = opendir(src);
        if (!d) return -1;
        /* Heap path buffers: stack arrays here cost 8 KiB per recursion
         * level and overflow small ulimits on deep trees. */
        char *sp = malloc(PATH_MAX), *dp = malloc(PATH_MAX);
        if (!sp || !dp) {
            free(sp); free(dp); closedir(d); errno = ENOMEM; return -1;
        }
        int rc = 0;
        struct dirent *de;
        while (rc == 0 && (de = readdir(d)) != NULL) {
            if (g_snapshot_signal) { errno = EINTR; rc = -1; break; }
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (snprintf(sp, PATH_MAX, "%s/%s", src, de->d_name) >= PATH_MAX ||
                snprintf(dp, PATH_MAX, "%s/%s", dst, de->d_name) >= PATH_MAX) {
                errno = ENAMETOOLONG; rc = -1; break;
            }
            if (copy_tree(sp, dp) != 0) rc = -1;
        }
        free(sp); free(dp);
        closedir(d);
        if (rc != 0) return -1;
        copy_snapshot_owner(dst, &st, 0);
        copy_snapshot_xattrs(src, dst);
        if (chmod(dst, (mode_t)(st.st_mode & 07777)) != 0) return -1;
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, 0);
        return 0;
    }
    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        ssize_t n = readlink(src, target, sizeof(target) - 1);
        if (n < 0) return -1;
        target[n] = '\0';
        if (symlink(target, dst) != 0) return -1;
        copy_snapshot_owner(dst, &st, 1);
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, AT_SYMLINK_NOFOLLOW);
        copy_snapshot_xattrs(src, dst);
        return 0;
    }
    if (S_ISREG(st.st_mode)) {
        if (snap_hardlink_try(&st, dst)) return 0;
        if (copy_file_fast(src, dst, &st) != 0) {
            int e = errno;
            if (e != EACCES && e != EPERM) return -1;
            if (copy_unreadable_placeholder(src, dst, &st) != 0) return -1;
        }
        snap_hardlink_remember(&st, dst);
        return 0;
    }
    if (S_ISFIFO(st.st_mode)) {
        if (mkfifo(dst, 0700) != 0)
            return -1;
        if (chmod(dst, 0700) != 0) {
            int e = errno;
            unlink(dst);
            errno = e;
            return -1;
        }
        copy_snapshot_owner(dst, &st, 0);
        copy_snapshot_xattrs(src, dst);
        if (chmod(dst, (mode_t)(st.st_mode & 07777)) != 0) return -1;
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)utimensat(AT_FDCWD, dst, ts, 0);
        return 0;
    }
    return 0; /* sockets/devices are runtime-only nodes */
}

static int remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlink(path) == 0 ? 0 : -1;
    /* A guest under fake-id0 (or a hostile rootfs) can leave directories with
     * mode 000.  Restore owner rwx before descending so ephemeral cleanup
     * cannot silently leak the snapshot. */
    (void)chmod(path, 0700);
    DIR *d = opendir(path);
    if (!d) return -1;
    /* Heap path buffer: PATH_MAX on the stack per level overflows small
     * ulimits on deep trees. */
    char *p = malloc(PATH_MAX);
    if (!p) { closedir(d); return -1; }
    int failed = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(p, PATH_MAX, "%s/%s", path, de->d_name) >= PATH_MAX) {
            failed = 1;
            continue;
        }
        if (remove_tree(p) != 0) failed = 1;
    }
    closedir(d);
    free(p);
    if (failed) return -1;
    return rmdir(path) == 0 ? 0 : -1;
}

static int clear_directory_children(const char *path) {
    DIR *d = opendir(path);
    if (!d) return -1;
    char *p = malloc(PATH_MAX);
    if (!p) { closedir(d); return -1; }
    int failed = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(p, PATH_MAX, "%s/%s", path, de->d_name) >= PATH_MAX) {
            failed = 1;
            continue;
        }
        if (remove_tree(p) != 0) failed = 1;
    }
    closedir(d);
    free(p);
    return failed ? -1 : 0;
}

static char g_ephemeral_cleanup[PATH_MAX];

static void cleanup_ephemeral_atexit(void) {
    if (g_ephemeral_cleanup[0]) {
        (void)remove_tree(g_ephemeral_cleanup);
        g_ephemeral_cleanup[0] = '\0';
    }
}

static void cleanup_unix_atexit(void) {
    if (g_unix_cleanup[0]) {
        (void)remove_tree(g_unix_cleanup);
        g_unix_cleanup[0] = '\0';
    }
}

static void cleanup_rt_atexit(void) {
    if (g_rt_cleanup[0]) {
        (void)remove_tree(g_rt_cleanup);
        g_rt_cleanup[0] = '\0';
    }
}

static void cleanup_launcher_temp(FpConfig *cfg) {
    if (cfg->cfg_file[0]) unlink(cfg->cfg_file);
    if (cfg->linkerconfig_file[0]) unlink(cfg->linkerconfig_file);
    if (cfg->resolv_file[0]) unlink(cfg->resolv_file);
    if (cfg->shm_dir[0]) {
        /* Never follow a guest-planted symlink: remove_tree() walks with lstat
         * and only unlinks a final symlink.  The directory itself lives in the
         * private runtime tree, so a guest cannot replace it by host path. */
        struct stat sst;
        if (lstat(cfg->shm_dir, &sst) == 0) {
            if (S_ISLNK(sst.st_mode)) (void)unlink(cfg->shm_dir);
            else (void)remove_tree(cfg->shm_dir);
        }
    }
    cleanup_unix_atexit();
}

static void cleanup_runtime_dir(void) {
    if (g_rt_cleanup[0]) {
        (void)remove_tree(g_rt_cleanup);
        g_rt_cleanup[0] = '\0';
    }
}

static int dir_is_empty(const char *path) {
    DIR *d = opendir(path);
    if (!d) return 0;
    int empty = 1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
            empty = 0;
            break;
        }
    }
    closedir(d);
    return empty;
}

/* Canonicalize a destination that may not exist yet: resolve the parent and
 * append the final component.  Returns 0 on success, -1 with errno on error. */
static int canonicalize_new_path(const char *in, char *out, size_t out_sz) {
    if (!in || !in[0]) { errno = EINVAL; return -1; }
    char buf[PATH_MAX];
    if (snprintf(buf, sizeof(buf), "%s", in) >= (int)sizeof(buf)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    trim_trailing_slashes(buf);
    struct stat lst;
    if (lstat(buf, &lst) == 0) {
        if (!realpath(buf, out)) return -1;
        return 0;
    }
    if (errno != ENOENT) return -1;
    char parent[PATH_MAX];
    const char *base = buf;
    char *slash = strrchr(buf, '/');
    if (slash) {
        base = slash + 1;
        if (slash == buf) snprintf(parent, sizeof(parent), "/");
        else {
            *slash = '\0';
            snprintf(parent, sizeof(parent), "%s", buf);
        }
    } else {
        snprintf(parent, sizeof(parent), ".");
    }
    if (!base[0] || strcmp(base, ".") == 0 || strcmp(base, "..") == 0) {
        errno = EINVAL;
        return -1;
    }
    char pbuf[PATH_MAX];
    if (!realpath(parent, pbuf)) return -1;
    int n = snprintf(out, out_sz, "%s%s%s", pbuf,
                     strcmp(pbuf, "/") == 0 ? "" : "/", base);
    if (n < 0 || (size_t)n >= out_sz) { errno = ENAMETOOLONG; return -1; }
    return 0;
}

static int path_within(const char *child, const char *parent) {
    size_t plen = strlen(parent);
    if (plen == 1 && parent[0] == '/') return 1;
    return strncmp(child, parent, plen) == 0 &&
           (child[plen] == '/' || child[plen] == '\0');
}

static int path_in_excluded(const char *dir, const char *const *excl, int n) {
    for (int i = 0; i < n; i++)
        if (excl[i] && excl[i][0] && path_within(dir, excl[i])) return 1;
    return 0;
}

/* The long AF_UNIX alias directory must not be reachable by guest path
 * translation: guest processes share our uid and could otherwise replace an
 * alias symlink between validation and bind/connect.  A rootfs of "/" has no
 * containment boundary to escape, so it may use the ordinary tmp tree. */
static int path_guest_exposed(const char *dir, const FpConfig *cfg,
                              const char *orig_rootfs) {
    if (strcmp(cfg->rootfs, "/") == 0) return 0;
    if (path_within(dir, cfg->rootfs)) return 1;
    if (orig_rootfs && orig_rootfs[0] && path_within(dir, orig_rootfs)) return 1;
    for (uint32_t i = 0; i < cfg->nbinds; i++) {
        const char *h = cfg->binds[i].host;
        if (h[0] && (strcmp(h, "/") == 0 || path_within(dir, h))) return 1;
    }
    return 0;
}

/* Launcher-internal files (config, LinkerConfig, resolv.conf, /dev/shm,
 * synthetic /proc scratch, RO-inode registry, snapshots) must not live in a
 * directory a guest can address through its rootfs or a bind.  Walk from the
 * configured tmp_dir toward / until we find a non-exposed base and create a
 * fresh 0700 directory there.  For rootfs "/" there is no containment
 * boundary, so the ordinary tmp_dir is acceptable. */
/* A guest daemon can outlive its launcher (subreaper handoff); the runtime
 * directory is then intentionally kept alive.  On the next launch remove
 * .fp-rt-* trees that no live process still references. */
static int runtime_dir_referenced(const char *dir) {
    DIR *p = opendir("/proc");
    if (!p) return 1; /* cannot verify: keep */
    struct dirent *de;
    char needle[PATH_MAX];
    snprintf(needle, sizeof(needle), "FP_CFG_FILE=%s/", dir);
    size_t nl = strlen(needle);
    int used = 0;
    while (!used && (de = readdir(p)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char ep[64];
        snprintf(ep, sizeof(ep), "/proc/%s/environ", de->d_name);
        int fd = open(ep, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        /* Environ may exceed any fixed read window and FP_CFG_FILE may
         * sit past it: stream in chunks, keeping an nl-byte tail so a
         * needle split across reads (whose preceding NUL is then the
         * tail's second byte at worst) is still matched at an entry
         * boundary. */
        char buf[4096 + PATH_MAX];
        size_t carry = 0;
        int first = 1;
        for (;;) {
            ssize_t n = read(fd, buf + carry, sizeof(buf) - carry - 1);
            if (n <= 0) break;
            size_t total = carry + (size_t)n;
            buf[total] = '\0';
            for (size_t i = 0; i + nl <= total && !used; i++) {
                int at_start = (i == 0 && first);
                int after_nul = (i > 0 && buf[i - 1] == '\0');
                if ((at_start || after_nul) && memcmp(buf + i, needle, nl) == 0)
                    used = 1;
            }
            if (used) break;
            first = 0;
            size_t keep = nl < total ? nl : total;
            memmove(buf, buf + total - keep, keep);
            carry = keep;
        }
        close(fd);
    }
    closedir(p);
    return used;
}

/* Check whether a launcher config file names `dir` as its private unix
 * alias directory. */
static int cfg_file_has_unix_dir(const char *cfg_path, const char *dir) {
    int fd = open(cfg_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    char buf[FP_PATH_MAX];
    off_t off = (off_t)sizeof(FpCfgHeader) + (off_t)offsetof(FpConfig, unix_dir);
    ssize_t n = pread(fd, buf, sizeof(buf) - 1, off);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return strcmp(buf, dir) == 0;
}

/* A live/daemon process references its unix_dir only through FP_CFG_FILE's
 * payload, not through an environment marker (unlike .fp-rt-*).  Scan the
 * visible processes' environs and consult each config payload. */
static int unix_dir_referenced(const char *dir) {
    DIR *p = opendir("/proc");
    if (!p) return 1; /* cannot verify: keep */
    struct dirent *de;
    int used = 0;
    while (!used && (de = readdir(p)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char ep[64];
        snprintf(ep, sizeof(ep), "/proc/%s/environ", de->d_name);
        int fd = open(ep, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char entry[FP_PATH_MAX];
        char buf[4096];
        size_t elen = 0;
        int overflow = 0;
        for (;;) {
            ssize_t n = read(fd, buf, sizeof(buf));
            if (n <= 0) break;
            for (ssize_t i = 0; i < n && !used; i++) {
                char c = buf[i];
                if (c == '\0') {
                    entry[elen] = '\0';
                    if (!overflow && elen > 12 &&
                        memcmp(entry, "FP_CFG_FILE=", 12) == 0 &&
                        cfg_file_has_unix_dir(entry + 12, dir))
                        used = 1;
                    elen = 0;
                    overflow = 0;
                } else if (elen + 1 < sizeof(entry)) {
                    entry[elen++] = c;
                } else {
                    overflow = 1;
                }
            }
            if (used) break;
        }
        if (!used && !overflow && elen > 12) {
            entry[elen] = '\0';
            if (memcmp(entry, "FP_CFG_FILE=", 12) == 0 &&
                cfg_file_has_unix_dir(entry + 12, dir))
                used = 1;
        }
        close(fd);
    }
    closedir(p);
    return used;
}

static void prune_stale_runtime_dirs(const char *base) {
    DIR *d = opendir(base);
    if (!d) return;
    /* Gated diagnostics (FP_PRUNE_DEBUG): CI-only prune regressions are
     * otherwise invisible because removal is best-effort. */
    int dbg = getenv("FP_PRUNE_DEBUG") != NULL;
    struct dirent *de;
    time_t now = time(NULL);
    while ((de = readdir(d)) != NULL) {
        int is_rt = strncmp(de->d_name, ".fp-rt-", 7) == 0;
        int is_ux = strncmp(de->d_name, ".fp-ux-", 7) == 0;
        if (!is_rt && !is_ux) continue;
        char p[PATH_MAX];
        if (snprintf(p, sizeof(p), "%s/%s", base, de->d_name) >= (int)sizeof(p)) continue;
        struct stat st;
        if (lstat(p, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid()) continue;
        if (now - st.st_mtime < 5) {
            if (dbg) fprintf(stderr, "fp: prune keep young %s\n", p);
            continue;
        }
        if (is_rt ? runtime_dir_referenced(p) : unix_dir_referenced(p)) {
            if (dbg) fprintf(stderr, "fp: prune keep referenced %s\n", p);
            continue;
        }
        int rr = remove_tree(p);
        if (dbg) fprintf(stderr, "fp: prune %s %s rc=%d\n", rr ? "failed" : "removed", p, rr);
    }
    closedir(d);
}

static int __attribute__((noinline))
setup_private_runtime_dir(FpConfig *cfg, const char *upper_dir,
                          const char *overlay_dir) {
    if (cfg->rt_dir[0]) return 0;
    if (!cfg->tmp_dir[0]) return -1;
    /* --upper/--overlay replace cfg.rootfs later in main; keep the private
     * runtime directory out of those trees from the start so it neither
     * pollutes a snapshot nor becomes guest-visible in the new rootfs. */
    static char excl_buf[2][PATH_MAX];
    const char *excl[2] = { NULL, NULL };
    int nexcl = 0;
    if (upper_dir && upper_dir[0] &&
        canonicalize_new_path(upper_dir, excl_buf[0], sizeof(excl_buf[0])) == 0)
        excl[nexcl++] = excl_buf[0];
    if (overlay_dir && overlay_dir[0] &&
        canonicalize_new_path(overlay_dir, excl_buf[1], sizeof(excl_buf[1])) == 0)
        excl[nexcl++] = excl_buf[1];
    char base[PATH_MAX];
    if (snprintf(base, sizeof(base), "%s", cfg->tmp_dir) >= (int)sizeof(base)) return -1;
    int tried_tmp_fallback = 0;
    for (;;) {
        char resolved[PATH_MAX];
        if (!realpath(base, resolved))
            snprintf(resolved, sizeof(resolved), "%s", base);
        if (!path_guest_exposed(resolved, cfg, NULL) &&
            !path_in_excluded(resolved, excl, nexcl)) {
            prune_stale_runtime_dirs(resolved);
            char tmpl[PATH_MAX];
            int n = snprintf(tmpl, sizeof(tmpl), "%s/.fp-rt-XXXXXX", resolved);
            if (n > 0 && (size_t)n < sizeof(tmpl) && mkdtemp(tmpl)) {
                (void)chmod(tmpl, 0700);
                snprintf(cfg->rt_dir, sizeof(cfg->rt_dir), "%s", tmpl);
                snprintf(g_rt_cleanup, sizeof(g_rt_cleanup), "%s", tmpl);
                atexit(cleanup_rt_atexit);
                return 0;
            }
            /* Creation failed (EACCES on a read-only parent, quota, ...):
             * climb to the parent instead of failing outright.  The
             * last resort below is the system /tmp. */
        }
        if (strcmp(resolved, "/") == 0) {
            /* rootfs "/" has no boundary; reuse tmp_dir only for that mode. */
            if (strcmp(cfg->rootfs, "/") == 0) {
                snprintf(cfg->rt_dir, sizeof(cfg->rt_dir), "%s", cfg->tmp_dir);
                return 0;
            }
            if (!tried_tmp_fallback &&
                strcmp(cfg->tmp_dir, "/tmp") != 0) {
                tried_tmp_fallback = 1;
                snprintf(base, sizeof(base), "/tmp");
                continue;
            }
            return -1;
        }
        char *sl = strrchr(resolved, '/');
        if (sl == resolved) snprintf(base, sizeof(base), "/");
        else {
            *sl = '\0';
            snprintf(base, sizeof(base), "%s", resolved);
        }
    }
}

static void __attribute__((noinline))
setup_unix_alias_dir(FpConfig *cfg, const char *orig_rootfs) {
    cfg->unix_dir[0] = '\0';
    if (!cfg->tmp_dir[0]) return;
    char base[PATH_MAX];
    if (snprintf(base, sizeof(base), "%s", cfg->tmp_dir) >= (int)sizeof(base))
        return;
    for (;;) {
        char resolved[PATH_MAX];
        if (!realpath(base, resolved)) return;
        if (!path_guest_exposed(resolved, cfg, orig_rootfs)) {
            char tmpl[PATH_MAX];
            if (snprintf(tmpl, sizeof(tmpl), "%s/.fp-ux-XXXXXX", resolved) <
                    (int)sizeof(tmpl) &&
                mkdtemp(tmpl) != NULL) {
                (void)chmod(tmpl, 0700);
                snprintf(cfg->unix_dir, sizeof(cfg->unix_dir), "%s", tmpl);
                snprintf(g_unix_cleanup, sizeof(g_unix_cleanup), "%s", tmpl);
                atexit(cleanup_unix_atexit);
                return;
            }
        }
        if (strcmp(resolved, "/") == 0) return;
        char *sl = strrchr(resolved, '/');
        if (sl == resolved) snprintf(base, sizeof(base), "/");
        else {
            *sl = '\0';
            snprintf(base, sizeof(base), "%s", resolved);
        }
    }
}

static int same_symlink_target(const char *op, const char *sp) {
    char a[PATH_MAX], b[PATH_MAX];
    ssize_t an = readlink(op, a, sizeof(a) - 1);
    ssize_t bn = readlink(sp, b, sizeof(b) - 1);
    if (an < 0 || bn < 0 || an != bn) return 0;
    a[an] = b[bn] = '\0';
    return memcmp(a, b, (size_t)an) == 0;
}

/* Report changed paths between the original rootfs and a snapshot.  The
 * comparison is metadata-first (type/mode/size/mtime); changed regular files
 * are reported as M, added entries as A, removed entries as D. */
static int path_join3(const char *root, const char *rel, const char *name,
                      char *out, size_t osz) {
    int n;
    if (rel && rel[0]) {
        if (name && name[0]) n = snprintf(out, osz, "%s/%s/%s", root, rel, name);
        else n = snprintf(out, osz, "%s/%s", root, rel);
    } else if (name && name[0]) {
        n = snprintf(out, osz, "%s/%s", root, name);
    } else {
        n = snprintf(out, osz, "%s", root);
    }
    return n >= 0 && (size_t)n < osz ? 0 : -1;
}

static void diff_list_side(const char *root, const char *rel, const char *tag) {
    /* Heap buffers: three PATH_MAX stack arrays cost ~12 KiB per
     * recursion level and overflow small ulimits on deep trees
     * (90+ levels); depth is bounded by allocation, not stack. */
    char *rp = malloc(PATH_MAX), *nr = malloc(PATH_MAX), *child = malloc(PATH_MAX);
    if (!rp || !nr || !child) {
        free(rp); free(nr); free(child);
        return;
    }
    if (path_join3(root, rel, NULL, rp, PATH_MAX) != 0) {
        free(rp); free(nr); free(child);
        return;
    }
    DIR *d = opendir(rp);
    if (!d) {
        free(rp); free(nr); free(child);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (rel[0]) {
            if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                continue;
        } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
            continue;
        }
        printf("%s %s\n", tag, nr);
        struct stat st;
        if (path_join3(root, nr, NULL, child, PATH_MAX) == 0 &&
            lstat(child, &st) == 0 && S_ISDIR(st.st_mode))
            diff_list_side(root, nr, tag);
    }
    closedir(d);
    free(rp); free(nr); free(child);
}

static void diff_tree(const char *rel, const char *orig, const char *snap) {
    /* Heap path buffers: stack arrays cost 8-16 KiB per recursion level
     * and overflow small ulimits on deep trees (same fix as copy_tree). */
    char *op = malloc(PATH_MAX), *sp = malloc(PATH_MAX);
    char *nr = malloc(PATH_MAX), *och = malloc(PATH_MAX);
    if (!op || !sp || !nr || !och) {
        free(op); free(sp); free(nr); free(och);
        return;
    }
    if (path_join3(orig, rel, NULL, op, PATH_MAX) != 0 ||
        path_join3(snap, rel, NULL, sp, PATH_MAX) != 0)
        goto done;
    {
    struct stat os, ss;
    int oh = lstat(op, &os) == 0, sh = lstat(sp, &ss) == 0;
    if (!oh && !sh) goto done;
    if (oh && !sh) {
        printf("D %s\n", rel[0] ? rel : "/");
        if (S_ISDIR(os.st_mode)) diff_list_side(orig, rel, "D");
        goto done;
    }
    if (!oh && sh) {
        printf("A %s\n", rel[0] ? rel : "/");
        if (S_ISDIR(ss.st_mode)) diff_list_side(snap, rel, "A");
        goto done;
    }
    int changed = (os.st_mode & S_IFMT) != (ss.st_mode & S_IFMT) ||
                  (os.st_mode & 07777) != (ss.st_mode & 07777) ||
                  (S_ISREG(os.st_mode) &&
                   (os.st_size != ss.st_size ||
                    os.st_mtim.tv_sec != ss.st_mtim.tv_sec ||
                    os.st_mtim.tv_nsec != ss.st_mtim.tv_nsec)) ||
                  (S_ISLNK(os.st_mode) && !same_symlink_target(op, sp));
    if (changed) printf("M %s\n", rel[0] ? rel : "/");
    if (S_ISDIR(os.st_mode) && S_ISDIR(ss.st_mode)) {
        DIR *d = opendir(op);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (rel[0]) {
                    if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                        continue;
                } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
                    continue;
                }
                diff_tree(nr, orig, snap);
            }
            closedir(d);
        }
        d = opendir(sp);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                if (rel[0]) {
                    if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                        continue;
                } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
                    continue;
                }
                if (path_join3(orig, nr, NULL, och, PATH_MAX) != 0) continue;
                struct stat ost;
                if (lstat(och, &ost) != 0) diff_tree(nr, orig, snap);
            }
            closedir(d);
        }
    }
    }
done:
    free(op); free(sp); free(nr); free(och);
}

/* Overlay --diff: effective tree (upper over lower) against the lower
 * tree alone.  Upper entries are A/M, whiteout-covered lower entries
 * are D, and an opaque upper dir makes every lower-only child D.
 * Marker paths mirror ov_marker_path() in src/overlay.c (the launcher
 * cannot link it): upper/.fp-wh/<percent-encoded guest path><suffix>. */
/* Mirror of ov_enc_component in src/overlay.c (keep in sync): raw
 * non-ASCII bytes pass through, ASCII '.' stays %2E, components whose
 * encoding exceeds 240 bytes collapse to H.<16 lowercase hex FNV-1a64>. */
static int ov_diff_enc(char *out, size_t cap, size_t *len, const char *s, size_t n)
{
    static const char hex[] = "0123456789ABCDEF";
    static const char hexlo[] = "0123456789abcdef";
    size_t l = *len;
    size_t elen = 0;
    uint64_t h = 14695981039346656037ULL; /* FNV-1a 64 offset basis */
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        h ^= c;
        h *= 1099511628211ULL;
        int plain = c >= 0x80 || (c >= '0' && c <= '9') ||
                    (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    c == '_' || c == '-';
        elen += plain ? 1 : 3;
    }
    if (elen > 240) {
        if (l + 18 >= cap) return 0;
        out[l++] = 'H';
        out[l++] = '.';
        for (int shift = 60; shift >= 0; shift -= 4)
            out[l++] = hexlo[(h >> shift) & 15];
    } else {
        if (l + elen >= cap) return 0;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)s[i];
            int plain = c >= 0x80 || (c >= '0' && c <= '9') ||
                        (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        c == '_' || c == '-';
            if (plain) {
                out[l++] = (char)c;
            } else {
                out[l++] = '%';
                out[l++] = hex[c >> 4];
                out[l++] = hex[c & 15];
            }
        }
    }
    *len = l;
    return 1;
}

static int ov_diff_marker(const char *upper, const char *rel, const char *suffix)
{
    char p[PATH_MAX];
    int n = snprintf(p, sizeof(p), "%s/.fp-wh", upper);
    if (n < 0 || (size_t)n >= sizeof(p)) return 0;
    size_t len = (size_t)n;
    const char *s = rel;
    while (*s) {
        while (*s == '/') s++;
        if (!*s) break;
        const char *e = s;
        while (*e && *e != '/') e++;
        const char *q = e;
        while (*q == '/') q++;
        int last = (*q == '\0');
        if (len + 1 >= sizeof(p)) return 0;
        p[len++] = '/';
        if (!ov_diff_enc(p, sizeof(p), &len, s, (size_t)(e - s))) return 0;
        if (last) {
            size_t sl = strlen(suffix);
            if (len + sl >= sizeof(p)) return 0;
            memcpy(p + len, suffix, sl);
            len += sl;
        }
        s = e;
    }
    p[len] = '\0';
    struct stat st;
    return lstat(p, &st) == 0;
}

static void ov_diff_tree(const char *rel, const char *lower, const char *upper,
                           int parent_opaque);
static void ov_diff_children(const char *root, const char *rel, const char *lower,
                             const char *upper, int opaque, int upper_side)
{
    /* Heap buffers: see diff_tree (recursion depth vs ulimit). */
    char *rp = malloc(PATH_MAX), *nr = malloc(PATH_MAX);
    char *up = malloc(PATH_MAX), *lp = malloc(PATH_MAX);
    if (!rp || !nr || !up || !lp) {
        free(rp); free(nr); free(up); free(lp);
        return;
    }
    if (path_join3(root, rel, NULL, rp, PATH_MAX) != 0) goto done;
    {
    DIR *d = opendir(rp);
    if (!d) goto done;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (!rel[0] && upper_side && (strcmp(de->d_name, ".fp-wh") == 0 ||
                                     strcmp(de->d_name, ".fp-cu") == 0)) continue;
        if (rel[0]) {
            if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
                continue;
        } else if (snprintf(nr, PATH_MAX, "%s", de->d_name) >= PATH_MAX) {
            continue;
        }
        if (path_join3(upper, nr, NULL, up, PATH_MAX) != 0 ||
            path_join3(lower, nr, NULL, lp, PATH_MAX) != 0)
            continue;
        struct stat ust;
        int uh = lstat(up, &ust) == 0;
        if (upper_side) {
            struct stat ll;
            if (lstat(lp, &ll) == 0) continue; /* handled by the lower pass */
        }
        if (opaque && !upper_side && !uh) {
            printf("D %s\n", nr);
            struct stat lst;
            if (lstat(lp, &lst) == 0 && S_ISDIR(lst.st_mode))
                diff_list_side(lower, nr, "D");
            continue;
        }
        ov_diff_tree(nr, lower, upper, opaque);
    }
    closedir(d);
    }
done:
    free(rp); free(nr); free(up); free(lp);
}

/* Lower-only subtree under a directory that has no upper entry of its
 * own: deletions are posted per-file under upper/.fp-wh/<rel>/..., so
 * descend and print D only where a .wh marker actually stands. */
static void ov_diff_wh_tree(const char *rel, const char *lower, const char *upper)
{
    char *lp = malloc(PATH_MAX), *nr = malloc(PATH_MAX), *cp = malloc(PATH_MAX);
    if (!lp || !nr || !cp) {
        free(lp); free(nr); free(cp);
        return;
    }
    if (path_join3(lower, rel, NULL, lp, PATH_MAX) != 0) goto done;
    {
    DIR *d = opendir(lp);
    if (!d) goto done;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (snprintf(nr, PATH_MAX, "%s/%s", rel, de->d_name) >= PATH_MAX)
            continue;
        if (path_join3(lower, nr, NULL, cp, PATH_MAX) != 0) continue;
        struct stat cst;
        if (lstat(cp, &cst) != 0) continue;
        if (ov_diff_marker(upper, nr, ".wh")) {
            printf("D %s\n", nr);
            if (S_ISDIR(cst.st_mode)) diff_list_side(lower, nr, "D");
        } else if (S_ISDIR(cst.st_mode) && ov_diff_marker(upper, nr, "")) {
            ov_diff_wh_tree(nr, lower, upper);
        }
    }
    closedir(d);
    }
done:
    free(lp); free(nr); free(cp);
}

static void ov_diff_tree(const char *rel, const char *lower, const char *upper,
                         int parent_opaque)
{
    char *lp = malloc(PATH_MAX), *up = malloc(PATH_MAX);
    if (!lp || !up) {
        free(lp); free(up);
        return;
    }
    if (path_join3(lower, rel, NULL, lp, PATH_MAX) != 0 ||
        path_join3(upper, rel, NULL, up, PATH_MAX) != 0)
        goto done;
    {
    struct stat ls, us;
    int lh = lstat(lp, &ls) == 0, uh = lstat(up, &us) == 0;
    if (!lh && !uh) goto done;
    if (uh && !lh) {
        printf("A %s\n", rel[0] ? rel : "/");
        if (S_ISDIR(us.st_mode)) diff_list_side(upper, rel, "A");
        goto done;
    }
    if (!uh && lh) {
        /* A lower-only entry is a deletion only when a whiteout posts
         * it; otherwise it is an unchanged lower file visible through
         * the overlay.  (Opaque-covered children are printed by the
         * caller and never reach here.) */
        if (rel[0] && ov_diff_marker(upper, rel, ".wh")) {
            printf("D %s\n", rel);
            if (S_ISDIR(ls.st_mode)) diff_list_side(lower, rel, "D");
        } else if (parent_opaque) {
            printf("D %s\n", rel);
            if (S_ISDIR(ls.st_mode)) diff_list_side(lower, rel, "D");
        } else if (rel[0] && S_ISDIR(ls.st_mode) &&
                   ov_diff_marker(upper, rel, "")) {
            /* No upper/<rel>, but upper/.fp-wh/<rel>/ holds per-file
             * whiteouts for deletions inside this untouched subtree. */
            ov_diff_wh_tree(rel, lower, upper);
        }
        goto done;
    }
    int type_changed = (ls.st_mode & S_IFMT) != (us.st_mode & S_IFMT);
    int changed = type_changed ||
                  (ls.st_mode & 07777) != (us.st_mode & 07777) ||
                  (S_ISREG(ls.st_mode) &&
                   (ls.st_size != us.st_size ||
                    ls.st_mtim.tv_sec != us.st_mtim.tv_sec ||
                    ls.st_mtim.tv_nsec != us.st_mtim.tv_nsec)) ||
                  (S_ISLNK(ls.st_mode) && !same_symlink_target(lp, up));
    if (changed) printf("M %s\n", rel[0] ? rel : "/");
    if (type_changed) {
        if (S_ISDIR(us.st_mode)) diff_list_side(upper, rel, "A");
        if (S_ISDIR(ls.st_mode)) diff_list_side(lower, rel, "D");
    } else if (S_ISDIR(ls.st_mode) && S_ISDIR(us.st_mode)) {
        /* A shadowed .wh on an existing upper dir hides its lower
         * children exactly like .opaque; parent coverage propagates. */
        int opaque = parent_opaque ||
                     (rel[0] && (ov_diff_marker(upper, rel, ".opaque") ||
                                 ov_diff_marker(upper, rel, ".wh")));
        ov_diff_children(lower, rel, lower, upper, opaque, 0);
        ov_diff_children(upper, rel, lower, upper, opaque, 1);
    }
    }
done:
    free(lp); free(up);
}

static int parse_id_spec(const char *s, uint32_t *uid, uint32_t *gid) {
    if (s[0] < '0' || s[0] > '9') return -1;
    char *end = NULL;
    errno = 0;
    unsigned long u = strtoul(s, &end, 10);
    if (end == s || errno == ERANGE || u > UINT32_MAX) return -1;
    unsigned long g = u;
    if (*end == ':') {
        const char *gs = end + 1;
        if (gs[0] < '0' || gs[0] > '9') return -1;
        errno = 0;
        g = strtoul(gs, &end, 10);
        if (end == gs || errno == ERANGE || g > UINT32_MAX) return -1;
    }
    if (*end != '\0') return -1;
    *uid = (uint32_t)u;
    *gid = (uint32_t)g;
    return 0;
}

static void usage(FILE *out) {
    fprintf(out,
        "Usage: fastproot [options] [--] [command [args...]]\n"
        "\nCore:\n"
        "  -r, --rootfs=PATH          Guest rootfs directory (default /)\n"
        "  -b, --bind=HOST[:GUEST[:ro|:rw]]  Bind host path into guest (ro = EROFS)\n"
        "  -w, --pwd=PATH, --cwd=PATH Initial guest working directory (default /)\n"
        "  -0, --root-id              Emulate uid/gid 0\n"
        "  -i, --change-id=UID[:GID]  Emulate uid/gid (gid defaults to uid)\n"
        "  -k, --kernel-release=REL   Emulate uname -r\n"
        "  -L, --link2symlink         Emulate hardlinks via symlinks on EACCES/EPERM (default)\n"
        "      --no-link2symlink      Require real hardlinks; disable symlink emulation\n"
        "      --umask=MODE           Set guest initial umask (octal, e.g. 022)\n"
        "\nEnvironment and compatibility:\n"
        "      --clean-env            Start guest with a sanitized environment\n"
        "      --diag=json            Emit keyed runtime diagnostics as JSON lines\n"
        "      --fake-proc-stat=on|off\n"
        "                             Synthesize /proc/{stat,loadavg,uptime} (default on)\n"
        "      --distro=NAME          Use proot-distro guest NAME for defaults\n"
        "\nproot-distro compatibility:\n"
        "      --kill-on-exit, --no-kill-on-exit\n"
        "                             Kill or keep adopted background descendants on exit\n"
        "      --sysvipc, --no-sysvipc, --ashmem-memfd, --shared-tmp, -p\n"
        "                             Accepted as no-ops; no SysV IPC or /tmp bind is enabled\n"
        "\nRuntime tiers and diagnostics:\n"
        "      --loader=PATH          Explicit fastproot-loader / libfastproot_loader.so path\n"
        "      --preload=PATH         Explicit libfp_preload.so path\n"
        "      --no-svc-patch         Disable binary svc #0 patching (SIGSYS-only)\n"
        "      --no-preload           Disable Tier A glibc LD_PRELOAD fastpath\n"
        "      --no-android-compat    Disable virtual /linkerconfig, /dev, /proc, resolv.conf stubs\n"
        "      --wx-so-fallback       Allow anonymous copy fallback for denied shared-library W+X mmap\n"
        "      --isolate-abstract-sockets\n"
        "                             Tag abstract AF_UNIX names per rootfs/config view\n"
        "      --share-abstract-sockets\n"
        "                             Share the host abstract AF_UNIX namespace (default)\n"
        "      --track-close          Trap close(2) to invalidate guest fd caches (slower)\n"
        "      --ephemeral            Run in a temporary full-tree rootfs snapshot (discard on exit)\n"
        "      --upper=DIR            Run in a persistent snapshot directory (initialized from -r)\n"
        "      --overlay=DIR          Lazy copy-up upper layer over -r; copy-up on write\n"
        "      --overlay              Temporary (ephemeral) overlay upper in the runtime dir\n"
        "      --diff                 After --ephemeral/--upper/--overlay, print added/removed/changed paths\n"
        "\nOutput:\n"
        "      --probe                Print one-line preflight JSON and exit:\n"
        "                             ok, abi, cfg_abi, page_size, loader, preload,\n"
        "                             gate_ok, seccomp_ok, link2symlink,\n"
        "                             tiers {bpf,preload,svc},\n"
        "                             features (loader-measured name=0/1 list)\n"
        "      --doctor               Human-readable rootfs/runtime preflight and exit\n"
        "  -v, --verbose              Verbose logging\n"
        "  -h, --help                 Show this help\n"
        "      --version              Print version and exit\n");
}

static int __attribute__((noinline)) run_probe_mode(FpConfig *cfg) {
    void *gp = map_gate_page(cfg);
    int gate_ok = (gp != NULL);
    if (gp) munmap(gp, (size_t)cfg->page_size);

    /* Runtime features are only meaningful under the installed filter, so
     * run the loader itself; it exits right after measuring.  A mismatch
     * exits 126 with a diagnostic on stderr. */
    char feats[512], stats[96];
    int feat_ok = probe_measure_features(cfg, feats, sizeof(feats),
                                         stats, sizeof(stats)) == 0;
    int seccomp_ok = feat_ok;
    unsigned svc_nrs = 0, cache_gen = 0;
    if (feat_ok) sscanf(stats, "svc_nrs=%u cache_gen=%u", &svc_nrs, &cache_gen);

    int ok = gate_ok && seccomp_ok && cfg->loader_path[0] != '\0';
    unsigned chits = 0, cmisses = 0, cevict = 0, cfiles = 0;
    DIR *cd = opendir(cfg->tmp_dir);
    if (cd) {
        struct dirent *de;
        while ((de = readdir(cd)) != NULL) {
            if (strcmp(de->d_name, ".fp-svc-stats") == 0) {
                /* Fixed bucket stats directory (legacy per-pid names are
                 * numeric too; temp+rename files are skipped in the loop). */
                char subp[PATH_MAX + 32];
                snprintf(subp, sizeof(subp), "%s/%s", cfg->tmp_dir, de->d_name);
                DIR *sd = opendir(subp);
                if (sd) {
                    struct dirent *se;
                    while ((se = readdir(sd)) != NULL) {
                        int numeric = 1;
                        for (const char *q = se->d_name; *q; q++)
                            if (*q < '0' || *q > '9') { numeric = 0; break; }
                        if (!numeric) continue;
                        char stpath[PATH_MAX + 64];
                        snprintf(stpath, sizeof(stpath), "%s/%s", subp, se->d_name);
                        probe_agg_stats_file(stpath, &chits, &cmisses, &cevict);
                    }
                    closedir(sd);
                }
            } else if (strncmp(de->d_name, ".fp-svc-stats-", 14) == 0) {
                /* Legacy flat stats files from older versions. */
                char stpath[PATH_MAX + 32];
                snprintf(stpath, sizeof(stpath), "%s/%s", cfg->tmp_dir, de->d_name);
                probe_agg_stats_file(stpath, &chits, &cmisses, &cevict);
            } else if (strncmp(de->d_name, ".fp-svc-", 8) == 0) {
                cfiles++;
            }
        }
        closedir(cd);
    }
    char esc_loader[PATH_MAX * 2 + 1], esc_preload[PATH_MAX * 2 + 1];
    char esc_feats[1024];
    json_escape(esc_loader, sizeof(esc_loader), cfg->loader_path);
    json_escape(esc_preload, sizeof(esc_preload), cfg->preload_path);
    json_escape(esc_feats, sizeof(esc_feats), feats);
    printf("{\"ok\":%s,\"abi\":\"aarch64\",\"cfg_abi\":%u,\"page_size\":%llu,"
           "\"pid\":%ld,\"ppid\":%ld,"
           "\"loader\":\"%s\",\"preload\":\"%s\",\"gate_ok\":%s,"
           "\"seccomp_ok\":%s,\"link2symlink\":%d,"
           "\"tiers\":{\"bpf\":1,\"preload\":%d,\"svc\":%d},"
           "\"svc\":{\"nrs\":%u,\"cache_gen\":%u},"
           "\"cache\":{\"hits\":%u,\"misses\":%u,\"evictions\":%u,"
           "\"files\":%u,\"limit\":%u},\"features\":\"%s\"}\n",
           ok ? "true" : "false",
           (unsigned)FP_LAUNCH_ABI,
           (unsigned long long)cfg->page_size,
           (long)getpid(), (long)getppid(),
           esc_loader,
           esc_preload,
           gate_ok ? "true" : "false",
           seccomp_ok ? "true" : "false",
           cfg->link2symlink ? 1 : 0,
           cfg->preload_path[0] != '\0' ? 1 : 0,
           cfg->svc_patch ? 1 : 0,
           svc_nrs, cache_gen,
           chits, cmisses, cevict, cfiles, (unsigned)FP_SVC_CACHE_MAX_FILES,
           esc_feats);
    return ok ? 0 : 1;
}

static void __attribute__((noinline))
run_child_exec(FpConfig *cfg, int cfd, int argc, char **argv, int cmd_idx,
               const char *init_cwd, int clean_env, int diag_json,
               const sigset_t *old_mask, int wx_so_fallback) {
    struct sigaction sa_dfl;
    memset(&sa_dfl, 0, sizeof(sa_dfl));
    sa_dfl.sa_handler = SIG_DFL;
    sigemptyset(&sa_dfl.sa_mask);
    sigaction(SIGTERM, &sa_dfl, NULL);
    sigaction(SIGINT, &sa_dfl, NULL);
    sigaction(SIGHUP, &sa_dfl, NULL);
    sigaction(SIGWINCH, &sa_dfl, NULL);
    sigaction(SIGTTOU, &sa_dfl, NULL);
    sigaction(SIGTTIN, &sa_dfl, NULL);
    /* The launcher may be started by a runner/pipeline that inherited
     * SIG_IGN for SIGPIPE; guests expect the normal default disposition. */
    sigaction(SIGPIPE, &sa_dfl, NULL);
    (void)sigprocmask(SIG_SETMASK, old_mask, NULL);
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    /* __FP_PROBE is launcher-internal: a value inherited from the caller
     * must never turn a real launch into the loader's measurement mode. */
    {
        static const char *const internal_env[] = {
            FP_PROBE_ENV, "__FP_MASK", "__FP_EXE", "__FP_EXE_FD",
            "__FP_ROOT", "__FP_IDS", "__FP_ABI", "__FP_SECCOMP",
            "__FP_FEATS", "__FP_WXSO",
            "__FP_CWD", "FP_CFG_FD", "FP_CFG_FILE", FP_ABI_ENV,
        };
        for (size_t i = 0; i < sizeof(internal_env) / sizeof(internal_env[0]); i++)
            unsetenv(internal_env[i]);
    }
    char fd_env[32], file_env[PATH_MAX + 16], cwd_env[PATH_MAX + 16];
    char abi_env[16];
    snprintf(fd_env, sizeof(fd_env), "%d", cfd);
    snprintf(file_env, sizeof(file_env), "%s", cfg->cfg_file);
    snprintf(cwd_env, sizeof(cwd_env), "%s", init_cwd);
    snprintf(abi_env, sizeof(abi_env), "%u", (unsigned)FP_LAUNCH_ABI);
    setenv("FP_CFG_FD", fd_env, 1);
    setenv("FP_CFG_FILE", file_env, 1);
    setenv(FP_ABI_ENV, abi_env, 1);
    setenv("__FP_CWD", cwd_env, 1);
    if (diag_json) setenv("FASTPROOT_DIAG", "json", 1);
    if (wx_so_fallback) setenv("__FP_WXSO", "1", 1);
    extern char **environ;
    char *clean_envp[20];
    char envbuf[3 * PATH_MAX + 512];
    char **exec_envp = environ;
    if (clean_env) {
        size_t eoff = 0;
        int ec = 0;
        /* Allowlist only: host LD_*, PREFIX, TMPDIR etc. never leak in. */
#define FP_EADD(key, val) do { \
        int r_ = snprintf(envbuf + eoff, sizeof(envbuf) - eoff, \
                          "%s=%s", (key), (val)); \
        if (r_ > 0 && ec < (int)(sizeof(clean_envp) / sizeof(clean_envp[0])) - 1 && \
            eoff + (size_t)r_ < sizeof(envbuf)) { \
            clean_envp[ec++] = envbuf + eoff; \
            eoff += (size_t)r_ + 1; \
        } \
    } while (0)
        FP_EADD("FP_CFG_FD", fd_env);
        FP_EADD("FP_CFG_FILE", cfg->cfg_file);
        FP_EADD(FP_ABI_ENV, abi_env);
        FP_EADD("__FP_CWD", init_cwd);
        if (diag_json) FP_EADD("FASTPROOT_DIAG", "json");
        if (wx_so_fallback) FP_EADD("__FP_WXSO", "1");
        const char *df = getenv("FASTPROOT_DIAG_FILE");
        if (df && df[0]) FP_EADD("FASTPROOT_DIAG_FILE", df);
        const char *dbg = getenv("FASTPROOT_DEBUG");
        if (dbg && dbg[0]) FP_EADD("FASTPROOT_DEBUG", dbg);
        FP_EADD("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        FP_EADD("HOME", (cfg->fake_id0 && cfg->target_uid == 0) ? "/root" : "/");
        const char *term = getenv("TERM");
        FP_EADD("TERM", (term && term[0]) ? term : "xterm-256color");
        static const char *const keep[] = {"COLORTERM", "LANG", "LC_ALL", "TZ"};
        for (size_t k = 0; k < sizeof(keep) / sizeof(keep[0]); k++) {
            const char *v = getenv(keep[k]);
            if (v && v[0]) FP_EADD(keep[k], v);
        }
#undef FP_EADD
        clean_envp[ec] = NULL;
        exec_envp = clean_envp;
    }
    /* Set host cwd to best matching host dir of init_cwd */
    char host_cwd[PATH_MAX];
    if (strcmp(cfg->rootfs, "/") == 0)
        snprintf(host_cwd, sizeof(host_cwd), "%s", init_cwd);
    else if (strcmp(init_cwd, "/") == 0)
        snprintf(host_cwd, sizeof(host_cwd), "%s", cfg->rootfs);
    else
        snprintf(host_cwd, sizeof(host_cwd), "%s%s", cfg->rootfs, init_cwd);
    for (uint32_t i = 0; i < cfg->nbinds; i++) {
        size_t gl = cfg->binds[i].glen;
        if (strncmp(init_cwd, cfg->binds[i].guest, gl) == 0 &&
            (init_cwd[gl] == '\0' || init_cwd[gl] == '/')) {
            const char *rest = init_cwd + gl;
            snprintf(host_cwd, sizeof(host_cwd), "%s%s", cfg->binds[i].host, rest);
            break;
        }
    }
    if (chdir(host_cwd) != 0 && cfg->overlay_lower[0]) {
        /* With --overlay=DIR the -w /cwd directory may exist only in
         * the lower tree (not yet copied up into upper).  Fall back to
         * the lower-mapped path so the loader's host cwd matches the
         * guest cwd instead of silently staying on the launch dir. */
        char ovcwd[PATH_MAX];
        int n = (strcmp(init_cwd, "/") == 0)
                    ? snprintf(ovcwd, sizeof(ovcwd), "%s", cfg->overlay_lower)
                    : snprintf(ovcwd, sizeof(ovcwd), "%s%s",
                               cfg->overlay_lower, init_cwd);
        if (n > 0 && (size_t)n < sizeof(ovcwd))
            (void)chdir(ovcwd);
    }

    const char *default_cmd = "/bin/sh";
    if (cmd_idx >= argc && strcmp(cfg->rootfs, "/") == 0) {
        const char *prefix = getenv("PREFIX");
        const char *cands[3];
        int nc = 0;
        static char psh[PATH_MAX];
        cands[nc++] = "/bin/sh";
        if (prefix && prefix[0]) {
            int pn = snprintf(psh, sizeof(psh), "%s/bin/sh", prefix);
            if (pn > 0 && (size_t)pn < sizeof(psh)) cands[nc++] = psh;
        }
        cands[nc++] = "/system/bin/sh";
        for (int i = 0; i < nc; i++)
            if (access(cands[i], X_OK) == 0) { default_cmd = cands[i]; break; }
    }
    int guest_argc = (cmd_idx < argc) ? (argc - cmd_idx) : 1;
    char **guest_argv = calloc((size_t)guest_argc + 4, sizeof(char *));
    if (!guest_argv) _exit(126);

    const char *target = (cmd_idx < argc) ? argv[cmd_idx] : default_cmd;
    guest_argv[0] = cfg->loader_path;
    guest_argv[1] = (char *)target;
    if (cmd_idx < argc) {
        for (int j = 0; j < guest_argc; j++)
            guest_argv[2 + j] = argv[cmd_idx + j];
    } else {
        guest_argv[2] = (char *)default_cmd;
    }
    guest_argv[2 + guest_argc] = NULL;
    void *gp = map_gate_page(cfg);
    if (!gp) {
        perror("fastproot: map gate");
        _exit(126);
    }
    fp_gate_t gate = (fp_gate_t)gp;

    if (cfg->set_umask)
        umask((mode_t)cfg->guest_umask);

    if (install_seccomp(cfg) != 0) {
        _exit(126);
    }

    long er = gate((long)cfg->loader_path, (long)guest_argv, (long)exec_envp,
                   0, 0, 0, FP_NR_execve);
    (void)er;
    gate(127, 0, 0, 0, 0, 0, FP_NR_exit_group);
}

int main(int argc, char **argv) {
    static FpConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = FP_MAGIC;
    cfg.version = FP_VERSION;
    cfg.gate_addr = FP_GATE_ADDR;
    cfg.page_size = (uint64_t)sysconf(_SC_PAGESIZE);
    cfg.trap_tag = FP_TRAP_TAG;
    cfg.svc_patch = 1;
    cfg.use_preload = 1;
    cfg.link2symlink = 1;
    cfg.android_compat = 1;
    cfg.fake_proc_stat = 1;
    cfg.real_uid = (uint32_t)getuid();
    cfg.real_gid = (uint32_t)getgid();
    struct rlimit rlim = {0, 0};
    if (getrlimit(RLIMIT_NOFILE, &rlim) == 0)
        cfg.rlim_nofile = (uint32_t)rlim.rlim_cur;
    /* Fail cleanly instead of faulting deep in launcher setup when
     * the stack rlimit cannot hold our frames (mirrors the loader's
     * own floor; the guest exec path needs this much too). */
    if (getrlimit(RLIMIT_STACK, &rlim) == 0 &&
        rlim.rlim_cur != RLIM_INFINITY && rlim.rlim_cur < 128u * 1024u) {
        fprintf(stderr, "fastproot: stack rlimit too small (need >= 128 KiB)\n");
        return 126;
    }
    strcpy(cfg.rootfs, "/");
    cfg.rootfs_len = 1;
    static char init_cwd[PATH_MAX] = "/";
    static char cli_loader[PATH_MAX] = "";
    static char cli_preload[PATH_MAX] = "";
    const char *distro = NULL;
    int clean_env = 0;
    int diag_json = 0;
    int have_rootfs = 0, have_pwd = 0, have_id = 0;
    int have_uname = 0, have_umask = 0;
    int do_probe = 0;
    int do_doctor = 0;
    int ephemeral = 0;
    int do_diff = 0;
    int kill_on_exit = 0;
    const char *upper_dir = NULL;
    const char *overlay_dir = NULL;
    int overlay_temp = 0; /* bare --overlay: temporary upper in rt_dir */
    int wx_so_fallback = 0;
    int cmd_idx = argc;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--") == 0) {
            cmd_idx = i + 1;
            break;
        }
        if (arg[0] != '-') {
            cmd_idx = i;
            break;
        }
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(arg, "--version") == 0) {
            printf("fastproot 0.1.0 (aarch64, %s)\n", FP_GIT_HASH);
            return 0;
        } else if (strcmp(arg, "--probe") == 0) {
            do_probe = 1;
        } else if (strcmp(arg, "--doctor") == 0) {
            do_doctor = 1;
        } else if (strncmp(arg, "--loader=", 9) == 0) {
            snprintf(cli_loader, sizeof(cli_loader), "%s", arg + 9);
        } else if (strncmp(arg, "--preload=", 10) == 0) {
            snprintf(cli_preload, sizeof(cli_preload), "%s", arg + 10);
        } else if (strcmp(arg, "-0") == 0 || strcmp(arg, "--root-id") == 0) {
            cfg.fake_id0 = 1;
            cfg.target_uid = 0;
            cfg.target_gid = 0;
            have_id = 1;
        } else if (strcmp(arg, "-i") == 0 || strcmp(arg, "--change-id") == 0 ||
                   strncmp(arg, "--change-id=", 12) == 0) {
            const char *val;
            if (arg[1] == 'i') {
                val = (++i < argc) ? argv[i] : NULL;
            } else if (arg[11] == '=') {
                val = arg + 12;
            } else {
                val = (++i < argc) ? argv[i] : NULL;
            }
            uint32_t uid = 0, gid = 0;
            if (!val || parse_id_spec(val, &uid, &gid) != 0) {
                fprintf(stderr, "fastproot: invalid id spec: %s\n", val ? val : "(missing)");
                usage(stderr);
                return 2;
            }
            cfg.fake_id0 = 1;
            cfg.target_uid = uid;
            cfg.target_gid = gid;
            have_id = 1;
        } else if (strcmp(arg, "-L") == 0 || strcmp(arg, "--link2symlink") == 0) {
            cfg.link2symlink = 1;
        } else if (strcmp(arg, "--no-link2symlink") == 0) {
            cfg.link2symlink = 0;
        } else if (strcmp(arg, "--no-svc-patch") == 0) {
            cfg.svc_patch = 0;
        } else if (strcmp(arg, "--no-preload") == 0) {
            cfg.use_preload = 0;
        } else if (strcmp(arg, "--no-android-compat") == 0) {
            cfg.android_compat = 0;
        } else if (strcmp(arg, "--wx-so-fallback") == 0) {
            wx_so_fallback = 1;
        } else if (strcmp(arg, "--isolate-abstract-sockets") == 0) {
            cfg.isolate_abstract = 1;
        } else if (strcmp(arg, "--share-abstract-sockets") == 0) {
            cfg.isolate_abstract = 0;
        } else if (strcmp(arg, "--track-close") == 0) {
            cfg.track_close = 1;
        } else if (strcmp(arg, "--ephemeral") == 0) {
            ephemeral = 1;
        } else if (strcmp(arg, "--diff") == 0) {
            do_diff = 1;
        } else if (strncmp(arg, "--overlay=", 10) == 0) {
            if (arg[10] == '\0') overlay_temp = 1;
            else overlay_dir = arg + 10;
        } else if (strcmp(arg, "--overlay") == 0) {
            /* Bare --overlay: temporary ephemeral upper in rt_dir when
             * the next token is a flag, the command separator, or not an
             * existing host directory (the command itself, as in
             * `--overlay /bin/sh` -- on Termux the guest path does not
             * stat at all).  An existing directory is taken as DIR; an
             * explicit --overlay=DIR always names the directory. */
            int take_dir = 0;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                struct stat ost;
                take_dir = stat(argv[i + 1], &ost) == 0 && S_ISDIR(ost.st_mode);
            }
            if (take_dir) {
                overlay_dir = argv[++i];
            } else {
                overlay_temp = 1;
            }
        } else if (strncmp(arg, "--upper=", 8) == 0) {
            upper_dir = arg + 8;
        } else if (strcmp(arg, "--upper") == 0) {
            upper_dir = (++i < argc) ? argv[i] : NULL;
            if (!upper_dir) { usage(stderr); return 2; }
        } else if (strncmp(arg, "--umask=", 8) == 0) {
            const char *s = arg + 8;
            char *end = NULL;
            errno = 0;
            unsigned long m = strtoul(s, &end, 8);
            if (s[0] < '0' || s[0] > '7' || end == s || *end != '\0' ||
                errno == ERANGE || m > 0777) {
                fprintf(stderr, "fastproot: invalid umask: %s\n", s);
                return 2;
            }
            cfg.set_umask = 1;
            cfg.guest_umask = (uint32_t)m;
            have_umask = 1;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            cfg.verbose = 1;
        } else if (strcmp(arg, "-r") == 0 || strncmp(arg, "--rootfs=", 9) == 0) {
            const char *val = (arg[1] == 'r') ? (++i < argc ? argv[i] : NULL) : arg + 9;
            if (!val) { usage(stderr); return 2; }
            normalize_path(val, cfg.rootfs, sizeof(cfg.rootfs));
            cfg.rootfs_len = (uint32_t)strlen(cfg.rootfs);
            have_rootfs = 1;
        } else if (strcmp(arg, "-w") == 0 || strncmp(arg, "--pwd=", 6) == 0 ||
                   strncmp(arg, "--cwd=", 6) == 0) {
            const char *val = (arg[1] == 'w') ? (++i < argc ? argv[i] : NULL) : arg + 6;
            if (!val) { usage(stderr); return 2; }
            normalize_guest_path(val, init_cwd, sizeof(init_cwd));
            have_pwd = 1;
        } else if (strcmp(arg, "-k") == 0 || strncmp(arg, "--kernel-release=", 17) == 0) {
            const char *val = (arg[1] == 'k') ? (++i < argc ? argv[i] : NULL) : arg + 17;
            if (!val) { usage(stderr); return 2; }
            cfg.compat_uname = 1;
            if (val[0] == '\\') {
                /* proot-distro passes \sysname\nodename\release\...\; keep
                 * the release field for uname(2). */
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", val);
                char *comps[8] = {0};
                int n = 0;
                char *save = NULL;
                for (char *tok = strtok_r(buf, "\\", &save); tok && n < 8;
                     tok = strtok_r(NULL, "\\", &save))
                    comps[n++] = tok;
                snprintf(cfg.uts_release, sizeof(cfg.uts_release), "%s",
                         n > 2 ? comps[2] : val);
            } else {
                snprintf(cfg.uts_release, sizeof(cfg.uts_release), "%s", val);
            }
            have_uname = 1;
        } else if (strcmp(arg, "--kill-on-exit") == 0) {
            kill_on_exit = 1;
        } else if (strcmp(arg, "--no-kill-on-exit") == 0) {
            kill_on_exit = 0;
        } else if (strcmp(arg, "--sysvipc") == 0 ||
                   strcmp(arg, "--no-sysvipc") == 0 ||
                   strcmp(arg, "--ashmem-memfd") == 0 ||
                   strcmp(arg, "--shared-tmp") == 0 ||
                   strcmp(arg, "-p") == 0) {
            /* Accepted for proot-distro's PD_PROOT_BIN drop-in. */
        } else if (strcmp(arg, "-q") == 0) {
            fprintf(stderr, "fastproot: -q/--qemu is not supported\n");
            return 2;
        } else if (strcmp(arg, "-b") == 0 || strncmp(arg, "--bind=", 7) == 0) {
            const char *val = (arg[1] == 'b') ? (++i < argc ? argv[i] : NULL) : arg + 7;
            if (!val) { usage(stderr); return 2; }
            if (cfg.nbinds >= FP_MAX_BINDS) {
                fprintf(stderr, "fastproot: too many binds\n");
                return 2;
            }
            const char *col = strchr(val, ':');
            static char hraw[PATH_MAX], graw[PATH_MAX];
            if (col) {
                size_t hl = (size_t)(col - val);
                if (hl == 0 || hl >= sizeof(hraw)) { usage(stderr); return 2; }
                memcpy(hraw, val, hl);
                hraw[hl] = '\0';
                snprintf(graw, sizeof(graw), "%s", col + 1);
            } else {
                snprintf(hraw, sizeof(hraw), "%s", val);
                snprintf(graw, sizeof(graw), "%s", val);
            }
            FpBind *b = &cfg.binds[cfg.nbinds++];
            size_t grawlen = strlen(graw);
            if (col && (strcmp(graw, "ro") == 0 || strcmp(graw, "rw") == 0)) {
                /* HOST:ro / HOST:rw shorthand: the guest path is the host
                 * path (a literal guest "/ro" is spelled HOST:/ro). */
                if (strcmp(graw, "ro") == 0) b->ro = 1;
                snprintf(graw, sizeof(graw), "%s", hraw);
            } else if (grawlen >= 3 && strcmp(graw + grawlen - 3, ":ro") == 0) {
                /* HOST::ro (empty guest = host path) included: strip to
                 * "", normalize_guest_path maps "" to the host path. */
                graw[grawlen - 3] = '\0';
                b->ro = 1;
                if (graw[0] == '\0') snprintf(graw, sizeof(graw), "%s", hraw);
            } else if (grawlen >= 3 && strcmp(graw + grawlen - 3, ":rw") == 0) {
                /* HOST:GUEST:rw explicit form of the default. */
                graw[grawlen - 3] = '\0';
                if (graw[0] == '\0') snprintf(graw, sizeof(graw), "%s", hraw);
            }
            normalize_path(hraw, b->host, sizeof(b->host));
            normalize_guest_path(graw, b->guest, sizeof(b->guest));
            b->hlen = (uint32_t)strlen(b->host);
            b->glen = (uint32_t)strlen(b->guest);
        } else if (strcmp(arg, "--clean-env") == 0) {
            clean_env = 1;
        } else if (strcmp(arg, "--diag") == 0 || strncmp(arg, "--diag=", 7) == 0) {
            const char *val = (arg[6] == '=') ? arg + 7 : (++i < argc ? argv[i] : NULL);
            if (!val || strcmp(val, "json") != 0) {
                fprintf(stderr, "fastproot: --diag expects json\n");
                return 2;
            }
            diag_json = 1;
        } else if (strcmp(arg, "--fake-proc-stat") == 0 ||
                   strncmp(arg, "--fake-proc-stat=", 17) == 0) {
            const char *val = (arg[16] == '=') ? arg + 17 : (++i < argc ? argv[i] : NULL);
            if (!val || (strcmp(val, "on") != 0 && strcmp(val, "off") != 0)) {
                fprintf(stderr, "fastproot: --fake-proc-stat expects on|off\n");
                return 2;
            }
            cfg.fake_proc_stat = (strcmp(val, "on") == 0);
        } else if (strcmp(arg, "--distro") == 0 || strncmp(arg, "--distro=", 9) == 0) {
            const char *val = (arg[8] == '=') ? arg + 9 : (++i < argc ? argv[i] : NULL);
            if (!val) {
                fprintf(stderr, "fastproot: --distro requires a name\n");
                return 2;
            }
            if (!val[0] || strchr(val, '/') || strcmp(val, ".") == 0 || strcmp(val, "..") == 0) {
                fprintf(stderr, "fastproot: invalid distro name: %s\n", val[0] ? val : "(empty)");
                return 2;
            }
            distro = val;
        } else {
            fprintf(stderr, "fastproot: unknown option: %s\n", arg);
            usage(stderr);
            return 2;
        }
    }

    if (distro) {
        if (!have_rootfs) {
            const char *prefix = getenv("PREFIX");
            if (!prefix || !prefix[0]) prefix = "/data/data/com.termux/files/usr";
            static char path[PATH_MAX];
            int pn = snprintf(path, sizeof(path),
                     "%s/var/lib/proot-distro/installed-rootfs/%s", prefix, distro);
            if (pn < 0 || (size_t)pn >= sizeof(path)) {
                fprintf(stderr, "fastproot: distro rootfs path too long\n");
                return 2;
            }
            struct stat st;
            if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode) ||
                access(path, R_OK | X_OK) != 0) {
                fprintf(stderr,
                        "fastproot: distro '%s' not found (checked %s); "
                        "set PREFIX or pass -r manually\n", distro, path);
                return 2;
            }
            normalize_path(path, cfg.rootfs, sizeof(cfg.rootfs));
            cfg.rootfs_len = (uint32_t)strlen(cfg.rootfs);
        }
        if (!have_id) {
            cfg.fake_id0 = 1;
            cfg.target_uid = 0;
            cfg.target_gid = 0;
        }
        if (!have_uname) {
            cfg.compat_uname = 1;
            snprintf(cfg.uts_release, sizeof(cfg.uts_release), "%s", "6.6.0-fastproot");
        }
        if (!have_umask) {
            cfg.set_umask = 1;
            cfg.guest_umask = 022;
        }
        clean_env = 1;
        if (!have_pwd)
            snprintf(init_cwd, sizeof(init_cwd), "%s", "/root");
    }

    /* FASTPROOT_SVC_STATS=1 opts into cache-hit stats writes without
     * enabling verbose diagnostics.  The existing svc_patch config byte
     * carries it as value 2 (0=off, 1=patch, 2=patch+stats); the loader
     * only tests it for truthiness, keeping ABI 9 compatible. */
    {
        const char *svc_stats = getenv("FASTPROOT_SVC_STATS");
        if (cfg.svc_patch && svc_stats && strcmp(svc_stats, "1") == 0)
            cfg.svc_patch = 2;
    }

    if (cfg.nbinds > 1)
        qsort(cfg.binds, cfg.nbinds, sizeof(FpBind), cmp_bind_desc);
    for (uint32_t i = 0; i < cfg.nbinds; i++) {
        struct stat st;
        int exists = stat(cfg.binds[i].host, &st) == 0;
        if (!exists && !cfg.verbose)
            fprintf(stderr, "fastproot: bind source missing: %s -> %s\n",
                    cfg.binds[i].host, cfg.binds[i].guest);
        if (cfg.verbose)
            fprintf(stderr, "fastproot: bind %s -> %s%s\n",
                    cfg.binds[i].host, cfg.binds[i].guest,
                    exists ? "" : " (missing)");
    }

    find_loader_and_preload(cli_loader, cli_preload,
                            cfg.loader_path, sizeof(cfg.loader_path),
                            cfg.preload_path, sizeof(cfg.preload_path));
    if (!cfg.use_preload)
        cfg.preload_path[0] = '\0';

    static char rootfs_tmp[PATH_MAX];
    const char *tmp = getenv("FP_TMP_DIR");
    if (!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) tmp = getenv("PROOT_TMP_DIR");
    if (!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) tmp = getenv("TMPDIR");
    if ((!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) &&
        strcmp(cfg.rootfs, "/") != 0 && !ephemeral && !upper_dir &&
        !overlay_dir && !overlay_temp) {
        snprintf(rootfs_tmp, sizeof(rootfs_tmp), "%s/tmp", cfg.rootfs);
        if (access(rootfs_tmp, W_OK | X_OK) == 0) tmp = rootfs_tmp;
    }
    const char *prefix_env = getenv("PREFIX");
    if ((!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) &&
        prefix_env && prefix_env[0]) {
        snprintf(rootfs_tmp, sizeof(rootfs_tmp), "%s/tmp", prefix_env);
        if (access(rootfs_tmp, W_OK | X_OK) == 0) tmp = rootfs_tmp;
    }
    if (!tmp || !tmp[0] || access(tmp, W_OK | X_OK) != 0) tmp = "/data/data/com.termux/files/usr/tmp";
    if (access(tmp, W_OK | X_OK) != 0) tmp = "/tmp";
    normalize_path(tmp, cfg.tmp_dir, sizeof(cfg.tmp_dir));

    if (do_doctor) return doctor_report(&cfg);
    if (do_probe) return run_probe_mode(&cfg);

    struct sigaction sa_fwd, sa_ign;
    memset(&sa_fwd, 0, sizeof(sa_fwd));
    sa_fwd.sa_sigaction = forward_signal;
    sigemptyset(&sa_fwd.sa_mask);
    sa_fwd.sa_flags = SA_RESTART | SA_SIGINFO;
    sigaction(SIGTERM, &sa_fwd, NULL);
    sigaction(SIGINT, &sa_fwd, NULL);
    sigaction(SIGHUP, &sa_fwd, NULL);
    sigaction(SIGWINCH, &sa_fwd, NULL);
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigaction(SIGTTOU, &sa_ign, NULL);
    sigaction(SIGTTIN, &sa_ign, NULL);

    /* --ephemeral/--upper are launcher-side full-tree snapshots.  They keep
     * the trap path engine single-rootfs while still giving copy-on-run
     * isolation and cheap reflink/copy_file_range initialization where the
     * host filesystem supports it. */
    static char orig_rootfs[PATH_MAX] = "";
    static char snapshot_root[PATH_MAX] = "";
    int snapshot_ephemeral = 0;
    int snapshot_active = 0;
    if (ephemeral && upper_dir) {
        fprintf(stderr, "fastproot: --ephemeral and --upper are mutually exclusive\n");
        return 2;
    }
    if (upper_dir && (overlay_dir || overlay_temp)) {
        fprintf(stderr, "fastproot: --upper cannot be combined with --overlay\n");
        return 2;
    }
    if (overlay_dir && ephemeral) {
        fprintf(stderr, "fastproot: --ephemeral with --overlay uses a temporary upper; drop the --overlay directory (bare --overlay)\n");
        return 2;
    }
    if (do_diff && !ephemeral && !upper_dir && !overlay_dir && !overlay_temp) {
        fprintf(stderr, "fastproot: --diff requires --ephemeral, --upper=DIR, or --overlay\n");
        return 2;
    }
    if (setup_private_runtime_dir(&cfg, upper_dir, overlay_dir) != 0) {
        fprintf(stderr, "fastproot: cannot create private runtime directory under %s: %s\n",
                cfg.tmp_dir, strerror(errno));
        return 2;
    }
    if ((ephemeral && !overlay_temp) || upper_dir) {
        if (strcmp(cfg.rootfs, "/") == 0) {
            fprintf(stderr, "fastproot: snapshot mode requires an explicit rootfs (-r PATH), not /\n");
            return 2;
        }
        snprintf(orig_rootfs, sizeof(orig_rootfs), "%s", cfg.rootfs);
        {
            static char resolved_root[PATH_MAX];
            if (!realpath(orig_rootfs, resolved_root)) {
                fprintf(stderr, "fastproot: cannot resolve rootfs %s: %s\n",
                        orig_rootfs, strerror(errno));
                return 2;
            }
            snprintf(orig_rootfs, sizeof(orig_rootfs), "%s", resolved_root);
        }
        int fresh_snapshot = 1;
        int upper_existed = 0;
        struct stat upper_orig;
        memset(&upper_orig, 0, sizeof(upper_orig));
        if (ephemeral) {
            if (snprintf(snapshot_root, sizeof(snapshot_root), "%s/.fp-ephemeral-XXXXXX",
                         cfg.rt_dir) >= (int)sizeof(snapshot_root) ||
                !mkdtemp(snapshot_root)) {
                fprintf(stderr, "fastproot: cannot create ephemeral snapshot in %s: %s\n",
                        cfg.rt_dir, strerror(errno));
                return 2;
            }
            static char resolved[PATH_MAX];
            if (realpath(snapshot_root, resolved))
                snprintf(snapshot_root, sizeof(snapshot_root), "%s", resolved);
            snapshot_ephemeral = 1;
            snprintf(g_ephemeral_cleanup, sizeof(g_ephemeral_cleanup), "%s", snapshot_root);
            atexit(cleanup_ephemeral_atexit);
        } else {
            if (!upper_dir || !upper_dir[0]) {
                fprintf(stderr, "fastproot: --upper requires a directory\n");
                return 2;
            }
            if (canonicalize_new_path(upper_dir, snapshot_root, sizeof(snapshot_root)) != 0) {
                fprintf(stderr, "fastproot: cannot resolve upper %s: %s\n",
                        upper_dir, strerror(errno));
                return 2;
            }
            struct stat ust;
            if (lstat(snapshot_root, &ust) == 0) {
                if (!S_ISDIR(ust.st_mode)) {
                    fprintf(stderr, "fastproot: --upper is not a directory: %s\n", snapshot_root);
                    return 2;
                }
                upper_existed = 1;
                upper_orig = ust;
                fresh_snapshot = dir_is_empty(snapshot_root);
            } else if (errno != ENOENT) {
                fprintf(stderr, "fastproot: cannot inspect upper %s: %s\n",
                        snapshot_root, strerror(errno));
                return 2;
            }
        }
        /* Reject overlap in both directions before creating a directory or
         * copying anything; a snapshot inside (or containing) the rootfs would
         * otherwise recursively copy itself and mutate the source tree. */
        if (path_within(snapshot_root, orig_rootfs) || path_within(orig_rootfs, snapshot_root)) {
            fprintf(stderr, "fastproot: snapshot directory must not overlap rootfs: %s\n",
                    snapshot_root);
            if (snapshot_ephemeral) remove_tree(snapshot_root);
            return 2;
        }
        if (!ephemeral && !upper_existed) {
            if (mkdir(snapshot_root, 0700) != 0) {
                fprintf(stderr, "fastproot: cannot create upper %s: %s\n",
                        snapshot_root, strerror(errno));
                return 2;
            }
        }
        int snapshot_copy_rc = 0;
        if (fresh_snapshot) {
            snap_hardlinks_free();
            snapshot_copy_rc = copy_tree(orig_rootfs, snapshot_root);
            snap_hardlinks_free();
        }
        if (fresh_snapshot && snapshot_copy_rc != 0) {
            int e = errno;
            if (snapshot_ephemeral || !upper_existed) (void)remove_tree(snapshot_root);
            else {
                /* Keep the caller's pre-existing directory (and its xattrs)
                 * but empty it and restore the metadata copy_tree() changed. */
                (void)chmod(snapshot_root, 0700);
                (void)clear_directory_children(snapshot_root);
                (void)chmod(snapshot_root, (mode_t)(upper_orig.st_mode & 07777));
                struct timespec ots[2] = { upper_orig.st_atim, upper_orig.st_mtim };
                (void)utimensat(AT_FDCWD, snapshot_root, ots, 0);
            }
            if (g_snapshot_signal) {
                int sig = (int)g_snapshot_signal;
                if (snapshot_ephemeral) g_ephemeral_cleanup[0] = '\0';
                cleanup_unix_atexit();
                signal(sig, SIG_DFL);
                raise(sig);
                return 128 + sig;
            }
            fprintf(stderr, "fastproot: snapshot copy failed: %s\n", strerror(e));
            return 2;
        }
        snprintf(cfg.rootfs, sizeof(cfg.rootfs), "%s", snapshot_root);
        cfg.rootfs_len = (uint32_t)strlen(cfg.rootfs);
        snapshot_active = 1;
    }
    if (overlay_dir || overlay_temp) {
        if (strcmp(cfg.rootfs, "/") == 0) {
            fprintf(stderr, "fastproot: --overlay requires an explicit rootfs (-r PATH), not /\n");
            return 2;
        }
        snprintf(orig_rootfs, sizeof(orig_rootfs), "%s", cfg.rootfs);
        static char overlay_root[PATH_MAX];
        int overlay_created = 0;
        if (overlay_temp) {
            /* Ephemeral overlay: fresh temp upper in the private runtime
             * dir, discarded on exit like the snapshot ephemeral. */
            if (snprintf(overlay_root, sizeof(overlay_root), "%s/.fp-ephemeral-XXXXXX",
                         cfg.rt_dir) >= (int)sizeof(overlay_root) ||
                !mkdtemp(overlay_root)) {
                fprintf(stderr, "fastproot: cannot create ephemeral overlay upper in %s: %s\n",
                        cfg.rt_dir, strerror(errno));
                return 2;
            }
            static char resolved[PATH_MAX];
            if (realpath(overlay_root, resolved))
                snprintf(overlay_root, sizeof(overlay_root), "%s", resolved);
            snprintf(snapshot_root, sizeof(snapshot_root), "%s", overlay_root);
            snapshot_ephemeral = 1;
            overlay_created = 1;
            snprintf(g_ephemeral_cleanup, sizeof(g_ephemeral_cleanup), "%s", snapshot_root);
            atexit(cleanup_ephemeral_atexit);
        } else if (canonicalize_new_path(overlay_dir, overlay_root, sizeof(overlay_root)) != 0) {
            fprintf(stderr, "fastproot: cannot resolve overlay %s: %s\n",
                    overlay_dir, strerror(errno));
            return 2;
        }
        if (path_within(overlay_root, orig_rootfs) || path_within(orig_rootfs, overlay_root)) {
            fprintf(stderr, "fastproot: overlay directory must not overlap rootfs: %s\n",
                    overlay_root);
            if (overlay_temp) remove_tree(overlay_root);
            return 2;
        }
        struct stat ost;
        if (!overlay_temp && lstat(overlay_root, &ost) != 0) {
            if (errno != ENOENT) {
                fprintf(stderr, "fastproot: cannot inspect overlay %s: %s\n",
                        overlay_root, strerror(errno));
                return 2;
            }
            if (mkdir(overlay_root, 0700) != 0) {
                fprintf(stderr, "fastproot: cannot create overlay %s: %s\n",
                        overlay_root, strerror(errno));
                return 2;
            }
            overlay_created = 1;
        } else if (!overlay_temp && !S_ISDIR(ost.st_mode)) {
            fprintf(stderr, "fastproot: overlay is not a directory: %s\n", overlay_root);
            return 2;
        }
        if (overlay_created) {
            struct stat rst;
            if (stat(orig_rootfs, &rst) == 0) {
                (void)chmod(overlay_root, rst.st_mode & 07777);
                struct timespec rts[2] = { rst.st_atim, rst.st_mtim };
                (void)utimensat(AT_FDCWD, overlay_root, rts, 0);
            }
        }
        snprintf(cfg.overlay_lower, sizeof(cfg.overlay_lower), "%s", orig_rootfs);
        snprintf(cfg.rootfs, sizeof(cfg.rootfs), "%s", overlay_root);
        cfg.rootfs_len = (uint32_t)strlen(cfg.rootfs);
        snapshot_active = 1;
    }
    setup_unix_alias_dir(&cfg, orig_rootfs);
    if (g_snapshot_signal) {
        int sig = (int)g_snapshot_signal;
        cleanup_unix_atexit();
        if (snapshot_active && snapshot_ephemeral) {
            (void)remove_tree(snapshot_root);
            g_ephemeral_cleanup[0] = '\0';
        }
        cleanup_runtime_dir();
        signal(sig, SIG_DFL);
        raise(sig);
        return 128 + sig;
    }
    if (cfg.android_compat) {
        snprintf(cfg.linkerconfig_file, sizeof(cfg.linkerconfig_file),
                 "%s/.fp-ldcfg-%d.txt", cfg.rt_dir, (int)getpid());
        int lfd = open(cfg.linkerconfig_file,
                       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (lfd >= 0) close(lfd);
        else cfg.linkerconfig_file[0] = '\0';

        snprintf(cfg.resolv_file, sizeof(cfg.resolv_file),
                 "%s/.fp-resolv-%d.conf", cfg.rt_dir, (int)getpid());
        int rfd = open(cfg.resolv_file,
                       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (rfd >= 0) {
            int copied = 0;
            const char *fp_dns = getenv("FP_DNS");
            if (fp_dns && fp_dns[0]) {
                static char dcopy[512];
                snprintf(dcopy, sizeof(dcopy), "%s", fp_dns);
                char *savep = NULL;
                for (char *tok = strtok_r(dcopy, " ,;\t\n", &savep); tok;
                     tok = strtok_r(NULL, " ,;\t\n", &savep)) {
                    static char line[128];
                    int ln = snprintf(line, sizeof(line), "nameserver %s\n", tok);
                    if (ln > 0) { (void)write(rfd, line, (size_t)ln); copied = 1; }
                }
            }
            if (!copied) {
                const char *rc_env = getenv("FP_RESOLV_CONF");
                static char pbuf[PATH_MAX];
                const char *src_path = (rc_env && rc_env[0]) ? rc_env : NULL;
                if (!src_path) {
                    const char *prefix = getenv("PREFIX");
                    if (prefix && prefix[0] &&
                        snprintf(pbuf, sizeof(pbuf), "%s/etc/resolv.conf", prefix) > 0 &&
                        access(pbuf, R_OK) == 0)
                        src_path = pbuf;
                    else
                        src_path = "/data/data/com.termux/files/usr/etc/resolv.conf";
                }
                int hfd = open(src_path, O_RDONLY);
                if (hfd >= 0) {
                    static char rbuf[1024];
                    ssize_t rn = read(hfd, rbuf, sizeof(rbuf));
                    if (rn > 0) { (void)write(rfd, rbuf, (size_t)rn); copied = 1; }
                    close(hfd);
                }
            }
            if (!copied) {
                static const char rtxt[] = "nameserver 8.8.8.8\nnameserver 1.1.1.1\n";
                (void)write(rfd, rtxt, sizeof(rtxt) - 1);
            }
            close(rfd);
        } else {
            cfg.resolv_file[0] = '\0';
        }
        if (strcmp(cfg.rootfs, "/") != 0) {
            int user_bound_resolv = 0;
            for (uint32_t i = 0; i < cfg.nbinds; i++) {
                if (strcmp(cfg.binds[i].guest, "/etc/resolv.conf") == 0) {
                    user_bound_resolv = 1;
                    break;
                }
            }
            if (!user_bound_resolv) {
                /* Explicit FP_DNS/FP_RESOLV_CONF always wins over the
                 * guest's own resolv.conf. */
                const char *fp_dns = getenv("FP_DNS");
                const char *rc_env2 = getenv("FP_RESOLV_CONF");
                if ((fp_dns && fp_dns[0]) || (rc_env2 && rc_env2[0]))
                    cfg.resolv_override = 1;
                const char *bases[2] = { cfg.rootfs, cfg.overlay_lower[0] ? cfg.overlay_lower : NULL };
                int probed = 0;
                for (int bi = 0; bi < 2 && !probed; bi++) {
                    if (!bases[bi] || !bases[bi][0]) continue;
                    static char gr[PATH_MAX];
                    if (snprintf(gr, sizeof(gr), "%s/etc/resolv.conf", bases[bi]) >= (int)sizeof(gr))
                        continue;
                    int gfd = open(gr, O_RDONLY);
                    if (gfd < 0) continue;
                    probed = 1;
                    static char gbuf[2048];
                    ssize_t gn = read(gfd, gbuf, sizeof(gbuf) - 1);
                    close(gfd);
                    if (gn <= 0) {
                        cfg.resolv_override = 1;
                    } else {
                        gbuf[gn] = '\0';
                        if (strstr(gbuf, "127.0.0.53") != NULL)
                            cfg.resolv_override = 1;
                    }
                }
                if (!probed)
                    cfg.resolv_override = 1;
            }
        }

        snprintf(cfg.shm_dir, sizeof(cfg.shm_dir),
                 "%s/.fp-shm-%d", cfg.rt_dir, (int)getpid());
        if (mkdir(cfg.shm_dir, 0777) != 0 && errno != EEXIST)
            cfg.shm_dir[0] = '\0';
    }
    snprintf(cfg.cfg_file, sizeof(cfg.cfg_file), "%s/.fp-cfg-%d.bin", cfg.rt_dir, (int)getpid());
    int cfd = open(cfg.cfg_file, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (cfd < 0) die("create cfg_file");
    if (write_cfg_payload(cfd, &cfg) != 0) die("write cfg_file");
    if (g_snapshot_signal) {
        int sig = (int)g_snapshot_signal;
        close(cfd);
        cleanup_launcher_temp(&cfg);
        if (snapshot_active && snapshot_ephemeral) {
            (void)remove_tree(snapshot_root);
            g_ephemeral_cleanup[0] = '\0';
        }
        cleanup_runtime_dir();
        signal(sig, SIG_DFL);
        raise(sig);
        return 128 + sig;
    }
    sigset_t term_mask, old_mask;
    sigemptyset(&term_mask);
    sigaddset(&term_mask, SIGTERM);
    sigaddset(&term_mask, SIGINT);
    sigaddset(&term_mask, SIGHUP);
    (void)sigprocmask(SIG_BLOCK, &term_mask, &old_mask);
    if (g_snapshot_signal) {
        int sig = (int)g_snapshot_signal;
        (void)sigprocmask(SIG_SETMASK, &old_mask, NULL);
        close(cfd);
        cleanup_launcher_temp(&cfg);
        if (snapshot_active && snapshot_ephemeral) {
            (void)remove_tree(snapshot_root);
            g_ephemeral_cleanup[0] = '\0';
        }
        cleanup_runtime_dir();
        signal(sig, SIG_DFL);
        raise(sig);
        return 128 + sig;
    }

    (void)prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    pid_t pid = fork();
    if (pid < 0) {
        (void)sigprocmask(SIG_SETMASK, &old_mask, NULL);
        unlink(cfg.cfg_file);
        cleanup_launcher_temp(&cfg);
        if (snapshot_active && snapshot_ephemeral) {
            (void)remove_tree(snapshot_root);
            g_ephemeral_cleanup[0] = '\0';
        }
        die("fork");
    }
    if (pid == 0) {
        run_child_exec(&cfg, cfd, argc, argv, cmd_idx, init_cwd, clean_env,
                       diag_json, &old_mask, wx_so_fallback);
    }

    g_child_pid = pid;
    (void)sigprocmask(SIG_SETMASK, &old_mask, NULL);
    close(cfd);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    g_child_pid = -1;
    if (kill_on_exit) kill_adopted_descendants();
    /* Adopted zombies parented to us while the child ran are not
     * reaped until now (waitpid above targeted only the child).  Give
     * unsettled zombie entries at most 6 * 25 ms to be reaped; a live
     * (State != Z) descendant ends the poll immediately because the
     * final check below preserves its runtime tree anyway. */
    if (!kill_on_exit) {
        for (int i = 0; i < 6 && adopted_descendants_state() == 1; i++) {
            struct timespec ts = {0, 25 * 1000 * 1000};
            nanosleep(&ts, NULL);
        }
    }
    if (!kill_on_exit && adopted_descendants_alive()) {
        /* A background guest descendant still owns runtime state (cwd/fds,
         * possibly an ephemeral snapshot).  Removing it now would corrupt the
         * live process; leave the private runtime tree for reclamation rather
         * than deleting files out from under it. */
        g_rt_cleanup[0] = '\0';
        g_unix_cleanup[0] = '\0';
        g_ephemeral_cleanup[0] = '\0';
    } else {
        cleanup_launcher_temp(&cfg);
        if (snapshot_active && do_diff) {
            if (cfg.overlay_lower[0])
                ov_diff_tree("", orig_rootfs, cfg.rootfs, 0);
            else
                diff_tree("", orig_rootfs, snapshot_root);
        }
        if (snapshot_active && snapshot_ephemeral) {
            if (remove_tree(snapshot_root) == 0) g_ephemeral_cleanup[0] = '\0';
            else fprintf(stderr, "fastproot: warning: failed to remove ephemeral snapshot %s: %s\n",
                         snapshot_root, strerror(errno));
        }
        cleanup_runtime_dir();
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
