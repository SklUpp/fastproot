/* Exhaustive seccomp BPF builder test: simulates emitted sock_filter programs
 * for every (track_close x fake_id0 x compat_uname x link2symlink) config and
 * syscall nr 0..512 against registry-derived expectations. */
#define _GNU_SOURCE
#include "unit.h"
#include "fp_config.h"
#include "fp_sys.h"
#include "fp_nr_table.h"

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <string.h>

#include "../../src/launcher_bpf.c"

enum { V_ALLOW = 0, V_TRAP = 1, V_ERRNO = 2, V_BAD = -1 };

static const FpNrDesc table[] = { FP_NR_TABLE_ROWS };
#define TABLE_N (sizeof(table) / sizeof(table[0]))

static const FpNrDesc *nr_row(int nr)
{
    for (size_t i = 0; i < TABLE_N; i++)
        if (table[i].nr == nr)
            return &table[i];
    return NULL;
}

/* Independent mirror of install_seccomp()'s registry selection. */
static int row_fast_native(const FpNrDesc *d, const FpConfig *cfg)
{
    if (!d || !(d->tiers & FP_TIER_FAST_ALLOW)) return 0;
    if (d->nr == FP_NR_ioctl) return 0;
    if (d->nr == FP_NR_close && cfg->track_close) return 0;
    if (((d->tiers & FP_TIER_COND_FAKE_ID0) && cfg->fake_id0) ||
        ((d->tiers & FP_TIER_COND_UNAME) && cfg->compat_uname) ||
        ((d->tiers & FP_TIER_COND_L2S) && cfg->link2symlink) ||
        ((d->tiers & FP_TIER_COND_OVERLAY) && cfg->overlay_lower[0]))
        return 0;
    return 1;
}

static int row_traced(const FpNrDesc *d, const FpConfig *cfg)
{
    if (!d) return 0;
    if (d->tiers & FP_TIER_FAST_ALLOW) {
        if (d->nr == FP_NR_ioctl) return 0;
        if (d->nr == FP_NR_close && cfg->track_close) return 1;
        if (((d->tiers & FP_TIER_COND_FAKE_ID0) && cfg->fake_id0) ||
            ((d->tiers & FP_TIER_COND_UNAME) && cfg->compat_uname) ||
            ((d->tiers & FP_TIER_COND_L2S) && cfg->link2symlink) ||
            ((d->tiers & FP_TIER_COND_OVERLAY) && cfg->overlay_lower[0]))
            return 1;
        return 0;
    }
    if (!(d->tiers & FP_TIER_BPF_TRACED)) return 0;
    if ((d->tiers & FP_TIER_COND_UNAME) && !cfg->compat_uname) return 0;
    if ((d->tiers & FP_TIER_COND_FAKE_ID0) && !cfg->fake_id0) return 0;
    if ((d->tiers & FP_TIER_COND_L2S) && !cfg->link2symlink) return 0;
    if ((d->tiers & FP_TIER_COND_OVERLAY) && !cfg->overlay_lower[0]) return 0;
    return 1;
}

static int in_gate_ip(const FpConfig *cfg, uint64_t ip)
{
    return ip >= cfg->gate_addr && ip < cfg->gate_addr + cfg->page_size;
}

static int expected_verdict(const FpConfig *cfg, int nr, uint32_t arch,
                            uint64_t ip, const uint64_t args[6])
{
    if (arch != AUDIT_ARCH_AARCH64) return V_ERRNO;

    int gated = 0;
    if (nr == FP_NR_sendto) {
        gated = args[4] != 0;
    } else if (nr == FP_NR_recvfrom) {
        gated = args[4] != 0;
    } else if (nr == FP_NR_clone || nr == FP_NR_prctl) {
        gated = 1;
    } else if (nr == FP_NR_fcntl) {
        uint32_t cmd = (uint32_t)args[1];
        gated = cmd == FP_F_DUPFD || cmd == FP_F_DUPFD_CLOEXEC;
    } else if (nr == FP_NR_ioctl) {
        uint32_t req = (uint32_t)args[1];
        gated = req == FP_TCGETS2 || req == FP_TCSETS2 ||
                req == FP_TCSETSW2 || req == FP_TCSETSF2 ||
                req == FP_TIOCGSID;
    } else {
        const FpNrDesc *d = nr_row(nr);
        if (d && !row_fast_native(d, cfg) && row_traced(d, cfg)) gated = 1;
    }
    if (!gated) return V_ALLOW;
    /* check_gate allows syscalls issued from the loader's gate page (real
     * syscall relay) and TRAPs guest syscalls outside it. */
    return in_gate_ip(cfg, ip) ? V_ALLOW : V_TRAP;
}

static uint32_t sim_run(const struct sock_filter *insns, long len,
                        uint32_t arch, uint32_t nr, uint64_t ip,
                        const uint64_t args[6])
{
    static const uint32_t bad = 0xDEADBEEFU;
    struct seccomp_data sd;
    memset(&sd, 0, sizeof(sd));
    sd.nr = (int)nr;
    sd.arch = arch;
    sd.instruction_pointer = ip;
    for (int i = 0; i < 6; i++)
        sd.args[i] = args[i];

    uint32_t A = 0;
    long pc = 0;
    for (int step = 0; step < 4096; step++) {
        if (pc < 0 || pc >= len) return bad;
        const struct sock_filter *f = &insns[pc];
        switch (f->code) {
        case BPF_LD | BPF_W | BPF_ABS: {
            if ((uint64_t)f->k + 4U > sizeof(sd)) return bad;
            uint32_t v;
            memcpy(&v, (const unsigned char *)&sd + f->k, 4);
            A = v;
            pc++;
            break;
        }
        case BPF_JMP | BPF_JEQ | BPF_K:
        case BPF_JMP | BPF_JGE | BPF_K:
        case BPF_JMP | BPF_JGT | BPF_K:
        case BPF_JMP | BPF_JSET | BPF_K: {
            int cond = 0;
            switch (f->code) {
            case BPF_JMP | BPF_JEQ | BPF_K: cond = (A == f->k); break;
            case BPF_JMP | BPF_JGE | BPF_K: cond = (A >= f->k); break;
            case BPF_JMP | BPF_JGT | BPF_K: cond = (A > f->k); break;
            case BPF_JMP | BPF_JSET | BPF_K: cond = ((A & f->k) != 0); break;
            }
            uint32_t off = cond ? f->jt : f->jf;
            uint64_t target = (uint64_t)pc + 1U + off;
            if (target >= (uint64_t)len) return bad;
            pc = (long)target;
            break;
        }
        case BPF_JMP | BPF_JA: {
            uint64_t target = (uint64_t)pc + 1U + f->k;
            if (target >= (uint64_t)len) return bad;
            pc = (long)target;
            break;
        }
        case BPF_RET | BPF_K:
            return f->k;
        default:
            return bad;
        }
    }
    return bad;
}

static int verdict_of(uint32_t ret, const FpConfig *cfg)
{
    if (ret == SECCOMP_RET_ALLOW) return V_ALLOW;
    if (ret == (SECCOMP_RET_TRAP | (uint32_t)cfg->trap_tag)) return V_TRAP;
    if (ret == (SECCOMP_RET_ERRNO | FP_ENOSYS)) return V_ERRNO;
    return V_BAD;
}

/* Every conditional jump target (8-bit jt/jf) and JA target (32-bit k) must
 * stay inside the emitted program; an out-of-range target means truncation. */
static int validate_prog(const struct sock_filter *p, long len)
{
    if (len <= 0 || len > 512) return 0;
    for (long i = 0; i < len; i++) {
        uint16_t code = p[i].code;
        if ((code & 0x07U) != BPF_JMP) continue;
        if (code == (BPF_JMP | BPF_JA)) {
            if ((uint64_t)i + 1U + p[i].k >= (uint64_t)len) return 0;
            continue;
        }
        if ((uint64_t)i + 1U + p[i].jt >= (uint64_t)len) return 0;
        if ((uint64_t)i + 1U + p[i].jf >= (uint64_t)len) return 0;
    }
    return 1;
}

/* Fast-allow chain directly follows the 4-insn prefix (arch check + load nr).
 * Returns the chain-end index (the JA to ret_allow), or -1 if malformed. */
static long fast_chain_end(const struct sock_filter *p, long len)
{
    long i = 4;
    while (i < len && p[i].code == (BPF_JMP | BPF_JEQ | BPF_K)) i++;
    if (i <= 4 || i >= len) return -1;
    if (p[i].code != (BPF_JMP | BPF_JA)) return -1;
    uint64_t allow = (uint64_t)i + 1U + p[i].k;
    if (allow >= (uint64_t)len) return -1;
    if (p[allow].code != (BPF_RET | BPF_K)) return -1;
    if (p[allow].k != SECCOMP_RET_ALLOW) return -1;
    return i;
}

static int check_verdict(const FpConfig *cfg, const struct sock_filter *p,
                         long len, int nr, uint32_t arch, uint64_t ip,
                         const uint64_t args[6], int exp)
{
    uint32_t ret = sim_run(p, len, arch, nr, ip, args);
    int got = verdict_of(ret, cfg);
    if (got != exp) {
        printf("  mismatch cfg(tc=%u f0=%u un=%u l2=%u ov=%u) nr=%d arch=0x%x "
               "ip=0x%llx: exp=%d got=%d ret=0x%x\n",
               cfg->track_close, cfg->fake_id0, cfg->compat_uname,
               cfg->link2symlink, cfg->overlay_lower[0] != 0, nr, arch,
               (unsigned long long)ip,
               exp, got, ret);
    }
    return got == exp;
}

static void cfg_init(FpConfig *cfg, int flags)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->gate_addr = FP_GATE_ADDR;
    cfg->page_size = 4096;
    cfg->trap_tag = FP_TRAP_TAG;
    cfg->track_close = (uint8_t)(flags & 1);
    cfg->fake_id0 = (uint8_t)((flags >> 1) & 1);
    cfg->compat_uname = (uint8_t)((flags >> 2) & 1);
    cfg->link2symlink = (uint8_t)((flags >> 3) & 1);
    if (flags & 16)
        strcpy(cfg->overlay_lower, "/lower");
}

static void t_matrix(void)
{
    CASE("bpf-matrix");
    static const int hot[] = {
        FP_NR_read, FP_NR_write, FP_NR_futex,
        FP_NR_epoll_pwait, FP_NR_clock_gettime,
    };
    uint64_t args[6] = { 0, FP_F_GETFD, 0, 0, 0, 0 };

    int bad = 0, checked = 0;
    for (int flags = 0; flags < 32; flags++) {
        FpConfig cfg;
        cfg_init(&cfg, flags);
        struct sock_filter insns[512];
        long len = fp_bpf_build(&cfg, insns, sizeof(insns) / sizeof(insns[0]));
        if (len <= 0 || len > 512 || !validate_prog(insns, len)) {
            printf("  bad program len=%ld flags=%d\n", len, flags);
            bad++;
            continue;
        }

        /* Fast-allow chain must exactly match the registry-derived set, in
         * table order, and jump through its JA to RET_ALLOW. */
        int exp_fast[32], n_exp_fast = 0;
        for (size_t i = 0; i < TABLE_N; i++)
            if (row_fast_native(&table[i], &cfg))
                exp_fast[n_exp_fast++] = table[i].nr;
        long chain_end = fast_chain_end(insns, len);
        if (chain_end < 0 || chain_end - 4 != n_exp_fast) {
            printf("  fast chain malformed flags=%d end=%ld exp_n=%d\n",
                   flags, chain_end, n_exp_fast);
            bad++;
        } else {
            for (int i = 0; i < n_exp_fast; i++) {
                const struct sock_filter *f = &insns[4 + i];
                int exp_jt = n_exp_fast - 1 - i;
                int exp_jf = (i == n_exp_fast - 1) ? 1 : 0;
                if (f->k != (uint32_t)exp_fast[i] || f->jt != exp_jt ||
                    f->jf != exp_jf) {
                    printf("  fast chain row %d flags=%d mismatch\n", i, flags);
                    bad++;
                }
            }
        }
        for (size_t h = 0; h < sizeof(hot) / sizeof(hot[0]); h++) {
            int found = 0;
            if (chain_end > 0) {
                for (long j = 4; j < chain_end; j++) {
                    if (insns[j].k == (uint32_t)hot[h]) {
                        uint64_t target = (uint64_t)j + 1U + insns[j].jt;
                        found = (target == (uint64_t)chain_end);
                        break;
                    }
                }
            }
            if (!found) {
                printf("  hot nr %d not in fast chain flags=%d\n", hot[h], flags);
                bad++;
            }
        }

        uint64_t ip_gate = cfg.gate_addr + 16;
        uint64_t ip_guest = 0x100000ULL;
        for (int nr = 0; nr <= 512; nr++) {
            int exp = expected_verdict(&cfg, nr, AUDIT_ARCH_AARCH64, ip_gate, args);
            if (!check_verdict(&cfg, insns, len, nr, AUDIT_ARCH_AARCH64,
                               ip_gate, args, exp))
                bad++;
            exp = expected_verdict(&cfg, nr, AUDIT_ARCH_AARCH64, ip_guest, args);
            if (!check_verdict(&cfg, insns, len, nr, AUDIT_ARCH_AARCH64,
                               ip_guest, args, exp))
                bad++;
            exp = expected_verdict(&cfg, nr, AUDIT_ARCH_X86_64, ip_gate, args);
            if (!check_verdict(&cfg, insns, len, nr, AUDIT_ARCH_X86_64,
                               ip_gate, args, exp))
                bad++;
            checked += 3;
        }

        /* check_gate pins: hi-word mismatch, page upper bound, and 16K page. */
        uint64_t bound_ips[] = {
            cfg.gate_addr + 16 + (1ULL << 32),
            cfg.gate_addr + cfg.page_size,
            cfg.gate_addr + cfg.page_size - 1,
        };
        for (size_t b = 0; b < sizeof(bound_ips) / sizeof(bound_ips[0]); b++) {
            int exp = expected_verdict(&cfg, FP_NR_openat,
                                       AUDIT_ARCH_AARCH64, bound_ips[b], args);
            if (!check_verdict(&cfg, insns, len, FP_NR_openat,
                               AUDIT_ARCH_AARCH64, bound_ips[b], args, exp))
                bad++;
            checked++;
        }

        FpConfig cfg16 = cfg;
        cfg16.page_size = 16384;
        struct sock_filter insns16[512];
        long len16 = fp_bpf_build(&cfg16, insns16,
                                  sizeof(insns16) / sizeof(insns16[0]));
        if (len16 <= 0 || len16 > 512 || !validate_prog(insns16, len16)) {
            printf("  bad 16K program len=%ld flags=%d\n", len16, flags);
            bad++;
        } else {
            uint64_t ip16_in = cfg16.gate_addr + 8192;
            int exp = expected_verdict(&cfg16, FP_NR_openat,
                                       AUDIT_ARCH_AARCH64, ip16_in, args);
            if (!check_verdict(&cfg16, insns16, len16, FP_NR_openat,
                               AUDIT_ARCH_AARCH64, ip16_in, args, exp))
                bad++;
            checked++;
            uint64_t ip16_out = cfg16.gate_addr + cfg16.page_size;
            exp = expected_verdict(&cfg16, FP_NR_openat,
                                   AUDIT_ARCH_AARCH64, ip16_out, args);
            if (!check_verdict(&cfg16, insns16, len16, FP_NR_openat,
                               AUDIT_ARCH_AARCH64, ip16_out, args, exp))
                bad++;
            checked++;
        }
    }
    EXPECT(bad == 0);
    EXPECT(checked == 32 * (513 * 3 + 5));
    ENDCASE();
}

static void t_early_paths(void)
{
    CASE("bpf-early-paths");
    int bad = 0, checks = 0;
    for (int flags = 0; flags < 32; flags++) {
        FpConfig cfg;
        cfg_init(&cfg, flags);
        struct sock_filter insns[512];
        long len = fp_bpf_build(&cfg, insns, sizeof(insns) / sizeof(insns[0]));
        if (len <= 0) {
            bad++;
            continue;
        }
        uint64_t ip_gate = cfg.gate_addr + 16;
        uint64_t ip_guest = 0x100000ULL;
        uint64_t args[6] = { 0 };

        /* sendto / recvfrom: NULL pointer allows, any non-NULL word gates. */
        memset(args, 0, sizeof(args));
        int exp = expected_verdict(&cfg, FP_NR_sendto, AUDIT_ARCH_AARCH64,
                                   ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_sendto, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        args[4] = 0x1234;
        exp = expected_verdict(&cfg, FP_NR_sendto, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_sendto, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        args[4] = 0x100000000ULL;
        exp = expected_verdict(&cfg, FP_NR_sendto, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_sendto, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        args[4] = 0x1234;
        exp = expected_verdict(&cfg, FP_NR_recvfrom, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_recvfrom, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        args[4] = 0x100000000ULL;
        exp = expected_verdict(&cfg, FP_NR_recvfrom, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_recvfrom, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        args[4] = 0;
        exp = expected_verdict(&cfg, FP_NR_recvfrom, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_recvfrom, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;

        /* clone / prctl always gate: gate-page IP allows, guest IP TRAPs. */
        memset(args, 0, sizeof(args));
        exp = expected_verdict(&cfg, FP_NR_clone, AUDIT_ARCH_AARCH64,
                               ip_gate, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_clone, AUDIT_ARCH_AARCH64,
                           ip_gate, args, exp))
            bad++;
        checks++;
        exp = expected_verdict(&cfg, FP_NR_clone, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_clone, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        exp = expected_verdict(&cfg, FP_NR_prctl, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_prctl, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;

        /* fcntl: only F_DUPFD / F_DUPFD_CLOEXEC gate. */
        args[1] = FP_F_DUPFD;
        exp = expected_verdict(&cfg, FP_NR_fcntl, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_fcntl, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        args[1] = FP_F_DUPFD_CLOEXEC;
        exp = expected_verdict(&cfg, FP_NR_fcntl, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_fcntl, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
        args[1] = FP_F_GETFD;
        exp = expected_verdict(&cfg, FP_NR_fcntl, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_fcntl, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;

        /* ioctl: only the five Android-denied termios requests gate. */
        static const uint32_t reqs[] = {
            FP_TCGETS2, FP_TCSETS2, FP_TCSETSW2, FP_TCSETSF2, FP_TIOCGSID,
        };
        for (size_t i = 0; i < sizeof(reqs) / sizeof(reqs[0]); i++) {
            args[1] = reqs[i];
            exp = expected_verdict(&cfg, FP_NR_ioctl, AUDIT_ARCH_AARCH64,
                                   ip_guest, args);
            if (!check_verdict(&cfg, insns, len, FP_NR_ioctl,
                               AUDIT_ARCH_AARCH64, ip_guest, args, exp))
                bad++;
            checks++;
        }
        args[1] = FP_TCGETS;
        exp = expected_verdict(&cfg, FP_NR_ioctl, AUDIT_ARCH_AARCH64,
                               ip_guest, args);
        if (!check_verdict(&cfg, insns, len, FP_NR_ioctl, AUDIT_ARCH_AARCH64,
                           ip_guest, args, exp))
            bad++;
        checks++;
    }
    EXPECT(bad == 0);
    EXPECT(checks == 32 * 18);
    ENDCASE();
}

static void t_builder_contract(void)
{
    CASE("bpf-builder-contract");
    FpConfig cfg;
    cfg_init(&cfg, 0);
    struct sock_filter a[512], b[512];
    long la = fp_bpf_build(&cfg, a, sizeof(a) / sizeof(a[0]));
    long lb = fp_bpf_build(&cfg, b, sizeof(b) / sizeof(b[0]));
    EXPECT(la > 0 && la <= 512);
    EXPECT(la == lb);
    EXPECT(memcmp(a, b, (size_t)la * sizeof(a[0])) == 0);

    /* Exact capacity succeeds; one short and zero capacity fail cleanly. */
    EXPECT(fp_bpf_build(&cfg, a, (size_t)la) == la);
    EXPECT(fp_bpf_build(&cfg, a, (size_t)la - 1) == -1);
    EXPECT(fp_bpf_build(&cfg, a, 0) == -1);

    /* Every short capacity must fail without touching bytes at/after cap*8,
     * covering tree, trampoline and check_gate overflow points. */
    struct sock_filter canary[512];
    int cap_bad = 0, cap_checked = 0;
    for (long cap = 0; cap < la; cap++) {
        memset(canary, 0xAA, sizeof(canary));
        long r = fp_bpf_build(&cfg, canary, (size_t)cap);
        if (r != -1) {
            printf("  cap=%ld expected -1 got %ld\n", cap, r);
            cap_bad++;
        }
        const unsigned char *p = (const unsigned char *)canary;
        size_t off = (size_t)cap * sizeof(canary[0]);
        for (size_t i = off; i < sizeof(canary); i++) {
            if (p[i] != 0xAA) {
                printf("  cap=%ld wrote byte %zu past capacity\n", cap, i);
                cap_bad++;
                break;
            }
        }
        cap_checked++;
    }
    EXPECT(cap_bad == 0);
    EXPECT(cap_checked == (int)la);
    ENDCASE();
}

static void t_fstat_overlay(void)
{
    CASE("bpf-fstat-overlay");
    uint64_t args[6] = { 0 };
    uint64_t ip_guest = 0x100000ULL;
    struct sock_filter insns[512];
    FpConfig cfg;

    /* Overlay active without fake_id0/link2symlink must trap fstat so the
     * svc layer can enforce the overlay directory st_nlink=1 contract. */
    cfg_init(&cfg, 16);
    long len = fp_bpf_build(&cfg, insns, sizeof(insns) / sizeof(insns[0]));
    EXPECT(len > 0 && len <= 512 && validate_prog(insns, len));
    EXPECT(expected_verdict(&cfg, FP_NR_fstat, AUDIT_ARCH_AARCH64, ip_guest,
                            args) == V_TRAP);
    EXPECT(check_verdict(&cfg, insns, len, FP_NR_fstat,
                         AUDIT_ARCH_AARCH64, ip_guest, args, V_TRAP));

    /* No overlay and no other condition: fstat stays native. */
    cfg_init(&cfg, 0);
    len = fp_bpf_build(&cfg, insns, sizeof(insns) / sizeof(insns[0]));
    EXPECT(len > 0 && len <= 512 && validate_prog(insns, len));
    EXPECT(expected_verdict(&cfg, FP_NR_fstat, AUDIT_ARCH_AARCH64, ip_guest,
                            args) == V_ALLOW);
    EXPECT(check_verdict(&cfg, insns, len, FP_NR_fstat,
                         AUDIT_ARCH_AARCH64, ip_guest, args, V_ALLOW));
    ENDCASE();
}

int main(void)
{
    t_builder_contract();
    t_matrix();
    t_early_paths();
    t_fstat_overlay();
    SUMMARY("launcher_bpf");
}
