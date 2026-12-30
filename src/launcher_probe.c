#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include "fp_launcher_internal.h"
#include "fp_config.h"
#include "fp_sys.h"
#include "fp_nr_table.h"
#include "fp_limits.h"
#ifndef FP_GIT_HASH
#define FP_GIT_HASH "unknown"
#endif

/* Map the seccomp gate page at FP_GATE_ADDR and make it RX (shared by launch and --probe). */
void *map_gate_page(const FpConfig *cfg) {
    void *gp = mmap((void *)cfg->gate_addr, (size_t)cfg->page_size,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    /* The BPF gate check pins the trampoline to cfg->gate_addr; without
     * MAP_FIXED_NOREPLACE a different mapping would never be allowed. */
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

static void probe_rt_cleanup(const char *dir) {
    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/.fp-dir-epoch", dir) < (int)sizeof(p))
        unlink(p);
    rmdir(dir);
}

/* ---- Launcher-parent direct probes (unfiltered, libc allowed) -------------
 * All probe failures here are diagnostic only and never change --probe's `ok`
 * or --doctor's exit status. Semantics pinned by tests/probe_test.sh:
 *   rlimit_as / rlimit_nofile: soft limit (rlim_cur); -1 encodes RLIM_INFINITY,
 *     -2 reports getrlimit() failure (unreachable for valid resources).
 *   prot_exec: gate page mapped and mprotect(PROT_READ|PROT_EXEC) succeeded;
 *     mirrors gate_ok (no extra mmap).
 *   chmod_tmp: mkstemp under tmp_dir, fchmod 0640 + fstat verify, chmod 0600 +
 *     stat verify, then close+unlink; "ok" or "fail".
 *   symlink_upper: if an upper tree is visible in cfg, symlink+readlink round
 *     trip in it; "ok"/"fail", or "n/a" when no upper is set.
 *   tcgets2: TCGETS2 on a fresh /dev/ptmx in the parent; "native" on success,
 *     "enosys" (ENOSYS/EINVAL/ENOTTY/EOPNOTSUPP), "eacces" (EACCES/EPERM),
 *     else "fail:<errno>".
 *   netlink_audit: socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT) attempt;
 *     "ok" (fd closed), "eperm" (EACCES/EPERM), "enosys" (EPROTONOSUPPORT/
 *     EINVAL/ENOSYS/EAFNOSUPPORT), else "fail:<errno>".
 *   compat_uname/kernel_release: mirrors cfg->compat_uname and the JSON-escaped
 *     cfg->uts_release (empty when the -k/--kernel-release shim is off).
 * fastproot.c wires --overlay=DIR / --upper=DIR into cfg before the probe and
 * doctor dispatch without materializing anything: cfg->rootfs carries the
 * requested upper path and cfg->overlay_lower the user rootfs. Bare --overlay
 * (temporary upper) and --ephemeral create their upper only after dispatch,
 * so they report "n/a"; an upper path that does not exist yet (or cannot be
 * canonicalized because its parent is missing) is still wired as requested,
 * so the probe reports "fail" and never creates the directory. */

static long long probe_rlimit_soft(int resource) {
    struct rlimit rl;
    if (getrlimit(resource, &rl) != 0) return -2;
    if (rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > (rlim_t)LLONG_MAX)
        return -1;
    return (long long)rl.rlim_cur;
}

static const char *probe_chmod_tmp(const char *tmp_dir) {
    if (!tmp_dir || !tmp_dir[0]) return "fail";
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/.fp-probe-chmod-XXXXXX", tmp_dir) >=
        (int)sizeof(path))
        return "fail";
    int fd = mkstemp(path);
    if (fd < 0) return "fail";
    const char *res = "fail";
    struct stat st;
    if (fchmod(fd, 0640) != 0) goto out;
    if (fstat(fd, &st) != 0 || (st.st_mode & 07777) != 0640) goto out;
    if (chmod(path, 0600) != 0) goto out;
    if (stat(path, &st) != 0 || (st.st_mode & 07777) != 0600) goto out;
    res = "ok";
out:
    close(fd);
    unlink(path);
    return res;
}

static const char *probe_symlink_upper(const char *upper) {
    if (!upper || !upper[0]) return "n/a";
    char link[PATH_MAX], target[64], buf[PATH_MAX];
    if (snprintf(target, sizeof(target), "fp-probe-target-%ld",
                 (long)getpid()) >= (int)sizeof(target))
        return "fail";
    int created = 0;
    for (unsigned i = 0; i < 16 && !created; i++) {
        if (snprintf(link, sizeof(link), "%s/.fp-probe-link-%ld-%u", upper,
                     (long)getpid(), i) >= (int)sizeof(link))
            return "fail";
        if (symlink(target, link) == 0) created = 1;
        else if (errno != EEXIST) return "fail";
    }
    if (!created) return "fail";
    ssize_t n = readlink(link, buf, sizeof(buf) - 1);
    const char *res = "fail";
    if (n > 0) {
        buf[n] = '\0';
        if (strcmp(buf, target) == 0) res = "ok";
    }
    unlink(link);
    return res;
}

struct probe_termios2 {
    uint32_t c_iflag, c_oflag, c_cflag, c_lflag;
    uint8_t c_line;
    uint8_t c_cc[19];
    uint32_t c_ispeed, c_ospeed;
};
_Static_assert(sizeof(struct probe_termios2) == 44,
               "TCGETS2 expects the Linux 44-byte termios2 layout");

static const char *probe_tcgets2(void) {
    static char failbuf[32];
    int e = 0;
    int fd = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        e = errno;
    } else {
        struct probe_termios2 t2;
        memset(&t2, 0, sizeof(t2));
        if (ioctl(fd, FP_TCGETS2, &t2) == 0) {
            close(fd);
            return "native";
        }
        e = errno;
        close(fd);
    }
    if (e == EACCES || e == EPERM) return "eacces";
    if (e == ENOSYS || e == EINVAL || e == ENOTTY || e == EOPNOTSUPP)
        return "enosys";
    snprintf(failbuf, sizeof(failbuf), "fail:%d", e);
    return failbuf;
}

#ifndef NETLINK_AUDIT
#define NETLINK_AUDIT 9
#endif

static const char *probe_netlink_audit(void) {
    static char failbuf[32];
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT);
    if (fd >= 0) {
        close(fd);
        return "ok";
    }
    int e = errno;
    if (e == EACCES || e == EPERM) return "eperm";
    if (e == EPROTONOSUPPORT || e == EINVAL || e == ENOSYS ||
        e == EAFNOSUPPORT)
        return "enosys";
    snprintf(failbuf, sizeof(failbuf), "fail:%d", e);
    return failbuf;
}

/* Optional doctor lines: report ok/warn without affecting doctor's verdict. */
static void doctor_note(const char *name, int ok, const char *detail) {
    printf("%-18s %-4s %s\n", name, ok ? "ok" : "warn", detail ? detail : "");
}

/* Measure features in a real loader child (valid only under the installed
 * filter); touches no rootfs and leaves no artifact. Returns 0 with `feat` filled. */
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

    /* Throwaway rt_dir shaped like real launch so dir_epoch reports actual mode. */
    char probe_rt[PATH_MAX];
    char saved_rt[PATH_MAX];
    int have_rt = 0;
    saved_rt[0] = '\0';
    if (!cfg->rt_dir[0] &&
        snprintf(probe_rt, sizeof(probe_rt), "%s/.fp-probe-rt-XXXXXX",
                 cfg->tmp_dir) < (int)sizeof(probe_rt) &&
        mkdtemp(probe_rt) != NULL) {
        have_rt = 1;
        snprintf(saved_rt, sizeof(saved_rt), "%s", cfg->rt_dir);
        snprintf(cfg->rt_dir, sizeof(cfg->rt_dir), "%s", probe_rt);
    }
    int wr = write_cfg_payload(cfd, cfg);
    if (have_rt)
        snprintf(cfg->rt_dir, sizeof(cfg->rt_dir), "%s", saved_rt);
    unlink(path); /* keep the fd; --probe must not leave files behind */

    int ret = -1;
    int p[2] = { -1, -1 };
    int cfd_open = 1;
    if (wr != 0) goto out;

    char fd_env[32], abi_env[16];
    snprintf(fd_env, sizeof(fd_env), "%d", cfd);
    snprintf(abi_env, sizeof(abi_env), "%u", (unsigned)FP_LAUNCH_ABI);
    setenv("FP_CFG_FD", fd_env, 1);
    unsetenv("FP_CFG_FILE");
    setenv(FP_ABI_ENV, abi_env, 1);
    setenv(FP_PROBE_ENV, "1", 1);

    if (pipe(p) != 0) goto out;
    pid_t c = fork();
    if (c < 0) goto out;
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
    p[1] = -1;

    size_t n = 0;
    while (n + 1 < feat_sz) {
        ssize_t r = read(p[0], feat + n, feat_sz - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
    }
    feat[n] = '\0';
    close(p[0]);
    p[0] = -1;

    int status = 0;
    while (waitpid(c, &status, 0) < 0) {
        if (errno != EINTR) break;
    }
    if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) goto out;
    while (n > 0 && (feat[n - 1] == '\n' || feat[n - 1] == ' '))
        feat[--n] = '\0';
    char *split = strchr(feat, '\n');
    if (split) {
        *split = '\0';
        snprintf(stats, stats_sz, "%s", split + 1);
        while (stats[0] && stats[strlen(stats) - 1] == ' ')
            stats[strlen(stats) - 1] = '\0';
    }
    ret = n > 0 ? 0 : -1;

out:
    if (cfd_open) close(cfd);
    if (p[0] >= 0) close(p[0]);
    if (p[1] >= 0) close(p[1]);
    if (have_rt) probe_rt_cleanup(probe_rt);
    return ret;
}

/* Feature mask from "name=0/1" table; order pinned by test_registry.c. */
static uint32_t doctor_feature_mask(const char *feats, unsigned *nbits) {
    uint32_t mask = 0;
    unsigned bit = 0;
    const char *p = feats;
    while (*p && bit < 32) {
        while (*p == ' ') p++;
        if (!*p) break;
        const char *eq = strchr(p, '=');
        if (!eq || (eq[1] != '0' && eq[1] != '1')) break;
        if (eq[1] == '1') mask |= 1U << bit;
        bit++;
        const char *sp = strchr(eq + 1, ' ');
        if (!sp) break;
        p = sp + 1;
    }
    if (nbits) *nbits = bit;
    return mask;
}

/* Mirror install_seccomp()'s traced count (launcher_bpf.c) for doctor's BPF
 * jump budget: deepest equality jt is root = 2 * n_traced - 1. */
static int doctor_bpf_max_jt(const FpConfig *cfg, int *traced_out) {
    static const FpNrDesc rows[] = { FP_NR_TABLE_ROWS };
    int n_traced = 0;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        const FpNrDesc *d = &rows[i];
        if (d->tiers & FP_TIER_FAST_ALLOW) {
            if (d->nr == FP_NR_ioctl) continue;
            if (d->nr == FP_NR_close && cfg->track_close) {
                n_traced++;
                continue;
            }
            if (((d->tiers & FP_TIER_COND_FAKE_ID0) && cfg->fake_id0) ||
                ((d->tiers & FP_TIER_COND_UNAME) && cfg->compat_uname) ||
                ((d->tiers & FP_TIER_COND_L2S) && cfg->link2symlink)) {
                n_traced++;
            }
            continue;
        }
        if (!(d->tiers & FP_TIER_BPF_TRACED)) continue;
        if ((d->tiers & FP_TIER_COND_UNAME) && !cfg->compat_uname) continue;
        if ((d->tiers & FP_TIER_COND_FAKE_ID0) && !cfg->fake_id0) continue;
        if ((d->tiers & FP_TIER_COND_L2S) && !cfg->link2symlink) continue;
        n_traced++;
    }
    if (traced_out) *traced_out = n_traced;
    return n_traced > 0 ? 2 * n_traced - 1 : 0;
}

/* Human-readable preflight reusing the same gate/probe helpers as --probe. */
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
            if (!slash) break;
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

int __attribute__((noinline)) doctor_report(FpConfig *cfg) {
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

    /* Pre-materialization probe/doctor wiring keeps the requested upper in
     * cfg->rootfs and the user rootfs in cfg->overlay_lower; validate the user
     * rootfs baseline, not the not-yet-populated upper. */
    const char *rootfs_base =
        cfg->overlay_lower[0] ? cfg->overlay_lower : cfg->rootfs;
    doctor_item("rootfs", rootfs_base[0] && access(rootfs_base, R_OK | X_OK) == 0,
                rootfs_base, &fail);
    const char *shell = "/bin/sh";
    if (!doctor_shell_ok(rootfs_base, shell)) shell = "/usr/bin/sh";
    snprintf(path, sizeof(path), "%s%s", rootfs_base, shell);
    doctor_item("guest-shell", doctor_shell_ok(rootfs_base, shell), path, &fail);
    snprintf(path, sizeof(path), "%s/etc/os-release", rootfs_base);
    if (access(path, R_OK) != 0) {
        char alpine[PATH_MAX];
        if (snprintf(alpine, sizeof(alpine), "%s/etc/alpine-release",
                     rootfs_base) < (int)sizeof(alpine) &&
            access(alpine, R_OK) == 0)
            snprintf(path, sizeof(path), "%s", alpine);
    }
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
    {
        char det[64];
        long long rl_as = probe_rlimit_soft(RLIMIT_AS);
        if (rl_as == -1) snprintf(det, sizeof(det), "-1 (infinity)");
        else if (rl_as == -2) snprintf(det, sizeof(det), "-2 (unavailable)");
        else snprintf(det, sizeof(det), "%lld", rl_as);
        doctor_note("rlimit-as", rl_as != -2, det);
        long long rl_nofile = probe_rlimit_soft(RLIMIT_NOFILE);
        if (rl_nofile == -1) snprintf(det, sizeof(det), "-1 (infinity)");
        else if (rl_nofile == -2) snprintf(det, sizeof(det), "-2 (unavailable)");
        else snprintf(det, sizeof(det), "%lld", rl_nofile);
        doctor_note("rlimit-nofile", rl_nofile != -2, det);
    }
    doctor_note("prot-exec", gate_ok, gate_ok ? "gate page RX" : "gate page map failed");
    const char *chmod_tmp = probe_chmod_tmp(cfg->tmp_dir);
    doctor_note("chmod-tmp", strcmp(chmod_tmp, "ok") == 0, chmod_tmp);
    const char *upper_dir =
        (cfg->overlay_lower[0] && cfg->rootfs[0]) ? cfg->rootfs : NULL;
    const char *symlink_upper = probe_symlink_upper(upper_dir);
    doctor_note("symlink-upper",
                strcmp(symlink_upper, "ok") == 0 ||
                    strcmp(symlink_upper, "n/a") == 0,
                symlink_upper);
    const char *tcgets2 = probe_tcgets2();
    doctor_note("tcgets2", strcmp(tcgets2, "native") == 0, tcgets2);
    const char *netlink_audit = probe_netlink_audit();
    doctor_note("netlink-audit", strcmp(netlink_audit, "ok") == 0,
                netlink_audit);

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
    printf("page-size: %llu (%s)\n", (unsigned long long)cfg->page_size,
           cfg->page_size == 4096 ? "4K" :
           cfg->page_size == 16384 ? "16K" : "other");
    if (feat_ok) {
        unsigned fbits = 0, fon = 0;
        uint32_t fmask = doctor_feature_mask(feats, &fbits);
        for (unsigned i = 0; i < fbits; i++)
            if (fmask & (1U << i)) fon++;
        printf("feature-mask: 0x%08x (%u/%u)\n", (unsigned)fmask, fon, fbits);
    } else {
        printf("feature-mask: unavailable (loader probe failed)\n");
    }
    /* dir_epoch mode from loader probe stats; older loaders use fallback text. */
    {
        const char *de = feat_ok ? strstr(stats, "dir_epoch=") : NULL;
        const char *mode = NULL;
        if (de) {
            de += strlen("dir_epoch=");
            if (strncmp(de, "shm", 3) == 0 &&
                (de[3] == '\0' || de[3] == ' '))
                mode = "shm";
            else if (strncmp(de, "local", 5) == 0 &&
                     (de[5] == '\0' || de[5] == ' '))
                mode = "local";
        }
        if (mode)
            printf("dir-epoch: %s\n", mode);
        else
            printf("dir-epoch: unavailable (loader-private state)\n");
    }
    {
        int traced = 0;
        int max_jt = doctor_bpf_max_jt(cfg, &traced);
        printf("bpf-headroom: max_jt=%d/255 (traced=%d fake_id0=%d "
               "compat_uname=%d link2symlink=%d track_close=%d)\n",
               max_jt, traced, cfg->fake_id0, cfg->compat_uname,
               cfg->link2symlink, cfg->track_close);
    }
    printf("result: %s\n", fail ? "FAIL" : "ok");
    return fail ? 1 : 0;
}

int __attribute__((noinline)) run_probe_mode(FpConfig *cfg) {
    void *gp = map_gate_page(cfg);
    int gate_ok = (gp != NULL);
    if (gp) munmap(gp, (size_t)cfg->page_size);

    /* Features only meaningful under the installed filter: run the loader itself
     * (exits after measuring); mismatch exits 126 with a diagnostic. */
    char feats[512], stats[96];
    int feat_ok = probe_measure_features(cfg, feats, sizeof(feats),
                                         stats, sizeof(stats)) == 0;
    int seccomp_ok = feat_ok;
    unsigned svc_nrs = 0, cache_gen = 0;
    const char *dir_epoch = "unknown";
    if (feat_ok) {
        sscanf(stats, "svc_nrs=%u cache_gen=%u", &svc_nrs, &cache_gen);
        const char *de = strstr(stats, "dir_epoch=");
        if (de) {
            de += strlen("dir_epoch=");
            if (strncmp(de, "shm", 3) == 0 &&
                (de[3] == '\0' || de[3] == ' '))
                dir_epoch = "shm";
            else if (strncmp(de, "local", 5) == 0 &&
                     (de[5] == '\0' || de[5] == ' '))
                dir_epoch = "local";
        }
    }

    int ok = gate_ok && seccomp_ok && cfg->loader_path[0] != '\0';
    unsigned chits = 0, cmisses = 0, cevict = 0, cfiles = 0;
    DIR *cd = opendir(cfg->tmp_dir);
    if (cd) {
        struct dirent *de;
        while ((de = readdir(cd)) != NULL) {
            if (strcmp(de->d_name, ".fp-svc-stats") == 0) {
                /* Fixed bucket stats dir; temp+rename files are skipped. */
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
    long long rl_as = probe_rlimit_soft(RLIMIT_AS);
    long long rl_nofile = probe_rlimit_soft(RLIMIT_NOFILE);
    const char *chmod_tmp = probe_chmod_tmp(cfg->tmp_dir);
    const char *upper_dir =
        (cfg->overlay_lower[0] && cfg->rootfs[0]) ? cfg->rootfs : NULL;
    const char *symlink_upper = probe_symlink_upper(upper_dir);
    const char *tcgets2 = probe_tcgets2();
    const char *netlink_audit = probe_netlink_audit();
    char esc_loader[PATH_MAX * 2 + 1], esc_preload[PATH_MAX * 2 + 1];
    char esc_feats[1024];
    char esc_release[sizeof(cfg->uts_release) * 6];
    json_escape(esc_loader, sizeof(esc_loader), cfg->loader_path);
    json_escape(esc_preload, sizeof(esc_preload), cfg->preload_path);
    json_escape(esc_feats, sizeof(esc_feats), feats);
    json_escape(esc_release, sizeof(esc_release), cfg->uts_release);
    printf("{\"ok\":%s,\"abi\":\"aarch64\",\"cfg_abi\":%u,\"page_size\":%llu,"
           "\"pid\":%ld,\"ppid\":%ld,"
           "\"loader\":\"%s\",\"preload\":\"%s\",\"gate_ok\":%s,"
           "\"seccomp_ok\":%s,\"link2symlink\":%d,"
           "\"tiers\":{\"bpf\":1,\"preload\":%d,\"svc\":%d},"
           "\"svc\":{\"nrs\":%u,\"cache_gen\":%u},"
           "\"cache\":{\"hits\":%u,\"misses\":%u,\"evictions\":%u,"
           "\"files\":%u,\"limit\":%u},\"features\":\"%s\","
           "\"dir_epoch\":\"%s\",\"rlimit_as\":%lld,"
           "\"rlimit_nofile\":%lld,\"prot_exec\":%s,"
           "\"chmod_tmp\":\"%s\",\"symlink_upper\":\"%s\","
           "\"tcgets2\":\"%s\",\"netlink_audit\":\"%s\","
           "\"compat_uname\":%d,\"kernel_release\":\"%s\"}\n",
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
           esc_feats, dir_epoch,
           rl_as, rl_nofile, gate_ok ? "true" : "false",
           chmod_tmp, symlink_upper, tcgets2, netlink_audit,
           cfg->compat_uname ? 1 : 0, esc_release);
    return ok ? 0 : 1;
}
