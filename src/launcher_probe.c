#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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

/* Map the seccomp gate page at FP_GATE_ADDR and make it RX.  Both the real
 * launch path and the --probe measurement child need the exact same page. */
void *map_gate_page(const FpConfig *cfg) {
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
static void probe_rt_cleanup(const char *dir) {
    char p[PATH_MAX];
    if (snprintf(p, sizeof(p), "%s/.fp-dir-epoch", dir) < (int)sizeof(p))
        unlink(p);
    rmdir(dir);
}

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

    /* Give the probe child a throwaway runtime dir shaped like the launch
     * path's rt_dir so dir_epoch reports the mode a real launch would use
     * (shm when the mapping works, local otherwise).  Removed on every exit
     * path, leaving no artifact. */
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

/* Feature mask from the loader-measured "name=0/1 ..." table.  Token order
 * is the FP_FEAT_* bit order pinned by test_registry.c. */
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

/* Mirror install_seccomp()'s traced-array count (launcher_bpf.c) from the
 * same registry rows so doctor reports the active config's BPF jump budget.
 * Deepest equality jt is the tree root: 2 * n_traced - 1. */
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

    doctor_item("rootfs", cfg->rootfs[0] && access(cfg->rootfs, R_OK | X_OK) == 0,
                cfg->rootfs, &fail);
    const char *shell = "/bin/sh";
    if (!doctor_shell_ok(cfg->rootfs, shell)) shell = "/usr/bin/sh";
    snprintf(path, sizeof(path), "%s%s", cfg->rootfs, shell);
    doctor_item("guest-shell", doctor_shell_ok(cfg->rootfs, shell), path, &fail);
    snprintf(path, sizeof(path), "%s/etc/os-release", cfg->rootfs);
    if (access(path, R_OK) != 0) {
        char alpine[PATH_MAX];
        if (snprintf(alpine, sizeof(alpine), "%s/etc/alpine-release",
                     cfg->rootfs) < (int)sizeof(alpine) &&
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
    /* dir_epoch mode comes from the loader probe's stats line; older
     * loaders without the field keep the historical fallback text. */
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

    /* Runtime features are only meaningful under the installed filter, so
     * run the loader itself; it exits right after measuring.  A mismatch
     * exits 126 with a diagnostic on stderr. */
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
           "\"files\":%u,\"limit\":%u},\"features\":\"%s\","
           "\"dir_epoch\":\"%s\"}\n",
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
           esc_feats, dir_epoch);
    return ok ? 0 : 1;
}
