/* fake_proc -- split from trap.c (Wave 4, behavior-preserving).
 * /proc synthesis (cmdline/environ/auxv/status/maps/mounts) behind /proc/self spelling.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

static int proc_resolves_to_host(const char *upath) {
    const FpBind *best = NULL;
    size_t ulen = fp_strlen(upath);
    for (uint32_t i = 0; i < g_cfg->nbinds; i++) {
        const FpBind *b = &g_cfg->binds[i];
        size_t glen = fp_strlen(b->guest);
        if (glen > ulen) continue;
        int root_bind = (glen == 1 && b->guest[0] == '/');
        if (!root_bind && fp_strncmp(b->guest, upath, glen) != 0) continue;
        if (!root_bind && upath[glen] && upath[glen] != '/') continue;
        if (!best || glen > fp_strlen(best->guest)) best = b;
    }
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    char *resolved = ss ? ss->ov_data : NULL;
    const char *host = NULL;
    const char *suffix = upath;
    if (best) {
        size_t glen = fp_strlen(best->guest);
        host = best->host;
        if (!(glen == 1 && best->guest[0] == '/')) suffix = upath + glen;
    } else if (fp_strcmp(g_cfg->rootfs, "/") != 0) {
        host = g_cfg->rootfs;
    } else {
        trap_scratch_put(ss, prev, owned);
        return 1;
    }
    size_t hlen = fp_strlen(host);
    if (hlen && host[hlen - 1] == '/' && suffix[0] == '/') suffix++;
    int out = 0;
    if (resolved) {
        fp_snprintf(resolved, FP_PATH_MAX, "%s%s", host, suffix);
        if (fp_strcmp(resolved, upath) == 0)
            out = 1;
        else if (!best && g_cfg->android_compat)
            /* The compat fallback redirects /proc to the host when the rootfs
             * copy is absent or unreadable, which is the Android case this
             * bridge exists for.  A stat is not enough: a file can exist yet
             * fail to open. */
            out = fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)resolved, 4) < 0;
    }
    trap_scratch_put(ss, prev, owned);
    return out;
}

int is_proc_leaf(const char *p) {
    return p && (fp_strcmp(p, "stat") == 0 || fp_strcmp(p, "loadavg") == 0 ||
                 fp_strcmp(p, "uptime") == 0 || fp_strcmp(p, "cmdline") == 0 ||
                 fp_strcmp(p, "environ") == 0 || fp_strcmp(p, "auxv") == 0 ||
                 fp_strcmp(p, "mounts") == 0);
}

static long write_full(long fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n) {
        long w = fp_sc3(FP_NR_write, fd, (long)p, n);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static long copy_in(void *dst, const void *src, size_t len) {
    if (fp_guest_seccomp_active()) {
        /* Same order as copy_from_guest: maps validation + direct copy
         * first (survives kill-on-deny filters), memfd kernel-copy only
         * when maps is unavailable. */
        int ok = fp_guest_range_ok(src, len, 0);
        if (ok == 0) return -FP_EFAULT;
        if (ok > 0) { fp_memcpy(dst, src, len); return (long)len; }
        long r = fp_safe_copy_from_guest(dst, src, len);
        if (r == 0) return (long)len;
        if (r != -FP_ENOSYS && r != -FP_EPERM && r != -FP_EACCES)
            return r;
        fp_memcpy(dst, src, len);
        return (long)len;
    }
    struct { void *base; size_t len; } local = { dst, len };
    struct { void *base; size_t len; } remote = { (void *)src, len };
    long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
    if (pid == 0) pid = fp_sc0(FP_NR_getpid);
    return fp_sc6(FP_NR_process_vm_readv, pid, (long)&local, 1,
                  (long)&remote, 1, 0);
}

static long write_lit(long fd, const char *s) {
    return write_full(fd, s, fp_strlen(s));
}

/* Copy one guest string without ever dereferencing a guest pointer directly:
 * the guest may unmap or shrink the original argv/environ pages. */
static long write_guest_string(long fd, const char *guess, char *scratch) {
    size_t total = 0;
    uint64_t pagesz = g_page_size ? g_page_size : 4096;
    while (total < (1U << 20)) {
        /* Never read across a page boundary in one chunk: under guest
         * seccomp the maps range check is all-or-nothing, so a 256-byte
         * read starting near the end of the string's page would be
         * rejected as -EFAULT even when the NUL terminates in-page. */
        size_t off = (size_t)((uintptr_t)guess & (pagesz - 1));
        size_t want = (size_t)pagesz - off;
        if (want > 256) want = 256;
        long r = copy_in(scratch, guess, want);
        if (r <= 0) return -1;
        for (size_t i = 0; i < (size_t)r; i++) {
            if (scratch[i] == '\0') {
                if (write_full(fd, scratch, i + 1) < 0) return -1;
                return 0;
            }
        }
        if (write_full(fd, scratch, (size_t)r) < 0) return -1;
        guess += r;
        total += (size_t)r;
    }
    return -1;
}

static long proc_write_status(long out, FpScratch *s) {
    long hfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/status",
                      FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (hfd < 0) return -1;
    char *inbuf = s->scratch;
    char *line = s->scratch2;
    size_t llen = 0;
    for (;;) {
        long r = fp_sc3(FP_NR_read, hfd, (long)inbuf, FP_PATH_MAX);
        if (r < 0) { fp_sc1(FP_NR_close, hfd); return -1; }
        if (r == 0) break;
        for (long i = 0; i < r; i++) {
            char c = inbuf[i];
            if (c != '\n' && llen + 1 < FP_PATH_MAX - 2) {
                line[llen++] = c;
                continue;
            }
            line[llen] = '\0';
            if (fp_strncmp(line, "Name:", 5) == 0) {
                const char *exe = g_state.guest_exe;
                const char *base = exe;
                for (const char *p = exe; *p; p++)
                    if (*p == '/') base = p + 1;
                if (!*base) base = "fastproot";
                if (write_lit(out, "Name:\t") < 0 ||
                    write_full(out, base, fp_strlen(base)) < 0 ||
                    write_lit(out, "\n") < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            } else if (fp_strncmp(line, "Uid:", 4) == 0 && g_cfg->fake_id0) {
                char nb[160];
                int n = fp_snprintf(nb, sizeof(nb), "Uid:\t%u\t%u\t%u\t%u\n",
                                    g_state.uid, g_state.euid, g_state.suid,
                                    g_state.fsuid);
                if (n <= 0 || write_full(out, nb, (size_t)n) < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            } else if (fp_strncmp(line, "Gid:", 4) == 0 && g_cfg->fake_id0) {
                char nb[160];
                int n = fp_snprintf(nb, sizeof(nb), "Gid:\t%u\t%u\t%u\t%u\n",
                                    g_state.gid, g_state.egid, g_state.sgid,
                                    g_state.fsgid);
                if (n <= 0 || write_full(out, nb, (size_t)n) < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            } else if (llen > 0) {
                if (write_full(out, line, llen) < 0 ||
                    write_lit(out, "\n") < 0) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            }
            llen = 0;
            if (c == '\n') continue;
        }
    }
    if (llen > 0) {
        line[llen] = '\0';
        write_full(out, line, llen);
        write_lit(out, "\n");
    }
    fp_sc1(FP_NR_close, hfd);
    return 0;
}

/* True when a maps line's [start, end) range lies inside the scratch
 * pool reservation: those VMAs are loader-internal and must not leak
 * into the guest's synthesized maps. */
static int maps_line_in_scratch(const char *line) {
    if (!g_scratch_lo) return 0;
    uintptr_t a = 0, b = 0;
    const char *p = line;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
           (*p >= 'A' && *p <= 'F')) {
        char c = *p++;
        a = (a << 4) | (uintptr_t)(c <= '9' ? c - '0'
                                  : (c | 32) - 'a' + 10);
    }
    if (*p != '-') return 0;
    p++;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
           (*p >= 'A' && *p <= 'F')) {
        char c = *p++;
        b = (b << 4) | (uintptr_t)(c <= '9' ? c - '0'
                                  : (c | 32) - 'a' + 10);
    }
    return a >= g_scratch_lo && b <= g_scratch_hi && a < b;
}

static long proc_write_maps(long out, FpScratch *s) {
    long hfd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                      FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (hfd < 0) return -1;
    char *inbuf = s->scratch;
    char *line = s->scratch2;
    size_t llen = 0;
    for (;;) {
        long r = fp_sc3(FP_NR_read, hfd, (long)inbuf, FP_PATH_MAX);
        if (r < 0) { fp_sc1(FP_NR_close, hfd); return -1; }
        if (r == 0) break;
        for (long i = 0; i < r; i++) {
            char c = inbuf[i];
            if (c != '\n' && llen + 1 < FP_PATH_MAX - 2) {
                line[llen++] = c;
                continue;
            }
            line[llen] = '\0';
            int slash = -1;
            for (size_t k = 1; k < llen; k++)
                if (line[k] == '/' && line[k - 1] == ' ') {
                    slash = (int)k;
                    break;
                }
            int wrote = maps_line_in_scratch(line) ? 1 : 0;
            if (!wrote && slash > 0) {
                size_t pend = llen;
                int deleted = 0;
                if (pend >= 10 && fp_strcmp(line + pend - 10, " (deleted)") == 0) {
                    deleted = 1;
                    pend -= 10;
                }
                size_t plen = pend - (size_t)slash;
                if (plen > 0 && plen < FP_PATH_MAX) {
                    /* host1/guest1 are the openat translation outputs the
                     * caller still owns if synthesis fails later; the
                     * dedicated x* cursors are scratch here. */
                    fp_memcpy(s->xhost1, line + slash, plen);
                    s->xhost1[plen] = '\0';
                    if (fp_detranslate_path(s->xhost1, s->xguest1) == 0) {
                        if (write_full(out, line, (size_t)slash) < 0 ||
                            write_full(out, s->xguest1, fp_strlen(s->xguest1)) < 0 ||
                            (deleted && write_lit(out, " (deleted)") < 0) ||
                            write_lit(out, "\n") < 0) {
                            fp_sc1(FP_NR_close, hfd);
                            return -1;
                        }
                        wrote = 1;
                    }
                }
            }
            if (!wrote) {
                if (llen > 0 && (write_full(out, line, llen) < 0 ||
                                 write_lit(out, "\n") < 0)) {
                    fp_sc1(FP_NR_close, hfd);
                    return -1;
                }
            }
            llen = 0;
            if (c == '\n') continue;
        }
    }
    if (llen > 0) {
        line[llen] = '\0';
        if (!maps_line_in_scratch(line)) {
            write_full(out, line, llen);
            write_lit(out, "\n");
        }
    }
    fp_sc1(FP_NR_close, hfd);
    return 0;
}

/* /proc/stat: aggregate line plus one cpuN line per CPU in the calling
 * thread's affinity mask (guest-visible CPU count). */
static long proc_write_stat(long out, FpScratch *s) {
    unsigned long mask[16];  /* 128 bytes -> up to 1024 CPUs */
    fp_memset(mask, 0, sizeof(mask));
    long r = fp_sc3(FP_NR_sched_getaffinity, 0, (long)sizeof(mask), (long)mask);
    int ncpu = 0;
    if (r >= 0) {
        for (size_t i = 0; i < sizeof(mask); i++) {
            unsigned int v = ((const unsigned char *)mask)[i];
            while (v) { ncpu += (int)(v & 1U); v >>= 1; }
        }
    }
    if (ncpu <= 0) ncpu = 1;
    if (ncpu > 1024) ncpu = 1024;
    if (write_lit(out, "cpu  0 0 0 0 0 0 0 0 0 0\n") < 0) return -1;
    for (int i = 0; i < ncpu; i++) {
        int len = fp_snprintf(s->scratch, FP_PATH_MAX,
                              "cpu%d 0 0 0 0 0 0 0 0 0 0\n", i);
        if (len <= 0 || write_full(out, s->scratch, (size_t)len) < 0)
            return -1;
    }
    struct fp_timespec mono = {0, 0}, real = {0, 0};
    fp_sc3(FP_NR_clock_gettime, 1, (long)&mono, 0);
    fp_sc3(FP_NR_clock_gettime, 0, (long)&real, 0);
    long btime = real.tv_sec - mono.tv_sec;
    int n = fp_snprintf(s->scratch, FP_PATH_MAX,
                        "intr 0\nctxt 0\nbtime %ld\n"
                        "processes 0\nprocs_running 1\nprocs_blocked 0\n",
                        btime);
    if (n <= 0) return -1;
    return write_full(out, s->scratch, (size_t)n);
}

/* /proc/<selfpid>/<leaf> and /proc/thread-self/<leaf> must synthesize
 * exactly like /proc/self/<leaf>: guest argv/environ/auxv and filtered
 * maps/status exist only behind the /proc/self spelling (a numeric pid
 * would otherwise resolve to the host's unfiltered real files).  Returns
 * out rewritten to /proc/self/<leaf>, or upath unchanged.  /task/<tid>/
 * leaves stay untouched (host thread entries remain valid). */
static const char *proc_self_spelling(const char *upath, char *out, size_t cap) {
    if (!upath || fp_strncmp(upath, "/proc/", 6) != 0) return upath;
    const char *tok = upath + 6;
    const char *slash = tok;
    while (*slash && *slash != '/') slash++;
    if (*slash != '/') return upath;
    size_t tlen = (size_t)(slash - tok);
    int self = (tlen == 11 && fp_strncmp(tok, "thread-self", 11) == 0);
    if (!self && tlen > 0 && tlen < 20) {
        long v = 0;
        int digits = 1;
        for (size_t i = 0; i < tlen; i++) {
            if (tok[i] < '0' || tok[i] > '9') { digits = 0; break; }
            v = v * 10 + (tok[i] - '0');
            if (v > 4194304L) { digits = 0; break; }
        }
        if (digits) {
            long pid = fp_in_vfork_child() ? fp_sc0(FP_NR_getpid) : (long)g_proc_pid;
            if (pid == 0) pid = fp_sc0(FP_NR_getpid);
            self = (v == pid);
        }
    }
    if (!self) return upath;
    if (fp_strncmp(slash + 1, "task/", 5) == 0) return upath;
    size_t rest = fp_strlen(slash);
    if (rest + 11 > cap) return upath;
    fp_memcpy(out, "/proc/self", 10);
    fp_memcpy(out + 10, slash, rest + 1);
    return out;
}

long fake_proc_open(const char *upath, int fl, FpScratch *s) {
    if (!upath || upath[0] != '/') return -1;
    upath = proc_self_spelling(upath, s->ov_tmp1, FP_PATH_MAX);
    int kind = 0;
    if (fp_strcmp(upath, "/proc/self/cmdline") == 0) kind = 4;
    else if (fp_strcmp(upath, "/proc/self/environ") == 0) kind = 5;
    else if (fp_strcmp(upath, "/proc/self/auxv") == 0) kind = 6;
    else if (fp_strcmp(upath, "/proc/self/mounts") == 0 ||
             fp_strcmp(upath, "/proc/mounts") == 0) kind = 7;
    else if (fp_strcmp(upath, "/proc/self/status") == 0) kind = 8;
    else if (fp_strcmp(upath, "/proc/self/maps") == 0) kind = 9;
    int identity = kind >= 4;
    if (!identity && g_cfg->compat_uname &&
        fp_strcmp(upath, "/proc/sys/kernel/osrelease") == 0)
        kind = 10;
    if (!identity && !kind) {
        if (!g_cfg->fake_proc_stat) return -1;
        kind = fp_strcmp(upath, "/proc/uptime") == 0 ? 1
             : fp_strcmp(upath, "/proc/loadavg") == 0 ? 2
             : fp_strcmp(upath, "/proc/stat") == 0 ? 3 : 0;
        if (!kind) return -1;
    }
    /* An explicit or exact bind over /proc (or a readable rootfs copy) wins:
     * synthesize only when this path really resolves to the host /proc. */
    if (!proc_resolves_to_host(upath)) return -1;
    if ((fl & 3) != 0 ||
        (fl & (FP_O_CREAT | FP_O_TRUNC | FP_O_TMPFILE | FP_O_PATH | FP_O_DIRECTORY)))
        return -1;
    uintptr_t vec = kind == 4 ? fp_guest_argv_addr
                  : kind == 5 ? fp_guest_envp_addr
                  : kind == 6 ? fp_guest_auxv_addr : 0;
    uint32_t count = kind == 4 ? fp_guest_argc
                   : kind == 5 ? fp_guest_envc
                   : kind == 6 ? fp_guest_auxv_words : 0;
    if (identity && kind >= 4 && kind <= 6 && (!vec || !count)) return -1;
    char *b = s->scratch;
    int n = 0;
    if (!identity) {
        struct fp_timespec mono = {0, 0};
        fp_sc3(FP_NR_clock_gettime, 1, (long)&mono, 0);
        if (kind == 10) {
            n = fp_snprintf(b, FP_PATH_MAX, "%s\n", g_cfg->uts_release);
        } else if (kind == 1) {
            n = fp_snprintf(b, FP_PATH_MAX, "%ld.00 0.00\n", mono.tv_sec);
        } else if (kind == 2) {
            long pid = fp_sc0(FP_NR_getpid);
            n = fp_snprintf(b, FP_PATH_MAX, "0.00 0.00 0.00 1/%ld %ld\n", pid, pid);
        } else {
            /* kind == 3 (/proc/stat) is streamed by proc_write_stat()
             * once the scratch file descriptor exists. */
            n = 0;
        }
        if (kind != 3 && n <= 0) return -1;
    }
    /* Android SELinux denies opening /proc/self/fd, so a memfd cannot be
     * reopened read-only.  Use a named scratch file in tmp_dir instead: it
     * gives an exact O_RDONLY descriptor, honours O_CLOEXEC, and is unlinked
     * immediately after the reopen (the fd keeps it alive). */
    int cloexec = (fl & FP_O_CLOEXEC) ? FP_O_CLOEXEC : 0;
    char *tmp = s->ov_tmp1;  /* norm path is dead once kind is chosen */
    long pid = fp_sc0(FP_NR_getpid);
    struct fp_timespec m = {0, 0};
    fp_sc3(FP_NR_clock_gettime, 1, (long)&m, 0);
    static volatile uint32_t g_proc_tmp_seq;
    uint32_t seq = __atomic_add_fetch(&g_proc_tmp_seq, 1U, __ATOMIC_RELAXED);
    const char *rt = g_cfg->rt_dir[0] ? g_cfg->rt_dir : g_cfg->tmp_dir;
    fp_snprintf(tmp, FP_PATH_MAX, "%s/.fp-proc-%ld-%ld-%ld-%u",
                rt, pid, m.tv_sec, m.tv_nsec, seq);
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                     FP_O_WRONLY | FP_O_CREAT | FP_O_EXCL | FP_O_CLOEXEC | FP_O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    long wrote = -1;
    if (identity) {
        wrote = 0;
        if (kind == 8) {
            if (proc_write_status(fd, s) < 0) wrote = -1;
        } else if (kind == 9) {
            if (proc_write_maps(fd, s) < 0) wrote = -1;
        } else if (kind == 6) {
            size_t bytes = (size_t)count * 8;
            if (bytes > FP_PATH_MAX) { wrote = -1; }
            else {
                long r = copy_in(s->scratch2, (const void *)vec, bytes);
                if (r != (long)bytes) wrote = -1;
                else wrote = write_full(fd, s->scratch2, bytes);
            }
        } else if (kind == 7) {
            if (write_full(fd, g_cfg->rootfs, fp_strlen(g_cfg->rootfs)) < 0 ||
                write_lit(fd, " / ext4 rw 0 0\n") < 0)
                wrote = -1;
            for (uint32_t i = 0; wrote == 0 && i < g_cfg->nbinds; i++) {
                const FpBind *bd = &g_cfg->binds[i];
                if (write_full(fd, bd->host, fp_strlen(bd->host)) < 0 ||
                    write_lit(fd, " ") < 0 ||
                    write_full(fd, bd->guest, fp_strlen(bd->guest)) < 0 ||
                    write_lit(fd, bd->ro ? " none ro,bind 0 0\n"
                                         : " none rw,bind 0 0\n") < 0)
                    wrote = -1;
            }
        } else {
            uint32_t lim = count > 4096 ? 4096 : count;
            for (uint32_t i = 0; i < lim; i++) {
                uintptr_t ap = 0;
                if (copy_in(&ap, (const char *)vec + (size_t)i * 8, 8) != 8) {
                    wrote = -1; break;
                }
                if (!ap) break;
                if (write_guest_string(fd, (const char *)ap, s->scratch2) < 0) {
                    wrote = -1; break;
                }
            }
        }
    } else if (kind == 3) {
        wrote = proc_write_stat(fd, s);
    } else {
        wrote = write_full(fd, b, (size_t)n);
    }
    /* aarch64 fchmod(2): apply to the open descriptor, so no path is
     * re-resolved in a shared tmp_dir (and no registry row is needed for a
     * loader-internal call). */
    fp_sc3(FP_NR_fchmod, fd, 0600, 0);
    fp_sc1(FP_NR_close, fd);
    if (wrote < 0) { fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0); return -1; }
    /* NOFOLLOW on the reopen: the tmp path was just created by us, and a
     * raced symlink swap must not redirect the synthesized fd. */
    long ro = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)tmp,
                     FP_O_RDONLY | cloexec | FP_O_NOFOLLOW, 0);
    fp_sc3(FP_NR_unlinkat, FP_AT_FDCWD, (long)tmp, 0);
    return ro;
}

/* Metadata for the same three paths: stat/statx/access must not expose the
 * host EACCES when open is synthesized.  Read-only regular file, 0444. */
static int fake_proc_meta_norm(const char *upath) {
    if (!upath) return 0;
    if (fp_strcmp(upath, "/proc/self/cmdline") == 0 ||
        fp_strcmp(upath, "/proc/self/environ") == 0 ||
        fp_strcmp(upath, "/proc/self/auxv") == 0 ||
        fp_strcmp(upath, "/proc/self/mounts") == 0 ||
        fp_strcmp(upath, "/proc/self/status") == 0 ||
        fp_strcmp(upath, "/proc/self/maps") == 0 ||
        fp_strcmp(upath, "/proc/mounts") == 0)
        return proc_resolves_to_host(upath);
    if (g_cfg->compat_uname &&
        fp_strcmp(upath, "/proc/sys/kernel/osrelease") == 0)
        return upath[0] == '/' ? proc_resolves_to_host(upath) : 1;
    if (!g_cfg->fake_proc_stat) return 0;
    if (fp_strcmp(upath, "/proc/uptime") != 0 &&
        fp_strcmp(upath, "/proc/loadavg") != 0 &&
        fp_strcmp(upath, "/proc/stat") != 0) return 0;
    return upath[0] == '/' ? proc_resolves_to_host(upath) : 1;
}

int fake_proc_meta(const char *upath) {
    if (!upath) return 0;
    FpScratch *prev = NULL;
    int owned = 0;
    FpScratch *ss = trap_scratch_get(&prev, &owned);
    const char *npath = ss ? proc_self_spelling(upath, ss->ov_tmp2, FP_PATH_MAX)
                           : upath;
    int r = fake_proc_meta_norm(npath);
    trap_scratch_put(ss, prev, owned);
    return r;
}

void fake_proc_fill_stat(const char *upath, struct fp_stat *st) {
    fp_memset(st, 0, sizeof(*st));
    st->st_mode = 0100444; /* S_IFREG | 0444 */
    st->st_nlink = 1;
    /* Self/pid leaves under /proc report st_size 0 like real
     * procfs: utilities that read exactly st_size bytes would otherwise
     * truncate synthesized content (maps, status) at 64 bytes. */
    {
        int self_leaf = fp_strncmp(upath, "/proc/self/", 11) == 0 ||
                        fp_strncmp(upath, "/proc/thread-self/", 18) == 0;
        if (!self_leaf && fp_strncmp(upath, "/proc/", 6) == 0) {
            const char *p = upath + 6;
            if (*p >= '0' && *p <= '9') {
                while (*p >= '0' && *p <= '9') p++;
                self_leaf = *p == '/';
            }
        }
        st->st_size = fp_strcmp(upath, "/proc/stat") == 0 ? 180
                        : (self_leaf ? 0 : 64);
    }
    st->st_blksize = (int)g_page_size;
    st->st_blocks = 1;
}
void fake_proc_fill_statx(const char *upath, struct fp_statx *sx) {
    struct fp_stat st;
    fp_memset(sx, 0, sizeof(*sx));
    fake_proc_fill_stat(upath, &st);
    sx->stx_mask = 0x7ffU;
    sx->stx_blksize = (uint32_t)g_page_size;
    sx->stx_nlink = 1;
    sx->stx_mode = 0100444;
    sx->stx_size = (uint64_t)st.st_size;
    sx->stx_blocks = 1;
    sx->stx_mtime.tv_sec = 0;
    sx->stx_ctime.tv_sec = 0;
}

