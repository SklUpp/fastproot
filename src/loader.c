#include "fp_runtime.h"
#include <elf.h>

void __clear_cache(void *start, void *end) {
    uintptr_t s = (uintptr_t)start & ~63ULL;
    uintptr_t e = (uintptr_t)end;
    for (uintptr_t p = s; p < e; p += 64)
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (uintptr_t p = s; p < e; p += 64)
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

/* Pre-gate syscall fallback before FP_GATE_ADDR is mapped */
static long bootstrap_gate(long a0, long a1, long a2, long a3, long a4, long a5, long nr) {
    return fp_raw_sc6(nr, a0, a1, a2, a3, a4, a5);
}

fp_gate_t g_fp_gate = bootstrap_gate;
static int g_cfg_fd = -1;
static char g_cfg_file[FP_PATH_MAX];
static int fp_vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
    if (size == 0) return 0;
    size_t pos = 0;
    #define PUTC(ch) do { if (pos + 1 < size) buf[pos] = (ch); pos++; } while (0)
    for (; *fmt; fmt++) {
        if (*fmt != '%') { PUTC(*fmt); continue; }
        fmt++;
        int is_long = 0;
        if (*fmt == 'l') { is_long = 1; fmt++; if (*fmt == 'l') fmt++; }
        else if (*fmt == 'z') { is_long = 1; fmt++; }
        if (*fmt == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            while (*s) { PUTC(*s++); }
        } else if (*fmt == 'd' || *fmt == 'u' || *fmt == 'x' || *fmt == 'p') {
            int is_neg = 0;
            unsigned long v;
            int base = (*fmt == 'x' || *fmt == 'p') ? 16 : 10;
            if (*fmt == 'p') {
                PUTC('0'); PUTC('x');
                v = (unsigned long)(uintptr_t)va_arg(ap, void *);
            } else if (*fmt == 'd') {
                long sv = is_long ? va_arg(ap, long) : (long)va_arg(ap, int);
                if (sv < 0) { is_neg = 1; v = (unsigned long)(-sv); }
                else v = (unsigned long)sv;
            } else {
                v = is_long ? va_arg(ap, unsigned long) : (unsigned long)va_arg(ap, unsigned int);
            }
            char tmp[32];
            int n = 0;
            if (v == 0) tmp[n++] = '0';
            while (v > 0) {
                unsigned d = (unsigned)(v % (unsigned)base);
                tmp[n++] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
                v /= (unsigned)base;
            }
            if (is_neg) PUTC('-');
            while (n > 0) PUTC(tmp[--n]);
        } else if (*fmt == 'c') {
            PUTC((char)va_arg(ap, int));
        } else if (*fmt == '%') {
            PUTC('%');
        }
    }
    buf[(pos < size) ? pos : (size - 1)] = '\0';
    return (int)pos;
    #undef PUTC
}

int fp_snprintf(char *buf, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = fp_vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}

/* Always-on exec diagnostics. Resolving/mapping the guest command can fail
 * long before the guest runs, and the bare exit(127) made a missing rootfs
 * path or interpreter look like a fastproot crash. */
static const char *fp_err_str(long e) {
    switch (e) {
    case FP_EPERM:   return "Operation not permitted";
    case FP_ENOENT:  return "No such file or directory";
    case FP_E2BIG:   return "Argument list too long";
    case FP_ENOEXEC: return "Exec format error";
    case FP_ENOMEM:  return "Cannot allocate memory";
    case FP_EACCES:  return "Permission denied";
    case FP_ENOTDIR: return "Not a directory";
    case FP_ELOOP:   return "Too many levels of symbolic links";
    default:         return "exec failed";
    }
}

static void fp_exec_fail(const char *what, const char *path, long err) {
    char buf[FP_PATH_MAX + 96];
    int n = err
        ? fp_snprintf(buf, sizeof(buf), "fastproot: %s '%s': %s\n", what, path, fp_err_str(err))
        : fp_snprintf(buf, sizeof(buf), "fastproot: %s '%s'\n", what, path);
    if (n > 0) fp_sc3(FP_NR_write, 2, (long)buf, (long)n);
    fp_sc1(FP_NR_exit_group, 127);
}

void fp_log(const char *fmt, ...) {
    if (!g_cfg || !g_cfg->verbose) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = fp_vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
        fp_sc3(FP_NR_write, 2, (long)buf, (long)len);
    }
}

static long parse_dec(const char *s) {
    long v = 0;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
    }
    return neg ? -v : v;
}

static const char *find_env_val(char *const envp[], const char *key) {
    if (!envp) return NULL;
    size_t klen = fp_strlen(key);
    for (int i = 0; envp[i]; i++) {
        if (fp_strncmp(envp[i], key, klen) == 0 && envp[i][klen] == '=')
            return envp[i] + klen + 1;
    }
    return NULL;
}

/* Resolve an executable guest path (searching PATH only when search_path!=0) and expanding #! up to 4 times.
 * spelling_out receives the candidate string exactly as execvp built it: that
 * is the path the kernel sees, and the spelling the interpreter must get as
 * argv[1] for this script. */
__attribute__((noinline))
static int search_path_exec(const char *user_path, char *const envp[], int follow,
                            char *cur_host, char *cur_guest, char *spelling_out,
                            FpScratch *s) {
    const char *path_env = find_env_val(envp, "PATH");
    if (!path_env) path_env = "/usr/local/bin:/usr/bin:/bin";
    const char *p = path_env;
    while (*p) {
        const char *col = fp_strchr(p, ':');
        size_t dlen = col ? (size_t)(col - p) : fp_strlen(p);
        if (dlen > 0 && dlen + 1 + fp_strlen(user_path) < FP_PATH_MAX) {
            char cand[FP_PATH_MAX];
            fp_memcpy(cand, p, dlen);
            cand[dlen] = '/';
            fp_strcpy(cand + dlen + 1, user_path);
            if (fp_translate_path(FP_AT_FDCWD, cand, follow, cur_host, cur_guest, NULL, s) == 0) {
                struct fp_stat st;
                if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cur_host, (long)&st,
                           follow ? 0 : FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                    FP_S_ISREG(st.st_mode) &&
                    fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)cur_host, 1 /* X_OK */) == 0) {
                    fp_strcpy(spelling_out, cand);
                    return 0;
                }
            }
        }
        if (!col) break;
        p = col + 1;
    }
    return -FP_ENOENT;
}

__attribute__((noinline))
static int resolve_exec_target(const char *user_path, int dirfd, int search_path,
                               char *const orig_argv[], char *const envp[],
                               char *guest_out, char *host_out, int follow,
                               char **prefix_out, int *prefix_cnt, int *consume_argv0,
                               char *arg_pool, size_t pool_sz,
                               FpScratch *s) {
    char cur_guest[FP_PATH_MAX];
    char cur_host[FP_PATH_MAX];
    char cand_spelling[FP_PATH_MAX];
    const char *script_spelling;
    size_t pool_off = 0;
    *prefix_cnt = 0;
    *consume_argv0 = 0;

    if (search_path && user_path[0] != '/' && fp_strchr(user_path, '/') == NULL && dirfd == FP_AT_FDCWD) {
        int rc = search_path_exec(user_path, envp, follow, cur_host, cur_guest,
                                  cand_spelling, s);
        if (rc < 0) return rc;
        script_spelling = cand_spelling;
    } else {
        int rc = fp_translate_path(dirfd, user_path, follow, cur_host, cur_guest, NULL, s);
        if (rc < 0) return rc;
        script_spelling = user_path;
        if (dirfd != FP_AT_FDCWD && user_path[0] != '/') {
            /* Native has no filename string for an execveat descriptor-relative
             * exec: bprm->filename is the literal path relative to dirfd. Give
             * the interpreter a descriptor spelling it can reopen, validated
             * first. Order (usability beats letter-exactness; no host or -L
             * shadow name may reach argv):
             *   1. /proc/self/fd/<dirfd>/<user_path>, only when dirfd survives
             *      exec (!FD_CLOEXEC) and the guest path engine resolves it;
             *   2. the resolved guest path, unless the -L walker produced an
             *      internal /.fp.l2s.<pid>.<seq> backing name;
             *   3. the raw user_path (usable when cwd is the dirfd target).
             * Validation goes through fp_translate_path, not a raw faccessat:
             * an -L backing symlink stores a guest-absolute target that only
             * the guest engine can follow, and the interpreter opens the
             * spelling through that same engine. */
            int fdst = (int)fp_sc3(FP_NR_fcntl, dirfd, FP_F_GETFD, 0);
            int proc_ok = 0;
            if (fdst >= 0 && !(fdst & FP_FD_CLOEXEC)) {
                int pn = fp_snprintf(cand_spelling, FP_PATH_MAX, "/proc/self/fd/%d/%s",
                                     dirfd, user_path);
                if (pn > 0 && (size_t)pn < FP_PATH_MAX) {
                    /* cur_host is reused as scratch here and restored below. */
                    if (fp_translate_path(FP_AT_FDCWD, cand_spelling, 1, cur_host,
                                          NULL, NULL, s) == 0 &&
                        fp_sc4(FP_NR_faccessat, FP_AT_FDCWD, (long)cur_host, 1, 0) == 0)
                        proc_ok = 1;
                    rc = fp_translate_path(dirfd, user_path, follow, cur_host,
                                           cur_guest, NULL, s);
                    if (rc < 0) return rc;
                }
            }
            if (proc_ok)
                script_spelling = cand_spelling;
            else if (fp_strstr(cur_guest, "/.fp.l2s.") == NULL)
                script_spelling = cur_guest;
        }
    }

    char *script_guest_saved = NULL;
    char *interp_chain[12];
    int nchain = 0;

    for (int depth = 0; depth < 4; depth++) {
        struct fp_stat st;
        int st_flags = (depth == 0 && !follow) ? FP_AT_SYMLINK_NOFOLLOW : 0;
        long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cur_host, (long)&st, st_flags);
        if (sr < 0) return (int)sr;
        if (st_flags && FP_S_ISLNK(st.st_mode)) return -FP_ELOOP;
        if (!FP_S_ISREG(st.st_mode)) return -FP_EACCES;
        long xr = fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)cur_host, 1 /* X_OK */);
        if (xr < 0) return (int)xr;

        long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)cur_host, FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (fd < 0) return (int)fd;
        char hdr[256];
        long n = fp_sc3(FP_NR_read, fd, (long)hdr, sizeof(hdr) - 1);
        fp_sc1(FP_NR_close, fd);
        if (n < 4) return -FP_ENOEXEC;
        hdr[n] = '\0';

        if (hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
            if ((size_t)n < sizeof(Elf64_Ehdr)) return -FP_ENOEXEC;
            const Elf64_Ehdr *eh = (const Elf64_Ehdr *)hdr;
            if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_AARCH64)
                return -FP_ENOEXEC;
            fp_strcpy(guest_out, cur_guest);
            fp_strcpy(host_out, cur_host);
            if (nchain > 0) {
                int k = 0;
                for (int i = 0; i < nchain; i++) prefix_out[k++] = interp_chain[i];
                prefix_out[k++] = script_guest_saved;
                *prefix_cnt = k;
                *consume_argv0 = (orig_argv && orig_argv[0]) ? 1 : 0;
            }
            return 0;
        }

        if (hdr[0] == '#' && hdr[1] == '!') {
            char *p = hdr + 2;
            while (*p == ' ' || *p == '\t') p++;
            char *eol = p;
            while (*eol && *eol != '\n' && *eol != '\r') eol++;
            if (*eol == '\0' && (size_t)n == sizeof(hdr) - 1) return -FP_ENOEXEC;
            *eol = '\0';
            while (eol > p && (eol[-1] == ' ' || eol[-1] == '\t')) *--eol = '\0';
            if (*p == '\0') return -FP_ENOEXEC;

            char *interp = p;
            char *opt = NULL;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) {
                *p++ = '\0';
                while (*p == ' ' || *p == '\t') p++;
                if (*p) opt = p;
            }

            size_t ilen = fp_strlen(interp) + 1;
            size_t slen = fp_strlen(script_spelling) + 1;
            size_t olen = opt ? (fp_strlen(opt) + 1) : 0;
            if (pool_off + ilen + slen + olen >= pool_sz) return -FP_E2BIG;

            char *saved_interp = arg_pool + pool_off;
            fp_memcpy(saved_interp, interp, ilen);
            pool_off += ilen;

            char *saved_opt = NULL;
            if (opt) {
                saved_opt = arg_pool + pool_off;
                fp_memcpy(saved_opt, opt, olen);
                pool_off += olen;
            }

            /* The kernel hands the interpreter the filename string it was
             * given, not the resolved target (relative stays relative, ".."
             * and symlinked components keep their spelling). For nested
             * levels that string is the parent's shebang interpreter path. */
            char *saved_script = arg_pool + pool_off;
            fp_memcpy(saved_script, script_spelling, slen);
            pool_off += slen;

            if (depth == 0) script_guest_saved = saved_script;
            int add = opt ? 2 : 1;
            if (nchain + add >= 12) return -FP_ELOOP;
            for (int i = nchain - 1; i >= 0; i--)
                interp_chain[i + add] = interp_chain[i];
            interp_chain[0] = saved_interp;
            if (opt) interp_chain[1] = saved_opt;
            nchain += add;

            int rc = fp_translate_path(FP_AT_FDCWD, saved_interp, 1, cur_host, cur_guest, NULL, s);
            if (rc < 0) return rc;
            script_spelling = saved_interp;
            continue;
        }
        return -FP_ENOEXEC;
    }
    return -FP_ELOOP;
}

/* True when entry is exactly one ':'-delimited token of val. */
static int preload_has_entry(const char *val, const char *entry) {
    size_t elen = fp_strlen(entry);
    const char *p = val;
    for (;;) {
        const char *end = fp_strchr(p, ':');
        size_t len = end ? (size_t)(end - p) : fp_strlen(p);
        if (len == elen && fp_strncmp(p, entry, elen) == 0) return 1;
        if (!end) return 0;
        p = end + 1;
    }
}

/* Remove FP_PRELOAD_GUEST_PATH entries from any position of a colon-separated
 * LD_PRELOAD value. Returns the number of entries removed and writes the
 * remaining list (possibly empty) to out. */
static int strip_preload_entries(const char *val, char *out, size_t out_sz) {
    const char *pg = FP_PRELOAD_GUEST_PATH;
    size_t pglen = fp_strlen(pg);
    size_t o = 0;
    int removed = 0, have = 0;
    const char *p = val;
    for (;;) {
        const char *end = fp_strchr(p, ':');
        size_t len = end ? (size_t)(end - p) : fp_strlen(p);
        if (len == pglen && fp_strncmp(p, pg, pglen) == 0) {
            removed++;
        } else if (len > 0 && o + len + (have ? 1 : 0) < out_sz) {
            if (have) out[o++] = ':';
            fp_memcpy(out + o, p, len);
            o += len;
            have = 1;
        }
        if (!end) break;
        p = end + 1;
    }
    out[o] = '\0';
    return removed;
}

/* Format one required internal env entry into the string pool and append it to
 * new_envp. Returns -FP_E2BIG instead of silently dropping it when the pool or
 * the slot array is exhausted. */
static int add_internal_env(char **new_envp, int ne_cap, int *ne,
                            char *str_pool, size_t *pool_off, size_t pool_cap,
                            const char *fmt, ...) {
    if (*ne + 1 >= ne_cap || *pool_off >= pool_cap) return -FP_E2BIG;
    va_list ap;
    va_start(ap, fmt);
    int len = fp_vsnprintf(str_pool + *pool_off, pool_cap - *pool_off, fmt, ap);
    va_end(ap);
    if (len < 0 || (size_t)len + 1 > pool_cap - *pool_off) return -FP_E2BIG;
    new_envp[(*ne)++] = str_pool + *pool_off;
    *pool_off += (size_t)len + 1;
    return 0;
}

/* FD_CLOEXEC mutation helper: returns 0 or a negative errno. Call sites must
 * handle failure (an unrecoverable flag state is reported, never ignored). */
static int fd_cloexec_set(int fd, int flags) {
    return (int)fp_sc3(FP_NR_fcntl, fd, FP_F_SETFD, flags);
}

/* Keyed one-shot diagnostics: warn once per distinct/expanded condition set,
 * so {host} then {host,cloexec-clear-failed} both warn but repeats do not. */
static unsigned exec_diag_mask;
static void exec_diag(unsigned key, const char *msg) {
    static const char prefix[] = "fastproot: ";
    if (!key || (exec_diag_mask & key) == key) return;
    exec_diag_mask |= key;
    fp_sc3(FP_NR_write, 2, (long)prefix, (long)(sizeof(prefix) - 1));
    fp_sc3(FP_NR_write, 2, (long)msg, (long)fp_strlen(msg));
    fp_sc3(FP_NR_write, 2, (long)"\n", 1);
}

__attribute__((noinline))
static long exec_build_and_run(char *const argv[], char *const envp[],
                               int argc_orig, int envc_orig,
                               const char *exec_guest, const char *cur_vroot,
                               char *shebang_prefix[], int shebang_cnt, int consume_argv0,
                               const char *cwd_buf, int clear_cloexec_fd, FpScratch *s) {
    size_t ptrs_bytes = ((size_t)argc_orig + (size_t)envc_orig + 48) * sizeof(char *);
    size_t shebang_bytes = 0;
    for (int i = 0; i < shebang_cnt; i++)
        shebang_bytes += fp_strlen(shebang_prefix[i]) + 1;
    size_t exec_guest_len = fp_strlen(exec_guest) + 1;
    size_t cwd_len = fp_strlen(cwd_buf);
    size_t vroot_len = (cur_vroot[1] != '\0') ? fp_strlen(cur_vroot) : 0;
    size_t str_need = exec_guest_len + shebang_bytes + cwd_len + vroot_len
                      /* second exec path copy for __FP_EXE=, plus the
                       * FP_CFG_FD/FP_CFG_FILE/__FP_IDS entries and prefixes */
                      + exec_guest_len + fp_strlen(g_cfg_file) + 384;
    size_t blk_sz = (ptrs_bytes + str_need + 15) & ~(size_t)15;
    /* The block must live on the stack: execve() reads argv/envp after the
     * scratch slot is released (a slot could be reused by another thread
     * mid-exec). The cap keeps the SIGSYS handler inside a 32 KiB gsignal
     * altstack; guests with a smaller altstack dispatch on their own stack. */
    if (blk_sz > 16384) {
        fp_scratch_release(s);
        return -FP_E2BIG;
    }
    char blk[blk_sz];
    char **new_argv = (char **)(((uintptr_t)blk + 15) & ~(uintptr_t)15);
    size_t align_adj = (size_t)((char *)new_argv - blk);
    if (align_adj + ptrs_bytes + str_need > blk_sz) {
        fp_scratch_release(s);
        return -FP_E2BIG;
    }
    char **new_envp = new_argv + (argc_orig + 24);
    int ne_cap = envc_orig + 24;
    char *str_pool  = (char *)new_argv + ptrs_bytes;
    size_t pool_cap = blk_sz - align_adj - ptrs_bytes;
    size_t pool_off = 0;

    fp_memcpy(str_pool + pool_off, exec_guest, exec_guest_len);
    const char *exec_guest_copy = str_pool + pool_off;
    pool_off += exec_guest_len;

    for (int i = 0; i < shebang_cnt; i++) {
        size_t sl = fp_strlen(shebang_prefix[i]) + 1;
        fp_memcpy(str_pool + pool_off, shebang_prefix[i], sl);
        shebang_prefix[i] = str_pool + pool_off;
        pool_off += sl;
    }

    int na = 0;
    new_argv[na++] = g_cfg->loader_path;
    new_argv[na++] = (char *)exec_guest_copy;
    if (shebang_cnt > 0) {
        for (int i = 0; i < shebang_cnt; i++)
            new_argv[na++] = shebang_prefix[i];
        for (int i = consume_argv0; i < argc_orig; i++)
            new_argv[na++] = argv[i];
    } else if (argc_orig > 0) {
        for (int i = 0; i < argc_orig; i++)
            new_argv[na++] = argv[i];
    } else {
        new_argv[na++] = (char *)exec_guest_copy;
    }
    new_argv[na] = NULL;

    int ne = 0;
    if (envp) {
        for (int i = 0; envp[i]; i++) {
            if (fp_strncmp(envp[i], "__FP_EXE=", 9) == 0 ||
                fp_strncmp(envp[i], "__FP_CWD=", 9) == 0 ||
                fp_strncmp(envp[i], "__FP_ROOT=", 10) == 0 ||
                fp_strncmp(envp[i], "__FP_IDS=", 9) == 0 ||
                fp_strncmp(envp[i], "FP_CFG_FD=", 10) == 0 ||
                fp_strncmp(envp[i], "FP_CFG_FILE=", 12) == 0)
                continue;
            new_envp[ne++] = envp[i];
        }
    }

    int erc = 0;
    if (g_cfg_fd >= 0)
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "FP_CFG_FD=%d", g_cfg_fd);
    if (!erc && g_cfg_file[0])
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "FP_CFG_FILE=%s", g_cfg_file);
    if (!erc)
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_EXE=%s", exec_guest_copy);
    if (!erc)
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_CWD=%s", cwd_buf);
    if (!erc && cur_vroot[1] != '\0')
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_ROOT=%s", cur_vroot);
    if (!erc)
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_IDS=%u:%u:%u:%u:%u:%u",
                               g_state.uid, g_state.euid, g_state.suid,
                               g_state.gid, g_state.egid, g_state.sgid);
    if (erc < 0) {
        fp_scratch_release(s);
        return erc;
    }
    new_envp[ne] = NULL;

    /* The slot is not referenced by argv/envp: release it before execve so a
     * successful exec (which never returns) cannot leak it in a shared mm. */
    fp_scratch_release(s);
    /* AT_EMPTY_PATH descriptor spelling was chosen assuming this fd survives
     * the exec: clear FD_CLOEXEC only here, immediately before the exec, and
     * put it back if execve fails. Every earlier failure returned before this
     * point, so the guest never observes a mutated descriptor. */
    if (clear_cloexec_fd >= 0) {
        int cr = fd_cloexec_set(clear_cloexec_fd, 0);
        if (cr < 0) return cr;
    }
    long er = fp_sc3(FP_NR_execve, (long)g_cfg->loader_path, (long)new_argv, (long)new_envp);
    if (er < 0 && clear_cloexec_fd >= 0) {
        /* Do not hand the guest back a descriptor whose flags we changed. */
        if (fd_cloexec_set(clear_cloexec_fd, FP_FD_CLOEXEC) < 0) {
            exec_diag(16u, "execveat: restore-failed (fd flags unrecoverable)");
            return -FP_EACCES;
        }
    }
    return er;
}

long fp_exec_in_process(const char *user_path, char *const argv[], char *const envp[],
                        int dirfd, int flags) {
    FpScratch *s = fp_scratch_acquire();
    if (!s) return -FP_ENOMEM;

    int argc_orig = 0;
    while (argv && argv[argc_orig]) argc_orig++;
    int envc_orig = 0;
    while (envp && envp[envc_orig]) envc_orig++;

    char *arg_pool = s->stack_pad;
    size_t arg_pool_sz = sizeof(s->stack_pad);
    int clear_cloexec_fd = -1;
    if ((flags & FP_AT_EMPTY_PATH) && (!user_path || user_path[0] == '\0')) {
        /* execveat(fd, "", AT_EMPTY_PATH): no filename string exists, so the
         * descriptor's resolved guest path is the spelling to hand the
         * interpreter as argv[1]. If that path is a host path (detranslate
         * failed) or carries a -L /.fp.l2s.<pid>.<seq> backing name, use the
         * descriptor spelling instead. Deviation from native: when the fd is
         * FD_CLOEXEC, clear it (F_SETFD, 0) so exactly this one descriptor
         * survives the exec. Clearing is only *tested* here and undone at
         * once; the real clear happens in exec_build_and_run immediately
         * before execve and is reverted if that exec fails, so no failure
         * path leaves the guest's fd flags changed. */
        char fdlink[48];
        fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", dirfd);
        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)fdlink,
                        (long)s->scratch, FP_PATH_MAX - 1);
        if (n < 0) { fp_scratch_release(s); return n; }
        s->scratch[n] = '\0';
        int det = fp_detranslate_path(s->scratch, s->guest2);
        if (det < 0 || fp_strstr(s->guest2, "/.fp.l2s.") != NULL) {
            int fdst = (int)fp_sc3(FP_NR_fcntl, dirfd, FP_F_GETFD, 0);
            int fd_ok = (fdst >= 0 && !(fdst & FP_FD_CLOEXEC));
            if (fdst >= 0 && (fdst & FP_FD_CLOEXEC)) {
                /* Probe: can this fd stay open across exec? Undo immediately;
                 * the real clear is deferred to just before execve. If the
                 * undo fails the fd flags are unrecoverable: report it and do
                 * not use the /proc/self/fd spelling (fd_ok stays 0). */
                if (fp_sc3(FP_NR_fcntl, dirfd, FP_F_SETFD, 0) == 0) {
                    if (fd_cloexec_set(dirfd, FP_FD_CLOEXEC) == 0) {
                        clear_cloexec_fd = dirfd;
                        fd_ok = 1;
                    } else {
                        exec_diag(8u,
                            "execveat AT_EMPTY_PATH: probe-undo-failed (fd flags unrecoverable)");
                    }
                }
            }
            if (fd_ok) {
                int pn = fp_snprintf(s->guest2, FP_PATH_MAX, "/proc/self/fd/%d", dirfd);
                if (pn <= 0 || (size_t)pn >= FP_PATH_MAX) {
                    fp_scratch_release(s);
                    return -FP_ENAMETOOLONG;
                }
            } else {
                /* No safe spelling: resolved guest path only if it is neither
                 * a host path nor a shadow name; otherwise fail closed with a
                 * per-condition one-shot diagnostic. */
                int host = (det < 0);
                int shad = !host && fp_strstr(s->guest2, "/.fp.l2s.") != NULL;
                int cfail = (fdst >= 0) && ((fdst & FP_FD_CLOEXEC) != 0);
                if (host || shad) {
                    unsigned key = (host ? 1u : 0u) | (shad ? 2u : 0u) |
                                   (cfail ? 4u : 0u);
                    char msg[160];
                    int ml = fp_snprintf(msg, sizeof(msg),
                                         "execveat AT_EMPTY_PATH: refusing exec (%s%s%s)",
                                         host ? "host-path " : "",
                                         shad ? "shadow-name " : "",
                                         cfail ? "cloexec-clear-failed" : "");
                    if (ml > 0) exec_diag(key, msg);
                    fp_scratch_release(s);
                    return -FP_EACCES;
                }
            }
        }
        size_t glen = fp_strlen(s->guest2) + 1;
        if (glen >= arg_pool_sz) { fp_scratch_release(s); return -FP_ENAMETOOLONG; }
        fp_memcpy(s->stack_pad, s->guest2, glen);
        user_path = s->stack_pad;
        arg_pool = s->stack_pad + glen;
        arg_pool_sz -= glen;
        dirfd = FP_AT_FDCWD;
    }

    char *shebang_prefix[16];
    int shebang_cnt = 0;
    int consume_argv0 = 0;
    int search_path = (find_env_val(envp, "__FP_EXE") == NULL) && (g_state.guest_exe[0] == '\0');
    int rc = resolve_exec_target(user_path, dirfd, search_path, argv, envp,
                                 s->guest2, s->host2,
                                 !(flags & FP_AT_SYMLINK_NOFOLLOW),
                                 shebang_prefix, &shebang_cnt, &consume_argv0,
                                 arg_pool, arg_pool_sz, s);
    if (rc < 0) {
        fp_scratch_release(s);
        return rc;
    }

    fp_virtual_root_get(s->host2, FP_PATH_MAX);
    const char *cur_vroot = s->host2;
    const char *exec_guest = s->guest2;
    if (cur_vroot[1] != '\0') {
        size_t vl = fp_strlen(cur_vroot);
        if (fp_strncmp(exec_guest, cur_vroot, vl) == 0 &&
            (exec_guest[vl] == '/' || exec_guest[vl] == '\0'))
            exec_guest = (exec_guest[vl] == '\0') ? "/" : exec_guest + vl;
    }
    fp_cwd_get(s->scratch2, FP_PATH_MAX);
    return exec_build_and_run(argv, envp, argc_orig, envc_orig,
                              exec_guest, cur_vroot,
                              shebang_prefix, shebang_cnt, consume_argv0,
                              s->scratch2, clear_cloexec_fd, s);
}

typedef struct {
    uintptr_t load_bias;
    uintptr_t entry;
    uintptr_t phdr_vaddr;
    uintptr_t end_va;
    uint16_t  phent;
    uint16_t  phnum;
    char      interp[512];
    int       has_interp;
    Elf64_Ehdr ehdr_copy;
} LoadedElf;
static int map_elf_file(const char *host_path, LoadedElf *out) {
    fp_memset(out, 0, sizeof(*out));
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)host_path, FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (fd < 0) return (int)fd;

    Elf64_Ehdr eh;
    if (fp_sc3(FP_NR_read, fd, (long)&eh, sizeof(eh)) != sizeof(eh)) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }
    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
        eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_AARCH64 ||
        eh.e_phnum == 0 || eh.e_phnum > 64 || eh.e_phentsize != sizeof(Elf64_Phdr)) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }

    Elf64_Phdr ph[64];
    size_t ph_sz = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
    if (fp_sc4(FP_NR_pread64, fd, (long)ph, (long)ph_sz, (long)eh.e_phoff) != (long)ph_sz) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }

    /* A segment claiming more file bytes than the file has maps a hole past
     * EOF that faults on the first read (SIGBUS); reject such images. */
    unsigned char stbuf[256];
    if (fp_sc2(FP_NR_fstat, fd, (long)stbuf) != 0) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }
    uint64_t st_size = 0;
    fp_memcpy(&st_size, stbuf + 48, 8);   /* struct stat: st_size at byte 48 */

    uint64_t min_va = UINT64_MAX, max_va = 0;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type == PT_INTERP && ph[i].p_filesz > 0 && ph[i].p_filesz < sizeof(out->interp)) {
            long rn = fp_sc4(FP_NR_pread64, fd, (long)out->interp, (long)ph[i].p_filesz, (long)ph[i].p_offset);
            if (rn > 0 && rn == (long)ph[i].p_filesz) {
                out->interp[rn] = '\0';
                out->has_interp = 1;
            }
        }
        if (ph[i].p_type == PT_LOAD) {
            if (ph[i].p_filesz > 0 &&
                (ph[i].p_offset > st_size || ph[i].p_filesz > st_size - ph[i].p_offset)) {
                fp_sc1(FP_NR_close, fd);
                return -FP_ENOEXEC;
            }
            uint64_t s = ph[i].p_vaddr & ~(g_page_size - 1);
            uint64_t e = (ph[i].p_vaddr + ph[i].p_memsz + g_page_size - 1) & ~(g_page_size - 1);
            if (s < min_va) min_va = s;
            if (e > max_va) max_va = e;
        }
    }
    if (min_va >= max_va) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }

    size_t span = (size_t)(max_va - min_va);
    int is_pie = (eh.e_type == ET_DYN);
    uintptr_t req = is_pie ? 0 : (uintptr_t)min_va;
    int mflags = FP_MAP_PRIVATE | FP_MAP_ANONYMOUS | (is_pie ? 0 : FP_MAP_FIXED_NOREPLACE);

    long base_res = fp_sc6(FP_NR_mmap, (long)req, (long)span, FP_PROT_NONE, mflags, -1, 0);
    if (base_res < 0) {
        fp_sc1(FP_NR_close, fd);
        return (int)base_res;
    }
    uintptr_t bias = is_pie ? ((uintptr_t)base_res - (uintptr_t)min_va) : 0;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;

        int prot = 0;
        if (ph[i].p_flags & PF_R) prot |= FP_PROT_READ;
        if (ph[i].p_flags & PF_W) prot |= FP_PROT_WRITE;
        if (ph[i].p_flags & PF_X) prot |= FP_PROT_EXEC;

        uint64_t seg_start = ph[i].p_vaddr & ~(g_page_size - 1);
        uint64_t seg_off   = ph[i].p_offset & ~(g_page_size - 1);
        uint64_t file_end  = ph[i].p_vaddr + ph[i].p_filesz;
        uint64_t file_page_end = (file_end + g_page_size - 1) & ~(g_page_size - 1);
        uint64_t mem_end   = (ph[i].p_vaddr + ph[i].p_memsz + g_page_size - 1) & ~(g_page_size - 1);

        if (file_page_end > seg_start) {
            int map_prot = (ph[i].p_memsz > ph[i].p_filesz) ? (prot | FP_PROT_WRITE) : prot;
            long mp = fp_sc6(FP_NR_mmap, (long)(bias + seg_start),
                             (long)(file_page_end - seg_start),
                             map_prot, FP_MAP_PRIVATE | FP_MAP_FIXED, fd, (long)seg_off);
            if (mp < 0) {
                fp_sc1(FP_NR_close, fd);
                return (int)mp;
            }
            /* Zero BSS tail in last file page (required by glibc ld.so) */
            if (ph[i].p_memsz > ph[i].p_filesz && file_end < file_page_end) {
                fp_memset((void *)(bias + file_end), 0, (size_t)(file_page_end - file_end));
            }
            if (map_prot != prot) {
                fp_sc3(FP_NR_mprotect, (long)(bias + seg_start),
                       (long)(file_page_end - seg_start), prot);
            }
        }
        if (mem_end > file_page_end) {
            long bp = fp_sc6(FP_NR_mmap, (long)(bias + file_page_end),
                             (long)(mem_end - file_page_end),
                             prot, FP_MAP_PRIVATE | FP_MAP_ANONYMOUS | FP_MAP_FIXED, -1, 0);
            if (bp < 0) {
                fp_sc1(FP_NR_close, fd);
                return (int)bp;
            }
        }
    }

    fp_sc1(FP_NR_close, fd);

    out->load_bias = bias;
    out->entry = bias + eh.e_entry;
    out->phent = eh.e_phentsize;
    out->phnum = eh.e_phnum;
    out->end_va = bias + (uintptr_t)max_va;
    out->ehdr_copy = eh;
    /* Locate the mapped program headers through the LOAD that contains the
     * whole table (base + phdr_vaddr - e_phoff must stay inside that mapping). */
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        if (eh.e_phoff < ph[i].p_offset) continue;
        uint64_t doff = eh.e_phoff - ph[i].p_offset;
        if (doff > ph[i].p_filesz || ph_sz > ph[i].p_filesz - doff) continue;
        out->phdr_vaddr = bias + ph[i].p_vaddr + doff;
        break;
    }
    return 0;
}

static void self_relocate(uintptr_t load_bias, const Elf64_Dyn *dyn) {
    const Elf64_Rela *rela = NULL;
    size_t relasz = 0;
    for (size_t i = 0; dyn[i].d_tag != DT_NULL; i++) {
        if (dyn[i].d_tag == DT_RELA)
            rela = (const Elf64_Rela *)(load_bias + dyn[i].d_un.d_ptr);
        else if (dyn[i].d_tag == DT_RELASZ)
            relasz = dyn[i].d_un.d_val;
    }
    if (!rela || relasz == 0) return;
    size_t count = relasz / sizeof(Elf64_Rela);
    for (size_t i = 0; i < count; i++) {
        if (ELF64_R_TYPE(rela[i].r_info) == R_AARCH64_RELATIVE) {
            uint64_t *slot = (uint64_t *)(load_bias + rela[i].r_offset);
            *slot = (uint64_t)(load_bias + rela[i].r_addend);
        }
    }
}

static int load_config(char *const envp[]) {
    const char *fd_str = find_env_val(envp, "FP_CFG_FD");
    const char *file_str = find_env_val(envp, "FP_CFG_FILE");
    if (file_str && fp_strlen(file_str) < FP_PATH_MAX)
        fp_strcpy(g_cfg_file, file_str);

    long cfg_p = fp_sc6(FP_NR_mmap, 0, (long)sizeof(FpConfig),
                        FP_PROT_READ | FP_PROT_WRITE,
                        FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if (cfg_p < 0) return (int)cfg_p;
    FpConfig *cfg = (FpConfig *)cfg_p;

    long rd = -1;
    if (fd_str) {
        int cfd = (int)parse_dec(fd_str);
        if (cfd >= 0) {
            rd = fp_sc4(FP_NR_pread64, cfd, (long)cfg, sizeof(FpConfig), 0);
            if (rd == (long)sizeof(FpConfig) && cfg->magic == FP_MAGIC)
                g_cfg_fd = cfd;
        }
    }
    if (rd != (long)sizeof(FpConfig) && file_str) {
        long ffd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)file_str,
                          FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (ffd >= 0) {
            size_t got = 0;
            while (got < sizeof(FpConfig)) {
                long r = fp_sc3(FP_NR_read, ffd, (long)((char *)cfg + got),
                                (long)(sizeof(FpConfig) - got));
                if (r <= 0) break;
                got += (size_t)r;
            }
            fp_sc1(FP_NR_close, ffd);
            rd = (long)got;
        }
    }

    if (rd != (long)sizeof(FpConfig) || cfg->magic != FP_MAGIC ||
        cfg->version != FP_VERSION)
        return -FP_EINVAL;

    g_cfg = cfg;
    return 0;
}
static void init_proc_state(char *const envp[], const char *guest_target) {
    fp_memset(&g_state, 0, sizeof(g_state));
    g_state.dumpable = 1;

    const char *root_env = find_env_val(envp, "__FP_ROOT");
    if (root_env && root_env[0] == '/')
        fp_virtual_root_set(root_env);

    const char *exe_env = find_env_val(envp, "__FP_EXE");
    fp_strcpy(g_state.guest_exe, (exe_env && exe_env[0]) ? exe_env : guest_target);

    const char *cwd_env = find_env_val(envp, "__FP_CWD");
    if (cwd_env && cwd_env[0] == '/') {
        fp_strcpy(g_state.guest_cwd, cwd_env);
    } else {
        /* Detranslate kernel cwd */
        char host_cwd[FP_PATH_MAX];
        long n = fp_sc2(FP_NR_getcwd, (long)host_cwd, sizeof(host_cwd));
        if (n > 0 && fp_detranslate_path(host_cwd, g_state.guest_cwd) == 0) {
        } else {
            fp_strcpy(g_state.guest_cwd, "/");
        }
    }

    const char *ids_env = find_env_val(envp, "__FP_IDS");
    if (g_cfg->fake_id0) {
        if (ids_env && ids_env[0]) {
            /* Parse u:eu:su:g:eg:sg */
            uint32_t vals[6] = {0};
            const char *p = ids_env;
            for (int i = 0; i < 6 && *p; i++) {
                vals[i] = (uint32_t)parse_dec(p);
                const char *col = fp_strchr(p, ':');
                if (!col) break;
                p = col + 1;
            }
            g_state.uid = vals[0]; g_state.euid = g_state.fsuid = vals[1]; g_state.suid = vals[2];
            g_state.gid = vals[3]; g_state.egid = g_state.fsgid = vals[4]; g_state.sgid = vals[5];
        } else {
            g_state.uid = g_state.euid = g_state.suid = g_state.fsuid = g_cfg->target_uid;
            g_state.gid = g_state.egid = g_state.sgid = g_state.fsgid = g_cfg->target_gid;
        }
    } else {
        g_state.uid = g_state.euid = g_state.suid = g_state.fsuid = g_cfg->real_uid;
        g_state.gid = g_state.egid = g_state.sgid = g_state.fsgid = g_cfg->real_gid;
    }
}

void fp_loader_main(uintptr_t *orig_sp, uintptr_t self_bias, const Elf64_Dyn *self_dyn) {
    self_relocate(self_bias, self_dyn);

    int orig_argc = (int)orig_sp[0];
    char **orig_argv = (char **)&orig_sp[1];
    char **orig_envp = orig_argv + orig_argc + 1;

    Elf64_auxv_t *orig_auxv = (Elf64_auxv_t *)orig_envp;
    while (*(uint64_t *)orig_auxv != 0) orig_auxv = (Elf64_auxv_t *)((uint64_t *)orig_auxv + 1);
    orig_auxv = (Elf64_auxv_t *)((uint64_t *)orig_auxv + 1);

    for (Elf64_auxv_t *a = orig_auxv; a->a_type != AT_NULL; a++) {
        if (a->a_type == AT_PAGESZ && a->a_un.a_val >= 4096)
            g_page_size = a->a_un.a_val;
    }

    /* 1. Map gate page at FP_GATE_ADDR (allow-listed in BPF for bootstrap) */
    long gp = fp_raw_sc6(FP_NR_mmap, (long)FP_GATE_ADDR, (long)g_page_size,
                         FP_PROT_READ | FP_PROT_WRITE,
                         FP_MAP_PRIVATE | FP_MAP_ANONYMOUS | FP_MAP_FIXED_NOREPLACE,
                         -1, 0);
    if (gp != (long)FP_GATE_ADDR)
        fp_raw_sc6(FP_NR_exit_group, 126, 0, 0, 0, 0, 0);
    {
        size_t gate_len = (size_t)(fp_gate_code_end - fp_gate_code);
        fp_memcpy((void *)gp, fp_gate_code, gate_len);
        *(uint64_t *)((char *)gp + FP_GATE_DISPATCH_OFF + 8) =
            (uint64_t)(uintptr_t)fp_preload_dispatch;
        __builtin___clear_cache((char *)gp, (char *)gp + gate_len);
        if (fp_raw_sc6(FP_NR_mprotect, (long)FP_GATE_ADDR, (long)g_page_size,
                       FP_PROT_READ | FP_PROT_EXEC, 0, 0, 0) != 0)
            fp_raw_sc6(FP_NR_exit_group, 126, 0, 0, 0, 0, 0);
        g_fp_gate = (fp_gate_t)FP_GATE_ADDR;
        g_gate_addr = FP_GATE_ADDR;
    }

    /* 2. Arm SIGSYS handler through the gate */
    fp_trap_init();

    if (fp_scratch_init() < 0 || load_config(orig_envp) < 0) {
        fp_sc1(FP_NR_exit_group, 126);
    }

    /* Measure the host's syscall surface before any guest code runs; the
     * translation layer routes emulation/fallback from this table. */
    fp_features_probe();
    if (g_cfg->verbose) fp_features_dump();

    if (orig_argc < 3) {
        fp_sc1(FP_NR_exit_group, 127);
    }

    /* orig_argv: [0]=loader, [1]=guest_target, [2..]=guest_argv[0..] */
    const char *raw_target = orig_argv[1];
    char **raw_argv = &orig_argv[2];

    init_proc_state(orig_envp, raw_target);

    FpScratch *s = fp_scratch_acquire();
    if (!s) fp_sc1(FP_NR_exit_group, 126);

    long pool_p = fp_sc6(FP_NR_mmap, 0, 16384, FP_PROT_READ | FP_PROT_WRITE,
                         FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if (pool_p < 0) fp_sc1(FP_NR_exit_group, 126);
    char *shebang_pool = (char *)pool_p;

    char host_target[FP_PATH_MAX];
    char canon_guest[FP_PATH_MAX];
    char *shebang_prefix[16];
    int shebang_cnt = 0;
    int consume_argv0 = 0;
    int search_path = (find_env_val(orig_envp, "__FP_EXE") == NULL);
    int rc = resolve_exec_target(raw_target, FP_AT_FDCWD, search_path, raw_argv, orig_envp,
                                 canon_guest, host_target, 1,
                                 shebang_prefix, &shebang_cnt, &consume_argv0,
                                 shebang_pool, 16384, s);
    if (rc < 0) {
        fp_exec_fail("cannot execute", raw_target, -rc);
    }

    int raw_argc = orig_argc - 2;
    size_t argv_blk_sz = ((size_t)raw_argc + (size_t)shebang_cnt + 4) * sizeof(char *);
    long argv_blk = fp_sc6(FP_NR_mmap, 0, (long)argv_blk_sz, FP_PROT_READ | FP_PROT_WRITE,
                           FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if (argv_blk < 0) fp_sc1(FP_NR_exit_group, 126);
    char **guest_argv = (char **)argv_blk;
    int guest_argc = 0;
    if (shebang_cnt > 0) {
        for (int i = 0; i < shebang_cnt; i++)
            guest_argv[guest_argc++] = shebang_prefix[i];
        for (int i = consume_argv0; i < raw_argc; i++)
            guest_argv[guest_argc++] = raw_argv[i];
    } else {
        for (int i = 0; i < raw_argc; i++)
            guest_argv[guest_argc++] = raw_argv[i];
    }
    guest_argv[guest_argc] = NULL;
    fp_strcpy(g_state.guest_exe, canon_guest);

    LoadedElf main_elf, interp_elf;
    long map_rc = map_elf_file(host_target, &main_elf);
    if (map_rc < 0) {
        fp_exec_fail("cannot load guest binary", host_target, -map_rc);
    }

    uintptr_t entry_pc = main_elf.entry;
    uintptr_t interp_base = 0;

    if (main_elf.has_interp) {
        char host_interp[FP_PATH_MAX];
        char guest_interp[FP_PATH_MAX];
        long tr_rc = fp_translate_path(FP_AT_FDCWD, main_elf.interp, 1, host_interp,
                                        guest_interp, NULL, s);
        if (tr_rc < 0) {
            fp_exec_fail("cannot resolve interpreter", main_elf.interp, -tr_rc);
        }
        long ir_rc = map_elf_file(host_interp, &interp_elf);
        if (ir_rc < 0) {
            fp_exec_fail("cannot load interpreter", guest_interp, -ir_rc);
        }
        interp_base = interp_elf.load_bias;
        entry_pc = interp_elf.entry;
        if (g_cfg->svc_patch && interp_elf.phdr_vaddr >= interp_elf.ehdr_copy.e_phoff)
            fp_svc_patch_elf(interp_elf.load_bias,
                             (void *)interp_elf.phdr_vaddr - interp_elf.ehdr_copy.e_phoff,
                             host_interp, interp_elf.end_va);
    }

    if (g_cfg->svc_patch && main_elf.phdr_vaddr >= main_elf.ehdr_copy.e_phoff) {
        uintptr_t main_hdr_base = main_elf.load_bias;
        const Elf64_Ehdr *eh_mapped = (const Elf64_Ehdr *)(main_elf.phdr_vaddr - main_elf.ehdr_copy.e_phoff);
        if (eh_mapped->e_ident[0] == 0x7f && eh_mapped->e_ident[1] == 'E')
            fp_svc_patch_elf(main_hdr_base, eh_mapped, host_target, main_elf.end_va);
    }
    fp_scratch_release(s);

    /* Place guest stack on the real kernel [stack] VMA safely below loader frames */
    uintptr_t sp_top = ((uintptr_t)orig_sp - 65536ULL) & ~15ULL;
    /* Place AT_EXECFN string at top of stack (guest view: chroot prefix stripped) */
    char execfn_guest[FP_PATH_MAX];
    fp_vroot_strip(canon_guest, execfn_guest, sizeof(execfn_guest));
    size_t fn_len = fp_strlen(execfn_guest) + 1;
    sp_top -= fn_len;
    char *execfn_ptr = (char *)sp_top;
    fp_memcpy(execfn_ptr, execfn_guest, fn_len);
    sp_top &= ~15ULL;

    /* Build clean guest envp (strip internal __FP_* / FP_CFG_*) and route Tier A LD_PRELOAD */
    int preload_abi = main_elf.has_interp &&
        (fp_strstr(main_elf.interp, "ld-linux-aarch64") != NULL ||
         fp_strstr(main_elf.interp, "ld-musl-aarch64") != NULL);
    int want_preload = preload_abi && g_cfg->use_preload && g_cfg->preload_path[0];

    int envc = 0;
    while (orig_envp[envc]) envc++;
    long env_blk = fp_sc6(FP_NR_mmap, 0, (long)((size_t)(envc + 4) * sizeof(char *)),
                          FP_PROT_READ | FP_PROT_WRITE, FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    char **guest_envp = (env_blk > 0) ? (char **)env_blk : orig_envp;
    int guest_envc = 0;
    int injected_preload = 0;

    if (env_blk > 0) {
        for (int i = 0; i < envc; i++) {
            const char *ev = orig_envp[i];
            if (fp_strncmp(ev, "__FP_EXE=", 9) == 0 ||
                fp_strncmp(ev, "__FP_CWD=", 9) == 0 ||
                fp_strncmp(ev, "__FP_ROOT=", 10) == 0 ||
                fp_strncmp(ev, "__FP_IDS=", 9) == 0 ||
                fp_strncmp(ev, "FP_CFG_FD=", 10) == 0 ||
                fp_strncmp(ev, "FP_CFG_FILE=", 12) == 0)
                continue;
            if (fp_strncmp(ev, "LD_PRELOAD=", 11) == 0) {
                const char *val = ev + 11;
                size_t pglen = fp_strlen(FP_PRELOAD_GUEST_PATH);
                if (want_preload) {
                    injected_preload = 1;
                    if (preload_has_entry(val, FP_PRELOAD_GUEST_PATH)) {
                        guest_envp[guest_envc++] = orig_envp[i];
                    } else if (val[0]) {
                        size_t need = 11 + pglen + 1 + fp_strlen(val) + 1;
                        sp_top -= need;
                        char *nb = (char *)sp_top;
                        fp_snprintf(nb, need, "LD_PRELOAD=%s:%s", FP_PRELOAD_GUEST_PATH, val);
                        guest_envp[guest_envc++] = nb;
                    } else {
                        const char *lit = "LD_PRELOAD=" FP_PRELOAD_GUEST_PATH;
                        size_t need = fp_strlen(lit) + 1;
                        sp_top -= need;
                        fp_memcpy((void *)sp_top, lit, need);
                        guest_envp[guest_envc++] = (char *)sp_top;
                    }
                } else {
                    size_t need = 11 + fp_strlen(val) + 1;
                    sp_top -= need;
                    char *nb = (char *)sp_top;
                    fp_memcpy(nb, "LD_PRELOAD=", 11);
                    int removed = strip_preload_entries(val, nb + 11, need - 11);
                    if (removed == 0) {
                        sp_top += need;
                        guest_envp[guest_envc++] = orig_envp[i];
                    } else if (nb[11] == '\0') {
                        sp_top += need;   /* variable held only our entry */
                    } else {
                        guest_envp[guest_envc++] = nb;
                    }
                }
                continue;
            }
            guest_envp[guest_envc++] = orig_envp[i];
        }
        if (want_preload && !injected_preload) {
            const char *lit = "LD_PRELOAD=" FP_PRELOAD_GUEST_PATH;
            size_t need = fp_strlen(lit) + 1;
            sp_top -= need;
            fp_memcpy((void *)sp_top, lit, need);
            guest_envp[guest_envc++] = (char *)sp_top;
        }
        guest_envp[guest_envc] = NULL;
        sp_top &= ~15ULL;
    } else {
        guest_envc = envc;
    }

    Elf64_auxv_t new_auxv[40];
    int naux = 0;
    int seen_phdr = 0, seen_phent = 0, seen_phnum = 0, seen_entry = 0, seen_base = 0, seen_execfn = 0;
    for (Elf64_auxv_t *a = orig_auxv; a->a_type != AT_NULL && naux < 32; a++) {
        Elf64_auxv_t item = *a;
        switch (item.a_type) {
        case AT_PHDR:   item.a_un.a_val = main_elf.phdr_vaddr; seen_phdr = 1; break;
        case AT_PHENT:  item.a_un.a_val = main_elf.phent; seen_phent = 1; break;
        case AT_PHNUM:  item.a_un.a_val = main_elf.phnum; seen_phnum = 1; break;
        case AT_ENTRY:  item.a_un.a_val = main_elf.entry; seen_entry = 1; break;
        case AT_BASE:   item.a_un.a_val = interp_base; seen_base = 1; break;
        case AT_EXECFN: item.a_un.a_val = (uint64_t)(uintptr_t)execfn_ptr; seen_execfn = 1; break;
        case AT_UID: case AT_EUID:
            if (g_cfg->fake_id0) item.a_un.a_val = g_cfg->target_uid;
            break;
        case AT_GID: case AT_EGID:
            if (g_cfg->fake_id0) item.a_un.a_val = g_cfg->target_gid;
            break;
        case AT_SECURE:
            item.a_un.a_val = 0;
            break;
        }
        new_auxv[naux++] = item;
    }
    if (!seen_phdr)   new_auxv[naux++] = (Elf64_auxv_t){ AT_PHDR,   { main_elf.phdr_vaddr } };
    if (!seen_phent)  new_auxv[naux++] = (Elf64_auxv_t){ AT_PHENT,  { main_elf.phent } };
    if (!seen_phnum)  new_auxv[naux++] = (Elf64_auxv_t){ AT_PHNUM,  { main_elf.phnum } };
    if (!seen_entry)  new_auxv[naux++] = (Elf64_auxv_t){ AT_ENTRY,  { main_elf.entry } };
    if (!seen_base)   new_auxv[naux++] = (Elf64_auxv_t){ AT_BASE,   { interp_base } };
    if (!seen_execfn) new_auxv[naux++] = (Elf64_auxv_t){ AT_EXECFN, { (uint64_t)(uintptr_t)execfn_ptr } };
    new_auxv[naux++] = (Elf64_auxv_t){ AT_NULL, { 0 } };

    size_t total_words = 1 + (size_t)guest_argc + 1 + (size_t)guest_envc + 1 + (size_t)naux * 2;
    uintptr_t guest_sp = (sp_top - total_words * 8) & ~15ULL;
    uint64_t *stk = (uint64_t *)guest_sp;
    size_t w = 0;
    stk[w++] = (uint64_t)guest_argc;
    for (int i = 0; i < guest_argc; i++) stk[w++] = (uint64_t)(uintptr_t)guest_argv[i];
    stk[w++] = 0;
    for (int i = 0; i < guest_envc; i++) stk[w++] = (uint64_t)(uintptr_t)guest_envp[i];
    stk[w++] = 0;
    for (int i = 0; i < naux; i++) {
        stk[w++] = new_auxv[i].a_type;
        stk[w++] = new_auxv[i].a_un.a_val;
    }

    /* Update comm name from guest basename */
    const char *bname = fp_strrchr(canon_guest, '/');
    bname = bname ? bname + 1 : canon_guest;
    char comm[16];
    fp_memset(comm, 0, sizeof(comm));
    fp_memcpy(comm, bname, fp_strnlen(bname, 15));
    fp_sc2(FP_NR_prctl, FP_PR_SET_NAME, (long)comm);

    fp_jump_to_guest((uint64_t)entry_pc, (uint64_t)guest_sp);
}
