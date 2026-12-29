#include "fp_runtime.h"
#include <elf.h>
#include "fp_icache.h"
#include "fp_limits.h"
#include "fp_diag.h"

/* Gate layout anchors from loader_entry.S: the dispatch slot pointer
 * lives at FP_GATE_DISPATCH_OFF and the clone trampoline entry at
 * FP_GATE_CLONE_OFF inside fp_gate_code.  Verified at gate mapping
 * time in fp_loader_main (addresses are not ICEs for _Static_assert). */
extern char fp_gate_dispatch_slot[];
extern char fp_gate_clone_entry[];

extern uintptr_t fp_guest_argv_addr;
extern uintptr_t fp_guest_envp_addr;
extern uintptr_t fp_guest_auxv_addr;
extern uint32_t fp_guest_argc;
extern uint32_t fp_guest_envc;
extern uint32_t fp_guest_auxv_words;

void __clear_cache(void *start, void *end) { fp_icache_flush(start, end); }

/* Pre-gate syscall fallback before FP_GATE_ADDR is mapped */
static long bootstrap_gate(long a0, long a1, long a2, long a3, long a4, long a5, long nr) {
    return fp_raw_sc6(nr, a0, a1, a2, a3, a4, a5);
}

fp_gate_t g_fp_gate = bootstrap_gate;
static int g_cfg_fd = -1;
static char g_cfg_file[FP_PATH_MAX];
/* --wx-so-fallback arrives as __FP_WXSO=1 (no FpConfig/ABI change):
 * shared objects loaded through map_elf_fd use anonymous copy mappings so
 * SELinux execmod never sees a file-backed executable mapping. */
static int g_wx_so_fallback;
static int fp_vsnprintf(char *buf, size_t size, const char *fmt, va_list ap) {
    if (size == 0) return 0;
    size_t pos = 0;
    #define PUTC(ch) do { if (pos + 1 < size) buf[pos] = (ch); pos++; } while (0)
    for (; *fmt; fmt++) {
        if (*fmt != '%') { PUTC(*fmt); continue; }
        fmt++;
        int zero_pad = 0, left_justify = 0;
        while (*fmt == '0' || *fmt == '-' || *fmt == '+' || *fmt == ' ' ||
               *fmt == '#') {
            if (*fmt == '0') zero_pad = 1;
            else if (*fmt == '-') left_justify = 1;
            fmt++;
        }
        int width = 0;
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (*fmt - '0');
            fmt++;
        }
        if (*fmt == '.') {
            fmt++;
            while (*fmt >= '0' && *fmt <= '9') fmt++;
        }
        if (*fmt == '\0') break;
        int is_long = 0;
        if (*fmt == 'l') { is_long = 1; fmt++; if (*fmt == 'l') fmt++; }
        else if (*fmt == 'z') { is_long = 1; fmt++; }
        if (*fmt == '\0') break;
        if (*fmt == 's') {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            int slen = 0;
            while (s[slen]) slen++;
            int pad = width > slen ? width - slen : 0;
            if (!left_justify) while (pad-- > 0) PUTC(' ');
            while (*s) { PUTC(*s++); }
            if (left_justify) while (pad-- > 0) PUTC(' ');
        } else if (*fmt == 'd' || *fmt == 'u' || *fmt == 'x' || *fmt == 'p') {
            int is_neg = 0;
            unsigned long v;
            int base = (*fmt == 'x' || *fmt == 'p') ? 16 : 10;
            int prefix_len = 0;
            if (*fmt == 'p') {
                prefix_len = 2;
                v = (unsigned long)(uintptr_t)va_arg(ap, void *);
            } else if (*fmt == 'd') {
                long sv = is_long ? va_arg(ap, long) : (long)va_arg(ap, int);
                if (sv < 0) { is_neg = 1; v = (unsigned long)(-(sv + 1)) + 1ULL; }
                else v = (unsigned long)sv;
                prefix_len = is_neg;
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
            int total = prefix_len + n;
            int pad = width > total ? width - total : 0;
            if (!left_justify && !zero_pad) while (pad-- > 0) PUTC(' ');
            if (prefix_len) {
                if (is_neg) PUTC('-');
                else if (*fmt == 'p') { PUTC('0'); PUTC('x'); }
            }
            if (!left_justify && zero_pad) while (pad-- > 0) PUTC('0');
            while (n > 0) PUTC(tmp[--n]);
            if (left_justify) while (pad-- > 0) PUTC(' ');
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
    /* Piecewise writes: no 4 KiB stack buffer for a fatal diagnostic. */
    fp_sc3(FP_NR_write, 2, (long)"fastproot: ", 11);
    fp_sc3(FP_NR_write, 2, (long)what, (long)fp_strlen(what));
    fp_sc3(FP_NR_write, 2, (long)" '", 2);
    fp_sc3(FP_NR_write, 2, (long)path, (long)fp_strlen(path));
    if (err) {
        const char *es = fp_err_str(err);
        fp_sc3(FP_NR_write, 2, (long)"': ", 3);
        fp_sc3(FP_NR_write, 2, (long)es, (long)fp_strlen(es));
    } else {
        fp_sc3(FP_NR_write, 2, (long)"'", 1);
    }
    fp_sc3(FP_NR_write, 2, (long)"\n", 1);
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

static uint64_t parse_hex(const char *s) {
    uint64_t v = 0;
    while (*s) {
        int c = *s++;
        if (c >= '0' && c <= '9') v = (v << 4) | (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (v << 4) | (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (v << 4) | (uint64_t)(c - 'A' + 10);
        else break;
    }
    return v;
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
/* Parse a __FP_FEATS hex mask: 1..8 hex digits and nothing else, with no
 * bits beyond FP_FEAT_COUNT. Returns 1 on success. */
static int parse_feats_hex(const char *s, uint32_t *out) {
    if (!s || !*s) return 0;
    uint64_t v = 0;
    int digits = 0;
    for (; *s; s++) {
        int c = *s, d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return 0;
        if (++digits > 8) return 0;
        v = (v << 4) | (uint64_t)d;
    }
    if (v >> FP_FEAT_COUNT) return 0;
    *out = (uint32_t)v;
    return 1;
}

static int g_diag_enabled;
static int g_diag_json;
static int g_diag_ready;
static char g_diag_file[FP_PATH_MAX];

__attribute__((used)) void fp_diag_init(char *const *envp) {
    const char *v = NULL, *j = NULL;
    if (envp) {
        v = find_env_val((char *const *)envp, "FASTPROOT_DEBUG");
        j = find_env_val((char *const *)envp, "FASTPROOT_DIAG");
    }
    g_diag_enabled = v && v[0] && !(v[0] == '0' && v[1] == '\0');
    g_diag_json = j && fp_strcmp(j, "json") == 0;
    if (envp) {
        const char *f = find_env_val((char *const *)envp, "FASTPROOT_DIAG_FILE");
        if (f && f[0]) {
            size_t n = fp_strlen(f);
            if (n < sizeof(g_diag_file)) fp_memcpy(g_diag_file, f, n + 1);
        }
    }
    g_diag_ready = 1;
}

int fp_diag_enabled(void) {
    return g_diag_ready && g_diag_enabled;
}

static void diag_write(const char *key, const char *detail) {
    char line[320];
    if (g_diag_json) {
        char esc[192];
        size_t o = 0;
        for (const char *p = detail ? detail : ""; *p && o + 8 < sizeof(esc); p++) {
            unsigned char c = (unsigned char)*p;
            if (c == '"' || c == '\\') esc[o++] = '\\';
            if (c < 0x20) {
                static const char hex[] = "0123456789abcdef";
                esc[o++] = '\\'; esc[o++] = 'u'; esc[o++] = '0'; esc[o++] = '0';
                esc[o++] = hex[c >> 4]; esc[o++] = hex[c & 15];
                continue;
            }
            esc[o++] = (char)c;
        }
        esc[o] = '\0';
        fp_snprintf(line, sizeof(line),
                    "{\"fastproot\":\"diag\",\"key\":\"%s\",\"detail\":\"%s\"}\n",
                    key, esc);
    } else {
        fp_snprintf(line, sizeof(line), "fastproot: %s: %s\n",
                    key, detail ? detail : "");
    }
    int n = (int)fp_strlen(line);
    if (n > 0) fp_sc3(FP_NR_write, 2, (long)line, (long)n);
}

static __attribute__((noinline)) void diag_trap_emit(long nr, long ret) {
    char line[96];
    int n = fp_snprintf(line, sizeof(line),
                        "{\"fastproot\":\"trap\",\"nr\":%ld,\"ret\":%ld}\n", nr, ret);
    if (n <= 0) return;
    int fd = 2;
    int owned = 0;
    if (g_diag_file[0]) {
        fd = (int)fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)g_diag_file,
                         FP_O_WRONLY | FP_O_CREAT | FP_O_APPEND | FP_O_CLOEXEC, 0600);
        if (fd < 0) return;
        owned = 1;
    }
    fp_sc3(FP_NR_write, fd, (long)line, (long)n);
    if (owned) fp_sc1(FP_NR_close, fd);
}

void fp_diag_trap(long nr, long ret) {
    if (!g_diag_file[0] && !fp_diag_enabled())
        return;
    diag_trap_emit(nr, ret);
}

void fp_diag_fatal(const char *key, const char *detail) {
    diag_write(key, detail);
}

void fp_diag_debug(const char *key, const char *detail) {
    if (fp_diag_enabled()) diag_write(key, detail);
}

/* Unified fallback (fp_copy_guest_safe): process_vm_readv while allowed,
 * maps-validated direct copy under a guest filter, memfd last resort.
 * Same 0/-errno contract callers here already expect. */
static int guest_read_mem(void *dst, uintptr_t src, size_t len) {
    return (int)fp_copy_guest_safe(dst, (const void *)src, len, 0);
}

static int guest_string_check(uintptr_t ptr, size_t *len_out,
                              char *chunk, size_t chunk_sz) {
    size_t total = 0;
    size_t pagesz = g_page_size ? (size_t)g_page_size : 4096;
    while (total < (1U << 20)) {
        /* Caller-supplied scratch buffer (FpScratch field): a static
         * would race between concurrent execve calls on two threads
         * (and signal re-entry), corrupting the length scan. */
        size_t off = (ptr + total) & (pagesz - 1);
        size_t page_rem = pagesz - off;
        size_t want = page_rem < chunk_sz ? page_rem : chunk_sz;
        if (guest_read_mem(chunk, ptr + total, want) != 0)
            return -FP_EFAULT;
        for (size_t i = 0; i < want; i++)
            if (chunk[i] == '\0') {
                *len_out = total + i;
                return 0;
            }
        total += want;
    }
    return -FP_E2BIG;
}

static int guest_vector_check(uintptr_t vec, char *chunk, size_t chunk_sz,
                              int prefix_only) {
    if (!vec) return 0;
    size_t pagesz = g_page_size ? (size_t)g_page_size : 4096;
    uintptr_t ptrs[64];
    for (size_t i = 0; i < 131072; ) {
        uintptr_t slot = vec + i * sizeof(uintptr_t);
        if (slot < vec) return -FP_EFAULT;
        size_t off = (size_t)(slot & (pagesz - 1));
        size_t page_rem = pagesz - off;
        size_t batch = 64;
        if (page_rem < sizeof(uintptr_t)) {
            /* One unaligned slot straddling the page end: read it alone;
             * the kernel copy validates both pages. */
            batch = 1;
        } else {
            size_t fit = page_rem / sizeof(uintptr_t);
            if (batch > fit) batch = fit;
            if (batch > 131072 - i) batch = 131072 - i;
        }
        if (guest_read_mem(ptrs, slot, batch * sizeof(uintptr_t)) != 0)
            return -FP_EFAULT;
        for (size_t j = 0; j < batch; j++) {
            uintptr_t sp = ptrs[j];
            if (!sp) return 0;
            if (prefix_only) {
                /* find_env_val/exec_build_and_run inspect only internal
                 * markers and LD_PRELOAD= prefixes (<= 16 bytes); avoid
                 * scanning megabyte-sized environment values fully. */
                size_t total = 0;
                int done = 0;
                while (total < 16 && !done) {
                    uintptr_t a = sp + total;
                    if (a < sp) return -FP_EFAULT;
                    size_t poff = (size_t)(a & (pagesz - 1));
                    size_t want = pagesz - poff;
                    if (want > 16 - total) want = 16 - total;
                    if (guest_read_mem(chunk, a, want) != 0)
                        return -FP_EFAULT;
                    for (size_t k = 0; k < want; k++)
                        if (chunk[k] == '\0') { done = 1; break; }
                    total += want;
                }
            } else {
                size_t slen = 0;
                int rc = guest_string_check(sp, &slen, chunk, chunk_sz);
                if (rc < 0) return rc;
            }
        }
        i += batch;
    }
    return -FP_E2BIG;
}

/* Path execute check shared by exec resolution.  Under Android targetSdk >= 29
 * SELinux can deny faccessat(X_OK) with EACCES even when the execute bits are
 * set; --wx-so-fallback trusts those mode bits for loader-mapped images. */
static int elf_path_exec_ok(const char *host, const struct fp_stat *st) {
    long r = fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)host, 1 /* X_OK */);
    if (r == 0) return 1;
    if (r == -FP_EACCES && g_wx_so_fallback && st && (st->st_mode & 0111))
        return 1;
    return 0;
}

/* Validate the ELF header, program headers and a present PT_INTERP before we
 * exec the loader.  A malformed executable or a missing interpreter must make
 * execve() return ENOEXEC/ENOENT rather than killing a loader child with 127. */
static int validate_elf_fd(long fd, FpScratch *s) {
    struct fp_stat fst;
    if (fp_sc2(FP_NR_fstat, fd, (long)&fst) != 0)
        return -FP_ENOEXEC;
    /* execveat(AT_EMPTY_PATH)/fexecve on a directory or a descriptor
     * without execute permission fails EACCES in the kernel; check
     * before parsing any ELF bytes. */
    if (!FP_S_ISREG(fst.st_mode))
        return -FP_EACCES;
    /* No execute bit anywhere: EACCES for every caller, root included
     * (kernel MAY_EXEC semantics), decided from fstat alone so exec
     * does not depend on /proc being mounted. */
    if ((fst.st_mode & 0111) == 0)
        return -FP_EACCES;
    {
        char fdlink[48];
        fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%ld", fd);
        long fr = fp_sc3(FP_NR_faccessat, FP_AT_FDCWD, (long)fdlink, 1 /* X_OK */);
        if (fr != 0) {
            /* /proc/self/fd missing or SELinux-denied (ENOENT/ENOTDIR/
             * EACCES): fall back to the mode-bit ownership check
             * against our real ids instead of failing every exec.
             * A genuine denial lands here too, where the mode check
             * reproduces its verdict per owner/group/other class. */
            uint32_t mode = (uint32_t)fst.st_mode;
            int ok;
            if (fr != -FP_ENOENT && fr != -FP_ENOTDIR && fr != -FP_EACCES)
                return -FP_EACCES;
            if (g_cfg && g_cfg->real_uid == 0)
                ok = 1; /* any execute bit (checked above) suffices */
            else if (g_cfg && fst.st_uid == g_cfg->real_uid)
                ok = (mode & 0100) != 0;
            else if (g_cfg && fst.st_gid == g_cfg->real_gid)
                ok = (mode & 0010) != 0;
            else
                ok = (mode & 0001) != 0;
            if (!ok)
                return -FP_EACCES;
        }
    }
    Elf64_Ehdr eh;
    if (fp_sc4(FP_NR_pread64, fd, (long)&eh, sizeof(eh), 0) != (long)sizeof(eh))
        return -FP_ENOEXEC;
    if (eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        eh.e_machine != EM_AARCH64 ||
        (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
        eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 ||
        eh.e_phnum > 64)
        return -FP_ENOEXEC;
    uint64_t phoff = eh.e_phoff;
    uint64_t phbytes = (uint64_t)eh.e_phnum * sizeof(Elf64_Phdr);
    if (phoff > (uint64_t)fst.st_size || phbytes > (uint64_t)fst.st_size - phoff)
        return -FP_ENOEXEC;
    if (phbytes > FP_PATH_MAX) return -FP_ENOEXEC;
    /* Whole table in one pread into s->scratch (at most 64*56 = 3584 B);
     * a short read falls back to a bounded per-entry pread loop. */
    Elf64_Phdr *phdrs = (Elf64_Phdr *)s->scratch;
    if (fp_sc4(FP_NR_pread64, fd, (long)phdrs, (long)phbytes, (long)phoff) != (long)phbytes) {
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            uint64_t off = phoff + (uint64_t)i * sizeof(Elf64_Phdr);
            if (fp_sc4(FP_NR_pread64, fd, (long)&phdrs[i], sizeof(Elf64_Phdr),
                       (long)off) != (long)sizeof(Elf64_Phdr))
                return -FP_ENOEXEC;
        }
    }
    int have_load = 0;
    int have_interp = 0;
    uint64_t interp_off = 0, interp_sz = 0;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph = phdrs[i];
        if (ph.p_type == PT_LOAD) {
            /* BSS-only segments (p_filesz==0) may carry a page-aligned
             * p_offset past EOF; the kernel accepts them, so only
             * bounds-check the offset when file bytes are mapped. */
            if (ph.p_filesz > ph.p_memsz ||
                ph.p_memsz > UINT64_MAX - ph.p_vaddr ||
                ph.p_vaddr + ph.p_memsz > UINT64_MAX - (uint64_t)(g_page_size - 1))
                return -FP_ENOEXEC;
            if (ph.p_filesz > 0 &&
                (ph.p_offset > (uint64_t)fst.st_size ||
                 ph.p_filesz > (uint64_t)fst.st_size - ph.p_offset))
                return -FP_ENOEXEC;
            have_load = 1;
        } else if (ph.p_type == PT_INTERP) {
            if (ph.p_filesz == 0 || ph.p_filesz >= FP_PATH_MAX ||
                ph.p_offset > (uint64_t)fst.st_size ||
                ph.p_filesz > (uint64_t)fst.st_size - ph.p_offset)
                return -FP_ENOEXEC;
            interp_off = ph.p_offset;
            interp_sz = ph.p_filesz;
            have_interp = 1;
        }
    }
    if (!have_load) return -FP_ENOEXEC;
    if (have_interp) {
        /* Interpreter checks run after the phdr scan: fp_translate_path
         * borrows s->scratch, which holds the table above.  These buffers
         * live in FpScratch, not the loader stack: posix_spawn children may
         * run the loader on a deliberately small stack. */
        char *interp = s->xhost1;
        char *ih = s->xguest1;
        if (fp_sc4(FP_NR_pread64, fd, (long)interp, (long)interp_sz,
                   (long)interp_off) != (long)interp_sz)
            return -FP_ENOEXEC;
        interp[interp_sz] = '\0';
        if (interp[0] == '\0' || fp_strchr(interp, '\0') != interp + interp_sz - 1)
            return -FP_ENOEXEC;
        int tr = fp_translate_path(FP_AT_FDCWD, interp, 1, ih, NULL, NULL, s);
        if (tr < 0) return tr;
        struct fp_stat ist;
        if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)ih, (long)&ist,
                   0) != 0 || !elf_path_exec_ok(ih, &ist))
            return -FP_ENOENT;
    }
    return 0;
}

/* Resolve an executable guest path (searching PATH only when search_path!=0) and expanding #! up to 4 times */
__attribute__((noinline))
static int search_path_exec(const char *user_path, char *const envp[], int follow,
                            char *cur_host, char *cur_guest, char *cand_out,
                            FpScratch *s) {
    const char *path_env = find_env_val(envp, "PATH");
    if (!path_env) path_env = "/usr/local/bin:/usr/bin:/bin";
    const char *p = path_env;
    while (*p) {
        const char *col = fp_strchr(p, ':');
        size_t dlen = col ? (size_t)(col - p) : fp_strlen(p);
        if (dlen > 0 && dlen + 1 + fp_strlen(user_path) < FP_PATH_MAX) {
            char *cand = s->xguest1;  /* validate-only field in this context */
            fp_memcpy(cand, p, dlen);
            cand[dlen] = '/';
            fp_strcpy(cand + dlen + 1, user_path);
            if (fp_translate_path(FP_AT_FDCWD, cand, follow, cur_host, cur_guest, NULL, s) == 0) {
                struct fp_stat st;
                if (fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cur_host, (long)&st,
                           follow ? 0 : FP_AT_SYMLINK_NOFOLLOW) == 0 &&
                    FP_S_ISREG(st.st_mode) &&
                    elf_path_exec_ok(cur_host, &st)) {
                    if (cand_out) fp_strcpy(cand_out, cand);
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
static int __attribute__((noinline)) resolve_inner(const char *user_path, int dirfd, int search_path,
                               char *const orig_argv[], char *const envp[],
                               char *guest_out, char *host_out, int follow,
                               char **prefix_out, int *prefix_cnt, int *consume_argv0,
                               char **arg_pool_io, size_t pool_sz,
                               FpScratch *s) {
    /* Scratch-field discipline for cursors that must survive the loop:
     * `s` here is a slot acquired privately by resolve_exec_target, so
     * caller-held buffers (exec_in_process path_copy/outputs) cannot
     * alias.  Within the slot: walker owns guest1/guest2/host1/host2/
     * scratch/scratch2 (full_guest), validate_elf_fd owns xhost1/xguest1
     * plus a nested translate, and fp_overlay_map_guest joins into
     * ov_up/ov_lo with guard helpers in ov_tmp1/ov_tmp2.  So cur_guest/
     * cur_host live in ov_guest/ov_data (untouched by walker/map/validate
     * in this window) and the PATH candidate spelling in scratch2
     * (written after the last walker call that needs it, consumed before
     * the next translate). */
    char *cur_guest = s->ov_guest;
    char *cur_host = s->ov_data;
    size_t pool_off = 0;
    *prefix_cnt = 0;
    *consume_argv0 = 0;

    char *cand_spelling = s->scratch2;
    if (search_path && user_path[0] != '/' && fp_strchr(user_path, '/') == NULL && dirfd == FP_AT_FDCWD) {
        int rc = search_path_exec(user_path, envp, follow, cur_host, cur_guest,
                                  cand_spelling, s);
        if (rc < 0) return rc;
    } else {
        int rc = fp_translate_path(dirfd, user_path, follow, cur_host, cur_guest, NULL, s);
        if (rc < 0) return rc;
    }

    /* The interpreter's argv[1] is the path the kernel would have seen:
     * the execve path spelling for direct calls, the candidate built from
     * PATH for execvp-style lookups (native passes that candidate), and
     * the resolved guest path when no filename string was supplied. */
    const char *script_spelling =
        (dirfd != FP_AT_FDCWD) ? cur_guest :
        (search_path && user_path[0] != '/' && fp_strchr(user_path, '/') == NULL)
            ? cand_spelling : user_path;

    char *script_guest_saved = NULL;
    char *interp_chain[FP_EXEC_CHAIN_MAX];
    int nchain = 0;

    for (int depth = 0; depth < FP_EXEC_DEPTH_MAX; depth++) {
        struct fp_stat st;
        int st_flags = (depth == 0 && !follow) ? FP_AT_SYMLINK_NOFOLLOW : 0;
        long sr = fp_sc4(FP_NR_newfstatat, FP_AT_FDCWD, (long)cur_host, (long)&st, st_flags);
        if (sr < 0) return (int)sr;
        if (st_flags && FP_S_ISLNK(st.st_mode)) return -FP_ELOOP;
        if (!FP_S_ISREG(st.st_mode)) return -FP_EACCES;
        if (!elf_path_exec_ok(cur_host, &st)) return -FP_EACCES;

        long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)cur_host, FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (fd < 0) return (int)fd;
        char hdr[256];
        long n = fp_sc3(FP_NR_read, fd, (long)hdr, sizeof(hdr) - 1);
        if (n < 4) { fp_sc1(FP_NR_close, fd); return -FP_ENOEXEC; }
        hdr[n] = '\0';

        if (hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
            if ((size_t)n < sizeof(Elf64_Ehdr)) { fp_sc1(FP_NR_close, fd); return -FP_ENOEXEC; }
            const Elf64_Ehdr *eh = (const Elf64_Ehdr *)hdr;
            if (eh->e_ident[EI_CLASS] != ELFCLASS64 ||
                eh->e_ident[EI_DATA] != ELFDATA2LSB ||
                eh->e_machine != EM_AARCH64) {
                fp_sc1(FP_NR_close, fd);
                return -FP_ENOEXEC;
            }
            /* Validate the already-open descriptor instead of reopening the
             * host path a second time. */
            int vr = validate_elf_fd(fd, s);
            fp_sc1(FP_NR_close, fd);
            if (vr < 0) return vr;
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
        fp_sc1(FP_NR_close, fd);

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

            /* Allocate the shebang string pool lazily on the first "#!"
             * file: the common direct-exec path never touches it. */
            if (!*arg_pool_io) {
                long pp = fp_sc6(FP_NR_mmap, 0, (long)pool_sz,
                                 FP_PROT_READ | FP_PROT_WRITE,
                                 FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
                if (pp < 0) fp_sc1(FP_NR_exit_group, 126);
                *arg_pool_io = (char *)pp;
            }
            char *arg_pool = *arg_pool_io;

            char *saved_interp = arg_pool + pool_off;
            fp_memcpy(saved_interp, interp, ilen);
            pool_off += ilen;

            char *saved_opt = NULL;
            if (opt) {
                saved_opt = arg_pool + pool_off;
                fp_memcpy(saved_opt, opt, olen);
                pool_off += olen;
            }

            char *saved_script = arg_pool + pool_off;
            fp_memcpy(saved_script, script_spelling, slen);
            pool_off += slen;

            if (depth == 0) script_guest_saved = saved_script;
            int add = opt ? 2 : 1;
            if (nchain + add >= FP_EXEC_CHAIN_MAX) return -FP_ELOOP;
            for (int i = nchain - 1; i >= 0; i--)
                interp_chain[i + add] = interp_chain[i];
            interp_chain[0] = saved_interp;
            if (opt) interp_chain[1] = saved_opt;
            nchain += add;

            int rc = fp_translate_path(FP_AT_FDCWD, saved_interp, 1, cur_host, cur_guest, NULL, s);
            if (rc < 0) return rc;
            script_spelling = saved_interp;   /* nested: native passes the shebang string */
            continue;
        }
        return -FP_ENOEXEC;
    }
    return -FP_ELOOP;
}

/* resolve_exec_target acquires a private scratch slot for its loop
 * cursors: nested translates (validate_elf_fd PT_INTERP check, shebang
 * re-translate) and fp_overlay_map_guest join into fixed fields of the
 * passed slot, so sharing the caller's slot lets those joins clobber
 * live cursors (exec_in_process holds path_copy in ov_data across the
 * call; loader_main holds guest1/host1 outputs). */
static int __attribute__((noinline)) resolve_exec_target(const char *user_path, int dirfd, int search_path,
                               char *const orig_argv[], char *const envp[],
                               char *guest_out, char *host_out, int follow,
                               char **prefix_out, int *prefix_cnt, int *consume_argv0,
                               char **arg_pool_io, size_t pool_sz,
                               FpScratch *s) {
    (void)s;
    FpScratch *prev = NULL;
    FpScratch *rs = fp_scratch_acquire_save(&prev);
    if (!rs) return -FP_ENOMEM;
    int rc = resolve_inner(user_path, dirfd, search_path, orig_argv, envp,
                           guest_out, host_out, follow,
                           prefix_out, prefix_cnt, consume_argv0,
                           arg_pool_io, pool_sz, rs);
    fp_scratch_release_restore(rs, prev);
    return rc;
}

static const char *preload_delim(const char *p) {
    for (; *p; p++)
        if (*p == ':' || *p == ' ' || *p == '\t') return p;
    return NULL;
}

/* ld.so separates LD_PRELOAD entries with ':' or whitespace. */
static int preload_has_entry(const char *val, const char *entry) {
    size_t elen = fp_strlen(entry);
    const char *p = val;
    for (;;) {
        while (*p == ':' || *p == ' ' || *p == '\t') p++;
        if (!*p) return 0;
        const char *end = preload_delim(p);
        size_t len = end ? (size_t)(end - p) : fp_strlen(p);
        if (len == elen && fp_strncmp(p, entry, elen) == 0) return 1;
        if (!end) return 0;
        p = end + 1;
    }
}

/* Filter LD_PRELOAD tokens: with drop_self drops our own guest preload path;
 * with drop_termux also drops libtermux-exec*.so entries (host Android
 * exec trampolines that must not leak into non-Termux rootfs guests). */
static int strip_preload_entries(const char *val, char *out, size_t out_sz,
                                 int drop_termux, int drop_self) {
    const char *pg = FP_PRELOAD_GUEST_PATH;
    size_t pglen = fp_strlen(pg);
    size_t o = 0;
    int removed = 0, have = 0;
    const char *p = val;
    for (;;) {
        while (*p == ':' || *p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *end = preload_delim(p);
        size_t len = end ? (size_t)(end - p) : fp_strlen(p);
        const char *tok_end = end ? end : p + len;
        const char *base = p;
        for (const char *q = p; q < tok_end; q++)
            if (*q == '/') base = q + 1;
        int self = len == pglen && fp_strncmp(p, pg, pglen) == 0;
        int termux = drop_termux && (size_t)(tok_end - base) >= 14 &&
                     fp_strncmp(base, "libtermux-exec", 14) == 0;
        if ((drop_self && self) || termux) {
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

__attribute__((noinline))
static long exec_build_and_run(char *const argv[], char *const envp[],
                               int argc_orig, int envc_orig,
                               const char *exec_guest, const char *cur_vroot,
                               char *shebang_prefix[], int shebang_cnt, int consume_argv0,
                               const char *cwd_buf, uint64_t exec_mask, int has_mask,
                               int exec_fd, FpScratch *s, FpScratch *prev) {
    size_t ptrs_bytes = ((size_t)argc_orig + (size_t)envc_orig + 48) * sizeof(char *);
    size_t shebang_bytes = 0;
    for (int i = 0; i < shebang_cnt; i++)
        shebang_bytes += fp_strlen(shebang_prefix[i]) + 1;
    size_t exec_guest_len = fp_strlen(exec_guest) + 1;
    size_t cwd_len = fp_strlen(cwd_buf);
    size_t vroot_len = (cur_vroot[1] != '\0') ? fp_strlen(cur_vroot) : 0;
    size_t str_need = exec_guest_len + shebang_bytes + cwd_len + vroot_len
                      /* second exec path copy for __FP_EXE=, plus the
                       * FP_CFG_FD/FP_CFG_FILE/__FP_IDS/__FP_MASK entries and prefixes */
                      + exec_guest_len + fp_strlen(g_cfg_file) + 480;
    size_t blk_sz = (ptrs_bytes + str_need + 15) & ~(size_t)15;
    /* +16 slack: align_adj below can reach 15 when blk is not 16-aligned,
     * which otherwise turned an exact-fit block into a false -E2BIG. */
    blk_sz += 16;
    /* The block must live on the stack for the common case: execve() reads
     * argv/envp after the scratch slot is released (a slot could be reused by
     * another thread mid-exec).  The stack cap fits the runtime's 128 KiB
     * altstack; larger environments use a private mapping, which the kernel
     * still copies before replacing the address space. */
    if (blk_sz > FP_EXEC_BLOCK_HARD_MAX) {
        fp_scratch_release_restore(s, prev);
        return -FP_E2BIG;
    }
    char stack_blk[blk_sz <= FP_EXEC_BLOCK_MAX ? blk_sz : 1] __attribute__((aligned(16)));
    char *blk = stack_blk;
    int heap_blk = 0;
    if (blk_sz > FP_EXEC_BLOCK_MAX) {
        long p = fp_sc6(FP_NR_mmap, 0, (long)blk_sz,
                        FP_PROT_READ | FP_PROT_WRITE,
                        FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        if (p < 0) {
            fp_scratch_release_restore(s, prev);
            return -FP_ENOMEM;
        }
        blk = (char *)p;
        heap_blk = 1;
    }
    char **new_argv = (char **)(((uintptr_t)blk + 15) & ~(uintptr_t)15);
    size_t align_adj = (size_t)((char *)new_argv - blk);
    if (align_adj + ptrs_bytes + str_need > blk_sz) {
        if (heap_blk) fp_sc2(FP_NR_munmap, (long)blk, (long)blk_sz);
        fp_scratch_release_restore(s, prev);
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
        /* Bound by the counted length, matching argv: a concurrent
         * mutation of the guest envp array must not overrun new_envp. */
        for (int i = 0; i < envc_orig && envp[i]; i++) {
            if (fp_strncmp(envp[i], "__FP_EXE=", 9) == 0 ||
                fp_strncmp(envp[i], "__FP_EXE_FD=", 12) == 0 ||
                fp_strncmp(envp[i], "__FP_CWD=", 9) == 0 ||
                fp_strncmp(envp[i], "__FP_ROOT=", 10) == 0 ||
                fp_strncmp(envp[i], "__FP_IDS=", 9) == 0 ||
                fp_strncmp(envp[i], "__FP_MASK=", 10) == 0 ||
                fp_strncmp(envp[i], "__FP_ABI=", 9) == 0 ||
                fp_strncmp(envp[i], "__FP_PROBE=", 11) == 0 ||
                fp_strncmp(envp[i], "__FP_FEATS=", 11) == 0 ||
                fp_strncmp(envp[i], "__FP_SECCOMP=", 13) == 0 ||
                fp_strncmp(envp[i], "__FP_WXSO=", 10) == 0 ||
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
                               FP_ABI_ENV "=%u", (unsigned)FP_LAUNCH_ABI);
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
    if (!erc && has_mask)
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_MASK=%lx", (unsigned long)exec_mask);
    if (!erc && exec_fd >= 0)
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_EXE_FD=%d", exec_fd);
    if (!erc && fp_guest_seccomp_active())
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_SECCOMP=%d",
                               fp_guest_seccomp_has_trap() ? 2 : 1);
    if (!erc && !fp_guest_seccomp_active())
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_FEATS=%x", (unsigned)g_features);
    if (!erc && g_wx_so_fallback)
        erc = add_internal_env(new_envp, ne_cap, &ne, str_pool, &pool_off, pool_cap,
                               "__FP_WXSO=1");
    if (erc < 0) {
        if (heap_blk) fp_sc2(FP_NR_munmap, (long)blk, (long)blk_sz);
        fp_scratch_release_restore(s, prev);
        return erc;
    }
    new_envp[ne] = NULL;

    /* The slot is not referenced by argv/envp: release it before execve so a
     * successful exec (which never returns) cannot leak it in a shared mm. */
    fp_scratch_release_restore(s, prev);
    long er = fp_sc3(FP_NR_execve, (long)g_cfg->loader_path, (long)new_argv, (long)new_envp);
    if (heap_blk)
        fp_sc2(FP_NR_munmap, (long)blk, (long)blk_sz);
    return er;
}

/* Prefer a high executable fd so it cannot collide with guest fds; when
 * RLIMIT_NOFILE is too small for F_DUPFD(200), fall back to the first free
 * descriptor at 3. */
static long dup_exec_fd(int fd) {
    long d = fp_sc3(FP_NR_fcntl, fd, FP_F_DUPFD, 200);
    if (d >= 0) return d;
    return fp_sc3(FP_NR_fcntl, fd, FP_F_DUPFD, 3);
}

long fp_exec_in_process(const char *user_path, char *const argv[], char *const envp[],
                        int dirfd, int flags, uint64_t exec_mask, int has_mask) {
    FpScratch *prev = NULL;
    FpScratch *s = fp_scratch_acquire_save(&prev);
    if (!s) return -FP_ENOMEM;
    size_t plen = 0;
    if (user_path) {
        int pr = guest_string_check((uintptr_t)user_path, &plen,
                                      s->scratch, FP_PATH_MAX);
        if (pr < 0) { fp_scratch_release_restore(s, prev); return pr; }
        if (plen + 1 > FP_PATH_MAX) { fp_scratch_release_restore(s, prev); return -FP_ENAMETOOLONG; }
    }
    int avr = guest_vector_check((uintptr_t)argv, s->scratch, FP_PATH_MAX, 0);
    if (avr < 0) { fp_scratch_release_restore(s, prev); return avr; }
    int evr = guest_vector_check((uintptr_t)envp, s->scratch, FP_PATH_MAX, 1);
    if (evr < 0) { fp_scratch_release_restore(s, prev); return evr; }
    char *path_copy = s->ov_data;
    if (user_path) {
        fp_memcpy(path_copy, user_path, plen + 1);
        user_path = path_copy;
    }

    int argc_orig = 0;
    while (argv && argv[argc_orig]) argc_orig++;
    int envc_orig = 0;
    while (envp && envp[envc_orig]) envc_orig++;

    char *arg_pool = s->stack_pad;
    size_t arg_pool_sz = sizeof(s->stack_pad);
    int exec_fd = -1;
    int fd_elf = 0;
    if ((flags & FP_AT_EMPTY_PATH) && (!user_path || user_path[0] == '\0')) {
        char fdlink[48];
        fp_snprintf(fdlink, sizeof(fdlink), "/proc/self/fd/%d", dirfd);
        unsigned char magic[4];
        long mn = fp_sc4(FP_NR_pread64, dirfd, (long)magic, 4, 0);
        int is_elf = (mn == 4 && magic[0] == 0x7f && magic[1] == 'E' &&
                      magic[2] == 'L' && magic[3] == 'F');
        long n = fp_sc4(FP_NR_readlinkat, FP_AT_FDCWD, (long)fdlink,
                        (long)s->scratch, FP_PATH_MAX - 1);
        if (n >= 0) {
            s->scratch[n] = '\0';
            if (is_elf) {
                long dup = dup_exec_fd((int)dirfd);
                if (dup >= 0) {
                    exec_fd = (int)dup;
                    fd_elf = 1;
                }
            }
            if (fp_detranslate_path(s->scratch, s->guest2) < 0)
                fp_strcpy(s->guest2, s->scratch);
            if (!fd_elf) {
                size_t glen = fp_strlen(s->guest2) + 1;
                if (glen >= arg_pool_sz) {
                    fp_scratch_release_restore(s, prev);
                    return -FP_ENAMETOOLONG;
                }
                fp_memcpy(s->stack_pad, s->guest2, glen);
                user_path = s->stack_pad;
                arg_pool = s->stack_pad + glen;
                arg_pool_sz -= glen;
                dirfd = FP_AT_FDCWD;
            }
        } else if (is_elf) {
            /* Some kernels/storages refuse /proc/self/fd readlink even for a
             * valid anonymous memfd.  Executing the ELF straight from the fd
             * keeps fexecve()/execveat(AT_EMPTY_PATH) working; the guest path
             * spelling is only diagnostic here. */
            long dup = dup_exec_fd((int)dirfd);
            if (dup < 0) {
                fp_scratch_release_restore(s, prev);
                return dup;
            }
            exec_fd = (int)dup;
            fd_elf = 1;
            fp_snprintf(s->guest2, FP_PATH_MAX, "/proc/self/fd/%d", dirfd);
        } else {
            fp_scratch_release_restore(s, prev);
            return n;
        }
    }

    char *shebang_prefix[16];
    int shebang_cnt = 0;
    int consume_argv0 = 0;
    int rc = 0;
    if (!fd_elf) {
        int search_path = (find_env_val(envp, "__FP_EXE") == NULL) && (g_state.guest_exe[0] == '\0');
        rc = resolve_exec_target(user_path, dirfd, search_path, argv, envp,
                                 s->guest2, s->host2,
                                 !(flags & FP_AT_SYMLINK_NOFOLLOW),
                                 shebang_prefix, &shebang_cnt, &consume_argv0,
                                 &arg_pool, arg_pool_sz, s);
    } else if (exec_fd >= 0) {
        rc = validate_elf_fd(exec_fd, s);
    }
    if (rc < 0) {
        if (exec_fd >= 0) fp_sc1(FP_NR_close, exec_fd);
        char d[160];
        fp_snprintf(d, sizeof(d), "guest=%s rc=%d",
                    user_path ? user_path : "(null)", (int)rc);
        fp_diag_debug("exec-resolve", d);
        fp_scratch_release_restore(s, prev);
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
    long er = exec_build_and_run(argv, envp, argc_orig, envc_orig,
                              exec_guest, cur_vroot,
                              shebang_prefix, shebang_cnt, consume_argv0,
                              s->scratch2, exec_mask, has_mask, exec_fd, s, prev);
    if (exec_fd >= 0) fp_sc1(FP_NR_close, exec_fd);
    return er;
}

typedef struct {
    uintptr_t load_bias;
    uintptr_t entry;
    uintptr_t phdr_vaddr;
    uintptr_t end_va;
    uintptr_t min_va;
    uint16_t  phent;
    uint16_t  phnum;
    char      interp[FP_PATH_MAX];
    int       has_interp;
    /* 1 when the image was mapped from the file (MAP_PRIVATE file-backed),
     * 0 when map_elf_fd took the anonymous copy path or the file mapping was
     * denied and retried as a copy.  Under --wx-so-fallback a file-backed
     * executable mapping must not be made writable by svc patching
     * (SELinux execmod). */
    int       is_file_backed;
    Elf64_Ehdr ehdr_copy;
    Elf64_Phdr phdrs[64];  /* whole table, one pread in map_elf_fd */
} LoadedElf;

static uint64_t page_floor(uint64_t v, size_t page) {
    return v & ~(uint64_t)(page - 1);
}

static uint64_t page_ceil(uint64_t v, size_t page) {
    return (v + page - 1) & ~(uint64_t)(page - 1);
}

/* Protection a page must end up with after a copy-based map.  A 4 KiB-aligned
 * guest on a 16 KiB kernel can put .text and .data in one kernel page; the
 * only correct protection is the union, because mprotect() cannot split it. */
static uint32_t load_prot_for_page(const Elf64_Phdr *phdrs, uint16_t phnum,
                                   uint64_t pg, size_t page) {
    uint32_t prot = 0;
    for (uint16_t i = 0; i < phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        uint64_t s = page_floor(ph->p_vaddr, page);
        uint64_t e = page_ceil(ph->p_vaddr + ph->p_memsz, page);
        if (pg < s || pg >= e) continue;
        if (ph->p_flags & PF_R) prot |= FP_PROT_READ;
        if (ph->p_flags & PF_W) prot |= FP_PROT_WRITE;
        if (ph->p_flags & PF_X) prot |= FP_PROT_EXEC;
    }
    return prot;
}

static int pread_exact(long fd, void *dst, size_t len, uint64_t off) {
    unsigned char *p = dst;
    while (len) {
        size_t chunk = len > 0x7fffffffU ? 0x7fffffffU : len;
        long n = fp_sc4(FP_NR_pread64, fd, (long)p, (long)chunk, (long)off);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
        off += (uint64_t)n;
    }
    return 0;
}

static int __attribute__((noinline)) map_elf_fd(long fd, LoadedElf *out) {
    fp_memset(out, 0, sizeof(*out));
    if (fd < 0) return -FP_EBADF;

    Elf64_Ehdr eh;
    if (fp_sc4(FP_NR_pread64, fd, (long)&eh, sizeof(eh), 0) != sizeof(eh)) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }
    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
        eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_machine != EM_AARCH64 ||
        (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
        eh.e_phnum == 0 || eh.e_phnum > 64 || eh.e_phentsize != sizeof(Elf64_Phdr)) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }

    size_t ph_sz = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
    if (eh.e_phoff > UINT64_MAX - ph_sz) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }
    /* Whole table in one pread into the mmap'd LoadedElf: the per-entry
     * pread64 version was O(phnum^2) syscalls in the needs_copy check
     * and O(pages*phnum) in load_prot_for_page. */
    if (pread_exact(fd, out->phdrs, ph_sz, eh.e_phoff) != 0) {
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
        Elf64_Phdr ph = out->phdrs[i];
        if (ph.p_type == PT_INTERP) {
            if (ph.p_filesz == 0 || ph.p_filesz >= sizeof(out->interp) ||
                ph.p_offset > st_size || ph.p_filesz > st_size - ph.p_offset) {
                fp_sc1(FP_NR_close, fd);
                return -FP_ENOEXEC;
            }
            long rn = fp_sc4(FP_NR_pread64, fd, (long)out->interp, (long)ph.p_filesz, (long)ph.p_offset);
            if (rn <= 0 || rn != (long)ph.p_filesz) {
                fp_sc1(FP_NR_close, fd);
                return -FP_ENOEXEC;
            }
            out->interp[rn] = '\0';
            out->has_interp = 1;
        }
        if (ph.p_type == PT_LOAD) {
            if (ph.p_filesz > ph.p_memsz ||
                ph.p_memsz > UINT64_MAX - ph.p_vaddr ||
                ph.p_vaddr + ph.p_memsz > UINT64_MAX - (uint64_t)(g_page_size - 1) ||
                (ph.p_filesz > 0 &&
                 (ph.p_offset > st_size || ph.p_filesz > st_size - ph.p_offset))) {
                fp_sc1(FP_NR_close, fd);
                return -FP_ENOEXEC;
            }
            uint64_t s = page_floor(ph.p_vaddr, g_page_size);
            uint64_t e = page_ceil(ph.p_vaddr + ph.p_memsz, g_page_size);
            if (s < min_va) min_va = s;
            if (e > max_va) max_va = e;
        }
    }
    if (min_va >= max_va) {
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }

    /* p_align smaller than the kernel page can make two PT_LOADs share one
     * page, and a vaddr/offset pair congruent modulo p_align is not necessarily
     * congruent modulo the page.  The mmap path is only valid when every
     * segment keeps its own page window; otherwise copy the exact bytes. */
    int is_pie = (eh.e_type == ET_DYN);
    int needs_copy = 0;
    for (uint16_t i = 0; i < eh.e_phnum && !needs_copy; i++) {
        Elf64_Phdr ph = out->phdrs[i];
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
        if ((ph.p_vaddr - ph.p_offset) & (uint64_t)(g_page_size - 1)) {
            needs_copy = 1;
            break;
        }
        uint64_t si = page_floor(ph.p_vaddr, g_page_size);
        uint64_t ei = page_ceil(ph.p_vaddr + ph.p_memsz, g_page_size);
        for (uint16_t j = 0; j < i; j++) {
            Elf64_Phdr pj = out->phdrs[j];
            if (pj.p_type != PT_LOAD || pj.p_memsz == 0) continue;
            uint64_t sj = page_floor(pj.p_vaddr, g_page_size);
            uint64_t ej = page_ceil(pj.p_vaddr + pj.p_memsz, g_page_size);
            if (si < ej && sj < ei) {
                needs_copy = 1;
                break;
            }
        }
    }
    /* --wx-so-fallback: shared objects (ET_DYN without PT_INTERP: ld.so or a
     * dlopen'ed image mapped by the loader) bypass file-backed executable
     * mappings entirely, so SELinux execmod never applies. */
    if (g_wx_so_fallback && is_pie && !out->has_interp)
        needs_copy = 1;

    size_t span = (size_t)(max_va - min_va);
    uintptr_t req = is_pie ? 0 : (uintptr_t)min_va;
    int mflags = FP_MAP_PRIVATE | FP_MAP_ANONYMOUS | (is_pie ? 0 : FP_MAP_FIXED_NOREPLACE);

    long base_res = fp_sc6(FP_NR_mmap, (long)req, (long)span, FP_PROT_NONE, mflags, -1, 0);
    if (base_res < 0) {
        fp_sc1(FP_NR_close, fd);
        return (int)base_res;
    }
    /* On kernels before 4.17 MAP_FIXED_NOREPLACE is ignored; an occupied low
     * range would silently place ET_EXEC somewhere else. */
    if (!is_pie && (uintptr_t)base_res != (uintptr_t)min_va) {
        fp_sc2(FP_NR_munmap, base_res, (long)span);
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }
    if (is_pie && (uintptr_t)base_res < (uintptr_t)min_va) {
        fp_sc2(FP_NR_munmap, base_res, (long)span);
        fp_sc1(FP_NR_close, fd);
        return -FP_ENOEXEC;
    }
    uintptr_t bias = is_pie ? ((uintptr_t)base_res - (uintptr_t)min_va) : 0;

copy_path:;
    if (needs_copy) {
        /* Reset the reservation to anonymous PROT_NONE before copying.  A
         * file-mmap attempt that failed halfway left file-backed executable
         * pages behind; re-mapping with MAP_FIXED drops them, which also
         * keeps SELinux execmod from seeing any file-backed exec mapping. */
        long rp = fp_sc6(FP_NR_mmap, (long)base_res, (long)span, FP_PROT_NONE,
                         FP_MAP_PRIVATE | FP_MAP_ANONYMOUS | FP_MAP_FIXED, -1, 0);
        if (rp != base_res) {
            if (rp >= 0) fp_sc2(FP_NR_munmap, rp, (long)span);
            else fp_sc2(FP_NR_munmap, base_res, (long)span);
            fp_sc1(FP_NR_close, fd);
            return rp < 0 ? (int)rp : -FP_ENOMEM;
        }
        /* A page shared by two segments cannot be mapped from two file
         * offsets.  Copy the exact bytes into the anonymous reservation,
         * zero BSS, then restore the union protection per page. */
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            Elf64_Phdr ph = out->phdrs[i];
            if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
            uint64_t s = page_floor(ph.p_vaddr, g_page_size);
            uint64_t e = page_ceil(ph.p_vaddr + ph.p_memsz, g_page_size);
            if (fp_sc3(FP_NR_mprotect, (long)(bias + s), (long)(e - s),
                       FP_PROT_READ | FP_PROT_WRITE) < 0) {
                fp_sc2(FP_NR_munmap, base_res, (long)span);
                fp_sc1(FP_NR_close, fd);
                return -FP_ENOEXEC;
            }
            if (ph.p_filesz > 0 &&
                pread_exact(fd, (void *)(bias + ph.p_vaddr),
                            (size_t)ph.p_filesz, ph.p_offset) != 0) {
                fp_sc2(FP_NR_munmap, base_res, (long)span);
                fp_sc1(FP_NR_close, fd);
                return -FP_ENOEXEC;
            }
            if (ph.p_memsz > ph.p_filesz) {
                fp_memset((void *)(bias + ph.p_vaddr + ph.p_filesz), 0,
                          (size_t)(ph.p_memsz - ph.p_filesz));
            }
        }
        /* Flush per executable segment only, before protections are
         * restored: the span between PT_LOADs contains PROT_NONE holes of
         * the anonymous reservation, and DC CVAC into a hole faults; an
         * execute-only segment (PF_X without PF_R) would likewise fault
         * under its final PROT_EXEC-only protection.  Pages are still
         * PROT_READ|PROT_WRITE from the copy loop here. */
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            Elf64_Phdr ph = out->phdrs[i];
            if (ph.p_type != PT_LOAD || ph.p_filesz == 0 ||
                !(ph.p_flags & PF_X)) continue;
            __clear_cache((void *)(bias + ph.p_vaddr),
                          (void *)(bias + ph.p_vaddr + ph.p_filesz));
        }
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            Elf64_Phdr ph = out->phdrs[i];
            if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
            uint64_t s = page_floor(ph.p_vaddr, g_page_size);
            uint64_t e = page_ceil(ph.p_vaddr + ph.p_memsz, g_page_size);
            for (uint64_t pg = s; pg < e;) {
                uint32_t prot = load_prot_for_page(out->phdrs, eh.e_phnum, pg, g_page_size);
                uint64_t end = pg + g_page_size;
                while (end < e &&
                       load_prot_for_page(out->phdrs, eh.e_phnum, end, g_page_size) == prot)
                    end += g_page_size;
                if (fp_sc3(FP_NR_mprotect, (long)(bias + pg), (long)(end - pg), prot) < 0) {
                    fp_sc2(FP_NR_munmap, base_res, (long)span);
                    fp_sc1(FP_NR_close, fd);
                    return -FP_ENOEXEC;
                }
                pg = end;
            }
        }
    } else {
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            Elf64_Phdr ph = out->phdrs[i];
            if (ph.p_type != PT_LOAD) continue;

            int prot = 0;
            if (ph.p_flags & PF_R) prot |= FP_PROT_READ;
            if (ph.p_flags & PF_W) prot |= FP_PROT_WRITE;
            if (ph.p_flags & PF_X) prot |= FP_PROT_EXEC;

            uint64_t seg_start = page_floor(ph.p_vaddr, g_page_size);
            uint64_t seg_off   = page_floor(ph.p_offset, g_page_size);
            uint64_t file_end  = ph.p_vaddr + ph.p_filesz;
            uint64_t file_page_end = page_ceil(file_end, g_page_size);
            uint64_t mem_end   = page_ceil(ph.p_vaddr + ph.p_memsz, g_page_size);
            /* BSS-only segment whose p_offset lies past EOF has no file
             * pages to map; the anonymous branch below covers it. */
            if (ph.p_filesz == 0 &&
                page_floor(ph.p_offset, g_page_size) >= st_size)
                file_page_end = seg_start;

            if (file_page_end > seg_start) {
                int map_prot = (ph.p_memsz > ph.p_filesz) ? (prot | FP_PROT_WRITE) : prot;
                long mp = fp_sc6(FP_NR_mmap, (long)(bias + seg_start),
                                 (long)(file_page_end - seg_start),
                                 map_prot, FP_MAP_PRIVATE | FP_MAP_FIXED, fd, (long)seg_off);
                if (mp < 0) {
                    /* A PROT_EXEC file mapping denied by host policy
                     * (noexec mount, W^X): retry the whole image through
                     * the anonymous copy path on the same reservation. */
                    if (mp == -FP_EACCES || mp == -FP_EPERM) {
                        needs_copy = 1;
                        goto copy_path;
                    }
                    fp_sc2(FP_NR_munmap, base_res, (long)span);
                    fp_sc1(FP_NR_close, fd);
                    return (int)mp;
                }
                /* Zero BSS tail in last file page (required by glibc ld.so) */
                if (ph.p_memsz > ph.p_filesz && file_end < file_page_end) {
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
                    if (bp == -FP_EACCES || bp == -FP_EPERM) {
                        needs_copy = 1;
                        goto copy_path;
                    }
                    fp_sc2(FP_NR_munmap, base_res, (long)span);
                    fp_sc1(FP_NR_close, fd);
                    return (int)bp;
                }
            }
        }
    }

    out->is_file_backed = !needs_copy;
    out->load_bias = bias;
    out->entry = bias + eh.e_entry;
    out->phent = eh.e_phentsize;
    out->phnum = eh.e_phnum;
    out->end_va = bias + (uintptr_t)max_va;
    out->min_va = bias + (uintptr_t)min_va;
    out->ehdr_copy = eh;
    /* Locate the mapped program headers through the LOAD that contains the
     * whole table (base + phdr_vaddr - e_phoff must stay inside that mapping). */
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph = out->phdrs[i];
        if (ph.p_type != PT_LOAD) continue;
        if (eh.e_phoff < ph.p_offset) continue;
        uint64_t doff = eh.e_phoff - ph.p_offset;
        if (doff > ph.p_filesz || ph_sz > ph.p_filesz - doff) continue;
        out->phdr_vaddr = bias + ph.p_vaddr + doff;
        break;
    }
    fp_sc1(FP_NR_close, fd);
    return 0;
}

static int map_elf_file(const char *host_path, LoadedElf *out) {
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)host_path,
                     FP_O_RDONLY | FP_O_CLOEXEC, 0);
    if (fd < 0) {
        fp_memset(out, 0, sizeof(*out));
        return (int)fd;
    }
    return map_elf_fd(fd, out);
}

#ifndef DT_RELRSZ
#define DT_RELRSZ 35
#endif
#ifndef DT_RELR
#define DT_RELR 36
#endif
#ifndef DT_RELRENT
#define DT_RELRENT 37
#endif
#ifndef DT_ANDROID_RELRSZ
#define DT_ANDROID_RELRSZ 0x6fffe001
#endif
#ifndef DT_ANDROID_RELR
#define DT_ANDROID_RELR 0x6fffe000
#endif
#ifndef DT_ANDROID_RELRENT
#define DT_ANDROID_RELRENT 0x6fffe003
#endif

/* RELR packs relative relocations: an even word is one address (addend stored
 * in the slot), an odd word is a bitmap advancing over 63 consecutive slots. */
static void apply_relr(uintptr_t load_bias, const uint64_t *relr, size_t relrsz,
                       uint64_t relent) {
    if (!relr || relrsz == 0 || (relent != 0 && relent != 8)) return;
    uintptr_t where = 0;
    for (size_t i = 0; i < relrsz / 8; i++) {
        uint64_t e = relr[i];
        if ((e & 1) == 0) {
            uint64_t *slot = (uint64_t *)(load_bias + e);
            *slot += load_bias;
            where = (uintptr_t)e + 8;
            continue;
        }
        for (int k = 1; k < 64; k++) {
            if ((e >> k) & 1) {
                uint64_t *slot = (uint64_t *)(load_bias + where + 8 * (uintptr_t)(k - 1));
                *slot += load_bias;
            }
        }
        where += 8 * 63;
    }
}

static void self_relocate(uintptr_t load_bias, const Elf64_Dyn *dyn) {
    const Elf64_Rela *rela = NULL;
    size_t relasz = 0;
    const uint64_t *relr = NULL;
    size_t relrsz = 0;
    uint64_t relent = 0;
    for (size_t i = 0; dyn[i].d_tag != DT_NULL; i++) {
        switch (dyn[i].d_tag) {
        case DT_RELA:
            rela = (const Elf64_Rela *)(load_bias + dyn[i].d_un.d_ptr);
            break;
        case DT_RELASZ:
            relasz = dyn[i].d_un.d_val;
            break;
        case DT_RELR:
        case DT_ANDROID_RELR:
            relr = (const uint64_t *)(load_bias + dyn[i].d_un.d_ptr);
            break;
        case DT_RELRSZ:
        case DT_ANDROID_RELRSZ:
            relrsz = dyn[i].d_un.d_val;
            break;
        case DT_RELRENT:
        case DT_ANDROID_RELRENT:
            relent = dyn[i].d_un.d_val;
            break;
        }
    }
    if (rela && relasz) {
        size_t count = relasz / sizeof(Elf64_Rela);
        for (size_t i = 0; i < count; i++) {
            if (ELF64_R_TYPE(rela[i].r_info) == R_AARCH64_RELATIVE) {
                uint64_t *slot = (uint64_t *)(load_bias + rela[i].r_offset);
                *slot = (uint64_t)(load_bias + rela[i].r_addend);
            }
        }
    }
    apply_relr(load_bias, relr, relrsz, relent);
}

/* A launch-config problem must never degrade into a silent 126 or a
 * partially-trusted struct: name the exact invariant that failed. */
static int cfg_reject(const char *msg) {
    char buf[320];
    int n = fp_snprintf(buf, sizeof(buf), "fastproot: launch config rejected: %s\n", msg);
    if (n > 0) {
        size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
        fp_sc3(FP_NR_write, 2, (long)buf, (long)len);
    }
    return -FP_EINVAL;
}

/* Strict decimal; junk or overflow is not a valid ABI value even when its
 * numeric prefix would happen to match. */
static int parse_abi_value(const char *s, uint32_t *out) {
    if (!s || s[0] < '0' || s[0] > '9') return -1;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return -1;
        v = v * 10 + (uint64_t)(*p - '0');
        if (v > 0xffffffffULL) return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

/* Distinct cfg_read_fd results: only a short/unreadable payload may fall
 * back to FP_CFG_FILE; a malformed one must never be replaced by a valid
 * file (cfg_reject's -EINVAL is unrelated to this classification). */
enum { CFG_READ_OK = 0, CFG_READ_SHORT = -1, CFG_READ_REJECT = -2 };

static int cfg_reject_fd(const char *msg) {
    cfg_reject(msg);
    return CFG_READ_REJECT;
}

/* Read header + config from an open fd.  Returns CFG_READ_SHORT when either
 * read is short/unreadable so the caller may still try the FP_CFG_FILE
 * fallback (unchanged historical semantics), CFG_READ_REJECT only after a
 * loud rejection for a full-size but malformed or mismatched payload (never
 * falls back). */
static int cfg_read_fd(int fd, uint32_t env_abi, FpConfig *cfg, int *bad_magic) {
    char msg[176];
    FpCfgHeader h;
    long rd = fp_sc4(FP_NR_pread64, fd, (long)&h, sizeof(h), 0);
    if (rd != (long)sizeof(h)) return CFG_READ_SHORT;

    if (h.magic != FP_CFG_HDR_MAGIC) {
        if (bad_magic) *bad_magic = 1;
        return CFG_READ_SHORT;
    }
    if (h.abi != FP_LAUNCH_ABI) {
        fp_snprintf(msg, sizeof(msg), "header ABI %u, loader ABI %u",
                    h.abi, (unsigned)FP_LAUNCH_ABI);
        return cfg_reject_fd(msg);
    }
    if (h.abi != env_abi) {
        fp_snprintf(msg, sizeof(msg), FP_ABI_ENV "=%u, header ABI %u",
                    env_abi, h.abi);
        return cfg_reject_fd(msg);
    }
    if (h.version != FP_VERSION) {
        fp_snprintf(msg, sizeof(msg), "header version %u, loader version %u",
                    h.version, (unsigned)FP_VERSION);
        return cfg_reject_fd(msg);
    }
    {
        size_t min_size = sizeof(FpCfgHeader) + FP_CFG_FIXED_SIZE;
        if (h.size < min_size ||
            ((h.size - min_size) % sizeof(FpBind)) != 0) {
            fp_snprintf(msg, sizeof(msg), "header size %u is not a valid payload size",
                        h.size);
            return cfg_reject_fd(msg);
        }
        uint32_t nbinds = (uint32_t)((h.size - min_size) / sizeof(FpBind));
        if (nbinds > FP_MAX_BINDS) {
            fp_snprintf(msg, sizeof(msg), "header size %u exceeds max binds",
                        h.size);
            return cfg_reject_fd(msg);
        }
        /* Zero only the payload actually read (fixed part + binds), not the
         * whole ~1.1 MiB FpConfig: the binds tail beyond nbinds is never
         * consulted (cfg->nbinds is validated against the header count). */
        fp_memset(cfg, 0, FP_CFG_FIXED_SIZE + nbinds * sizeof(FpBind));
        rd = fp_sc4(FP_NR_pread64, fd, (long)cfg, FP_CFG_FIXED_SIZE,
                    (long)sizeof(h));
        if (rd != (long)FP_CFG_FIXED_SIZE)
            return CFG_READ_SHORT;
        if (cfg->magic != FP_MAGIC)
            return cfg_reject_fd("bad config magic");
        if (cfg->version != FP_VERSION) {
            fp_snprintf(msg, sizeof(msg), "config version %u, loader version %u",
                        cfg->version, (unsigned)FP_VERSION);
            return cfg_reject_fd(msg);
        }
        if (cfg->nbinds != nbinds) {
            fp_snprintf(msg, sizeof(msg), "header binds %u, config binds %u",
                        nbinds, cfg->nbinds);
            return cfg_reject_fd(msg);
        }
        if (nbinds) {
            rd = fp_sc4(FP_NR_pread64, fd, (long)cfg->binds,
                        nbinds * sizeof(FpBind),
                        (long)(sizeof(h) + FP_CFG_FIXED_SIZE));
            if (rd != (long)(nbinds * sizeof(FpBind)))
                return CFG_READ_SHORT;
        }
    }
    return CFG_READ_OK;
}

static int load_config(char *const envp[]) {
    const char *fd_str = find_env_val(envp, "FP_CFG_FD");
    const char *file_str = find_env_val(envp, "FP_CFG_FILE");
    const char *abi_str = find_env_val(envp, FP_ABI_ENV);
    if (file_str && fp_strlen(file_str) < FP_PATH_MAX)
        fp_strcpy(g_cfg_file, file_str);

    /* Check the environment before any payload byte is trusted. */
    if (!abi_str)
        return cfg_reject(FP_ABI_ENV " is missing");
    uint32_t env_abi = 0;
    if (parse_abi_value(abi_str, &env_abi) != 0) {
        char msg[128];
        fp_snprintf(msg, sizeof(msg), FP_ABI_ENV "=%s is not a decimal ABI", abi_str);
        return cfg_reject(msg);
    }
    if (env_abi != FP_LAUNCH_ABI) {
        char msg[128];
        fp_snprintf(msg, sizeof(msg), FP_ABI_ENV "=%u, loader ABI %u",
                    env_abi, (unsigned)FP_LAUNCH_ABI);
        return cfg_reject(msg);
    }

    long cfg_p = fp_sc6(FP_NR_mmap, 0, (long)sizeof(FpConfig),
                        FP_PROT_READ | FP_PROT_WRITE,
                        FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
    if (cfg_p < 0) return (int)cfg_p;
    FpConfig *cfg = (FpConfig *)cfg_p;

    int rc = -1;
    int fd_used = -1;
    int attempted = 0;
    int bad_magic = 0;
    if (fd_str) {
        int cfd = (int)parse_dec(fd_str);
        if (cfd >= 0) {
            attempted = 1;
            rc = cfg_read_fd(cfd, env_abi, cfg, &bad_magic);
            if (rc == 0) fd_used = cfd;
            if (rc == -2) return -FP_EINVAL;
        }
    }
    /* FP_CFG_FILE stays the fallback when the fd payload is absent or short;
     * it carries the same header+config bytes and gets the same checks. */
    if (rc != 0 && file_str) {
        long ffd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)file_str,
                          FP_O_RDONLY | FP_O_CLOEXEC, 0);
        if (ffd >= 0) {
            attempted = 1;
            rc = cfg_read_fd((int)ffd, env_abi, cfg, &bad_magic);
            fp_sc1(FP_NR_close, ffd);
            if (rc == -2) return -FP_EINVAL;
        }
    }

    if (rc != 0) {
        if (bad_magic) return cfg_reject("bad header magic");
        return cfg_reject(attempted ? "truncated config payload"
                                    : "no config payload (FP_CFG_FD/FP_CFG_FILE)");
    }

    g_cfg = cfg;
    g_cfg_fd = fd_used;
    fp_ro_registry_init();
    return 0;
}

/* Explicit runtime-measurement mode used by `fastproot --probe`: validate the
 * config, measure the syscall table under the installed seccomp filter, print
 * it, and exit before any guest path resolution. */
static int probe_mode_requested(char *const envp[]) {
    const char *p = find_env_val(envp, FP_PROBE_ENV);
    return p && p[0] == '1' && p[1] == '\0';
}
static void init_proc_state(char *const envp[], const char *guest_target, FpScratch *s) {
    fp_memset(&g_state, 0, sizeof(g_state));
    g_state.dumpable = 1;

    const char *wxso_env = find_env_val(envp, "__FP_WXSO");
    g_wx_so_fallback = wxso_env && wxso_env[0] == '1' && wxso_env[1] == '\0';

    /* Guest seccomp filters survive execve; carry the marker the previous
     * loader emitted so trap helpers stay on the guest-filter-safe path. */
    const char *seccomp_env = find_env_val(envp, "__FP_SECCOMP");
    fp_guest_seccomp_restore(seccomp_env && seccomp_env[0] >= '1' &&
                             seccomp_env[0] <= '2' && seccomp_env[1] == '\0',
                             seccomp_env && seccomp_env[0] == '2' &&
                             seccomp_env[1] == '\0');

    const char *root_env = find_env_val(envp, "__FP_ROOT");
    if (root_env && root_env[0] == '/')
        fp_virtual_root_set(root_env);

    const char *exe_env = find_env_val(envp, "__FP_EXE");
    /* Bounded: __FP_EXE comes from the launcher env, which a guest exec
     * chain can in principle stuff with an over-long (but < ARG_MAX)
     * value; truncation fails later execs cleanly instead of smashing
     * the adjacent FpProcState fields. */
    fp_snprintf(g_state.guest_exe, sizeof(g_state.guest_exe), "%s",
                (exe_env && exe_env[0]) ? exe_env : guest_target);

    const char *cwd_env = find_env_val(envp, "__FP_CWD");
    g_state.guest_cwd_cur = 0;
    if (cwd_env && cwd_env[0] == '/') {
        fp_snprintf(g_state.guest_cwd[0], sizeof(g_state.guest_cwd[0]), "%s", cwd_env);
    } else {
        /* Detranslate kernel cwd */
        char *host_cwd = s->xhost1;
        long n = fp_sc2(FP_NR_getcwd, (long)host_cwd, FP_PATH_MAX);
        if (n > 0 && fp_detranslate_path(host_cwd, g_state.guest_cwd[0]) == 0) {
        } else {
            fp_strcpy(g_state.guest_cwd[0], "/");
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

    const char *mask_env = find_env_val(envp, "__FP_MASK");
    if (mask_env) {
        uint64_t mask = parse_hex(mask_env);
        mask &= ~(1ULL << (FP_SIGSYS - 1));
        fp_sc4(FP_NR_rt_sigprocmask, 2 /* SIG_SETMASK */, (long)&mask, 0, 8);
    }
}

/* 16-byte aligned bump allocation inside the loader scratch slot's
 * stack_pad (128 KiB).  The loader holds its slot for the whole of
 * fp_loader_main, so stack_pad is neither the installed SIGSYS altstack
 * (g_runtime_altstack in scratch.c) nor the active dispatch stack (the
 * handler switches sp into a slot acquired separately; this slot is
 * in_use and cannot be re-acquired).  Returns NULL unless the whole
 * request fits; callers fall back to mmap. */
static void *loader_arena_alloc(char *base, size_t *off, size_t cap, size_t n) {
    size_t a = (*off + 15U) & ~(size_t)15U;
    if (a > cap || n > cap - a) return NULL;
    *off = a + n;
    return base + a;
}

/* Bottom of the kernel [stack] VMA containing sp, from /proc/self/maps,
 * or 0 when unavailable.  Only the address arithmetic is used; the
 * buffer is BSS so the loader frame limit (-Wframe-larger-than=2048)
 * is unaffected. */
static uintptr_t map_line_lo(const char *p) {
    uintptr_t v = 0;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')) {
        v = (v << 4) + (uintptr_t)(*p >= 'a' ? *p - 'a' + 10 : *p - '0');
        p++;
    }
    return (*p == '-') ? v : 0;
}
static uintptr_t map_line_hi(const char *p) {
    uintptr_t v = 0;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')) p++;
    if (*p != '-') return 0;
    p++;
    const char *s = p;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')) {
        v = (v << 4) + (uintptr_t)(*p >= 'a' ? *p - 'a' + 10 : *p - '0');
        p++;
    }
    return (p > s) ? v : 0;
}
/* Locate the [stack] VMA containing sp, streamed line by line: the
 * scratch pool alone contributes ~256 VMA lines, so a whole-file
 * buffer truncates before [stack] (high addresses sort last) and the
 * old bounds check silently never ran.  Also reports prev_hi, the top
 * of the VMA below [stack] -- the stack may grow down to it. */
static int stack_vma_limits(uintptr_t sp, uintptr_t *vlo_out,
                            uintptr_t *vhi_out, uintptr_t *prev_hi_out) {
    static char buf[4096];
    static char line[1024];
    *vlo_out = *vhi_out = *prev_hi_out = 0;
    long fd = fp_sc4(FP_NR_openat, FP_AT_FDCWD, (long)"/proc/self/maps",
                     FP_O_RDONLY, 0);
    if (fd < 0) return 0;
    uintptr_t prev_hi = 0;
    size_t llen = 0;
    int overflow = 0;
    for (;;) {
        long n = fp_sc3(FP_NR_read, fd, (long)buf, sizeof(buf));
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            char c = buf[i];
            if (c != '\n') {
                if (llen < sizeof(line) - 1) line[llen++] = c;
                else overflow = 1;
                continue;
            }
            if (!overflow && llen >= 8 &&
                fp_strncmp(line + llen - 8, " [stack]", 8) == 0) {
                uintptr_t lo = map_line_lo(line), hi = map_line_hi(line);
                if (hi && sp >= lo && sp < hi) {
                    *vlo_out = lo;
                    *vhi_out = hi;
                    *prev_hi_out = prev_hi;
                    fp_sc1(FP_NR_close, fd);
                    return 1;
                }
            } else if (!overflow) {
                uintptr_t hi = map_line_hi(line);
                if (hi) prev_hi = hi;
            }
            llen = 0;
            overflow = 0;
        }
    }
    fp_sc1(FP_NR_close, fd);
    return 0;
}
void fp_loader_main(uintptr_t *orig_sp, uintptr_t self_bias, const Elf64_Dyn *self_dyn) {
    /* orig_sp points at argc; envp starts after argv[argc]+1 later, but the
     * probe path and exec already pass an envp; init lazily below instead. */
    self_relocate(self_bias, self_dyn);

    /* Fail cleanly on a stack rlimit too small for the loader's own
     * frames: with < 128 KiB the exec-setup call chain faults inside
     * its own stack VMA before any guest-stack clamp can help.  Must
     * stay after self_relocate: no GOT-relative code may run before
     * the loader relocates itself.  RLIMIT_STACK == 3; ~0UL is
     * RLIM_INFINITY. */
    unsigned long stack_rlim[2] = {0, 0};
    int stack_rlim_ok =
        (fp_sc2(FP_NR_getrlimit, 3, (long)stack_rlim) == 0);
    if (stack_rlim_ok && stack_rlim[0] != ~0UL &&
        stack_rlim[0] < 128UL * 1024UL)
        fp_sc1(FP_NR_exit_group, 126);

    int orig_argc = (int)orig_sp[0];
    char **orig_argv = (char **)&orig_sp[1];
    char **orig_envp = orig_argv + orig_argc + 1;
    fp_diag_init(orig_envp);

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
        if ((size_t)(fp_gate_dispatch_slot - fp_gate_code) != FP_GATE_DISPATCH_OFF ||
            (size_t)(fp_gate_clone_entry - fp_gate_code) != FP_GATE_CLONE_OFF)
            fp_sc1(FP_NR_exit_group, 126);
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
     * translation layer routes emulation/fallback from this table. Reuse
     * the parent loader's cached mask across guest exec when the marker
     * is well-formed and neither probe mode nor a guest seccomp filter is
     * marked; otherwise measure fresh. */
    {
        const char *feats_env = find_env_val(orig_envp, "__FP_FEATS");
        const char *probe_env = find_env_val(orig_envp, FP_PROBE_ENV);
        const char *seccomp_env = find_env_val(orig_envp, "__FP_SECCOMP");
        uint32_t cached_feats = 0;
        if (feats_env && !probe_env && !seccomp_env &&
            parse_feats_hex(feats_env, &cached_feats))
            g_features = cached_feats;
        else
            fp_features_probe();
    }
    if (g_cfg->verbose) fp_features_dump();

    if (probe_mode_requested(orig_envp)) {
        char feat[512];
        char stats[128];
        static const char nl = '\n';
        int fl = fp_features_format(feat, sizeof(feat));
        if (fl > 0) fp_sc3(FP_NR_write, 1, (long)feat, (long)fl);
        fp_sc3(FP_NR_write, 1, (long)&nl, 1);
        int epoch_shared = 0;
        (void)fp_dir_epoch_snapshot(&epoch_shared);
        int sl = fp_snprintf(stats, sizeof(stats),
                             "svc_nrs=%u cache_gen=%u dir_epoch=%s\n",
                             fp_svc_supported_count(), fp_svc_cache_gen(),
                             epoch_shared ? "shm" : "local");
        if (sl > 0) fp_sc3(FP_NR_write, 1, (long)stats, (long)sl);
        fp_sc1(FP_NR_exit_group, 0);
    }

    if (orig_argc < 3) {
        fp_sc1(FP_NR_exit_group, 127);
    }

    /* orig_argv: [0]=loader, [1]=guest_target, [2..]=guest_argv[0..] */
    const char *raw_target = orig_argv[1];
    char **raw_argv = &orig_argv[2];

    FpScratch *s = fp_scratch_acquire();
    if (!s) fp_sc1(FP_NR_exit_group, 126);

    init_proc_state(orig_envp, raw_target, s);

    /* Allocated lazily inside resolve_exec_target only once a "#!" header
     * is actually seen. */
    char *shebang_pool = NULL;

    char *host_target = s->host1;
    char *canon_guest = s->guest1;
    char *shebang_prefix[16];
    int shebang_cnt = 0;
    int consume_argv0 = 0;
    int exec_fd = -1;
    const char *fd_env = find_env_val(orig_envp, "__FP_EXE_FD");
    if (fd_env && fd_env[0])
        exec_fd = (int)parse_dec(fd_env);
    if (exec_fd >= 0) {
        fp_snprintf(canon_guest, FP_PATH_MAX, "%s", raw_target);
        fp_snprintf(host_target, FP_PATH_MAX, "%s", raw_target);
    } else {
        int search_path = (find_env_val(orig_envp, "__FP_EXE") == NULL);
        int rc = resolve_exec_target(raw_target, FP_AT_FDCWD, search_path, raw_argv, orig_envp,
                                     canon_guest, host_target, 1,
                                     shebang_prefix, &shebang_cnt, &consume_argv0,
                                     &shebang_pool, FP_SHEBANG_POOL_MAX, s);
        if (rc < 0) {
            fp_exec_fail("cannot execute", raw_target, -rc);
        }
    }
    /* The shebang pool is only referenced when an interpreter chain was
     * expanded; release it for the common direct-exec path. */
    if (shebang_cnt == 0 && shebang_pool) {
        fp_sc2(FP_NR_munmap, (long)shebang_pool, FP_SHEBANG_POOL_MAX);
        shebang_pool = NULL;
    }

    size_t arena_off = 0;
    size_t arena_cap = sizeof(s->stack_pad);
    char *arena_base = s->stack_pad;

    int raw_argc = orig_argc - 2;
    size_t argv_blk_sz = ((size_t)raw_argc + (size_t)shebang_cnt + 4) * sizeof(char *);
    long argv_blk = (long)loader_arena_alloc(arena_base, &arena_off,
                                             arena_cap, argv_blk_sz);
    int argv_heap = 0;
    if (!argv_blk) {
        argv_blk = fp_sc6(FP_NR_mmap, 0, (long)argv_blk_sz,
                          FP_PROT_READ | FP_PROT_WRITE,
                          FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        if (argv_blk < 0) fp_sc1(FP_NR_exit_group, 126);
        argv_heap = 1;
    }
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
    fp_snprintf(g_state.guest_exe, sizeof(g_state.guest_exe), "%s", canon_guest);

    /* LoadedElf pair (~16 KiB): bump-allocated in the stack_pad arena
     * instead of a per-exec mmap; two stack copies alone blew the loader
     * frame limit.  The macros keep every main_elf./interp_elf. use site
     * unchanged. */
    LoadedElf *main_elf_p = (LoadedElf *)loader_arena_alloc(
        arena_base, &arena_off, arena_cap, 2 * sizeof(LoadedElf));
    int elf_heap = 0;
    if (!main_elf_p) {
        main_elf_p = (LoadedElf *)fp_sc6(FP_NR_mmap, 0, 2 * sizeof(LoadedElf),
            FP_PROT_READ | FP_PROT_WRITE, FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        if ((long)main_elf_p < 0)
            fp_exec_fail("cannot allocate ELF state", "", -((long)main_elf_p));
        elf_heap = 1;
    }
    LoadedElf *interp_elf_p = main_elf_p + 1;
#define main_elf (*main_elf_p)
#define interp_elf (*interp_elf_p)
    long map_rc;
    if (exec_fd >= 0)
        map_rc = map_elf_fd((long)exec_fd, &main_elf);
    else
        map_rc = map_elf_file(host_target, &main_elf);
    if (map_rc < 0) {
        fp_exec_fail("cannot load guest binary", host_target, -map_rc);
    }

    uintptr_t entry_pc = main_elf.entry;
    uintptr_t interp_base = 0;

    /* svc patching is batched over interpreter + main ELF so relays are
     * emitted into shared RW pages, sealed RX once, and only then published
     * into .text (3-step pipeline in svc_patch.c).  Under --wx-so-fallback
     * skip file-backed ELFs: mprotecting their executable file mapping
     * writable would require SELinux execmod; copy-mapped (anonymous) ELFs
     * remain patchable. */
    FpSvcPatchReq svc_reqs[2];
    size_t svc_nreqs = 0;

    if (main_elf.has_interp) {
        char *host_interp = s->ov_up;
        char *guest_interp = s->ov_lo;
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
        if (g_cfg->svc_patch &&
            !(g_wx_so_fallback && interp_elf.is_file_backed)) {
            FpSvcPatchReq *r = &svc_reqs[svc_nreqs++];
            r->load_bias = interp_elf.load_bias;
            r->ehdr = &interp_elf.ehdr_copy;
            r->phdrs = interp_elf.phdrs;
            r->path_hint = host_interp;
            r->relay_hint = interp_elf.end_va;
            r->is_file_backed = interp_elf.is_file_backed;
        }
    }

    if (g_cfg->svc_patch &&
        !(g_wx_so_fallback && main_elf.is_file_backed)) {
        FpSvcPatchReq *r = &svc_reqs[svc_nreqs++];
        r->load_bias = main_elf.load_bias;
        r->ehdr = &main_elf.ehdr_copy;
        r->phdrs = main_elf.phdrs;
        r->path_hint = host_target;
        r->relay_hint = main_elf.end_va;
        r->is_file_backed = main_elf.is_file_backed;
    }
    if (svc_nreqs > 0)
        fp_svc_patch_batch(svc_reqs, svc_nreqs, 1 /* execve leaves one thread */);

    /* Place guest stack on the real kernel [stack] VMA safely below
     * loader frames.  The reserve covers the pointer arrays built below
     * (argc + envc + auxv + slack) with a 16 KiB floor -- a fixed 64 KiB
     * step crosses the VMA bottom on hosts with a small stack rlimit
     * (ulimit -s 64 leaves no 64 KiB of headroom under orig_sp).  The
     * hard floor for writes below sp_top is NOT the current VMA
     * bottom: VM_GROWSDOWN may extend down to just above the previous
     * VMA, bounded by RLIMIT_STACK from vhi.  No clamp-up of sp_top:
     * raising it could push the guest stack into live loader frames. */
    int env_count = 0;
    while (orig_envp[env_count]) env_count++;
    size_t stack_reserve = ((size_t)(orig_argc + env_count + 96) * sizeof(char *)) + 8192;
    stack_reserve = (stack_reserve + 15) & ~(size_t)15;
    if (stack_reserve < 16384) stack_reserve = 16384;
    uintptr_t sp_top = ((uintptr_t)orig_sp - (uintptr_t)stack_reserve) & ~15ULL;
    uintptr_t stack_vlo = 0, stack_vhi = 0, stack_prev_hi = 0;
    (void)stack_vma_limits((uintptr_t)orig_sp, &stack_vlo, &stack_vhi,
                           &stack_prev_hi);
    uintptr_t stack_floor = 0;
    if (stack_vhi) {
        uintptr_t rlim_floor = 0;
        if (stack_rlim_ok && stack_rlim[0] != ~0UL &&
            stack_vhi > (uintptr_t)stack_rlim[0])
            rlim_floor = stack_vhi - (uintptr_t)stack_rlim[0];
        stack_floor = stack_prev_hi + (uintptr_t)g_page_size;
        if (rlim_floor > stack_floor) stack_floor = rlim_floor;
    }
    /* Place AT_EXECFN string at top of stack (guest view: chroot prefix stripped) */
    char *execfn_guest = s->ov_tmp1;
    fp_vroot_strip(canon_guest, execfn_guest, FP_PATH_MAX);
    size_t fn_len = fp_strlen(execfn_guest) + 1;
    /* Budget only what is actually written below sp_top, BEFORE the
     * first write: the execfn string, rewritten/injected LD_PRELOAD
     * entries (kept env strings stay in place; only their pointers
     * move), and the pointer block.  Summing every original argv/envp
     * string here (the previous check) rejects runnable large-env
     * guests -- most of those bytes are never rewritten. */
    if (stack_floor) {
        size_t pglen = fp_strlen(FP_PRELOAD_GUEST_PATH);
        size_t lp_need = 11 + pglen + 1; /* injected-entry form */
        for (int i = 0; i < env_count; i++) {
            if (fp_strncmp(orig_envp[i], "LD_PRELOAD=", 11) == 0) {
                size_t vlen = fp_strlen(orig_envp[i] + 11);
                size_t pre = 11 + pglen + 1 + vlen + 1;
                size_t strip = 11 + vlen + 1;
                lp_need += (pre > strip ? pre : strip);
            }
        }
        size_t write_need = fn_len + lp_need +
            (1 + (size_t)orig_argc + 1 + (size_t)env_count + 2 + 64 * 2) * 8 + 256;
        if (sp_top >= (uintptr_t)&stack_floor ||
            sp_top <= stack_floor + write_need)
            fp_sc1(FP_NR_exit_group, 126);
    }
    sp_top -= fn_len;
    char *execfn_ptr = (char *)sp_top;
    fp_memcpy(execfn_ptr, execfn_guest, fn_len);
    sp_top &= ~15ULL;

    /* Build clean guest envp (strip internal __FP_* / FP_CFG_*) and route Tier A LD_PRELOAD */
    int preload_abi = main_elf.has_interp &&
        (fp_strstr(main_elf.interp, "ld-linux-aarch64") != NULL ||
         fp_strstr(main_elf.interp, "ld-musl-aarch64") != NULL);
    int want_preload = preload_abi && g_cfg->use_preload && g_cfg->preload_path[0];
    int drop_termux = preload_abi && fp_strcmp(g_cfg->rootfs, "/") != 0;

    int envc = 0;
    while (orig_envp[envc]) envc++;
    size_t env_blk_sz = (size_t)(envc + 4) * sizeof(char *);
    long env_blk = (long)loader_arena_alloc(arena_base, &arena_off,
                                            arena_cap, env_blk_sz);
    int env_heap = 0;
    if (!env_blk) {
        env_blk = fp_sc6(FP_NR_mmap, 0, (long)env_blk_sz,
                         FP_PROT_READ | FP_PROT_WRITE,
                         FP_MAP_PRIVATE | FP_MAP_ANONYMOUS, -1, 0);
        env_heap = env_blk > 0;
    }
    char **guest_envp = (env_blk > 0) ? (char **)env_blk : orig_envp;
    int guest_envc = 0;
    int injected_preload = 0;

    if (env_blk > 0) {
        for (int i = 0; i < envc; i++) {
            const char *ev = orig_envp[i];
            if (fp_strncmp(ev, "__FP_EXE=", 9) == 0 ||
                fp_strncmp(ev, "__FP_EXE_FD=", 12) == 0 ||
                fp_strncmp(ev, "__FP_CWD=", 9) == 0 ||
                fp_strncmp(ev, "__FP_ROOT=", 10) == 0 ||
                fp_strncmp(ev, "__FP_IDS=", 9) == 0 ||
                fp_strncmp(ev, "__FP_MASK=", 10) == 0 ||
                fp_strncmp(ev, "__FP_ABI=", 9) == 0 ||
                fp_strncmp(ev, "__FP_PROBE=", 11) == 0 ||
                fp_strncmp(ev, "__FP_FEATS=", 11) == 0 ||
                fp_strncmp(ev, "__FP_SECCOMP=", 13) == 0 ||
                /* __FP_WXSO deliberately NOT stripped here: the preload
                 * tier reads it from environ to enable its mmap(PROT_EXEC)
                 * fallback (W6.5); the guest sees one service variable,
                 * like LD_PRELOAD itself. */
                fp_strncmp(ev, "FP_CFG_FD=", 10) == 0 ||
                fp_strncmp(ev, "FP_CFG_FILE=", 12) == 0)
                continue;
            if (fp_strncmp(ev, "LD_PRELOAD=", 11) == 0) {
                const char *val = ev + 11;
                size_t pglen = fp_strlen(FP_PRELOAD_GUEST_PATH);
                if (want_preload) {
                    injected_preload = 1;
                    if (preload_has_entry(val, FP_PRELOAD_GUEST_PATH)) {
                        if (drop_termux) {
                            size_t need = 11 + fp_strlen(val) + 1;
                            sp_top -= need;
                            char *nb = (char *)sp_top;
                            fp_memcpy(nb, "LD_PRELOAD=", 11);
                            int removed = strip_preload_entries(val, nb + 11, need - 11, 1, 0);
                            if (removed == 0) {
                                sp_top += need;
                                guest_envp[guest_envc++] = orig_envp[i];
                            } else {
                                guest_envp[guest_envc++] = nb;
                            }
                        } else {
                            guest_envp[guest_envc++] = orig_envp[i];
                        }
                    } else if (val[0]) {
                        size_t need = 11 + pglen + 1 + fp_strlen(val) + 1;
                        sp_top -= need;
                        char *nb = (char *)sp_top;
                        if (drop_termux) {
                            fp_memcpy(nb, "LD_PRELOAD=", 11);
                            fp_memcpy(nb + 11, FP_PRELOAD_GUEST_PATH, pglen);
                            strip_preload_entries(val, nb + 11 + pglen + 1,
                                                  need - 11 - pglen - 1, 1, 0);
                            if (nb[11 + pglen + 1] != '\0')
                                nb[11 + pglen] = ':';
                            else
                                nb[11 + pglen] = '\0';
                        } else {
                            fp_snprintf(nb, need, "LD_PRELOAD=%s:%s", FP_PRELOAD_GUEST_PATH, val);
                        }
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
                    int removed = strip_preload_entries(val, nb + 11, need - 11, drop_termux, 1);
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

    /* Room for a full modern auxv (56 preserved + 6 rewritten + AT_NULL);
     * the old 32 cap silently dropped tail AT_* entries on new kernels. */
    Elf64_auxv_t new_auxv[64];
    int naux = 0;
    int seen_phdr = 0, seen_phent = 0, seen_phnum = 0, seen_entry = 0, seen_base = 0, seen_execfn = 0;
    for (Elf64_auxv_t *a = orig_auxv; a->a_type != AT_NULL && naux < 56; a++) {
        Elf64_auxv_t item = *a;
        switch (item.a_type) {
        case AT_PHDR:   item.a_un.a_val = main_elf.phdr_vaddr; seen_phdr = 1; break;
        case AT_PHENT:  item.a_un.a_val = main_elf.phent; seen_phent = 1; break;
        case AT_PHNUM:  item.a_un.a_val = main_elf.phnum; seen_phnum = 1; break;
        case AT_ENTRY:  item.a_un.a_val = main_elf.entry; seen_entry = 1; break;
        case AT_BASE:   item.a_un.a_val = interp_base; seen_base = 1; break;
        case AT_EXECFN: item.a_un.a_val = (uint64_t)(uintptr_t)execfn_ptr; seen_execfn = 1; break;
        /* C2: publish the live per-slot ids restored from __FP_IDS
         * (init_proc_state), not the static launch targets -- after
         * setresuid/setgid + execve the auxv must match getresuid. */
        case AT_UID:
            if (g_cfg->fake_id0) item.a_un.a_val = g_state.uid;
            break;
        case AT_EUID:
            if (g_cfg->fake_id0) item.a_un.a_val = g_state.euid;
            break;
        case AT_GID:
            if (g_cfg->fake_id0) item.a_un.a_val = g_state.gid;
            break;
        case AT_EGID:
            if (g_cfg->fake_id0) item.a_un.a_val = g_state.egid;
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
    /* Final bounds: the pointer block below sp_top must stay at or
     * above the stack floor, and sp_top itself below live loader
     * frames at/above this frame's SP. */
    if (stack_floor &&
        (guest_sp < stack_floor || sp_top >= (uintptr_t)&stack_floor))
        fp_sc1(FP_NR_exit_group, 126);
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
    fp_guest_argc = (uint32_t)guest_argc;
    fp_guest_argv_addr = (uintptr_t)(stk + 1);
    fp_guest_envc = (uint32_t)guest_envc;
    fp_guest_envp_addr = (uintptr_t)(stk + 1 + (size_t)guest_argc + 1);
    fp_guest_auxv_addr = (uintptr_t)(stk + 1 + (size_t)guest_argc + 1 + (size_t)guest_envc + 1);
    fp_guest_auxv_words = (uint32_t)(naux * 2);
    /* The startup block now points straight into the guest stack; drop the
     * temporary argv/envp pointer arrays (arena allocations vanish with the
     * slot release below). */
    if (argv_heap)
        fp_sc2(FP_NR_munmap, argv_blk, (long)argv_blk_sz);
    if (env_heap)
        fp_sc2(FP_NR_munmap, env_blk, (long)env_blk_sz);

    /* Update comm name from guest basename */
    const char *bname = fp_strrchr(canon_guest, '/');
    bname = bname ? bname + 1 : canon_guest;
    char comm[16];
    fp_memset(comm, 0, sizeof(comm));
    fp_memcpy(comm, bname, fp_strnlen(bname, 15));
    fp_sc2(FP_NR_prctl, FP_PR_SET_NAME, (long)comm);

    if (elf_heap)
        fp_sc2(FP_NR_munmap, (long)main_elf_p, (long)(2 * sizeof(LoadedElf)));
    fp_scratch_release(s);
    fp_jump_to_guest((uint64_t)entry_pc, (uint64_t)guest_sp);
}
