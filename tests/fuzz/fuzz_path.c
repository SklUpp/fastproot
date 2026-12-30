/* libFuzzer harness: path translation and helpers in src/path.c.
 *
 * Includes src/path.c for the static walker and links tests/unit/stubs.c
 * (in-memory filesystem + fake syscall gate).  Each iteration copies the
 * fuzz bytes into a NUL-terminated path buffer, resets the path/dircache
 * state and drives translate (absolute/relative, dirfd variants, flag and
 * scope variants), detranslation and the pure path/bind predicates.
 *
 * Overlay translation is NOT fuzzed here: the link-time stub config leaves
 * g_cfg->overlay_lower empty and fp_overlay_mode() always returns 0, so the
 * overlay copy-up/lower-backed branches are unreachable by this harness.
 *
 * Build: make fuzz-build (libFuzzer+ASan+UBSan) or FUZZ_MODE=local for the
 * thin file-reading driver on hosts without a sanitizer runtime.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "stubs.h"

#include "../../src/path.c"

/* ---- fake syscall gate shim (same as tests/unit/test_path.c) ---- */
static fp_gate_t base_gate;
static long unit_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    if (nr == FP_NR_newfstatat && a0 != FP_AT_FDCWD &&
        (a3 & FP_AT_EMPTY_PATH) && a1 && ((const char *)a1)[0] == '\0') {
        char link[48], host[FP_PATH_MAX];
        fp_snprintf(link, sizeof(link), "/proc/self/fd/%d", (int)a0);
        long n = base_gate(FP_AT_FDCWD, (long)link, (long)host,
                           FP_PATH_MAX - 1, 0, 0, FP_NR_readlinkat);
        if (n < 0)
            return -FP_EBADF;
        host[n] = '\0';
        return base_gate(FP_AT_FDCWD, (long)host, a2, 0, 0, 0,
                         FP_NR_newfstatat);
    }
    return base_gate(a0, a1, a2, a3, a4, a5, nr);
}

static volatile uint32_t test_epoch_word = 1;
static volatile int g_sink;

static void fuzz_env_reset(unsigned sel)
{
    if (!base_gate) {
        base_gate = g_fp_gate;
    }
    g_fp_gate = unit_gate;
    stubs_reset_cfg();
    /* Model a successful MAP_SHARED epoch mapping so cache paths run. */
    g_dir_epoch_shm = &test_epoch_word;
    __atomic_store_n(&g_dir_epoch_state, 2U, __ATOMIC_RELEASE);
    fp_dircache_invalidate();
    stub_fd_alias(3, "/r/sub");
    stub_fd_alias(4, "/r/t");
    stub_fd_alias(5, "/r/l");
    fp_dircache_drop_all_fds();
    fp_virtual_root_set("/");
    /* Deterministic binds exercise guest->host, detranslate and ro helpers. */
    g_cfg->nbinds = 3;
    fp_strcpy(g_cfg->binds[0].guest, "/mnt/sub");
    fp_strcpy(g_cfg->binds[0].host, "/r/sub");
    g_cfg->binds[0].glen = 8;
    g_cfg->binds[0].hlen = 6;
    g_cfg->binds[0].ro = 0;
    fp_strcpy(g_cfg->binds[1].guest, "/mnt");
    fp_strcpy(g_cfg->binds[1].host, "/r");
    g_cfg->binds[1].glen = 4;
    g_cfg->binds[1].hlen = 2;
    g_cfg->binds[1].ro = 1;
    fp_strcpy(g_cfg->binds[2].guest, "/data");
    fp_strcpy(g_cfg->binds[2].host, "/rdata");
    g_cfg->binds[2].glen = 5;
    g_cfg->binds[2].hlen = 6;
    g_cfg->binds[2].ro = 1;
    g_cfg->android_compat = (uint8_t)((sel & 4U) != 0);
    fp_strcpy(g_cfg->shm_dir, "/s");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char path[FP_PATH_MAX];
    char host[FP_PATH_MAX];
    char guest[FP_PATH_MAX];
    char out[FP_PATH_MAX];
    struct fp_stat st;
    int special = FP_SPECIAL_NONE;
    int st_valid = 0, st_rc = 0;
    int rc;
    FpScratch *s;

    if (!data || size == 0)
        return 0;

    size_t n = size < sizeof(path) - 1 ? size : sizeof(path) - 1;
    memcpy(path, data, n);
    path[n] = '\0';
    host[0] = guest[0] = out[0] = '\0';

    unsigned sel = (unsigned)(size + (unsigned char)path[0] +
                              (unsigned char)path[n - 1]) & 7U;
    int follow = (int)(sel & 1U);
    int dirfd = (sel & 2U) ? ((sel & 4U) ? 4 : 3) : FP_AT_FDCWD;
    static const unsigned flag_sets[] = {
        0,
        FP_XLATE_NO_SYMLINKS,
        FP_XLATE_NO_XDEV,
        FP_XLATE_NO_MAGICLINKS | FP_XLATE_FD_REOPEN,
        FP_XLATE_IN_ROOT,
        FP_XLATE_IN_ROOT | FP_XLATE_NO_XDEV,
        FP_XLATE_NO_SYMLINKS | FP_XLATE_NO_MAGICLINKS,
        FP_XLATE_FD_REOPEN,
    };

    fuzz_env_reset(sel);
    s = fp_scratch_acquire();
    if (!s)
        return 0;
    memset(s, 0, sizeof(*s));

    rc = fp_translate_path_stat(dirfd, path, follow, host, guest, &special,
                                &st, &st_valid, &st_rc, s);
    g_sink = rc;
    if (rc == 0) {
        (void)fp_detranslate_path(host, out);
        (void)fp_host_is_ro_prefix(host);
        (void)fp_compat_guest_for_host(host, out, sizeof(out));
        fp_dircache_drop_fd(guest);
    }
    (void)fp_translate_path_scoped_ex(
        dirfd, path, follow, host, guest, &special, flag_sets[sel], s,
        (sel >= 4U) ? "/mnt" : NULL);

    /* Pure helpers over the same fuzz path string. */
    memset(out, 0, sizeof(out));
    g_sink ^= fp_guest_to_host(path, out);
    g_sink ^= fp_guest_is_ro_bind(path);
    g_sink ^= fp_is_mountpoint(path);
    g_sink ^= fp_guest_has_covering_bind(path);
    g_sink ^= fp_is_virtual_bind_parent(path);
    g_sink ^= fp_proc_escape_subpath(path);
    g_sink ^= fp_path_has_magiclink(path);
    g_sink ^= fp_detranslate_path(path, out);
    memset(out, 0, sizeof(out));
    fp_vroot_strip(path, out, sizeof(out));

    fp_scratch_release(s);
    return 0;
}

#ifdef FP_FUZZ_LOCAL_MAIN
#include <stdio.h>
#include <stdlib.h>

static int run_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "fuzz_path: cannot open %s\n", path);
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 1;
    }
    long end = ftell(f);
    if (end < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 1;
    }
    size_t cap = (size_t)end > (1U << 20) ? (1U << 20) : (size_t)end;
    uint8_t *buf = malloc(cap ? cap : 1);
    if (!buf) {
        fclose(f);
        return 1;
    }
    size_t got = fread(buf, 1, cap, f);
    fclose(f);
    LLVMFuzzerTestOneInput(buf, got);
    free(buf);
    return 0;
}

int main(int argc, char **argv)
{
    int bad = 0;
    for (int i = 1; i < argc; i++)
        bad |= run_file(argv[i]);
    return bad;
}
#endif
