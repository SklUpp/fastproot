/* libFuzzer harness: ELF header/note walks + SVC site decoding in
 * src/svc_patch.c.
 *
 * Includes src/svc_patch.c with the unit-test icache stub and links
 * tests/unit/stubs.c (test_svc_patch.c pattern).  Two targets per input:
 *  1. Instruction decode: input bytes as AArch64 words fed to
 *     svc_movz_x8/svc_arg_insn/svc_site_nr.
 *  2. ELF plan: input bytes as an ELF image (Elf64_Ehdr + up to 16 phdrs +
 *     body) at the base of a zero-padded 64 KiB mapping; svc_plan_elf() runs
 *     twice (first writes the build-id cache, second exercises cache-hit
 *     validation).  The harness pre-validates structural invariants the
 *     production loader guarantees before this stage (phnum bounds, phdr
 *     ranges inside the image, 4-byte-aligned PT_LOAD vaddr) so arbitrary
 *     fuzz pointers never fault; loader.c's validate_elf_fd/map_elf_fd are
 *     not linked here.
 *
 * Build: make fuzz-build or FUZZ_MODE=local.
 */
#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "stubs.h"

#include "fp_icache.h"
static void fuzz_icache_flush(void *start, void *end)
{
    (void)start;
    (void)end;
}
#define fp_icache_flush(s, e) fuzz_icache_flush((s), (e))

#include "../../src/svc_patch.c"

#define ELF_PH_MAX 16
#define ELF_IMG_CAP 65536
#define ELF_WORDS_MAX 512

static unsigned char g_img[ELF_IMG_CAP] __attribute__((aligned(16)));
static FpScratch g_scr;
static FpSvcSite g_sites[FP_SVC_MAX_SITES];
static uint64_t g_offsets[FP_SVC_MAX_SITES];
static volatile uint32_t g_sink;

static void fuzz_env_reset(unsigned sel)
{
    stubs_reset_cfg();
    g_cfg->svc_patch = 1;
    g_cfg->fake_id0 = (uint8_t)(sel & 1U);
    g_cfg->compat_uname = (uint8_t)((sel >> 1) & 1U);
    g_cache_hits = 0;
    g_cache_misses = 0;
    g_cache_evictions = 0;
    g_relay_page_count = 0;
    g_known_mt = 0;
    g_known_st = 0;
    memset(g_relay_pages, 0, sizeof(g_relay_pages));
    memset(&g_scr, 0, sizeof(g_scr));
}

/* Input-shape guard: phdrs must reference only the harness image window and
 * keep the 4-byte word alignment svc_plan_elf's text scan requires. */
static int elf_phdrs_safe(const Elf64_Ehdr *eh, const Elf64_Phdr *ph)
{
    if (eh->e_phnum == 0 || eh->e_phnum > ELF_PH_MAX)
        return 0;
    for (unsigned i = 0; i < eh->e_phnum; i++) {
        uint64_t va = ph[i].p_vaddr;
        uint64_t mem = ph[i].p_memsz;
        uint64_t fs = ph[i].p_filesz;
        if (va > ELF_IMG_CAP || mem > ELF_IMG_CAP - va ||
            fs > ELF_IMG_CAP - va)
            return 0;
        if (ph[i].p_type == PT_LOAD && (va & 3U))
            return 0;
    }
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!data || size == 0)
        return 0;

    /* Target 1: SVC-site instruction decoder over the raw bytes. */
    size_t nw = size / 4;
    if (nw > ELF_WORDS_MAX)
        nw = ELF_WORDS_MAX;
    if (nw > 0) {
        uint32_t words[ELF_WORDS_MAX];
        memcpy(words, data, nw * sizeof(uint32_t));
        for (size_t i = 0; i < nw; i++) {
            g_sink ^= (uint32_t)svc_movz_x8(words[i]);
            g_sink ^= (uint32_t)svc_arg_insn(words[i]);
            g_sink ^= (uint32_t)svc_site_nr(words, i);
        }
    }

    /* Target 2: ELF header/note walk via svc_plan_elf. */
    unsigned sel = (unsigned)(size + data[0] + data[size - 1]) & 3U;
    fuzz_env_reset(sel);

    size_t copy = size < ELF_IMG_CAP ? size : ELF_IMG_CAP;
    memcpy(g_img, data, copy);
    memset(g_img + copy, 0, ELF_IMG_CAP - copy);

    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    memcpy(&eh, g_img, sizeof(eh));

    Elf64_Phdr ph[ELF_PH_MAX];
    memset(ph, 0, sizeof(ph));
    unsigned avail = 0;
    if (copy > sizeof(Elf64_Ehdr))
        avail = (unsigned)((copy - sizeof(Elf64_Ehdr)) /
                           sizeof(Elf64_Phdr));
    if (avail > ELF_PH_MAX)
        avail = ELF_PH_MAX;
    memcpy(ph, g_img + sizeof(Elf64_Ehdr),
           (size_t)avail * sizeof(Elf64_Phdr));

    unsigned nph = eh.e_phnum < ELF_PH_MAX ? eh.e_phnum : ELF_PH_MAX;
    g_sink ^= page_restore_prot(ph, (uint16_t)nph, 0,
                                (uintptr_t)((unsigned)data[0] << 12), 4096);

    if (copy >= sizeof(Elf64_Ehdr) && eh.e_phnum >= 1 &&
        eh.e_phnum <= ELF_PH_MAX && eh.e_phnum <= avail &&
        elf_phdrs_safe(&eh, ph)) {
        FpSvcPatchReq req;
        memset(&req, 0, sizeof(req));
        req.load_bias = (uintptr_t)g_img;
        req.ehdr = &eh;
        req.phdrs = ph;
        req.path_hint = "/fuzz/elf";
        req.relay_hint = 0;
        req.is_file_backed = 1;
        g_sink ^= (uint32_t)svc_plan_elf(&req, g_sites, g_offsets, &g_scr);
        /* Second call exercises the build-id cache-hit path when one was
         * written by the first. */
        g_sink ^= (uint32_t)svc_plan_elf(&req, g_sites, g_offsets, &g_scr);
    }
    return 0;
}

#ifdef FP_FUZZ_LOCAL_MAIN
#include <stdio.h>
#include <stdlib.h>

static int run_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "fuzz_elf: cannot open %s\n", path);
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
