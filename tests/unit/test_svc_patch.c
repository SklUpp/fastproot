/* Logic-level unit tests for src/svc_patch.c.
 *
 * The module is #included so every static decoder/helper is exercised
 * directly; fp_svc_patch_elf itself is driven end-to-end with synthetic
 * ELFs and a fake syscall gate (no rootfs, no privileges).
 */
#include "unit.h"
#include "stubs.h"

#include <elf.h>
/* Production text lives in untagged kernel mappings, but the C heap hands
 * out MTE-tagged pointers that MAP_FIXED_NOREPLACE rejects. Map test ELFs
 * anonymously so site addresses are untagged, exactly like production. */
#include <sys/mman.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "fp_icache.h"
static int icache_flush_calls;
static uintptr_t icache_flush_lo, icache_flush_hi;
static void test_icache_flush(void *s, void *e)
{
    icache_flush_calls++;
    icache_flush_lo = (uintptr_t)s;
    icache_flush_hi = (uintptr_t)e;
}
static void icache_reset(void)
{
    icache_flush_calls = 0;
    icache_flush_lo = icache_flush_hi = 0;
}
#define fp_icache_flush(s, e) test_icache_flush((s), (e))

#include "../../src/svc_patch.c"

/* Layout contract: gen replaced the spare word without growing the header. */
_Static_assert(sizeof(FpSvcCacheHdr) == 24, "svc cache header size");
_Static_assert(offsetof(FpSvcCacheHdr, gen) == 20, "svc cache gen offset");

static void *unit_map(size_t n)
{
    n = (n + 4095) & ~(size_t)4095;
    void *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return 0;
    fp_memset(p, 0, n);
    return p;
}
static void unit_unmap(void *p, size_t n)
{
    if (p)
        munmap(p, (n + 4095) & ~(size_t)4095);
}

#define MOVZ(nr) (0xd2800000U | ((((unsigned)(nr)) & 0xffffU) << 5) | 8U)
#define SVCW 0xd4000001U
#define NOPW 0xd503201fU

static int64_t dec_b(uint32_t w)
{
    int64_t imm = (int64_t)(w & 0x03ffffffU);
    if (imm & 0x02000000LL)
        imm -= 0x04000000LL;
    return imm * 4;
}

static void t_movz_decode(void)
{
    CASE("movz-decode");
    /* Hand-checked against clang: movz x8,#56 = 0xd2800708,
     * movz w8,#100 = 0x52800c88. */
    EXPECT(svc_movz_x8(0xd2800708U) == 56);
    EXPECT(svc_movz_x8(0x52800c88U) == 100);
    EXPECT(svc_movz_x8(0xd2800008U) == 0);
    EXPECT(svc_movz_x8(0xd29fffe8U) == 0xffff);
    EXPECT(svc_movz_x8(0xd2800700U) == -1); /* movz x0: wrong register */
    EXPECT(svc_movz_x8(0x72800008U) == -1); /* movk is not movz */
    EXPECT(svc_movz_x8(SVCW) == -1);
    ENDCASE();
}

static void t_arg_walkable(void)
{
    CASE("arg-walkable");
    EXPECT(svc_arg_insn(NOPW) == 1);
    EXPECT(svc_arg_insn(0xaa0103e0U) == 1); /* mov x0, x1 */
    EXPECT(svc_arg_insn(0x2a0103e0U) == 1); /* mov w0, w1 */
    EXPECT(svc_arg_insn(0x91000001U) == 1); /* add x1, x0, #0 */
    EXPECT(svc_arg_insn(0x90000000U) == 1); /* adrp x0 */
    EXPECT(svc_arg_insn(0x580000a0U) == 1); /* ldr x0, [pc] */
    EXPECT(svc_arg_insn(0xb9400000U) == 1); /* ldr w0, [x0] */
    EXPECT(svc_arg_insn(0x39400000U) == 1); /* ldrb w0, [x0] */
    EXPECT(svc_arg_insn(0x79400000U) == 1); /* ldrh w0, [x0] (mask twin) */
    EXPECT(svc_arg_insn(0xf90003e0U) == 1); /* str x0, [sp] */
    EXPECT(svc_arg_insn(0xf8000000U) == 1); /* stur x0, [x0] */
    EXPECT(svc_arg_insn(0xa90007e0U) == 1); /* stp x0, x1, [sp] */
    EXPECT(svc_arg_insn(0x93407c20U) == 1); /* sxtw x0, w1 */
    EXPECT(svc_arg_insn(0x8b020020U) == 1); /* add x0, x1, x2 */
    EXPECT(svc_arg_insn(0xcb020820U) == 1); /* sub shifted */
    EXPECT(svc_arg_insn(0x72800000U) == 1); /* movk w0 */
    ENDCASE();
}

static void t_arg_clobber(void)
{
    CASE("arg-clobber");
    /* Any instruction writing x8 (Rd/Rt == 8) stops the lookback. */
    EXPECT(svc_arg_insn(0xaa0103e8U) == 0); /* mov x8, x1 */
    EXPECT(svc_arg_insn(0x90000008U) == 0); /* adrp x8 */
    EXPECT(svc_arg_insn(0x58000008U) == 0); /* ldr x8, [pc] */
    EXPECT(svc_arg_insn(0xf9400008U) == 0); /* ldr x8, [x0] */
    EXPECT(svc_arg_insn(0x91000008U) == 0); /* add x8, x0, #0 */
    EXPECT(svc_arg_insn(0x72800008U) == 0); /* movk x8: Rd rule fires first */
    /* ldp Rt2 == x8 clobbers (explicit comment in svc_arg_insn). */
    EXPECT(svc_arg_insn(0xa94023e0U) == 0); /* ldp x0, x8, [sp] */
    EXPECT(svc_arg_insn(0xa8c123e0U) == 0); /* ldp x0, x8, [sp], #16 */
    EXPECT(svc_arg_insn(0xa94003e8U) == 0); /* ldp x8, x0, [sp] */
    /* Writeback updates Rn, so Rn == x8 clobbers for pair loads. */
    EXPECT(svc_arg_insn(0xa8c10500U) == 0); /* ldp x0, x1, [x8], #16 */
    EXPECT(svc_arg_insn(0xa9c10500U) == 0); /* ldp x0, x1, [x8, #16]! */
    /* Stores through x8 as a source also stop the scan (conservative). */
    EXPECT(svc_arg_insn(0xf90003e8U) == 0); /* str x8, [sp] */
    /* Unknown / control flow is not walkable. */
    EXPECT(svc_arg_insn(0x14000000U) == 0); /* b */
    EXPECT(svc_arg_insn(SVCW) == 0);
    EXPECT(svc_arg_insn(0x10000000U) == 0); /* adr x0: not in walk list */
    /* stp writeback through x8 as base updates x8, so it stops the scan. */
    EXPECT(svc_arg_insn(0xa8810500U) == 0); /* stp x0, x1, [x8], #16 */
    /* 32-bit and 64-bit ldr/str pre/post-index writeback with Rn == x8
     * clobbers x8 (encodings assembled with clang aarch64). */
    EXPECT(svc_arg_insn(0xb8404500U) == 0); /* ldr w0, [x8], #4   post */
    EXPECT(svc_arg_insn(0xb8404d00U) == 0); /* ldr w0, [x8, #4]!  pre */
    EXPECT(svc_arg_insn(0xb8004500U) == 0); /* str w0, [x8], #4   post */
    EXPECT(svc_arg_insn(0xb8004d00U) == 0); /* str w0, [x8, #4]!  pre */
    EXPECT(svc_arg_insn(0xf8408500U) == 0); /* ldr x0, [x8], #8   post */
    EXPECT(svc_arg_insn(0xf8408d00U) == 0); /* ldr x0, [x8, #8]!  pre */
    EXPECT(svc_arg_insn(0xf8008500U) == 0); /* str x0, [x8], #8   post */
    EXPECT(svc_arg_insn(0xf8008d00U) == 0); /* str x0, [x8, #8]!  pre */
    {
        uint32_t t[] = { MOVZ(56), 0xb8404500U, SVCW };
        EXPECT(svc_site_nr(t, 2) == -1); /* ldr w writeback stops scan */
    }
    {
        uint32_t t[] = { MOVZ(56), 0xb8004500U, SVCW };
        EXPECT(svc_site_nr(t, 2) == -1); /* str w writeback stops scan */
    }
    ENDCASE();
}

static void t_site_nr(void)
{
    CASE("site-nr-basic");
    {
        uint32_t t[] = { MOVZ(56), NOPW, SVCW };
        EXPECT(svc_site_nr(t, 2) == 56);
    }
    {
        uint32_t t[] = { MOVZ(56), MOVZ(57), SVCW };
        EXPECT(svc_site_nr(t, 2) == 57); /* nearest movz wins */
    }
    {
        uint32_t t[] = { 0x52800c88U, SVCW }; /* movz w8, #100 */
        EXPECT(svc_site_nr(t, 1) == 100);
    }
    {
        /* Full compiler-style marshal sequence stays walkable. */
        uint32_t t[] = {
            MOVZ(56),
            0x90000000U, /* adrp x0 */
            0x91000021U, /* add x1, x1, #0 */
            0x580000a0U, /* ldr x0, [pc] */
            0x39400000U, /* ldrb w0, [x0] */
            0xa90007e0U, /* stp x0, x1, [sp] */
            0xaa0103e0U, /* mov x0, x1 */
            SVCW
        };
        EXPECT(svc_site_nr(t, 7) == 56);
    }
    ENDCASE();
}

static void t_site_nr_window(void)
{
    CASE("site-nr-window");
    {
        uint32_t t[13];
        t[0] = MOVZ(56);
        for (int i = 1; i <= 11; i++)
            t[i] = NOPW;
        t[12] = SVCW;
        EXPECT(svc_site_nr(t, 12) == 56); /* back == 12 still reaches */
    }
    {
        uint32_t t[14];
        t[0] = MOVZ(56);
        for (int i = 1; i <= 12; i++)
            t[i] = NOPW;
        t[13] = SVCW;
        EXPECT(svc_site_nr(t, 13) == -1); /* distance 13: out of window */
    }
    EXPECT(svc_site_nr((uint32_t[]){ SVCW }, 0) == -1); /* at == 0 */
    {
        /* movk is walkable but never a number source. */
        uint32_t t[] = { 0x72800008U, SVCW };
        EXPECT(svc_site_nr(t, 1) == -1);
    }
    ENDCASE();
}

static void t_site_nr_clobber_stop(void)
{
    CASE("site-nr-clobber-stop");
    {
        uint32_t t[] = { MOVZ(56), 0xaa0103e8U, SVCW };
        EXPECT(svc_site_nr(t, 2) == -1);
    }
    {
        uint32_t t[] = { MOVZ(56), 0xa94023e0U, SVCW };
        EXPECT(svc_site_nr(t, 2) == -1);
    }
    {
        uint32_t t[] = { MOVZ(56), 0xa8c10500U, SVCW };
        EXPECT(svc_site_nr(t, 2) == -1);
    }
    {
        uint32_t t[] = { MOVZ(56), 0x72800008U, SVCW };
        EXPECT(svc_site_nr(t, 2) == -1);
    }
    {
        /* A barrier stops the scan even with an older movz behind it. */
        uint32_t t[] = { MOVZ(99), 0x14000000U, SVCW };
        EXPECT(svc_site_nr(t, 2) == -1);
    }
    ENDCASE();
}

static void t_supported_nr(void)
{
    CASE("supported-nr");
    int yes[] = {
        FP_NR_openat, FP_NR_socket, FP_NR_openat2, FP_NR_newfstatat,
        FP_NR_statx, FP_NR_faccessat, FP_NR_faccessat2, FP_NR_readlinkat,
        FP_NR_getdents64, FP_NR_mkdirat, FP_NR_unlinkat, FP_NR_renameat,
        FP_NR_renameat2, FP_NR_symlinkat, FP_NR_linkat, FP_NR_fchmodat,
        FP_NR_fchmodat2, FP_NR_fchownat, FP_NR_utimensat, FP_NR_chroot,
        FP_NR_statfs, FP_NR_getxattr, FP_NR_chdir, FP_NR_getcwd,
        FP_NR_dup, FP_NR_dup3, FP_NR_sendmsg, FP_NR_sendmmsg,
        FP_NR_recvmmsg,
        FP_NR_accept4, FP_NR_bind, FP_NR_connect, FP_NR_mknodat,
        FP_NR_truncate, FP_NR_ftruncate, FP_NR_brk, FP_NR_close_range,
        FP_NR_rt_sigaction, FP_NR_prctl,
    };
    for (size_t i = 0; i < sizeof(yes) / sizeof(yes[0]); i++)
        EXPECT(fp_svc_is_supported_nr(yes[i]) == 1);
    int no[] = {
        FP_NR_execve, FP_NR_execveat, FP_NR_read, FP_NR_write, FP_NR_mmap,
        /* clone3 is BPF-traced only (wave-A audit fix): an svc-patched
         * clone3 reaches dispatch with uc == NULL and cannot fix up a
         * fork child's stack. */
        FP_NR_mprotect, FP_NR_exit_group, FP_NR_clone, FP_NR_clone3, FP_NR_open_tree,
        FP_NR_io_uring_setup, -1, 0, 9999,
    };
    for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
        EXPECT(fp_svc_is_supported_nr(no[i]) == 0);
    /* fchown/fstat/id rows are gated on fake_id0; uname on compat_uname. */
    g_cfg->fake_id0 = 0;
    EXPECT(fp_svc_is_supported_nr(FP_NR_fchown) == 0);
    EXPECT(fp_svc_is_supported_nr(FP_NR_fstat) == 0);
    EXPECT(fp_svc_is_supported_nr(FP_NR_getuid) == 0);
    EXPECT(fp_svc_is_supported_nr(FP_NR_uname) == 0);
    g_cfg->fake_id0 = 1;
    EXPECT(fp_svc_is_supported_nr(FP_NR_fchown) == 1);
    EXPECT(fp_svc_is_supported_nr(FP_NR_fstat) == 1);
    EXPECT(fp_svc_is_supported_nr(FP_NR_getuid) == 1);
    g_cfg->compat_uname = 1;
    EXPECT(fp_svc_is_supported_nr(FP_NR_uname) == 1);
    g_cfg->compat_uname = 0;
    g_cfg->fake_id0 = 0;
    ENDCASE();
}

static void t_encode_b(void)
{
    CASE("encode-b");
    {
        uint32_t out = 0;
        EXPECT(encode_b(0x1000, 0x1004, &out) == 1);
        EXPECT(out == 0x14000001U);
    }
    {
        uint32_t out = 0;
        EXPECT(encode_b(0x1000, 0x1000, &out) == 1);
        EXPECT(out == 0x14000000U);
    }
    {
        uint32_t out = 0xdeadbeefU;
        EXPECT(encode_b(0x1000, 0x1002, &out) == 0); /* misaligned */
        EXPECT(encode_b(0x1000, 0x1000 + 0x8000000ULL, &out) == 0);
        EXPECT(out == 0xdeadbeefU); /* rejected: out untouched */
    }
    {
        /* Exact +/-128 MiB range edges, with decode round-trip. */
        uint32_t out = 0;
        EXPECT(encode_b(0x10000000ULL, 0x10000000ULL + 0x7fffffcULL, &out) == 1);
        EXPECT(dec_b(out) == 0x7fffffcLL);
        EXPECT(encode_b(0x18000000ULL, 0x10000000ULL, &out) == 1);
        EXPECT(dec_b(out) == -0x8000000LL);
        out = 0;
        EXPECT(encode_b(0x18000004ULL, 0x10000000ULL, &out) == 0);
        EXPECT(encode_b(0x8001000ULL, 0x1000, &out) == 1); /* -RANGE ok */
        EXPECT(dec_b(out) == -0x8000000LL);
        out = 0;
        EXPECT(encode_b(0x8001004ULL, 0x1000, &out) == 0); /* -RANGE-4 out */
    }
    ENDCASE();
}
static void t_relay_candidate_ok(void)
{
    CASE("relay-candidate-ok");
    const size_t page = 4096;
    const uintptr_t G = (uintptr_t)g_gate_addr;
    const uintptr_t N = G - 0x2000000ULL; /* 32 MiB below the gate */

    /* Only [G, G + 1 MiB) is excluded; pages before and after are usable. */
    EXPECT(relay_candidate_ok(G - 2 * page, N, page) == 1);
    EXPECT(relay_candidate_ok(G - page, N, page) == 1);
    EXPECT(relay_candidate_ok(G - 1, N, page) == 0); /* overlaps window */
    EXPECT(relay_candidate_ok(G, N, page) == 0);
    EXPECT(relay_candidate_ok(G + 0xFF000ULL, N, page) == 0);
    EXPECT(relay_candidate_ok(G + 0x100000ULL, N, page) == 1);
    EXPECT(relay_candidate_ok(G + 0x200000ULL, N, page) == 1);

    /* Explicit -128 MiB..+128 MiB B/BL reachability. */
    const uintptr_t A = 0x10000000ULL;
    EXPECT(relay_candidate_ok(A + 0x7FFF000ULL, A, page) == 1);
    EXPECT(relay_candidate_ok(A + 0x8000000ULL, A, page) == 0);
    EXPECT(relay_candidate_ok(A - 0x8000000ULL, A, page) == 1);
    EXPECT(relay_candidate_ok(A - 0x8001000ULL, A, page) == 0);

    /* Page-range overflow at the top of the address space is rejected. */
    const uintptr_t UMAX = ~(uintptr_t)0;
    const uintptr_t top_wrap = UMAX - (page - 1);
    const uintptr_t top_ok = top_wrap - page;
    EXPECT(relay_candidate_ok(top_wrap, top_wrap, page) == 0);
    EXPECT(relay_candidate_ok(top_ok, top_ok, page) == 1);

    /* A gate window whose +1 MiB end would wrap still excludes the tail. */
    const uint64_t saved_gate = g_gate_addr;
    const uintptr_t wrap_gate = UMAX - 0x80000ULL;
    g_gate_addr = (uint64_t)wrap_gate;
    EXPECT(relay_candidate_ok(wrap_gate - page, wrap_gate - page, page) == 1);
    EXPECT(relay_candidate_ok(wrap_gate, wrap_gate, page) == 0);
    EXPECT(relay_candidate_ok(wrap_gate + 0x10000ULL, wrap_gate, page) == 0);
    g_gate_addr = saved_gate;
    ENDCASE();
}

static void t_emit_relay(void)
{
    CASE("emit-relay");
    uint32_t site_mem[2] = { SVCW, NOPW };
    uint32_t code_mem[10];
    uint32_t *site = &site_mem[0];
    uint32_t br = 0;
    EXPECT(emit_relay(code_mem, site, &br) == 1);
    EXPECT(code_mem[0] == 0xa9bf47f0U);
    EXPECT(code_mem[1] == 0x580000f0U);
    EXPECT(code_mem[2] == 0x10000051U);
    EXPECT(code_mem[3] == 0xd61f0200U);
    EXPECT(code_mem[4] == 0xa8c147f0U);
    /* site -> relay branch lands on the relay code. */
    EXPECT((uintptr_t)site + dec_b(br) == (uintptr_t)code_mem);
    /* relay return branch lands on the instruction after the site. */
    EXPECT((uintptr_t)(code_mem + 5) + dec_b(code_mem[5]) ==
           (uintptr_t)(site + 1));
    {
        uint64_t resume = 0, entry = 0;
        fp_memcpy(&resume, &code_mem[6], sizeof(resume));
        fp_memcpy(&entry, &code_mem[8], sizeof(entry));
        EXPECT(resume == (uint64_t)(uintptr_t)(site + 1));
        EXPECT(entry == (uint64_t)(uintptr_t)fp_svc_entry);
    }
    ENDCASE();
}

/* ---- synthetic ELF helpers for fp_svc_patch_elf ---- */

#define NOTE_OFF 288u
#define TEXT_OFF 324u
#define RO_OFF 336u

static uint8_t *mkelf_note(uint32_t *text, uint8_t *desc20)
{
    size_t total = RO_OFF + 64;
    uint8_t *e = unit_map(total);
    if (!e)
        return 0;
    Elf64_Ehdr *eh = (Elf64_Ehdr *)e;
    eh->e_phoff = 64;
    eh->e_phnum = 4;
    Elf64_Phdr *ph = (Elf64_Phdr *)(e + 64);
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_X | PF_R;
    ph[0].p_vaddr = TEXT_OFF;
    ph[0].p_filesz = ph[0].p_memsz = 12;
    ph[1].p_type = PT_NOTE;
    ph[1].p_vaddr = NOTE_OFF;
    ph[1].p_filesz = ph[1].p_memsz = 36;
    ph[2].p_type = PT_LOAD;
    ph[2].p_flags = PF_R;
    ph[2].p_vaddr = RO_OFF;
    ph[2].p_filesz = ph[2].p_memsz = 64;
    ph[3].p_type = PT_LOAD;
    ph[3].p_flags = PF_R;
    ph[3].p_vaddr = NOTE_OFF;
    ph[3].p_filesz = ph[3].p_memsz = 36;
    {
        Elf64_Nhdr *nh = (Elf64_Nhdr *)(e + NOTE_OFF);
        nh->n_namesz = 4;
        nh->n_descsz = 20;
        nh->n_type = NT_GNU_BUILD_ID;
        fp_memcpy(e + NOTE_OFF + 12, "GNU", 4);
        fp_memcpy(e + NOTE_OFF + 16, desc20, 20);
    }
    fp_memcpy(e + TEXT_OFF, text, 12);
    return e;
}

/* Drive the patcher with the same safe ehdr/phdr split the loader uses. */
static void patch_synth(uintptr_t bias, uint8_t *elf, const char *hint)
{
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(elf + eh->e_phoff);
    fp_svc_patch_elf(bias, eh, ph, hint, 0);
}

static void patch_synth_fb(uintptr_t bias, uint8_t *elf, const char *hint,
                           int is_file_backed)
{
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(elf + eh->e_phoff);
    FpSvcPatchReq req;
    fp_memset(&req, 0, sizeof(req));
    req.load_bias = bias;
    req.ehdr = eh;
    req.phdrs = ph;
    req.path_hint = hint;
    req.is_file_backed = is_file_backed;
    g_relay_page_count = 0;
    fp_svc_patch_batch(&req, 1, 1);
}

/* Cache path the module derives from the note descriptor. */
static void cache_path_for(const uint8_t *desc20, char *out, size_t out_sz)
{
    static const char hx[] = "0123456789abcdef";
    char hex[41];
    for (int i = 0; i < 20; i++) {
        hex[2 * i] = hx[desc20[i] >> 4];
        hex[2 * i + 1] = hx[desc20[i] & 15];
    }
    hex[40] = '\0';
    fp_snprintf(out, out_sz, "/tmp/.fp-svc-%s", hex);
}

static void cache_blob(uint64_t magic, uint32_t gen, uint32_t count, uint32_t flags,
                       uint32_t capacity, const uint64_t *offs,
                       size_t offs_bytes, unsigned char *out, size_t file_len,
                       size_t *len_out)
{
    FpSvcCacheHdr h;
    fp_memset(&h, 0, sizeof(h));
    h.magic = magic;
    h.gen = gen;
    h.count = count;
    h.flags = flags;
    h.capacity = capacity;
    fp_memcpy(out, &h, sizeof(h));
    fp_memcpy(out + sizeof(h), offs, offs_bytes);
    *len_out = sizeof(h) + offs_bytes;
    if (file_len && file_len < *len_out)
        *len_out = file_len; /* truncated body: short read below */
}

static void t_cache_roundtrip(void)
{
    CASE("cache-roundtrip");
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(i * 17 + 3);
    char cpath[FP_PATH_MAX];
    cache_path_for(desc, cpath, sizeof(cpath));

    /* ELF-A: patchable site. First call patches via scan and writes cache. */
    uint32_t textA[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t *elfA = mkelf_note(textA, desc);
    uintptr_t biasA = (uintptr_t)elfA;
    patch_synth(biasA, elfA, "unit-a");
    {
        uint32_t *w = (uint32_t *)(biasA + TEXT_OFF);
        EXPECT(w[0] == MOVZ(56));
        EXPECT((w[1] & 0xfc000000U) == 0x14000000U);
        EXPECT(stub_cache_exists(cpath) == 1);
        EXPECT(stub_cache_len(cpath) ==
               sizeof(FpSvcCacheHdr) + sizeof(uint64_t));
        EXPECT(stub_unexpected() == 0);
    }

    /* ELF-B: same build-id (hence same cache path), different load bias,
     * but an UNSUPPORTED site the scan can never classify. A cache hit
     * still patches it, proving the decode path does not rescan. */
    uint32_t textB[3] = { MOVZ(221), SVCW, NOPW };
    uint8_t *elfB = mkelf_note(textB, desc);
    uintptr_t biasB = (uintptr_t)elfB;
    patch_synth(biasB, elfB, "unit-b");
    {
        uint32_t *w = (uint32_t *)(biasB + TEXT_OFF);
        EXPECT((w[1] & 0xfc000000U) == 0x14000000U);
        /* Relay must be within AArch64 branch range of the site. */
        int64_t d = dec_b(w[1]);
        EXPECT(d > -0x8000000LL && d < 0x8000000LL);
    }
    unit_unmap(elfA, RO_OFF + 64);
    unit_unmap(elfB, RO_OFF + 64);
    ENDCASE();
}

/* Inject one cache variant over a pristine unsupported-site ELF and check
 * whether the site ends up patched. */
static int run_cache_variant(uint64_t magic, uint32_t gen, uint32_t count,
                             uint32_t flags, uint32_t capacity,
                             const uint64_t *offs, size_t offs_n,
                             size_t file_len, const uint8_t *desc)
{
    unsigned char blob[256];
    size_t blen = 0;
    cache_blob(magic, gen, count, flags, capacity, offs, offs_n * sizeof(*offs),
               blob, file_len, &blen);
    char cpath[FP_PATH_MAX];
    cache_path_for(desc, cpath, sizeof(cpath));
    stub_cache_inject(cpath, blob, blen);
    uint32_t text[3] = { MOVZ(221), SVCW, NOPW };
    uint8_t *elf = mkelf_note(text, (uint8_t *)desc);
    uintptr_t bias = (uintptr_t)elf;
    stub_mprot_reset();
    patch_synth(bias, elf, "unit-v");
    uint32_t w = *(uint32_t *)(bias + TEXT_OFF + 4);
    int patched = (w & 0xfc000000U) == 0x14000000U;
    unit_unmap(elf, RO_OFF + 64);
    return patched;
}

static void t_cache_reject(void)
{
    CASE("cache-reject");
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(i * 13 + 7);
    uint64_t good = TEXT_OFF + 4;
    uint64_t nopw = TEXT_OFF + 8;
    uint64_t ro = RO_OFF;
    uint64_t past = 100000;
    /* Control: valid header patches the unscannable site. */
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES,
                             &good, 1, 0, desc) == 1);
    /* Rejection matrix: every variant must fall back to the scan, which
     * finds nothing patchable, so the svc word survives. */
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC ^ 1ULL, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8,
                             MAX_SVC_SITES, &good, 1, 0, desc) == 0);
    /* Gen mismatch is rejected like a bad magic. */
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN + 1, 1, (uint32_t)FP_VERSION << 8,
                             MAX_SVC_SITES, &good, 1, 0, desc) == 0);
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, 0, 1, (uint32_t)FP_VERSION << 8,
                             MAX_SVC_SITES, &good, 1, 0, desc) == 0);
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, ((uint32_t)FP_VERSION << 8) | 1U,
                             MAX_SVC_SITES, &good, 1, 0, desc) == 0);
    /* compat_uname is part of the cache key too: a bit-1 mismatch (cache
     * written without -k uname compat) must also reject. */
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, ((uint32_t)FP_VERSION << 8) | 2U,
                             MAX_SVC_SITES, &good, 1, 0, desc) == 0);
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES - 1,
                             &good, 1, 0, desc) == 0);
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8, 0, &good, 1, 0,
                             desc) == 0);
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 0, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES,
                             &good, 1, 0, desc) == 0);
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, MAX_SVC_SITES + 1, (uint32_t)FP_VERSION << 8,
                             MAX_SVC_SITES, &good, 1, 0, desc) == 0);
    {
        /* count = 2 but only one offset on disk: short body read. */
        uint64_t two[2] = { good, good };
        EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 2, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES,
                                 two, 2, sizeof(FpSvcCacheHdr) + 8,
                                 desc) == 0);
    }
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES,
                             &nopw, 1, 0, desc) == 0); /* not an svc word */
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES, &ro,
                             1, 0, desc) == 0); /* PF_R-only segment */
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES,
                             &past, 1, 0, desc) == 0); /* past the end */
    EXPECT(stub_unexpected() == 0);
    ENDCASE();
}

static void t_cache_flags_fakeid0(void)
{
    CASE("cache-flags-fakeid0");
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(i * 5 + 11);
    uint64_t good = TEXT_OFF + 4;
    g_cfg->fake_id0 = 1;
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, ((uint32_t)FP_VERSION << 8) | 1U,
                             MAX_SVC_SITES, &good, 1, 0, desc) == 1);
    EXPECT(run_cache_variant(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1, (uint32_t)FP_VERSION << 8, MAX_SVC_SITES,
                             &good, 1, 0, desc) == 0);
    g_cfg->fake_id0 = 0;
    ENDCASE();
}

static void t_scan_edges(void)
{
    CASE("scan-edges");
    /* Word 0 of a segment has no lookback room and is never patched,
     * while a later site with a movz before it is. */
    uint32_t text[3] = { SVCW, MOVZ(56), SVCW };
    uint8_t desc[20];
    fp_memset(desc, 0xab, sizeof(desc));
    uint8_t *elf = mkelf_note(text, desc);
    uintptr_t bias = (uintptr_t)elf;
    patch_synth(bias, elf, "unit-edge");
    {
        uint32_t *w = (uint32_t *)(bias + TEXT_OFF);
        EXPECT(w[0] == SVCW);
        EXPECT((w[2] & 0xfc000000U) == 0x14000000U);
    }
    unit_unmap(elf, RO_OFF + 64);
    ENDCASE();
}

static void t_scan_limit_warn(void)
{
    CASE("scan-limit-warn");
    /* 8193 patchable sites: only MAX_SVC_SITES may patch, the rest stays,
     * and exactly one warning is written across repeated calls. */
    const size_t nsvc = MAX_SVC_SITES + 1;
    const size_t nwords = nsvc * 2;
    size_t filesz = nwords * 4 + 2; /* +2: unaligned tail is ignored */
    size_t total = 64 + 56 + filesz;
    uint8_t *e = unit_map(total);
    EXPECT(e != 0);
    if (!e)
        return;
    Elf64_Ehdr *eh = (Elf64_Ehdr *)e;
    eh->e_phoff = 64;
    eh->e_phnum = 1;
    Elf64_Phdr *ph = (Elf64_Phdr *)(e + 64);
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_X | PF_R;
    ph[0].p_vaddr = 0;
    ph[0].p_filesz = ph[0].p_memsz = filesz;
    uint32_t *text = (uint32_t *)(e + 120);
    for (size_t i = 0; i < nsvc; i++) {
        text[2 * i] = MOVZ(56);
        text[2 * i + 1] = SVCW;
    }
    uintptr_t bias = (uintptr_t)(e + 120);
    stub_write_reset();
    fp_svc_patch_elf(bias, eh, ph, "unit-limit", 0);
    EXPECT((text[1] & 0xfc000000U) == 0x14000000U);
    EXPECT(text[2 * MAX_SVC_SITES + 1] == SVCW); /* 8193rd site survives */
    EXPECT(stub_write_calls_fd(2) == 1);
    {
        long wl = 0;
        const char *msg = stub_last_write(2, &wl);
        EXPECT(msg != 0 && strstr(msg, "8192") != 0);
        EXPECT(msg != 0 && strstr(msg, "unit-limit") != 0);
    }
    /* Second call: warn-once latch holds, no second write. */
    fp_svc_patch_elf(bias, eh, ph, "unit-limit", 0);
    EXPECT(stub_write_calls_fd(2) == 1);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(e, total);
    ENDCASE();
}

static void t_safe_phdrs(void)
{
    CASE("safe-phdrs");
    uint32_t text[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(0xa0 + i);
    uint8_t *elf = mkelf_note(text, desc);
    Elf64_Ehdr eh;
    fp_memcpy(&eh, elf, sizeof(eh));
    Elf64_Phdr ph[4];
    fp_memcpy(ph, elf + 64, sizeof(ph));
    /* e_phoff no longer points at the passed table: the patcher must use
     * the phdr argument, never fabricate phdrs from eh + e_phoff. */
    eh.e_phoff = 0x7ffffff0ULL;
    uintptr_t bias = (uintptr_t)elf;
    fp_svc_patch_elf(bias, &eh, ph, "unit-safe", 0);
    EXPECT((*(uint32_t *)(bias + TEXT_OFF + 4) & 0xfc000000U) == 0x14000000U);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(elf, RO_OFF + 64);
    ENDCASE();
}

static unsigned char sitemem[32768] __attribute__((aligned(4096)));

static int mprot_write_runs(uintptr_t *addrs, size_t *lens, int cap)
{
    int n = 0;
    for (int i = 0; i < stub_mprot_count() && n < cap; i++) {
        uintptr_t a;
        size_t l;
        long p;
        stub_mprot_get(i, &a, &l, &p);
        /* publish opens each run PROT_READ|PROT_WRITE (no EXEC), then
         * restores the ELF protection (PROT_READ|PROT_EXEC for .text). */
        if (p == (FP_PROT_READ | FP_PROT_WRITE)) {
            addrs[n] = a;
            lens[n] = l;
            n++;
        }
    }
    return n;
}

static int mprot_had_rwx(void)
{
    for (int i = 0; i < stub_mprot_count(); i++) {
        uintptr_t a;
        size_t l;
        long p;
        stub_mprot_get(i, &a, &l, &p);
        (void)a; (void)l;
        if ((p & (FP_PROT_READ | FP_PROT_WRITE | FP_PROT_EXEC)) ==
            (FP_PROT_READ | FP_PROT_WRITE | FP_PROT_EXEC))
            return 1;
    }
    return 0;
}

static int mprot_count_exact(uintptr_t addr, size_t len, long prot)
{
    int n = 0;
    for (int i = 0; i < stub_mprot_count(); i++) {
        uintptr_t a;
        size_t l;
        long p;
        stub_mprot_get(i, &a, &l, &p);
        if (a == addr && l == len && p == prot)
            n++;
    }
    return n;
}

static void t_group_runs(void)
{
    CASE("group-runs");
    uintptr_t P = (uintptr_t)sitemem;
    FpSvcSite sites[4];
    sites[0].site = (uint32_t *)(P + 0);
    sites[1].site = (uint32_t *)(P + 0x100);
    sites[2].site = (uint32_t *)(P + 0x1000);
    sites[3].site = (uint32_t *)(P + 0x5000);
    for (int i = 0; i < 4; i++)
        sites[i].branch = 0x14000000U + (uint32_t)i;
    stub_mprot_reset();
    Elf64_Phdr ph;
    memset(&ph, 0, sizeof(ph));
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_R | PF_X;
    ph.p_vaddr = 0;
    ph.p_memsz = P + 0x6000;
    publish_sites(sites, 4, &ph, 1, 0, 0);
    {
        /* One RW window per run of contiguous pages: [P,P+2k), then gap. */
        uintptr_t addrs[8];
        size_t lens[8];
        int n = mprot_write_runs(addrs, lens, 8);
        EXPECT(n == 2);
        if (n == 2) {
            EXPECT(addrs[0] == P && lens[0] == 0x2000);
            EXPECT(addrs[1] == P + 0x5000 && lens[1] == 0x1000);
        }
        EXPECT(mprot_had_rwx() == 0); /* .text never mapped RWX */
        /* restore_prot for .text is RX, not RW. */
        EXPECT(mprot_count_exact(P, 0x2000, FP_PROT_READ | FP_PROT_EXEC) == 1);
    }
    /* Unsorted input stops the run at the first out-of-order page: the
     * grouping assumes scan order, and this pins that contract. */
    sites[0].site = (uint32_t *)(P + 0x1000);
    sites[1].site = (uint32_t *)(P + 0);
    sites[2].site = (uint32_t *)(P + 0x2000);
    stub_mprot_reset();
    publish_sites(sites, 3, &ph, 1, 0, 0);
    {
        uintptr_t addrs[8];
        size_t lens[8];
        int n = mprot_write_runs(addrs, lens, 8);
        EXPECT(n >= 1);
        if (n >= 1)
            EXPECT(addrs[0] == P + 0x1000 && lens[0] == 0x1000);
        EXPECT(mprot_had_rwx() == 0);
    }
    EXPECT(stub_unexpected() == 0);
    ENDCASE();
}

static void t_group_empty(void)
{
    CASE("group-empty");
    FpSvcSite sites[1];
    stub_mprot_reset();
    publish_sites(sites, 0, NULL, 0, 0, 1);
    EXPECT(stub_mprot_count() == 0);
    ENDCASE();
}

static void t_shared_page_prot(void)
{
    CASE("shared-page-prot");
    Elf64_Phdr ph[2];
    memset(ph, 0, sizeof(ph));
    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_X;
    ph[0].p_vaddr = 0x1000;
    ph[0].p_memsz = 0x1000;
    ph[1].p_type = PT_LOAD;
    ph[1].p_flags = PF_R | PF_W;
    ph[1].p_vaddr = 0x2000;
    ph[1].p_memsz = 0x1000;
    /* Both segments share the first 16 KiB page: restoring only RX would make
     * the data half read-only after svc patching. */
    EXPECT(page_restore_prot(ph, 2, 0, 0, 0x4000) ==
           (FP_PROT_READ | FP_PROT_WRITE | FP_PROT_EXEC));
    ENDCASE();
}

static void t_relay_reuse(void)
{
    CASE("relay-batch-share");
    g_relay_page_count = 0;
    stub_cache_clear();
    uint32_t ta[3] = { MOVZ(56), SVCW, NOPW };
    uint32_t tb[3] = { MOVZ(56), SVCW, NOPW };
    uint32_t tc[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t da[20], db[20], dc[20];
    for (int i = 0; i < 20; i++) {
        da[i] = (uint8_t)(0x10 + i);
        db[i] = (uint8_t)(0x30 + i);
        dc[i] = (uint8_t)(0x50 + i);
    }
    uint8_t *ea = mkelf_note(ta, da);
    uint8_t *eb = mkelf_note(tb, db);
    uintptr_t ba = (uintptr_t)ea, bb = (uintptr_t)eb;

    /* Interpreter + main in one batch share relay pages while they are RW
     * (page economy preserved without any RX->RW re-mprotect). */
    FpSvcPatchReq reqs[2];
    fp_memset(reqs, 0, sizeof(reqs));
    reqs[0].load_bias = ba;
    reqs[0].ehdr = (const Elf64_Ehdr *)ea;
    reqs[0].phdrs = (const Elf64_Phdr *)(ea + 64);
    reqs[0].path_hint = "unit-a";
    reqs[1].load_bias = bb;
    reqs[1].ehdr = (const Elf64_Ehdr *)eb;
    reqs[1].phdrs = (const Elf64_Phdr *)(eb + 64);
    reqs[1].path_hint = "unit-b";
    stub_mprot_reset();
    fp_svc_patch_batch(reqs, 2, 0);
    EXPECT(g_relay_page_count == 1);
    uintptr_t rbase = g_relay_page_count ? g_relay_pages[0].base : 0;
    EXPECT(rbase != 0);
    EXPECT(g_relay_page_count ? g_relay_pages[0].used == 2 * RELAY_SLOT_BYTES : 0);
    EXPECT(g_relay_page_count ? g_relay_pages[0].sealed == 1 : 0);
    uint32_t wa = *(uint32_t *)(ba + TEXT_OFF + 4);
    uint32_t wb = *(uint32_t *)(bb + TEXT_OFF + 4);
    EXPECT((wa & 0xfc000000U) == 0x14000000U);
    EXPECT((wb & 0xfc000000U) == 0x14000000U);
    EXPECT((uintptr_t)(ba + TEXT_OFF + 4) + dec_b(wa) == rbase);
    EXPECT((uintptr_t)(bb + TEXT_OFF + 4) + dec_b(wb) == rbase + RELAY_SLOT_BYTES);
    /* Relay page sealed RX exactly once, never made RW, never RWX. */
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_EXEC) == 1);
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_WRITE) == 0);
    EXPECT(mprot_had_rwx() == 0);
    /* Text page: RW publish window without X, then RX restore. */
    uintptr_t tpg = (ba + TEXT_OFF) & ~(uintptr_t)(g_page_size - 1);
    EXPECT(mprot_count_exact(tpg, g_page_size, FP_PROT_READ | FP_PROT_WRITE) == 1);
    EXPECT(mprot_count_exact(tpg, g_page_size, FP_PROT_READ | FP_PROT_EXEC) == 1);

    /* A later batch never re-mprotects the sealed relay page RW: it maps a
     * fresh relay page and leaves the sealed one untouched. */
    uint8_t *ec = mkelf_note(tc, dc);
    uintptr_t bc = (uintptr_t)ec;
    stub_mprot_reset();
    patch_synth(bc, ec, "unit-c");
    EXPECT(g_relay_page_count == 2);
    EXPECT((uintptr_t)(bc + TEXT_OFF + 4) +
           dec_b(*(uint32_t *)(bc + TEXT_OFF + 4)) != rbase);
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_WRITE) == 0);
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_EXEC) == 0);
    EXPECT(mprot_had_rwx() == 0);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(ea, RO_OFF + 64);
    unit_unmap(eb, RO_OFF + 64);
    unit_unmap(ec, RO_OFF + 64);
    ENDCASE();
}

static void t_pipeline_prot(void)
{
    CASE("pipeline-no-rwx");
    stub_cache_clear();
    uint32_t text[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(0x90 + i);
    uint8_t *elf = mkelf_note(text, desc);
    uintptr_t bias = (uintptr_t)elf;
    g_relay_page_count = 0;
    stub_mprot_reset();
    patch_synth(bias, elf, "unit-pipe");
    EXPECT((*(uint32_t *)(bias + TEXT_OFF + 4) & 0xfc000000U) == 0x14000000U);
    EXPECT(mprot_had_rwx() == 0);
    EXPECT(g_relay_page_count == 1);
    uintptr_t rbase = g_relay_page_count ? g_relay_pages[0].base : 0;
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_WRITE) == 0);
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_EXEC) == 1);
    EXPECT(g_relay_page_count ? g_relay_pages[0].sealed == 1 : 0);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(elf, RO_OFF + 64);
    ENDCASE();
}

static void t_file_backed_mem_publish(void)
{
    CASE("file-backend-mem-publish");
    stub_cache_clear();
    stub_mem_reset();
    stub_mprot_reset();
    icache_reset();
    uint32_t text[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(0x30 + i);
    uint8_t *elf = mkelf_note(text, desc);
    uintptr_t bias = (uintptr_t)elf;
    patch_synth_fb(bias, elf, "unit-fb", 1);
    uint32_t w = *(uint32_t *)(bias + TEXT_OFF + 4);
    EXPECT((w & 0xfc000000U) == 0x14000000U);
    EXPECT(stub_mem_opens() == 1);
    EXPECT(stub_pwrite_calls() == 1);
    EXPECT(stub_pwrite_ok() == 1);
    /* File-backed .text is never mprotected: only the relay page is (RX). */
    uintptr_t tpg = (bias + TEXT_OFF) & ~(uintptr_t)(g_page_size - 1);
    int text_mprot = 0;
    for (int i = 0; i < stub_mprot_count(); i++) {
        uintptr_t a;
        size_t l;
        long p;
        stub_mprot_get(i, &a, &l, &p);
        if (a <= tpg && tpg < a + l)
            text_mprot++;
    }
    EXPECT(text_mprot == 0);
    EXPECT(g_relay_page_count == 1);
    uintptr_t rbase = g_relay_page_count ? g_relay_pages[0].base : 0;
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_EXEC) == 1);
    EXPECT(rbase && mprot_count_exact(rbase, g_page_size,
                                      FP_PROT_READ | FP_PROT_WRITE) == 0);
    EXPECT(mprot_had_rwx() == 0);
    /* I-cache flushed for the published branch site. */
    uintptr_t site = (uintptr_t)(bias + TEXT_OFF + 4);
    EXPECT(icache_flush_calls == 2); /* relay seal flush + site publish flush */
    EXPECT(icache_flush_lo <= site && site + sizeof(uint32_t) <= icache_flush_hi);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(elf, RO_OFF + 64);
    ENDCASE();
}

static void t_file_backed_mem_open_fail(void)
{
    CASE("file-backend-mem-open-fail");
    stub_cache_clear();
    stub_mem_reset();
    stub_mprot_reset();
    icache_reset();
    uint32_t ta[3] = { MOVZ(56), SVCW, NOPW };
    uint32_t tb[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t da[20], db[20];
    for (int i = 0; i < 20; i++) {
        da[i] = (uint8_t)(0xa0 + i);
        db[i] = (uint8_t)(0xb0 + i);
    }
    uint8_t *ea = mkelf_note(ta, da);
    uint8_t *eb = mkelf_note(tb, db);
    uintptr_t ba = (uintptr_t)ea, bb = (uintptr_t)eb;
    FpSvcPatchReq reqs[2];
    fp_memset(reqs, 0, sizeof(reqs));
    reqs[0].load_bias = ba;
    reqs[0].ehdr = (const Elf64_Ehdr *)ea;
    reqs[0].phdrs = (const Elf64_Phdr *)(ea + 64);
    reqs[0].path_hint = "unit-fb-fail";
    reqs[0].is_file_backed = 1;
    reqs[1].load_bias = bb;
    reqs[1].ehdr = (const Elf64_Ehdr *)eb;
    reqs[1].phdrs = (const Elf64_Phdr *)(eb + 64);
    reqs[1].path_hint = "unit-anon-ok";
    reqs[1].is_file_backed = 0;
    g_relay_page_count = 0;
    stub_mem_open_fail(1);
    fp_svc_patch_batch(reqs, 2, 1);
    /* File-backed ELF skipped cleanly: pristine text, zero pwrite/mprotect. */
    EXPECT(*(uint32_t *)(ba + TEXT_OFF + 4) == SVCW);
    EXPECT(stub_mem_opens() == 1);
    EXPECT(stub_pwrite_calls() == 0);
    uintptr_t tpa = (ba + TEXT_OFF) & ~(uintptr_t)(g_page_size - 1);
    int text_mprot_a = 0;
    uintptr_t tpb = (bb + TEXT_OFF) & ~(uintptr_t)(g_page_size - 1);
    int text_rw_b = 0, text_rx_b = 0;
    for (int i = 0; i < stub_mprot_count(); i++) {
        uintptr_t a;
        size_t l;
        long p;
        stub_mprot_get(i, &a, &l, &p);
        if (a <= tpa && tpa < a + l)
            text_mprot_a++;
        if (a == tpb && l == g_page_size) {
            if (p == (FP_PROT_READ | FP_PROT_WRITE))
                text_rw_b++;
            if (p == (FP_PROT_READ | FP_PROT_EXEC))
                text_rx_b++;
        }
    }
    EXPECT(text_mprot_a == 0);
    /* Batch continues: anon ELF still gets the RW->publish->RX path. */
    EXPECT((*(uint32_t *)(bb + TEXT_OFF + 4) & 0xfc000000U) == 0x14000000U);
    EXPECT(text_rw_b == 1);
    EXPECT(text_rx_b == 1);
    EXPECT(mprot_had_rwx() == 0);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(ea, RO_OFF + 64);
    unit_unmap(eb, RO_OFF + 64);
    ENDCASE();
}

static void t_file_backed_mem_write_fail(void)
{
    CASE("file-backend-write-fail");
    void *mem = unit_map(8192);
    uintptr_t P = (uintptr_t)mem;
    uint32_t *w0 = (uint32_t *)(P + 0x10);
    uint32_t *w1 = (uint32_t *)(P + 0x1010);
    uint32_t *w2 = (uint32_t *)(P + 0x1020);
    *w0 = *w1 = *w2 = SVCW;
    FpSvcSite sites[3];
    sites[0].site = w0;
    sites[0].branch = 0x14000011U;
    sites[1].site = w1;
    sites[1].branch = 0x14000022U;
    sites[2].site = w2;
    sites[2].branch = 0x14000033U;
    stub_mem_reset();
    stub_mprot_reset();
    icache_reset();
    stub_pwrite_eintr(1);      /* first attempt retried */
    stub_pwrite_fail_after(1); /* second site fails */
    publish_sites(sites, 3, NULL, 0, 0, 1);
    EXPECT(*w0 == 0x14000011U); /* first site published */
    EXPECT(*w1 == SVCW);        /* failure stops the loop */
    EXPECT(*w2 == SVCW);        /* remaining site left pristine */
    EXPECT(stub_mem_opens() == 1);
    EXPECT(stub_pwrite_calls() == 3); /* EINTR, write ok, write fail */
    EXPECT(stub_pwrite_ok() == 1);
    EXPECT(stub_mprot_count() == 0);
    EXPECT(icache_flush_calls == 1);
    EXPECT(icache_flush_lo <= (uintptr_t)w0 &&
           (uintptr_t)w0 + 4 <= icache_flush_hi);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(mem, 8192);
    ENDCASE();
}

static void t_file_backed_mem_short_write(void)
{
    CASE("file-backend-mem-short-write");
    void *mem = unit_map(8192);
    uintptr_t P = (uintptr_t)mem;
    FpSvcSite sites[2];
    sites[0].site = (uint32_t *)(P + 0x10);
    sites[0].branch = 0x14000011U;
    sites[1].site = (uint32_t *)(P + 0x1010);
    sites[1].branch = 0x14000022U;
    *(uint32_t *)sites[0].site = SVCW;
    *(uint32_t *)sites[1].site = SVCW;
    stub_mem_reset();
    stub_mprot_reset();
    icache_reset();
    stub_pwrite_short_once(2); /* first pwrite copies 2 of 4 bytes */
    publish_sites(sites, 2, NULL, 0, 0, 1);
    EXPECT(*(uint32_t *)sites[0].site == 0x14000011U); /* remainder retry completed it */
    EXPECT(*(uint32_t *)sites[1].site == 0x14000022U); /* loop continued to site 1 */
    EXPECT(stub_mem_opens() == 1);
    /* site0: short(2) + remainder(2); site1: full 4. */
    EXPECT(stub_pwrite_calls() == 3);
    EXPECT(stub_pwrite_ok() == 3);
    EXPECT(stub_mprot_count() == 0);
    EXPECT(icache_flush_calls == 2); /* one flush per completed site */
    EXPECT(stub_unexpected() == 0);
    unit_unmap(mem, 8192);
    ENDCASE();
}

static void t_st_guaranteed_skip_stat(void)
{
    CASE("st-guaranteed-skips-stat");
    stub_cache_clear();
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(0x70 + i);
    uint32_t text[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t *elf = mkelf_note(text, desc);
    uintptr_t bias = (uintptr_t)elf;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(elf + eh->e_phoff);
    FpSvcPatchReq req;
    fp_memset(&req, 0, sizeof(req));
    req.load_bias = bias;
    req.ehdr = eh;
    req.phdrs = ph;
    req.path_hint = "unit-st-guaranteed";

    g_relay_page_count = 0;
    stub_stat_reset();
    g_known_st = 0;
    g_known_mt = 0;
    stub_mprot_reset();
    fp_svc_patch_batch(&req, 1, 1);
    EXPECT(stub_stat_opens() == 0);
    EXPECT((*(uint32_t *)(bias + TEXT_OFF + 4) & 0xfc000000U) == 0x14000000U);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(elf, RO_OFF + 64);

    /* guaranteed_st=0 keeps the /proc/self/stat single-thread check. */
    uint8_t desc2[20];
    for (int i = 0; i < 20; i++)
        desc2[i] = (uint8_t)(0x80 + i);
    uint32_t text2[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t *elf2 = mkelf_note(text2, desc2);
    uintptr_t bias2 = (uintptr_t)elf2;
    const Elf64_Ehdr *eh2 = (const Elf64_Ehdr *)elf2;
    const Elf64_Phdr *ph2 = (const Elf64_Phdr *)(elf2 + eh2->e_phoff);
    req.load_bias = bias2;
    req.ehdr = eh2;
    req.phdrs = ph2;
    req.path_hint = "unit-st-checked";

    g_relay_page_count = 0;
    stub_stat_reset();
    g_known_st = 0;
    g_known_mt = 0;
    stub_mprot_reset();
    fp_svc_patch_batch(&req, 1, 0);
    EXPECT(stub_stat_opens() == 1);
    EXPECT((*(uint32_t *)(bias2 + TEXT_OFF + 4) & 0xfc000000U) == 0x14000000U);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(elf2, RO_OFF + 64);
    ENDCASE();
}

static void t_seal_fail_atomic(void)
{
    CASE("seal-fail-atomic");
    stub_cache_clear();
    uint32_t text[3] = { MOVZ(56), SVCW, NOPW };
    uint8_t desc[20];
    for (int i = 0; i < 20; i++)
        desc[i] = (uint8_t)(0xc0 + i);
    uint8_t *elf = mkelf_note(text, desc);
    uintptr_t bias = (uintptr_t)elf;
    g_relay_page_count = 0;
    stub_mprot_reset();
    stub_munmap_reset();
    stub_mprot_fail_prot(FP_PROT_READ | FP_PROT_EXEC);
    patch_synth(bias, elf, "unit-seal-fail");
    stub_mprot_clear_fail();
    /* Seal failed: guest .text untouched, relay pool fully unmapped. */
    EXPECT(*(uint32_t *)(bias + TEXT_OFF + 4) == SVCW);
    EXPECT(g_relay_page_count == 0);
    EXPECT(stub_munmap_count() >= 1);
    uintptr_t tpg = (bias + TEXT_OFF) & ~(uintptr_t)(g_page_size - 1);
    int touched = 0, failed_rx = 0;
    for (int i = 0; i < stub_mprot_count(); i++) {
        uintptr_t a;
        size_t l;
        long p;
        stub_mprot_get(i, &a, &l, &p);
        if (a <= tpg && tpg < a + l)
            touched = 1;
        if (p == (FP_PROT_READ | FP_PROT_EXEC))
            failed_rx++;
    }
    EXPECT(touched == 0);
    EXPECT(failed_rx >= 1);
    EXPECT(mprot_had_rwx() == 0);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(elf, RO_OFF + 64);

    /* Same guarantee when the plan came from a valid build-id cache. */
    uint32_t text2[3] = { MOVZ(221), SVCW, NOPW };
    uint8_t desc2[20];
    for (int i = 0; i < 20; i++)
        desc2[i] = (uint8_t)(0xd0 + i);
    uint8_t *elf2 = mkelf_note(text2, desc2);
    uint64_t off = TEXT_OFF + 4;
    unsigned char blob[64];
    size_t blen = 0;
    cache_blob(SVC_CACHE_MAGIC, FP_SVC_CACHE_GEN, 1,
               (uint32_t)FP_VERSION << 8, MAX_SVC_SITES, &off, sizeof(off),
               blob, 0, &blen);
    char cpath2[FP_PATH_MAX];
    cache_path_for(desc2, cpath2, sizeof(cpath2));
    stub_cache_inject(cpath2, blob, blen);
    g_relay_page_count = 0;
    stub_mprot_reset();
    stub_munmap_reset();
    stub_mprot_fail_prot(FP_PROT_READ | FP_PROT_EXEC);
    patch_synth((uintptr_t)elf2, elf2, "unit-seal-fail-hit");
    stub_mprot_clear_fail();
    EXPECT(*(uint32_t *)((uintptr_t)elf2 + TEXT_OFF + 4) == SVCW);
    EXPECT(g_relay_page_count == 0);
    EXPECT(stub_munmap_count() >= 2); /* relay pool + tables: hit emitted a relay */
    {
        uintptr_t tpg2 = ((uintptr_t)elf2 + TEXT_OFF) & ~(uintptr_t)(g_page_size - 1);
        int touched2 = 0, failed_rx2 = 0;
        for (int i = 0; i < stub_mprot_count(); i++) {
            uintptr_t a;
            size_t l;
            long p;
            stub_mprot_get(i, &a, &l, &p);
            if (a <= tpg2 && tpg2 < a + l)
                touched2 = 1;
            if (p == (FP_PROT_READ | FP_PROT_EXEC))
                failed_rx2++;
        }
        EXPECT(touched2 == 0);
        EXPECT(failed_rx2 >= 1);
    }
    EXPECT(mprot_had_rwx() == 0);
    EXPECT(stub_unexpected() == 0);
    unit_unmap(elf2, RO_OFF + 64);
    ENDCASE();
}

int main(void)
{
    stubs_reset_cfg();
    t_movz_decode();
    t_arg_walkable();
    t_arg_clobber();
    t_site_nr();
    t_site_nr_window();
    t_site_nr_clobber_stop();
    t_supported_nr();
    t_encode_b();
    t_relay_candidate_ok();
    t_emit_relay();
    t_cache_roundtrip();
    t_cache_reject();
    t_cache_flags_fakeid0();
    t_scan_edges();
    t_scan_limit_warn();
    t_safe_phdrs();
    t_group_runs();
    t_group_empty();
    t_shared_page_prot();
    t_pipeline_prot();
    t_relay_reuse();
    t_file_backed_mem_publish();
    t_file_backed_mem_open_fail();
    t_file_backed_mem_write_fail();
    t_file_backed_mem_short_write();
    t_st_guaranteed_skip_stat();
    t_seal_fail_atomic();
    SUMMARY("svc_patch");
}
