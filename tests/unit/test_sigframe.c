/* Unit tests for the arm64 signal-frame extra_context walker. */
#include "unit.h"
#include "stubs.h"
#include "../../src/sigframe.c"

static void put32(unsigned char *p, size_t off, uint32_t v)
{
    memcpy(p + off, &v, sizeof(v));
}

static void put64(unsigned char *p, size_t off, uint64_t v)
{
    memcpy(p + off, &v, sizeof(v));
}

static uint64_t get64(const unsigned char *p, size_t off)
{
    uint64_t v;
    memcpy(&v, p + off, sizeof(v));
    return v;
}

int main(void)
{
    unsigned char resv[4096] __attribute__((aligned(16)));
    unsigned char dst[128] __attribute__((aligned(16)));
    unsigned char payload[32] __attribute__((aligned(16)));
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (unsigned char)(0xa0 + i);

    CASE("relocates only the real extra_context record");
    memset(resv, 0, sizeof(resv));
    memset(dst, 0, sizeof(dst));
    put32(resv, 0, 0x46508001U);  /* FPSIMD_MAGIC */
    put32(resv, 4, 528U);
    put64(resv, 16, 0x0000000045585401ULL); /* v0 low: looks like EXTRA_MAGIC */
    put64(resv, 24, 64ULL);
    put64(resv, 32, 1ULL);
    put32(resv, 528, 0x45585401U); /* EXTRA_MAGIC */
    put32(resv, 532, 32U);
    put64(resv, 536, (uint64_t)(uintptr_t)payload);
    put32(resv, 544, (uint32_t)sizeof(payload));
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)dst, sizeof(dst)) == 1);
    EXPECT(memcmp(dst, payload, sizeof(payload)) == 0);
    EXPECT(get64(resv, 536) == (uint64_t)(uintptr_t)dst);
    ENDCASE();

    CASE("ignores EXTRA_MAGIC inside vector register state");
    memset(resv, 0, sizeof(resv));
    memset(dst, 0, sizeof(dst));
    put32(resv, 0, 0x46508001U);
    put32(resv, 4, 528U);
    put64(resv, 16, 0x0000000045585401ULL);
    put64(resv, 24, 64ULL);
    put64(resv, 32, 1ULL);
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)dst, sizeof(dst)) == 0);
    EXPECT(get64(resv, 32) == 1ULL);
    ENDCASE();

    CASE("rejects malformed record and undersized destination");
    memset(resv, 0, sizeof(resv));
    put32(resv, 0, 0x45585401U);
    put32(resv, 4, 4U); /* size below header */
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)dst, sizeof(dst)) == -1);
    memset(resv, 0, sizeof(resv));
    put32(resv, 0, 0x45585401U);
    put32(resv, 4, 32U);
    put64(resv, 8, (uint64_t)(uintptr_t)payload);
    put32(resv, 16, (uint32_t)sizeof(payload));
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)dst, 8) == -1);
    EXPECT(get64(resv, 8) == (uint64_t)(uintptr_t)payload);
    put64(resv, 8, (uint64_t)(uintptr_t)(payload + 1)); /* unaligned datap */
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)dst, sizeof(dst)) == -1);
    put64(resv, 8, (uint64_t)(uintptr_t)payload);
    put32(resv, 16, 24U); /* extra_size not 16-byte aligned */
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)dst, sizeof(dst)) == -1);
    put32(resv, 16, (uint32_t)sizeof(payload));
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)(dst + 1), sizeof(dst) - 1) == -1); /* unaligned dst */
    put64(resv, 8, (uint64_t)(uintptr_t)payload);
    put32(resv, 16, 70000U); /* oversized payload */
    EXPECT(fp_relocate_extra_context((char *)resv, sizeof(resv),
                                     (char *)dst, sizeof(dst)) == -1);
    ENDCASE();

    SUMMARY("sigframe");
}
