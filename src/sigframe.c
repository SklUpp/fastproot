/* arm64 signal-frame helpers (freestanding; shared by loader and unit tests). */
#include "fp_sys.h"

#define FP_EXTRA_MAGIC 0x45585401U

/* Walk sigcontext.__reserved[] strictly by _aarch64_ctx records (magic,size)
 * and relocate an extra_context payload behind a copied rt_sigframe.  The
 * reserved area also contains vector register state, so scanning raw words
 * for EXTRA_MAGIC is unsafe.  Returns 1 when relocated, 0 when no
 * extra_context record is present, and -1 when one is present but
 * cannot be relocated (the caller must refuse the clone). */
int fp_relocate_extra_context(char *resv, size_t resv_len,
                              char *dst, size_t dst_avail)
{
    size_t off = 0;
    while (off + 8 <= resv_len) {
        uint32_t magic = 0, csz = 0;
        fp_memcpy(&magic, resv + off, sizeof(magic));
        fp_memcpy(&csz, resv + off + 4, sizeof(csz));
        if (magic == 0 && csz == 0)
            break;
        if (csz < 8 || (csz & 15U) != 0 || (size_t)csz > resv_len - off)
            return magic == FP_EXTRA_MAGIC ? -1 : 0;
        if (magic == FP_EXTRA_MAGIC && csz < 32)
            return -1;
        if (magic == FP_EXTRA_MAGIC) {
            uint64_t datap = 0;
            uint32_t xsz = 0;
            fp_memcpy(&datap, resv + off + 8, sizeof(datap));
            fp_memcpy(&xsz, resv + off + 16, sizeof(xsz));
            /* parse_user_sigframe: both extra_datap and extra_size must
             * be 16-byte aligned, and so must our relocation target. */
            if (!datap || (datap & 15U) || !xsz || (xsz & 15U) ||
                ((uintptr_t)dst & 15U) || xsz > 65536U ||
                (size_t)xsz > dst_avail)
                return -1;
            fp_memcpy(dst, (const void *)(uintptr_t)datap, (size_t)xsz);
            uint64_t nd = (uint64_t)(uintptr_t)dst;
            fp_memcpy(resv + off + 8, &nd, sizeof(nd));
            return 1;
        }
        off += csz;
    }
    return 0;
}
