/* Pure syscall policy: fail-closed ENOSYS lookup, errno classes, sockaddr decisions. */
#include "fp_runtime.h"
#include "fp_nr_table.h"


#define FP_ENOSYS_MAX 32

static const FpNrDesc g_nr_table[] = { FP_NR_TABLE_ROWS };

#define FP_COUNT_ENOSYS(nr, name, tiers, enosys) \
    + (((tiers) & FP_TIER_ENOSYS) ? 1 : 0)
enum { FP_ENOSYS_TABLE_COUNT = 0 FP_NR_TABLE(FP_COUNT_ENOSYS) };
#undef FP_COUNT_ENOSYS
_Static_assert(FP_ENOSYS_TABLE_COUNT <= FP_ENOSYS_MAX,
               "ENOSYS tier rows must fit g_enosys_labels");
static uint32_t g_enosys_bits[FP_NR_BITMAP_WORDS];
static const char *g_enosys_labels[FP_ENOSYS_MAX];
static uint8_t g_enosys_ordinal[FP_NR_BITMAP_WORDS * 32U];
static unsigned g_enosys_bits_ready;

/* Built lazily on first trapped syscall; atomic ORs plus release/acquire
 * publish the completed bitmap to concurrent first users. */
static void enosys_build_bits(void)
{
    unsigned n = 0;
    for (size_t i = 0; i < sizeof(g_nr_table) / sizeof(g_nr_table[0]); i++) {
        const FpNrDesc *d = &g_nr_table[i];
        if (!(d->tiers & FP_TIER_ENOSYS)) continue;
        unsigned nr = (unsigned)d->nr;
        if (nr >= FP_NR_BITMAP_WORDS * 32U || n >= FP_ENOSYS_MAX) continue;
        fp_nr_bitmap_set(g_enosys_bits, nr);
        __atomic_store_n(&g_enosys_ordinal[nr], (uint8_t)(n + 1U),
                         __ATOMIC_RELAXED);
        __atomic_store_n(&g_enosys_labels[n],
                         d->enosys ? d->enosys : d->name, __ATOMIC_RELAXED);
        n++;
    }
    __atomic_store_n(&g_enosys_bits_ready, 1U, __ATOMIC_RELEASE);
}

int fp_nr_fail_closed(long nr, const char **label_out)
{
    if (label_out) *label_out = 0;
    if (!__atomic_load_n(&g_enosys_bits_ready, __ATOMIC_ACQUIRE))
        enosys_build_bits();
    /* Original semantics compared the low 16 bits; keep that alias rule. */
    unsigned key = (uint16_t)nr;
    if (!fp_nr_bitmap_test(g_enosys_bits, key)) return 0;
    uint8_t ord = __atomic_load_n(&g_enosys_ordinal[key], __ATOMIC_RELAXED);
    if (!ord) return 0;
    if (label_out)
        *label_out = __atomic_load_n(&g_enosys_labels[ord - 1U],
                                     __ATOMIC_RELAXED);
    return 1;
}


/* Compat namespace may shadow a host path: ENOENT/EACCES/EROFS are worth a retry. */
int fp_errno_compat_retry(long err)
{
    return err == -FP_ENOENT || err == -FP_EACCES || err == -FP_EROFS;
}

/* Only ENOENT falls back to the virtual bind parent's tmp_dir. */
int fp_errno_bind_parent_retry(long err)
{
    return err == -FP_ENOENT;
}


long fp_sockaddr_guest_name_len(const struct fp_sockaddr_un *addr, long addrlen)
{
    if (!addr || addrlen <= 2 || addr->sun_family != FP_AF_UNIX ||
        addr->sun_path[0] == '\0')
        return -1;
    size_t maxp = (size_t)addrlen - 2;
    if (maxp >= sizeof(addr->sun_path)) maxp = sizeof(addr->sun_path) - 1;
    return (long)maxp;
}

long fp_sockaddr_host_name_len(const struct fp_sockaddr_un *kaddr, uint32_t klen)
{
    if (!kaddr || kaddr->sun_family != FP_AF_UNIX || klen <= 2 ||
        kaddr->sun_path[0] == '\0')
        return -1;
    size_t max = (size_t)klen - 2;
    if (max > sizeof(kaddr->sun_path)) max = sizeof(kaddr->sun_path);
    return (long)fp_strnlen(kaddr->sun_path, max);
}

int fp_sockaddr_host_path_fits(size_t len)
{
    return len < sizeof(((struct fp_sockaddr_un *)0)->sun_path);
}

int fp_sockaddr_guest_path_fits(size_t len)
{
    return len < sizeof(((struct fp_sockaddr_un *)0)->sun_path);
}

uint32_t fp_sockaddr_copy_len(uint32_t klen, uint32_t guest_cap)
{
    uint32_t cpy = (klen < guest_cap) ? klen : guest_cap;
    if (cpy > FP_SOCKADDR_STORAGE_SIZE) cpy = FP_SOCKADDR_STORAGE_SIZE;
    return cpy;
}
