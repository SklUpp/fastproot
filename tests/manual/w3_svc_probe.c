/* W3.2 probe: svc stats land in the fixed <pid&31> bucket via temp+rename,
 * keeping the "hits misses evictions\n" format, with no per-pid file and no
 * leftover temp file. */
#include <stdio.h>
#include <stddef.h>
#include "../unit/stubs.h"
#include "../../src/svc_patch.c"

int main(void)
{
    int fail = 0;
    stubs_reset_cfg();
    /* stubs' fake gate reports pid 1234: 1234 & 31 == 18. */
    g_cache_hits = 7;
    g_cache_misses = 3;
    g_cache_evictions = 1;
    svc_stats_write();

    const char *bucket = "/tmp/.fp-svc-stats/18";
    const char *tmp = "/tmp/.fp-svc-stats/18.tmp.1234";
    const char *perpid = "/tmp/.fp-svc-stats/1234";
    char want[32];
    int want_len = fp_snprintf(want, sizeof(want), "%u %u %u\n",
                               g_cache_hits, g_cache_misses, g_cache_evictions);

    if (!stub_cache_exists(bucket)) {
        printf("FAIL bucket %s missing\n", bucket);
        fail = 1;
    }
    if (stub_cache_exists(tmp)) {
        printf("FAIL temp %s left behind\n", tmp);
        fail = 1;
    }
    if (stub_cache_exists(perpid)) {
        printf("FAIL per-pid file %s written\n", perpid);
        fail = 1;
    }
    if (stub_cache_len(bucket) != (size_t)want_len) {
        printf("FAIL stats len %zu want %d\n", stub_cache_len(bucket), want_len);
        fail = 1;
    }
    if (stub_unexpected() != 0) {
        printf("FAIL unexpected syscalls %ld\n", stub_unexpected());
        fail = 1;
    }
    printf("%s w3_svc_probe: bucket=%s len=%zu format='%s'\n",
           fail ? "FAIL" : "PASS", bucket, stub_cache_len(bucket), want);
    return fail;
}
