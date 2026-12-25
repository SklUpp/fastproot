/* cred -- split from trap.c (Wave 4, behavior-preserving).
 * Guest<->host uid/gid owner mapping and the fake-id setter family.
 * Cross-file declarations live in fp_trap_internal.h. */
#include "fp_runtime.h"
#include "fp_limits.h"
#include "fp_diag.h"
#include "fp_nr_table.h"
#include "fp_trap_internal.h"

uint32_t guest_owner_uid(uint32_t host_uid) {
    return (g_cfg->fake_id0 && host_uid == g_cfg->real_uid) ? g_cfg->target_uid : host_uid;
}

uint32_t guest_owner_gid(uint32_t host_gid) {
    return (g_cfg->fake_id0 && host_gid == g_cfg->real_gid) ? g_cfg->target_gid : host_gid;
}
static int fake_uid_in_set(uint32_t v) {
    return v == g_state.uid || v == g_state.euid || v == g_state.suid;
}

static int fake_gid_in_set(uint32_t v) {
    return v == g_state.gid || v == g_state.egid || v == g_state.sgid;
}

long fake_setuid(long uid) {
    uint32_t u = (uint32_t)uid;
    if (u == 0xffffffffU) return -FP_EINVAL;
    if (g_state.euid == 0) {
        g_state.uid = g_state.euid = g_state.suid = g_state.fsuid = u;
        return 0;
    }
    /* Unprivileged setuid() may only switch the effective id, and only to
     * the real or saved id. */
    if (u != g_state.uid && u != g_state.suid) return -FP_EPERM;
    g_state.euid = g_state.fsuid = u;
    return 0;
}

long fake_setgid(long gid) {
    uint32_t g = (uint32_t)gid;
    if (g == 0xffffffffU) return -FP_EINVAL;
    if (g_state.egid == 0) {
        g_state.gid = g_state.egid = g_state.sgid = g_state.fsgid = g;
        return 0;
    }
    if (g != g_state.gid && g != g_state.sgid) return -FP_EPERM;
    g_state.egid = g_state.fsgid = g;
    return 0;
}

long fake_setreuid(long ruid, long euid) {
    uint32_t ru = (uint32_t)ruid;
    uint32_t eu = (uint32_t)euid;
    uint32_t old_uid = g_state.uid;
    if (g_state.euid != 0 &&
        ((ru != 0xffffffffU && !fake_uid_in_set(ru)) ||
         (eu != 0xffffffffU && !fake_uid_in_set(eu))))
        return -FP_EPERM;
    if (ru != 0xffffffffU) g_state.uid = ru;
    if (eu != 0xffffffffU) g_state.euid = g_state.fsuid = eu;
    if (ru != 0xffffffffU || (eu != 0xffffffffU && eu != old_uid))
        g_state.suid = g_state.euid;
    return 0;
}

long fake_setregid(long rgid, long egid) {
    uint32_t rg = (uint32_t)rgid;
    uint32_t eg = (uint32_t)egid;
    uint32_t old_gid = g_state.gid;
    if (g_state.egid != 0 &&
        ((rg != 0xffffffffU && !fake_gid_in_set(rg)) ||
         (eg != 0xffffffffU && !fake_gid_in_set(eg))))
        return -FP_EPERM;
    if (rg != 0xffffffffU) g_state.gid = rg;
    if (eg != 0xffffffffU) g_state.egid = g_state.fsgid = eg;
    if (rg != 0xffffffffU || (eg != 0xffffffffU && eg != old_gid))
        g_state.sgid = g_state.egid;
    return 0;
}

long fake_setresuid(long ruid, long euid, long suid) {
    uint32_t ru = (uint32_t)ruid;
    uint32_t eu = (uint32_t)euid;
    uint32_t su = (uint32_t)suid;
    if (g_state.euid != 0 &&
        ((ru != 0xffffffffU && !fake_uid_in_set(ru)) ||
         (eu != 0xffffffffU && !fake_uid_in_set(eu)) ||
         (su != 0xffffffffU && !fake_uid_in_set(su))))
        return -FP_EPERM;
    if (ru != 0xffffffffU) g_state.uid = ru;
    if (eu != 0xffffffffU) g_state.euid = g_state.fsuid = eu;
    if (su != 0xffffffffU) g_state.suid = su;
    return 0;
}

long fake_setresgid(long rgid, long egid, long sgid) {
    uint32_t rg = (uint32_t)rgid;
    uint32_t eg = (uint32_t)egid;
    uint32_t sg = (uint32_t)sgid;
    if (g_state.egid != 0 &&
        ((rg != 0xffffffffU && !fake_gid_in_set(rg)) ||
         (eg != 0xffffffffU && !fake_gid_in_set(eg)) ||
         (sg != 0xffffffffU && !fake_gid_in_set(sg))))
        return -FP_EPERM;
    if (rg != 0xffffffffU) g_state.gid = rg;
    if (eg != 0xffffffffU) g_state.egid = g_state.fsgid = eg;
    if (sg != 0xffffffffU) g_state.sgid = sg;
    return 0;
}

long fake_setfsuid(long uid) {
    uint32_t prev = g_state.fsuid;
    uint32_t u = (uint32_t)uid;
    if (u != 0xffffffffU && u != prev && (g_state.euid == 0 || fake_uid_in_set(u)))
        g_state.fsuid = u;
    return (long)prev;   /* setfsuid reports the previous id, never an error */
}

long fake_setfsgid(long gid) {
    uint32_t prev = g_state.fsgid;
    uint32_t g = (uint32_t)gid;
    if (g != 0xffffffffU && g != prev && (g_state.egid == 0 || fake_gid_in_set(g)))
        g_state.fsgid = g;
    return (long)prev;
}

long fake_setgroups(void) {
    return g_state.euid == 0 ? 0 : -FP_EPERM;
}

/* The fd must exist: chown(fd) on a bogus number is EBADF, not a silent 0. */
long fake_fchown(long fd) {
    struct fp_stat st;
    return fp_sc2(FP_NR_fstat, fd, (long)&st) == 0 ? 0 : -FP_EBADF;
}
