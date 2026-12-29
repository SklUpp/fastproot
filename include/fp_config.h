#ifndef FP_CONFIG_H
#define FP_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#define FP_MAGIC        0x46505254U /* "FPRT" */
#define FP_VERSION      3U
#define FP_PATH_MAX     4096
#define FP_MAX_BINDS    128
#define FP_GATE_ADDR    0x4000000000ULL
#define FP_GATE_DISPATCH_OFF 64U
#define FP_GATE_CLONE_OFF    80U
#define FP_TRAP_TAG     0x4650U
#define FP_DIR_CACHE_SZ 512
#define FP_FD_CACHE_SZ  64
#define FP_FD_CACHE_MIN 8192
#define FP_SCRATCH_SLOTS 1024
#define FP_PRELOAD_GUEST_PATH "/.fp/libfp_preload.so"

/* Launcher -> loader launch ABI.  The launcher exports __FP_ABI in the
 * environment and writes an FpCfgHeader immediately before the FpConfig
 * payload on FP_CFG_FD (and on FP_CFG_FILE, which carries the same bytes).
 * Bump FP_LAUNCH_ABI whenever the payload layout or launch semantics change:
 * the loader refuses to consume any config field unless its own constant, the
 * environment value and the header all agree. */
#define FP_LAUNCH_ABI    9U
#define FP_ABI_ENV       "__FP_ABI"
#define FP_PROBE_ENV     "__FP_PROBE"
#define FP_CFG_HDR_MAGIC 0x46504348U /* "FPCH" */

typedef struct {
    uint32_t magic;   /* FP_CFG_HDR_MAGIC */
    uint32_t abi;     /* FP_LAUNCH_ABI */
    uint32_t version; /* FP_VERSION */
    uint32_t size;    /* header + fixed config + nbinds FpBind entries */
} FpCfgHeader;
_Static_assert(sizeof(FpCfgHeader) == 16, "FpCfgHeader must stay 4x u32 wide");

typedef struct {
    char host[FP_PATH_MAX];
    char guest[FP_PATH_MAX];
    uint32_t hlen;
    uint32_t glen;
    uint32_t ro; /* bind is read-only: mutations answer EROFS */
} FpBind;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t gate_addr;
    uint64_t page_size;
    uint16_t trap_tag;
    uint8_t fake_id0;
    uint8_t link2symlink;
    uint8_t compat_uname;
    uint8_t svc_patch;
    uint8_t verbose;
    uint8_t use_preload;
    uint8_t set_umask;
    uint8_t android_compat;
    uint8_t isolate_abstract; /* tag abstract AF_UNIX names per runtime view */
    uint8_t fake_proc_stat;   /* synthesize /proc/{stat,loadavg,uptime} */
    uint8_t resolv_override;
    uint8_t track_close;      /* trap close(2) to invalidate guest fd caches */
    uint32_t real_uid;
    uint32_t real_gid;
    uint32_t target_uid;
    uint32_t target_gid;
    uint32_t guest_umask;
    uint32_t rlim_nofile;
    char uts_release[65];
    char loader_path[FP_PATH_MAX];
    char preload_path[FP_PATH_MAX];
    char cfg_file[FP_PATH_MAX];
    char tmp_dir[FP_PATH_MAX];
    char rt_dir[FP_PATH_MAX];   /* private runtime files, hidden from guest paths */
    char unix_dir[FP_PATH_MAX]; /* private runtime dir for long AF_UNIX aliases */
    char rootfs[FP_PATH_MAX];
    char overlay_lower[FP_PATH_MAX]; /* lower rootfs when rootfs is an overlay upper */
    char linkerconfig_file[FP_PATH_MAX];
    char resolv_file[FP_PATH_MAX];
    char shm_dir[FP_PATH_MAX];
    uint32_t rootfs_len;
    uint32_t nbinds;
    FpBind binds[FP_MAX_BINDS];
} FpConfig;

/* Wire payload is variable-length: fixed config followed by exactly
 * nbinds bind records, so a bindless launch writes ~50 KiB, not 1.1 MiB. */
#define FP_CFG_FIXED_SIZE ((size_t)offsetof(FpConfig, binds))
#define FP_CFG_PAYLOAD_SIZE_FOR(nbinds) \
    (sizeof(FpCfgHeader) + FP_CFG_FIXED_SIZE + (size_t)(nbinds) * sizeof(FpBind))

typedef struct {
    char guest_exe[FP_PATH_MAX];
    char guest_cwd[2][FP_PATH_MAX]; /* double-buffered; guest_cwd_cur indexes the live slot */
    uint32_t guest_cwd_cur;
    uint32_t uid, euid, suid, fsuid;
    uint32_t gid, egid, sgid, fsgid;
    uint8_t dumpable;
    uint8_t pad[3];
} FpProcState;

#endif
