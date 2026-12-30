#ifndef FP_LAUNCHER_INTERNAL_H
#define FP_LAUNCHER_INTERNAL_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include "fp_config.h"

/* Shared launcher state/helpers across fastproot.c and launcher_*.c. */
extern volatile sig_atomic_t g_snapshot_signal;

int write_cfg_payload(int fd, const FpConfig *cfg);
void json_escape(char *out, size_t out_sz, const char *in);

/* BPF seccomp gate. */
int install_seccomp(const FpConfig *cfg);
int fp_bpf_traced_count(const FpConfig *cfg);
/* Gate page and preflight probes. */
void *map_gate_page(const FpConfig *cfg);
int run_probe_mode(FpConfig *cfg);
int doctor_report(FpConfig *cfg);
/* Snapshot/copy/remove/diff helpers. */
int copy_tree(const char *src, const char *dst);
int remove_tree(const char *path);
void snap_hardlinks_free(void);
void diff_tree(const char *rel, const char *orig, const char *snap);
void ov_diff_tree(const char *rel, const char *lower, const char *upper,
                  int parent_opaque);

#endif
