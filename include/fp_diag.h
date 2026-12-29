/* Keyed runtime diagnostics on stderr ("fastproot: <key>: <detail>").  Fatal
 * keys always print; debug keys need non-empty FASTPROOT_DEBUG ("0" disables). */
#ifndef FP_DIAG_H
#define FP_DIAG_H

void fp_diag_init(char *const *envp);
int fp_diag_enabled(void);
void fp_diag_fatal(const char *key, const char *detail);
void fp_diag_debug(const char *key, const char *detail);
void fp_diag_trap(long nr, long ret);

#endif
