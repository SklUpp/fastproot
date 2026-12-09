/* Keyed runtime diagnostics.  Fatal keys are always printed (a failed exec is
 * never silent); debug keys require FASTPROOT_DEBUG in the launch environment
 * (any non-empty value; "0" disables).  Both go to stderr as
 * "fastproot: <key>: <detail>", so a failing scenario greps as one key. */
#ifndef FP_DIAG_H
#define FP_DIAG_H

void fp_diag_init(char *const *envp);
int fp_diag_enabled(void);
void fp_diag_fatal(const char *key, const char *detail);
void fp_diag_debug(const char *key, const char *detail);
void fp_diag_trap(long nr, long ret);

#endif
