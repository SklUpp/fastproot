/* Minimal unit-test framework: plain macros, per-case names, summary.
 * No external dependencies; exit code is nonzero on any failure. */
#ifndef FP_UNIT_H
#define FP_UNIT_H

#include <stdio.h>
#include <string.h>

/* Line-buffered output even when redirected to a file: a crashing case
 * must not take its preceding PASS lines (and the sanitizer report
 * location) down with the stdio buffer. */
__attribute__((constructor)) static void u_unbuffered(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);
}

static int u_cases_pass = 0, u_cases_fail = 0;
static int u_checks = 0, u_failed_checks = 0;
static const char *u_case = "";
static int u_case_bad = 0;

#define CASE(name) do {                                 \
        u_case = (name); u_case_bad = 0;                \
        printf("---- %s\n", name);                      \
    } while (0)

#define EXPECT(cond) do {                                                   \
        u_checks++;                                                         \
        if (cond) {                                                         \
        } else {                                                            \
            u_case_bad++; u_failed_checks++;                                \
            printf("  FAIL %s:%d: %s\n", __func__, __LINE__, #cond);         \
        }                                                                   \
    } while (0)

#define EXPECT_STREQ(a, b) do {                                             \
        const char *_a = (a);                                               \
        const char *_b = (b);                                               \
        u_checks++;                                                         \
        if (_a && _b && strcmp(_a, _b) == 0) {                              \
        } else {                                                            \
            u_case_bad++; u_failed_checks++;                                \
            printf("  FAIL %s:%d: <%s> == <%s>\n", __func__, __LINE__,       \
                   _a ? _a : "(null)", _b ? _b : "(null)");                  \
        }                                                                   \
    } while (0)

#define ENDCASE() do {                                                      \
        if (u_case_bad == 0) {                                              \
            u_cases_pass++;                                                 \
            printf("PASS %s\n", u_case);                                    \
        } else {                                                            \
            u_cases_fail++;                                                 \
            printf("FAIL %s (%d bad checks)\n", u_case, u_case_bad);         \
        }                                                                   \
    } while (0)

#define SUMMARY(mod) do {                                                   \
        printf("SUMMARY %s: cases %d pass / %d fail, checks %d (%d failed)\n", \
               mod, u_cases_pass, u_cases_fail, u_checks, u_failed_checks); \
        return u_cases_fail ? 1 : 0;                                        \
    } while (0)

#endif
