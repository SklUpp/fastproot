# ADR 0007: Keep the seccomp gate instruction-pointer check as-is

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

The BPF filter checks whether the trapped syscall came from the allow-gate page
so that a re-issued syscall can pass through. Attempts to correct the branch
layout or the high-word comparison changed the behavior of in-process `execve`
re-raising and caused regressions.

## Decision

We will keep the existing gate check byte-for-byte. Diagnostics that need
per-trap information use a separate `noinline` helper so the fast handler frame
does not grow.

## Consequences

- Positive: the known-good execve behavior is preserved.
- Negative: the check remains subtle and must be covered by the golden and
  security suites.
- Neutral: any future change requires a dedicated ADR and a regression test for
  in-process `execve` before it is accepted.
