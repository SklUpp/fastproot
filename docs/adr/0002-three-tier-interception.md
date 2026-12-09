# ADR 0002: Keep three interception tiers

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

A single interception mechanism cannot be both fast and universal. Native
syscalls must stay free, code that the loader controls can be patched, and
shared libraries, static Go binaries and JIT code cannot be patched reliably.

## Decision

We will keep three tiers:

1. **Tier 0** — `SECCOMP_RET_ALLOW` for hot syscalls with no path argument.
2. **Tier B** — pre-exec patching of `svc #0` in the main ELF and `PT_INTERP`.
3. **Tier C** — `SECCOMP_RET_TRAP` plus `SIGSYS` for everything else.

Tier A (`libfp_preload.so`) remains an additional fast path for glibc and musl
guests; it is not a replacement for Tier C.

## Consequences

- Positive: hot paths stay native, patched paths avoid the kernel trap, and
  unpatched code still gets correct translation.
- Negative: each tier has its own state and failure modes; tests must cover the
  same guest through all applicable tiers.
- Negative: the `svc` cache and the preload library are additional artifacts to
  package and version.
- Neutral: a guest that deliberately calls the allow-gate directly bypasses
  translation; this is documented and accepted for the trusted-tool model.
