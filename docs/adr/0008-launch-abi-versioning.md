# ADR 0008: Version the launcher/loader ABI explicitly

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

The launcher writes `FpConfig` and the loader reads it; both are shipped
separately in Termux, in the APK, and in staged installs. A mismatch can
misinterpret bind flags or offsets and fail in a way that looks like a guest
bug.

## Decision

`FP_LAUNCH_ABI` is an explicit integer in `include/fp_config.h`. The loader
validates it at startup and refuses to run on a mismatch. Additive changes bump
the ABI only when the layout or semantics change; the probe reports the value.

## Consequences

- Positive: a stale loader or launcher fails loudly instead of misreading
  config.
- Positive: packaging and tests can assert the same ABI.
- Negative: every ABI bump requires rebuilding and reinstalling both artifacts.
- Neutral: `--probe` exposes `cfg_abi` for preflight checks.
