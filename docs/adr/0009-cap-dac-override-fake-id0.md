# ADR 0009: Emulate CAP_DAC_OVERRIDE for rootfs opens under fake_id0

- **Status:** Accepted
- **Date:** 2026-12-28
- **Supersedes:** none

## Context

Under `-0` (`fake_id0`) the guest sees uid/gid 0 and Linux permission rules
are emulated on the virtual credentials. The host process, however, still
runs with the Android app uid, so opening a rootfs file whose host mode lacks
owner access (for example `0600` or `0000` files in a rootfs image) fails with
`EACCES` even though guest root would be allowed by `CAP_DAC_OVERRIDE`. This
breaks package scripts and runtime tools that rely on root being able to read
or write rootfs files whose mode bits deny the host owner.

## Decision

When `-0` is active and the virtual effective/fsuid are 0, an `EACCES` from
an open-family syscall (`openat`, `openat2`, and the clean-fd fast path) may
retry once after temporarily adding the owner permission bits the open needs
(`u+r`/`u+w`, plus `u+x` for directories or files carrying any execute bit).
The retry is restricted to host paths inside the rootfs upper layer. It is
never used for `:ro` binds, the `overlay_lower` tree, `/proc`, `/sys`, or
`/dev`, nor for `O_PATH` opens or symlinks. The original mode is restored
unconditionally after the retry attempt, including when the retry fails; a
successful open keeps the access already granted to its descriptor.

The emulation is limited to this open-family EACCES retry. It does not grant
other capabilities: metadata/chown/chmod rules, read-only bind refusals, and
host security policies (for example SELinux) remain authoritative, and a
`chmod` that the host refuses simply leaves the original `EACCES` in place.

## Consequences

- Positive: guest-root tools can read/write rootfs files whose host mode
  omitted owner bits, without running the whole runtime as host root.
- Positive: the permission change is short-lived and always restored; the fd
  retains the access it was opened with.
- Negative: the temporary widen is path-based and race-prone if a rootfs
  directory is concurrently mutated by another process; it is confined to
  the rootfs upper layer and a single retry.
- Neutral: hosts where the runtime user cannot `chmod` the file still answer
  `EACCES`; the emulation is best-effort, not a kernel capability.
