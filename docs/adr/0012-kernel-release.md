# ADR 0012: Guest kernel release virtualization via -k

- **Status:** Accepted
- **Date:** 2026-12-30
- **Supersedes:** none

## Context

Rootfs scripts and package managers often inspect `uname -r` and
`/proc/sys/kernel/osrelease` to choose code paths or to satisfy a distribution's
minimum kernel check. Proot and proot-distro expose `-k`/`--kernel-release` for
this purpose, and proot-distro passes a backslash-separated five-field UT Sname
string when it invokes a runtime. fastproot already ships `-k` and a default
release for `--distro` guests; this ADR is **retroactive**: it ratifies the
existing behavior and its boundaries rather than introducing new behavior.

The spoof must not be confused with a capability claim. Different kernel
features are already handled by translation handlers or feature probes, not by
the reported release string, and a guest must not gain syscall semantics just
because it reports a newer kernel.

## Decision

1. `-k REL` / `--kernel-release=REL` sets `compat_uname = 1` and stores `REL`
   in `FpConfig.uts_release` (65 bytes). When `REL` starts with `\`, fastproot
   splits it on `\` as a proot-distro UT Sname tuple
   (`sysname\nodename\release\...`) and keeps the third component; if fewer
   than three components are present, the whole value is kept. Other fields of
   `utsname` are not replaced.
2. With `compat_uname` set, the trap `uname(2)` handler calls the host
   `uname`, replaces only `utsname.release` with `uts_release`, and copies the
   result back to the guest. The `/proc` synthesis hooks additionally serve
   `/proc/sys/kernel/osrelease` from `uts_release` (including `stat`/`access`
   metadata for that path). No other kernel-identity surface is rewritten.
3. `--distro=NAME` auto-enables `compat_uname` with the default release
   `6.6.0-fastproot` only when no explicit `-k` was given. This is a
   documented deviation from a bare runtime invocation: distro guests get a
   stable release unless the caller overrides it. An explicit `-k` always wins.
4. The spoof adds no syscall capability beyond handlers that already exist
   independently of `-k`: plain `clone3` shapes remain translated to `clone` by
   `handle_clone3` (`src/clone.c`). `handle_clone3` returns `-EINVAL` for
   non-zero low-byte exit-signal bits in `flags`, for `CLONE_PIDFD` (`0x1000`)
   and flags bits >= 32, for `exit_signal > 64`, and for malformed
   stack/stack_size pairs; it returns `-ENOSYS` only for nonzero `pidfd`,
   `set_tid`, `set_tid_size`, or `cgroup` fields (fail-closed). `statx` and
   `close_range` retain their existing translation/fallback handlers.
   Host-dependent syscalls (for example `futex_waitv`, `rseq`, robust-list)
   continue to follow the existing feature-probe results, not the spoofed
   release. Internal runtime decisions that need the real kernel version (for
   example the `renameat2` whiteout capability check in `trap.c`) call the
   host `uname` directly and are not affected by `uts_release`.
5. The `uname` row is gated by `FP_TIER_COND_UNAME`. With `compat_uname = 0`
   the BPF builder omits it from the traced set, so `uname` runs natively with
   no `SIGSYS` trap; with `compat_uname = 1` the row is routed to the trap.
   The SVC uname patch is likewise keyed by `compat_uname` (`svc_patch.c`).
   This is the default-off zero-cost boundary (audit note G2): no trap or SVC
   patch cost for callers that do not pass `-k` or `--distro` without `-k`.
6. ABI note (audit note G4): `compat_uname`, `uts_release[65]` and the related
   fields already exist in `FpConfig` at `FP_LAUNCH_ABI` 9. This ADR adds no
   fields, changes no offsets or sizes, and keeps the launch ABI at 9.

## Consequences

- Positive: distro rootfs and scripts see a predictable kernel release without
  requiring a newer host kernel; proot-distro `-k` invocations remain
  compatible.
- Positive: default runs pay no trap fast-path cost and the ABI stays 9.
- Negative: the guest is told a release string that the host does not run;
  tools that infer syscall availability from `uname` alone can misjudge the
  environment. Actual syscall behavior still follows the real kernel,
  feature probes, and translation handlers.
- Negative: only `uname(2)` and `/proc/sys/kernel/osrelease` are virtualized;
  other sources (`/proc/version`, auxv, module metadata) still show the host
  kernel, so a determined guest can observe the mismatch.
- Neutral: the spoof is not a security boundary and grants no host privilege;
  `--distro` changing the default uname release is intentional and documented.
