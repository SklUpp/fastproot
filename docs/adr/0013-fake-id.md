# ADR 0013: Virtual uid/gid via -i/--change-id

- **Status:** Accepted
- **Date:** 2026-12-30
- **Supersedes:** none

## Context

Android app processes run under a non-root application uid, while rootfs
scripts and package tools expect to be uid/gid 0 or another chosen id.
fastproot already exposes `-0`/`--root-id` and `-i UID[:GID]` /
`--change-id=UID[:GID]` (proot-compatible), with `fake_id0` as the internal
enabling flag and `target_uid`/`target_gid` as the single target. This ADR
ratifies those semantics, the virtual credential state, the DAC emulation
boundary, and the decision not to add a separate `--fake-id` option.

## Decision

1. **Interface.** `-i UID[:GID]` and `--change-id=UID[:GID]` accept decimal
   `UID` and optional `GID` only; a missing `GID` defaults to `UID`. They set
   `fake_id0 = 1` and `target_uid`/`target_gid`. `-0`/`--root-id` is the
   shorthand for target 0:0. `--distro=NAME` is a third enabling path: when no
   explicit `-0`/`-i`/`--change-id` was given, it sets `fake_id0 = 1` with
   target 0:0 (and therefore reaches the virtual-root DAC branch below);
   explicit id options always win. Invalid or empty id specs exit with
   status 2.
2. **Single host mapping.** Only the host real uid/gid is mapped:
   `guest_owner_uid(host_uid)` returns `target_uid` when `fake_id0` is set and
   `host_uid == real_uid`, otherwise it returns `host_uid` unchanged; the gid
   rule is identical (`cred.c`). There is no arbitrary uid/gid translation
   table and no per-file virtual ownership store: files owned by other host
   uids keep those host ids, and `stat` reports the mapping only for the real
   host uid/gid.
3. **Virtual credentials.** The loader starts with uid/euid/suid/fsuid =
   `target_uid` and gid/egid/sgid/fsgid = `target_gid` (or restores live ids
   carried across exec in `__FP_IDS`). `setuid`/`setgid`/`setreuid`/
   `setregid`/`setresuid`/`setresgid` operate on `g_state`: a virtual
   effective uid of 0 may set all ids; otherwise changes are limited to ids in
   the current `{uid, euid, suid}` or `{gid, egid, sgid}` sets, with `EPERM`
   outside them. `setfsuid`/`setfsgid` return the previous id, never an error,
   and silently ignore disallowed changes; `setgroups` succeeds only when
   virtual euid is 0. These virtual setters do not call host
   `setresuid`/`setresgid` and never change the host credentials.
4. **Published identity.** With `fake_id0` set, `fp_loader_main` in
   `loader.c` rewrites auxv entries `AT_UID`, `AT_EUID`, `AT_GID`, `AT_EGID`
   from the live virtual state while it builds the guest `new_auxv` array
   (around `loader.c:2217-2248`; there is no separate `build_auxv` function).
   `proc_write_status` in `fake_proc.c` rewrites the `Name:` line from the
   guest executable basename and the `Uid:`/`Gid:` lines from the same live
   state, preserving other lines. The ids are carried across loader restarts
   via `__FP_IDS`.
5. **CAP_DAC_OVERRIDE emulation only for virtual root.** The open-family
   `EACCES` retry from [ADR 0009](0009-cap-dac-override-fake-id0.md) is
   eligible only when `fake_id0` is set **and** virtual euid and fsuid are both
   0 (`dac_override_eligible`). Branches: `-0` and `-i 0:GID` qualify while
   virtual euid/fsuid stay 0; `-i 1000` (or any non-zero target, and a virtual
   root that later drops euid/fsuid to non-zero) does not widen. Eligibility
   remains restricted to host paths in the rootfs upper layer, never `:ro`
   binds, overlay lower, `/proc`, `/sys`, `/dev`, `O_PATH`, or symlinks; the
   mode widen is temporary and restored, and is one `EACCES` retry, not a
   kernel capability.
6. **Host SELinux and containment boundary.** Virtual ids never alter host
   credentials, SELinux labels, or Android app-sandbox enforcement. The guest
   runs in the loader's host uid/address space and host SELinux remains
   authoritative for every host access, as in ADR 0009. This is a containment
   and identity-translation model, **not a security sandbox**: claimed
   virtual uid/gid 0 does not grant host capabilities, does not bypass host
   `/proc` or SELinux denials, and leaves host-derived `/proc/self/status`
   fields such as `CapEff` untouched.
7. **No new `--fake-id` flag.** `-i`/`--change-id` is the existing interface
   for arbitrary ids and `-0`/`--root-id` for uid 0. A `--fake-id` alias or
   new option is rejected/deferred: it would add a second name for the same
   semantics and fragment CLI/man/help compatibility. Revisit only with
   concrete demand evidence (for example a documented third-party invocation
   or compatibility requirement that cannot use `-i`/`--change-id`); until
   then no alias is accepted.

## Consequences

- Positive: rootfs tools can run as virtual root or a chosen non-root uid
  without host privileges or ptrace.
- Positive: `-i 0:GID` gets the same DAC open retry as `-0` while non-zero
  ids do not silently widen file modes; auxv and
  `/proc/self/status` stay consistent with guest `getuid`/`geteuid` after
  virtual credential changes.
- Negative: virtual euid 0 does not provide real capabilities; operations
  requiring host capabilities, module loading, or SELinux-allowed host access
  still fail with host errno. The single real-uid mapping cannot emulate
  ownership for other host uids, and host-originated status lines can reveal
  the host uid/capability state.
- Negative: DAC widening is path-based and race-prone against concurrent
  rootfs mutation (as recorded in ADR 0009); it is best-effort and confined to
  the rootfs upper layer.
- Neutral: no `--fake-id` alias exists; callers must use `-i`/`--change-id`.
