# ADR 0004: Enforce read-only binds by inode identity, fail closed

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

`:ro` binds must reject path mutations and fd-based metadata changes. A cache
keyed by fd number is not safe: `CLONE_VM` without `CLONE_FILES`, `vfork`, and
`SCM_RIGHTS` can move descriptors between processes, and a rename can hide the
bind path. For descriptor metadata, trusting a writable alias would make the
policy bypassable.

## Decision

Read-only membership is decided per operation:

- **Path mutations** (`open` for write, unlink, rename, mkdir, path-based
  `chmod`/`chown`, ...) use longest-prefix matching of the guest path against
  the bind table. The policy is path-scoped: a writable alias path is allowed
  even when it reaches the same inode as a read-only bind.
- **Descriptor-scoped metadata** (`fchmod`, `fchown`, `fchownat(AT_EMPTY_PATH)`,
  `utimensat(fd)`) cannot rely on the current path. Every inode opened through
  a read-only bind path is recorded as `(st_dev, st_ino)`. The set has 256
  entries, duplicate suppression, and an overflow flag. A matching inode is
  denied `EROFS` even when the descriptor was obtained through a writable
  alias; on overflow, descriptor metadata is denied fail-closed until the next
  exec. An fd whose inode is absent from the set falls back to the
  readlink/detranslate check, so a descriptor that was never observed through a
  read-only bind path and currently names a writable alias is allowed.

## Consequences

- Positive: descriptor metadata is rename-proof and clone-safe; an fd to a
  known read-only inode cannot change metadata through a writable alias.
- Positive: path checks and fd checks agree on which binds are read-only.
- Negative: path-based writes through a writable alias remain possible; only
  descriptor metadata is constrained by inode identity.
- Negative: inode reuse can cause a false denial until the next exec.
- Negative: cross-process `SCM_RIGHTS` plus rename remains a theoretical
  residual; it is documented in `LIMITATIONS.md`.
