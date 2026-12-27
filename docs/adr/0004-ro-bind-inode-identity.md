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
  a read-only bind path is recorded as `(st_dev, st_ino)` in a 1024-entry
  per-process table with duplicate suppression; once that table is full, new
  inodes are still appended to the shared registry and checked through it. A
  matching inode is denied `EROFS` even when the descriptor was obtained through
  a writable alias. Every observed entry is also appended to a shared, bounded
  registry file under the private runtime directory (keyed by rootfs and bind
  configuration, capped at 65536 16-byte records or 1 MiB and publishing an
  all-ones overflow sentinel). Receivers after `SCM_RIGHTS`, rename out of the
  read-only bind, and processes of the same runtime configuration consult that
  shared file; when its mirror is unavailable or its lock cannot be taken,
  descriptor metadata checks fail closed. If the shared registry file cannot be
  opened/read, only locally observed inodes are tracked and cross-process
  checks fall back to the captured path; absent a writable shared `tmp_dir`,
  cross-process rename boundaries remain. An fd whose inode is absent from both
  sets falls back to the readlink/detranslate check, so a descriptor that was
  never observed through a read-only bind path and currently names a writable
  alias is allowed.

## Consequences

- Positive: descriptor metadata is rename-proof and clone-safe; an fd to a
  known read-only inode cannot change metadata through a writable alias,
  including after `SCM_RIGHTS` or in another process of the same runtime.
- Positive: path checks and fd checks agree on which binds are read-only.
- Negative: path-based writes through a writable alias remain possible; only
  descriptor metadata is constrained by inode identity.
- Negative: inode reuse can cause a false denial until the next exec; the
  per-process table stops at 1024 entries, so without a writable shared
  registry inodes first observed after that point may not be tracked.
- Negative: the shared registry is append-only/best-effort; if its directory is
  not shared or writable across processes, receipt-time pinning and current-path
  checks still apply, but the cross-process rename boundary remains (documented
  in `LIMITATIONS.md`).
