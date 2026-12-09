# ADR 0005: Fail closed for unimplemented introspection and mount syscalls

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

Forwarding a syscall that the path engine does not understand can expose host
state or create objects the guest cannot see consistently. Android's own
seccomp filter blocks many of these calls, but a permissive host or a future
Android release may allow them.

## Decision

We will return `ENOSYS` for syscalls that expose mount topology, namespace
state, kernel handles or hidden memory, and for the new mount API:
`open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`,
`mount_setattr`, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`,
`statmount`, `listmount`, `name_to_handle_at`, `open_by_handle_at`,
`memfd_secret`, `map_shadow_stack`, `landlock_*`, `io_uring_*` and
`fanotify_mark`.

## Consequences

- Positive: behavior is deterministic across kernels and Android versions.
- Positive: the guest cannot observe host mount topology through an
  unmediated syscall.
- Negative: software that requires namespaces, io_uring or Landlock does not
  work; this is an explicit product boundary, not an accidental failure.
- Negative: each new kernel API must be triaged into the fail-closed set or
  given a real implementation.
