# ADR 0006: Do not emulate SysV IPC

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

On Android, the app seccomp policy terminates the process with
`SECCOMP_RET_KILL` for the SysV IPC syscalls (`shmget`, `semget`, `msgget`).
A stacked seccomp filter cannot override a higher-precedence kill action, and
fastproot does not use a ptrace tracer that could intercept before the filter.

## Decision

We will not implement SysV IPC. `/dev/shm` remains a virtual directory backed
by the runtime temp directory; callers that need shared memory must use
file-backed mappings, `memfd_create` (where supported), or pipes.

## Consequences

- Positive: the documentation and tests do not promise a facility the platform
  cannot provide.
- Negative: PostgreSQL and other software that requires SysV shared memory do
  not run under fastproot on Android.
- Negative: supporting it would require a different interception model, which
  conflicts with ADR 0001.
