# ADR 0006: Do not emulate SysV IPC

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

On Android, the app seccomp policy terminates the process with
`SECCOMP_RET_KILL` for the SysV IPC syscalls (`shmget`, `semget`, `msgget`).
A stacked seccomp filter cannot override a higher-precedence kill action. A
ptrace-based tracer can stop the tracee at syscall entry before seccomp
evaluation and rewrite the call; Termux PRoot exposes such a tracer and a
`--sysvipc` emulation of SysV shared memory. fastproot deliberately has no
external tracer (ADR 0001), so it cannot intercept that path; the flag is
accepted only for CLI compatibility.

## Decision

We will not implement SysV IPC. On hosts whose policy allows the calls they
pass through natively to the host namespace; on Android the kill action makes
them unreachable. `/dev/shm` remains a virtual directory backed by the runtime
temp directory; callers that need shared memory must use file-backed mappings,
`memfd_create` (where supported), or pipes. `--sysvipc`, `--no-sysvipc`,
`--ashmem-memfd`, `--shared-tmp`, and `-p` are accepted as compatibility
no-ops for a proot-distro drop-in; emulation of shared memory or shared `/tmp`
is not enabled by them.

## Consequences

- Positive: the documentation and tests do not promise a facility the platform
  cannot provide.
- Negative: PostgreSQL and other software that requires SysV shared memory do
  not run under fastproot on Android.
- Negative: supporting it would require a different interception model, which
  conflicts with ADR 0001.
- Update: [ADR 0010](0010-file-backed-sysv-shm.md) adds file-backed SysV
  shared-memory interposition in `libfp_preload.so` for dynamically linked
  glibc/musl guests. The kernel-level boundary in this ADR is unchanged: no
  tracer, no host SysV syscall interposition, and `--sysvipc` stays a no-op.
