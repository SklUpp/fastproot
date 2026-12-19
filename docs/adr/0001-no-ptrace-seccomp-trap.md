# ADR 0001: Intercept syscalls without a ptrace tracer

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

PRoot intercepts every path-bearing syscall with `ptrace`, which costs two
cross-process stops per call and serializes the guest behind one tracer. On
Android an app is additionally restricted by SELinux and by the platform
seccomp filter, so a tracer cannot rely on being allowed to attach to every
process. At the same time, the runtime must leave real `ptrace` available to
guest debuggers and `strace`.

## Decision

We will not run a ptrace tracer. The launcher installs a seccomp-BPF filter
whose path-bearing syscalls return `SECCOMP_RET_TRAP`; the in-process `SIGSYS`
handler translates the path and re-issues the syscall through the allow-gate.
The guest ELF and its `PT_INTERP` are additionally patched at exec time
(`svc #0` sites) to avoid the trap on the hottest calls.

## Consequences

- Positive: no per-syscall context switch; guest `ptrace` remains free.
  A debugger sees `SIGSYS` stops from `SECCOMP_RET_TRAP`; use
  `handle SIGSYS nostop noprint pass` to let the in-process handler run.
- Positive: the runtime works inside the Android app sandbox without a tracer
  process or extra privileges.
- Negative: the handler runs on the guest thread and must be async-signal-safe.
- Negative: the seccomp gate and the `svc` patcher become part of the ABI and
  must be versioned and tested on every kernel that is claimed.
- Negative: shared libraries and JIT code that cannot be patched fall back to
  the slower trap path.
