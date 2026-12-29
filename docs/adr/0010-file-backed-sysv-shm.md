# ADR 0010: File-backed SysV shared memory in the preload library

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

ADR 0006 declined kernel SysV IPC emulation because fastproot has no ptrace
tracer and Android's seccomp policy kills `shmget`/`shmat`/`shmdt`/`shmctl`.
PostgreSQL and X11 MIT-SHM still call the libc wrappers, and on hosts where the
calls are not killed they reach the host kernel namespace unseen by path
translation. Tier A already injects `libfp_preload.so` for glibc and musl
guests through `LD_PRELOAD`, which can interpose those four symbols without a
tracer or a launch-ABI change.

## Decision

`libfp_preload.so` implements minimal file-backed SysV shared memory:

- `shmget(key, size, shmflg)` creates or opens a regular file under the
  guest's `/dev/shm` view (translated to `g_cfg->shm_dir/.fp-sysv-<id>` when
  compat `/dev/shm` is active, or the explicit `/dev/shm` bind when one covers
  it). The backing file is sized with `ftruncate`. `IPC_PRIVATE` allocates a
  process-unique id; named keys map deterministically to a positive id so
  separate processes agree on the identifier.
- `shmat()` maps the backing file with `MAP_SHARED` (`SHM_RDONLY` chooses
  read-only protection) and records the mapping in a per-process attachment
  table.
- `shmdt()` unmaps the recorded mapping; `shmctl(IPC_RMID)` marks the
  segment deleted but defers unlinking the backing file while any
  attachment lives (local or foreign): deletion is persisted as a
  `<path>.del` marker, and the last detach in any process unlinks both
  files and reclaims the slot. Each `shmat()` holds a shared flock on a
  separate descriptor. `shmctl(IPC_STAT)` fills `shmid64_ds` from `fstat`
  plus the in-process segment record, probing foreign attachments with a
  non-blocking exclusive flock so `shm_nattch` is nonzero for segments
  attached only by other processes; `IPC_SET` updates the recorded mode.
- Every syscall the wrappers issue goes through the gate dispatcher, so path
  translation and seccomp policy apply; no host SysV IPC syscall is issued.
  ADR 0006 still governs the kernel-level boundary: the wrappers never call
  `shmget(2)` and there is no tracer.

Limits (explicit, not silent): 64 live segments and 128 attachments per
process; requested `shmat` addresses and `SHM_RND`/`SHM_REMAP` are accepted but
the kernel chooses the address; permission bits are reported in `IPC_STAT`
but only host-file `0600` access is enforced; `SHM_LOCK`, `SHM_INFO`/`IPC_INFO`
and `SHM_STAT` return `EINVAL`; named keys that differ only in bit 31 collide
after masking to a positive identifier; recreating a named key with
`shmget(key, size, IPC_CREAT)` after `IPC_RMID` while an old attachment still
pins the backing file returns `EBUSY` (the deterministic key-to-`shmid`
mapping cannot host two live generations) until the last detach reaps the
backing file, after which the key recreates normally; segments are visible
across `fork` but a new launcher invocation has a fresh runtime `shm_dir` and
`shmget` state.

## Consequences

- Positive: PostgreSQL and X11-style `shmget`/`shmat` sequences work in glibc
  and musl guests without killing Android seccomp or changing `FpConfig`/ABI.
- Positive: zero external dependencies; the backing files live in the
  runtime temp directory that the launcher already removes on exit.
- Negative: the emulation is per-process state plus shared files, not a real
  kernel IPC namespace; cross-launcher sharing and the full `shmctl` command
  set are unsupported.
- Negative: `--sysvipc` remains a compatibility no-op; emulation is always
  active in the preload library (and absent under `--no-preload` or for
  static guests, which call the kernel directly and keep ADR 0006 behavior).
