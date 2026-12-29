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
  it). The backing file is sized with `ftruncate` and always stays mode
  `0600`. Every generation (named and `IPC_PRIVATE`) allocates a unique
  positive `shmid` atomically (`O_CREAT|O_EXCL` probe); a sidecar
  `.fp-sysv-<id>.meta` carries key/mode/owner metadata and a
  `.fp-sysv-k-<key>` index publishes the current generation for named keys.
  Namespace mutations are serialized by an exclusive flock on
  `.fp-sysv.lock` (always acquired after the per-process mutex).
- `shmat()` maps the backing file with `MAP_SHARED` (`SHM_RDONLY` chooses
  read-only protection) and records the mapping in a per-process attachment
  table.
- `shmdt()` unmaps the recorded mapping.
- `shmctl(IPC_RMID)` (from any process) reads the key from `.meta`, drops
  the key index only if it still names this generation, marks
  `<path>.del`, and defers unlinking while any attachment lives (local or
  foreign): the last detach in any process unlinks backing, `.del` and
  `.meta` and reclaims the slot. Each `shmat()` holds a shared flock on a
  separate descriptor, including `shmat` after `IPC_RMID` from an
  independent process (X11 MIT-SHM) while any attachment remains.
  `shmctl(IPC_STAT)` fills `shmid64_ds` from `.meta` plus `fstat`, probing
  foreign attachments with a non-blocking exclusive flock so `shm_nattch`
  is nonzero for segments attached only by other processes; `IPC_SET`
  publishes the new metadata (tmp + rename/`linkat` publish under the
  control lock) and is visible cross-process; the backing file mode never
  changes. Publish paths work with `--no-link2symlink`: `IPC_SET` replaces
  atomically with `renameat`/`renameat2`, and creation tries
  `renameat2(RENAME_NOREPLACE)` before falling back to `linkat` (with
  `EACCES`/`EPERM`/`ENOSYS`/`EOPNOTSUPP`/`EINVAL` falling back to
  `renameat` after an existence check).
- Guest identity is virtual under `-0` (and `-i`): the preload reads the
  virtual `geteuid`/`getegid` through the gate dispatcher, so `.meta`
  stores the virtual uid/gid, `IPC_STAT` reports it, and permission checks
  (`shmat`/`shmget`/`IPC_RMID`/`IPC_SET`) compare the virtual caller id
  against `.meta`. A guest that drops to virtual uid 1000 via
  `setresuid` is therefore denied a virtual-root-owned `0600` segment
  (`EACCES` on `shmat`, `EPERM` on `IPC_RMID`) and can still attach a
  `0666` segment owned by virtual 0 (X11 MIT-SHM under `-0`), while the
  backing file itself stays `0600`.
- Every syscall the wrappers issue goes through the gate dispatcher, so path
  translation and seccomp policy apply; no host SysV IPC syscall is issued.
  ADR 0006 still governs the kernel-level boundary: the wrappers never call
  `shmget(2)` and there is no tracer.

Limits (explicit, not silent): 64 live segments and 128 attachments per
process; requested `shmat` addresses and `SHM_RND`/`SHM_REMAP` are accepted but
the kernel chooses the address; permission checks use the `.meta` mode bits
(owner/group/other class by uid/egid). Cross-uid works only *virtually*
under `-0`/`-i`: the backing file always stays `0600` and is opened with the
launcher's host credentials, so the `0600` mode restricts only processes
with a different *host* UID, while virtual guest UIDs (including a guest
that called `setresuid` away from virtual root) are governed by `.meta`
(and `IPC_RMID`/`IPC_SET` owner checks); no helper process is introduced
by design, so no host setuid broker exists. Metadata is readable for
`IPC_STAT`/`IPC_RMID` owner checks; supplementary groups are not
consulted; `SHM_LOCK`, `SHM_INFO`/`IPC_INFO` and `SHM_STAT` return `EINVAL`;
recreating a named key after `IPC_RMID` succeeds immediately with a fresh
generation id even while an old attachment pins the previous generation
(never `EBUSY`); segments are visible across `fork` but a new launcher
invocation has a fresh runtime `shm_dir` and `shmget` state.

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
