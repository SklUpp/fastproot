# ADR 0003: Synthesize guest `/proc` identity in the trap layer

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

The kernel executes the loader, not the guest binary. Without synthesis,
`/proc/self/cmdline`, `/proc/self/environ`, `/proc/self/auxv` and mount tables
show the launcher, break `ps`/`gdb`/`df`, and leak host paths. A Tier A preload
cannot fix this for static or Bionic guests, which never load it.

## Decision

The loader records the guest `argv`, `envp`, `auxv` and counts before jumping
to the guest. The trap layer synthesizes `/proc/self/{cmdline,environ,auxv,mounts}`
and `/proc/mounts` from those vectors and the bind table. Guest strings are
read with `process_vm_readv` in bounded chunks; guest pointers are never
dereferenced directly in the signal handler.

## Consequences

- Positive: identity files work for static, glibc, musl and Bionic guests.
- Positive: guest `ps`, `gdb` and `df` see guest values, not the loader.
- Negative: the loader must maintain an ABI for the recorded vectors.
- Negative: `/proc/self/maps` and `/proc/self/status` were initially host
  views. Update: the trap layer now synthesizes `status` (guest name and
  fake-id0 Uid/Gid) and rewrites `maps` rootfs/bind paths to guest paths;
  `/proc/<pid>/{maps,status}` for other pids remain host-backed.
- Negative: `argv`/`envp` traversal stops after 4096 entries, so longer
  vectors are truncated in the synthesized file. `auxv` is copied as bytes and
  capped at `FP_PATH_MAX` (4096 bytes); exceeding that aborts synthesis and
  falls back to normal path handling.
- Negative: if a guest string cannot be read (bad pointer, more than 1 MiB
  without a NUL, or a short write), synthesis aborts: `fake_proc_open` returns
  -1 and the dispatcher falls back to normal path translation (typically the
  host `/proc` view). It does not return `EFAULT` or `E2BIG`.
