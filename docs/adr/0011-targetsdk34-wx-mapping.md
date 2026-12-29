# ADR 0011: Run under targetSdk 34/35 W^X and execmod constraints

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

The normal APK target is API 28. Raising `targetSdk` to 34/35 enables newer
SELinux/seccomp/`execmem` restrictions: file-backed executable mappings from
app-writable storage can be denied with `EACCES`/`EPERM`, and SELinux
`execmod` denies execute access to a private file mapping once its pages have
been modified (or the file is not labeled for execmod). The loader's
`map_elf_fd()` maps guest binaries and their `PT_INTERP` interpreter both from
files and, for shared-page/weird-geometry images, through an anonymous copy.
On Android an ELF shared object loaded by the guest linker can hit the same
W^X refusal, and the loader must not assume `/proc/self/fd/N` `faccessat` can
prove execute permission when `/proc` is restricted.

## Decision

1. `map_elf_fd()` resets the reservation with anonymous
   `mmap(base_res, span, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED)` at
   the entry of the copy path, before copying bytes. Any half-finished
   file-backed executable mapping from a failed mmap attempt is discarded, so
   the copy path never leaves file-backed `PROT_EXEC` pages behind.
2. The launcher accepts the optional `--wx-so-fallback` flag and delivers it
   to the loader as the internal `__FP_WXSO=1` environment marker (no
   `FpConfig` field and no `FP_LAUNCH_ABI` bump). `init_proc_state` in
   `loader.c` enables `g_wx_so_fallback` only for an exact `__FP_WXSO=1`
   value. The marker stays visible in the guest environment so the preload
   tier can read it (decision 5); across in-process exec chains
   `exec_build_and_run` strips stale `__FP_WXSO` entries from the
   loader-restart environment and re-adds one `__FP_WXSO=1` when
   `g_wx_so_fallback` is set. When enabled, an `ET_DYN` image without
   `PT_INTERP` (shared object / dynamic linker loaded by the loader) is
   mapped through the anonymous copy path even if the host allows the file
   mmap; the existing `EACCES`/`EPERM` retry through the copy path remains
   unconditional for all images. Loader-side scope is the main ELF and its
   `PT_INTERP`; dynamic guest mappings are covered by the preload tier
   (decision 5) for PLT `mmap`/`mmap64` calls only.
3. Execute-permission validation in `loader.c` keeps the mode-bit check
   against our real uid/gid from `fstat` as the authoritative fallback when
   `faccessat(..., X_OK)` fails with `ENOENT`/`ENOTDIR`/`EACCES` (restricted
   `/proc` or SELinux), and rejects non-regular files and files with no
   execute bit before parsing ELF headers. Path execute checks during exec
   resolution (`resolve_inner`, `search_path_exec`, `PT_INTERP`) share
   `elf_path_exec_ok()`: when `faccessat(X_OK)` returns `EACCES` under
   `--wx-so-fallback` and the `stat` mode bits include execute, the mode bits
   are accepted. `e_ident[EI_DATA]` must be `ELFDATA2LSB` and PT_LOAD address
   arithmetic is checked against page alignment overflow.
4. `fp_exec_in_process()` retries an executable descriptor duplication with
   `F_DUPFD, 3` when `F_DUPFD, 200` fails under a small `RLIMIT_NOFILE`.
5. The preload tier scans the guest environment for the exact
   `__FP_WXSO=1` entry (latching the result after the first successful scan)
   and exports `mmap`/`mmap64` (weak alias). An `fd >= 0`, `PROT_EXEC`,
   non-`MAP_ANONYMOUS`, non-`MAP_SHARED` mapping denied with
   `EACCES`/`EPERM` is retried as an anonymous read/write mapping preserving
   the requested `MAP_FIXED`/`MAP_FIXED_NOREPLACE` placement, the file
   window is `pread64`-loaded directly (EOF tail remains zero), the I-cache
   is cleaned/invalidated before `mprotect(PROT_EXEC)`, and `MAP_SHARED` or
   anonymous requests are never substituted. The marker stays visible to
   the preload tier (unlike other internal `__FP_*` variables, which the
   loader strips from the guest environment). Interception covers
   dynamic-symbol `mmap`/`mmap64` calls; `ld.so`'s internal `svc`
   instructions bypass the PLT and are not intercepted.

## Consequences

- Positive: the copy path is free of SELinux `execmod` file mappings and the
  loader works when `/proc/self/fd` execute checks are denied.
- Positive: `--wx-so-fallback` avoids file-backed execute mappings for
  loader-mapped shared objects on demand, without changing the launch ABI.
- Positive: preload `mmap`/`mmap64` interception lets guest code paths that
  request file-backed executable mappings degrade to the anonymous copy
  path while preserving `MAP_FIXED` placement.  Disclosed window: with
  `MAP_FIXED`, a mid-fallback failure (e.g. file truncated between the
  denied `mmap` and the `pread64` copy) leaves the replaced range
  `PROT_NONE` instead of restoring the caller's original mapping, which
  a failing native `mmap(MAP_FIXED)` would have preserved.
- Negative: anonymous copies duplicate the ELF bytes in RAM and lose
  file-backed per-page sharing; the copy path is slower and uses more memory.
- Negative: the flag does not affect shared libraries mapped by the guest's
  own dynamic linker after startup; those still rely on host policy or the
  preload tier, and `ld.so`'s internal syscalls bypass preload PLT
  interception entirely.
- Neutral: `--wx-so-fallback` is opt-in; default behavior keeps file-backed
  mappings for images the host permits.
