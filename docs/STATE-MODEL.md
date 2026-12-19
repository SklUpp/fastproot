# Loader shared-state ownership model

Per-object ownership contract for every piece of state the loader shares between the
guest, the signal handler, and the exec handoff.

**Method.** Static reading of the tree that contains this document. Every claim carries
an anchor of the form `src/file.c:line`; anchors are valid at the commit that adds this
file and drift if the source moves. Claims that rest on documented kernel/ABI
behaviour rather than on code in this repository are marked **[I]** (inference, not
measured here). "Verified" claims are backed by the anchor only; no runtime test was
run for this document.

**Terminology.**

- *process image* — statics, the scratch pool, the gate page. Destroyed by `execve`.
- *kernel state* — fd table, host cwd, uid/gid, umask, seccomp filter. Survives
  `execve` of the loader.
- *kernel state reset by exec* — caught signal dispositions revert to default (ignored
  ones stay ignored) and the alternate signal stack is disabled. The loader installs
  its runtime altstack and reinstalls the SIGSYS handler on every exec (`src/loader.c`).
  A guest `sigaltstack` replaces that stack. Kernel semantics [I].
- *exec* always means `execve` of `cfg.loader_path`, not the loader's initial
  `fp_jump_to_guest` (`src/loader_entry.S:47-52`). The initial guest handoff is a jump
  in the same address space; only a guest `execve` re-runs the loader
  (`src/loader.c:360-470`).

## 1. Lifetimes

The loader has three state lifetimes, and most bugs come from confusing them:

1. **Per-process, re-created on every exec.** `load_config` mmaps a fresh `FpConfig`
   (`src/loader.c:699-741`); `init_proc_state` zeroes and rebuilds `FpProcState`
   (`src/loader.c:743-789`); the gate page is re-mapped (`src/loader.c:807-825`); the
   scratch pool is re-`mmap`ed (`src/trap.c:13-20`); `g_features` is re-probed
   (`src/features.c:56-70`). None of these are inherited.
2. **Kernel state carried across exec by the kernel, not by the loader.** fd table, host
   cwd, ids, umask, seccomp filter. The loader re-derives *its view* of the path state
   from `__FP_*` environment entries that it wrote on the way out
   (`src/loader.c:446-459`).
3. **Host artifacts that outlive the process.** `FP_CFG_FILE`, `linkerconfig_file`,
   `resolv_file` and the shm directory contents are removed by the launcher after it
   reaps its *direct* child (`src/fastproot.c:814-834`), not by the loader. The
   `.fp-svc-<build-id>` cache under `tmp_dir` is **not** in that cleanup list and
   persists until `tmp_dir` is removed externally (`src/svc_patch.c:402`, created at
   `:491-516`, read at `:424-462`).

## 2. Quick matrix

| Object | Owner | Mutability after init | Signal ctx | Across exec | vfork child |
|---|---|---|---|---|---|
| `g_cfg` / `*FpConfig` | loader | immutable | read-only, yes | re-read from fd/file | shared, read-only |
| `g_cfg_fd`, `g_cfg_file` | loader | immutable | read-only, yes | re-injected env, fd inherited | shared, read-only |
| `g_state` | trap/path | mutable | yes (dispatch) | partial, via `__FP_*` | shared; snapshot/restore |
| `g_page_size` | loader | immutable | read-only, yes | re-read from auxv | shared, read-only |
| `g_features` | features | immutable | read-only, yes | re-probed | shared, read-only |
| `g_fp_gate`, `g_gate_addr` | loader | immutable | read-only, yes | re-mapped | shared, read-only |
| scratch pool + `FpScratch` | trap | slots leased | yes (CAS) | new pool | shared; slot ownership is the guard |
| `g_dircache`, `g_dir_epoch` | path | mutable | yes (lock-free) | lost | shared; child writes refused |
| `g_fdcache`, `g_dirfd_safe` | path/trap | mutable | yes (non-blocking) | lost (pins close: CLOEXEC) | shared; child writes refused |
| `g_vdirs`, `g_vdir_mask` | trap | mutable | yes (spin locks) | lost | shared; **not** guarded on register |
| `g_brk_*` | trap | mutable | yes (spin lock) | lost (region dies) | shared; **not** snapshotted |
| `g_cwd_word`, `g_cwd_pending`, `g_vroot_*` | path | mutable | yes (owner-tagged 64-bit seqlock + pending ring) | view via `__FP_CWD`/`__FP_ROOT` | shared; snapshot/restore; forked child repairs odd sequence and clears pending ring |
| `g_vfork_active`, `g_proc_pid` | trap | mutable | yes | re-init (`getpid`) | counter inherited, pid differs |
| `g_guest_sigsys_act`, `g_guest_sigsys_fn` | trap | mutable | handler reads atomic `g_guest_sigsys_fn` | lost (guest must reinstall) | shared |
| `g_enosys_bits`, `g_enosys_bits_ready`, `g_enosys_warned` | trap | built once, then read-only | yes (syscall-free build) | rebuilt | shared; atomic ORs make rebuild idempotent |

## 3. Object contracts

### 3.1 `g_cfg` (mmap'd `FpConfig`)

- Definition: `src/trap.c:5`; type `FpConfig` in `include/fp_config.h:26-59`.
- Writers: launcher fills and writes the struct once (`src/fastproot.c:656-658`);
  loader reads it into a private anonymous mapping (`src/loader.c:705-709`) and
  publishes it (`src/loader.c:740`). No write through `g_cfg` exists anywhere in
  `src/` (verified by grep); treat it as immutable.
- Readers: every dispatch path, plus the handler's already-gated branch which reads
  `g_cfg->real_uid/real_gid` (`src/trap.c:2500`).
- Signal context: yes, read-only. Safe because it is never freed and never mutated.
- Survives exec: no. Each loader start tries `FP_CFG_FD` first with `pread`
  (`src/loader.c:711-719`); the file is opened only when that fd read did not return a
  full struct (`src/loader.c:720-733`). A full-size read with a bad magic/version is
  rejected with `FP_EINVAL` (`src/loader.c:736-738`) and is **not** retried from the file.
  At launch the fd (if it holds a full, magic-valid struct) wins; the file covers an
  absent or stale fd, not a corrupt one.
- Visible to vfork child: yes, shared read-only.
- Invariants:
  1. `g_cfg != NULL` before any guest syscall is dispatched. The handler is armed
     *before* `load_config` (`src/loader.c:828` vs `:830`), so the invariant is held only
     by construction: loader-internal calls go through the gate and are allowed by
     `check_gate` (`src/fastproot.c:263-272`), so no dispatch runs while `g_cfg` is
     NULL.
  2. `g_cfg->page_size == g_page_size` and `g_cfg->gate_addr == g_gate_addr`; the BPF
     gate window uses the config copy (`src/fastproot.c:264-270`) while the handler and
     brk use the live globals (`src/trap.c:66,2486`).
  3. `g_cfg->nbinds <= FP_MAX_BINDS`; all `FpBind` strings are NUL-terminated within
     `FP_PATH_MAX` (launcher-built, never edited later).

### 3.2 `FP_CFG_FD` / `FP_CFG_FILE` launch handoff

- Producer: launcher creates `%s/.fp-cfg-%d.bin` in `cfg.tmp_dir`, mode 0600, **without
  `O_CLOEXEC`**, writes the whole struct (`src/fastproot.c:655-658`), exports the fd
  number and path in the environment (`src/fastproot.c:690-696`), then closes only its
  own copy after `fork` (`src/fastproot.c:811-812`).
- Consumer: `load_config` tries `pread(fd, sizeof(FpConfig), 0)` first
  (`src/loader.c:711-719`); it opens `FP_CFG_FILE` only when the fd is absent, is not a
  valid number, or the pread is short (`src/loader.c:720-733`). A full-size fd read
  with the wrong magic/version fails the load outright with `FP_EINVAL`
  (`src/loader.c:736-738`); the file is not consulted.
- Re-export: on every guest `execve`, the loader strips both variables from the guest
  environment (`src/loader.c:428-434`, `src/loader.c:955-961`) and re-adds them from
  `g_cfg_fd`/`g_cfg_file` (`src/loader.c:439-445`). `g_cfg_fd` is set only when the
  pread returned a full struct with valid magic (`src/loader.c:716-717`; the version is
  checked later), so a process that lost the descriptor degrades to the file only on a
  short/failed fd read.
- Signal context: read-only; `g_cfg_fd`/`g_cfg_file` are statics written only by
  `load_config` at startup.
- Survives exec: exactly as kernel fd + environment; not as process memory.
- Visible to vfork child: yes (shared memory). The loader forwards the caller's clone
  flags verbatim (`src/trap.c:1539`); a stock `vfork` carries no `CLONE_FILES`, so the
  fd table is normally a copy, but `CLONE_FILES` is neither required nor cleared — if
  the caller includes it, the child shares the fd table and a child close affects the
  parent. Kernel semantics [I]; flag handling code-verified.
- Invariants:
  1. For any future exec of the loader, either the inherited fd yields a full,
     magic-valid struct or the file is readable at full size. If neither holds, the
     loader exits 126 (`src/loader.c:830-832`). A stale fd that produces a full-size
     garbage struct is a hard failure, not a fallback (`src/loader.c:736-738`).
  2. Validation is `magic`/`version`/size only (`src/loader.c:716`, `:736-737`); the
     fd number can be recycled by the guest, and `g_cfg_fd` is retained on a full
     pread with valid magic even before the version check.
  3. The file must not be unlinked while any descendant may still exec through the
     loader. The launcher satisfies this only for its direct child
     (`src/fastproot.c:814-818`); see hazard H6.

### 3.3 `g_state` (`FpProcState`)

- Definition: `src/trap.c:6`; fields in `include/fp_config.h:61-69`.
- Writers, by field:
  - `guest_exe`: `src/loader.c:752`, canonicalized at `src/loader.c:888`.
  - `guest_cwd`: only through `fp_cwd_set` (`src/path.c:162-177`) after startup, plus
    the single-threaded startup writes (`src/loader.c:754-765`) and the fork repair
    (`src/path.c:70-94`).
  - ids (`uid/euid/suid/fsuid/gid/egid/sgid/fsgid`): `fake_*` emulation when
    `fake_id0` (`src/trap.c:1013-1124`), init (`src/loader.c:767-788`), vfork restore
    (`src/trap.c:303-306`).
  - `dumpable`: `src/trap.c:1313-1323` (prctl virtualization), init
    `src/loader.c:745`, vfork restore.
  - `umask`: **never initialized from the kernel**; only the vfork snapshot writes it
    (`src/trap.c:294-295,307-308`). `umask(2)` is not intercepted; the launcher sets the real
    kernel umask once (`src/fastproot.c:798-799`).
- Readers: path translation (`src/path.c:147-156`, `:1042-1055`), `/proc/self/exe`
  reporting (`src/trap.c:774`, `:1874`), id getters (`src/trap.c:1369-1395`), access
  checks (`src/trap.c:1013-1124`), vfork snapshot (`src/trap.c:288-299`).
- Signal context: yes. All of the above are reachable from the SIGSYS handler.
- Survives exec: partially. `__FP_EXE`, `__FP_CWD`, `__FP_ROOT`, `__FP_IDS`
  (`src/loader.c:446-459`) carry the exe spelling, guest cwd, virtual root and six of
  the eight id fields; `fsuid`/`fsgid` collapse to `euid`/`egid` on re-parse
  (`src/loader.c:779-780`), and `umask`/`dumpable` are not carried (dumpable is reset
  to 1 by init, `src/loader.c:745`).
- Visible to vfork child: yes; the child may mutate it. `vfork_snapshot`/`vfork_restore`
  cover ids, umask, dumpable, virtual root, cwd and `g_dirfd_safe`
  (`src/trap.c:288-311`), not `guest_exe`.
- Invariants:
  1. After startup, `guest_cwd` is written only by the owner holding the odd
     `g_cwd_word` (`src/path.c`); self-reentrant updates go through `g_cwd_pending`
     and are drained before the owner publishes the even sequence.
  2. `guest_exe` is a NUL-terminated guest path shorter than `FP_PATH_MAX`
     (written by `fp_strcpy`).
  3. Fake ids are meaningful only when `g_cfg->fake_id0`; getters branch on it
     (`src/trap.c:1369`).

### 3.4 `g_page_size`

- Definition/default: `src/trap.c:8` (`4096`); set from `AT_PAGESZ` if `>= 4096`
  (`src/loader.c:802-805`).
- Writers: loader startup only. Readers: gate map (`src/loader.c:808-820`), PT_LOAD
  rounding (`src/loader.c:593-628`), brk rounding (`src/trap.c:66`), the handler's
  gate-IP test (`src/trap.c:2495`), svc-patch relay sizing (`src/svc_patch.c:286`),
  synthesized `stat`/`statx` `st_blksize` (`g_page_size`).
- Signal context: read-only, yes.
- Survives exec: re-derived from the new process auxv on every loader exec.
- Visible to vfork child: shared read-only.
- Invariants: power of two and `>= 4096` (kernel `AT_PAGESZ`); equal to
  `g_cfg->page_size` (see 3.1). The static default exists only so early loader code can
  run before auxv is scanned; the auxv scan precedes the gate mmap.

### 3.5 `g_features`

- Definition: `src/features.c:18`; bit accessor `fp_have` in `include/fp_runtime.h:65-66`.
- Writers: `fp_features_probe` once per exec (`src/features.c:56-70`), before guest code
  (`src/loader.c:836`). Probe arguments are side-effect-free baits; `-ENOSYS`/`-EPERM`
  mean "absent", any other result means "present".
- Readers: statx/openat2/faccessat2/fchmodat2 fallbacks (`src/trap.c` statx/openat2/faccessat/fchmodat handlers)
  and the dump (`src/features.c:73`).
- Signal context: read-only, yes.
- Survives exec: no; the bits are re-measured on every exec because the outer Android
  filter is not queryable and a previous measurement may not apply to a different
  process [I]. Cost is one trap-free gate call per probed nr.
- Visible to vfork child: shared read-only.
- Invariants: no bit `>= FP_FEAT_COUNT` is ever set; the enum order is pinned to the
  registry's `FEATURE_PROBE` order by `_Static_assert` (`src/features.c:51-54`). Probe
  must run single-threaded; it does.

### 3.6 `g_fp_gate`, `g_gate_addr`, gate page

- `g_fp_gate`: initialized to the raw-svc fallback (`src/loader.c:16-20`), repointed to
  `FP_GATE_ADDR` once the page exists (`src/loader.c:823`). Used by every internal
  `fp_sc*` (`include/fp_sys.h:385-408`).
- `g_gate_addr`: `src/trap.c:7`, default `FP_GATE_ADDR`; repointed to the same constant
  (`src/loader.c:824`). Used by the handler's "already-gated syscall" test
  (`src/trap.c:2495`) and svc-patch address filtering (`src/svc_patch.c:286`).
- Gate page: mapped `MAP_FIXED_NOREPLACE` at `FP_GATE_ADDR`, filled from
  `fp_gate_code`, then made RX (`src/loader.c:807-822`; code `src/loader_entry.S:26-36`).
  It has two entry points with different semantics: offset 0 executes
  `mov x8,x6; svc #0; ret` directly (no dispatch; used by `fp_sc*`), and offset
  `FP_GATE_DISPATCH_OFF` (64) is a `ldr/br` slot whose literal is patched to
  `fp_preload_dispatch` (`src/loader.c:817-818`, `include/fp_config.h:11`,
  `src/loader_entry.S:31-35`). Preload enters the patched slot
  (`src/preload.c:10-16`); the two entries are not interchangeable (see §4).
- Writers: loader startup only. Readers: everything.
- Signal context: read-only, yes.
- Survives exec: no; re-mapped each exec.
- Visible to vfork child: shared read-only.
- Invariants:
  1. No `fp_sc*` may run before the gate is installed; `bootstrap_gate` issues a raw
     `svc` from loader text, which the launcher's filter would trap and, before
     `fp_trap_init`, no SIGSYS handler exists. Only `fp_raw_sc6` calls are used before
     `src/loader.c:823`.
  2. `g_gate_addr == FP_GATE_ADDR == g_cfg->gate_addr`, and the address is a
     compile-time constant baked into the preload DSO; it is not configurable.
  3. The gate page is RX and never freed; it stays mapped for the guest's lifetime.

### 3.7 `g_scratch_pool` and `FpScratch`

- Pool: `src/trap.c:11`, allocated `FP_SCRATCH_SLOTS` (=128) slots by
  `fp_scratch_init` (`src/trap.c:13-20`, `include/fp_config.h:16`). Lease is a single
  CAS on `in_use` (`src/trap.c:23-29`); release stores 0 (`src/trap.c:32-34`). No
  locks, no heap, no libc — safe in the handler.
- Struct: `include/fp_runtime.h:14-33`. `pad`/`pad2` are layout padding and are read by
  no code (verified by grep). `stack_pad` is the last member and is exactly 32 KiB.

Field contract (contents are valid only between the call that wrote them and the next
use of the same slot):

| Field | Written by | Read by | Notes |
|---|---|---|---|
| `host1`, `guest1` | path translation outputs (`src/trap.c:1636-1719`), link-target detranslation (`src/trap.c:99-104`) | the syscall that requested the translation | also used as vroot/cwd carrier in the vfork snapshot (`src/trap.c:295-296`) |
| `host2`, `guest2` | second-path translation, fast-path parent verification (`src/path.c:773-797`), two-path ops (`src/trap.c:1983-1989`) | caller | the vfork snapshot header lives in `guest2` (`src/trap.c:288`) |
| `scratch` | readlink/`getdents`/synthetic-dir buffers (`src/trap.c:921-926`, `:1861-1869`), cwd compaction (`src/path.c:743`) | caller | 4 KiB scratch, never a path output |
| `scratch2` | cwd copy, link-target buffer (`src/path.c:743`, `:1178`), exec cwd staging (`src/loader.c:525`) | caller | |
| `xhost1`, `xguest1` | save of the first path of a two-path syscall (`src/trap.c:1983-1989`) | restore before issuing the syscall (`src/trap.c:1988`) | exists only because translation clobbers `host1/guest1` |
| `l2s_hit` | reset at translation entry (`src/path.c:901`), set by the walker (`src/path.c:1183`) | the stat/open call immediately after (`src/trap.c:1721`, `:1814`) | sticky within one translation; must be reset per call |
| `stack_pad` | — (used as a stack) | dispatch stack for Tier B/preload (`src/trap.c:2447`), exec argv staging (`src/loader.c:482-497`) | vfork child altstack (`src/trap.c:1535-1537`) |
| `in_use` | CAS acquire/release | acquire loop | only 0/1 |

- Signal context: yes. `handle_getdents64` even acquires a slot from inside dispatch
  (`src/trap.c:680`).
- Survives exec: no; the pool is `mmap`ed per process.
- Visible to vfork child: yes, shared. Slot exclusivity survives because the CAS is on
  shared memory; the vfork machinery deliberately keeps two slots leased across the
  handoff: `vs` (snapshot + child altstack) and, on the Tier B path, `stk` (the parent's
  live dispatch stack), released only by the parent after `clone` returns
  (`src/trap.c:2439-2457`, `:1572-1573`).
- Invariants:
  1. A slot is released exactly once by its acquirer. The sole intentional exception is
     the vfork child, which must not release `vs` or the outer `stk`.
  2. No pointer into a slot may escape the call. The exec path copies argv into a VLA
     and releases the slot before `execve` (`src/loader.c:377-385`, `:466-469`).
  3. `sizeof(stack_pad)` (32 KiB) must hold the largest nested dispatch + signal frame +
     the 16 KiB exec argv cap; see H3.
  4. `in_use` is only ever 0 or 1; resetting the whole pool is allowed only in a
     single-threaded fork child (`src/trap.c:1559-1562`).

### 3.8 Directory cache: `g_dircache`, `g_dir_epoch`, `g_cntfrq`

- Definitions: `src/path.c:24-28`; entry layout `src/path.c:5-12`.
- Writers: `dircache_store` publishes a verified parent mapping
  (`src/path.c:470-506`); `fp_dircache_invalidate` bumps the epoch on any namespace
  change the loader mediates (`src/path.c:66-68`; callers include rename/unlink/mkdir,
  `src/trap.c:1917-2018`, and `fp_virtual_root_set`, `src/path.c:226,235`). Fork repair
  forces odd sequences even (`src/path.c:104-110`).
- Readers: `dircache_lookup` inside the clean-path fast path
  (`src/path.c:447-468`, `:765`). The pair cached is *(guest dir → host dir)*; the file
  name is appended by the kernel, never cached.
- Signal context: yes. Per-entry seqlock; a reader copies and re-validates, never
  blocks. A writer CAS-fails and silently skips (`src/path.c:495-498`).
- Survives exec: no. Entries are process-local and zeroed on exec; the TTL (2 s of
  `cntvct_el0`, `src/path.c:56-64`) bounds staleness only within one process.
- Visible to vfork child: shared. `dircache_store` refuses to write in the child
  (`src/path.c:471`), but lookups read the parent's entries. Epoch bumps from a child
  `fp_virtual_root_set` are visible to the parent and are not restored.
- Invariants: an entry is usable only with `e->epoch == g_dir_epoch`, matching hash and
  guest string, even `seq`, and age `< ttl`; the value is copied out, never aliased.

### 3.9 fd pin cache: `g_fdcache` and `g_dirfd_safe`

- Definitions: `src/path.c:14-25`; bitmap `src/trap.c:263-265` (1024 entries).
- `fdcache_pin` (writers): leases an `O_PATH|O_DIRECTORY|O_CLOEXEC` fd pinned at
  `>= FP_FD_CACHE_MIN` (8192) via `F_DUPFD_CLOEXEC` (`src/path.c:522-574`,
  `include/fp_config.h:15`). It is disabled when `rlim_nofile < 4096` and in a vfork
  child (`src/path.c:524`). Its lock is non-blocking: a busy slot simply misses
  (`src/path.c:532-533`).
- Drop/invalidate: release is an atomic decrement (`src/path.c:576-579`); invalidation
  closes only when `refs == 0` (`src/path.c:581-591`); `close_range` and dup/fcntl
  forget guest fds (`src/trap.c:1227-1301`, `src/trap.c:487-492`).
- Poisoning: when the guest's fd number is replaced while a slot is locked, the slot is
  marked `poisoned` and the fd is *orphaned, never closed* (`src/path.c:620-647`,
  `:508-520`).
- `g_dirfd_safe[fd]`: 1 means "this guest fd was opened as a directory and may be used
  directly as a dirfd for one-component lookups". Set on traced `openat`
  (`src/trap.c:1442-1447`), cleared by `guest_fd_forget` on dup/accept/SCM_RIGHTS
  (`src/trap.c:487-492`), by `close_range` (`src/trap.c:1235-1242`), and by chroot
  (`src/trap.c:2312`). `close(2)` is Tier 0 and never reaches the loader
  (`include/fp_nr_table.h:58`).
- Signal context: yes. Pin and invalidation are non-blocking; drop-dirfd retries 64
  times then poisons (`src/path.c:628-638`).
- Survives exec: no. Pins are `O_CLOEXEC` (`src/path.c:554-555`, `:560`) and close on
  exec; statics are zeroed.
- Visible to vfork child: shared, but every mutator checks `fp_in_vfork_child`
  (`src/path.c:524`, `:582`, `:621`); the refcount decrement is not guarded, but a
  child never obtains a slot to release because pin returns `-1` there.
- Invariants:
  1. A cached fd number is owned by the cache while `refs > 0`; the guest's plain
     `close()` can still close it, which is why identity is re-checked by consumers
     that can afford an fstat and why recovery paths exist (`src/trap.c:1619-1624`).
  2. `g_dirfd_safe[fd] == 1` must imply the number still names a directory; this is
     only as fresh as the last traced fd operation (see H5).
  3. A poisoned slot is never closed and never reused until reclaimed with `refs == 0`.

### 3.10 Virtual-directory tracking: `g_vdirs`, `g_vdir_mask`, `g_vdir_high_count`

- Definitions: `src/trap.c:228-244`, `:264-265`.
- Writers: `vdir_register` when an opened directory has bind children
  (`src/trap.c:377-400`, caller `src/trap.c:900`), `vdir_clear` on close/dup/close_range
  (`src/trap.c:349-374`), `vdir_store` for the synthetic listing cursor
  (`src/trap.c:409-423`).
- Readers: `getdents64` virtualization (`src/trap.c:1303-1308`, `:584-626`),
  `/proc/self/fd/N` resolution (`src/trap.c:432-451`), `fchdir`
  (`src/trap.c:2260-2269`).
- Signal context: yes; per-slot spin locks. Not guarded against self-re-entry.
- Survives exec: **no**, while the guest's fds do. A directory fd inherited across exec
  loses its synthetic-listing identity (see H7).
- Visible to vfork child: shared; `vdir_register` has **no** `fp_in_vfork_child` guard
  (contrast `guest_fd_forget`, `src/trap.c:487`), so a child that opens a directory can
  overwrite a parent slot (see H2).
- Invariants: an entry is valid only while `fstat(fd)` matches the stored `dev/ino`
  (`src/trap.c:618-626`, `:439-444`); identity mismatch discards the entry rather than
  serving stale names.

### 3.11 `g_brk_*`

- Definitions: `src/trap.c:42-46`; emulation `src/trap.c:48-83`; dispatch
  `src/trap.c:1310-1311`.
- Semantics: 256 MiB `PROT_NONE` reservation created lazily on the first `brk`,
  committed/released page-wise with `mprotect`/`madvise`. Base is allocated once and
  never moved.
- Writers: `emulate_brk` under the owner-tagged `g_brk_word` lock with a bounded
  wait; a self-reentrant handler or timed-out contender returns the current break
  without mutating it instead of spinning forever. Readers: same code.
- Signal context: yes (dispatch). The lock is held across two gate syscalls, but gate
  syscalls are allowed by the filter and do not re-enter the handler.
- Survives exec: no; the reservation is part of the mm and the new image starts with
  `base == 0`.
- Visible to vfork child: shared and **not snapshotted**. A vfork child that calls
  `brk`/`malloc` mutates the parent's `cur`/`committed` and the shared region.
- Invariants: `base == 0` or `req ∈ [base, base + FP_BRK_MAX]`;
  `base <= cur <= committed <= base + FP_BRK_MAX`; updates only under the owner-tagged
  lock; a self-reentrant or bounded-timeout caller observes `cur` unchanged; fork
  children inherit the addresses correctly (COW keeps the same vaddrs), so the state
  must not be reset on fork.
- Note: the lock reset on fork (`src/trap.c:1554`) is a lock repair, not a state reset.

### 3.12 cwd / virtual-root publication: `g_cwd_word`, `g_vroot_slot`, `g_vroot_cur`

- Definitions: `src/path.c:28-42`.
- cwd: one aligned 64-bit word holds the sequence in the low 32 bits and the writer
  tid in the high 32 bits while odd. `fp_cwd_set` acquires with one CAS; a same-thread
  signal handler that re-enters `chdir` enqueues its pathname in an 8-slot
  `g_cwd_pending` ring instead of touching the shared buffer, and the outer owner
  drains the latest matching entry while holding the odd sequence (re-acquiring after
  release if a signal arrived in the final window). Foreign owners are waited for, so
  the shared buffer is never written unlocked. `fp_cwd_get` is the reader with a
  bounded spin. Forked children repair an odd word from host `getcwd` and clear stale
  pending slots. The vfork child bypasses the cache and reads `/proc/self/cwd`.
- virtual root: double-buffered slots; a writer copies into the inactive slot and
  publishes the index last (`src/path.c:191-236`); readers index and copy
  (`src/path.c:184-189`, `:605-618`). Writer serialization has a bounded wait and a
  provable self-re-entry escape by tid (`src/path.c:201-225`).
- Signal context: yes.
- Survives exec: the *view* is carried in `__FP_CWD` and `__FP_ROOT`
  (`src/loader.c:446-454`) and re-applied at startup (`src/loader.c:747-756`).
- Visible to vfork child: shared. The child's `chdir`/`chroot` writes are not all
  guarded: `chdir`/`fchdir` check `fp_in_vfork_child` (`src/trap.c:2252,2263,2291`),
  but `chroot` writes the virtual root, the cwd and `g_dirfd_safe` unconditionally
  (`src/trap.c:2310-2312`); the parent restores them from the snapshot after the child
  execs (`src/trap.c:1566-1569`).
- Invariants: after startup, `g_state.guest_cwd` is mutated only while the owner holds
  the odd `g_cwd_word`; self-reentry only enqueues pending data and the owner drains it
  before publishing an even sequence. `fp_virtual_root_set` publishes a
  complete slot under `g_vroot_wlock`; on provable self-re-entry or bounded-spin
  exhaustion it returns fail-closed without publishing a torn slot. H4 is resolved
  for the cwd seqlock (residual only the fixed 8-slot
  pending-ring capacity under extremely deep nested re-entry).

### 3.13 vfork state: `g_vfork_active`, `g_proc_pid`, snapshot, altstack

- Definitions: `src/trap.c:266-267`; detection `src/trap.c:269-273`; snapshot/restore
  `src/trap.c:281-311`.
- Activation: the `clone` dispatch recognizes `CLONE_VM|CLONE_VFORK` without
  `CLONE_THREAD` (`src/trap.c:1502-1505`). It demotes to a plain fork when the syscall
  arrived without a `ucontext` (Tier B/preload/direct-gate) or when the caller's active
  altstack is smaller than 24576 bytes (`src/trap.c:1513-1518`). On the fast path it
  snapshots `g_state` ids/umask/dumpable, the virtual root, the guest cwd and
  `g_dirfd_safe` into the reserved slot (`src/trap.c:1523-1525`), swaps the
  `ucontext`'s altstack to `vs->stack_pad` so the child's `rt_sigreturn` installs a
  child-private stack (`src/trap.c:1526-1537`), and increments `g_vfork_active`.
- Parent resume: restores the altstack, snapshots back, decrements, releases the slot
  (`src/trap.c:1564-1573`).
- Child detection: `fp_in_vfork_child()` returns true when the counter is nonzero and
  `getpid() != g_proc_pid` (`src/trap.c:269-273`); the pid comparison is what makes it
  per-child, the counter is only a fast negative.
- Fork child (no `CLONE_VM`): re-reads its pid, clears the counter, and repairs every
  lock domain: brk, sigact, fdcache/cwd/vroot/dircache (via
  `fp_locks_reset_after_fork`), vdir slots and the scratch pool
  (`src/trap.c:1551-1562`, `src/path.c:70-111`).
- Non-vfork `CLONE_VM` child without `CLONE_SIGHAND`: re-arms SIGSYS without
  `SA_ONSTACK` so it cannot ride the parent's shared altstack
  (`src/trap.c:1541-1549`).
- Signal context: yes — activation runs inside dispatch (normally the SIGSYS handler
  for libc's `clone`), and the parent's `fp_sc5(clone)` is the call that blocks.
- Survives exec: no; all of it is per-process state. The child's exec is a fresh
  loader start.
- Visible to vfork child: everything, by construction.
- Invariants:
  1. `vs` and, on Tier B, the outer dispatch slot `stk` stay leased for the child's
     lifetime; only the parent releases them (`src/trap.c:2439-2457`, `:1572-1573`).
  2. The altstack swap must happen before the child returns through `rt_sigreturn`;
     `vs->stack_pad` must not be released until `clone` returns in the parent.
  3. The snapshot is race-free only with respect to the *calling thread*. Linux's
     `CLONE_VFORK` blocks the calling task, not the whole thread group [I]; sibling
     threads keep running and can observe or overwrite the shared globals (H1).
  4. `g_proc_pid` is written before any guest code (`src/trap.c:2569`) and by fork
     children only; the vfork child intentionally keeps the parent's value.

### 3.14 Guest SIGSYS action: `g_guest_sigsys_act`, `g_guest_sigsys_fn`, `g_sigact_word`

- Definition: `src/trap.c:58-66`.
- Writers: virtualized `rt_sigaction(SIGSYS, ...)` stores the guest's action under an
  owner-tagged lock word (`g_sigact_word`). If the lock cannot be acquired (self
  re-entry or a dead peer past the bound) the syscall returns `-EBUSY` without
  mutating shared action state. The kernel action is never replaced by the guest.
- Readers: the handler replays the atomically published `g_guest_sigsys_fn` without
  the lock at the non-seccomp and foreign-tag exits; the dispatcher copies the full
  action under the lock for the `oldact` return.
- Signal context: yes.
- Survives exec: no; a guest must reinstall SIGSYS after exec (caught dispositions are
  reset by `execve` [I]).
- Visible to vfork child: yes.
- Invariants: the kernel disposition installed by `fp_trap_init` is the only one that
  performs translation; the guest's action is replayed only for traps the loader does
  not own. The function pointer is published atomically and action-state writers never
  mutate shared fields without the lock (H9 resolved).

### 3.15 Lazy ENOSYS registry

- Definitions: `src/trap.c:1140-1144` (`g_enosys_bits`, `g_enosys_labels`,
  `g_enosys_ordinal`, `g_enosys_warned`, `g_enosys_bits_ready`).
- Writers: `enosys_build_bits` on the first policy miss (`src/trap.c:1151-1166`) ORs
  bits, stores ordinal/label pointers, and publishes `ready` with RELEASE; the warning
  path sets one bit with `fetch_or` (`src/trap.c:1178`).
- Readers: `enosys_policy` on every dispatch entry (`src/trap.c:1168-1174`): ACQUIRE
  load of `ready`, bitmap test, ordinal and label loads.
- Signal context: yes. The build performs no syscalls; the only syscall is the warning
  `write` (`src/trap.c:1186`), which goes through the gate and is allowed.
- Survives exec: no; the arrays are statics and are rebuilt in the new process. Labels
  point into the immutable registry table, never into the heap or the config.
- Visible to vfork child: shared. Rebuilds are idempotent because the source table is
  constant and bits are only ORed; `g_enosys_warned` suppresses duplicate warnings
  process-wide, so a child can consume the parent's warning bit.
- Invariants: `ready` is published last and never cleared; a reader that observes
  `ready` may trust the bitmap and ordinal; a late builder only ORs and stores the same
  constant pointers, so it cannot invalidate an earlier publication.

## 4. Signal-context entry points

| Entry point | Context | `ucontext` | Runs on | May touch |
|---|---|---|---|---|
| `fp_sigsys_handler` (`src/trap.c:2469`) | async signal (SA_SIGINFO, SA_NODEFER, SA_ONSTACK) | yes | guest altstack, or guest stack when the altstack is tight (`src/trap.c:2546-2564`) | all loader state, via `dispatch_syscall` |
| `fp_svc_dispatch` (`src/trap.c:2443`) | normal call from a Tier B relay (`src/svc_patch.c:117-133`, `src/loader_entry.S:55-103`) | **no** | `stk->stack_pad` (`src/trap.c:2447-2451`) | all loader state |
| `fp_preload_dispatch` (`src/trap.c:2461`) | normal call into the gate's offset-64 dispatch slot from the injected DSO (`src/preload.c:10-16`, `src/loader_entry.S:31-35`) | **no** | guest stack | all loader state |
| SIGSEGV | **not intercepted** | — | guest disposition | guest handler code only; it can re-enter dispatch with its own `svc` |
| SIGCHLD | **not intercepted** | — | guest disposition | same |
| vfork hooks | inside SIGSYS dispatch (clone) and on parent resume | yes | dispatch stack / guest stack | see 3.13 |

Clone paths: ordinary `clone`/`vfork` from a guest reaches the early BPF gate in
`src/fastproot.c` and therefore dispatches through SIGSYS with a `ucontext`; all
non-thread clones are gated (including explicit-stack `CLONE_VM|CLONE_VFORK`
from glibc `posix_spawn`) and `CLONE_THREAD` stays native. `clone` is not in
the registry table, so `src/svc_patch.c` does not patch its `svc` sites and
preload does not wrap it. The `fp_svc_dispatch` clone branch exists for relay
frames that happen to carry `clone` (and restores an explicit child SP in
`regs[31]`); a guest calling the gate page's raw offset-0 entry executes its
syscall directly and never reaches dispatch at all.

SIGSEGV/SIGCHLD facts (verified by grep over `src/` and `include/`):

- The loader installs no handler for either; the launcher installs SIGTERM/SIGINT/
  SIGHUP/SIGWINCH forwarding and SIGTTIN/SIGTTOU ignore, then resets them in its child
  before exec (`src/fastproot.c:659-688`).
- `rt_sigaction` for every signal except SIGSYS is passed to the kernel unchanged,
  except that the SIGSYS bit is stripped from the mask (`src/trap.c`);
  `rt_sigprocmask` strips SIGSYS before applying a guest mask. While the guest has
  not installed its own seccomp filter, the mask is read/written with
  `process_vm_*` so the kernel never observes the guest SIGSYS bit; after a guest
  `seccomp(SECCOMP_SET_MODE_FILTER)` the fallback applies the mask once and
  immediately unblocks SIGSYS (the guest cannot observe the bit, but this avoids
  assuming the guest filter permits `process_vm_*`). With an active guest filter,
  `copy_from_guest`/`copy_to_guest` also fall back to direct copies, so invalid
  guest pointers can fault instead of returning `EFAULT`; valid pointers and the
  non-filter path stay kernel-mediated. The loader carries the active-filter
  marker across guest `execve` in its internal `__FP_SECCOMP` environment entry
  and strips it before the guest runs.
- The loader never reaps guest children; only the launcher reaps its direct child
  (`src/fastproot.c:814-816`). Guest forked/vforked children are ordinary kernel
  children, so guest SIGCHLD semantics are native.
- A guest handler for SIGSEGV/SIGCHLD may itself issue traced syscalls; each `svc`
  traps and re-enters `fp_sigsys_handler` on the guest's current stack. All invariants
  below must therefore hold under re-entry.

Signal-safety rule for the handler: no blocking waits. The lock inventory and its
re-entry behaviour:

| Lock | Holder blocks on | Handler-side risk |
|---|---|---|
| scratch `in_use` CAS | nobody | none (non-blocking) |
| `g_brk_word` | bounded spin + tid self-reentry | self-reentry/timed-out handler returns current break unchanged (H10 residual) |
| `g_sigact_word` | bounded spin + tid self-reentry | failed acquire returns `-EBUSY` without mutating action state; function pointer is atomic |
| `g_vdirs[i].lock` | spin | self-deadlock on nested access to the same fd |
| `g_fdcache[i].lock` | non-blocking | miss, never deadlock |
| `g_cwd_word` write side | wait foreign owner; self-reentry buffers in `g_cwd_pending` | self-reentry never writes shared cwd; owner drains pending ring before even publish (H4 resolved, 8-slot residual) |
| `g_vroot_wlock` | bounded spin + tid self-re-entry | fail-closed: self-re-entry/timeout returns without publishing a torn slot |

## 5. Hazards

**H1. vfork snapshot/restore races with sibling threads.** The code comment says the
parent is "suspended for the child's whole life, so the restore is race-free"
(`src/trap.c:275-278`). Linux `CLONE_VFORK` suspends only the calling task; other
threads of the parent keep running and share the mm [I]. They can change
ids/cwd/vroot/`g_dirfd_safe`, or observe the child's changes, while `vfork_restore`
(`src/trap.c:1564-1569`) blindly writes the snapshot back. The same window makes
`chroot` inside a vfork child (`src/trap.c:2310-2312`, unconditional) globally visible
to sibling threads until the parent restores it.

**H2. vfork child mutates parent state that the snapshot does not cover.**
`g_brk_*` (3.11), `g_vdirs` (`vdir_register` has no vfork guard, `src/trap.c:377-400`,
caller `:900`), `g_dircache` epoch/mappings, `g_fdcache` slot contents (mutators are
guarded, and `close_range` skips cache invalidation in the child, `src/trap.c:1230`),
and `g_state.guest_exe` are all shared and un-restored. A child that does more than
immediately `exec` can corrupt the parent's view.

**H3. Altstack thresholds are coupled magic numbers.** `FP_ALTSTACK_FRAME_MIN` is 24576
(`src/trap.c:2467`), the vfork demotion test hardcodes the same literal 24576
(`src/trap.c:1513`), the exec argv staging cap is 16384 (`src/loader.c:381-383`), and
the child altstack is the 32768-byte `stack_pad` (`include/fp_runtime.h:32`). The
24576 threshold must cover the signal frame + dispatch + a 16 KiB exec block; nothing
checks it. Separately, when `0 < altstack < 24576`, the handler blocks *all* maskable
signals for the whole duration of the syscall (`src/trap.c:2551-2559`), changing guest
signal semantics for the duration of a potentially blocking syscall. Every loader
image installs a runtime altstack (`fp_trap_init`), so a fresh guest has one; the
guest can replace or disable it, and vfork is demoted to fork while the active
altstack is absent or smaller than 24576 bytes.

**H4 (resolved, residual).** `fp_cwd_set` used to spin forever on an odd
`g_cwd_seq`; a signal handler interrupting the same thread inside `chdir` deadlocked.
It now acquires an owner-tagged 64-bit word with one CAS, detects same-tid
self-reentry, and buffers nested pathnames in `g_cwd_pending`; the owner drains the
latest entry while holding the odd sequence and re-checks after release. Foreign
owners are waited for, so the shared buffer is never written unlocked. Residual: the
pending ring has 8 slots, so more than 8 nested re-entrant `chdir` calls before the
outer writer returns can overwrite an older pending entry.

**H5. fd ownership between guest and loader caches.** `close(2)` is Tier 0
(`include/fp_nr_table.h:58`), so the loader never learns that the guest closed a cached
pin or a tracked dirfd. Caches are only repaired by traced operations
(`src/trap.c:1227-1301`, `src/trap.c:487-492`). Two consequences: (a) a pin at fd
>= 8192 can be closed by the guest and later re-issued by the loader to a *different*
slot, so an old slot's `openat(dirfd=number, name)` can hit the wrong directory without
an `EBADF` to trigger recovery (`src/path.c:536-541` returns the cached number without
an identity fstat; recovery only fires on `EBADF/ENOTDIR`, `src/trap.c:1619-1624`);
(b) `g_dirfd_safe[fd] == 1` can outlive the fd's directory-ness until a traced
open/dup/accept corrects it. The poison machinery (`src/path.c:620-647`) is the
designed mitigation for the locked-slot race, not for the unlocked plain-close race.

**H6. Config handoff dies with the launcher's direct child.** The launcher unlinks
`FP_CFG_FILE` and the shm directory after `waitpid` on its direct child only
(`src/fastproot.c:811-834`). A daemonized grandchild keeps running; if it also closed
its inherited config fd (which is not `O_CLOEXEC`, `src/fastproot.c:656`), its next
`execve` through the loader fails to load a config and exits 126
(`src/loader.c:720-733`, `:830-832`). The cfg fd is the only thing keeping re-exec
alive after the file is gone.

**H7. Exec loses virtual-directory bookkeeping while guest fds survive.** `g_vdirs`
and `g_dirfd_safe` die on exec; guest fds without `CLOEXEC` do not. A directory fd that
had synthetic bind entries can later be used with `getdents64`, now untracked, so the
guest sees the raw host directory backing the mapping instead of the synthetic guest
listing (`src/trap.c:584-626` is only reached when tracking survives). Same for
`/proc/self/fd` spelling (`src/trap.c:432-451`).

**H8. g_cfg is accepted on a magic/version check alone.** Any same-uid process can
point `FP_CFG_FILE`/`FP_CFG_FD` at a crafted struct with a valid header
(`src/loader.c:716`, `:736`); the loader is not a security boundary. The lock is only
that the file is 0600 and created by the launcher. Dispatch also dereferences it
unconditionally (`src/trap.c:2500`), so the non-NULL invariant from 3.1 is load-bearing.

**H9 (resolved).** Writers copy the whole 32-byte action under the owner-tagged
`g_sigact_word` and publish the handler pointer separately with an atomic store
(`g_guest_sigsys_fn`); the handler loads only that pointer before replaying. A failed
lock acquisition returns `-EBUSY` without mutating shared action state, so concurrent
or nested `rt_sigaction(SIGSYS)` calls cannot tear the pointer or overwrite a live
copy; synchronous guest-function replay remains unlocked by design.

**H10 (resolved, residual).** `brk` emulation uses an owner-tagged 64-bit lock word
(`g_brk_word`) acquired with one CAS; a self-reentrant signal handler or a timed-out
contender returns the current break without mutating shared state instead of spinning
forever. Residual: a fallback `brk` during an in-flight `mprotect` observes the
pre-update break, matching the unmodified Linux `brk` failure contract.

**H11. Scratch exhaustion under nesting.** Each dispatch takes one slot; the Tier B
path takes two (`stk` + `s`), vfork takes `vs` on top, and a guest signal handler can
nest another dispatch before the outer one returns. With 128 slots the failure mode is
a guest-visible `-ENOMEM` (`src/trap.c:1586-1587`), not corruption — but there is no
diagnostic and no distinction from a real allocation failure.

**H12. SIGSYS integrity depends on the guest not using the raw gate entry.**
`rt_sigprocmask`/`rt_sigaction` virtualization strips the SIGSYS bit
(`guest_rt_sigprocmask`, `rt_sigaction` dispatch) so the guest cannot block or replace the interception
mechanism. Calling the gate's offset-64 dispatch slot is safe in that respect: it
reaches `dispatch_syscall`, which performs the stripping. But the gate page's raw
offset-0 entry (`mov x8,x6; svc #0; ret`, `src/loader_entry.S:27-29`) executes any
syscall at the gate IP, which the launcher's filter allows
(`src/fastproot.c:263-272`). A trusted guest that uses that entry for
`rt_sigprocmask`/`rt_sigaction`, or for any traced nr, bypasses dispatch and can block,
ignore, or replace SIGSYS. The outcome for subsequent traced syscalls then depends on
the disposition and mask:

- SIGSYS blocked or `SIG_DFL`: the seccomp trap is fatal — the process is killed [I];
- a guest-installed kernel `SIGSYS` handler: that handler decides the result (it may
  return its own value, abort, or never resume) [I];
- only the loader's own handler synthesizes `-ENOSYS`, and only for an already-gated
  trap it cannot translate (`src/trap.c:2495-2515`).

This is consistent with the documented "not a security boundary" model, but it is a
real state-integrity assumption.

**H13. Non-directory dirfd can escape through lexical normalization.** For a relative
path with a dirfd, `fp_translate_path_stat` seeds the walker from the dirfd's own target
(`src/path.c:925-949`) and the walker folds leading `.`/`..` without consulting the
descriptor (`src/path.c:1005-1012`, `pop_component` at `:649-664`). Linux fails every
relative lookup on a non-directory dirfd with `ENOTDIR` [I]; without a type probe the
loader would drop `.` and pop `..` off the fd target, so `openat(file_fd, "../sibling")`
would resolve against the regular file's parent and could open the sibling. Required
invariant: **a non-directory dirfd plus a leading `.`/`..` component must yield
`ENOTDIR`.** The current tree enforces it before folding: `first_component_is_dot`
(`src/path.c:670-675`) triggers an `AT_EMPTY_PATH`, no-follow stat of the descriptor and
returns `FP_ENOTDIR` when it is not a directory (`src/path.c:933-941`). Removing or
narrowing that probe re-opens the confirmed escape.

## 6. Proposed `FP_STRICT` debug assertions (not implemented)

Cheap, side-effect-free checks that would turn the invariants above into fail-fast
diagnostics. They must use only atomics and gate syscalls (no libc, no allocation) so
they can run in the handler. Suggested guard: `#ifdef FP_STRICT`.

```c
/* pool (trap.c) */
_Static_assert(FP_SCRATCH_SLOTS > 2, "vfork needs stk+vs while nested");
_Static_assert(offsetof(FpScratch, stack_pad) +
               sizeof(((FpScratch *)0)->stack_pad) <= sizeof(FpScratch),
               "stack_pad must fit");
_Static_assert(sizeof(FpScratch) - (offsetof(FpScratch, stack_pad) +
               sizeof(((FpScratch *)0)->stack_pad)) < __alignof__(FpScratch),
               "only trailing padding after stack_pad");
_Static_assert(sizeof(((FpScratch *)0)->guest2) >= sizeof(struct fp_vfork_hdr),
               "vfork header must fit guest2");
/* acquire */  FP_ASSERT(s->in_use == 1); FP_ASSERT(in_pool(s));
/* release */  FP_ASSERT(s && s->in_use == 1);

/* vfork (trap.c:1502-1575) */
FP_ASSERT(!fp_in_vfork_child());
FP_ASSERT(vs != NULL && vs != outer_dispatch_slot);         /* distinct slots */
FP_ASSERT(uc == NULL || uc->uc_stack.ss_size >= FP_ALTSTACK_FRAME_MIN);
_Static_assert(sizeof(((FpScratch *)0)->stack_pad) >= FP_ALTSTACK_FRAME_MIN,
               "child altstack floor");
/* parent resume */ FP_ASSERT(g_vfork_active > 0);

/* exec staging (loader.c:360-469) */
FP_ASSERT(blk_sz <= 16384);
FP_ASSERT(blk_sz + 4096 <= sizeof(s->stack_pad));           /* frame + argv */

/* cwd writer: an odd word with another tid is normal cross-thread contention; odd
 * with our own tid is self-reentry from a signal handler and must not wait for the
 * interrupted writer. Implemented with one 64-bit word w = seq | (owner_tid << 32)
 * (8-byte aligned, single-copy atomic on aarch64). Acquire uses one CAS with the
 * loaded even word as expected and w' = (seq+1) | (my_tid << 32); a losing contender
 * writes nothing. Release stores (seq+2) | 0 with RELEASE. A self-reentrant writer
 * never touches the shared cwd: it publishes into the g_cwd_pending ring, which the
 * owner drains (highest sequence for its tid) while holding the odd word, publishing
 * an even sequence only after the latest nested update is copied and re-checking
 * pending entries after release. Even always implies owner_tid == 0, so no stale
 * identity survives release. */

/* handler gate branch (trap.c:2495) */
FP_ASSERT(g_cfg && g_cfg->magic == FP_MAGIC && g_cfg->version == FP_VERSION);

/* startup (loader.c:823-837) */
FP_ASSERT(g_gate_addr == FP_GATE_ADDR);
FP_ASSERT(g_page_size == g_cfg->page_size);
FP_ASSERT((g_page_size & (g_page_size - 1U)) == 0);
FP_ASSERT(g_fp_gate != bootstrap_gate);
FP_ASSERT((g_features >> FP_FEAT_COUNT) == 0);

/* fork child (trap.c:1551-1562) */
FP_ASSERT(g_vfork_active == 0 && g_proc_pid != 0);

/* fdcache (path.c:568) */
FP_ASSERT(hfd >= FP_FD_CACHE_MIN);
/* release (path.c:576) */ FP_ASSERT(refs_after >= 0);
```

The highest-value ones are the atomic holder-in-word check (catches H4 before the
hang), the distinct-slot check (H11/vfork), and the startup identity set
(`g_gate_addr`/`g_page_size`/`g_fp_gate`).

## 7. Trust assumptions and unverified items

- The limiter is the launcher's seccomp filter. The loader assumes every stably traced
  nr is either blocked by the filter (`SECCOMP_RET_TRAP`) or executed from the gate
  page (allowed). If a device stacks another filter that traps the same nr from the
  gate, the handler's already-gated branch (`src/trap.c:2495-2515`) returns
  `ENOSYS`/`EPERM` instead of recursing — by design, but the syscall is then lost.
- `CLONE_VFORK` blocking semantics (H1) and exec resetting the alternate stack /
  caught signal dispositions / `dumpable` are kernel behaviour [I], not encoded in
  this repository.
- The claim that `close(2)` never reaches the loader is verified against the current
  tier registry (`FP_TIER_FAST_ALLOW`); a future registry edit that traces `close`
  would invalidate the cache-repair reasoning in H5.
- No assertion in §6 is implemented; no runtime verification of any hazard was done
  for this document.
