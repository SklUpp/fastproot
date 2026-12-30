# Loader shared-state ownership model

Per-object ownership contract for the state shared by the guest, the `SIGSYS`
handler, the preload/relay path and the exec handoff. Anchors use
`path:symbol`/`path:struct.field`, not line numbers. Claims based on documented
kernel/ABI behavior are marked **[I]**; "verified" means the named code
implements the contract and the listed test exercises it.

**Terminology.** *Process image* — statics, scratch pool, gate page and runtime
altstack, destroyed by `execve`. *Kernel state* — fd table, host cwd, uid/gid,
umask, signal mask/dispositions and seccomp filter, preserved by the kernel
across exec. *Loader restart* — the loader is entered again through
`FP_CFG_FD`/`FP_CFG_FILE` and `__FP_*` environment entries after a guest
`execve(cfg.loader_path, ...)`.

## 1. Lifetimes

- **Per-process, recreated on each loader start:** `load_config` maps a fresh
  `FpConfig`; `init_proc_state` rebuilds `FpProcState`; the gate is mapped;
  `fp_trap_init` installs the `SIGSYS` action and 128 KiB altstack;
  `fp_scratch_init` maps 1024 slots; `fp_features_probe` re-probes host syscalls;
  `fp_ro_registry_init` derives the RO registry; `guest_exe` is rebuilt.
- **Carried across exec by the kernel:** fds, host cwd, ids, umask, signal
  mask/dispositions, seccomp filter. The loader re-derives its view through
  internal env entries (`FP_CFG_FD`, `FP_CFG_FILE`, `__FP_ABI`, `__FP_EXE`,
  `__FP_EXE_FD`, `__FP_CWD`, `__FP_ROOT`, `__FP_IDS`, `__FP_MASK`,
  `__FP_SECCOMP`, `__FP_FEATS`, `__FP_WXSO`); the loader strips these from
  the guest-visible environment except `__FP_WXSO=1`, which stays visible to
  the preload tier (ADR 0011).
- **Host artifacts outliving a launcher process:** private `rt_dir`
  (`.fp-rt-*`) for config, linker config, `resolv.conf`, `/dev/shm`, RO
  registry and snapshot scratch; private `unix_dir` for long `AF_UNIX` aliases;
  `.fp-svc-*` patch cache under `g_cfg->tmp_dir`. Launcher removes runtime
  directories after reaping its direct child only when no adopted descendant is
  alive (`src/fastproot.c:cleanup_launcher_temp`).

## 2. Quick matrix

| Object | Owner | Signal ctx | Across exec | vfork child |
|---|---|---|---|---|
| `g_cfg` / `*FpConfig` | loader | read-only | re-read through fd/file | shared read-only |
| `g_cfg_fd`, `g_cfg_file` | loader | read-only | re-injected env; fd inherited | shared read-only |
| `g_state` | trap/path | mutable | partial via `__FP_*` | shared; snapshot/restore subset |
| `g_page_size` | loader | read-only | re-read from auxv | shared |
| `g_features` | features | read-only | re-probed | shared |
| `g_fp_gate`, `g_gate_addr` | loader | read-only | re-mapped | shared |
| `g_runtime_altstack` | loader/trap | kernel may use | re-installed | own stack |
| scratch pool + `FpScratch` | trap | slot CAS | new pool | leased slot ownership |
| `g_dircache`, `g_dir_epoch`, `g_cntfrq` | path | seqlock/atomics | lost | child writes refused |
| `g_fdcache`, `g_dirfd_safe` | path/trap | non-blocking/atomic | lost; pins `CLOEXEC` | child writes refused |
| `g_vdirs`, `g_vdir_mask`, `g_vdir_word`, `g_vdir_probed` | trap | owner-tagged lock | lost; inherited fds re-probed on first `getdents64` | child mutators refused |
| `g_brk_*` | trap | owner-tagged lock | lost | not snapshotted |
| `g_proxy_lock`, `g_guest_seccomp_pending` | trap | owner-tagged lock / atomic | lost; fork child resets both | shared; guest filter inherited |
| `g_safecopy_word`, `g_safecopy_fd` | guest_mem | owner-tagged lock + cached fd | lost; fd closed | child skips cache |
| `g_dac_word`, `g_dac_slots` | dac | owner-tagged lock + slot table | reset on fork | shared; serialized widens |
| `g_cwd_*`, `g_vroot_*` | path | owner-tagged seqlock/ring + double buffer | `__FP_CWD`/`__FP_ROOT` | child repairs/reads host cwd |
| `g_vfork_active`, `g_proc_pid` | trap | atomic/read | re-init (`getpid`) | inherited counter; pid differs |
| `g_guest_sigsys_*`, `g_sigact_word` | trap | atomic fn pointer | lost; guest reinstalls | shared; mutations locked |
| `g_guest_seccomp_*` | trap | atomics | latched from `__FP_SECCOMP` | inherited |
| lazy ENOSYS registry | policy | built once, then read-only | rebuilt | shared atomics |
| `g_ro_ino`, `g_ro_file`, `g_ro_lock` | trap | owner-tagged lock | rebuilt/shared file | shared append-only file |
| guest argv/envp/auxv pointers | loader/trap | read-only | new image | read-only |

## 3. Object contracts

- **`g_cfg` (`FpConfig`).** Launcher writes one `FpCfgHeader` + `FpConfig` to
  `rt_dir/.fp-cfg-<pid>.bin` (`0600`, `O_EXCL|O_NOFOLLOW`) and passes the open
  fd (`FP_CFG_FD`) plus path (`FP_CFG_FILE`). `load_config` reads fd first; a
  full-size read with bad header/size/magic/ABI/version is rejected, only a
  short/unreadable fd payload may fall back to the file. `FP_LAUNCH_ABI` must
  match; current values are `FP_LAUNCH_ABI=9`, `FP_VERSION=3`
  (`include/fp_config.h`). Immutable after publication; safe to read in a
  signal handler and shared read-only with vfork children.
- **Config handoff.** `g_cfg_fd` is the fd that produced a complete config;
  `g_cfg_file` is its path. `exec_build_and_run` strips all `FP_CFG_*`/`__FP_*`
  entries from the guest environment and re-adds the handoff for the loader.
  A daemonized grandchild depends on the inherited fd or the retained file
  (H6); if the fd is closed/reused its malformed header triggers file fallback.
- **`g_state` (`FpProcState`).** Owns `guest_exe`, `guest_cwd`, virtual ids
  (`__FP_IDS`), `dumpable`, and vfork-restored fields. Kernel `umask` is set by
  the launcher; only the vfork snapshot restores it. `init_proc_state`/loader
  set `guest_exe`; `fp_cwd_set` and fork repair update `guest_cwd`; fake-id0
  helpers update ids; `prctl(PR_SET_DUMPABLE)` virtualization updates
  `dumpable`. `guest_exe` is not snapshotted for vfork.
- **Page size and features.** `g_page_size` defaults to 4096 and is set from
  `AT_PAGESZ >= 4096` before gate/ELF mapping; gate range, PT_LOAD rounding,
  `brk`, `svc_patch` sizing and synthetic `st_blksize` use it. Power-of-two and
  equality with `g_cfg->page_size` are invariants. `g_features` (`fp_have`) is
  probed once per loader start through the gate; non-`ENOSYS`/`-EPERM` means the
  syscall reached the kernel. Feature bits are hints; documented runtime paths
  still retry `ENOSYS`.
- **Gate page (`g_fp_gate`, `g_gate_addr`).** Mapped at fixed `FP_GATE_ADDR =
  0x4000000000` (dispatch slot at offset 64, `FP_GATE_DISPATCH_OFF`), RX and
  never freed. Offset 0 executes `mov x8,x6; svc #0; ret`; offset 64 enters
  `fp_preload_dispatch`. The handler recognizes a raw syscall from the gate
  when `IP ∈ [g_gate_addr, g_gate_addr + g_page_size)` and trapped `nr`; it
  returns `-ENOSYS` (or `-EPERM` for id changes) without recursing. Before
  `fp_trap_init`, loader bootstrap uses `fp_raw_sc6`. The raw offset-0 gate is
  guest-callable by design (H12).
- **Runtime altstack.** `fp_trap_init` installs a static 128 KiB buffer; a
  SIGSYS frame runs there unless the active guest altstack is smaller than
  `FP_ALTSTACK_FRAME_MIN` (24576), in which case `exit`/`exit_group` run
  inline and other syscalls dispatch on a claimed scratch `stack_pad`
  under blocked maskable signals (interrupted-stack fallback only when
  no slot is free). `CLONE_VM|CLONE_VFORK` without
  `CLONE_THREAD` is demoted when ucontext/altstack/scratch is unusable; true
  NULL-stack vfork children use `vs->stack_pad`, other `CLONE_VM` children get a
  private altstack; diagnostics are suppressed while `g_vfork_active != 0`.
- **Scratch pool (`FpScratch`).** 1024 slots, one atomic exchange to acquire
  and one store to release; no malloc/blocking. Fields valid through the
  issuing syscall: `host1/guest1/host2/guest2`, `scratch/scratch2`,
  `xhost1/xguest1`, `l2s_hit`, `stack_pad` (128 KiB), `in_use`, plus
  `data_busy`: slots are acquired with `data_busy = 1`; only
  `fp_svc_dispatch()` clears it on its own stack slot before
  `fp_dispatch_on_stack`, and the svc dispatcher (uc == NULL) claims that
  slot only via a `data_busy` 0→1 CAS. A nested no-SA_ONSTACK signal handler
  on the same stack (or any other acquired slot such as the vfork snapshot
  slot) fails the CAS, gets a fresh slot via `fp_scratch_acquire_save`, and
  releases/restores the outer binding instead of aliasing live path buffers
  (exit clears `data_busy`). Compile-time
  assertions pin slot count, vfork/header sizes and stack/altstack coverage. A
  true vfork child keeps its vfork/dispatch slot leased until the parent
  resumes. Exhaustion returns `-ENOMEM` (H11).
- **Directory caches.** `g_dircache` is 512 two-way seqlock entries with a
  2-second `cntvct_el0` TTL; vfork children refuse writes; fork repair fixes odd
  sequences and invalidates broken entries. `g_dirfd_safe[4096]` marks clean
  dirfds fast paths and is cleared by traced invalidation, closing
  `close_range` (not `CLOSE_RANGE_CLOEXEC`-only), `chroot` and
  `guest_fd_forget`; it is bypassed in a vfork child.
  `g_fdcache` has 64 `O_PATH|O_DIRECTORY|O_CLOEXEC` pins at fds `>= 8192`
  (`F_DUPFD_CLOEXEC`), refcounted, non-blocking locks; poisoned slots are
  orphaned, never closed. A non-`CLOEXEC` `close_range` covering fds `>= 8192`
  increments `g_fdcache_blocks` before the sweep and clears it after the
  kernel/`/proc/self/fd` close: pin lookups check it under the slot lock and
  the insert path rechecks `poisoned`, falling back when either is set. The
  sweep attempts the owner-tagged safecopy/ro locks (acquire may return 0 on
  self-reentry/timeout) and drains each slot lock and in-flight `refs` with a
  bounded spin. Mid-syscall protection is therefore best-effort: on a drain
  timeout the slot is poisoned while the kernel close may still reclaim an
  in-flight borrowed dirfd, with correctness relying on the `EBADF`/`ENOTDIR`
  fallbacks in the openat/fstatat consumers (`trap.c` and `try_fast_clean` in
  `path.c`). `close(2)` is Tier 0
  unless `--track-close` (H5).
- **Virtual directories.** `g_vdirs[64]` tracks directory fds on bind-parent,
  `/dev` synthetic, or `--overlay` paths, with `fp_vdir_*` serialized by
  owner-tagged `g_vdir_word`; self-reentry/timeout skips mutation.
  `vdir_register/clear/store/alias` refuse to mutate in a vfork child; reads
  (`fp_vdir_guest`, snapshots) work. Only directories occupy slots
  (`vdir_fd_identity` requires `S_ISDIR`, and write-mode opens skip
  registration), so plain files never consume the table. `close(2)` is native,
  so a full table lazily evicts exactly one dead slot — fd gone (`fcntl`
  fails), reused, or no longer a directory — revalidated under the lock
  before clearing. Guest paths are stored up to `FP_PATH_MAX`. `(dev, ino)`
  is revalidated before use; on mismatch the fd is re-probed and
  re-registered inside the same `getdents64` call, so a directory that fits
  in one buffer still gets the merged/filtered view. `g_vdir_probed[4096]`
  is set only after a successful registration (or a deliberate decision not
  to track); a failed registration stays unprobed so the first `getdents64`
  re-probes instead of silently losing the merged view. After exec the first
  `getdents64` on an untracked fd `<4096` reconstructs metadata from
  `/proc/self/fd`. Fds `>= FP_DIRFD_SAFE_SZ` (4096) always route through
  `handle_getdents64` and reconstruct metadata the same way; only tmp-dir-backed
  synthetic bind parents still bypass reconstruction (H7). A closing
  `close_range` clears `g_dirfd_safe`/`g_vdirs`; a `CLOSE_RANGE_CLOEXEC`-only
  range leaves both intact. Flag validation accepts only
  `CLOSE_RANGE_UNSHARE|CLOSE_RANGE_CLOEXEC` (mask 6); UNSHARE on <5.9
  answers `ENOSYS` explicitly. `vdir_after_fork()` rebuilds `g_vdir_mask` /
  `g_vdir_high_count` from surviving slots in a fork child and drops
  inconsistent slots (used with `fd < 0` or an empty guest path).
- **`brk` emulation.** Reserves 2 GiB lazily and commits/reclaims pages with
  `mprotect`/`madvise`; `g_brk_word` is owner-tagged. Self-reentry or timeout
  returns the current break unchanged (H10); state is per-image and not
  snapshotted for vfork (H2).
- **cwd and vroot.** `g_cwd_word` packs a 32-bit sequence and writer tid;
  self-reentrant `chdir` buffers in the 8-slot `g_cwd_pending` ring and the
  owner drains the newest entry before publishing an even sequence. A vfork
  child reads host `/proc/self/cwd` and detranslates it. `g_vroot_slot[2]` is
  double-buffered; writers serialize on `g_vroot_word`, publish
  `g_vroot_cur` last and bump `g_dir_epoch`; fail-closed on proven self-reentry
  or bounded wait exhaustion. Fork repair fixes tattered cwd/ring/locks; the
  guest view survives exec through `__FP_CWD`/`__FP_ROOT`.
- **vfork and clone.** `g_vfork_active` is an atomic fast negative;
  `fp_in_vfork_child` compares `getpid` with `g_proc_pid` only when non-zero.
  Snapshot covers ids, umask, dumpable, vroot, guest cwd and `g_dirfd_safe` in
  the reserved scratch; parent restores altstack/state after `clone`.
  Multithreaded callers are detected via `/proc/self/task` and demoted to
  private-mm fork-like clones; fallback is `gettid != getpid` (H1). Other
  `clone`/`vfork` reach dispatch with `ucontext`; every `clone(220)`,
  including `CLONE_THREAD`, is gated (no native Tier-0 allow): a shared-VM
  child resumes from a copied full arm64 `rt_sigframe` on a pooled private
  128 KiB altstack while maskable signals are blocked across `clone`; the
  explicit-stack non-thread fallback restores child SP. Non-vfork fork children
  re-init `g_proc_pid` from `getpid` and reset locks and in-flight state:
  `g_vfork_active`; owner-tagged `g_brk_word`, `g_sigact_word`,
  `g_proxy_lock`, `g_vdir_word`, `g_ro_lock`, `g_ro_global_lock`,
  `g_safecopy_word`, `g_dac_word`; `g_guest_seccomp_pending`; `g_safecopy_fd`
  exchanged to `-1` and the inherited memfd closed; `g_dac_slots` zeroed;
  `vdir_after_fork()` (rebuild `g_vdir_mask`/`g_vdir_high_count`, drop
  half-written slots); `ro_global_after_fork()` (zero `g_ro_seen_n`/
  `g_ro_scan_off` and the `g_ro_hidx` index mirror); `fp_locks_reset_after_fork()`
  (in-flight `g_dir_epoch_state` 1→0, clear `g_fdcache[].refs`/`.lock` and
  `g_fdcache_blocks`, repair
  an interrupted `g_cwd_word` writer, clear `g_cwd_pending` and
  `g_cwd_pending_seq`, release an odd `g_vroot_word`, finish half-written
  `g_dircache` sequences); `fp_overlay_after_fork()` (clear the overlay
  thread table when an overlay lower layer is configured);
  `fp_scratch_reset_all()` (clear every slot's `in_use`/`data_busy`);
  `thr_altstack_after_fork()` (clear pool and unpooled altstack ownership,
  unmapping unpooled stacks not currently in use). A `CLONE_VM` child without
  `CLONE_SIGHAND` gets a private altstack/action.
- **Guest `SIGSYS` action and seccomp.** `g_guest_sigsys_act` is written under
  `g_sigact_word`; the handler reads only the atomic published function pointer;
  busy/self-reentry returns `-EBUSY` without tearing state. Guest seccomp uses
  `g_guest_seccomp_pending` and `g_guest_seccomp_installed`; `g_proxy_lock`
  (owner-tagged, `tid_lock_acquire`) serializes the proxied-filter build and
  loader-range scan, and a fork child resets it together with
  `g_guest_seccomp_pending` (in-flight installs owned by dead peers); a non-negative
  install return (including listener fd) latches installed, carried by
  `__FP_SECCOMP=1|2` (2 = the guest filter contains a
  `SECCOMP_RET_TRAP` return, detected at install time; a foreign host
  TRAP is then default-killed, otherwise answered `ENOSYS`).
  Without an active guest filter, pointer copies use
  `process_vm_*` and preserve `EFAULT`; with one, memfd-mediated safe copies go
  first, direct host copies only if the guest filter also denies memfd (H14).
  `rt_sigprocmask`/`rt_sigaction` strip the runtime SIGSYS bit and use the
  kernel-mediated fallback when needed.
- **Lazy ENOSYS registry.** `src/nr_policy.c` builds the `g_enosys_*` bitmap
  once with atomic ORs, publishes ready with RELEASE; readers acquire ready.
  `enosys_warn` suppresses duplicate diagnostics process-wide; no syscall is
  needed to build the table.
- **RO-inode registry.** `fp_ro_registry_init` runs after `g_cfg` is published
  and derives `$TMP_DIR/.fp-ro-<hash>` (or `rt_dir`) from rootfs/bind config.
  Records are 16-byte `{dev, ino}` entries; the shared file is append-only and
  bounded by `FP_RO_GLOBAL_MAX`; overflow publishes a fail-closed sentinel. The
  per-process table (`FP_RO_INO_MAX=1024`) uses owner-tagged `g_ro_lock`.
  `fd_guest_ro` checks local table, shared file, then host-path/guest-bind
  detranslation. This covers `SCM_RIGHTS` and cross-process rename/relink.
- **Synthetic process metadata.** `fp_guest_argv_addr`, `fp_guest_envp_addr`,
  `fp_guest_auxv_addr` and counts are written by the loader just before guest
  entry, live in the mapped guest stack and are immutable afterward. Synthetic
  `/proc` helpers read them plus `g_state`.
- **`__FP_FEATS` and `__FP_WXSO` markers.** `__FP_FEATS=<hex>` is internal,
  stripped from guest environments, and carried across exec; it caches the
  probed `g_features` mask (1..8 hex digits, no bits beyond `FP_FEAT_COUNT`).
  The loader reuses it only when the marker is well-formed and neither
  `__FP_PROBE` nor `__FP_SECCOMP` is present in its environment; otherwise it
  probes fresh. `__FP_WXSO` is the `--wx-so-fallback` marker (ADR 0011):
  `init_proc_state` sets `g_wx_so_fallback` only for an exact
  `__FP_WXSO=1`; when set, `map_elf_fd` forces the anonymous copy path for
  loader-mapped `ET_DYN` images without `PT_INTERP`. Unlike other internal
  `__FP_*` entries, `__FP_WXSO` stays visible in the guest environment so the
  preload tier can read it from `environ` and latch its `mmap`/`mmap64`
  fallback; on a guest exec, `exec_build_and_run` strips stale `__FP_WXSO`
  entries from the loader-restart envp and re-adds one `__FP_WXSO=1` when
  `g_wx_so_fallback` is set. Neither marker changes `FpConfig` or
  `FP_LAUNCH_ABI`.

## 4. Signal-context entry points

| Entry point | Context | `ucontext` | Runs on | State access |
|---|---|---|---|---|
| `fp_sigsys_handler` (`src/trap.c`) | async signal `SA_SIGINFO\|SA_NODEFER\|SA_ONSTACK` | yes | guest altstack or interrupted stack when tight | owner-tagged locks/scratch |
| `fp_svc_dispatch` (`src/trap.c`) | Tier B relay call | no | `stk->stack_pad` | loader state; vfork child keeps slot |
| `fp_preload_dispatch` (`src/trap.c`) | Tier A call from injected DSO | no | guest stack | loader state |
| SIGSEGV/SIGCHLD | not intercepted | — | guest disposition | guest handler; may re-enter dispatch |

Signal safety: no unbounded blocking waits. Resolved locks: scratch CAS;
`g_brk_word`, `g_sigact_word`, `g_vdir_word` (bounded owner-tagged spin;
fail-closed/timeout); `g_fdcache[i].lock` non-blocking miss and bounded slot/ref
drain in `close_range`; `g_cwd_word`
  wait/buffer ring (8 slots); `g_vroot_word` bounded and fail-closed;
  `g_ro_lock`, `g_proxy_lock` fail-closed. `SIGSYS` is unblocked in
  `fp_trap_init`; `SIGPIPE` is
reset in the launcher child before exec.

## 5. Hazards and residuals

- **H1 vfork snapshot race (mitigated).** A multithreaded `CLONE_VFORK` caller
  can race sibling threads; `/proc/self/task` scan demotes it to private-mm
  fork. Residual: if `/proc/self/task` is unavailable and the caller is the
  group leader, `gettid == getpid` cannot see siblings and the legacy snapshot
  path runs [I].
- **H2 vfork child mutations.** True single-threaded vfork children share the
  parent mm. Mutators refuse changes (`vdir`, dircache/fdcache, close_range), but
  `g_brk_*`, dircache epochs/mappings, `guest_exe` and guest fds are not
  snapshotted. This is the Linux vfork contract, not a security boundary;
  multithreaded callers are demoted unless H1 fallback occurs.
- **H3 altstack thresholds.** `FP_ALTSTACK_FRAME_MIN=24576`,
  `FP_EXEC_BLOCK_MAX=16384`, 128 KiB runtime altstack and 128 KiB `stack_pad`
  are coupled by compile-time assertions. A guest-replaced small altstack loses
  vfork-demotion eligibility and blocks maskable signals during dispatch.
- **H4 cwd pending ring.** 8 slots; more than 8 nested self-reentrant `chdir`
  calls can overwrite an older pending entry; latest normally wins.
- **H5 fd ownership/close (opt-in mitigation).** `close(2)` is Tier 0 and does
  not invalidate cached fds/pins. Identity checks and poison handling limit the
  race; `--track-close` traps close and calls `guest_fd_forget()`.
- **H6 config handoff (mitigated).** Runtime directory is kept while adopted
  descendants live; malformed/reused fd header falls back to `FP_CFG_FILE`.
  If the launcher is not subreaper or the runtime directory is gone, later
  execs fail closed.
- **H7 exec loses directory bookkeeping (partially mitigated).** `g_vdirs`,
  `g_dirfd_safe`, dircache/fdcache and probes are per-image. Inherited fds
  `<4096` re-probe on first `getdents64`; fds `>=4096` route through the
  getdents64 handler and are reconstructed too; only synthetic tmp-dir-backed
  bind parents are not reconstructed. Fast-path hints start cold after exec.
- **H8 config trust.** Same-uid code can point `FP_CFG_FILE`/`FP_CFG_FD` at a
  crafted valid header; loader is not a security boundary.
- **H9/H10/H13 resolved.** SIGSYS action publication is atomic under
  `g_sigact_word`; `brk` uses owner-tagged lock and returns current break on
  timeout; non-directory dirfd with dot components returns `ENOTDIR` via
  no-follow empty-path probe.
- **H11 scratch exhaustion.** Nested dispatch/vfork uses more slots; at 1024 the
  guest gets `-ENOMEM` (no corruption), indistinguishable from kernel ENOMEM.
- **H12 gate/IP trust.** Offset-0 raw gate executes any syscall at the gate IP
  (allowed by filter); guest can bypass dispatch for `rt_sigprocmask`/
  `rt_sigaction` or traced `nr`, and can replace SIGSYS. Offset-64 dispatch is
  safe (enters dispatch and validation). This is the same-UID model.
- **H14 guest-seccomp pointer fault (mitigated).** Memfd kernel copies reject
  invalid pointers with `EFAULT` before direct copy; only if guest filter also
  denies memfd do direct copies remain, where invalid pointers may fault. See
  [`LIMITATIONS.md`](../LIMITATIONS.md).

### Overlay and runtime-dir lifecycle

`--overlay=DIR` stores upper in `FpConfig.rootfs` and lower in
`FpConfig.overlay_lower` (payload переменной длины, ABI 9). Reads use upper if present, otherwise lower;
`fp_overlay_set_write` marks write/create (remove whiteouts, copy-up/create) vs
read-open (plain fall-through, no copy-up). Deletions create encoded
`DIR/.fp-wh/<guest path>.wh` (non-ASCII bytes stay raw, ASCII `.` is
`%2E`, components encoding past 240 bytes hash to `H.<fnv1a64>`);
ancestor whiteouts hide subtrees; `getdents64`
merges upper/lower and filters whiteouts; upper is persistent and not
garbage-collected. `rt_dir` removal follows §1; `prune_stale_runtime_dirs()`
removes unreferenced `.fp-rt-*` older than 5 s by scanning `/proc/*/environ` for
`FP_CFG_FILE=<dir>/`.

**Overlay priority invariant** (single rule, every consumer): an existing
upper object always wins over `.wh`/`.opaque` markers and over lower.
Markers hide lower objects only — never an existing upper object and
never a path beneath an existing upper directory. A whiteout whose
prefix exists in upper (shadowed marker) behaves like `.opaque` for
lower children: lower is invisible below the prefix, creations proceed
in upper. Ancestor state is classified in a single walk
(`ANC_NONE`/`ANC_WHITEOUT`/`ANC_OPAQUE`/`ANC_SHADOWED`) shared by
`fp_overlay_gone`, `fp_overlay_delete_lower`, `fp_overlay_map_guest`,
`ov_lower_dir_has_visible_entries`, copy-tree/copy-up and the
hidden/opaque predicates; both test upper existence before markers.
`read_dents_filtered` applies the hidden filter only to lower
descriptors; merges skip only visible own entries. Rename resolves
source existence before destination checks (kernel order: missing
source answers `ENOENT` ahead of destination `EEXIST`/`ENOTDIR`), and
marks the destination opaque when the lower destination is a directory
or a symlink. fd-based mutations (`fchmod`, `fchown`, `fsetxattr`,
`fremovexattr`, `utimensat`/`linkat` with `AT_EMPTY_PATH`) never operate
on a lower inode through an `O_RDONLY` descriptor: the fd is resolved
via `/proc/self/fd`, a lower object is copied up first, and the
operation applies to the upper copy. Copy-up publishes with
`renameat2(RENAME_NOREPLACE)` (linkat fallback on old kernels),
preserves atime/mtime, and propagates the real errno.

**Fast-path registry under `--overlay`.** Every bypass must either be
disabled or prove it cannot observe a marker-hidden object:

| Bypass | Overlay rule |
|--------|--------------|
| `try_fast_clean` | disabled when overlay active |
| `fp_translate_clean_fd` | disabled (delegates to the above) |
| `g_dirfd_safe` / `dirfd_is_safe_guest` | off under overlay |
| `g_dircache` | invalidated on remove/rename/create; never holds lower-hidden paths |
| `g_fdcache` pins | resolve through marker-aware mapping only |
| `g_vdir_probed` snapshots | reset + re-probed in the same call on `(dev, ino)` mismatch; foreign dirs unfiltered |
| preload + svc_patch fast dispatch | route through mode-aware `fp_guest_to_host` |

Any new mode (overlay/chroot/vfork/`:ro` bind) must be checked against
this table before merge.

## 6. Compile-time invariants

- `include/fp_limits.h`: `FP_EXEC_BLOCK_MAX < FP_ALTSTACK_FRAME_MIN`,
  `FP_SHEBANG_POOL_MAX >= FP_EXEC_BLOCK_MAX`.
- `src/features.c`: feature table count equals `FP_FEAT_COUNT`.
- `src/clone.c`: vfork header fits `FpScratch.guest2`; `stack_pad >=
  FP_ALTSTACK_FRAME_MIN` and is trailing; `FP_SCRATCH_SLOTS > 2`.
- `src/vdir.c`: `g_dirfd_safe` snapshot fits `scratch`.
- Module split (Wave 4, behavior-preserving): `src/scratch.c` owns the slot
  pool + tid locks; `src/vdir.c` owns `(dev,ino)` dirfd slots and
  `g_dirfd_safe`/`g_vdir_probed`; `src/sock_unix.c` owns abstract-namespace
  aliasing; `src/fake_proc.c` owns `/proc` synthesis, gated by
  `proc_resolves_to_host`; `src/ro_bind.c` owns the `:ro` `(dev,ino)`
  registry; `src/cred.c` owns fake-id setters; `src/guest_mem.c` owns
  guest-range validation, the safecopy fd cache, and staged guest-path
  helpers; `src/l2s.c` owns the link2symlink fd verdict cache, conversion,
  and backing-file GC; `src/dac.c` owns fake-id0 DAC-override eligibility,
  widening/restore slots, and EACCES retry wrappers; `src/clone.c` owns
  clone3 translation, CLONE_VFORK snapshot/restore (`vfork_snapshot`/
  `vfork_restore`, `g_sigsys_kill_active`), and the per-thread shared-VM
  altstack pool (`g_thr_alts`/`g_unpooled_alts`, `thr_altstack_*`);
  `src/dents.c` owns `getdents64` filtering (`read_dents_filtered`),
  synthetic dirent emission (`emit_dirent_to_guest`), overlay merge
  (`overlay_merge_dirents`), vdir re-probe (`vdir_reprobe`), the `/dev`
  whitelist, and `handle_getdents64`. Cross-file declarations:
  `include/fp_trap_internal.h`.
- `src/trap.c` case helpers (Wave 4 R3b): the large slow-switch bodies for
  `openat`, `openat2`, `newfstatat`, `statx`, `renameat`/`renameat2`,
  `linkat`, and `recvmmsg` live in `static __attribute__((noinline))`
  helpers (`handle_openat`, `handle_openat2`, `handle_newfstatat`,
  `handle_statx`, `handle_renameat`, `handle_linkat`, `handle_recvmmsg`)
  defined before `dispatch_syscall_inner`; the root switch in `trap.c`
  keeps every `FP_NR_*` case label and break/return semantics. The
  pre-scratch `newfstatat`/`statx` fast paths stay inline (not identical
  to the slow cases).
- `Makefile`: `LOADER_CFLAGS` carries `-Wframe-larger-than=2048` (build
  error over budget; large buffers live in `FpScratch`).
- `src/svc_patch.c`: cache header layout size.
- Review-11 invariants (one owner per rule):
  - Scratch slots: `fp_svc_dispatch` owns one pool slot per in-flight syscall;
    `dispatch_syscall_inner` reuses the slot whose `stack_pad` holds its
    dispatch stack (`fp_scratch_from_sp`) instead of acquiring a second one —
    only on the svc path (`uc == NULL`); a SIGSYS handler runs on an altstack
    (in a vfork child: the parent's snapshot slot's `stack_pad`) and must
    allocate its own slot so the frozen parent's cwd/vroot/dirfd snapshot in
    `vs->guest1/host1/scratch` survives until `vfork_restore`. `exit`/
   `exit_group` leave before any slot is taken. `FP_SCRATCH_SLOTS`
   is 1024 and `FP_OV_THREAD_SLOTS` is 512 (both powers of two; the latter
   masks overlay thread slots).
  - Overlay copy-up through 0555/0500 parents: the direct upper parent is
    widened with `|0200` before create/copy and restored on every exit path
    (epilogue, rc or not). Directory copy-up widens the upper root and every
    pre-existing nested upper dir to `0700` by path *before* `openat(ufd/cu)`
    (so 0500/0555/0000/0111 dirs are still readable/populatable), restores the
    exact final mode after recursion or on any error return, and sets a fresh
    dir's lower mode only after the subtree is populated; xattr carry-over
    uses `ov_data` only (never `ov_tmp1`/`ov_up`, which hold the caller's
    paths).
  - vfork child resume: with `CLONE_VM|CLONE_VFORK` and a guest sigframe
    (`uc != NULL`) the child must NOT return through the shared C stack —
    `dispatch_syscall_inner` sets `uc->regs[0]=0` and jumps straight to
    `rt_sigreturn` with SP moved to the arm64 sigframe base (`uc - 128`),
    resuming the guest directly from the frame (`uc_stack` already points at
    the child-private `vs->stack_pad`). Any helper call on that path could
    spill onto the parent's frozen handler/dispatch frames and corrupt the
    parent's return address (observed as parent SIGSEGV at pc=0).
  - Shared-VM clone children (`CLONE_THREAD`, and raw `CLONE_VM` without
    `CLONE_VFORK`): the seccomp filter gates **every** `clone(220)` (no
    native `CLONE_THREAD` fast allow) because kernels >= 6.x inherit the
    parent's altstack across `clone(CLONE_THREAD)`, so native threads share
    `g_runtime_altstack` and overwrite each other's SIGSYS frames under
    concurrent trapped syscalls. The loader copies the complete arm64
    `rt_sigframe` (`128 + 464 + 4096 = 4688` bytes from `uc - 128`: siginfo,
    ucontext and the full 4096-byte `__reserved` area holding
    fpsimd/sve/esr contexts; truncating it drops `sve_context` on ARMv9/SVE
    and `rt_sigreturn` kills the child with SIGSEGV) onto a pooled private
    128 KiB mapping (frame starts at `asp + 8192`, never at the mapping's
    lower bound), and calls clone through the gate's child-start entry
    (`FP_GATE_CLONE_OFF`, x1 = private stack block holding
    `[fp_clone_child_resume, frame_ptr]`). Maskable signals except SIGSYS are
    blocked via `rt_sigprocmask` across the `cg()` call and the parent's mask
    restored right after, so no handler frame can be pushed below the child's
    resume SP or onto the inherited parent altstack before `rt_sigreturn`
    atomically restores `uc_sigmask`, `uc_stack` and the requested SP. The
    child switches to the private stack and `rt_sigreturn`s directly with
    x0=0, SP=requested child stack (or the frame's SP when 0) and
    `uc_stack` = its private 128 KiB altstack. `clone` with `uc == NULL` (svc
    path) answers `-ENOSYS` for `CLONE_VM`.
  - Thread altstack pool: `g_thr_alts[256]` maps one 128 KiB altstack per
    concurrent shared-VM child and records `(tgid, tid)` returned/derived at
    clone commit (state 0 free, -1 claim, >0 owner). A later claim reuses a
    slot only when `tgkill(tgid, tid, 0)` answers `-ESRCH` or `-EPERM` for a
    foreign group; `-ENOSYS`/own-group `-EPERM` are treated as alive. `tgid` is
    `getpid()` for CLONE_THREAD and the child's own pid for raw CLONE_VM; mmap
    happens only when no free or dead slot exists. When all 256 pool slots
    are live, fresh mappings are tracked in a 128-entry unpooled registry
    and reclaimed by the same tgkill rule, so extra concurrent threads do
    not leak one 128 KiB mapping each. Abort/fork clear `tgid`
    before releasing `tid`. Without pooling, every pthread_create leaked 128 KiB
    of VA/RSS.
  - Cross-tier scratch isolation: see `data_busy` under **Scratch pool**; a
    nested Tier A/B dispatch from a signal handler on a Tier B `stack_pad`
    must acquire a fresh slot with saved/restored binding instead of reusing
    the interrupted dispatcher's `host1/guest1/scratch` buffers.
  - Overlay thread slots (`512` entries): a slot is claimed/reclaimed by one
    CAS on its `owner` word (`(tgid << 32) | tid`, bit 62 = unique key token
    when getpid/gettid is unavailable, bit 63 = initializing). The CAS
    publishes the claimant identity (with INIT) before any field/key update;
    `key` is stored with release after the fields and INIT is cleared last, so
    a live slot is never selected by idle/LRU eviction and a thread dying at
    any point leaves a liveness-checkable owner. Liveness (`tgkill(tgid, tid,
    0)` = `-ESRCH`, or `-EPERM` for a foreign group; other errors/unknown
    tokens stay alive) is probed only after all slots are occupied; a self
    `tgkill(my_tgid, my_tid, 0)` must succeed first (guards against guest
    seccomp spoofing `ESRCH`), and only dead owners are reclaimed. Live owners
    are never evicted (if all 512 slots are live, the thread uses the shared
    fallback mode). A nested same-thread call
    sees `own & ~INIT == my_owner` without a published key and uses fallback.
    The hot path issues no syscall and probes only published keys.
  - fd mutations under overlay (`fchmod*`, `fchown*`, `utimensat`, xattr) pass
    `allow_path` to `fd_overlay_upper_path`: O_PATH-only callers keep native
    EBADF, `fchmodat2` on an O_PATH symlink is `-EOPNOTSUPP`, and `futimens`
    (NULL pathname) never triggers path copy-up. `ftruncate` on an O_RDONLY /
    O_PATH fd answers natively before any copy-up.
  - `newfstatat` publishes to the guest buffer directly only for NOFOLLOW;
    a following stat probes with lstat into a local buffer first (a dangling
    symlink must not leak lstat bytes before `-ENOENT`).
  - Guest sockaddr pointers in `bind`/`connect`/`sendto` are localized with
    `sock_addr_localize` regardless of `addrlen` (oversized still validates
    the pointer); `sendmsg`/`recvmsg` local `msghdr`s from `sendmmsg`/
    `recvmmsg` are read directly, never via `copy_from_guest`.
  - RO registry: `g_ro_global_lock` (fork-reset) guards sync/lookup/append;
    mirror is lazily mmap'd only with RO binds; overflow sets the
    fail-closed sentinel.
  - `getdents64` fds `>= FP_DIRFD_SAFE_SZ` always take the `handle_getdents64`
    route (no untracked filtering bypass).
### Review-12 invariants

- Overlay ancestor materialization is one shared helper
  (`ov_chain_make`/`ov_chain_restore`, depth 64): it widens every existing
  upper ancestor lacking `0700` (0555/0500/...), creates missing ancestors
  `0700`, and an unconditional epilogue restores widened modes and
  lower-derived modes of created dirs deepest-first on success and on error.
  `ov_copy_up` and `ov_ensure_upper_parents` both use it (multi-level 0555
  ancestors no longer fail with EACCES or stay 0700 in `--diff`).
- `ov_mode_slot` fetches its own tid **before** the key CAS (never between CAS
  and `ov_claim_slot`), and the kill-liveness scan skips freshly stamped slots
  (stamp within `FP_OV_THREAD_SLOTS` sequence ticks) so a just-claimed slot is
  never mistaken for a dead owner.
- `fchmodat2(AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW)` under overlay accepts regular
  lower-backed fds (copy-up + host `fchmodat`) even when the host lacks native
  fchmodat2; only symlink targets (`ov == 2`) answer `-EOPNOTSUPP`.
- `--overlay=DIR -w /dir` falls back to `chdir(overlay_lower + dir)` when the
  directory exists only in lower; loader guest cwd still comes from
  `__FP_CWD`.
### Review-13 invariants

- `FpScratch` slots are acquired with `data_busy = 1`; only
  `fp_svc_dispatch()` clears `data_busy` on its own stack slot before
  `fp_dispatch_on_stack`, so only the svc dispatcher on that exact stack can
  claim it via `fp_scratch_from_sp()` (CAS 0→1).  A vfork snapshot slot `vs`
  or a nested handler slot is never claimable through the SP path.
- `fp_svc_dispatch()` and the `fp_scratch_from_sp()` branch in
  `dispatch_syscall_inner()` both save/restore `bound_scratch`
  (`fp_scratch_acquire_save` / `fp_scratch_release_restore`,
  `fp_overlay_bind_scratch(s_prev)`), and `fp_scratch_release_restore()`
  clears `data_busy` alongside `in_use`.
- Shared-VM altstack pool slots store `(tgid, tid)`; liveness is
  `tgkill(tgid, tid, 0)`. Overlay thread slots also store `tgid` and use
  `tgkill` in the eviction scan, and guard the freshness check with
  `st <= seq_now` before the unsigned `seq_now - st` comparison.
- The copied arm64 `rt_sigframe` relocates an `extra_context`
  (`EXTRA_MAGIC` 0x45585401) payload to just past the frame so SVE VL > 512 /
  SME contexts never point back to the parent's stack.
- `renameat(2)` answers `-ENOENT` for an empty old or new pathname before
  validating `newdirfd`; `fp_guest_to_host()` fails closed with `-ENOMEM`
  when overlay mapping needs a scratch slot and none is available.
- Fork children reset `g_ro_seen_n = 0; g_ro_scan_off = 0` together with
  `g_ro_global_lock` (`ro_global_after_fork`) so an interrupted mirror sync
  cannot duplicate records in the child.
- `renameat`/`renameat2` validate the old path pointer (`a1`) before the
  newdirfd/newpath checks, matching Linux getname ordering (`EFAULT` not
  `ENOTDIR` for `renameat(AT_FDCWD, NULL, -1, "b")`).

### Review-14 invariants

- `fp_relocate_extra_context()` walks `sigcontext.__reserved[]` strictly as a
  chain of `_aarch64_ctx { magic, size }` records (16-byte aligned, bounded
  sizes, terminator stop) and reads `extra_context { head, datap, size }` at
  offsets 8/16. Vector-register contents are never scanned as record headers.
- `dispatch_syscall()` saves `bound_scratch`, clears it for the nested call,
  and restores it on return. The vfork snapshot slot is acquired with
  `fp_scratch_acquire_save()`, detached immediately (`bind(NULL)`), and released
  with `fp_scratch_release_restore()`; a vfork child never sees `vs` as bound.
- `fp_overlay_map_guest("/")` maps `/` to the upper rootfs for every mode, so
  reads, `O_CREAT` opens, metadata mutations, and getdents share one inode; the
  launcher seeds a freshly created upper root's mode/atime/mtime from the lower
  root. FIFO nodes are copied up with `mknodat`, and `ov_diff_tree` lists child
  entries as `A`/`D` when an object changes type between file and directory.
  Overlay slot claims/reclaims CAS the packed owner identity (with INIT) before
  writing fields, publish `key` last, and clear INIT last; live owners are never
  evicted and no age-only odd-lock reclaim exists.

### Review-15 invariants

- `fp_relocate_extra_context()` returns `-1` when an `extra_context`
  record is present but cannot be relocated (invalid or 16-byte-unaligned
  `datap`, oversized payload, undersized destination); the clone path
  refuses the clone with `-ENOMEM` instead of letting the child
  `rt_sigreturn` through a pointer into the parent's stack.
- Path translation copies the incoming `user_path` through
  `copy_from_guest()` in page-bounded chunks before any dereference: a bad
  guest pointer answers `-EFAULT` and an overlong string `-ENAMETOOLONG`.
  `compact_path()` defers a trailing `/./` to the component walker.
- `readlink("/proc/self/fd/N")` results have a trailing `" (deleted)"`
  stripped before detranslation; a final `FP_XLATE_FD_REOPEN` of a deleted
  non-directory resolves to the magic link itself.
- Unix `bind()` is a creation operation: it does not follow the final
  symlink, honours read-only binds (`-EROFS`), materialises overlay
  parents in upper (mode 10) with `-EADDRINUSE` for an existing lower
  object, and clears the whiteout on success. Fake `set*gid` privilege
  is `euid == 0`, never `egid == 0`.
- `clone(CLONE_SETTLS)` invalidates a dead overlay slot whose key matches
  the supplied TPIDR before the child runs, and slot claims unpublish the
  stale key (release) before resetting fields, so a reused TPIDR never
  fast-paths into an initializing slot.
- `validate_elf_fd()` rejects non-regular or non-executable descriptors
  with `-EACCES` before parsing ELF bytes (execveat `AT_EMPTY_PATH`).
- No `FP_STRICT` runtime assertions are implemented; behavioral suites are
  listed in [`tests/ENVIRONMENTS.md`](../tests/ENVIRONMENTS.md).

## 7. Trust assumptions and unverified items

- Launcher seccomp BPF is the limiter; loader assumes every stably traced nr
  is trapped or executed from the gate. A stacked device filter that traps a
  gated nr reaches the handler's non-recursive branch and returns `ENOSYS`/
  `EPERM`.
- Kernel `CLONE_VFORK` blocking, exec resetting caught signal dispositions and
  clearing altstack, and dumpable reset semantics are documented kernel
  behavior [I], not encoded here.
- The "close never reaches loader" claim depends on the current tier registry
  (`FP_TIER_FAST_ALLOW`) unless `--track-close` is active.
- Shared RO registry is best-effort cross-process state (append file + bounded
  per-process table), not a kernel lock; overflow fails metadata mutations
  closed.
