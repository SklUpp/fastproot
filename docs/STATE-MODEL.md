# Loader shared-state ownership model

Per-object ownership contract for every piece of state the loader shares between the
guest, the signal handler, and the exec handoff.

**Method.** Static reading of the current tree. Anchors use
`path:symbol` or `path:struct/field` rather than line numbers so the document does
not silently rot after unrelated edits. Claims resting on documented kernel/ABI
behaviour rather than this repository are marked **[I]** (inference, not measured
here). "Verified" means the named code implements the contract; a runtime test is
listed only where one exists.

**Terminology.**

- *process image* — statics, the scratch pool, the gate page, the runtime altstack.
  Destroyed by `execve`.
- *kernel state* — fd table, host cwd, uid/gid, umask, signal mask, seccomp filter.
  Survives `execve` of the loader.
- *exec* means `execve` of `cfg.loader_path`, not the loader's initial jump to
  guest entry. The initial handoff is a jump in the same address space; only a
  guest `execve` re-runs the loader (`src/loader.c:fp_loader_main`).
- **Loader restart** means the loader starts again through `FP_CFG_FD`/`FP_CFG_FILE`
  and `__FP_*` environment entries.

## 1. Lifetimes

1. **Per-process, re-created on every loader start.**
   `load_config` mmaps a fresh `FpConfig` (`src/loader.c:load_config`),
   `init_proc_state` zeroes and rebuilds `FpProcState`, the gate page is mapped,
   `fp_trap_init` installs the SIGSYS action and runtime altstack, `fp_scratch_init`
   maps the scratch pool, `fp_features_probe` re-measures host syscalls,
   `fp_ro_registry_init` derives the RO-inode registry path from the new config,
   and `g_state.guest_exe` is rebuilt. None of these objects is inherited as
   process memory.
2. **Kernel state carried across exec by the kernel, not by the loader.**
   fd table, host cwd, ids, umask, signal mask/dispositions, and seccomp filter.
   The loader re-derives its *view* from internal environment entries it writes
   on the way out (`src/loader.c:exec_build_and_run`):
   `FP_CFG_FD`, `FP_CFG_FILE`, `__FP_ABI`, `__FP_EXE`, `__FP_EXE_FD`,
   `__FP_CWD`, `__FP_ROOT`, `__FP_IDS`, `__FP_MASK`, and `__FP_SECCOMP`.
   These variables are stripped from the guest-visible environment (both at the
   initial guest handoff and during every guest exec).
3. **Host artifacts that outlive a loader process.**
   The launcher creates a private `rt_dir` (0700, outside guest-exposed binds,
   `src/fastproot.c:setup_private_runtime_dir`) for config, LinkerConfig,
   `resolv.conf`, `/dev/shm`, RO-inode registry and snapshot scratch. It also
   creates a private `unix_dir` for long AF_UNIX aliases. The launcher removes
   these after reaping its *direct* child only when no adopted descendant is
   alive; with adopted descendants still running it deliberately leaves the
   private runtime tree for reclamation, because removing it would corrupt live
   processes (`src/fastproot.c:cleanup_launcher_temp` and the wait/kill path).
   The `.fp-svc-*` ELF patch cache lives under `g_cfg->tmp_dir` and persists
   until that directory is removed externally (`src/svc_patch.c`).

## 2. Quick matrix

| Object | Owner | Mutability after init | Signal ctx | Across exec | vfork child |
|---|---|---|---|---|---|
| `g_cfg` / `*FpConfig` | loader | immutable | read-only, yes | re-read through fd/file | shared, read-only |
| `g_cfg_fd`, `g_cfg_file` | loader | immutable | yes | re-injected env, fd inherited | shared, read-only |
| `g_state` | trap/path | mutable | yes (dispatch) | partial, via `__FP_*` | shared; snapshot/restore |
| `g_page_size` | loader | immutable | yes | re-read from auxv | shared, read-only |
| `g_features` | features | immutable | yes | re-probed | shared, read-only |
| `g_fp_gate`, `g_gate_addr` | loader | immutable | yes | re-mapped | shared, read-only |
| `g_runtime_altstack` | loader/trap | immutable address, kernel-installed | kernel may use it | re-installed on every start | shared (child uses scratch `stack_pad`) |
| scratch pool + `FpScratch` | trap | slots leased | yes (CAS) | new pool | shared; slot ownership is the guard |
| `g_dircache`, `g_dir_epoch`, `g_cntfrq` | path | mutable | yes (seqlock/atomics) | lost | shared; child writes refused |
| `g_fdcache`, `g_dirfd_safe` | path/trap | mutable | yes (non-blocking/lock-free) | lost (pins CLOEXEC) | shared; child writes refused |
| `g_vdirs`, `g_vdir_mask`, `g_vdir_high_count`, `g_vdir_word`, `g_vdir_probed` | trap | mutable | yes (owner-tagged lock) | lost; inherited fds re-probed on first getdents | shared; child mutators refused |
| `g_brk_*` | trap | mutable | yes (owner-tagged lock) | lost (region dies) | shared; **not** snapshotted |
| `g_cwd_word`, `g_cwd_pending`, `g_vroot_slot`, `g_vroot_cur`, `g_vroot_wlock` | path | mutable | yes (owner-tagged seqlock/pending ring; double buffer) | view via `__FP_CWD`/`__FP_ROOT` | shared; snapshot/restore; child reads host cwd |
| `g_vfork_active`, `g_proc_pid` | trap | mutable | yes | re-init (`getpid`) | counter inherited, pid differs |
| `g_guest_sigsys_act`, `g_guest_sigsys_fn`, `g_sigact_word` | trap | mutable | handler reads atomic function pointer | lost (guest reinstalls) | shared; child mutations not separately locked |
| `g_guest_seccomp_installed`, `pending` | trap | mutable | yes (atomics) | latched from `__FP_SECCOMP` | shared; child inherits |
| lazy ENOSYS registry (`nr_policy.c`) | policy | built once, then read-only | yes (syscall-free build) | rebuilt | shared; atomic ORs make rebuild idempotent |
| `g_ro_ino`, `g_ro_ino_full`, `g_ro_lock`, `g_ro_file` | trap | mutable/append-only file | yes (owner-tagged lock) | rebuilt from config and shared file | shared; file writes are atomic records |
| guest argv/envp/auxv pointers | loader/trap | written once before guest entry | read-only | new guest image | shared, read-only |

## 3. Object contracts

### 3.1 `g_cfg` (`FpConfig`)

- Definition: `src/trap.c:g_cfg`; layout `include/fp_config.h:FpConfig`.
- Producer: the launcher fills one `FpCfgHeader` plus `FpConfig` and writes both
  to `rt_dir/.fp-cfg-<pid>.bin` (0600, `O_EXCL|O_NOFOLLOW`), then passes the open
  fd without `O_CLOEXEC` and the path (`src/fastproot.c`, config setup).
- Consumer: `load_config` (`src/loader.c`) mmaps a private anonymous `FpConfig`.
  It reads the fd first (`cfg_read_fd`). A full-size read with a malformed
  header/config is a hard rejection (`-EINVAL`); only a short/unreadable fd payload
  may fall back to `FP_CFG_FILE`. The file gets the same header, ABI, version,
  size and config-magic checks. The loader rejects the launch if
  `__FP_ABI` is absent, malformed, or mismatched.
- Immutable after publication: no write through `g_cfg` exists in `src/`.
- Signal context: read-only. Safe because the mapping is never freed or mutated.
- Visible to vfork child: shared read-only.
- Invariants:
  1. `g_cfg != NULL` before any guest syscall is dispatched. The handler is armed
     before `load_config`, and loader-internal syscalls before that point use
     `fp_raw_sc6` or were already in the gate, never the guest dispatch path.
  2. `g_cfg->page_size == g_page_size` and `g_cfg->gate_addr == g_gate_addr`.
  3. `g_cfg->nbinds <= FP_MAX_BINDS`; bind strings are NUL-terminated within
     `FP_PATH_MAX`.
  4. The loader does not treat `g_cfg` as a security boundary (see H8).

### 3.2 `FP_CFG_FD` / `FP_CFG_FILE` handoff

- `g_cfg_fd` is the fd that produced a complete, valid config; `g_cfg_file` is the
  path string copied from the environment. The launcher keeps the config file in
  its private `rt_dir`; a daemonized grandchild that outlives the launcher depends
  on the inherited fd (see H6).
- Re-export: `exec_build_and_run` strips all internal `FP_CFG_*` and `__FP_*`
  variables from the guest environment and re-adds them for the loader. The
  config fd is inherited; the config file is the fallback when the fd is absent
  or its read is short.
- `fp_ro_registry_init()` runs after `load_config` assigns `g_cfg`, so the RO
  registry path is derived from the live config before guest entry.

### 3.3 `g_state` (`FpProcState`)

- Definition: `src/trap.c:g_state`; layout `include/fp_config.h:FpProcState`.
- Writers:
  - `guest_exe`: `init_proc_state` and `fp_loader_main` after resolving the
    guest target.
  - `guest_cwd`: `init_proc_state` (initial view), `fp_cwd_set` after startup,
    and the fork repair in `src/path.c:fp_locks_reset_after_fork`.
  - ids: `init_proc_state`, the `fake_set*` helpers, and vfork restore;
    `__FP_IDS` carries six id values across exec and collapses `fsuid`/`fsgid`
    onto `euid`/`egid`.
  - `dumpable`: `init_proc_state` sets 1; `prctl(PR_SET_DUMPABLE)` virtualization
    and vfork restore update it. `umask` is only restored from the vfork snapshot;
    kernel umask is set by the launcher and not virtualized after entry.
- Readers: path translation, `/proc/self/{exe,cmdline,environ,auxv}` synthesis,
  id getters, access checks, vfork snapshot.
- Signal context: yes; all fields are plain data reachable from dispatch.
- Survives exec: partially as listed in §1; `__FP_CWD`/`__FP_ROOT` carry the path
  view, `__FP_IDS` carries ids, `__FP_EXE` carries spelling. Guest cwd is also
  recovered from host `getcwd` when no `__FP_CWD` is present.
- Visible to vfork child: yes; snapshot/restore covers ids, umask, dumpable,
  virtual root, guest cwd, and `g_dirfd_safe` (`vfork_snapshot`/`vfork_restore`).
  It does not cover `guest_exe` or the other caches listed in §5.

### 3.4 `g_page_size`

- Default 4096; set from `AT_PAGESZ` when `>= 4096` before the gate mmap and ELF
  mapping (`src/loader.c:fp_loader_main`). Readers include gate mapping, PT_LOAD
  rounding, brk rounding, handler gate-IP checks, svc-patch sizing, and synthesized
  `stat`/`statx` `st_blksize`.
- Power-of-two and `g_cfg->page_size` equality are invariants; the gate mmap and
  all ELF/brk arithmetic assume one page size per image.

### 3.5 `g_features`

- Definition `src/features.c:g_features`; bit accessor `fp_have`.
- `fp_features_probe` runs once per loader start, through the gate, before guest
  code. Each probe argument is a side-effect-free bait; any result other than
  `-ENOSYS`/`-EPERM` counts as available (the nr reached the kernel).
- Feature bits are re-measured on every exec because Android/LSM filters are not
  queryable and a prior exec's answer need not apply. `FP_FEAT_COUNT`/table pairing
  is compile-time asserted in `src/features.c`.
- Runtime fallback paths still retry `ENOSYS` where documented; the probe is a
  fast-path hint, not a permanent guarantee.

### 3.6 Gate page and `g_fp_gate` / `g_gate_addr`

- `g_fp_gate` starts as `bootstrap_gate` and is repointed to `FP_GATE_ADDR` after
  the gate is mapped and made RX. The raw gate entry executes `mov x8,x6; svc #0;
  ret`; the dispatch slot at `FP_GATE_DISPATCH_OFF` is patched to
  `fp_preload_dispatch`.
- `g_gate_addr` is the compile-time `FP_GATE_ADDR`; the handler uses
  `[g_gate_addr, g_gate_addr + g_page_size)` to recognize an already-gated
  syscall trapped by a host filter. Such traps never recurse: they return the
  native error (`-ENOSYS`, or `-EPERM` for id-changing calls) in `uc->regs[0]`.
- Before `fp_trap_init`, loader bootstrap calls use `fp_raw_sc6` so no SIGSYS
  handler is needed; after the gate exists all loader syscalls go through
  `fp_sc*` and are filtered uniformly.
- The page is RX, fixed at `FP_GATE_ADDR`, and never freed. The raw offset-0 entry
  is guest-callable by design; see H12.

### 3.7 Runtime altstack

- `g_runtime_altstack` is a static `FP_RUNTIME_ALTSTACK_SIZE` (128 KiB) buffer
  installed by `fp_trap_init` on every loader image. A fresh guest therefore
  starts with a large alternate signal stack; `sigaltstack` can replace or disable
  it.
- A SIGSYS frame normally runs on the active altstack. If the active altstack is
  smaller than `FP_ALTSTACK_FRAME_MIN` (24576), the handler blocks maskable signals
  for the dispatch and runs on the interrupted guest stack instead of risking
  overwrite of a tight altstack.
- `clone` with `CLONE_VM|CLONE_VFORK` without `CLONE_THREAD` is demoted to a
  fork-like clone when there is no usable `ucontext`, no scratch slot, an active
  altstack smaller than the minimum, or an explicit non-NULL child stack that
  cannot retain shared-vfork semantics. A true NULL-stack vfork child receives
  `vs->stack_pad` as its altstack; `stack_pad` is compile-time checked to cover
  the dispatch frame. Non-vfork `CLONE_VM` children install a private altstack
  mapping or static altstack so they cannot ride the parent's shared altstack.
  Child diagnostics are suppressed while `g_vfork_active` is non-zero.

### 3.8 Scratch pool and `FpScratch`

- `fp_scratch_init` maps `FP_SCRATCH_SLOTS` (128) `FpScratch` slots. Acquire is a
  single `__atomic_exchange_n` per slot; release stores 0. No heap or blocking
  wait is used in dispatch.
- Fields are valid from translation through the issuing syscall:
  - `host1`/`guest1`/`host2`/`guest2`: path outputs and two-path saves;
  - `scratch`/`scratch2`: readlink/getdents/cwd and exec staging;
  - `xhost1`/`xguest1`: saved first path of two-path operations;
  - `l2s_hit`: sticky within one translation, reset per call;
  - `stack_pad`: 32 KiB dispatch stack and vfork child altstack;
  - `in_use`: slot ownership.
- Compile-time assertions in `src/trap.c` pin `FP_SCRATCH_SLOTS > 2`, the vfork
  header fitting in `guest2`, the dirfd snapshot fitting in `scratch`, and
  `stack_pad` covering `FP_ALTSTACK_FRAME_MIN` and staying inside `FpScratch`.
- A slot is released exactly once by its owner. A true vfork child deliberately
  keeps the vfork slot and, on Tier B, the parent's dispatch slot leased until the
  parent resumes (`src/trap.c:fp_svc_dispatch` and the `clone` case). Exhaustion
  returns `-ENOMEM` to the guest (H11).

### 3.9 Directory cache (`g_dircache`, `g_dir_epoch`, `g_cntfrq`)

- `FpDirEntry` is a double-bucketed seqlock entry mapping guest dir to host dir
  with a 2-second `cntvct_el0` TTL. `dircache_store` refuses to write in a vfork
  child; `dircache_lookup` validates epoch, hash, guest string, even sequence and
  TTL, then copies the value.
- `fp_dircache_invalidate` bumps `g_dir_epoch` on namespace changes the loader
  mediates; `fp_locks_reset_after_fork` repairs even sequences and invalidates
  entries with odd sequence in a fork child.
- `g_cntfrq` is learned from `cntfrq_el0` with a fallback constant; it is a
  read-mostly cache and is not synchronized across processes.

### 3.10 fd pin cache (`g_fdcache`) and `g_dirfd_safe`

- `fdcache_pin` leases an `O_PATH|O_DIRECTORY|O_CLOEXEC` fd at
  `>= FP_FD_CACHE_MIN` (8192) via `F_DUPFD_CLOEXEC`, disabled when
  `rlim_nofile < 4096` or in a vfork child. Its per-slot lock is non-blocking; a
  busy slot misses. `fp_fdcache_release` decrements refs; invalidation closes only
  when refs are zero. A poisoned slot is orphaned and never closed
  (`src/path.c:fdcache_pin`, `fdcache_invalidate_slot`,
  `fp_fdcache_drop_dirfd`).
- `g_dirfd_safe[fd]` is a 1024-byte bitmap set by traced `openat` when a result is
  a safe directory and cleared by `guest_fd_forget` on accept/dup/SCM_RIGHTS,
  `close_range`, and chroot. It is checked only for clean single-component `*at`
  fast paths and is bypassed in a vfork child.
- `close(2)` is a Tier 0 fast syscall and never reaches the loader; stale cache
  entries are a documented risk (H5), mitigated by identity checks, poison
  handling, and traced invalidation.

### 3.11 Virtual-directory tracking (`g_vdirs`, `g_vdir_mask`, `g_vdir_high_count`, `g_vdir_word`)

- `g_vdirs[64]` tracks directory fds opened on a bind-parent or `/dev` with
  virtual children; `guest`/`dev`/`ino` identify the object and synthetic
  entries are emitted with `FP_SYNTH_BASE` offsets. All mutations are serialized
  by the single owner-tagged `g_vdir_word` lock (`vdir_lock_acquire` uses
  `fp_thread_token`); a busy/self-reentrant lock skips the mutation rather than
  spinning.
- `vdir_register`, `vdir_clear`, `vdir_store`, and `vdir_alias` all refuse to
  mutate in a vfork child (`fp_in_vfork_child`). `open_tail` also returns before
  dirfd/vdir bookkeeping when the open happens in a vfork child. Reads
  (`fp_vdir_guest`, `vdir_snapshot`) remain available in the child.
- `g_vdir_mask`/`g_vdir_high_count` are atomic presence hints; entries are
  validated by `fstat` `(dev, ino)` before use.
- `g_vdir_probed[FP_DIRFD_SAFE_SZ]` (1024 bytes, per process image) records
  whether an fd has already been checked for on-demand reconstruction. After
  exec the table is zeroed; the first `getdents64` on an untracked fd `< 1024`
  reconstructs its guest path through `guest_dirfd_guest`/`/proc/self/fd` and,
  when the directory is a bind parent or `/dev`, registers it with `synthetic=0`.
  Traced `openat` marks its new fd probed (registration already happened), and
  `guest_fd_forget` clears the bit for received/duplicated fds. Fds `>= 1024`,
  and synthetic tmp-dir-backed bind parents whose guest path cannot be
  detranslated, remain lost across exec (H7).

### 3.12 brk emulation (`g_brk_*`)

- `emulate_brk` lazily reserves 256 MiB `PROT_NONE` and commits/releases pages via
  `mprotect`/`madvise`. `g_brk_word` is an owner-tagged 64-bit lock using
  `fp_thread_token`; a self-reentrant or timed-out caller returns the current
  break without mutating state (H10 residual).
- State is process-image-local and not snapshotted for vfork; see H2.
- The fork child resets the lock word but keeps the inherited addresses; COW keeps
  the address layout valid.

### 3.13 cwd and virtual-root publication

- `g_cwd_word` packs a 32-bit sequence and writer tid. `fp_cwd_set` acquires with
  CAS; a self-reentrant handler enqueues into the 8-slot `g_cwd_pending` ring and
  returns. The outer owner drains the newest matching entry before publishing an
  even sequence and rechecks after release (`src/path.c:fp_cwd_set`).
  `fp_cwd_get` copies under a bounded seqlock spin and falls back to a bounded
  retry; a vfork child reads host `/proc/self/cwd` and detranslates it.
- `g_vroot_slot[2]` is double-buffered; `g_virtual_root_set` serializes writers
  with `g_vroot_wlock`/`g_vroot_wowner`, copies into the inactive slot, publishes
  `g_vroot_cur` last, and bumps `g_dir_epoch` before and after. Provable
  self-reentry (`gettid` owner match) or bounded wait exhaustion returns
  fail-closed without publishing a torn slot.
- Fork repair (`fp_locks_reset_after_fork`) repairs an odd cwd word from host
  `getcwd`, clears pending slots, and releases a stuck vroot writer lock. The
  guest view is carried across exec in `__FP_CWD`/`__FP_ROOT`.

### 3.14 vfork state and clone paths

- Definitions: `g_vfork_active`, `g_proc_pid`, `fp_in_vfork_child`,
  `struct fp_vfork_hdr`, `vfork_snapshot`, `vfork_restore` (`src/trap.c`).
- `fp_in_vfork_child` first checks `g_vfork_active` atomically; only when non-zero
  does it compare `getpid` with `g_proc_pid`. The counter is a fast negative; the
  pid comparison identifies the child.
- Snapshot covers ids (`8 x u32`), umask, dumpable, vroot, guest cwd, and
  `g_dirfd_safe` in the reserved `FpScratch`. The vfork slot's `stack_pad` is
  swapped into the child's `ucontext` altstack; the parent restores the original
  altstack and state after `clone` returns. On `clone` failure the parent also
  restores the ucontext stack/SP and decrements the counter.
- Multithreaded callers are detected before snapshotting via a `/proc/self/task`
  numeric-entry scan (`process_has_other_threads`), with `gettid != getpid` as
  the fallback when `/proc` is unavailable. Such a `CLONE_VM|CLONE_VFORK` clone
  is demoted to a fork-like clone (VM/VFORK cleared, child stack cleared and
  restored in the ucontext), so it gets a private mm instead of racing sibling
  threads through the shared snapshot.
- Ordinary guest `clone`/`vfork` reaches the early BPF gate and dispatches through
  the SIGSYS handler with a `ucontext`; `CLONE_THREAD` stays native. Explicit-stack
  clones are demoted appropriately in the clone handler; a raw offset-0 gate
  caller never reaches dispatch.
- A non-vfork fork child re-reads its pid, clears `g_vfork_active`, resets
  `g_brk_word`, `g_sigact_word`, `g_vdir_word`, `g_ro_lock`, path/cwd/vroot/dircache
  locks and scratch `in_use` bits. A non-vfork `CLONE_VM` child without
  `CLONE_SIGHAND` installs/arms a private altstack and SIGSYS action so it cannot
  share the parent's altstack.

### 3.15 Guest SIGSYS action and guest seccomp state

- `g_guest_sigsys_act`/`g_guest_sigsys_fn` are written under the owner-tagged
  `g_sigact_word` lock; the handler reads only the atomically published function
  pointer (`__atomic_load_n(..., ACQUIRE)`) before replaying a guest action. A
  failed lock acquisition returns `-EBUSY` without mutating shared action state.
  The kernel action remains the loader's handler.
- `g_guest_seccomp_pending` counts in-flight `seccomp(SECCOMP_SET_MODE_FILTER)`;
  `g_guest_seccomp_installed` latches only on a non-negative return (including a
  listener fd). `fp_guest_seccomp_active()` reports either. `__FP_SECCOMP=1`
  carries the installed state across guest exec.
- While no guest filter is active, pointer copies and signal-mask handling use
  kernel-mediated copies (`process_vm_readv`/`process_vm_writev`) and preserve
  `EFAULT` ordering. After a guest filter is active, fallback copies are direct
  guest-memory accesses so a guest filter that blocks `process_vm_*` cannot kill
  the loader; invalid pointers may fault instead of returning `EFAULT`. Valid
  pointers remain correct. The active-filter path is intentionally documented in
  `LIMITATIONS.md`.

### 3.16 Lazy ENOSYS registry

- Lives in `src/nr_policy.c`: `g_enosys_bits`, `g_enosys_labels`,
  `g_enosys_ordinal`, `g_enosys_bits_ready`. `enosys_build_bits` walks the
  immutable registry table and builds the bitmap with atomic ORs, publishes
  ordinal/label pointers, then stores `ready` with RELEASE. Readers acquire
  `ready` before testing bits; a late builder only ORs identical constant bits
  and cannot invalidate an earlier publication.
- `enosys_warn`/`g_enosys_warned` suppresses duplicate diagnostics process-wide.
  No syscall is needed to build the table; the warning path uses the gate.

### 3.17 RO-inode registry (`g_ro_ino`, `g_ro_lock`, `g_ro_file`)

- `fp_ro_registry_init` computes a registry path under `rt_dir` (or `tmp_dir`)
  from a hash of rootfs and bind configuration and is called by `load_config`
  after `g_cfg` is published. The registry is appended-only, 16-byte `{dev, ino}`
  records, capped by `FP_RO_GLOBAL_MAX`; an all-ones sentinel means overflow and
  fails metadata mutations closed. The per-process table is protected by the
  owner-tagged `g_ro_lock`; `fd_guest_ro` checks the local table, then the shared
  file, then host-path/guest-bind detranslation.
- The shared file is what protects an fd after `SCM_RIGHTS`, rename out of the
  RO bind, or a process restart (`src/trap.c:ro_ino_add`, `fd_guest_ro`;
  cross-process coverage in `tests/compat_matrix.sh` SCM_RIGHTS probe).

### 3.18 Synthetic guest process metadata

- `fp_guest_argv_addr`, `fp_guest_envp_addr`, `fp_guest_auxv_addr`, and counts
  are written by the loader just before jumping to guest entry
  (`src/loader.c:fp_loader_main`). They describe the guest view for synthesized
  `/proc/self/{cmdline,environ,auxv}`; the pointers live in the mapped guest
  stack region and are immutable after handoff. The `statfs`-like synthetic
  metadata helpers in `src/trap.c` read only these plus `g_state`.

## 4. Signal-context entry points

| Entry point | Context | `ucontext` | Runs on | May touch |
|---|---|---|---|---|
| `fp_sigsys_handler` (`src/trap.c`) | async signal (`SA_SIGINFO`, `SA_NODEFER`, `SA_ONSTACK`) | yes | guest altstack, or interrupted guest stack when tight | loader state through `dispatch_syscall` / owner-tagged locks |
| `fp_svc_dispatch` (`src/trap.c`) | normal call from a Tier B relay | no | `stk->stack_pad` | loader state; vfork handoff keeps `stk` leased in the child |
| `fp_preload_dispatch` (`src/trap.c`) | normal call into gate dispatch slot from injected DSO | no | guest stack | loader state |
| SIGSEGV/SIGCHLD | not intercepted | — | guest disposition | guest handler code; it can re-enter dispatch via its own `svc` |

Signal-safety rule: no unbounded blocking waits in a handler. The lock inventory:

| Lock | Holder behaviour | Handler-side risk |
|---|---|---|
| scratch `in_use` CAS | non-blocking | none |
| `g_brk_word` | bounded spin + owner token | self-reentry/timed-out handler returns current break unchanged |
| `g_sigact_word` | bounded spin + owner token | failed acquire returns `-EBUSY` |
| `g_vdir_word` | bounded spin + owner token | failed acquire silently skips mutation |
| `g_fdcache[i].lock` | non-blocking | miss, never deadlock |
| `g_cwd_word` | wait foreign owner; self-reentry buffers in pending ring | ring has 8 slots; owner drains before publish |
| `g_vroot_wlock` | bounded spin + `gettid` owner check | fail-closed, never tears a slot |
| `g_ro_lock` | bounded spin + owner token | fail-closed for metadata checks/updates |

`rt_sigprocmask` and `rt_sigaction` handling strips the runtime-owned SIGSYS bit
before touching the kernel or the guest-visible mask. With an active guest
seccomp filter, mask copies use the direct fallback (see §3.15). `SIGPIPE` is
reset to default in the launcher child before exec, and `SIGSYS` is unblocked in
`fp_trap_init` even if the parent blocked it.

## 5. Hazards and residual contracts

**H1. vfork snapshot/restore on multithreaded processes (residual).**
`CLONE_VFORK` suspends only the calling task; sibling threads in the same thread
group can keep running and mutate shared state while the child runs. The clone
handler now scans `/proc/self/task` and demotes any multithreaded vfork to a
private-mm fork-like clone, removing the snapshot race for the normal case.
Residual: if `/proc/self/task` is unavailable or malformed and the caller is the
thread-group leader, `process_has_other_threads` falls back to `gettid == getpid`
and cannot see sibling threads; such a launch keeps the legacy snapshot path
[I]. `vfork_snapshot`/`vfork_restore` otherwise still assume the single-threaded
caller contract.

**H2. vfork child mutations not covered by the snapshot.** True (single-threaded)
vfork children still share the parent's mm. vdir mutations are refused in a
vfork child, `dircache_store`/fdcache mutators are refused, and `close_range`
skips cache invalidation in the child. Remaining shared state not restored
includes `g_brk_*`, `g_dircache` epoch/mappings (invalidations are safe but not
restored), `g_state.guest_exe`, and guest fds themselves. A child doing more
than immediate `exec` can still disturb the parent's allocator or metadata view;
this is the Linux vfork contract, not a security boundary. Multithreaded callers
are demoted and do not enter this path unless the H1 fallback occurs.

**H3. Altstack thresholds.** `FP_ALTSTACK_FRAME_MIN` (24576), `FP_EXEC_BLOCK_MAX`
(16384), `FP_RUNTIME_ALTSTACK_SIZE` (128 KiB), and `stack_pad` (32 KiB) are
coupled in `include/fp_limits.h` and `src/trap.c` with compile-time assertions
for the main relationships. A guest that replaces the altstack with a smaller
one still gets correct dispatch, but loses vfork demotion eligibility and blocks
maskable signals for the duration of a tight-altstack dispatch. Guest-stack
handling cannot recover signal-delivery semantics of an arbitrarily small
altstack.

**H4 (resolved, residual).** `fp_cwd_set` uses an owner-tagged CAS and the
8-slot pending ring; self-reentry never writes the shared buffer. Residual:
more than 8 nested reentrant `chdir` calls can overwrite an older pending entry.

**H5. fd ownership between guest and loader caches (opt-in mitigation).**
`close(2)` is Tier 0 by default and the loader never learns a cached pin or
`g_dirfd_safe` fd was closed. A guest can close a pin at `>= 8192` and later let
`F_DUPFD_CLOEXEC` reuse the number; identity checks and poison handling cover
the raced slot, but the plain-close race remains a documented risk.
`g_dirfd_safe[fd]` is only as fresh as the last traced fd operation.
`--track-close` removes `close` from the fast allowlist, traps it, and calls
`guest_fd_forget()` on success, at the cost of one trap per close.

**H6. Config handoff depends on direct child/fd (mitigated).** The launcher
keeps its private runtime directory while adopted descendants are alive. The
loader falls back from `FP_CFG_FD` to `FP_CFG_FILE` when the fd is closed,
truncated, or contains unrelated bytes after fd-number reuse (bad header magic
is a fallback case, not a hard reject); a daemonized grandchild with a valid
config file therefore keeps execing. If the launcher is not the subreaper (or
the runtime directory was already removed), later execs still fail closed.

**H7. Exec loses virtual-directory and dirfd bookkeeping (partially mitigated).**
`g_vdirs`, `g_dirfd_safe`, dircache, fdcache and `g_vdir_probed` are per-image
statics, while non-CLOEXEC guest fds survive exec. On the first `getdents64` of
an untracked fd `< 4096`, the handler reconstructs its guest path from
`/proc/self/fd` and registers bind-parent or `/dev` directories with
`synthetic=0`, restoring synthetic bind/`/dev` entries. Residual: fds `>= 4096`
are not probed, synthetic tmp-dir-backed bind parents cannot be detranslated to
their guest spelling, and the dirfd-safe/dircache/fdcache fast-path hints start
cold after exec (correctness falls back to the normal path walker).

**H8. Config is trusted by magic/version only.** Any same-uid process can point
`FP_CFG_FILE`/`FP_CFG_FD` at a crafted struct with a valid header. The loader is
not a security boundary; the file is created 0600 in a private runtime directory,
and dispatch dereferences `g_cfg` unconditionally once `load_config` succeeds.

**H9 (resolved).** SIGSYS action updates are copied under `g_sigact_word` and the
function pointer is published atomically; failed lock acquisition returns
`-EBUSY` without tearing state. Synchronous guest-function replay is intentionally
unlocked.

**H10 (resolved, residual).** `brk` uses an owner-tagged lock; self-reentry or a
timed-out contender returns the current break unchanged. A fallback `brk` during
an in-flight `mprotect` observes the old break, matching the failure contract.

**H11. Scratch exhaustion under nesting.** Each dispatch takes one slot, Tier B
can take two, vfork takes one more, and nested guest signals can nest dispatches.
At 128 slots the failure is guest-visible `-ENOMEM` (not corruption), with no
diagnostic distinguishing it from a kernel allocation failure.

**H12. SIGSYS integrity depends on the guest not using the raw gate entry.**
The raw offset-0 gate entry executes any syscall at the gate IP, which the
launcher filter allows. A guest using it for `rt_sigprocmask`/`rt_sigaction` or
a traced nr bypasses dispatch and can block/replace SIGSYS or bypass path
translation. This is consistent with the "not a security boundary" model, but
is a real state-integrity assumption. The offset-64 dispatch slot is safe: it
enters `dispatch_syscall` and performs normal stripping/validation.

**H13 (resolved).** A non-directory dirfd with a leading `.`/`..` can otherwise
escape through lexical normalization. `fp_translate_path_stat` probes the dirfd
with an `AT_EMPTY_PATH` no-follow stat when the first component is dot-like and
returns `ENOTDIR` when it is not a directory.

**H14. Guest-seccomp pointer fault tradeoff (mitigated).** Once a guest installs
its own seccomp filter, `process_vm_*` cannot be assumed allowed. The runtime
first uses `fp_safe_copy_from_guest`/`fp_safe_copy_to_guest` (memfd-mediated
kernel copies), which reject invalid guest pointers with `EFAULT` without
faulting the runtime. A direct-copy fallback remains only when the guest filter
also denies the memfd facility (`ENOSYS`/`EPERM`/`EACCES`); in that narrower
case invalid guest pointers can still produce `SIGSEGV` instead of `EFAULT`.
This applies to pointer copies, mask handling, and the exec argv/envp staging
path (`LIMITATIONS.md`).

### Overlay and runtime-dir lifecycle

`--overlay=DIR` stores the upper tree in `FpConfig.rootfs` and the lower
rootfs in `FpConfig.overlay_lower` (ABI 8). Reads resolve to upper when an
upper object exists and to lower otherwise; `fp_overlay_set_write()` marks
open-for-write/create as mode 1 (remove exact whiteouts, copy-up/create upper
objects) and read-open as mode 2 (plain read fallthrough; it never copies
objects up or creates directories). Deletions of lower objects write an
encoded marker to `DIR/.fp-wh/<guest path>.wh` (components are percent-encoded
so markers cannot collide with parent directories, and ancestor whiteouts hide
entire subtrees); getdents merges upper and lower listings and filters whiteout
names. The upper tree is persistent and is not removed by the launcher.

Private `.fp-rt-*` directories are removed on normal, signal, and fork-error
paths. If a daemon descendant outlives the launcher, runtime state is kept
while referenced; `prune_stale_runtime_dirs()` removes unreferenced 0700
`.fp-rt-*` trees older than 5 seconds on the next launch, scanning
`/proc/*/environ` for `FP_CFG_FILE=<dir>/`.

## 6. Compile-time invariants currently enforced

- `include/fp_limits.h`: `FP_EXEC_BLOCK_MAX < FP_ALTSTACK_FRAME_MIN`, interpreter
  chain limits consistent, `FP_SHEBANG_POOL_MAX >= FP_EXEC_BLOCK_MAX`.
- `src/features.c`: feature-probe table count equals `FP_FEAT_COUNT`.
- `src/trap.c`: vfork header fits in `FpScratch.guest2`; `scratch` fits the
  4096-byte `g_dirfd_safe` snapshot; `stack_pad >= FP_ALTSTACK_FRAME_MIN` and is
  the trailing reserved span; `FP_SCRATCH_SLOTS > 2`.
- `src/svc_patch.c`: cache header layout size.

Optional `FP_STRICT` runtime assertions from earlier revisions are not implemented;
the compile-time assertions above and behavioral suites (`tests/fallback_runtime.sh`,
`tests/compat_matrix.sh`, `tests/security_path.sh`, `tests/golden_suite.sh`,
`tests/fp_rootfs.sh`, `tests/run_tests.sh`) cover the enforced contracts.

## 7. Trust assumptions and unverified items

- The launcher's seccomp filter is the limiter. The loader assumes every stably
  traced nr is blocked by a filter (`SECCOMP_RET_TRAP`) or executed from the gate
  page (allowed); a stacked device filter that traps an already-gated nr reaches
  the handler's non-recursive branch and returns `ENOSYS`/`EPERM`.
- Kernel `CLONE_VFORK` blocking, exec resetting caught signal dispositions and
  clearing the alternate stack, and dumpable reset semantics are documented
  kernel behaviour [I], not encoded in this repository.
- The claim that `close(2)` never reaches the loader depends on the current tier
  registry (`FP_TIER_FAST_ALLOW`); tracing `close` would invalidate H5 reasoning.
- Shared RO-inode registry is best-effort cross-process state: it is protected by
  file append records and a 1024-entry per-process table with an overflow
  sentinel, not by a host kernel lock. A full registry fails metadata mutations
  closed.
- No runtime verification of every hazard above is claimed; the tests named in
  §6 exercise the normal paths, fallback paths, and documented security probes.
