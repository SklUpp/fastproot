# Known limitations

These are deliberate boundaries of fastproot, not undetected bugs. Each entry
states the behaviour and the available mitigation. Regression coverage is named
where it exists; `--` options are accepted only as documented.

## Platform and seccomp

- **Kernel floor and old-kernel fallbacks.** Supported minimum is Linux 4.4
  (`arm64`); older kernels are out of scope. On 4.4–5.4, `openat2`, `statx`,
  `close_range` and `copy_file_range` use the documented fallbacks. When
  `process_vm_readv`/`process_vm_writev` are unavailable (`ENOSYS`, including
  `CONFIG_CROSS_MEMORY_ATTACH=n`) or denied (`EPERM`/`EACCES`), guest↔loader
  copies fall back to `/proc/self/maps` range validation, memfd kernel copies
  when available, and direct host copies. `utimensat(AT_EMPTY_PATH)` requires
  Linux 5.8+; older kernels reject the empty-path form, so use
  `futimens(fd)`/`utimensat(fd, NULL, ...)`. `fastproot --doctor` warns when
  the host kernel is older than 5.4 and `-k` is not set.
- **Android app seccomp.** The platform filter blocks or kills `rseq`,
  `set_robust_list`, `get_robust_list`, `futex_waitv`, `clone3`, `open_tree`,
  `*_mount`, `io_uring_*` and real `setuid`/`setgid`. `rseq`, the robust
  list calls and `futex_waitv` forward natively only when the host feature
  probe says the kernel answers (`fp_have` gate); `clone3` translates to
  the clone path for plain shapes (no pidfd, set_tid array or cgroup) and
  stays fail-closed otherwise; everything else returns `ENOSYS`/`EPERM`
  fail-closed so guests take legacy paths; fake-id0 owns
  `setuid`/`setgid`. Go/glibc work through Tier A/C.
- **Preload blocking wrappers and pthread cancellation.** Tier A wrappers
  (the open/accept/connect/send/recv families) dispatch straight through
  the gate and do not observe pthread cancellation points like the libc
  originals: a cancelled thread remains in the trapped syscall until it
  returns. The freestanding preload cannot assume the guest libc's
  cancellation predicate.
- **Guest-installed seccomp.** A guest may install its own filter, which can
  block runtime helpers such as `process_vm_*`. The runtime tracks
  successful/failed installation (including a listener fd) and preserves the
  active state across `execve`. With an active filter, pointer copies and
  argv/envp validation first validate the range against `/proc/self/maps`
  and copy directly (invalid pointers return `EFAULT`); when maps is
  unavailable they use memfd-mediated kernel copies, and if the guest
  filter also denies memfd they fall back to direct host copies and an
  invalid pointer may fault instead of returning `EFAULT`. A kill-on-deny
  filter that rejects the maps/memfd helpers themselves can still kill
  the process; that residual risk is inherent to helpers running under a
  guest-controlled filter.
  `rt_sigprocmask` uses the kernel-mediated fallback; it applies the
  guest mask once and clears SIGSYS. The guest mask never contains SIGSYS, but a
  pending signal can observe the short internal window when it is blocked.
- **Raw `prctl` from JIT-generated code.** Patched `prctl` sites are
  virtualized everywhere (dumpable state tracked, `PR_GET_SECCOMP`
  returns 0). A raw `prctl` svc executed from an anonymous JIT page
  reaches the same dispatcher on Android/Termux kernels, but some 6.x
  kernels (observed on Ubuntu 24.04 arm64 CI runners) kill the process
  with `SIGILL` at that svc before the `SIGSYS` handler runs; other
  trapped syscalls from JIT pages (e.g. `openat2`) and `prctl` from
  ELF text are unaffected. The Stage-1 BPF filter therefore intercepts
  `prctl` early (before the binary tree), but a kernel that faults on
  the trap itself is outside fastproot's control; the regression test
  gates on a preflight stub for exactly this host property.
- **Android SELinux / proc.** `/proc/uptime`, `/proc/stat`, `/proc/loadavg` and
  `NETLINK_AUDIT` are denied to app uids natively. `NETLINK_AUDIT` answers
  `EPROTONOSUPPORT` (shadow-utils treats this as “no audit”). With
  `--fake-proc-stat=on` (default), the three proc files are synthesized by
  open/stat/access hooks for every guest tier; `--fake-proc-stat=off` restores
  native `EACCES`.
- **SysV IPC.** Kernel `shmget`/`semget`/`msgget` are not translated or
  emulated; a Linux host with permissive policy passes them natively, while on
  Android app uids the platform `SECCOMP_RET_KILL` cannot be overridden by a
  stacked filter ([ADR 0006](docs/adr/0006-no-sysv-ipc.md)). For dynamically
  linked guests, `libfp_preload.so` separately interposes the libc
  `shmget`/`shmat`/`shmdt`/`shmctl` wrappers with file-backed shared memory
  under the guest `/dev/shm` view ([ADR 0010](docs/adr/0010-file-backed-sysv-shm.md));
  static and bionic guests (or `--no-preload`) keep the kernel path.
  A removed SysV key (`IPC_RMID`) recreates immediately with a fresh
  generation id even while an old attachment still pins the previous
  generation; clients must not assume `shmid` stability across `IPC_RMID`.
  Guest credentials are virtual under `-0`/`-i`: `.meta` records the virtual
  uid/gid, so a virtual `setresuid(1000)` caller sees `EACCES`/`EPERM` on a
  virtual-uid-0 `0600` segment and can still attach a `0666` segment owned by
  virtual 0. The `0600` backing file limits only differing *host* UIDs (it is
  opened with the launcher's credentials); no helper process is used by
  design. `--sysvipc` is a compatibility no-op. Use pipes or file-backed
  shared memory; `/dev/shm` is virtualized.
- **Mount namespaces.** `mount`, `umount2`, `pivot_root`, `unshare`, `setns` and
  `mount_setattr` return `ENOSYS`. Use explicit `-b` binds; profiles and
  `fp-rootfs` are not a security jail.
- **Architectures.** Only `aarch64` guests are supported. There is no
  `armhf`/`x86_64` loader, 32-bit emulation, QEMU or built-in distribution.
- **BTI policy.** fastproot's own binaries (`bin/fastproot`, loader,
  `libfp_preload.so`) are built with `-mbranch-protection=none` on purpose:
  no `pac-ret` because of hand-written asm transitions and Linux 4.4
  compatibility. BTI-enabled guests (`-mbranch-protection=bti`) are supported
  and tested on QEMU Linux 6.12 16 KiB (`-cpu max`); strict BTI enforcement
  for the `LD_PRELOAD` library (`libfp_preload.so`) is not claimed.
- **Android 12+ phantom processes.** The OS may kill many concurrent guest
  children. Limit fan-out; run daemons with `--clean-env` and explicit paths.
- **`uptime`.** Android blocks it before fastproot is involved; report it as an
  environment limit.
- **Coverage.** `llvm-cov` gates only the unit layer; the launcher installs
  seccomp and loader/preload cannot link `libclang_rt`. Golden, security,
  fallback and workload suites cover the remaining paths unsanitized.
- **`--probe` fields.** The authoritative list of `--probe` JSON fields and
  expected values is `tests/probe_test.sh`; this document does not enumerate
  them. Field values can be unavailable or `unknown` when the corresponding
  measurement cannot run (for example `dir_epoch` when the loader probe
  fails), so consumers must tolerate degraded values on failure paths.

## Filesystem and paths

- **Hard links.** App storage rejects real `link()` with `EACCES`. Adaptive
  link2symlink is enabled by default: `linkat` is tried first and only
  `EACCES`/`EPERM` falls back to hidden `.fp.l2s.*`; `--no-link2symlink`
  disables the fallback. `st_nlink` is reported as `2`, so `find -links N`,
  `tar` hardlink detection and `cp -a` pruning see a two-link file after the
  peer is removed.
- **`O_TMPFILE` + `linkat`.** f2fs/app storage cannot relink an unnamed file.
  `dpkg`/`apk` paths were verified; some editors and tools may fail.
- **Read-only binds.** `-b SRC:GUEST:ro` enforces path mutations and metadata
  changes fail-closed: `fchmod`, `fchownat(AT_EMPTY_PATH)` and `utimensat(fd)`
  return `EROFS` for an inode opened through (or reachable through) any
  read-only bind, even via a writable alias. The per-process table holds up to
  1024 distinct inodes (duplicate opens do not consume slots); further inodes
  are still tracked by the shared registry. Inode-number reuse can reject an
  unrelated file until the next exec. A shared append-only registry
  (`$TMP_DIR/.fp-ro-<hash>`) covers same-config processes and `SCM_RIGHTS`; it
  is capped at 65536 16-byte `{dev,ino}` records (1 MiB), and overflow publishes
  an all-ones fail-closed sentinel. When the shared mirror is unavailable or
  its lock cannot be taken, fd metadata checks fail closed; if the shared file
  cannot be opened/read, only locally observed inodes are tracked and
  cross-process checks fall back to path detranslation. Without a writable
  shared `tmp_dir`, cross-process rename boundaries remain.
- **`openat2` scope.** `RESOLVE_BENEATH`, `IN_ROOT`, `NO_MAGICLINKS`,
  `NO_SYMLINKS`, `NO_XDEV` and `CACHED` are translated and validated before
  fallback. `NO_SYMLINKS` rejects symlinks component-by-component with `ELOOP`
  and rejects `/proc` magic links; `NO_MAGICLINKS` rejects `/proc/self`/
  `thread-self` and numeric proc magic links on direct paths and symlink
  targets. `NO_XDEV` checks per-component `st_dev` plus the configured bind as
  a virtual mount domain, including same-filesystem bind boundaries and scoped
  dirfd paths. `resolve=0` forwards to host `openat2` when available, otherwise
  `openat`; `CACHED` is never enforced on the `openat` fallback. Host mounts not
  represented by a bind are visible only through `st_dev`.
- **`faccessat2` / `fchmodat2`.** Feature probe treats `ENOSYS`/`EPERM` as
  absent; runtime fallback retries `ENOSYS` with `faccessat`/`fchmodat`/`fchmod`.
  Mode, flags and null/empty paths are validated first; `AT_SYMLINK_NOFOLLOW`,
  `AT_EMPTY_PATH` (including `O_PATH` via `/proc/self/fd/N`) work. Legacy
  `faccessat` cannot distinguish `AT_EACCESS` from real-ID access (no setuid
  credentials in fastproot). Extra `fchmodat2` flags return `EINVAL`.
- **`/dev` whitelist.** With `android_compat`, `/dev` is a rootfs directory
  whose `getdents64` includes the whitelist. Whitelisted leaves without a
  covering bind resolve to host devices (`/proc/self/fd`, `shm_dir`), so they
  cannot poison the rootfs; devices outside the whitelist require an explicit
  `-b SRC:/dev`.
- **`/dev/shm`.** Android has no `/dev/shm`; fastproot uses
  `rt_dir/.fp-shm-*` for every unbound guest path (even when the Linux host has
  one), keeping snapshot/ephemeral writes out of host shared memory and rootfs.
  An explicit covering `-b` wins.
- **Abstract `AF_UNIX`.** Names are shared with the host by default.
  `--isolate-abstract-sockets` tags them with a 17-byte rootfs/bind-config
  prefix; `--share-abstract-sockets` restores sharing. Unbound datagram sockets
  get tagged `auto-<pid>-<seq>` names before connect/send. Isolation is opt-in
  because tagging breaks X11/Steam abstract endpoints; names are limited to 90
  bytes (`ENAMETOOLONG` above). Names already bound outside the runtime and host
  peers are not rewritable; this is not a same-UID security boundary.
- **Long `AF_UNIX` pathnames.** Long host names use a short per-parent symlink
  alias in a private runtime directory outside rootfs and all bind sources
  (`<unix_dir>/u<11-char-base64url>/<basename>`, with the legacy
  `.fp-ux-<16hex>` inner spelling still accepted on readback), shared by
  processes and pruned on exit. When alias-dir + basename would still exceed
  108 bytes, bind uses a hashed short leaf (`<unix_dir>/u<phash>/l<leaf>`),
  renames the socket to its real host name, and keeps a private sidecar
  symlink (`<unix_dir>/s<phash><leaf>`) that connect and
  `getsockname`/`getpeername`/`recvmsg` read back to the full host path.
  Connect verifies the sidecar still points to the translated host path and
  falls back to the `O_PATH` pin if it is missing or mismatched. Sidecars stay
  until the runtime directory is pruned at exit, so readback after unlink still
  maps to the guest path; all aliases validate their hashes before mapping
  back to the guest path. A fallback
  `O_PATH` pin (`/proc/self/fd/N/...`) is used if the private directory
  cannot be created or the alias does not fit 108 bytes. Guest pathnames must
  still fit `sun_path`; without a private directory, cross-process overlong
  connections need the caller's inherited bind fd.
- **Snapshots (`--ephemeral`, `--upper`).** These copy the complete tree
  (reflink/`copy_file_range` acceleration when available), preserving
  modes, mtimes, symlink targets, FIFOs and hardlink identity when `link()` is
  permitted, with best-effort owner/xattrs. Sockets and device nodes are
  skipped. Execute-only files unreadable by the host user become zero-filled
  placeholders with the same mode/size/timestamps; their bytes cannot be
  preserved. Sparse files are copied as data. For multi-GiB trees use `-r` or a
  bind; `--upper` persists changes, `--ephemeral` removes them after exit.
- **`--overlay=DIR`.** Lazy userspace copy-up: upper starts empty, reads fall
  back to lower without copying, the first write/open-for-write copies the
  object up; deletions create markers under `DIR/.fp-wh`; directory listings
  merge both trees. This is not a kernel overlay: modified files are copied in
  full (including shared libraries); renaming a lower directory copies its
  subtree (recursive depth capped at 64). Modes/timestamps/xattrs/ownership are
  best-effort; sockets/devices are not materialized; the upper tree persists
  and is not garbage-collected.
- **Runtime directory cleanup.** Private `.fp-rt-*` and `.fp-ux-*` directories
  are removed on normal/signal/fork-error exit. If a daemon descendant outlives
  the launcher, the trees are kept while referenced (`.fp-rt-*` via
  `FP_CFG_FILE`, `.fp-ux-*` via live config payloads) and unreferenced trees
  older than 5 seconds are pruned on the next launch. If a daemon no longer
  carries `FP_CFG_FILE` or `/proc` cannot be inspected, stale trees are
  retained conservatively.
- **`vdir` (dirfd) slots.** 64 guest directories are tracked concurrently.
  Inherited fds are re-probed on their first `getdents64` after exec and
  reconstruct bind-parent/`/dev` entries from `/proc/self/fd`; fds
  `>= FP_DIRFD_SAFE_SZ` (4096) route through the same reconstruction path.
  Only synthetic tmp-dir-backed bind parents are not reconstructed after exec.
- **Directory-cache epoch sharing.** `g_dir_epoch` is backed by a `MAP_SHARED`
  page in the launch's private `rt_dir` (`.fp-dir-epoch`), so processes from
  the same launch (same runtime directory) share dircache/fdcache
  invalidation; independent launches get separate runtime directories and do
  not share epochs (except rootfs=`/` mode, where `rt_dir` reuses the shared
  `tmp_dir`, so the `MAP_SHARED` epoch is shared across such launches). If the
  shared page cannot be created or mapped, the epoch
  falls back to a process-local word and dircache/fdcache use is disabled
  (fail-safe, slower path walk). `--probe` reports the mode as `dir_epoch`
  (`shm` or `local`).
- **`close(2)` bookkeeping.** Tier 0 by default. `--track-close` traps close
  and invalidates guest fd/vdir/pin state. Without it, a long-lived guest that
  closes and reuses a tracked fd can see stale cache hints until the next
  traced fd operation.

## Process, signals and exec

- **`memfd_create` + `execveat(AT_EMPTY_PATH)`.** Readable ELF descriptors are
  supported: `execveat` duplicates an ELF fd and the loader maps it from the
  fd, including an offset-at-EOF memfd. Non-ELF/script payloads on an empty path
  still need a pathname fallback. Covered by `tests/compat_matrix.sh`.
- **Shebang `$0` through `execveat`.** dirfd/`AT_EMPTY_PATH` scripts receive
  the resolved guest path; under `-L` this can be a `/.fp.l2s.<pid>.<seq>`
  name. Direct `execve` keeps the native spelling; the descriptor-spelling
  variant destabilized `gcc`/`collect2` and remains disabled pending a fixed
  implementation with a gcc gate.
- **`getcwd()` after `rmdir(cwd)`.** Returns `ENOENT` via the
  `/proc/self/cwd` `(deleted)` check, matching Linux. Cached cwd is still used
  after successful lookups.
- **cwd lock under nested signals.** The writer tid is stored in the high
  32 bits; same-thread reentrant `chdir` buffers in an 8-slot pending ring and
  the interrupted owner drains it before publishing. Forked children repair a
  torn sequence from host `getcwd`. More than 8 nested reentrant `chdir` calls
  can overwrite an older pending slot; normal updates still win.
- **`sigaltstack` and signal frames.** The runtime installs a private 128 KiB
  alternate stack so `SIGSYS` frames do not land in a guest red zone. A guest
  query sees it; a guest install replaces it; `clone` children get their own
  stack (anonymous `mmap` for `CLONE_VM`, inherited runtime stack for forked
  children). Runtime altstack is not hidden from `sigaltstack(NULL, ...)`;
  handlers that save/restore it work, while `SS_DISABLE` assertions may notice
  it. vfork children rely on the handshake-owned stack.
- **In-guest debuggers.** `SECCOMP_RET_TRAP` makes a debugger see `SIGSYS`
  before the guest handler; `ptrace` itself is not intercepted. Use
  `handle SIGSYS nostop noprint pass` in guest `gdb`/`lldb` (and
  `--no-svc-patch` when inspecting each syscall site); otherwise the debugger
  stops at every translated syscall.
- **POSIX spawn.** All non-thread `clone` calls are gated, including glibc
  `posix_spawn`'s explicit-stack `CLONE_VM|CLONE_VFORK` fallback. With a
  usable ucontext/altstack and single-threaded caller, explicit-stack vfork
  keeps shared-mm semantics via a NULL-stack raw clone and restores
  `uc->sp = child_stack` before `rt_sigreturn`; a multithreaded caller
  (`/proc/self/task`) or non-vfork explicit-stack clone is demoted to a
  private-mm fork-like clone with the same child-SP restoration. On the
  patched-svc path (`uc == NULL`) child SP is restored through the relay frame
  (`saved x16/x17` at `child_stack-16`); the caller must provide a writable
  child stack. `clone(CLONE_THREAD)` is gated too (every `clone(220)` enters
  the loader): the child resumes from a full 4688-byte `rt_sigframe` copy on a
  pooled private 128 KiB altstack, while maskable signals are blocked across
  the clone call (see `docs/STATE-MODEL.md` §Review-12 invariants).
- **`svc` patching.** At most 8192 `svc #0` sites per exec image; one warning on
  overflow. The cache header is self-describing (~176 B for ld-linux, not
  16 KiB). Trailing sites still work through `SIGSYS` (slower); the limit is
  configurable only by rebuild.
- **Exec arguments.** `argv`/`envp` blocks up to 16 KiB stay on the guest stack;
  larger blocks up to 1 MiB use a private `mmap` unmapped after failed exec.
  Above 1 MiB returns `E2BIG`.
- **`/proc/self/maps` and `/proc/self/status`.** Synthesized in the trap layer:
  `status` reports the guest executable name and fake-id0 `Uid`/`Gid`; `maps`
  rewrites host mappings under rootfs/binds back to guest paths. `cmdline`,
  `environ`, `auxv` and `mounts` are synthesized alongside them;
  `/proc/self/auxv` is a byte copy of the guest stack auxv (AT_UID/EUID/GID/
  EGID/ENTRY/PHDR match the stack); other `/proc/<pid>` process views remain
  host-backed. With `-k` (or
  `--distro`/`compat_uname`) `/proc/sys/kernel/osrelease` is synthesized from
  the emulated release. `/proc/self/mountinfo` and `--shared-proc` are not
  implemented.
- **`-k`/`--kernel-release` is a `uname` compatibility shim, not a kernel
  emulator.** Like the other compatibility shims it is default-off: only
  `-k`/`--kernel-release` opts in (`--distro` auto-enables `6.6.0-fastproot`
  when no `-k` is given; the deviation is documented here). It substitutes
  only `utsname.release` and the synthesized `/proc/sys/kernel/osrelease` and
  adds no syscall capability beyond the existing handlers: plain `clone3`
  shapes still translate to legacy `clone`, `statx`/`close_range` still use
  their handler fallbacks; untranslatable `clone3` shapes (pidfd/set_tid/
  cgroup) fail closed with `ENOSYS` unconditionally, while host-dependent
  shapes (e.g. `close_range` UNSHARE pre-5.9) follow the host feature probe.
  None of these capabilities are emulated by the spoofed string. Guests must
  keep their legacy fallbacks; loader policy decisions still use the host
  `uname` internally.
- **Runtime fallback coverage.** `tests/fallback_runtime.sh` installs a guest
  seccomp filter after the feature probe and verifies each documented fallback:
  `openat2` `ENOSYS` (plain/create/CACHED/BENEATH), `renameat2` `ENOSYS`
  (plain fallback; `RENAME_NOREPLACE` fail-closed), `statx`/`faccessat2`/
  `fchmodat2` `ENOSYS` (including `AT_EMPTY_PATH`/`O_PATH`), `close_range`
  `ENOSYS` (range, CLOEXEC, invalid range, >90 fds, propagated `getdents64`
  error), `clone3` plain-shape translation, untranslatable-shape fail-closed
  `ENOSYS` and legacy `clone` fallback under `-k 6.6.0-fastproot`, `linkat`
  `EPERM` with adaptive link2symlink and `--no-link2symlink`, and guest
  `process_vm_*` denial with memfd safe-copy/`EFAULT` validation.
