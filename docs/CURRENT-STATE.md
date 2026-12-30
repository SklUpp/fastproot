# Current project state

Snapshot: 2026-12-30. HEAD at snapshot time: `53ee9ef`
(plus post-wave phase merges; see Completed waves). Branch: `main`, pushed to origin.

## What fastproot is

An in-process, ptrace-free aarch64 Linux runtime translator for
Android/Termux. Trusted guest code runs in the loader UID and address
space; translation happens in three tiers (native fast-allow, preload
wrappers/libc interposition, SIGSYS trap). It is a containment model,
**not** a security sandbox: the guest can reach the gate page and the
loader's own files under the same UID. Hard platform boundaries are
documented in `LIMITATIONS.md`, `README.md` and `docs/STATE-MODEL.md`
(aarch64 only, kernel >= 4.4, SysV IPC unavailable on Android,
userspace overlay instead of kernel mounts, fixed static slot limits).
Licensed under the MIT License (see `LICENSE`).

## Completed hardening rounds

- Rounds 1–13: seccomp/SIGSYS kill gate, per-PT_LOAD cache flush,
  overlay whiteout/opaque semantics, vdir merged listings, scratch
  save/restore across nested signals and vfork, guest-string and
  sockaddr copies, RO-bind inode registry with shared mirror.
- Round 14: strict `_aarch64_ctx` walker for `extra_context`,
  `bound_scratch` detach on dispatch/vfork, owner-word CAS overlay
  thread slots (512, INIT bit, no live eviction, self-`tgkill`
  calibration), overlay root always upper + root seeding/mode copy,
  FIFO copy-up, overlay diff type changes.
- Round 15 / Wave 1 (from external agent audit, every claim verified
  against code first):
  - fake `set*gid` privilege is `euid == 0`, not `egid == 0`;
  - unix `bind()` honours ro binds and overlay upper (mode 10,
    `EADDRINUSE`, whiteout clear), no final-symlink follow;
  - `close_range(CLOSE_RANGE_CLOEXEC)` keeps vdir/dircache state;
    `vdir_after_fork()` rebuilds vdir mask/high-count;
  - `AT_EMPTY_PATH|AT_SYMLINK_NOFOLLOW` under `-L` no longer reads an
    uninitialised `host1`;
  - `extra_context` relocation failure returns `-1` and refuses clone
    with `ENOMEM`;
  - unpooled altstack mappings are tracked (128 entries) and reclaimed
    when the owner dies;
  - `clone(CLONE_SETTLS)` invalidates a dead overlay slot for a reused
    TPIDR; slot claims unpublish the stale key first;
  - `ov_copy_tree_at` buffer 256 -> 512 bytes for 255-byte names;
  - path translation validates `user_path` via `copy_from_guest`
    (page-bounded chunks, dedicated `FpScratch.upath`) before any
    dereference; `compact_path` defers trailing `/./` to the walker;
    `" (deleted)"` fd targets are stripped and reopened via magic link;
  - `validate_elf_fd` rejects non-regular/non-executable fds with
    `EACCES` before parsing ELF.

Rejected after verification (no change made): removing the
`!fp_in_vfork_child()` guard in chdir/fchdir (vfork child resolves cwd
through the kernel and the parent snapshot restores guest cwd);
`stack_blk` alignment in `exec_build_and_run` (already aligned and
bounds-checked).

## Verification at previous snapshot (`e244462`)

- Local: `make all`, `make unit`, `make lint`, `make docs-check`,
  `git diff --check`, `tests/negative_runtime.sh`, all runtime suites
  (`compat_matrix`, `fallback_runtime`, `probe_test`,
  `parallel_cache`, `features_test`, `fp_rootfs`, `workloads_matrix`,
  `overlay_fuzz`, `fuzz_args`, `fuzz_path`) and `make perf-gate` pass.
  One `fp_rootfs` concurrent-restore failure observed under load;
  isolated rerun passes 22/22 (flake).
- Red mutations confirmed for cred privilege, close_range CLOEXEC
  guard, bind `ro_deny`, `compact_path`, and sigframe relocation.
- CI run `52160032345` on `main`: success (all jobs). An earlier CI
  failure was an ASan-only unit-stub issue (`copy_from_guest` stub
  reading past a string literal), fixed in `51753aa`.
- Local ASan execution is not available on Termux (missing ASan
  runtime); sanitizer coverage is CI-only.

## Repomix bundles (untracked; `make repomix`)

- `make repomix` builds six `repomix-main.1..6.xml` packs with
  `--no-security-check`: `include`+`src`, `tests/unit`, top-level
  `tests/*.{sh,c,h,inc,py,md}`, test fragments/manual/fuzz plus
  `tests/envs` sources, `scripts`+`contrib`+`docs`, and root build/CI
  files. Output XML is git-ignored and must stay untracked (the target
  fails if any `repomix-*.xml` is tracked).
- Binary artifacts (`bin/fastproot`, `bin/fastproot-loader`) and env
  rootfs payloads (`tests/envs/roots/**`, `tests/envs/cache/**`) are
  not embedded (binary detection / explicit exclusion).

## Completed waves

- Wave 2 (compat/stabilisation): extra overlay copy-up cleanups,
  `prctl(PR_SET_SECCOMP)` latch, `:rw` bind suffix, arm64 constant
  cleanup in test helpers, `ANALYZE_BASELINE` triage. Licensed under the
  MIT License (see `LICENSE`).
- Wave 3 (performance): binary search over traced syscalls in
  `install_seccomp` (empty-subtree misses jump straight to
  `ret_allow`), O(1) scratch lookup, page-sized path copies, larger
  copy chunks, `futex_waitv` feature-gated forwarding and `clone3`
  translation. Documented limits changed together with
  `test_registry.c` constants.
- Second external audit, waves A–D: runtime P0/P1 fixes (final-only
  symlink trailing slash, altstack claim race, clone3 tier/argument
  validation, openat2 mode check, stack-VMA parsing), false-positive
  test fixes, BPF/runtime-dir/script robustness, documentation sync.
- Plan wave 1 (W1.1–W1.9): loader stack floor/limits and streamed
  VMA parsing, altstack fork protection, guest-seccomp RET_TRAP
  detection, tight-altstack scratch dispatch, close_range/vdir
  fixes, overlay mode-12 provenance and encoding rules, fake-proc
  maps/stat fixes, launcher zombie/DNS/termux-exec/SIGINT fixes,
  fp-rootfs lock and mode fixes.
- Plan waves 2–5 (W2.1–W5.3): link2symlink relative targets, GC and
  `fstat` nlink; unified `fp_copy_guest_safe` fallback (Linux 4.4
  without `CONFIG_CROSS_MEMORY_ATTACH`); doctor `< 5.4` warning and
  synthesized `/proc/sys/kernel/osrelease`; kernel floor 4.4 in docs;
  svc-stats 32 `pid & 31` buckets without eviction scan, svc tables on
  temporary mmap; BPF JA trampoline (8-bit `jt` margin) and launcher
  `main()` frame 704 B (`ulimit -s 64` exits 126); path/preload hot
  paths (`path_copy_user` self-copy, lazy cwd calibration, batched
  vector check, single-`pread` phdrs, direct gate `sendto`);
  overlay/ro/unix/brk performance incl. `ro_global_sync` partial-tail
  spin fix; synthetic `android-zygote`/`linux-4.4` CI profiles
  (`tests/android_emu_harness.c`, job `android-44-emu`); QEMU
  Linux 4.4/6.12-16K nightly and Bionic probe scripts/jobs (first
  executions CI-pending; GSI provisioning not yet seeded); unit tests
  for cred/ro_bind/vdir/overlay; ADR 0009 (`CAP_DAC_OVERRIDE` under
  `-0`), ADR 0010 (file-backed SysV SHM in preload), ADR 0011
  (targetSdk 34/35 W^X, `--wx-so-fallback` via `__FP_WXSO=1` marker).
  Licensed under the MIT License (see `LICENSE`).
- Waves 2–5 local verification: full plan §9 protocol on Termux —
  build (LOAD align 16 KiB), unit, lint `new=0`, docs-check,
  diff-check, probe/negative (incl. `tests/w2_trap_probe.c`
  modes)/fallback/compat/security/parallel_cache/fp_rootfs (22/0)/
  overlay_fuzz/features/fuzz_args (100 cases)/workloads (78)/
  perf-gate, both emu profiles launching guests, `tests/manual/w2_fast_probe.sh`,
  SysV SHM roundtrip probe. QEMU boot and GSI Bionic probe are
  CI-executed only (see `scripts/ci-qemu-test.sh`,
  `scripts/ci-bionic-probe.sh`).
- Module split refactors (R1–R4, T1–T6): launcher split into
  `launcher_bpf.c`/`launcher_snap.c`/`launcher_probe.c`, trap split into
  `guest_mem.c`/`l2s.c`/`dac.c`/`clone.c`/`dents.c`/`overlay.c`/`sigframe.c`,
  SysV SHM extracted into `preload_shm.c`, shared ARM64 I-cache header; test
  scripts split into sourced fragments (golden/negative suites).
- Post-W2–W5 hardening (P1–P6 and fastproot9 phases 0–3): cross-process
  `dir_epoch` SHM with `--probe`/`--doctor` reporting, streaming maps and
  safe ELF handling, overlay thread-slot cooldown/slotless unbind and
  mode-12 fd identity, `RLIMIT_AS`-aware scratch/brk ladders, `close_range`
  FD protection and fdcache poison rechecks, `rlim_nofile` saturation and
  `fp-rootfs` lock-release quarantine, proc overflow flag/loader vector
  caps/svc restore recovery, `openat2` size/tail validation,
  `NETLINK_AUDIT` kernel-first and `io_uring` exact-`ENOSYS`, bind dircache
  invalidation and hashed short leaf for overlong `AF_UNIX`; edge-case
  battery and QEMU 4.4/6.12-16K smoke jobs.

## Location

The working tree was moved on 2026-12-28 from
`/data/data/com.termux/files/home/tmp/fastproot` to
`/data/data/com.termux/files/home/fastproot`. Git history, repomix
bundles and `tests/envs` moved with it unchanged.
