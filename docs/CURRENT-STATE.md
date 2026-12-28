# Current project state

Snapshot: 2026-12-28. HEAD at snapshot time: `51753aa`
(plus this documentation commit). Branch: `main`, pushed to origin.

## What fastproot is

An in-process, ptrace-free aarch64 Linux runtime translator for
Android/Termux. Trusted guest code runs in the loader UID and address
space; translation happens in three tiers (native fast-allow, preload
wrappers/libc interposition, SIGSYS trap). It is a containment model,
**not** a security sandbox: the guest can reach the gate page and the
loader's own files under the same UID. Hard platform boundaries are
documented in `LIMITATIONS.md`, `README.md` and `docs/STATE-MODEL.md`
(aarch64 only, kernel >= 4.14, SysV IPC unavailable on Android,
userspace overlay instead of kernel mounts, fixed static slot limits).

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

## Verification at snapshot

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

## Repomix bundles (untracked, regenerated at HEAD)

- `repomix-main.1..N.xml`: every tracked file except `tests/envs`
  (99 files at snapshot: all sources, unit tests, configs, scripts,
  docs). Split at 300 KB.
- `repomix-trap.xml`: `src/trap.c` only.
- `repomix-fastproot.xml`: `src/fastproot.c` only.
- Binary artifacts (`bin/fastproot`, `bin/fastproot-loader`) and
  `tests/envs/**` are not embedded (repomix binary detection /
  explicit exclusion).

## Completed waves

- Wave 2 (compat/stabilisation): extra overlay copy-up cleanups,
  `prctl(PR_SET_SECCOMP)` latch, `:rw` bind suffix, arm64 constant
  cleanup in test helpers, `ANALYZE_BASELINE` triage. The licensing
  decision remains deferred by the owner (see README).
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
  fp-rootfs lock and mode fixes. Waves 2–5 of the plan not started.

## Location

The working tree was moved on 2026-12-28 from
`/data/data/com.termux/files/home/tmp/fastproot` to
`/data/data/com.termux/files/home/fastproot`. Git history, repomix
bundles and `tests/envs` moved with it unchanged.
