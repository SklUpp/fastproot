# Android kernel compatibility for fastproot

Kernel-adaptation research. No code changes in this document; the probe lives in
`tests/kernel_probe.sh` + `tests/envs/kernel_probe.c`.

Scope: Android devices running arm64 Linux 4.14 … 6.12, 4 KiB vs 16 KiB pages,
the syscalls fastproot emulates or forwards, Android seccomp/SELinux/storage
policies, and the assumptions the current tree makes about them.

Supported floor: **Linux 4.14 (arm64)**. Kernels below 4.14 are out of scope;
no adaptation is provided for them. A 4.14 kernel is fully in scope, including
pre-4.17 behavior such as `MAP_FIXED_NOREPLACE` being ignored.

Legend: ✓ available, — absent (or ENOSYS), **[I]** = inference not measured on
hardware here.

## 1. Measured baseline (this device)

Device: `Linux 5.4.147-qgki-g68bcbbe937ad aarch64`, Android (Termux app uid),
4 KiB pages. Full probe output in §7. Runtime of
`bash tests/kernel_probe.sh` takes ~10 s on the reviewed device (2-3 s here with warm caches); guest startup dominates.

Headline: **the kernel version is not the limiting factor on Android — the
zygote/app seccomp filter is.** The native probe dies with `SIGSYS` on
`openat2`, `faccessat2`, `fchmodat2`, `clone3`, `futex_waitv`, `rseq`,
`io_uring_setup`, `landlock_create_ruleset`, `map_shadow_stack` even though this
5.4 kernel implements several of them. Under fastproot the same calls return
`ENOSYS` (or are emulated), because the loader's SIGSYS handler converts
Android's untagged traps to `-ENOSYS` and the svc patcher downgrades path
syscalls.

## 2. Raw-kernel syscall matrix (no seccomp)

Introduced-by versions (man-pages + kernel sources, §8):
`statx` 4.11, `rseq` 4.18, `memfd_create` 3.17, `io_uring_setup` 5.1,
`clone3` 5.3, `pidfd_open` 5.3, `openat2` 5.6, `pidfd_getfd` 5.6,
`faccessat2` 5.8, `landlock_create_ruleset` 5.13, `futex_waitv` 5.16,
`fchmodat2` 6.6, `map_shadow_stack` 6.6 (x86 only; generic number 453 added in
6.8, still ENOSYS on arm64), `statmount`/`listmount` 6.8, `memfd_secret` 5.14.

| kernel | statx | rseq | memfd_create | io_uring | clone3 | pidfd_open | openat2 | pidfd_getfd | faccessat2 | landlock | futex_waitv | fchmodat2 | statmount/listmount | map_shadow_stack (arm64) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 4.14 | ✓ | — | ✓ | — | — | — | — | — | — | — | — | — | — | — |
| 4.19 | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — | — | — | — |
| 5.4  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — | — | — | — |
| 5.10 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | — | — |
| 5.15 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — | — |
| 6.1  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | — |
| 6.6  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — |
| 6.8  | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| 6.12 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — |

Notes:
- `pidfd_getfd` is 5.6, so 5.4 kernels do **not** have it even though
  `pidfd_open` is present.
- `map_shadow_stack` is an x86 CET feature. 6.8's generic table wires number
  453, but `kernel/sys_ni.c` registers a `COND_SYSCALL`, and arm64 has no
  implementation, so the result is `ENOSYS` on every kernel in the matrix.
- `memfd_create` is old enough (3.17) for all rows; `memfd_secret` (5.14) is
  not in the table because it has no path argument and no fastproot use.

## 3. Android app seccomp: what a guest can actually call

Android applies **one** seccomp filter to every zygote-spawned app uid. The
filter is built from bionic's `SYSCALLS.TXT` merged with **both** the
COMMON and APP lists: `(SYSCALLS.TXT ∪ SECCOMP_ALLOWLIST_COMMON.TXT ∪
SECCOMP_ALLOWLIST_APP.TXT) − (SECCOMP_BLOCKLIST_COMMON.TXT ∪
SECCOMP_BLOCKLIST_APP.TXT)`; blocked syscalls return `SECCOMP_RET_TRAP`, i.e.
a `SIGSYS` with `si_code == SYS_SECCOMP`
([bionic seccomp lists](https://android.googlesource.com/platform/bionic/+/HEAD/libc/SYSCALLS.TXT),
[Zygote.cpp `SetUpSeccompFilter`](https://android.googlesource.com/platform/frameworks/base/+/HEAD/core/jni/com_android_internal_os_Zygote.cpp),
[Android O seccomp blog](https://android-developers.googleblog.com/2017/07/seccomp-filter-in-android-o.html),
[native crash diagnosis](https://source.android.com/docs/core/tests/debug/native-crash)).
The filter is installed from the uid, not from `targetSdk`; `SetUpSeccompFilter`
takes only `uid` and `is_child_zygote`, so **targetSdk 28 does not widen or
narrow the syscall set** [I only for OEM additions].

Current bionic `SYSCALLS.TXT` contains `statx`, `memfd_create`, `pidfd_open`,
`pidfd_getfd`; it does not contain `openat2`, `faccessat2`, `fchmodat2`,
`futex_waitv`, `rseq`, `io_uring_*`, `landlock_*`, `statmount`/`listmount`,
`map_shadow_stack`, `memfd_secret`. `clone3` is absent from `SYSCALLS.TXT` but
is added by `SECCOMP_ALLOWLIST_COMMON.TXT` on `android15-release` and `main`
(absent on `android12/13/14-release`). For the measured Android 12-era device
this matches the probe (statx/memfd/pidfd OK; the rest SIGSYS, including
`clone3`); the only divergence from current HEAD is `clone3`, which HEAD
allows and this device blocks.

| feature | app-uid seccomp | fastproot behavior today |
|---|---|---|
| statx | allowed | forwarded (`trap.c:1593`) |
| memfd_create | allowed | forwarded |
| pidfd_open / pidfd_getfd | allowed | forwarded (no path translation needed) |
| openat2 | **blocked (SIGSYS)** | emulated after translation with `BENEATH`/`IN_ROOT`/`NO_MAGICLINKS`/`NO_SYMLINKS`/`NO_XDEV`/`CACHED` scope checks; `NO_MAGICLINKS`/`NO_SYMLINKS` reject `/proc` magic links; `how` size/pointer, high flag bits, mode-without-create and unknown resolve bits validated; `resolve=0` forwarded to host `openat2` when available, else `openat`; runtime `ENOSYS` also retries `openat`; `CACHED` only forwarded to host `openat2` |
| faccessat2 | **blocked** | downgraded to `faccessat` (`trap.c` `faccessat2`/`access_fd_fallback`) after validating mode/flags/null/empty and supporting `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`/`O_PATH` |
| fchmodat2 | **blocked** | downgraded to `fchmodat`/`fchmod` (`trap.c` `fchmodat2`/`fchmod_fd_fallback`) after validating flags/null/empty and supporting `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`/`O_PATH` |
| clone3 | **blocked ≤ Android 14; allowed Android 15+** (COMMON allowlist) | `-ENOSYS` (`src/trap.c`; fail-closed on every kernel, so A15+ loses the fast path but not correctness); guests retry `clone` |
| futex_waitv | **blocked** | `-ENOSYS` |
| rseq | **blocked** | `-ENOSYS` |
| io_uring_setup/enter/register | **blocked** | `-ENOSYS` |
| landlock_create_ruleset | **blocked** | not in the explicit list → forwarded → caught in gate → `ENOSYS` |
| statmount / listmount [I] | **blocked** [I] | not listed → forwarded → gate → `ENOSYS` [I] |
| map_shadow_stack | **blocked** | not listed → forwarded → gate → `ENOSYS` |
| memfd_secret [I] | **blocked** [I] | forwarded → gate → `ENOSYS` [I] |

Rows marked [I] (`statmount`/`listmount`, `memfd_secret`) were not probed on
hardware: their seccomp status is inferred from the absence in the bionic lists
and their behavior from the default dispatch path.

Consequences for the matrix: on Android, a 6.8 kernel gains **nothing** for
`openat2`/`faccessat2`/`fchmodat2`/`landlock`/`statmount` from the guest's point
of view. fastproot's emulation/downgrade layer, not the kernel, is what makes
these work. Returning `ENOSYS` (not `EPERM`) is important: glibc/musl and Go
fall back to `clone`/`futex`/`openat` only on `ENOSYS`.

Vendor devices add their own allowlist entries; treat this table as
"current AOSP bionic + this device" [I for other vendors].

API level: there is no stable public per-API seccomp table. The filter is
generated at build time from that release's bionic `SYSCALLS.TXT` plus the
vendor/SoC additions, so an Android 9 (API 28) device can block a syscall that
Android 14 allows, and vice versa. Treat the probe result on the target device
as authoritative; current AOSP HEAD is only the upper bound. The measured
device (Android 12-era, API 31 kernel) matches current HEAD except `clone3`
(HEAD and Android 15+ allow it, this device blocks it) [I for other API
levels].

## 4. Page size: 4 KiB vs 16 KiB

AOSP supports Android userspace built for 16 KiB pages starting with
`android14-6.1`, selected by `CONFIG_ARM64_16K_PAGES`; 16 KiB is only available
on arm64 ([AOSP 16 KB page size](https://source.android.com/docs/core/architecture/16kb-page-size/16kb),
[Android 16 KB guide](https://developer.android.com/guide/practices/page-sizes)).
Android 15 devices may ship 4 KiB or 16 KiB kernels; Google Play requires
16 KiB support for apps targeting API 35+ (current deadline: 2027-02-01 on the
page above).

| kernel line | Android userspace 16 KiB | Notes |
|---|---|---|
| 4.14 / 4.19 | not supported | 4 KiB only in practice |
| 5.4 / 5.10 / 5.15 | not supported by AOSP userspace | `CONFIG_ARM64_16K_PAGES` exists upstream but no GKI/userspace support |
| 6.1 (android14-6.1) | supported | first AOSP-supported 16 KiB line; kernel 6.8 is **not** a requirement |
| 6.6 / 6.8 / 6.12 | supported | same userspace rules; 16 KiB is orthogonal to these versions |

ELF rule: on a 16 KiB kernel every `PT_LOAD` must have `p_align >= 16 KiB
(`0x4000`), `p_offset` congruent to `p_vaddr` modulo the page size, and no two
`PT_LOAD`s may share a 16 KiB page; `mmap` offsets must be page-aligned
([mmap(2)](https://man7.org/linux/man-pages/man2/mmap.2.html),
[Android page-sizes guide](https://developer.android.com/guide/practices/page-sizes)).
Measured alignments in this tree:

- `bin/fastproot`, `bin/fastproot-loader`: `p_align = 0x4000` (16 KiB) — OK.
- guest `debian-trixie/bin/sh`, `apt-get`, `alpine/bin/busybox`: `p_align =
  0x10000` (64 KiB) — OK.
- Anything linked with `-z max-page-size=4096` (`p_align = 0x1000`) is the
  dangerous case handled in §5.1.

## 5. Repo audit: page-size and kernel assumptions

### 5.1 ELF loader `p_align` handling — resolved, still requires 16 KiB E2E

The loader now detects page-sharing `PT_LOAD` segments (including `p_align <
page size`), copies exact segment bytes and applies the union page protection
instead of overlapping `MAP_FIXED` mappings; BSS zeroing is limited to the
segment's memsz range. `svc_patch` restores per-page protection using the union
of all overlapping `PT_LOAD` flags, not a hard-coded `R|X`.

CI verifies that all shipped ELFs have `p_align >= 0x4000`. A real 16 KiB
kernel smoke test (`tests/kernel_probe.sh`) remains a manual/device step rather
than a release CI gate.

### 5.2 What is already page-size-clean

| site | verdict |
|---|---|
| `src/fastproot.c:429` `sysconf(_SC_PAGESIZE)` → `cfg.page_size` | OK |
| `src/fastproot.c:363-372` seccomp gate range `lo … lo+page_size` | OK |
| `src/fastproot.c:633-641`, `871-889` gate `mmap`/`mprotect(page_size)` | OK; `0x4000000000` is 4 KiB and 16 KiB aligned |
| `include/fp_config.h:10-11` `FP_GATE_ADDR`, `FP_GATE_DISPATCH_OFF=64` | OK; gate body is ~72 B, fits both page sizes |
| `src/loader.c:789-790` `AT_PAGESZ` (accepts any value ≥4096) | OK; `trap.c:7` 4096 is only a pre-auxv default |
| `src/loader.c:579-580` mapping span rounded by `g_page_size` | OK |
| `src/loader.c:794-810` gate mapped with `g_page_size` | OK |
| `src/trap.c:65` `brk` rounded by `g_page_size` | OK |
| `src/svc_patch.c:320,330` relay page size / sites per page | OK |
| `src/trap.c:2327` SIGSYS gate-range check uses `g_page_size` | OK |
| `include/fp_config.h:8` `FP_PATH_MAX 4096` (= kernel `PATH_MAX`) | OK; `PATH_MAX` is not page-derived |
| `src/trap.c:12-15` scratch pool `128 * sizeof(FpScratch)` | OK; mmap rounds the byte size, no page arithmetic |
| `include/fp_runtime.h:32` `stack_pad[32768]` | OK; fixed exec arg pool, not a page-size assumption |
| `src/path.c:117,524` `FP_SEQ_SPIN`, `rlim_nofile < 4096` | unrelated counters, OK |

### 5.3 Lower-risk assumptions

| site | issue | verdict |
|---|---|---|
| `src/loader.c:909` `sp_top = orig_sp - 65536` | 64 KiB = 4 pages at 16 KiB, 16 pages at 4 KiB | works with default 8 MiB stack; scale with `RLIMIT_STACK` if a small stack is ever supported |
| `src/trap.c` fake `st_blksize`/`stx_blksize` | synthesized `/proc` and virtual-dir stats used a fixed 4096 | **fixed (2026-12-19):** synthesized `stat`/`statx` report `g_page_size`; covered by the 16 KiB/stat fallback audit |
| `src/trap.c:2377` altstack "tight" test `4096 ≤ size < 24576` | a single 16 KiB altstack is classified tight | still correct (dispatch runs on guest stack with signals blocked), only a behavior/perf change |
| `src/svc_patch.c:268-275` relay search stride `0x10000` | fixed 64 KiB stride, not `page`-derived | works for 4 KiB and 16 KiB (64 KiB is a multiple of both) |
| `src/svc_patch.c:226` `mbuf[4096]` maps reader | no page dependency, handles partial lines | OK |
| `src/loader.c` `MAP_FIXED_NOREPLACE` for ET_EXEC | flag is 4.17+; on 4.14 it is ignored | **fixed (2026-12-19):** `base_res != min_va` (or a PIE base below `min_va`) unmaps and returns `ENOEXEC`; the gate mapping also checks the returned address |
| `src/svc_patch.c:206` `try_map_relay` | already verifies `p == addr` | OK on 4.14 |

### 5.4 Kernel-version gaps not covered by emulation

- `close_range` (5.9) has an explicit ENOSYS fallback in `src/trap.c` (flags `0` and `CLOSE_RANGE_CLOEXEC`; other flags stay `ENOSYS`), scanning host `/proc/self/fd` and propagating enumeration errors (`EIO`/faults) instead of reporting success.
- `pidfd_open` (5.3) / `pidfd_getfd` (5.6) are forwarded; older kernels return
  `ENOSYS` naturally and callers handle it.
- `clone3`/`rseq`/`futex_waitv` fail closed with `ENOSYS`, which is the
  contract glibc expects for its fallbacks.

## 6. Android runtime policies

### 6.1 SELinux / vendor restrictions (measured)

- `/proc/uptime`: `EACCES` for the app uid **and** for the guest, even though
  the kernel exports it (SELinux `untrusted_app` restriction on this build;
  vendor policy varies) [I for other vendors: this is not universal].
  `/proc/stat` and `/proc/loadavg` are reported blocked on the same device
  family; only `/proc/uptime` was re-measured in §7, so treat those two as
  [I] until the probe covers them.
- `NETLINK_AUDIT` socket: `EACCES` natively. fastproot answers
  `EPROTONOSUPPORT`, so `useradd`/maintainer scripts treat audit as absent
  (measured `netlink_audit_socket ok` in both guests).
- `/dev/shm`: missing on the host. fastproot synthesizes it via
  `cfg.shm_dir` (`fastproot.c:744-746`); measured `dev_shm ok` in guests.
- Hard links in app-private storage: `EACCES` natively (measured with both the
  probe and `ln(1)` in `$HOME`), yet `hardlink ok` in both guests only because
  adaptive `link2symlink` (enabled by default; `-L` forces the same policy)
  emulates the link as a symlink when the host returns `EACCES`/`EPERM`.
  **Guests run with `--no-link2symlink` will see hard-link failures on this
  filesystem.**
- `O_TMPFILE` works on app-private storage (open OK) but
  `linkat(AT_EMPTY_PATH)` returns `ENOENT` without `CAP_DAC_READ_SEARCH`
  (measured). The `/proc/self/fd/N` + `linkat(..., AT_SYMLINK_FOLLOW)`
  workaround is not reliable here either (`EXDEV`/`EACCES` on this platform)
  [I: not re-measured by the probe]; callers should fall back to a named temp
  file and `rename(2)`. On FUSE-backed `/sdcard` `O_TMPFILE` itself is
  unsupported.

### 6.2 sdcardfs / FUSE

- Android 11+ replaces sdcardfs with FUSE/MediaProvider; sdcardfs is
  deprecated for devices launching on Android 11+ with kernel 5.4+
  ([sdcardfs deprecation](https://source.android.com/docs/core/storage/sdcardfs-deprecate),
  [scoped storage/FUSE](https://source.android.com/docs/core/storage/scoped)).
- MediaProvider's FUSE daemon leaves `link`, `symlink`, `tmpfile` and several
  other ops unimplemented (`TODO:` handlers, ops commented out in
  [FuseDaemon.cpp](https://android.googlesource.com/platform/packages/providers/MediaProvider/+/refs/heads/main/jni/FuseDaemon.cpp)).
  Result: hard links on `/sdcard` fail (`ENOSYS`/`EPERM`), so `-L` is
  mandatory there too; `O_TMPFILE` fails with `EOPNOTSUPP`; `O_DIRECT`
  opens but is mediated by FUSE passthrough, not real direct I/O.
- `renameat2(RENAME_EXCHANGE)` may also be partial; not probed here.

### 6.3 Phantom process killer (Android 12+)

Android 12 tracks forked child processes of apps ("phantoms") and kills them
when more than 32 exist system-wide, or when they consume excessive CPU; it
uses the cgroup v2 freezer for cached processes
([AOSP issue 205156966](https://issuetracker.google.com/issues/205156966),
[cached apps freezer](https://source.android.com/docs/core/perf/cached-apps-freezer),
[Termux phantom-process notes](https://github.com/agnostic-apollo/Android-Docs/blob/master/en/docs/apps/processes/phantom-cached-and-empty-processes.md)).
The guest's process tree is just more app children, so `fork()`-heavy guest
builds can be killed with signal 9. This is not fixable inside fastproot;
mitigation is `adb shell settings put global settings_enable_monitor_phantom_procs false`
(or the per-app DeviceConfig flag) and keeping guest fan-out below the limit.
[I] The limit is global, not per-app, and applies to targetSdk 28 in practice
(Termux itself is affected).

### 6.4 targetSdk 28

- Seccomp: no targetSdk dependency (verified in Zygote source above).
- Install floor: Android 15 refuses apps with targetSdk < 24; 28 is fine
  ([Android 15 behavior changes](https://developer.android.com/about/versions/15/behavior-changes-all)).
- Storage: legacy external-storage semantics end at targetSdk 30; 28 keeps
  legacy paths, but `/sdcard` is still FUSE on Android 11+ devices.
- Foreground-service/background limits and phantom killing apply regardless of
  targetSdk. Nothing in fastproot's path translation changes with targetSdk.

## 7. Measured output (`measured on test device`, 2026-12-08)

Device: `5.4.147-qgki-g68bcbbe937ad`, 4 KiB pages, native app seccomp policy.
Probe run: `bash tests/kernel_probe.sh` (~10 s on the reviewed device; 2-3 s warm here); comment header lines
(`# probe`, `# date`) are trimmed below. `-L` is active in the guest runner,
which is why hard links succeed there.

```text
# fastproot kernel probe
# host: Linux 5.4.147-qgki-g68bcbbe937ad aarch64

### native (aarch64)
uname_r:   5.4.147-qgki-g68bcbbe937ad
uname_m:   aarch64
getconf_pagesize: 4096
uname                    native rc=0 uname sysname=Linux release=5.4.147-qgki-g68bcbbe937ad machine=aarch64
auxv                     native rc=0 auxv_pagesz 4096
openat2                  native rc=159 (SIGSYS(seccomp))
statx                    native rc=0 statx ok
faccessat2               native rc=159 (SIGSYS(seccomp))
fchmodat2                native rc=159 (SIGSYS(seccomp))
clone3                   native rc=159 (SIGSYS(seccomp))
futex_waitv              native rc=159 (SIGSYS(seccomp))
rseq                     native rc=159 (SIGSYS(seccomp))
memfd_create             native rc=0 memfd_create ok
memfd_exec               native rc=0 memfd_exec errno=13
pidfd_open               native rc=0 pidfd_open ok
io_uring_setup           native rc=159 (SIGSYS(seccomp))
landlock                 native rc=159 (SIGSYS(seccomp))
map_shadow_stack         native rc=159 (SIGSYS(seccomp))
netlink_audit_socket     native rc=0 netlink_audit_socket errno=13
proc_uptime              native rc=0 proc_uptime errno=13
dev_shm                  native rc=0 dev_shm errno=2
hardlink                 native rc=0 hardlink errno=13
otmpfile                 native rc=0 otmpfile_open ok
otmpfile_linkat errno=2
odirect                  native rc=0 odirect ok

### debian-trixie
uname_r:   6.6.0-fastproot
uname_m:   aarch64
getconf_pagesize: 4096
uname                    debian-trixie rc=0 uname sysname=Linux release=6.6.0-fastproot machine=aarch64
auxv                     debian-trixie rc=0 auxv_pagesz 4096
openat2                  debian-trixie rc=0 openat2 ok
statx                    debian-trixie rc=0 statx ok
faccessat2               debian-trixie rc=0 faccessat2 ok
fchmodat2                debian-trixie rc=0 fchmodat2 errno=2
clone3                   debian-trixie rc=0 clone3 errno=38
futex_waitv              debian-trixie rc=0 futex_waitv errno=38
rseq                     debian-trixie rc=0 rseq errno=38
memfd_create             debian-trixie rc=0 memfd_create ok
memfd_exec               debian-trixie rc=0 memfd_exec ok
pidfd_open               debian-trixie rc=0 pidfd_open ok
io_uring_setup           debian-trixie rc=0 io_uring_setup errno=38
landlock                 debian-trixie rc=0 landlock_create_ruleset errno=38
map_shadow_stack         debian-trixie rc=0 map_shadow_stack errno=38
netlink_audit_socket     debian-trixie rc=0 netlink_audit_socket ok
proc_uptime              debian-trixie rc=0 proc_uptime errno=13
dev_shm                  debian-trixie rc=0 dev_shm ok
hardlink                 debian-trixie rc=0 hardlink ok
otmpfile                 debian-trixie rc=0 otmpfile_open ok
otmpfile_linkat errno=2
odirect                  debian-trixie rc=0 odirect ok

### alpine
uname_r:   6.6.0-fastproot
uname_m:   aarch64
getconf_pagesize: 4096
uname                    alpine rc=0 uname sysname=Linux release=6.6.0-fastproot machine=aarch64
auxv                     alpine rc=0 auxv_pagesz 4096
openat2                  alpine rc=0 openat2 ok
statx                    alpine rc=0 statx ok
faccessat2               alpine rc=0 faccessat2 ok
fchmodat2                alpine rc=0 fchmodat2 errno=2
clone3                   alpine rc=0 clone3 errno=38
futex_waitv              alpine rc=0 futex_waitv errno=38
rseq                     alpine rc=0 rseq errno=38
memfd_create             alpine rc=0 memfd_create ok
memfd_exec               alpine rc=0 memfd_exec ok
pidfd_open               alpine rc=0 pidfd_open ok
io_uring_setup           alpine rc=0 io_uring_setup errno=38
landlock                 alpine rc=0 landlock_create_ruleset errno=38
map_shadow_stack         alpine rc=0 map_shadow_stack errno=38
netlink_audit_socket     alpine rc=0 netlink_audit_socket ok
proc_uptime              alpine rc=0 proc_uptime errno=13
dev_shm                  alpine rc=0 dev_shm ok
hardlink                 alpine rc=0 hardlink ok
otmpfile                 alpine rc=0 otmpfile_open ok
otmpfile_linkat errno=2
odirect                  alpine rc=0 odirect ok
```

Native `hardlink errno=13` reproduces with plain `ln` in `$HOME`, so it is a
platform restriction, not a probe bug. Guest `hardlink ok` is the adaptive
`link2symlink` fallback (default on). Native `memfd_exec errno=13` is the app
storage/SELinux policy on this device; guest `memfd_exec ok` comes from the
loader's fd-first `execveat(AT_EMPTY_PATH)` path, which does not depend on
`/proc/self/fd` readlink for an ELF descriptor. `proc_uptime errno=13` is
SELinux on this build.
Guest `fchmodat2 errno=2` is the expected non-mutating wired result: the probe
chmods a nonexistent name under the guest temp dir (ENOENT), never `/`.

## 8. Sources

Kernel syscall/API versions: Linux man-pages — [openat2](https://man7.org/linux/man-pages/man2/openat2.2.html),
[statx](https://man7.org/linux/man-pages/man2/statx.2.html),
[faccessat](https://man7.org/linux/man-pages/man2/faccessat.2.html),
[clone3](https://man7.org/linux/man-pages/man2/clone3.2.html),
[fchmodat](https://man7.org/linux/man-pages/man2/fchmodat.2.html),
[futex_waitv](https://man7.org/linux/man-pages/man2/futex_waitv.2.html),
[rseq](https://man7.org/linux/man-pages/man2/rseq.2.html),
[memfd_create](https://man7.org/linux/man-pages/man2/memfd_create.2.html),
[pidfd_open](https://man7.org/linux/man-pages/man2/pidfd_open.2.html),
[pidfd_getfd](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html),
[io_uring_setup](https://man7.org/linux/man-pages/man2/io_uring_setup.2.html),
[landlock](https://man7.org/linux/man-pages/man2/landlock_create_ruleset.2.html),
[statmount](https://man7.org/linux/man-pages/man2/statmount.2.html),
[mmap](https://man7.org/linux/man-pages/man2/mmap.2.html).

Kernel source checks: [asm-generic/unistd.h v6.8](https://github.com/torvalds/linux/blob/v6.8/include/uapi/asm-generic/unistd.h)
(numbers 437-461), [kernel/sys_ni.c v6.6](https://github.com/torvalds/linux/blob/v6.6/kernel/sys_ni.c)
(`COND_SYSCALL(map_shadow_stack)`), [arm64 unistd header](https://github.com/torvalds/linux/blob/v6.6/arch/arm64/include/uapi/asm/unistd.h).

Android: [16 KB page sizes (AOSP)](https://source.android.com/docs/core/architecture/16kb-page-size/16kb),
[16 KB app guidance](https://developer.android.com/guide/practices/page-sizes),
[bionic SYSCALLS.TXT](https://android.googlesource.com/platform/bionic/+/HEAD/libc/SYSCALLS.TXT),
[SECCOMP_ALLOWLIST_APP.TXT](https://android.googlesource.com/platform/bionic/+/HEAD/libc/SECCOMP_ALLOWLIST_APP.TXT),
[SECCOMP_BLOCKLIST_APP.TXT](https://android.googlesource.com/platform/bionic/+/HEAD/libc/SECCOMP_BLOCKLIST_APP.TXT),
[SECCOMP_ALLOWLIST_COMMON.TXT](https://android.googlesource.com/platform/bionic/+/refs/heads/android15-release/libc/SECCOMP_ALLOWLIST_COMMON.TXT),
[SECCOMP_BLOCKLIST_COMMON.TXT](https://android.googlesource.com/platform/bionic/+/refs/heads/android15-release/libc/SECCOMP_BLOCKLIST_COMMON.TXT),
[Zygote seccomp install](https://android.googlesource.com/platform/frameworks/base/+/HEAD/core/jni/com_android_internal_os_Zygote.cpp),
[seccomp in Android O](https://android-developers.googleblog.com/2017/07/seccomp-filter-in-android-o.html),
[native crash / SIGSYS](https://source.android.com/docs/core/tests/debug/native-crash),
[scoped storage](https://source.android.com/docs/core/storage/scoped),
[sdcardfs deprecation](https://source.android.com/docs/core/storage/sdcardfs-deprecate),
[MediaProvider FuseDaemon.cpp](https://android.googlesource.com/platform/packages/providers/MediaProvider/+/refs/heads/main/jni/FuseDaemon.cpp),
[cached apps freezer](https://source.android.com/docs/core/perf/cached-apps-freezer),
[phantom-process issue](https://issuetracker.google.com/issues/205156966),
[Termux phantom notes](https://github.com/agnostic-apollo/Android-Docs/blob/master/en/docs/apps/processes/phantom-cached-and-empty-processes.md),
[SELinux](https://source.android.com/docs/security/features/selinux).

## 9. Prioritized adaptation checklist

**Status (2026-12-19):** items 1–7 and 9–10 are implemented, and item 12 has a
probe plus fd-first exec fallback. The loader now has a copy-based map for
segments that share a kernel page, `svc_patch` restores the per-page union
protection, all binaries link with `max-page-size=16384`, CI checks every
`PT_LOAD p_align`, `MAP_FIXED_NOREPLACE` is verified by address, and the
introspection syscalls are explicitly fail-closed. `link2symlink` is an
adaptive default (real `linkat` first; fallback only on `EACCES`/`EPERM`;
`--no-link2symlink` opts out). Item 8 (altstack threshold) is intentionally
**not** changed: scaling the bound to the page size would classify 32 KiB
altstacks on a 16 KiB kernel as tight and change signal interruptibility and
`CLONE_VM|CLONE_VFORK` semantics. Item 11 is a runtime policy, documented in
`KERNELS.md` §6.3.

1. **16 KiB ELF overlap in the loader** (`src/loader.c:610-627`).
   Symptom: 16 KiB kernel, guest ELF with `p_align < 0x4000` whose `PT_LOAD`s
   share a page → second `MAP_FIXED` remaps the shared page with the wrong
   protection/window; guest dies with `SIGSEGV`/`SIGILL` at startup. Fix: group
   segments by real page range; map each union range once with
   `PROT_READ|PROT_WRITE`, then `mprotect` per subrange; zero BSS only up to the
   next segment's start (or `min(file_page_end, next_seg_start)`); reject
   `ENOEXEC` if `p_offset`/`p_vaddr` congruence fails modulo the page size.
   Risk: medium (touches every exec). Test: static arm64 binary built with
   `-Wl,-z,max-page-size=4096`, run under a 16 KiB Cuttlefish/emulator; also
   re-run `tests/deep.sh` on the normal 4 KiB device.

2. **svc patcher restores the wrong protection on shared pages**
   (`src/svc_patch.c:350-355`; callers at `src/svc_patch.c:474,528`).
   Symptom: same 4 KiB-aligned binary; after patching, a 16 KiB page holding
   both text and data is `R-X`, first data store faults. Fix: pass the original
   per-page protection derived from the program headers into `publish_sites`
   (`svc_patch.c:315-316,350-355`), or restore `R|W|X` for pages that also
   contain writable segments. Risk:
   medium (only reachable with #1). Test: same binary, write to `.data` after
   exec; assert no SIGSEGV.

3. **Keep host/guest ELF alignment ≥16 KiB** (build/CI, no runtime code).
   Symptom: on a 16 KiB device a 4 KiB-aligned `fastproot`/loader is
   unsupported (Android documents this as a load failure; worst case it maps
   with overlapping segments); the guest never starts. Current binaries are `0x4000`, so
   this is a regression guard. Fix: `-Wl,-z,max-page-size=16384` in
   `Makefile` for all three binaries and assert each `PT_LOAD` `p_align ≥
   0x4000` in CI. Risk: low. Test: `llvm-readelf -l bin/* | grep LOAD` plus a
   16 KiB emulator smoke run.

4. **MAP_FIXED_NOREPLACE on 4.14/4.19** — **implemented (2026-12-19).**
   Before 4.17 the flag is ignored; the loader now verifies the returned base
   (`base_res == min_va` for ET_EXEC, `base_res >= min_va` for PIE, and the
   fixed gate mapping address), unmapping and failing `ENOEXEC`/exit 126 on a
   mismatch. Test: 4.14 emulator, run a static ET_EXEC guest.

5. **Fail-closed for 6.8+ mount introspection** (implemented 2026-12-09).
   `statmount`/`listmount` (6.8), `memfd_secret` (5.14), `map_shadow_stack` and
   the three `landlock_*` calls are now explicit `ENOSYS` cases in
   `dispatch_syscall`, not merely forwarded to Android's filter. Test: probe
   with syscall numbers 457/458/447; assert `ENOSYS`.

6. **`landlock_create_ruleset` explicit refusal** (implemented 2026-12-09).
   `landlock_create_ruleset`, `landlock_add_rule` and `landlock_restrict_self`
   are in the same fail-closed group, so the result is deterministic on every
   kernel. Test: probe, assert `ENOSYS`.

7. **Scale/fake page-derived stat fields** (implemented 2026-12-09).
   Synthesized `/proc` entries now use `g_page_size` for `st_blksize`; the
   previously fixed 4096 was wrong on a 16 KiB kernel. Test: guest
   `stat -f /proc/self/fd`.

8. **Altstack threshold** — **not changed** (2026-12-09). A one-page 16 KiB
   altstack is treated as "tight", but the fixed 24 KiB bound is intentional:
   scaling it to `6 * g_page_size` classifies 32 KiB altstacks on a 16 KiB
   kernel as tight and changes signal interruptibility and
   `CLONE_VM|CLONE_VFORK` behavior. Revisit only with a test that proves both
   properties are preserved. Reproduction: guest program with a 16 KiB
   `sigaltstack` triggering a path syscall.

9. **`/proc/uptime` under SELinux** (path layer; measured `EACCES`).
    Symptom: `uptime`, `top`, some package scripts fail in the guest on this
    build. Fix: synthesize `/proc/uptime` (and check `/proc/stat`,
    `/proc/loadavg`) in the compat layer from `clock_gettime`, only when the
    host open fails `EACCES`; keep the real file when readable. Risk: medium
    (proc virtualization is security-sensitive). Test: `cat /proc/uptime` in
    both guests, and confirm real `/proc` values pass through on devices that
    allow them.

10. **Storage-policy defaults** — **implemented (2026-12-19).** Hard links fail
    on app-private storage and on FUSE `/sdcard`; `O_TMPFILE` fails on FUSE.
    `link2symlink` is now an adaptive default: `linkat` is attempted natively
    first and only `EACCES`/`EPERM` falls back to the hidden symlink encoding;
    `--no-link2symlink` restores strict native-only behavior. `O_TMPFILE`
    callers must still fall back to named temp files. Risk: low. Test: guest
    `ln` and `mktemp --tmpdir` on a `/sdcard` bind with and without
    `--no-link2symlink`.

11. **Phantom process killer** (runtime, outside the binary). Guest fan-out
    above 32 app children is killed with signal 9 on Android 12+. No code fix;
    document the `adb` opt-out and keep build parallelism modest. Test: spawn
    40 guest `sleep`s and observe signal 9.

12. **memfd_create + execveat** — **probe + fallback implemented (2026-12-19).**
    `tests/envs/kernel_probe.c` now creates a sealed memfd containing a minimal
    static AArch64 ELF, forks, and executes it with `execveat(AT_EMPTY_PATH)`;
    the child exit code carries `100 + errno` on failure. Measured on the
    reference device: native `memfd_exec errno=13`, guests `memfd_exec ok`.
    `execveat(AT_EMPTY_PATH)` for an ELF descriptor no longer requires
    `/proc/self/fd/<N>` `readlinkat` success: the loader duplicates the
    descriptor and maps the ELF from the fd (falling back to path resolution
    only for non-ELF descriptors or readable regular files). Risk: low for
    existing `fexecve` users; non-ELF/script fd payloads still use the
    pathname fallback. Test: probe `memfd_create` + `F_ADD_SEALS` +
    `execveat(AT_EMPTY_PATH)` on each target device, plus
    `tests/compat_matrix.sh`.

## Android seccomp policy matrix (API level)

Measured only on the reference device (kernel 5.4.147, Android 13/API 33);
other columns are the documented app-seccomp policy, not runtime-verified.
`fastproot` must keep working when the host answers `ENOSYS`/`EPERM` for any
listed call; the loader probes each one and only uses the fallback path.

| Syscall | API 28 | API 31 | API 34 | fastproot handling |
|---|---|---|---|---|
| `clone3` | ENOSYS | blocked (kernel/app) | blocked | fail-closed `ENOSYS`; guest/libc retries `clone` |
| `rseq` | ENOSYS | ENOSYS | allowed (kernel 5.10+) | fail-closed `ENOSYS`; guest falls back to plain `|=` |
| `openat2` | ENOSYS | ENOSYS | ENOSYS | emulated; `resolve=0` → host `openat2` if present, else `openat`; runtime `ENOSYS` also retries `openat` (`CACHED` cannot be enforced on the fallback) |
| `faccessat2` | ENOSYS | ENOSYS | ENOSYS | validated legacy `faccessat` fallback incl. `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`/`O_PATH`; runtime `ENOSYS` retries it |
| `fchmodat2` | ENOSYS | ENOSYS | ENOSYS | validated legacy `fchmodat`/`fchmod` fallback incl. `AT_SYMLINK_NOFOLLOW`/`AT_EMPTY_PATH`/`O_PATH`; runtime `ENOSYS` retries it |
| `renameat2` | ENOSYS | ENOSYS | ENOSYS | plain `flags=0` retries `renameat` on runtime `ENOSYS`; `NOREPLACE`/`EXCHANGE`/`WHITEOUT` fail closed with `ENOSYS` |
| `futex_waitv` | ENOSYS | ENOSYS | ENOSYS | fail-closed `ENOSYS` |
| `memfd_create` | allowed | allowed | allowed | used by the proc bridge |
| `fanotify_mark` / `open_tree` / `*_mount` | ENOSYS/EPERM | ENOSYS/EPERM | ENOSYS/EPERM | fail-closed `ENOSYS` |
| `/proc/{stat,loadavg,uptime}` | SELinux EACCES | EACCES | EACCES | synthesized (`--fake-proc-stat=on`) |

Policy rows marked blocked must never be unblocked by the runtime: the probe
result is cached in the loader and the fail-closed table answers `ENOSYS`
without retrying.
