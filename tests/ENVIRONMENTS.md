# Test environments

Guest rootfs images and the suites that run inside them. One shared helper
(`tests/lib.sh`) defines the invocation profile; every matrix script sources it.

```
tests/
  lib.sh                 shared helpers, FP/ENVROOT/PROOT defaults, binds
  run_all.sh             orchestrator (all suites or --scripts-only)
  run_tests.sh           legacy syscall/ELF suite
  fallback_runtime.sh    guest seccomp ENOSYS/EPERM -> runtime fallback validation, safe memfd copies when process_vm_* is denied
  compat_matrix.sh       ftruncate RO, removed cwd, openat2 scope, memfd execveat
  golden_suite.sh        legacy golden/edge-case suite
  android_corpus.sh      Android/bionic host cases (skips on non-Android)
  tools_matrix.sh        native tool matrix  [--all] [roots...]
  workloads_matrix.sh    capability-gated universal workloads: POSIX shell, self-build, large-dir pagination, snapshot+diff combos, optional tool groups  [roots...]
  security_path.sh       consolidated path-escape matrix (svc + --no-svc-patch)
  parallel_cache.sh      svc-cache creation race (N concurrent first runs)
  exit_contract.sh       exit codes / signals / `--` contract
  fuzz_args.sh           argument-level syscall oracle (openat/renameat2/statx/...)
  deep.sh                threads, deep paths, sockets, mmap, locks, exec ladders
  chains.sh              pipelines / program chains     [roots...]
  perf_matrix.sh         proot vs fastproot timings      [--runs N] [roots...]
  envs/
    prepare_envs.sh      idempotent rootfs provisioning (--check/--install/--force/--only NAME)
    README.md            short root table
    .gitignore           ignores roots/ and cache/
    roots/<name>/        extracted rootfs (gitignored)
    cache/               downloaded archives (gitignored, created on demand)
```

## Invocation profile

`lib.sh` runs every guest command as:

```
bin/fastproot --clean-env -0 -L -k 6.6.0-fastproot -r ROOT \
  -b /dev -b /proc -b /sys [-b /system] [-b /apex] [-b /vendor] CMD...
```

The panels under `/system`, `/apex`, `/vendor` are bound only when present on
the host. `fp_sh` adds a distro-style `PATH`:

```
/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
```

A root is considered usable when it has `etc/os-release` (or a distro marker
such as `/etc/alpine-release`) and an executable `/bin/sh`. `fp_distro` reads
`ID=` from `os-release`; `fp_libc` detects glibc/musl/bionic from the loader
path; `fp_pkg` detects apt/apk/pacman/dnf/zypper/xbps. Suites branch on these
capabilities, not on root names.

Environment overrides used by all scripts:

| variable        | default                          | purpose                          |
|-----------------|----------------------------------|----------------------------------|
| `FP`            | `<repo>/bin/fastproot`           | binary under test                |
| `ENVROOT`       | `<repo>/tests/envs/roots`        | rootfs search directory          |
| `PROOT`         | `command -v proot`               | baseline for `perf_matrix.sh`    |
| `PROOT_TMP_DIR` | `$PREFIX/tmp`                    | proot temp dir on Termux         |
| `FP_ENVS_CACHE` | `<repo>/tests/envs/cache`        | archive download cache           |
| `FP_OFFLINE`    | `0`                              | `1` suppresses the network probe |
| `FP_SKIP_DEFAULT`| `0`                             | `1` = `run_all.sh --scripts-only`|

## Provisioning

```
tests/envs/prepare_envs.sh            # extract missing roots, then report
tests/envs/prepare_envs.sh --check    # report only: no download, no extract
tests/envs/prepare_envs.sh --install  # ensure roots, then apt/apk tool set
tests/envs/prepare_envs.sh --force    # replace a bad root, keep <root>.old.<ts>
tests/envs/prepare_envs.sh --only NAME # restrict every mode to one root (CI)
```

Behaviour:

- **Idempotent.** A root whose marker is already present is left untouched.
- **Managed roots:** `prepare_envs.sh --list` (Debian trixie, Ubuntu questing,
  Alpine 3.21, Arch Linux, Fedora, openSUSE, Void). New names are added there;
  suites consume the same list through `fp_default_roots`.
- **Cache order** for proot-distro assets: `$PREFIX/var/lib/proot-distro/dlcache/`,
  then `$FP_ENVS_CACHE`, then the pinned release URL, then a known-good
  fallback tag. Alpine uses the official minirootfs.
- **Extraction** uses `--strip-components=1` for proot-distro tars (their top
  directory is the distro name) and `0` for the Alpine minirootfs. It runs as
  the current user (never `sudo`) and excludes `dev/*` when non-root, because
  the guest binds `/dev`; extraction goes to `roots/.<name>.extract.XXXXXX`
  and is moved into place only on success. The root directory is left
  owner-writable after provisioning so suites can create their shared work
  directories.
- **Existing but invalid** root: the script refuses unless `--force`; `--force`
  renames the old tree to `roots/<name>.old.<epoch>` and extracts fresh.
- **`--check` exit code** is 1 when a core root (Debian/Ubuntu/Alpine) is
  missing, or when a root explicitly selected with `--only` is missing, so
  `run_all.sh --prepare` aborts before running suites. Extra distros
  (Arch/Fedora/openSUSE/Void) are reported but do not gate unless requested.
  Tool gaps are reported but do not fail `--check`.
- **`--install`** chooses the package manager by capability:
  `apt-get`/`apk`/`pacman`/`dnf`/`zypper`/`xbps-install`. It installs a core
  set, then optional toolchains/runtimes one package at a time; optional
  failures are non-fatal and show up as `SKIP`. Core sets include compilers,
  curl/wget, OpenSSL, rsync, OpenSSH, vim, file, strace, procps, util-linux,
  sqlite, perl, git, Python, xz, zstd, gawk, tzdata; optional sets add clang,
  lld, cmake, ninja, gdb, Node/npm, Go, Rust/cargo, JDK, Ruby, PHP, pkg-config,
  autotools, bison/flex, meson, tmux, patchelf.
- `--check` probes representative binaries (`PROBE_BINS`); `vim.tiny` counts as
  missing `vim`, so Debian reports `vim` until `--install` runs.

Approximate on-disk sizes: Debian 1.1 G, Ubuntu 0.5 G, Alpine 0.4 G, Arch/Fedora/openSUSE/Void 0.5–1.5 G, plus
archives in the cache. Ensure several GB free before first provisioning.

## How suites select roots

Each suite takes an optional explicit root list; with none it uses its default:

| suite              | default roots                                    | explicit argument     |
|--------------------|--------------------------------------------------|-----------------------|
| `tools_matrix.sh`  | managed roots from `prepare_envs.sh --list`      | `tools_matrix.sh [--all] ROOT...` |
| `chains.sh`        | every directory under `$ENVROOT`                 | `chains.sh ROOT...`   |
| `deep.sh`          | every directory under `$ENVROOT`                 | `deep.sh ROOT...`     |
| `perf_matrix.sh`   | first glibc + first musl managed root; fallback all | `perf_matrix.sh [--runs N] ROOT...` |
| `run_all.sh`       | no root arguments; suites use their defaults      | n/a                   |

Notes:

- Scripts `cd` into `tests/` before sourcing `lib.sh`, so pass **absolute**
  paths (or paths relative to the repo root only where the script absolutises
  them; `perf_matrix.sh` does, `tools_matrix.sh`/`chains.sh` do not).
- Directories without an `etc/` marker are skipped with a message.
- Per-root tool availability comes from `fp_load_bins` (one guest process per
  root); missing binaries make the corresponding checks `SKIP`, not `FAIL`.
- `perf_matrix.sh` gates only pathological ratios (`fastproot > 1.5x proot`).
  On Termux it clears `LD_PRELOAD`/`LD_LIBRARY_PATH` for both sides: the
  `termux-exec` preload otherwise makes proot `execve` guest binaries fail with
  ENOENT. If proot is missing or cannot start the root, the baseline prints
  `n/a` once and gate rows become `SKIP`.

## Adding a rootfs / distro

### Ad-hoc root (no script changes)

1. Extract a rootfs into `tests/envs/roots/<name>/` so it contains `etc/`,
   `bin/`, `usr/` at the top level (strip the archive's leading directory).
2. Confirm it runs: `bin/fastproot --clean-env -0 -L -k 6.6.0-fastproot \
   -r tests/envs/roots/<name> -b /dev -b /proc -b /sys /bin/sh -c 'echo ok'`.
3. Run `tools_matrix.sh` / `chains.sh` with that path explicitly; ad-hoc roots
   are not in `prepare_envs.sh --list`, so `tools_matrix.sh` does not pick them
   up by default. `chains.sh`/`deep.sh` still scan every directory.
4. Add a row to `tests/envs/README.md`.

`perf_matrix.sh` defaults to the first glibc and first musl managed root; pass
an ad-hoc root explicitly. `fp_distro` reads `ID=` from `etc/os-release`;
`fp_libc` and `fp_pkg` detect the rest, so no name-specific branch is needed.

### Managed distro (provisioned by `prepare_envs.sh`)

1. Pick a name and archive. For proot-distro assets the URL pattern is
   `.../releases/download/<pd-version>/<name>-aarch64-pd-<pd-version>.tar.xz`.
2. Extend `prepare_envs.sh`:
   - `NAMES=(...)`: append the name; this automatically feeds
     `tools_matrix.sh`/`perf_matrix.sh` through `--list`.
   - `base_name`, `url_for`, `alt_url_for`: archive basename/URL/fallback.
     The default pattern covers proot-distro assets.
   - `strip_for`: `1` for proot-distro tars, `0` when the archive has `etc/`
     at its root (e.g. Alpine minirootfs).
   - `root_ready` is generic (`etc/os-release` or Alpine marker).
   - `install_tools` dispatches on `fp_pkg`; add a package set
     (`*_PKGS`/`*_OPT`) only when the manager is not already covered.
3. Run `prepare_envs.sh --check` (should report missing), then
   `prepare_envs.sh` to fetch/extract, then `--install` for the tool set.

### Verifying a root

```
tests/envs/prepare_envs.sh --check
tests/tools_matrix.sh tests/envs/roots/<name>
tests/chains.sh tests/envs/roots/<name>
tests/perf_matrix.sh --runs 1 tests/envs/roots/<name>
tests/run_all.sh --scripts-only
```

`run_all.sh --scripts-only` runs `tools_matrix` (no network checks), `chains`,
and `perf_matrix`; the default run also executes the legacy suites and
`tools_matrix --all`, aborting on the first failing suite.
