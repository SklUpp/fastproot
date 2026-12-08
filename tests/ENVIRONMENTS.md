# Test environments

Guest rootfs images and the suites that run inside them. One shared helper
(`tests/lib.sh`) defines the invocation profile; every matrix script sources it.

```
tests/
  lib.sh                 shared helpers, FP/ENVROOT/PROOT defaults, binds
  run_all.sh             orchestrator (all suites or --scripts-only)
  run_tests.sh           legacy syscall/ELF suite
  golden_suite.sh        legacy golden/edge-case suite
  tools_matrix.sh        native tool matrix  [--all] [roots...]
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

A root is considered usable when it has an `etc/` marker (`/etc/alpine-release`,
`/etc/debian_version`) and an executable `/bin/sh` (via `busybox` on Alpine).
`fp_distro` only classifies `alpine` and `debian`; anything else is `unknown`.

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
- **Cache order** for `debian-trixie` / `ubuntu-questing`:
  `$PREFIX/var/lib/proot-distro/dlcache/<name>-aarch64-pd-v4.37.0.tar.xz`,
  then `$FP_ENVS_CACHE/<same file>`, then download from
  `https://github.com/termux/proot-distro/releases/download/v4.37.0/<file>`.
- **Alpine** is `alpine-minirootfs-3.21.3-aarch64.tar.gz` from
  `https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/`.
- **Extraction** uses `--strip-components=1` for proot-distro tars (their top
  directory is the distro name) and `0` for the Alpine minirootfs. Extraction
  goes to `roots/.<name>.extract.<pid>` and is moved into place only on success.
- **Existing but invalid** root: the script refuses unless `--force`; `--force`
  renames the old tree to `roots/<name>.old.<epoch>` and extracts fresh.
- **`--check` exit code** is 1 when any managed root is missing, so
  `run_all.sh --prepare` aborts before running suites. Tool gaps are reported
  but do not fail `--check`.
- **`--install`** runs through the guest binary:
  - Debian/Ubuntu: `apt-get update && apt-get install -y --no-install-recommends`
  - Alpine: `apk update && apk add --no-cache`
  - Package sets: `DEB_PKGS` / `ALP_PKGS` in `prepare_envs.sh`
    (`build-essential|build-base`, curl, wget, openssl, rsync, openssh-client,
    vim, file, strace, procps, util-linux, sqlite3 (+lua5.4 on Alpine), perl,
    git, python3, xz, zstd, gawk, tzdata).
- `--check` probes representative binaries (`PROBE_BINS`); `vim.tiny` counts as
  missing `vim`, so Debian reports `vim` until `--install` runs.

Approximate on-disk sizes: Debian 1.1 G, Ubuntu 0.5 G, Alpine 0.4 G, plus
archives in the cache. Ensure several GB free before first provisioning.

## How suites select roots

Each suite takes an optional explicit root list; with none it uses its default:

| suite              | default roots                                    | explicit argument     |
|--------------------|--------------------------------------------------|-----------------------|
| `tools_matrix.sh`  | every directory under `$ENVROOT`                 | `tools_matrix.sh [--all] ROOT...` |
| `chains.sh`        | every directory under `$ENVROOT`                 | `chains.sh ROOT...`   |
| `perf_matrix.sh`   | `$ENVROOT/debian-trixie`, `$ENVROOT/alpine`; if neither exists, every directory | `perf_matrix.sh [--runs N] ROOT...` |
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
3. Run `tools_matrix.sh` / `chains.sh` with that path; they pick it up
   automatically when no arguments are given.
4. Add a row to `tests/envs/README.md`.

`perf_matrix.sh` does **not** auto-include new roots in its default set; pass
the path explicitly (or add it to the default loop). Roots not based on
`/etc/debian_version` or `/etc/alpine-release` are classified `unknown` by
`fp_distro`.

### Managed distro (provisioned by `prepare_envs.sh`)

1. Pick a name and archive. For proot-distro assets the URL pattern is
   `.../releases/download/<pd-version>/<name>-aarch64-pd-<pd-version>.tar.xz`.
2. Extend `prepare_envs.sh`:
   - `NAMES=(...)`: append the name.
   - `base_name`, `url_for`: archive basename/URL (defaults already match the
     proot-distro pattern, so only custom naming needs a branch).
   - `strip_for`: `1` for proot-distro tars, `0` when the archive has `etc/`
     at its root (e.g. Alpine minirootfs).
   - `root_ready`: the marker that proves extraction finished.
   - `install_tools`: add a package branch when the package manager is neither
     apt nor apk. Without that, `unknown` distros fall through to the apt path.
   - `DEB_PKGS` / `ALP_PKGS` or a new package list.
3. Optionally add the root to `perf_matrix.sh`'s default list if it belongs in
   the performance baseline.
4. Run `prepare_envs.sh --check` (should report missing), then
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
