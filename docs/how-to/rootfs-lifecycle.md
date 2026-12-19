# Rootfs lifecycle

`scripts/fp-rootfs` is a thin UX layer over `fastproot -r`: catalog, install,
login/run, backup/restore, reset, remove and doctor. Rootfs live in
`$FP_ROOTFS_DIR` (default: `$PREFIX/var/lib/proot-distro/installed-rootfs`), so
`proot-distro` guests and fastproot share the same directory.

```sh
scripts/fp-rootfs list
scripts/fp-rootfs install debian            # alias -> debian-trixie
scripts/fp-rootfs login debian
scripts/fp-rootfs run debian -- /bin/sh -c 'uname -m'
scripts/fp-rootfs doctor debian
scripts/fp-rootfs backup debian debian.tar.gz
scripts/fp-rootfs restore debian debian.tar.gz
scripts/fp-rootfs rename debian debian-test # destination must not exist; locks both names
scripts/fp-rootfs copy ./config debian:/etc/config   # recursive host<->rootfs copy
scripts/fp-rootfs sync --checksum ./src debian:/src  # only differing files
scripts/fp-rootfs ps [debian]               # active fastproot sessions
scripts/fp-rootfs kill PID [SIGNAL]         # verified fastproot session only
scripts/fp-rootfs remove debian --yes       # moves to .removed-*; no deletion
```

`install NAME URL` accepts an explicit archive (gzip, xz, bzip2 or zstd
compression, detected from the archive content; backup honors the requested
`.tar.gz`/`.tar.xz`/`.tar.bz2`/`.tar.zst`, other names are uncompressed
`.tar`); otherwise a proot-distro
release asset is used (`FP_PD_VER`, default `v4.29.0`, with a `v4.29.0`
fallback). Alpine uses the official minirootfs. `--force` replaces an existing
tree after moving the old one to `NAME.old.<epoch>`.

Launch options for `login`/`run`:

- `--shared-tmp` bind the host temp directory at `/tmp` (implemented by
  `scripts/fp-rootfs` as a `-b` bind; direct `fastproot --shared-tmp` is
  accepted only as a compatibility no-op);
- `--termux-home` (alias `--shared-home`) bind `$HOME` at `/root`;
- `--ephemeral` use fastproot's native temporary snapshot for this launch and
  discard it on exit (`FICLONE`/`copy_file_range` acceleration when available;
  not a kernel overlay); `--diff` prints a relative A/D/M summary;
- `--isolated` keep only the baseline `/dev`, `/proc`, `/sys` binds; omit
  automatic `/system`, `/apex`, `/vendor` binds and shared paths unless
  explicitly requested; virtual Android compatibility stubs remain enabled;
- `--minimal` enable the isolated bind profile and also pass
  `--no-android-compat --fake-proc-stat=off` (no `/linkerconfig`, `/dev`, `/proc`
  or `/etc/resolv.conf` stubs; `-L` stays enabled).

`--isolated` and `--minimal` are mutually exclusive. Explicit `--shared-tmp`
and `--shared-home`/`--termux-home` take priority over either profile in any
argument order. Android has no unprivileged mount namespaces here, so profiles
change bind/compat policy only and are not a security jail. `tests/fp_rootfs.sh`
checks the default/isolated/minimal matrix, sharing precedence and native
ephemeral/diff delegation.

`backup` excludes `/dev`, `/proc` and `/sys`; `restore` extracts into a staging
directory and keeps the previous tree as `NAME.old.<epoch>.<pid>.<n>` using an
atomic `mv -T` reservation so concurrent or same-second restores cannot nest one
rootfs inside another. `install` and `restore` validate archive member names
before extraction: absolute paths and `..` are rejected, hardlink targets must
stay inside the archive, escaping relative symlink targets are rejected, and no
member may descend through a symlink created by the same archive (absolute
symlinks remain supported because they resolve against the guest rootfs).
Failed operations remove their `.install.*`, `.download.*` and `.restore.*`
staging paths instead of leaving partial trees behind. `doctor` runs the same
preflight as `fastproot --doctor`, including rootfs shell, loader,
seccomp/gate probe and feature table.

The lifecycle ideas (not code) are inspired by proot-distro (GPL-3.0-or-later) and
uProot (MPL-2.0). Namespaces are intentionally not used.
