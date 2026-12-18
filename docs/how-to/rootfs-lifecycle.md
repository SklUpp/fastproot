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
scripts/fp-rootfs remove debian --yes       # moves to .removed-*; no deletion
```

`install NAME URL` accepts an explicit archive; otherwise a proot-distro
release asset is used (`FP_PD_VER`, default `v4.29.0`, with a `v4.29.0`
fallback). Alpine uses the official minirootfs. `--force` replaces an existing
tree after moving the old one to `NAME.old.<epoch>`.

Launch options for `login`/`run`:

- `--shared-tmp` bind the host temp directory at `/tmp`;
- `--termux-home` bind `$HOME` at `/root`;
- `--ephemeral` use fastproot's native temporary snapshot for this launch and
  discard it on exit (`FICLONE`/`copy_file_range` acceleration when available;
  not a kernel overlay); `--diff` prints a relative A/D/M summary;
- `--isolated` is accepted but only changes bind policy: Android has no
  unprivileged mount namespaces, so this is not a security jail.

`backup` excludes `/dev`, `/proc` and `/sys`; `restore` extracts into a staging
directory and keeps the previous tree as `NAME.old.<epoch>`. `doctor` runs the
same preflight as `fastproot --doctor`, including rootfs shell, loader,
seccomp/gate probe and feature table.

The lifecycle ideas (not code) are inspired by proot-distro (GPL-2.0) and
uProot (MPL-2.0). Namespaces are intentionally not used.
