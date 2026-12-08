# Known limitations

Everything below is a deliberate, documented boundary. Items marked *fixed*
used to fail and now work; the rest are open.

| Area | Behaviour | Workaround / status |
|---|---|---|
| Android seccomp | `rseq`, `set_robust_list`, `get_robust_list`, `futex_waitv`, `clone3`, `open_tree`, `*_mount`, `setuid`/`setgid`(real) return `ENOSYS`/`EPERM` on the host | Emulated or passed through where safe; Go/glibc work via Tier A/C |
| Android SELinux | `/proc/uptime`, `/proc/stat`, `/proc/loadavg`, `NETLINK_AUDIT` denied to app uids **natively** | `socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT)` is substituted with `NETLINK_ROUTE`; `uptime` cannot work and fails the same way without fastproot (*fixed for account tools*) |
| Hardlinks | App storage rejects real `link()` with `EACCES` | `-L/--link2symlink` emulates via hidden `.fp.l2s.*`; `st_nlink` is reported as `2`, so `find -links N`, `tar` hardlink detection and `cp -a` pruning see a two-link file even after the peer is removed |
| Nested `execve` inside the virtual chroot | Returns `EFAULT` on non-Android hosts (observed Ubuntu arm64 6.x) where native `chroot` is not usable and the translation runs under a plain seccomp trap; Android (svc-patch path) works | CI sets `FP_SKIP_CHROOT_EXEC=1` for this sub-case; root cause under investigation |
| `memfd_create` + `execveat(AT_EMPTY_PATH)` | `execveat` returns `ENOENT` | Not emulated; used by some runtimes (`dotnet`, `bun`) for tooling |
| Shebang `$0` through `execveat` | dirfd/`AT_EMPTY_PATH` scripts get the resolved guest path; under `-L` this can be a `/.fp.l2s.<pid>.<seq>` name | Direct `execve` keeps the native spelling; the descriptor-spelling variant destabilised `gcc`/`collect2` (7/20 vs 0/20) and needs a fixed implementation plus a gcc gate |
| `getcwd()` after `rmdir(cwd)` | Cached guest cwd is returned (kernel would return `ENOENT`) | Cosmetic |
| `recvfrom` on `AF_UNIX` | Socket bound in a host path longer than 108 bytes cannot be reached | Bind inside the guest (normal case works) |
| `openat2` | `resolve` flags other than `0` return `ENOSYS` | Re-issued as `openat` |
| svc patching | At most 8192 `svc #0` sites per exec image; one warning on overflow; cache header is self-describing (invariant 24 B + used offsets only, ~176 B for ld-linux vs 16 KiB before) | Trailing sites still work via `SIGSYS` (slower). Configurable only by rebuild |
| execve arguments | 16 KiB pool for argv/envp (~1800 pointers) | Larger environments fail with `E2BIG` |
| `O_TMPFILE` + `linkat` | f2fs/app storage cannot relink an unnamed file | `dpkg`/`apk` paths were verified; some editors/tools may fail |
| `/dev/shm` | Android has none | Virtual `tmp_dir/.fp-shm-*` with `-b` mapping semantics |
| Mount namespaces | `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `mount_setattr` → `ENOSYS` | Use `-b` bind mounts |
| Architectures | `aarch64` only | No `armhf`/`x86_64` loader |
| `vdir` (dirfd) slots | 64 concurrently tracked guest directories | Plenty for normal tools |
| Android 12+ phantom processes | Many concurrent guest children can be killed by the OS | Limit parallelism; run daemons with `--clean-env` and explicit paths |
| `uptime` | Blocked by Android before fastproot is involved | Report as environment limit, not a runtime bug |
