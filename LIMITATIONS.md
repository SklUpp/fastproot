# Known limitations

Everything below is a deliberate, documented boundary. Items marked *fixed*
used to fail and now work; the rest are open.

| Area | Behaviour | Workaround / status |
|---|---|---|
| Android seccomp | `rseq`, `set_robust_list`, `get_robust_list`, `futex_waitv`, `clone3`, `open_tree`, `*_mount`, `setuid`/`setgid`(real) return `ENOSYS`/`EPERM` on the host | Emulated or passed through where safe; Go/glibc work via Tier A/C |
| Android SELinux | `/proc/uptime`, `/proc/stat`, `/proc/loadavg`, `NETLINK_AUDIT` denied to app uids **natively** | `NETLINK_AUDIT` answers `EPROTONOSUPPORT` (shadow-utils/libaudit treat it as "no audit"); the three proc files are synthesized by the runtime open/stat/access hooks for every guest tier (static, bionic, glibc/musl) when `--fake-proc-stat=on` (default); `--fake-proc-stat=off` restores native `EACCES`. `-b SRC:GUEST:ro` enforces EROFS for path mutations; `fchmod`/`fchownat(AT_EMPTY_PATH)`/`utimensat(fd)` are checked fail-closed: an inode opened through a read-only bind (or whose fd path is reachable through *any* read-only bind) answers `EROFS` for metadata changes, even through a writable alias. The inode set holds 256 distinct entries, never evicts a live one, and on overflow denies all fd metadata changes until exec. Inode-number reuse can therefore reject an unrelated file until the next exec. The inode set is per-process: a descriptor passed via `SCM_RIGHTS` to a process that never saw the read-only open is judged by its current pathname only, so renaming the file through a writable alias before passing it can evade the check. Direct `fchown` and `ftruncate` on an already-open fd are not checked |
| Hardlinks | App storage rejects real `link()` with `EACCES` | `-L/--link2symlink` emulates via hidden `.fp.l2s.*`; `st_nlink` is reported as `2`, so `find -links N`, `tar` hardlink detection and `cp -a` pruning see a two-link file even after the peer is removed |
| `memfd_create` + `execveat(AT_EMPTY_PATH)` | `execveat` returns `ENOENT` | Not emulated; used by some runtimes (`dotnet`, `bun`) for tooling |
| Shebang `$0` through `execveat` | dirfd/`AT_EMPTY_PATH` scripts get the resolved guest path; under `-L` this can be a `/.fp.l2s.<pid>.<seq>` name | Direct `execve` keeps the native spelling; the descriptor-spelling variant destabilised `gcc`/`collect2` (7/20 vs 0/20) and needs a fixed implementation plus a gcc gate |
| `getcwd()` after `rmdir(cwd)` | Cached guest cwd is returned (kernel would return `ENOENT`) | Cosmetic |
| `recvfrom` on `AF_UNIX` | Socket bound in a host path longer than 108 bytes cannot be reached | Bind inside the guest (normal case works) |
| Abstract `AF_UNIX` | Names are passed through untagged, so a guest abstract socket shares the host namespace | Use pathname sockets (`/tmp/...`) when isolation from the host matters; tagging would break X11/Steam abstract endpoints |
| SysV IPC | `shmget`/`semget`/`msgget` are killed by the platform seccomp filter (`SECCOMP_RET_KILL`), which a stacked filter cannot override | Unreachable without a ptrace tracer; use file-backed shared memory or pipes. `/dev/shm` is virtualized |
| In-guest debuggers | A guest debugger (`gdb`, `lldb`) uses `ptrace`, so the kernel delivers the runtime's `SECCOMP_RET_TRAP` `SIGSYS` to the debugger instead of the in-process handler | Debug on the host or with `--nosvc` only when host syscall numbers match; a guest `gdb` cannot step a trap-patched image |
| JDK 21 `ProcessBuilder` | The default `posix_spawn` path initializes its logger after spawning; that lazy `libnio` load can fail to resolve JNI under the translated loader | Use `-Djdk.lang.Process.launchMechanism=vfork` (or `fork`); the matrix runs the spawn fixture that way |
| `/proc/self/maps`, `/proc/self/status` | Not synthesized; the kernel view shows the loader mappings | Read them for diagnostics only; identity files (`cmdline`, `environ`, `auxv`, `mounts`) are synthesized |
| Coverage | `llvm-cov` gate covers the unit layer only | Launcher installs seccomp and the freestanding loader/preload cannot link `libclang_rt`; golden exercises them unsanitized |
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
