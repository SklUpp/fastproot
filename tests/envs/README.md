# Environment roots

`roots/<name>` holds extracted rootfs images used by the test suites. They are
gitignored; `prepare_envs.sh` recreates them.

| name              | distro            | libc  | package manager |
|-------------------|-------------------|-------|-----------------|
| debian-trixie     | Debian 13 trixie  | glibc | apt             |
| ubuntu-questing   | Ubuntu questing   | glibc | apt             |
| alpine            | Alpine 3.21       | musl  | apk             |
| archlinux         | Arch Linux        | glibc | pacman          |
| fedora            | Fedora            | glibc | dnf             |
| opensuse          | openSUSE          | glibc | zypper          |
| void              | Void Linux        | musl  | xbps            |

`prepare_envs.sh --list` is the source of managed names. Distro identity,
package manager and libc are detected from `etc/os-release`, the executable
package manager, and the loader path; suites do not branch on root names.
Provisioning installs a shared core plus optional language/runtime packages;
optional package failures are non-fatal and produce `SKIP`, not `FAIL`.

Scripts: `tests/tools_matrix.sh` (tool matrix), `tests/chains.sh`
(program pipelines/chains), `tests/perf_matrix.sh` (proot comparison),
`tests/run_all.sh` (everything).
