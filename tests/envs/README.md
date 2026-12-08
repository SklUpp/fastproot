# Environment roots

`roots/<name>` holds extracted rootfs images used by the test suites. They are
gitignored; `prepare_envs.sh` recreates them.

| name              | distro            | libc  |
|-------------------|-------------------|-------|
| debian-trixie     | Debian 13 trixie  | glibc |
| ubuntu-questing   | Ubuntu questing   | glibc |
| alpine            | Alpine 3.21       | musl  |

Scripts: `tests/tools_matrix.sh` (tool matrix), `tests/chains.sh`
(program pipelines/chains), `tests/perf_matrix.sh` (proot comparison),
`tests/run_all.sh` (everything).
