# Environment roots

`roots/<name>/` — распакованные rootfs для тестов. Каталог в `.gitignore`;
восстанавливается `prepare_envs.sh`.

| имя | дистрибутив | libc | пакеты |
|---|---|---|---|
| `debian-trixie` | Debian 13 trixie | glibc | apt |
| `ubuntu-questing` | Ubuntu questing | glibc | apt |
| `alpine` | Alpine 3.21 | musl | apk |
| `archlinux` | Arch Linux | glibc | pacman |
| `fedora` | Fedora | glibc | dnf |
| `opensuse` | openSUSE | glibc | zypper |
| `void` | Void Linux | musl | xbps |

Источник имён — `prepare_envs.sh --list`. Тип libc, дистрибутив и пакетный
менеджер определяются по rootfs; скрипты не ветвятся по имени. `--install`
ставит общий набор; отсутствующие опциональные инструменты дают `SKIP`.

Основные скрипты: `tools_matrix.sh`, `chains.sh`, `perf_matrix.sh`,
`workloads_matrix.sh`, `run_all.sh`; подробнее — [`../ENVIRONMENTS.md`](../ENVIRONMENTS.md).
