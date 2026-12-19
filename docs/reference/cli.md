# CLI reference

`fastproot [OPTIONS] [--] PROGRAM [ARGS...]` запускает `PROGRAM` внутри
выбранного rootfs. Без `-r` используется `/`. Полная справка текущей сборки:
`fastproot --help`.

## Опции

- **Rootfs и файлы:** `-r, --rootfs=PATH`; `-b, --bind=HOST[:GUEST[:ro]]`; `-w, --pwd=PATH` / `--cwd=PATH`; `--umask=MODE`.
- **Идентичность и окружение:** `-0, --root-id`; `-i, --change-id=UID[:GID]`; `-k, --kernel-release=REL`; `--clean-env`; `--fake-proc-stat=on|off`; `--distro=NAME`.
- **Hardlink:** `-L, --link2symlink` (адаптивный fallback, включён по умолчанию); `--no-link2symlink` (только настоящие hardlink'и).
- **Совместимость proot-distro:** `--kill-on-exit`; `--no-kill-on-exit`; `--sysvipc`; `--no-sysvipc`; `--ashmem-memfd`; `--shared-tmp`; `-p`.
- **Загрузка и перехват:** `--loader=PATH`; `--preload=PATH`; `--no-svc-patch`; `--no-preload`; `--no-android-compat`; `--isolate-abstract-sockets`; `--share-abstract-sockets`; `--track-close`.
- **Снимки и overlay:** `--ephemeral`; `--upper=DIR`; `--overlay=DIR`; `--diff`.
- **Проверка и диагностика:** `--probe`; `--doctor`; `--diag=json`; `-v, --verbose`; `-h, --help`; `--version`.

`-b` можно повторять; `:ro` монтирует путь только для чтения (`EROFS`).
Явный `-b` приоритетнее автоматических путей `android_compat`: `/dev/*`,
`/proc/*`, `/linkerconfig/ld.config.txt` и `/etc/resolv.conf` создаются, если
явного bind нет. `--no-android-compat` отключает эти заглушки.

`--distro=NAME` использует rootfs и значения по умолчанию установленного
`proot-distro` гостя. `--ephemeral` и `--upper` взаимоисключающи; `--diff` работает только
после одного из них. `--overlay` требует явного `-r` и несовместим с
`--ephemeral`, `--upper` и `--diff`: чтение идёт из нижнего слоя, запись
копирует объект вверх, удаления создают whiteout'ы в `.fp-wh`.

`--ephemeral` делает временную полную копию rootfs на запуск и удаляет её
после выхода; `--upper` использует постоянный каталог полной копии rootfs,
инициализируя его из `-r` при отсутствии; `--diff` печатает различия
`A`/`D`/`M`. `--overlay` — userspace copy-up, а не kernel overlay.

`--kill-on-exit` включает subreaper для фоновых потомков; `--no-kill-on-exit`
возвращает обычное поведение. `--track-close` включает перехват `close(2)` и
инвалидацию кэша fd ценой замедления. `--probe` печатает JSON проверки
окружения, `--doctor` — человекочитаемый отчёт по rootfs и runtime.

### Совместимость proot-distro

- `--kill-on-exit` и `--no-kill-on-exit` управляют временем жизни фоновых потомков.
- `--sysvipc`, `--no-sysvipc`, `--ashmem-memfd`, `--shared-tmp` и `-p` принимаются для совместимости с `proot-distro`, но не включают SysV IPC и не привязывают `/tmp` напрямую; `scripts/fp-rootfs` реализует `--shared-tmp` через `-b`. Подробнее — [ADR 0006](../adr/0006-no-sysv-ipc.md).

## Переменные окружения

| Переменная | Назначение |
|---|---|
| `FASTPROOT_LOADER` | Путь к `fastproot-loader` или `libfastproot_loader.so` |
| `FASTPROOT_PRELOAD` | Путь к `libfp_preload.so` |
| `FP_TMP_DIR` | Каталог для приватного runtime-каталога `.fp-rt-*`, SHM, снимков и overlay |
| `FP_DNS` | DNS-серверы для автоматического `/etc/resolv.conf` гостя (вместо `FP_RESOLV_CONF`) |
| `FP_RESOLV_CONF` | Путь к исходному `resolv.conf` для гостевого `/etc/resolv.conf` |
| `FASTPROOT_DEBUG=1` | Подробный отладочный вывод лаунчера |
| `FASTPROOT_DIAG_FILE` | Файл для JSON-диагностики (`--diag=json`) |
| `FP_ROOTFS_DIR` | Каталог rootfs для `scripts/fp-rootfs` |
| `FP_PD_VER` | Версия релиза `proot-distro` для `scripts/fp-rootfs install` |
| `PD_PROOT_BIN` | Запускаемый `fastproot` при использовании через `proot-distro` |

Runtime-каталог `.fp-rt-*` создаётся внутри `FP_TMP_DIR` или ближайшего
подходящего каталога и не попадает в rootfs. Он удаляется при штатном
выходе, сохраняется для живых фоновых потомков и удаляется при следующем
запуске, если не используется дольше 5 секунд. Для `proot-distro` флаги
`--sysvipc` и `--shared-tmp` остаются no-op (см. ADR 0006).
