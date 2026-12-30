# Rootfs lifecycle

`scripts/fp-rootfs` — тонкая обвязка над `fastproot -r`: каталог, установка,
запуск, backup/restore, reset, remove и doctor. Rootfs лежат в `$FP_ROOTFS_DIR`
(по умолчанию `$PREFIX/var/lib/proot-distro/installed-rootfs`), поэтому
`proot-distro` и fastproot видят одни и те же гостей.

## Команды

```sh
scripts/fp-rootfs list
scripts/fp-rootfs install debian            # alias -> debian-trixie
scripts/fp-rootfs login debian
scripts/fp-rootfs run debian -- /bin/sh -c 'uname -m'
scripts/fp-rootfs doctor debian
scripts/fp-rootfs backup debian debian.tar.gz
scripts/fp-rootfs restore debian debian.tar.gz
scripts/fp-rootfs rename debian debian-test # destination must not exist; locks both names
scripts/fp-rootfs copy ./config debian:/etc/config
scripts/fp-rootfs sync --checksum ./src debian:/src
scripts/fp-rootfs ps [debian]               # active sessions
scripts/fp-rootfs kill PID [SIGNAL]         # only a verified fastproot session
scripts/fp-rootfs remove debian --yes       # moves to .removed-*; no deletion
```

`install NAME URL` принимает архив (gzip, xz, bzip2, zstd — определяется по
содержимому); без URL берётся релиз `proot-distro` (`FP_PD_VER`, по умолчанию
`v4.29.0`, с fallback). Alpine использует официальный minirootfs. `--force`
удаляет старую копию, перемещая её в `NAME.old.<epoch>`.

Скачанные архивы кэшируются в `${FP_ROOTFS_CACHE_DIR:-$ROOTDIR/.cache/downloads}`:
ключ — `--sha256` либо SHA-256 URL; рядом с `<key>.tarball` лежит sidecar
`<key>.sha256` с хешем содержимого. Повторная установка проверяет хеш
содержимого (и совпадение с `--sha256`, если он задан) до распаковки и
переиспользует запись без сети; повреждённая запись отклоняется. `--offline`
требует попадания в кэш и не запускает загрузку (при промахе — ошибка).

Для официальных URL каталога (Alpine v3.21.3 minirootfs и релизы
`proot-distro` v4.29.0/v4.30.1) встроены SHA-256 пины: без `--sha256` архив
проверяется по пину до распаковки, а кэш ключуется по этому хешу. Приоритет:
явный `--sha256` > встроенный пин > без проверки; явный `--sha256` применяется
к любому фактически скачанному URL, в том числе fallback. Встроенный пин
применяется к каждому эффективному URL: смена `FP_PD_VER` оставляет основной
URL без встроенного пина, но fallback v4.29.0 всё равно проверяется по пину;
для ubuntu основной URL всегда v4.30.1 и не зависит от `FP_PD_VER`. Отключить
встроенные пины можно `FP_ROOTFS_NO_BUILTIN_SHA256=1` — тогда поведение как
раньше (`--sha256` или без проверки).

## Профили запуска

- `--shared-tmp` — bind временного каталога хоста в `/tmp`. Реализован в
  `fp-rootfs` через `-b`; одноимённый флаг `fastproot --shared-tmp` — no-op
  совместимости.
- `--termux-home` (alias `--shared-home`) — bind `$HOME` в `/root`.
- `--ephemeral` — временный snapshot на запуск, удаляется после выхода
  (`FICLONE`/`copy_file_range` как ускорение, не kernel overlay); `--diff`
  печатает `A`/`D`/`M` относительно исходного rootfs.
- `--isolated` — только базовые `/dev`, `/proc`, `/sys`; без автоматических
  `/system`, `/apex`, `/vendor` и shared paths, если не запрошены явно.
- `--minimal` — `--isolated` + `--no-android-compat --fake-proc-stat=off`
  (без `/linkerconfig`, `/dev`, `/proc`, `/etc/resolv.conf` stubs; `-L` включён).

`--isolated` и `--minimal` взаимоисключающи. Явные `--shared-tmp` и
`--shared-home`/`--termux-home` приоритетнее любого профиля. Android не даёт
unprivileged mount namespaces, поэтому профили меняют только bind/compat
политику и не являются security jail. Матрица проверяется `tests/fp_rootfs.sh`.

## Целостность и восстановление

- `backup` исключает `/dev`, `/proc`, `/sys`.
- `restore` распаковывает в staging и сохраняет старую версию как
  `NAME.old.<epoch>.<pid>.<n>` через атомарный `mv -T`, чтобы параллельные или
  одновременные restore не вложили один rootfs в другой.
- `install`/`restore` до распаковки проверяют имена членов архива: абсолютные
  пути и `..` отклоняются, hardlink-цели должны оставаться внутри, выход
  symlink за пределы архива отклоняется, проход через symlink из того же архива
  запрещён. Абсолютные symlink разрешены: они разрешаются относительно guest root.
- Неудачные операции удаляют свои `.install.*`, `.restore.*` и временные
  `.dl.*`/`.side.*` в каталоге кэша; опубликованные записи кэша сохраняются.
- `doctor` повторяет preflight `fastproot --doctor`: shell, loader, seccomp/gate
  probe и таблица features.

Идеи lifecycle (не код) вдохновлены proot-distro (GPL-3.0-or-later) и uProot
(MPL-2.0); см. [`../../THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).
Namespaces намеренно не используются.
