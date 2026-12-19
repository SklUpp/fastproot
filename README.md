# fastproot

`fastproot` — слой запуска Linux-программ без `ptrace` поверх готового
`aarch64` rootfs (Android/Termux или обычный Linux). Это не дистрибутив, не
виртуальная машина и не песочница: лаунчер, ELF/shebang-загрузчик и runtime
транслируют гостю пути и системные вызовы.

Документация: [`ARCHITECTURE.md`](./ARCHITECTURE.md) · [`LIMITATIONS.md`](./LIMITATIONS.md) · [`KERNELS.md`](./KERNELS.md) · [`ecosystem.md`](./docs/explanation/ecosystem.md) · [`rootfs-lifecycle.md`](./docs/how-to/rootfs-lifecycle.md) · [`tests/ENVIRONMENTS.md`](./tests/ENVIRONMENTS.md) · [`docs/README.md`](./docs/README.md) · [`docs/adr/`](./docs/adr/).

## Требования и границы

- Хост: Android/Termux или Linux `aarch64` с поддержкой `seccomp`; root на хосте не нужен.
- Rootfs: Linux `aarch64`. Динамическому ELF нужны `PT_INTERP` и библиотеки
  внутри rootfs; static ELF самодостаточен; `#!`-скрипту нужен исполняемый
  интерпретатор внутри rootfs.
- Rootfs должен быть читаем и исполняем процессом хоста. Запись — writable
  rootfs, writable `-b` или режимы `--ephemeral`/`--upper=DIR`/`--overlay=DIR`.
- `-r PATH` принимает любой распакованный rootfs; `--distro=NAME` — удобный
  путь к rootfs установленного `proot-distro`.
- Проверка готовности: `fastproot --doctor -r PATH` и `fastproot --probe`.

Слой не даёт kernel namespaces/mount, не эмулирует SysV IPC на Android (его
убивает платформенный `SECCOMP_RET_KILL`), не запускает x86/x86_64/32-bit
(встроенного QEMU нет) и не является границей безопасности. Подробнее —
[`LIMITATIONS.md`](./LIMITATIONS.md), [`KERNELS.md`](./KERNELS.md),
[`ecosystem.md`](./docs/explanation/ecosystem.md), [ADR 0006](./docs/adr/0006-no-sysv-ipc.md).

## Быстрый старт

### Termux / Android

```sh
pkg install -y clang make
make -j1
make install PREFIX="$PREFIX"    # $PREFIX/bin/fastproot + $PREFIX/libexec/fastproot
fastproot --probe
```

```sh
# Admin-профиль: виртуальный root и адаптивный link2symlink
fastproot --clean-env --distro=debian -0 -L -k 6.6.0-fastproot --umask=022 \
  -w /root /bin/bash

# Dev-профиль на произвольном rootfs
fastproot --clean-env -r /path/to/rootfs -b "$PWD:/work" -w /work /bin/bash
```

`-b /dev` и `-b /proc` обычно не нужны: `/dev/*`, `/proc/*`,
`/linkerconfig/ld.config.txt` и `/etc/resolv.conf` поднимает `android_compat`.
Явный `-b` имеет приоритет. Удаление: `make uninstall PREFIX="$PREFIX"`.

### Linux `aarch64`

```sh
make -j1
./bin/fastproot --doctor -r /path/to/aarch64-rootfs
./bin/fastproot --clean-env -r /path/to/aarch64-rootfs -w /root /bin/sh
# после make install [PREFIX=...] — fastproot ...
```

### Rootfs lifecycle: `scripts/fp-rootfs`

Обвязка хранит rootfs в `$FP_ROOTFS_DIR` (по умолчанию
`${PREFIX:-/usr}/var/lib/proot-distro/installed-rootfs`).

```sh
scripts/fp-rootfs list
scripts/fp-rootfs catalog
scripts/fp-rootfs install debian             # или: install NAME [/path/archive-or-URL]
scripts/fp-rootfs login debian              # /bin/sh -l
scripts/fp-rootfs run debian /bin/sh -c 'uname -m'
scripts/fp-rootfs doctor debian

scripts/fp-rootfs backup debian backup.tar.gz
scripts/fp-rootfs restore debian backup.tar.gz
scripts/fp-rootfs reset debian
scripts/fp-rootfs rename old-name new-name

scripts/fp-rootfs copy --move ./setup debian:/etc/setup
scripts/fp-rootfs sync --checksum ./src debian:/src
scripts/fp-rootfs ps [debian]
scripts/fp-rootfs kill PID [SIGNAL]
scripts/fp-rootfs remove debian --yes        # перенос в .removed-*, без удаления
```

Профили `login`/`run`:

| Опция | Назначение |
|---|---|
| `--isolated` | только базовые `/dev`, `/proc`, `/sys` |
| `--minimal` | `--isolated` + `--no-android-compat --fake-proc-stat=off` |
| `--shared-tmp` | bind host temp-каталога в `/tmp` |
| `--termux-home` / `--shared-home` | bind `$HOME` в `/root` |
| `--ephemeral` | временная копия rootfs на запуск, удаляется после выхода |
| `--diff` | после `--ephemeral` печатает `A`/`D`/`M`-различия |

`install` принимает `.tar`, `.tar.gz`, `.tar.xz`, `.tar.bz2`, `.tar.zst` или
URL; имена членов архива проверяются до распаковки. `backup` исключает
`/dev`, `/proc`, `/sys`. `restore` сохраняет старый rootfs как `NAME.old.*`.
`remove` требует `--yes`. Обвязке нужны стандартные Unix-утилиты (`bash`,
`tar` с кодеком, `curl`, `awk`, `sed`, `find`, `cp`, `mv`, `stat`); root не
нужен. Подробности — [`docs/how-to/rootfs-lifecycle.md`](./docs/how-to/rootfs-lifecycle.md).

## Android-приложение

Для запуска из приложения нужен `targetSdk = 28` (и `extractNativeLibs =
true`): с Android 10 SELinux запрещает `execve` бинарников из `filesDir`
(`app_data_file`), а бинарники из `jniLibs/arm64-v8a` (`nativeLibraryDir`)
запускаются.

```sh
make android-jnilibs
cp -r bin/jnilibs/arm64-v8a app/src/main/jniLibs/
```

В `jniLibs/arm64-v8a` должны быть `libfastproot.so`, `libfastproot_loader.so` и
`libfp_preload.so`. В `build.gradle.kts` задайте `targetSdk = 28`,
`abiFilters += "arm64-v8a"`, `jniLibs { useLegacyPackaging = true }`.

```kotlin
// Kotlin: preflight и запуск
val fp = File(context.applicationInfo.nativeLibraryDir, "libfastproot.so").absolutePath
ProcessBuilder(fp, "--probe").start()

ProcessBuilder(
    fp, "--clean-env", "-0", "-L", "-k", "6.6.0-fastproot",
    "--umask=022", "-r", rootfsDir.absolutePath, "-w", "/root",
    "/bin/sh", "-c", "id && uname -r"
).apply {
    environment()["FP_TMP_DIR"] = context.cacheDir.absolutePath
    environment()["FP_DNS"] = "1.1.1.1 8.8.8.8"
}.start()
```

Готовая обёртка — [`contrib/android/Fastproot.kt`](./contrib/android/Fastproot.kt).
Сигналы `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGWINCH` пробрасываются гостю, в
дочернем процессе стоит `PR_SET_PDEATHSIG(SIGKILL)`. Конфиг, shm, snapshot и
overlay-состояние лежат в приватном `.fp-rt-*` внутри `FP_TMP_DIR`; каталог
удаляется при штатном выходе/сигналах, сохраняется для живых фоновых
потомков, а неиспользуемые старше 5 секунд удаляются при следующем запуске.

## Сборка, тесты и артефакты

```sh
make -j1
make install [PREFIX=/usr/local]
make android-jnilibs
make unit
make test          # all + unit + docs-check + tests/run_tests.sh
make docs-check
make lint          # shellcheck + clang static analyzer, если установлены
make golden        # golden suite и бенчмарки vs proot при наличии
make perf-gate
```

`tests/run_all.sh --tier fast|full|nightly` объединяет наборы: `fast` — unit,
`run_tests`, `fp_rootfs`, `security_path`, `parallel_cache`, `exit_contract`,
`fuzz_args`; `full` добавляет `golden`, `tools_matrix --all`,
`workloads_matrix`, `chains`, `deep`, `perf_matrix`; `nightly` — тяжёлые
режимы. Отдельные наборы: `tests/fallback_runtime.sh`, `tests/features_test.sh`,
`tests/compat_matrix.sh`, `tests/security_path.sh`, `tests/workloads_matrix.sh`.
Подготовка rootfs для расширенных матриц:

```sh
tests/envs/prepare_envs.sh --check
tests/envs/prepare_envs.sh --install
```

Артефакты: `bin/fastproot` (лаунчер), `bin/fastproot-loader` (static-pie
загрузчик), `bin/libfp_preload.so` (Tier A preload для glibc/musl) и
`bin/jnilibs/arm64-v8a/lib*.so` для APK. CI/релиз —
[`.github/workflows/release.yml`](./.github/workflows/release.yml).

## Возможности

- Загрузка `aarch64` ELF (`ET_EXEC`/`ET_DYN`, static/dynamic PIE),
  `PT_INTERP`, `#!`, `memfd_create` + `execveat(AT_EMPTY_PATH)`; чужие
  архитектуры возвращают `ENOEXEC`.
- Path/syscall: `openat2` с `BENEATH`/`IN_ROOT`/`NO_XDEV`/`NO_MAGICLINKS`/
  `NO_SYMLINKS`/`CACHED`, read-only binds, общий RO-inode реестр и
  `SCM_RIGHTS`, фильтрация `.fp.l2s.*` и magic links.
- Гостевые `/proc`/`/dev` заглушки, abstract и длинные pathname `AF_UNIX`,
  gated `clone`/`vfork`/`posix_spawn`, runtime fallback'и при `ENOSYS`/`EPERM`.
- `--ephemeral`/`--upper`/`--diff` и userspace `--overlay` с copy-up и
  whiteout-маркерами в `.fp-wh`; overlay не является kernel overlay.
- При guest seccomp копирование памяти уходит в memfd-безопасный путь, если
  `process_vm_*` запрещён.
- Lifecycle rootfs — `scripts/fp-rootfs`; измерения — `make golden` и
  `tests/perf_matrix.sh`.

## Опции CLI

- **Rootfs и файлы:** `-r, --rootfs=PATH`; `-b, --bind=HOST[:GUEST[:ro]]`; `-w, --pwd=PATH` / `--cwd=PATH`.
- **Идентичность и окружение:** `-0, --root-id`; `-i, --change-id=UID[:GID]`; `-k, --kernel-release=REL`; `--umask=MODE`; `--clean-env`; `--distro=NAME`; `--fake-proc-stat=on|off`.
- **Hardlink:** `-L, --link2symlink` (адаптивный fallback; включён по умолчанию); `--no-link2symlink` (только настоящие hardlink'и).
- **Совместимость proot-distro:** `--kill-on-exit`, `--no-kill-on-exit` (subreaper для фоновых потомков); `--sysvipc`, `--no-sysvipc`, `--ashmem-memfd`, `--shared-tmp`, `-p` — принятые no-op-флаги (SysV IPC не эмулируется, `/tmp` CLI не bind'ится).
- **Загрузка и перехват:** `--loader=PATH`; `--preload=PATH`; `--no-svc-patch`; `--no-preload`; `--no-android-compat`; `--isolate-abstract-sockets`; `--share-abstract-sockets`; `--track-close`.
- **Снимки и overlay:** `--ephemeral`; `--upper=DIR`; `--overlay=DIR`; `--diff` (`--ephemeral`/`--upper` несовместимы; `--overlay` несовместим с ними и с `--diff`).
- **Проверка и диагностика:** `--probe`; `--doctor`; `--diag=json`; `-v, --verbose`; `-h, --help`; `--version`.

Переменные: `FASTPROOT_LOADER`, `FASTPROOT_PRELOAD`, `FP_TMP_DIR`, `FP_DNS`,
`FP_ROOTFS_DIR`, `FP_PD_VER`, `FASTPROOT_DEBUG=1`, `FASTPROOT_DIAG_FILE=PATH`.
Для `proot-distro` можно задать `PD_PROOT_BIN=/path/to/fastproot`; флаги
`--sysvipc`/`--shared-tmp` при этом остаются no-op (см. ADR 0006).

## Troubleshooting

| Симптом | Решение |
|---|---|
| `CANNOT LINK EXECUTABLE` | Добавьте `--clean-env`: в гостя протекли `LD_*`/`LD_LIBRARY_PATH`. |
| `exit 127`, `cannot execute/load` | Проверьте гостевой путь внутри `-r` и выполните `fastproot --doctor -r PATH`. |
| `EACCES` на Android 10+ | `targetSdk = 28`, `useLegacyPackaging = true`, `extractNativeLibs = true`, бинарники в `jniLibs/arm64-v8a`. |
| `ENOEXEC` | Нужен `aarch64` ELF/интерпретатор; 32-bit и x86 не поддерживаются. |
| `--distro=NAME` не находит rootfs | Установите его через `proot-distro install NAME` или укажите `-r /path/to/rootfs`. |
| `shmget`/`semget`/`msgget` недоступны | SysV IPC не эмулируется; используйте file-backed mappings, `memfd_create` или pipes. |
| Остались `.fp-rt-*` в temp | Каталоги живых фоновых потомков сохраняются; неиспользуемые старше 5 секунд удаляются при следующем запуске с тем же `FP_TMP_DIR`. |
