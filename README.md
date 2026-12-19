# fastproot

Запускайте Linux-программы для `aarch64` в готовом rootfs — без root, `ptrace` и виртуальной машины.

`fastproot` — лаунчер и runtime-слой для Android/Termux и Linux: транслирует гостю пути, `/proc`, `/dev` и системные вызовы. Rootfs остаётся каталогом на хосте, запуск идёт от имени пользователя хоста; это не песочница и не дистрибутив.

[Быстрый старт](#быстрый-старт) · [Что важно знать](#что-важно-знать) · [Диагностика](#диагностика) · [Документация](#документация) · [Сборка и проверка](#сборка-и-проверка) · [Участие](#участие)

## Быстрый старт

Нужны Android/Termux или Linux `aarch64` с поддержкой `seccomp`, `make`, компилятор C и rootfs `aarch64`. Динамическому ELF нужны его `PT_INTERP` и библиотеки внутри rootfs; статический ELF работает без них.

### Termux / Android

```sh
pkg install -y clang make
make -j1
make install PREFIX="$PREFIX"
fastproot --probe
```

```sh
# Гость из установленного proot-distro rootfs с виртуальным root
fastproot --clean-env --distro=debian -0 -L -k 6.6.0-fastproot --umask=022 \
  -w /root /bin/bash

# Любой распакованный rootfs и рабочий каталог с хоста
fastproot --clean-env -r /path/to/rootfs -b "$PWD:/work" -w /work /bin/sh
```

`-b /dev` и `-b /proc` обычно не нужны: их закрывает `android_compat`. Явный `-b` приоритетнее.

### Linux `aarch64`

```sh
make -j1
./bin/fastproot --doctor -r /path/to/aarch64-rootfs
./bin/fastproot --clean-env -r /path/to/aarch64-rootfs \
  -b "$PWD:/work" -w /work /bin/sh
```

После `make install [PREFIX=...]` бинарник доступен как `fastproot`.

### Rootfs lifecycle

Для установки готовых дистрибутивов и управления rootfs есть `scripts/fp-rootfs`:

```sh
scripts/fp-rootfs list
scripts/fp-rootfs install debian
scripts/fp-rootfs login debian
```

Он хранит rootfs в `$FP_ROOTFS_DIR`; команды, профили и резервное копирование описаны в [rootfs lifecycle](./docs/how-to/rootfs-lifecycle.md).

### Android-приложение

Для запуска из APK нужны `targetSdk = 28` и нативные библиотеки в `jniLibs/arm64-v8a`:

```sh
make android-jnilibs
cp -r bin/jnilibs/arm64-v8a app/src/main/jniLibs/
```

Готовая обёртка `probe()`/`collectDns()`/`buildCommand()` — [`contrib/android/Fastproot.kt`](./contrib/android/Fastproot.kt); требования к упаковке — [`ARCHITECTURE.md`](./ARCHITECTURE.md).

## Что важно знать

- Слой не даёт kernel namespaces/mount и не является границей безопасности.
- SysV IPC на Android не эмулируется: платформенный `seccomp` возвращает `SECCOMP_RET_KILL`.
- Поддерживается только `aarch64`; x86/x86_64/32-bit и встроенного QEMU нет.
- Гостевые `/proc` и `/dev` синтезируются; read-only bind и overlay не меняют исходный rootfs.

Подробнее — [LIMITATIONS.md](./LIMITATIONS.md), [KERNELS.md](./KERNELS.md), [ADR 0006](./docs/adr/0006-no-sysv-ipc.md).

## Диагностика

Проверьте окружение: `fastproot --doctor -r PATH` и `fastproot --probe`.

- `CANNOT LINK EXECUTABLE` — добавьте `--clean-env`: в гостя протекли `LD_*`.
- `exit 127` / `cannot execute` — проверьте гостевой путь внутри `-r` и вывод `--doctor`.
- `EACCES` на Android 10+ — `targetSdk = 28`, `useLegacyPackaging = true`, `extractNativeLibs = true`, библиотеки в `jniLibs/arm64-v8a`.
- `ENOEXEC` — нужен `aarch64` ELF и его интерпретатор внутри rootfs.
- `.fp-rt-*` остались в temp — это каталоги живых фоновых потомков; неиспользуемые старше 5 секунд удаляются при следующем запуске.

## Документация

| Задача | Документ |
|---|---|
| Выбрать флаги и переменные | `fastproot --help`, [`contrib/fastproot.1`](./contrib/fastproot.1) |
| Установить или обслуживать rootfs | [Rootfs lifecycle](./docs/how-to/rootfs-lifecycle.md) |
| Понять архитектуру, границы и заимствования | [ARCHITECTURE.md](./ARCHITECTURE.md), [LIMITATIONS.md](./LIMITATIONS.md), [KERNELS.md](./KERNELS.md), [ecosystem.md](./docs/explanation/ecosystem.md), [ADR](./docs/adr/) |
| Запустить тесты и матрицы | [tests/ENVIRONMENTS.md](./tests/ENVIRONMENTS.md) |
| Правила документации | [docs/README.md](./docs/README.md), [docs/CONTRIBUTING.md](./docs/CONTRIBUTING.md) |

## Сборка и проверка

```sh
make -j1              # bin/fastproot, bin/fastproot-loader, bin/libfp_preload.so
make test             # unit + docs-check + tests/run_tests.sh
make lint             # shellcheck и clang analyzer, если установлены
make golden           # golden suite (нужны тестовые rootfs)
make perf-gate        # проверка производительности
```

Артефакты для APK собирает `make android-jnilibs`. Расширенные наборы: `tests/run_all.sh --tier fast|full|nightly`, `tests/workloads_matrix.sh`, `tests/compat_matrix.sh`, `tests/fallback_runtime.sh`. Подготовка rootfs: `tests/envs/prepare_envs.sh --check` и `--install`. CI и релиз — [.github/workflows/release.yml](./.github/workflows/release.yml).

## Участие

Перед изменениями запустите `make test`; правила документации и языка — в [docs/CONTRIBUTING.md](./docs/CONTRIBUTING.md). Лицензия в репозитории не указана.
