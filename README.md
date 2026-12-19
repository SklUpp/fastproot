# fastproot

Запускайте Linux-программы для `aarch64` в готовом rootfs — без root, `ptrace` и виртуальной машины.

`fastproot` — лаунчер и runtime-слой для Android/Termux и Linux: транслирует гостю пути, `/proc`, `/dev` и системные вызовы. Rootfs остаётся каталогом на хосте, запуск идёт от имени пользователя хоста; это не песочница и не дистрибутив.

[Быстрый старт](#быстрый-старт) · [Что важно знать](#что-важно-знать) · [Документация](#документация) · [Сборка и проверка](#сборка-и-проверка) · [Участие](#участие)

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

Минимальный пример на Kotlin, переменные окружения и готовая обёртка `contrib/android/Fastproot.kt` — в [интеграции с Android-приложением](./docs/how-to/android-app.md).

## Что важно знать

- Слой не даёт kernel namespaces/mount и не является границей безопасности.
- SysV IPC на Android не эмулируется: платформенный `seccomp` возвращает `SECCOMP_RET_KILL`.
- Поддерживается только `aarch64`; x86/x86_64/32-bit и встроенного QEMU нет.
- Гостевые `/proc` и `/dev` синтезируются; read-only bind и overlay не меняют исходный rootfs.

Подробнее — [LIMITATIONS.md](./LIMITATIONS.md), [KERNELS.md](./KERNELS.md), [ADR 0006](./docs/adr/0006-no-sysv-ipc.md).

## Документация

| Задача | Документ |
|---|---|
| Выбрать флаги и переменные | [CLI reference](./docs/reference/cli.md), `fastproot --help` |
| Установить или обслуживать rootfs | [Rootfs lifecycle](./docs/how-to/rootfs-lifecycle.md) |
| Запустить из Android-приложения | [Android-приложение](./docs/how-to/android-app.md) |
| Разобраться с ошибкой | [Troubleshooting](./docs/how-to/troubleshooting.md) |
| Понять архитектуру и компромиссы | [ARCHITECTURE.md](./ARCHITECTURE.md), [docs/explanation/ecosystem.md](./docs/explanation/ecosystem.md), [ADR](./docs/adr/) |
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
