# fastproot

Запускайте Linux-программы для `aarch64` в готовом rootfs — без root, `ptrace` и виртуальной машины.

`fastproot` — лаунчер и runtime-слой для Android/Termux и Linux: транслирует гостю пути, `/proc`, `/dev` и системные вызовы. Rootfs остаётся каталогом на хосте, запуск идёт от имени пользователя хоста; это не песочница и не дистрибутив.

[Скачать](#установка) · [Быстрый старт](#быстрый-старт) · [Границы](#что-важно-знать) · [Диагностика](#диагностика) · [Документация](#документация) · [Сборка](#сборка-и-проверка)

## Установка

Готовые артефакты публикуются в [GitHub Releases](https://github.com/SklUpp/fastproot/releases/latest) после пуша тега `v*`; контрольные суммы — в `SHA256SUMS.txt`.

`dpkg -i` и `apt install` устанавливают уже скачанный локальный файл и не
загружают его с GitHub. Команды ниже скачивают последний релиз через
`releases/latest/download/...`; для конкретной версии замените `latest` на тег
(например, `v0.1.0`).

| Артефакт | Назначение |
|---|---|
| `install.sh` | Установщик: выбирает `.deb` для Linux `arm64`/Termux, проверяет `SHA256SUMS.txt` и ставит пакет |
| `fastproot_arm64.deb` / `fastproot_<version>_arm64.deb` | Debian/Ubuntu/Linux `arm64`: `/usr/bin/fastproot`, `/usr/libexec/fastproot/`, man-страница, bash completion |
| `fastproot-linux-arm64.tar.gz` | Linux/glibc без пакетного менеджера |
| `fastproot_aarch64.deb` / `fastproot_<version>_aarch64.deb` | Termux: установка в `$PREFIX` через `dpkg -i` |
| `fastproot-termux-arm64.tar.gz` | Termux без `dpkg` |
| `fastproot-android-jnilibs-arm64-v8a.zip` | Интеграция в APK: `.so` для `jniLibs/arm64-v8a/` и `kotlin/Fastproot.kt` |

### Скриптом

`install.sh` из последнего релиза сам выбирает `.deb` для Linux `arm64` или
Termux, проверяет сумму и устанавливает пакет. Rootfs скрипт не ставит.

```sh
curl -fsSLO https://github.com/SklUpp/fastproot/releases/latest/download/install.sh
bash install.sh
```

Для закреплённой версии: `bash install.sh --tag v0.1.0`; только скачать и
проверить: `bash install.sh --download-only`.

### Debian / Ubuntu `arm64`

Нужны хост `aarch64` с glibc, `curl`, `apt` и `sudo`. Пакет не содержит rootfs:
его нужно подготовить отдельно.

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot_arm64.deb"
curl -fLO "$BASE/SHA256SUMS.txt"
grep " fastproot_arm64.deb\$" SHA256SUMS.txt | sha256sum -c -
sudo apt install ./fastproot_arm64.deb
fastproot --doctor -r /path/to/rootfs
```

Без пакета:

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot-linux-arm64.tar.gz"
tar -xzf fastproot-linux-arm64.tar.gz
./fastproot-linux-arm64/bin/fastproot --probe
```

### Termux

Нужны Android `aarch64` и Termux; root/sudo не требуются, rootfs в пакет не
входит. Если `curl` не установлен: `pkg install curl`.

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot_aarch64.deb"
curl -fLO "$BASE/SHA256SUMS.txt"
grep " fastproot_aarch64.deb\$" SHA256SUMS.txt | sha256sum -c -
dpkg -i ./fastproot_aarch64.deb
fastproot --probe
```

Без пакета:

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot-termux-arm64.tar.gz"
mkdir -p "$PREFIX/opt"
tar -C "$PREFIX/opt" -xzf fastproot-termux-arm64.tar.gz
ln -sf "$PREFIX/opt/fastproot-termux-arm64/bin/fastproot" "$PREFIX/bin/fastproot"
```

### Android-приложение

Распакуйте `fastproot-android-jnilibs-arm64-v8a.zip`: `.so` из `arm64-v8a/`
положите в `jniLibs/arm64-v8a/`, `kotlin/Fastproot.kt` — в исходники приложения.
Нужны `targetSdk = 28`, `extractNativeLibs = true` (или
`jniLibs.useLegacyPackaging = true`); zip не содержит APK и rootfs — rootfs
приложение должно подготовить само. Для сценариев без Termux проверьте
`--probe` и путь к `fastproot-loader` через `nativeLibraryDir`. Готовая обёртка
`probe()`/`collectDns()`/`buildCommand()` и ограничения упаковки описаны в
[`ARCHITECTURE.md`](./ARCHITECTURE.md).

### Сборка из исходников

Для Termux нужны `clang` и `make`; для Linux — компилятор C и `make`:

```sh
# Termux
pkg install -y clang make
make -j1
make install PREFIX="$PREFIX"

# Linux aarch64
make -j1
```

## Быстрый старт

Нужны Android/Termux или Linux `aarch64` с поддержкой `seccomp`, и готовый
rootfs `aarch64`. Динамическому ELF нужны его `PT_INTERP` и библиотеки внутри
rootfs; статический ELF работает без них.

### Termux / Android

```sh
# Гость из установленного proot-distro rootfs с виртуальным root
fastproot --clean-env --distro=debian -0 -L -k 6.6.0-fastproot --umask=022 \
  -w /root /bin/bash

# Любой распакованный rootfs и bind рабочего каталога
fastproot --clean-env -r /path/to/rootfs -b "$PWD:/work" -w /work /bin/sh
```

`-b /dev` и `-b /proc` обычно не нужны: их закрывает `android_compat`. Явный
`-b` приоритетнее.

### Linux `aarch64`

```sh
./bin/fastproot --doctor -r /path/to/aarch64-rootfs
./bin/fastproot --clean-env -r /path/to/aarch64-rootfs \
  -b "$PWD:/work" -w /work /bin/sh
```

### Rootfs lifecycle

Нужен готовый rootfs? В клоне репозитория есть `scripts/fp-rootfs` — он
устанавливает дистрибутивы и управляет ими (в релизные пакеты скрипт не
входит):

```sh
git clone https://github.com/SklUpp/fastproot.git
cd fastproot
scripts/fp-rootfs list
scripts/fp-rootfs install debian
scripts/fp-rootfs login debian
scripts/fp-rootfs doctor debian
```

Можно также указать любой свой распакованный rootfs через `-r PATH`. Скрипт
хранит rootfs в `$FP_ROOTFS_DIR`; команды, профили и резервное копирование —
в [docs/how-to/rootfs-lifecycle.md](./docs/how-to/rootfs-lifecycle.md).

## Что важно знать

- Слой не даёт kernel namespaces/mount и не является границей безопасности
  против того же UID.
- SysV IPC на Android не эмулируется: платформенный `seccomp` возвращает
  `SECCOMP_RET_KILL`. Флаги `--sysvipc`, `--ashmem-memfd`, `--shared-tmp` приняты
  только для CLI-совместимости; реальные `-b` и `--overlay` работают.
- Поддерживается только `aarch64`; x86/x86_64/32-bit и QEMU нет.
- Гостевые `/proc` и `/dev` синтезируются; read-only bind и overlay не меняют
  исходный rootfs.
- `--ephemeral`/`--upper` — полные userspace-снимки; `--overlay=DIR` — ленивый
  userspace copy-up с whiteout-маркерами в `DIR/.fp-wh`, а не kernel overlay.

Полные ограничения — [LIMITATIONS.md](./LIMITATIONS.md), совместимость ядер —
[KERNELS.md](./KERNELS.md), решения — [ADR](./docs/adr/).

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
| Установить или обслуживать rootfs | [docs/how-to/rootfs-lifecycle.md](./docs/how-to/rootfs-lifecycle.md) |
| Понять архитектуру и границы | [ARCHITECTURE.md](./ARCHITECTURE.md), [LIMITATIONS.md](./LIMITATIONS.md), [KERNELS.md](./KERNELS.md), [docs/explanation/ecosystem.md](./docs/explanation/ecosystem.md), [ADR](./docs/adr/) |
| Сторонние лицензии и заимствование | [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) |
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

Для APK: `make android-jnilibs`. Расширенные наборы:
`tests/run_all.sh --tier fast|full|nightly`, `tests/workloads_matrix.sh`,
`tests/compat_matrix.sh`, `tests/fallback_runtime.sh`. Подготовка rootfs:
`tests/envs/prepare_envs.sh --check` и `--install`. CI и сборка релиза —
[`.github/workflows/release.yml`](./.github/workflows/release.yml).

## Участие

Перед изменениями запустите `make test`; правила документации и языка — в
[docs/CONTRIBUTING.md](./docs/CONTRIBUTING.md). Собственный `LICENSE` в
репозитории не указан; сторонние лицензии и границы заимствования —
[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
