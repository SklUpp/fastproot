# fastproot

Запускайте Linux-программы для `aarch64` в готовом rootfs — без root, `ptrace` и виртуальной машины.

`fastproot` — лаунчер и runtime-слой для Android/Termux и Linux: транслирует гостю пути, `/proc`, `/dev` и системные вызовы. Rootfs остаётся каталогом на хосте; это не песочница и не дистрибутив.

[Установка](#установка) · [Быстрый старт](#быстрый-старт) · [Границы](#границы) · [Документация](#документация)

## Установка

Готовые сборки — в [GitHub Releases](https://github.com/SklUpp/fastproot/releases/latest); файлы доступны по стабильным ссылкам `releases/latest/download/...`, контрольные суммы — в `SHA256SUMS.txt`.

`install.sh` выбирает пакет для Debian/Ubuntu `arm64` или Termux, проверяет сумму и устанавливает его (`apt`/`dpkg`; rootfs не входит):

```sh
curl -fsSLO https://github.com/SklUpp/fastproot/releases/latest/download/install.sh
bash install.sh
```

Закреплённая версия — `bash install.sh --tag v0.1.0`; только скачать и проверить — `bash install.sh --download-only`. Ручные команды для `.deb` и архивов — на [странице релиза](https://github.com/SklUpp/fastproot/releases/latest).

| Артефакт | Для чего |
|---|---|
| `fastproot_arm64.deb` | Debian/Ubuntu/Linux `arm64` |
| `fastproot_aarch64.deb` | Termux, установка в `$PREFIX` |
| `fastproot-linux-arm64.tar.gz`, `fastproot-termux-arm64.tar.gz` | без пакетного менеджера |
| `fastproot-android-jnilibs-arm64-v8a.zip` | `.so` для `jniLibs/arm64-v8a/` и `kotlin/Fastproot.kt` |

### Android-приложение

Распакуйте zip: `.so` из `arm64-v8a/` положите в `jniLibs/arm64-v8a/`, `kotlin/Fastproot.kt` — в исходники приложения. Нужны `targetSdk = 28`, `extractNativeLibs = true` (или `jniLibs.useLegacyPackaging = true`); zip не содержит APK и rootfs. Обёртка `probe()`/`collectDns()`/`buildCommand()` и путь к `fastproot-loader` через `nativeLibraryDir` описаны в [`ARCHITECTURE.md`](./ARCHITECTURE.md).

## Быстрый старт

Нужны Android/Termux или Linux `aarch64` с поддержкой `seccomp` и готовый rootfs `aarch64`. Динамическому ELF нужны `PT_INTERP` и библиотеки внутри rootfs; статический ELF работает без них.

```sh
# Termux/Android: rootfs proot-distro с виртуальным root
fastproot --clean-env --distro=debian -0 -w /root /bin/bash

# Любой rootfs и bind текущего каталога
fastproot --clean-env -r /path/to/rootfs -b "$PWD:/work" -w /work /bin/sh
```

Проверьте окружение: `fastproot --probe` и `fastproot --doctor -r /path/to/rootfs`.

Rootfs не входит в релиз: укажите свой через `-r` или обслуживайте его через `scripts/fp-rootfs` из клона репозитория. Команды и профили — в [docs/how-to/rootfs-lifecycle.md](./docs/how-to/rootfs-lifecycle.md).

## Границы

- Нет kernel namespaces/mount, реального root и границы безопасности против того же UID; поддерживается только `aarch64`, без QEMU.
- SysV IPC на Android не эмулируется; флаги `--sysvipc`, `--ashmem-memfd`, `--shared-tmp` приняты только для CLI-совместимости.
- `/proc` и `/dev` синтезируются; `--ephemeral`, `--upper` и `--overlay` — userspace-снимки, не kernel overlay.

Подробности — [LIMITATIONS.md](./LIMITATIONS.md), совместимость ядер — [KERNELS.md](./KERNELS.md), устройство — [ARCHITECTURE.md](./ARCHITECTURE.md).

## Документация

- Все документы и карта — [docs/README.md](./docs/README.md).
- Флаги и переменные — `fastproot --help`, [contrib/fastproot.1](./contrib/fastproot.1).
- Архитектура, ядра и ограничения — [ARCHITECTURE.md](./ARCHITECTURE.md), [KERNELS.md](./KERNELS.md), [LIMITATIONS.md](./LIMITATIONS.md).
- Сторонние лицензии и происхождение идей — [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).

## Сборка

Нужны компилятор C (`clang` в Termux: `pkg install -y clang`) и `make`:

```sh
make -j1
make test          # unit + docs-check + tests/run_tests.sh
make install PREFIX="$PREFIX"   # Termux
```

Тесты, матрицы и подготовка окружений — [tests/ENVIRONMENTS.md](./tests/ENVIRONMENTS.md); правила — [docs/CONTRIBUTING.md](./docs/CONTRIBUTING.md). Собственный `LICENSE` в репозитории не указан.
