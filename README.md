# fastproot

Запускайте Linux-программы для `aarch64` в готовом rootfs на Android/Termux и Linux — без root, `ptrace` и виртуальной машины.

`fastproot` — лаунчер и runtime-слой: транслирует гостю пути, `/proc`, `/dev` и системные вызовы, а rootfs остаётся каталогом на хосте. Поддерживается только `aarch64`; это не песочница, не дистрибутив и не замена kernel namespaces.

## Установка

```sh
curl -fsSLO https://github.com/SklUpp/fastproot/releases/latest/download/install.sh
bash install.sh
```

Скрипт выбирает `.deb` для Debian/Ubuntu `arm64` или Termux, проверяет `SHA256SUMS.txt` и ставит пакет. Остальные сборки — `.deb`, tar-архивы и `jniLibs` для Android — и ручные команды: [GitHub Releases](https://github.com/SklUpp/fastproot/releases/latest).

## Быстрый старт

Нужен готовый rootfs `aarch64`; динамическому ELF нужны его интерпретатор и библиотеки внутри rootfs.

```sh
fastproot --clean-env -r /path/to/rootfs -b "$PWD:/work" -w /work /bin/sh
```

Проверка: `fastproot --probe`, `fastproot --doctor -r /path/to/rootfs`. Установка и обслуживание rootfs — [`scripts/fp-rootfs`](./docs/how-to/rootfs-lifecycle.md) из клона репозитория.

## Документация

- [Карта документов](./docs/README.md), [флаги и man-страница](./contrib/fastproot.1)
- [Архитектура](./ARCHITECTURE.md), [ограничения](./LIMITATIONS.md), [ядра](./KERNELS.md)
- [Разработка и тесты](./docs/CONTRIBUTING.md), [тестовые среды](./tests/ENVIRONMENTS.md)
- [Сторонние лицензии](./THIRD_PARTY_NOTICES.md); собственный `LICENSE` не указан
