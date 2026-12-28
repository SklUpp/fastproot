# fastproot

Rootless-запуск Linux-программ для `aarch64` на Android/Termux и Linux: без root, `ptrace` и виртуальной машины.

`fastproot` — написанный на C лаунчер и runtime-слой. Он транслирует гостю пути, `/proc`, `/dev` и системные вызовы, а rootfs остаётся каталогом на хосте. Это не песочница, не дистрибутив и не замена kernel namespaces; поддерживается только `aarch64`.

## Установка

Нужны Linux `aarch64` с glibc или Termux `aarch64`. `install.sh` выбирает `.deb` для Debian/Ubuntu или Termux, проверяет `SHA256SUMS.txt` и устанавливает пакет:

```sh
curl -fsSLO https://github.com/SklUpp/fastproot/releases/latest/download/install.sh
bash install.sh
```

Версионированные `.deb`, архивы и `jniLibs` для Android-приложений — в [GitHub Releases](https://github.com/SklUpp/fastproot/releases/latest). Rootfs в пакет не входит.

## Быстрый старт

Нужен готовый rootfs `aarch64`; динамическому ELF нужны его интерпретатор и библиотеки внутри rootfs. Свой каталог передайте через `-r`; установить rootfs можно через [`scripts/fp-rootfs`](./docs/how-to/rootfs-lifecycle.md) из клона репозитория.

```sh
fastproot --clean-env -r /path/to/rootfs -b "$PWD:/work" -w /work /bin/sh
```

Проверьте окружение: `fastproot --probe` и `fastproot --doctor -r /path/to/rootfs`. Флаги — `fastproot --help` и [man-страница](./contrib/fastproot.1).

## Документация и участие

- Карта документов, архитектура и ограничения — [docs/README.md](./docs/README.md).
- Сборка, тесты и правила — [docs/CONTRIBUTING.md](./docs/CONTRIBUTING.md), [tests/ENVIRONMENTS.md](./tests/ENVIRONMENTS.md).
- Вопросы и ошибки — [GitHub Issues](https://github.com/SklUpp/fastproot/issues).

## Лицензия

Собственный `LICENSE` в репозитории не указан. Решение о лицензии сознательно отложено владельцем до релизного решения (триаж волны 4 внешнего аудита); до его принятия условия распространения не заданы. Сторонние компоненты и происхождение идей — [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
