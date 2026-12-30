# Документация fastproot

Короткая карта документов. Структура следует [Diátaxis](https://diataxis.fr/):
tutorial, how-to, reference, explanation; формулировки — в духе
[Google developer documentation style guide](https://developers.google.com/style/)
(короткие предложения, активный залог, один канонический источник).

## Карта

| Документ | Тип | О чём |
|---|---|---|
| [`README.md`](../README.md) | Tutorial + индекс | установка релизов через `install.sh`, быстрый старт, ссылки |
| [`ARCHITECTURE.md`](../ARCHITECTURE.md) | Explanation | назначение, топология, три уровня перехвата, путь, компоненты, интеграция, производительность |
| [`LIMITATIONS.md`](../LIMITATIONS.md) | Explanation | осознанные границы и обходные пути |
| [`KERNELS.md`](../KERNELS.md) | Explanation + reference | совместимость Android/Linux 4.4–6.12, 4/16 KiB страницы, seccomp/SELinux |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | Reference | сторонние лицензии, происхождение идей и границы заимствования |
| [`docs/STATE-MODEL.md`](STATE-MODEL.md) | Reference | контракты владения разделяемым состоянием загрузчика и trap-слоя |
| [`docs/how-to/rootfs-lifecycle.md`](how-to/rootfs-lifecycle.md) | How-to | `scripts/fp-rootfs`: install, login, backup, restore, copy, sync, rename, ps/kill |
| [`docs/how-to/android-physical-checklist.md`](how-to/android-physical-checklist.md) | How-to | ручная проверка на физическом Android-устройстве: матрица устройств, probe, seccomp, `/proc`, noexec, BTI, 16 KiB |
| [`docs/explanation/ecosystem.md`](explanation/ecosystem.md) | Explanation | сравнение с PRoot/chroot-ng/uProot/termux-exec/DroidDeck |
| [`docs/adr/`](adr/) | Explanation | решения с контекстом, альтернативами и последствиями; процесс — [`adr/README.md`](adr/README.md) |
| [`tests/ENVIRONMENTS.md`](../tests/ENVIRONMENTS.md) | How-to + reference | rootfs-образы, профили вызова, тестовые наборы |
| [`docs/CONTRIBUTING.md`](CONTRIBUTING.md) | How-to | правила обновления и проверки документации |
| [`.github/release-body.md`](../.github/release-body.md) | Reference | описание артефактов и установки на странице GitHub Release |

## С чего начать

- **Первый запуск** → [`README.md`](../README.md), разделы «Установка» и «Быстрый старт».
- **Выбрать флаги** → `fastproot --help`, `man fastproot`, [`contrib/fastproot.1`](../contrib/fastproot.1).
- **Установить или обслуживать rootfs** → [`how-to/rootfs-lifecycle.md`](how-to/rootfs-lifecycle.md).
- **Запустить из Android-приложения** → [`ARCHITECTURE.md`](../ARCHITECTURE.md), раздел «6. Android-приложение».
- **Разобраться с ошибкой** → `fastproot --doctor`, `fastproot --probe`; [`LIMITATIONS.md`](../LIMITATIONS.md), [`KERNELS.md`](../KERNELS.md).
- **Понять, почему так устроено** → [`ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/explanation/ecosystem.md`](explanation/ecosystem.md), [`docs/adr/`](adr/).
- **Запустить или добавить тесты** → [`tests/ENVIRONMENTS.md`](../tests/ENVIRONMENTS.md).

## Языковая политика

- У каждого документа один канонический язык; переводы ссылаются на оригинал.
- Пользовательские документы (`README.md`, `ARCHITECTURE.md`, `docs/README.md`) — русский; инженерные контракты и ADR — английский.
- Не дублируйте длинные фрагменты: таблица лицензий живёт в [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md), контракты состояния — в [`STATE-MODEL.md`](STATE-MODEL.md), список ADR — в `ARCHITECTURE.md`.

Проверка ссылок, ADR и соответствия опций `fastproot --help` man-странице: `make docs-check`.
