# Документация fastproot

Карта документации по [Diátaxis](https://diataxis.fr/): tutorial, how-to,
reference, explanation. Один документ может закрывать два квадранта; в таблице
указан основной.

## Карта

| Документ | Квадрант | О чём |
|---|---|---|
| [`README.md`](../README.md) | Tutorial + index | зачем нужен fastproot, быстрый старт, границы, диагностика и навигация |
| [`ARCHITECTURE.md`](../ARCHITECTURE.md) | Explanation | arc42-описание: топология, три уровня перехвата, path engine, ограничения, производительность, указатель на ADR, глоссарий |
| [`LIMITATIONS.md`](../LIMITATIONS.md) | Explanation | осознанные границы и обходные пути |
| [`KERNELS.md`](../KERNELS.md) | Explanation + reference | совместимость с ядрами Android 4.14–6.12, страницы 4/16 KiB, seccomp/SELinux |
| [`docs/STATE-MODEL.md`](STATE-MODEL.md) | Reference | контракты владения разделяемым состоянием загрузчика и trap-слоя |
| [`docs/how-to/rootfs-lifecycle.md`](how-to/rootfs-lifecycle.md) | How-to | `scripts/fp-rootfs`: install, login, backup, restore, copy, sync, rename, ps/kill |
| [`tests/ENVIRONMENTS.md`](../tests/ENVIRONMENTS.md) | How-to + reference | rootfs-образы, профили вызова и запуск тестовых матриц |
| [`docs/explanation/ecosystem.md`](explanation/ecosystem.md) | Explanation | сравнение с PRoot/chroot-ng/uProot/termux-exec, происхождение идей и лицензии |
| [`docs/adr/`](adr/) | Explanation | решения с контекстом, альтернативами и последствиями (ADR) |
| [`docs/CONTRIBUTING.md`](CONTRIBUTING.md) | How-to | правила docs-as-code: языки, триггеры обновления, проверка, ревью |

## По задачам

- **Первый запуск** → `README.md`, раздел «Быстрый старт».
- **Выбрать флаги и переменные** → `fastproot --help`, `man fastproot`, [`contrib/fastproot.1`](../contrib/fastproot.1).
- **Установить или обслуживать rootfs** → [`how-to/rootfs-lifecycle.md`](how-to/rootfs-lifecycle.md).
- **Запустить из Android-приложения** → `README.md`, раздел «Android-приложение»; [`contrib/android/Fastproot.kt`](../contrib/android/Fastproot.kt).
- **Разобраться с ошибкой** → `README.md`, раздел «Диагностика»; [`LIMITATIONS.md`](../LIMITATIONS.md), [`KERNELS.md`](../KERNELS.md).
- **Понять, почему так устроено, и что заимствовано** → [`ARCHITECTURE.md`](../ARCHITECTURE.md), [`docs/explanation/ecosystem.md`](explanation/ecosystem.md), [`docs/adr/`](adr/).
- **Запустить или добавить тесты** → [`tests/ENVIRONMENTS.md`](../tests/ENVIRONMENTS.md).

## Языковая политика

- У каждого документа один канонический язык; смешанных версий нет.
- Пользовательские документы (`README.md`, `ARCHITECTURE.md`, этот файл) — русский.
- Инженерные контракты и решения (`LIMITATIONS.md`, `KERNELS.md`,
  `STATE-MODEL.md`, `tests/ENVIRONMENTS.md`, `docs/adr/`) — английский.
- Перевод — отдельный файл, который ссылается на канонический; канонический текст не дублируется и не расходится с переводом.

Проверка ссылок, ADR и соответствия man-страницы `contrib/fastproot.1` выводу
`fastproot --help`: `scripts/docs-check.sh`.
