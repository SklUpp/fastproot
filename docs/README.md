# Документация fastproot

Карта документации по [Diátaxis](https://diataxis.fr/): tutorial, how-to,
reference, explanation. Один документ может закрывать два квадранта; в таблице
указан основной.

Разделы: [tutorials](tutorials/README.md) · [how-to](how-to/README.md) ·
[reference](reference/README.md) · [explanation](explanation/README.md).

## Карта

| Документ | Квадрант | О чём |
|---|---|---|
| [`README.md`](../README.md) | Tutorial + index | зачем нужен fastproot, быстрый старт, границы и навигация по документации |
| [`docs/reference/cli.md`](reference/cli.md) | Reference | флаги fastproot, переменные окружения, runtime-каталог и proot-distro compatibility |
| [`docs/how-to/android-app.md`](how-to/android-app.md) | How-to | `jniLibs`, `targetSdk = 28`, Kotlin-интеграция и `--probe` |
| [`docs/how-to/troubleshooting.md`](how-to/troubleshooting.md) | How-to | диагностика типовых ошибок запуска |
| [`ARCHITECTURE.md`](../ARCHITECTURE.md) | Explanation | arc42-описание: топология, три уровня перехвата, path engine, ограничения, производительность, указатель на ADR, глоссарий |
| [`LIMITATIONS.md`](../LIMITATIONS.md) | Explanation | осознанные границы и обходные пути |
| [`KERNELS.md`](../KERNELS.md) | Explanation + reference | совместимость с ядрами Android 4.14–6.12, страницы 4/16 KiB, seccomp/SELinux |
| [`docs/STATE-MODEL.md`](STATE-MODEL.md) | Reference | контракты владения разделяемым состоянием загрузчика и trap-слоя |
| [`tests/ENVIRONMENTS.md`](../tests/ENVIRONMENTS.md) | How-to + reference | rootfs-образы, профили вызова и запуск тестовых матриц |
| [`docs/explanation/ecosystem.md`](explanation/ecosystem.md) | Explanation | сравнение с Termux PRoot/chroot-ng/uproot/termux-exec, границы моделей и план заимствования идей |
| [`docs/adr/`](adr/) | Explanation | решения с контекстом, альтернативами и последствиями (ADR) |
| [`docs/CONTRIBUTING.md`](CONTRIBUTING.md) | How-to | правила docs-as-code: языки, триггеры обновления, проверка, ревью |

## По задачам

- **Первый запуск** → `README.md`, раздел «Быстрый старт».
- **Выбрать флаги** (`-r`, `-b`, `:ro`, `-0`, `-L`, `--diag`, …) → [`reference/cli.md`](reference/cli.md).
- **Запустить из Android-приложения** → [`how-to/android-app.md`](how-to/android-app.md).
- **Разобраться с ошибкой** → [`how-to/troubleshooting.md`](how-to/troubleshooting.md), `KERNELS.md`, `LIMITATIONS.md`.
- **Понять, почему так устроено** → `ARCHITECTURE.md` и `docs/adr/`.
- **Диагностировать сбой на устройстве** → `KERNELS.md`, `LIMITATIONS.md`.
- **Менять состояние загрузчика/trap** → `docs/STATE-MODEL.md`.
- **Запускать или добавлять тесты** → `tests/ENVIRONMENTS.md`.

## Языковая политика

- У каждого документа один канонический язык; смешанных версий нет.
- Пользовательские документы (`README.md`, `ARCHITECTURE.md`, этот файл) — русский.
- Инженерные контракты и решения (`LIMITATIONS.md`, `KERNELS.md`, `STATE-MODEL.md`, `tests/ENVIRONMENTS.md`, `docs/adr/`) — английский.
- Перевод — отдельный файл, который ссылается на канонический; канонический текст не дублируется и не расходится с переводом.

Проверка ссылок, ADR и соответствия `--help` опциям: `scripts/docs-check.sh`.
