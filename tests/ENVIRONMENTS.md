# Test environments

Гостевые rootfs и наборы проверок. Общий профиль вызова задаёт
[`tests/lib.sh`](lib.sh); матрицы используют его и не зависят от имени дистрибутива.

## Быстрый запуск

```sh
make test                              # unit + docs-check + run_tests.sh
tests/run_all.sh --tier fast           # быстрый смоук
tests/run_all.sh --tier full           # + golden/security/workloads/chains/deep/perf
tests/envs/prepare_envs.sh --check     # какие rootfs готовы
tests/envs/prepare_envs.sh --install   # скачать rootfs и поставить инструменты
tests/run_all.sh --scripts-only        # tools_matrix, chains, perf без сети
```

## Профиль вызова

`lib.sh` запускает гостя так:

```sh
bin/fastproot --clean-env -0 -L -k 6.6.0-fastproot -r ROOT \
  -b /dev -b /proc -b /sys [-b /system] [-b /apex] [-b /vendor] CMD...
```

`/system`, `/apex`, `/vendor` добавляются только если существуют на хосте. Root
считается готовым при наличии `etc/os-release` (или Alpine-маркера) и
исполняемого `/bin/sh`; `fp_distro`, `fp_libc`, `fp_pkg` определяют возможности
по содержимому rootfs. Пропуск инструмента в конкретном rootfs даёт `SKIP`, а не
`FAIL`.

## Переменные окружения

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `FP` | `<repo>/bin/fastproot` | тестируемый бинарник |
| `ENVROOT` | `<repo>/tests/envs/roots` | каталог rootfs |
| `PROOT` | `command -v proot` | baseline для `perf_matrix.sh` |
| `PROOT_TMP_DIR` | `$PREFIX/tmp` | temp-каталог proot в Termux |
| `FP_ENVS_CACHE` | `<repo>/tests/envs/cache` | кэш архивов |
| `FP_OFFLINE` | `0` | `1` отключает сетевые проверки |
| `FP_SKIP_DEFAULT` | `0` | `1` = `run_all.sh --scripts-only` |

## Наборы

| Скрипт | Что проверяет |
|---|---|
| `tests/unit/run.sh` | C-модули: `tests/unit/test_abi.c`, `tests/unit/test_cred.c`, `tests/unit/test_dac.c`, `tests/unit/test_fake_proc.c`, `tests/unit/test_l2s.c`, `tests/unit/test_launcher_bpf.c`, `tests/unit/test_nr_policy.c`, `tests/unit/test_overlay.c`, `tests/unit/test_path.c`, `tests/unit/test_registry.c`, `tests/unit/test_ro_bind.c`, `tests/unit/test_scratch.c`, `tests/unit/test_sigframe.c`, `tests/unit/test_sock_unix.c`, `tests/unit/test_svc_patch.c`, `tests/unit/test_vdir.c` |
| `tests/run_tests.sh` | legacy syscall/ELF, `fallback_runtime`, `features_test`, `compat_matrix`, `probe_test` |
| `tests/fallback_runtime.sh` | гостевой seccomp: `ENOSYS`/`EPERM` fallback, `openat2`/`renameat2`/`statx`/`close_range`, `link2symlink`, memfd safe-copy |
| `tests/fp_rootfs.sh` | lifecycle, профили `--isolated/--minimal`, архивы и lock-и |
| `tests/security_path.sh` | path-escape матрица для `svc` и `--no-svc-patch` |
| `tests/compat_matrix.sh` | proc magic links, RO-inode, removed cwd, `memfd` + `execveat` |
| `tests/parallel_cache.sh` | гонки при создании svc-кэша |
| `tests/exit_contract.sh` | коды выхода, сигналы, контракт `--` |
| `tests/diff_oracle.sh [--selftest]` | дифференциальный оракул: static raw-svc probe (Tier B/C) + dynamic PLT probe (Tier A `LD_PRELOAD`); dyn-фаза требует glibc/musl хост либо glibc dev-rootfs в `ENVROOT` (иначе `SKIP dyn phase`) |
| `tests/fuzz_args.sh` | оракул аргументов для `openat/renameat2/statx` |
| `tests/workloads_matrix.sh` | POSIX-обязательные проверки + capability-gated git/make/cc/python, archives, sqlite3, interpreters |
| `tests/golden_suite.sh` | golden/edge cases |
| `tests/android_corpus.sh` | Android/bionic-кейсы; `SKIP` вне Android |
| `tests/tools_matrix.sh [--all] ROOT...` | матрица нативных инструментов |
| `tests/chains.sh [ROOT...]` | pipelines и цепочки программ |
| `tests/deep.sh [ROOT...]` | потоки, глубокие пути, сокеты, mmap, лестницы `exec` |
| `tests/perf_matrix.sh [--runs N] ROOT...` | сравнение с `proot`; gate только при `fastproot > 1.5x proot` |
| `tests/kernel_probe.sh` | ручной/device probe ядра и seccomp |
| `tests/perf_gate.sh`, `tests/microbench.sh` | perf-gate и микробенчмарки |
| `tests/syscall_coverage.sh`, `tests/termux_accept.sh`, `tests/apps_matrix.sh` | покрытие, Termux-приёмка и продукты |

`run_all.sh` поддерживает `--tier fast|full|nightly`, `--scripts-only`,
`--prepare`, `--install`; он останавливается на первом `FAIL`.

## Дифференциальный оракул (`tests/diff_oracle.sh`)

Две фазы, обе без `-0` (реальные uid/gid):

- **static** (`tests/diff_oracle_probe.c`, freestanding raw-svc): нет
  `PT_INTERP`, поэтому Tier A недостижим; покрывает Tier B (`default`,
  `--no-preload`) и Tier C (`--no-preload --no-svc-patch`).
- **dynamic** (`tests/diff_oracle_dyn_probe.c`, hosted libc, вызовы через
  PLT): интерпретатор `ld-linux-aarch64`/`ld-musl-aarch64`, поэтому загрузчик
  внедряет `libfp_preload.so` (Tier A). Запуски `native`, `dyn-tier-a`,
  `dyn-no-preload`, `dyn-tier-c` идут с `--no-link2symlink` (результат
  `link(2)` отражает хост-ядро без гостевой symlink-эмуляции) и сравниваются
  байт-в-байт. Анти-вакуум: в сыром выводе `dyn-tier-a` обязательно
  `meta.preload_present=1`, в `native`/`dyn-no-preload`/`dyn-tier-c` — `0`,
  и каждый вывод завершается `meta.done=1`. Единственная строка,
  исключаемая из diff, — `meta.preload_present`.

Условия dynamic-фазы (если не выполнены, печатается `diff_oracle: SKIP dyn
phase (...)` и код выхода определяет только static-фаза):

- **glibc/musl хост** (CI `ubuntu-24.04-arm`): хост-сборка probe уже
  динамическая (`ld-linux-aarch64`/`ld-musl-aarch64`); `/lib`, `/lib64`,
  `/usr/lib`, `/usr/lib64` биндятся во временный fixture-rootfs, `ENVROOT`
  не требуется.
- **Android/bionic хост (Termux)**: нужен glibc dev-rootfs в `ENVROOT`
  (по умолчанию `tests/envs/roots`) с `usr/include/stdio.h`, multiarch
  заголовками `usr/include/aarch64-linux-gnu`, crt и `libc.so.6` (подходят
  `debian-upgrade`, `ubuntu-questing`); probe кросс-собирается
  `$CC --target=aarch64-linux-gnu --sysroot=ROOT` и биндится в этот rootfs
  (`-b probe:/probe:ro`, `-b workdir:/work`).
- **иначе**: `SKIP dyn phase` — покрытие Tier A в этом окружении не
  выполняется.

Hardlink happy-path зависит от хост-ФС/SELinux: на Termux в `/data` ядро
отвечает `EACCES` (native и fastproot совпадают), на CI ext4 проверяется
успешное создание. `--selftest` проверяет только static-фазу
(детектирование дивергенции `-0`).

## Provisioning

```sh
tests/envs/prepare_envs.sh            # извлечь отсутствующие rootfs и отчитаться
tests/envs/prepare_envs.sh --check    # только отчёт, без скачивания
tests/envs/prepare_envs.sh --install  # rootfs + базовый/опциональный tool set
tests/envs/prepare_envs.sh --force    # заменить плохой rootfs, сохранив .old.<ts>
tests/envs/prepare_envs.sh --only NAME
```

- Идемпотентно: готовый root с маркером не трогается. Источники — локальный
  кэш `proot-distro`, затем `$FP_ENVS_CACHE`, затем pinned URL и fallback-тег.
- Распаковка идёт от текущего пользователя, без `sudo`, в
  `roots/.<name>.extract.XXXXXX`; `dev/*` исключается для non-root, чтобы
  гостиной bind `/dev` не конфликтовал. После provisioning root остаётся
  owner-writable.
- `--check` возвращает 1 для отсутствующего базового rootfs (Debian/Ubuntu/
  Alpine) и для выбранного `--only`; дополнительные дистрибутивы не блокируют,
  если не запрошены. Ошибки опциональных пакетов дают `SKIP`.
- Список managed rootfs и размеры — в [`envs/README.md`](envs/README.md).

## Как добавить rootfs

1. **Ad-hoc:** распакуйте rootfs в `tests/envs/roots/<name>/` (с `etc/`, `bin/`,
   `usr/` сверху), проверьте `bin/fastproot --clean-env -0 -L -k
   6.6.0-fastproot -r ... /bin/sh -c 'echo ok'` и запускайте нужные скрипты с
   явным путём. `chains.sh`/`deep.sh` видят все каталоги `roots/`; новые
   rootfs не попадут в `tools_matrix.sh` по умолчанию.
2. **Managed:** добавьте имя в `prepare_envs.sh` (`NAMES`, `base_name`,
   `url_for`/`alt_url_for`, `strip_for`, при необходимости `install_tools`) и
   обновите `tests/envs/README.md`.
3. **Проверка:** `prepare_envs.sh --check`, затем
   `tests/tools_matrix.sh <root>`, `tests/chains.sh <root>`,
   `tests/perf_matrix.sh --runs 1 <root>`, `tests/run_all.sh --tier full`.
   Для скриптов матриц передавайте абсолютные пути (или пути от корня репозитория,
   которые скрипт сам абсолютизирует).
