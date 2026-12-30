# Android kernel compatibility for fastproot

Совместимость fastproot с Android/Linux ядрами `arm64` и политиками Android.
Проверка выполняется скриптом [`tests/kernel_probe.sh`](./tests/kernel_probe.sh);
сырой вывод не хранится в этом файле — его можно получить на целевом устройстве.

Поддерживаемый минимум: **Linux 4.4 (`arm64`)**. Более старые ядра вне
области поддержки. На 4.4–5.4 без `openat2`, `statx`, `close_range`,
`copy_file_range` и (при `CONFIG_CROSS_MEMORY_ATTACH=n`) `process_vm_readv`/
`process_vm_writev` работают встроенные fallback-ветки. Легенда: ✓ доступно,
— отсутствует (`ENOSYS`), **[I]** — вывод, не измеренный на конкретном
устройстве.

## 1. Измеренная база

Устройство из исходной проверки: `Linux 5.4.147-qgki-g68bcbbe937ad aarch64`,
Android, 4 KiB страницы, uid приложения.

Главный вывод: **на Android ограничивает не версия ядра, а seccomp-фильтр
zygote/app.** Нативные вызовы `openat2`, `faccessat2`, `fchmodat2`, `clone3`,
`futex_waitv`, `rseq`, `io_uring_setup`, `landlock_create_ruleset` и
`map_shadow_stack` получают `SIGSYS`, даже если ядро 5.4 их реализует. Внутри
fastproot они эмулируются, пробрасываются нативно при подтверждённой
feature-probe поддержке ядра (`rseq`, robust list) или возвращают `ENOSYS`,
потому что обработчик `SIGSYS` превращает untagged trap Android в `-ENOSYS`, а
`svc`-патчер понижает pathname-вызовы к legacy-вариантам.

`bash tests/kernel_probe.sh` занимает около 10 секунд на холодном устройстве
(2–3 секунды с прогретым кэшем). Меняйте его под конкретное устройство и
считайте результат probe авторитетным.

## 2. Матрица версий ядра

Версии появления syscall (man-pages и исходники ядра):

| Ядро | Новые вызовы относительно предыдущей строки |
|---|---|
| 4.4 | базовый минимум: `memfd_create` (3.17), `process_vm_readv/writev` (3.2, при `CONFIG_CROSS_MEMORY_ATTACH=y`) |
| 4.14 | `statx` (появился в 4.11) |
| 4.19 | `rseq` |
| 5.4 | `io_uring_setup`, `clone3`, `pidfd_open` (ещё нет `openat2`, `pidfd_getfd`, `faccessat2`) |
| 5.10 | `openat2`, `pidfd_getfd`, `faccessat2` |
| 5.15 | `landlock_create_ruleset` |
| 6.1 | `futex_waitv` |
| 6.6 | `fchmodat2` |
| 6.8 | `statmount`, `listmount` |
| 6.12 | то же, что 6.8 |

Примечания:

- `openat2` появился в 5.6, `pidfd_getfd` — в 5.6, `faccessat2` — в 5.8,
  `io_uring_setup` — в 5.1, `clone3` — в 5.3, `pidfd_open` — в 5.3.
- `memfd_create` есть начиная с 3.17 во всех строках; `memfd_secret` (5.14)
  fastproot не использует.
- `utimensat(AT_EMPTY_PATH)` поддержан ядром начиная с 5.8; на 4.4–5.7
  пустой путь с `AT_EMPTY_PATH` пробрасывается нативно и может вернуть
  ошибку. `futimens(fd)` / `utimensat(fd, NULL, ...)` работает на всех
  поддерживаемых ядрах.
- `process_vm_readv`/`process_vm_writev` на 4.4 могут отсутствовать
  (`ENOSYS`, в частности при `CONFIG_CROSS_MEMORY_ATTACH=n`) или быть
  запрещены (`EPERM`/`EACCES`). fastproot защёлкивает `g_pvm_unavailable` и
  переводит копирование guest↔loader на проверку диапазона по
  `/proc/self/maps`, memfd (если доступен) и прямой `memcpy`; при
  установленном гостевом seccomp используется тот же безопасный порядок.
- `map_shadow_stack` — функция x86 CET. Номер 453 добавлен в generic-таблицу
  6.8, но на `arm64` реализации нет, поэтому результат — `ENOSYS` на всех
  ядрах.
- `close_range` (5.9) имеет fallback в `src/trap.c`: flags `0`,
  `CLOSE_RANGE_CLOEXEC` и `CLOSE_RANGE_UNSHARE` проходят валидацию
  (маска 6); `UNSHARE` на ядрах < 5.9 явно возвращает `ENOSYS`. На старых
  ядрах fallback сканирует host `/proc/self/fd` и пробрасывает ошибки.
- `pidfd_open`/`pidfd_getfd` пробрасываются нативно; старые ядра естественно
  возвращают `ENOSYS`.
- `clone3` транслируется в `clone` для простых форм (без pidfd/set_tid/
  cgroup; биты ≥ 32 в `flags`, сигнал в младшем байте `flags`,
  `CLONE_PIDFD` и `exit_signal > 64` дают `EINVAL`, прочие
  неподдерживаемые формы — fail-closed `ENOSYS`). `futex_waitv`
  пробрасывается нативно при подтверждённой поддержке ядра
  (`fp_have(FP_FEAT_FUTEX_WAITV)`), иначе `ENOSYS`. `rseq` и
  `set_robust_list` feature-probed: при подтверждённой поддержке ядра
  передаются нативно (`fp_have(FP_FEAT_RSEQ)`), иначе возвращают
  `ENOSYS`.

## 3. Android app seccomp

Android применяет один фильтр к uid zygote-приложения. Он строится из bionic
`SYSCALLS.TXT` плюс списков `SECCOMP_ALLOWLIST_COMMON/APP.TXT` и
`SECCOMP_BLOCKLIST_COMMON/APP.TXT`; заблокированный вызов даёт
`SECCOMP_RET_TRAP` → `SIGSYS` с `si_code == SYS_SECCOMP`.
[`SetUpSeccompFilter`](https://android.googlesource.com/platform/frameworks/base/+/HEAD/core/jni/com_android_internal_os_Zygote.cpp)
зависит от uid, а не от `targetSdk`: **`targetSdk = 28` не расширяет и не сужает
набор syscall**. Вендорские дополнения и версия Android меняют таблицу; единой
публичной таблицы по API level нет, probe на устройстве важнее AOSP HEAD.

Текущий bionic `SYSCALLS.TXT` содержит `statx`, `memfd_create`, `pidfd_open`,
`pidfd_getfd`, но не содержит `openat2`, `faccessat2`, `fchmodat2`,
`futex_waitv`, `rseq`, `io_uring_*`, `landlock_*`, `statmount`/`listmount`,
`map_shadow_stack`, `memfd_secret`. `clone3` отсутствует в `SYSCALLS.TXT`, но
добавлен в `SECCOMP_ALLOWLIST_COMMON.TXT` на `android15-release` и `main`; на
измеренном Android 12-устройстве он блокируется.

| Возможность | App seccomp | Поведение fastproot |
|---|---|---|
| `statx`, `memfd_create`, `pidfd_*` | разрешены | пробрасываются (`trap.c`) |
| `openat2` | **заблокирован** | эмуляция после трансляции: `BENEATH`/`IN_ROOT`/`NO_MAGICLINKS`/`NO_SYMLINKS`/`NO_XDEV`/`CACHED`; `resolve=0` — host `openat2` или `openat`; runtime `ENOSYS` → `openat` |
| `faccessat2` | **заблокирован** | проверка mode/flags/null/empty, затем `faccessat`; поддержка `AT_SYMLINK_NOFOLLOW`, `AT_EMPTY_PATH`, `O_PATH` |
| `fchmodat2` | **заблокирован** | проверка и `fchmodat`/`fchmod`; поддержка `AT_SYMLINK_NOFOLLOW`, `AT_EMPTY_PATH`, `O_PATH` |
| `clone3` | **заблокирован ≤ Android 14; разрешён Android 15+** | трансляция в `clone` для простых форм; неподдерживаемые — `ENOSYS`/`EINVAL` |
| `futex_waitv` | **заблокирован** | нативно при поддержке ядра (`fp_have`), иначе `ENOSYS` |
| `rseq` | **заблокирован** | feature-probe: нативно при поддержке ядра, иначе `-ENOSYS` |
| `io_uring_*` | **заблокированы** | `-ENOSYS` |
| `landlock_create_ruleset`, `map_shadow_stack`, `memfd_secret` [I] | **заблокированы** [I] | попадают в gate и возвращают `ENOSYS` |
| `statmount`/`listmount` [I] | **заблокированы** [I] | `ENOSYS` [I] |

Итог: на Android 6.8-ядро не открывает гостю `openat2`, `faccessat2`,
`fchmodat2`, `landlock` или `statmount` — работают эмуляция и downgrade-слой
fastproot. Возвращать `ENOSYS`, а не `EPERM`, важно: glibc, musl и Go делают
legacy-fallback только на `ENOSYS`.

## 4. Страницы 4 KiB и 16 KiB

AOSP поддерживает userspace для 16 KiB начиная с линии `android14-6.1`
(`CONFIG_ARM64_16K_PAGES`); 16 KiB доступны только на `arm64`. Android 15+
устройства могут поставляться с 4 KiB или 16 KiB; Google Play требует
16 KiB-совместимость для приложений с `targetSdk 35+`.

| Линия ядра | AOSP userspace 16 KiB |
|---|---|
| 4.14 / 4.19 / 5.4 / 5.10 / 5.15 | не поддерживается в AOSP; на практике 4 KiB |
| 6.1 (`android14-6.1`) | первая поддерживаемая линия |
| 6.6 / 6.8 / 6.12 | поддерживается; 16 KiB не зависит от версии |

Правило ELF на 16 KiB: каждый `PT_LOAD` имеет `p_align >= 0x4000`,
`p_offset` сравним с `p_vaddr` по модулю размера страницы, два `PT_LOAD` не
делят одну 16 KiB-страницу; смещения `mmap` выровнены.

В текущем дереве:

- `bin/fastproot` и `bin/fastproot-loader`: `p_align = 0x4000`.
- `debian-trixie/bin/sh`, `apt-get`, `alpine/bin/busybox`: `p_align = 0x10000`.
- Loader обрабатывает пересекающиеся `PT_LOAD` и `p_align < page_size`, копирует
  точные байты сегментов, объединяет защиты страниц и обнуляет только BSS-хвост;
  `svc_patch` восстанавливает права по объединению флагов.
- CI проверяет `p_align >= 0x4000` у всех поставляемых ELF.
- Настоящий 16 KiB smoke остаётся ручным/устройственным шагом
  (`./tests/kernel_probe.sh`), а не release-гейтом.

Учтённые kernel-особенности:

- `MAP_FIXED_NOREPLACE` появился в 4.17 и игнорируется на ядрах < 4.17
  (включая 4.4/4.14); `ET_EXEC` и gate-маппинг проверяют фактический адрес
  (`base_res != min_va`), иначе возвращается `ENOEXEC`.
- Синтетические `stat`/`statx` отдают `st_blksize`/`stx_blksize` по
  `g_page_size`, а не фиксированные 4096.
- 128 KiB `stack_pad` (и столько же runtime altstack), relay-стратегия
  `0x10000`, scratch-пул и `PATH_MAX` не зависят от размера страницы.
- Altstack-порог (`4096..24576`) оставлен как есть: 16 KiB altstack
  классифицируется как tight, это поведение/скорость, не корректность.

## 5. BTI (Branch Target Identification)

`HWCAP2_BTI` — бит 17 (`1 << 17`) в `AT_HWCAP2`, а не в `AT_HWCAP`.
Устройство и ядро с BTI и гость, собранный с `-mbranch-protection=bti`
(GNU property `AARCH64_FEATURE_1_BTI`, landing pads `bti`), поддерживаются и
проверяются в CI: QEMU Linux 6.12 16 KiB с `-cpu max`, проба
`tests/bti_probe.c` под fastproot по умолчанию, с `--no-svc-patch` и с
`--wx-so-fallback` (маркер `FP_QEMU_BTI_PASS`; на профиле 4.4 —
`FP_QEMU_BTI_SKIP`).

Политика сборки fastproot: собственные бинарники (`bin/fastproot`,
`fastproot-loader`, `libfp_preload.so`) собираются с
`-mbranch-protection=none` намеренно — без `pac-ret` из-за ручных
asm-переходов (gate/SIGSYS/relay) и совместимости с Linux 4.4. Строгое
принуждение BTI для `LD_PRELOAD`-библиотеки (`libfp_preload.so`) не
заявляется: она не является BTI-ELF и маппится без `PROT_BTI`.

## 6. Политики Android

- **SELinux / vendor.** `/proc/uptime` (и на том же семействе `/proc/stat`,
  `/proc/loadavg`) может быть `EACCES` для app uid; `--fake-proc-stat=on`
  синтезирует эти файлы по умолчанию. `NETLINK_AUDIT` возвращает
  `EPROTONOSUPPORT` (shadow-utils считает, что аудита нет). `/dev/shm`
  отсутствует и виртуализируется.
- **Хранилище и hardlinks.** App-private storage отвечает `EACCES` на `link()`;
  адаптивный link2symlink включён по умолчанию, `--no-link2symlink` вернёт
  ошибку. `O_TMPFILE` открывается, но `linkat(AT_EMPTY_PATH)` возвращает
  `ENOENT` без `CAP_DAC_READ_SEARCH`; надёжный путь — named temp + rename.
  `/sdcard` на Android 11+ — FUSE/MediaProvider: `link`, `symlink`, `O_TMPFILE`
  часто не поддерживаются.
- **Phantom process killer (Android 12+).** ОС убивает лишних потомков
  приложения (глобальный лимит около 32, плюс CPU/freezer). Это не исправляется
  внутри fastproot: снижайте fan-out, запускайте daemon с `--clean-env` и
  явными путями; при необходимости отключайте монитор в настройках устройства.
- **`targetSdk = 28`.** Не влияет на seccomp и path translation. Android 15
  разрешает установку (минимум 24), legacy storage работает до 30, но FUSE и
  phantom killer действуют и на 28. `targetSdk >= 29` запрещает `execve`
  бинарников из `app_data_file`; для APK нужен проверенный путь через
  `nativeLibraryDir`/`libddexec` (пока не E2E).

## 7. Как проверить устройство

```sh
bash tests/kernel_probe.sh
# точечно: те же syscalls из native и из гостя
```

Проверяйте: `uname -r`, `getconf PAGESIZE`, `PT_LOAD p_align` гостевых ELF,
результаты `openat2`/`faccessat2`/`fchmodat2`/`clone3`/`futex_waitv`/`statx`,
`/proc/uptime`, `NETLINK_AUDIT`, `/dev/shm` и hardlink. Сырой вывод приложите к
issue/ADR, если на устройстве обнаружено расхождение с таблицами выше.
Поля для результатов, проверка noexec/anon-copy, BTI и 16 KiB на физическом
устройстве — в [`docs/how-to/android-physical-checklist.md`](docs/how-to/android-physical-checklist.md).

Источники: [bionic SYSCALLS.TXT](https://android.googlesource.com/platform/bionic/+/HEAD/libc/SYSCALLS.TXT),
[Zygote SetUpSeccompFilter](https://android.googlesource.com/platform/frameworks/base/+/HEAD/core/jni/com_android_internal_os_Zygote.cpp),
[AOSP 16 KiB pages](https://source.android.com/docs/core/architecture/16kb-page-size/16kb),
[Android page-size guide](https://developer.android.com/guide/practices/page-sizes),
[Android 15 behavior changes](https://developer.android.com/about/versions/15/behavior-changes-all),
[sdcardfs deprecation](https://source.android.com/docs/core/storage/sdcardfs-deprecate),
[phantom-process notes](https://github.com/agnostic-apollo/Android-Docs/blob/master/en/docs/apps/processes/phantom-cached-and-empty-processes.md).
