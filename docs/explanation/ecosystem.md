# Экосистема и заимствуемые идеи

Сравнение с соседними rootless-реализациями для Android/Termux. Цель — не копировать
код, а зафиксировать, какие архитектурные идеи стоит перенести в fastproot.

## Проекты и границы заимствования

Проверено по дереву репозитория и `Makefile`: внешние исходники, заголовки,
библиотеки, бинарники и `NOTICE` перечисленных проектов не вендорятся —
собираются только локальные файлы `src/`, `include/` и `contrib/`.
Заимствование ограничено интерфейсами, CLI-совместимостью и архитектурными
идеями; совпадение идеи у нескольких проектов не означает копирования кода.

| Проект | Лицензия upstream | Что учитывается в fastproot | Код |
|---|---|---|---|
| proot-me/PRoot, termux/proot | GPL-2.0-or-later | модель трансляции путей и bind'ов, `ptrace`-эталон и бенчмарки, CLI (`-r/-b/-w/-0/-i/-k` и др.), идеи `fake_id0`, `link2symlink`, `mountinfo`, отсутствие SysV IPC | самостоятельная реализация; исходники, `COPYING`, патчи и `proot`-библиотеки не включены |
| termux/proot-distro | GPL-3.0-or-later | имена команд и раскладка `$PREFIX/var/lib/proot-distro/installed-rootfs`, флаги `--distro`/`--clean-env`/`--shared-tmp`/`--termux-home`, идеи профилей и lifecycle | независимая реализация `scripts/fp-rootfs`; код не копировался |
| sylirre/fake-chroot-ng | Apache-2.0 | seccomp `RET_TRAP`→`SIGSYS`, freestanding loader, `svc`-патчинг, `/dev` whitelist с синтетическим `getdents`, идеи `/proc` и abstract sockets, `termios2`/`TIOCGSID` и `NETLINK_AUDIT` | независимая реализация; исходники и `NOTICE` upstream не включены |
| wahyuzero/uproot | MPL-2.0 | userspace layering (`--ephemeral`, `--upper`, `--diff`, overlay) и идея одного freestanding-бинарника | независимая реализация; файлы не включены |
| termux/termux-exec | Apache-2.0 (документация — MIT) | идея `LD_PRELOAD` для shebang/loader; fastproot добавляет собственные `svc`- и `SIGSYS`-tier'ы | собственный freestanding preload; код не включён |
| Droid-Deck/DroidDeck | GPL-3.0 | независимый ориентир для in-process preload/fast path, `svc`-patching, Android loader из `nativeLibraryDir` и seccomp-совместимости; код и патчи не включены | не заимствован; см. раздел ниже |
| coderredlab/proroot | проприетарная (анализ через DroidDeck) | только идеи из вторичного разбора; бинарники и код не включены и не исследовались как источник | не заимствован |
| bubblewrap / namespaces | — | только объяснение модели mount namespace | не заимствуется |

В `scripts/fp-rootfs` эта граница зафиксирована комментарием `Ideas only ...
no code copied`. Файл лицензии самого fastproot в репозитории отсутствует,
поэтому условия переиспользования его кода пока не определены; на идеи и
интерфейсы copyleft-лицензии upstream автоматически не распространяются.

## Механизмы: что откуда

| Механизм | Где встречается в upstream | Что сделано в fastproot |
|---|---|---|
| CLI, rootfs, bind и профили | PRoot (`-r`, `-b`, `-w`, `-0`, `-i`, `-k`, `-L`, `--kill-on-exit`), proot-distro (`--distro`, `--isolated`, `--minimal`, `--shared-tmp`) | `src/fastproot.c` и `scripts/fp-rootfs`: совместимый разбор и свои профили; `--kill-on-exit` реально управляет adopted-потомками, `--sysvipc`/`--ashmem-memfd` — только принятые no-op |
| Трансляция путей и bind'ов | PRoot `path/` и `binding.c` | собственный `src/path.c`; `:ro`, `BENEATH`/`IN_ROOT`/`NO_XDEV`, magic links, overlay-хуки |
| `fake_id0` | PRoot `extension/fake_id0` | `src/trap.c`: `fake_set*id`, виртуальные uid/gid и проверки владения; код свой |
| `link2symlink` и скрытые backing-файлы | PRoot `link2symlink`, `hidden_files`, `fix_symlink_size` | собственные `.fp.l2s.*`, скрытие в `getdents64` и `st_nlink=2`; `readlink`/stat разворачиваются в `src/trap.c` |
| `svc #0` relay и patching | fake-chroot-ng `--rewrite`, DroidDeck `ProotFastPath`/`proroot`-анализ | свой `src/svc_patch.c`: патч главного ELF и `PT_INTERP`, relay в ±128 MiB, Build-ID-кэш; `--no-svc-patch` |
| Preload-слой | termux-exec, DroidDeck `NativeGuest`/fastpath | собственный freestanding `libfp_preload.so` (Tier A), подключение/снятие по типу libc; no-op-флагов и env-хуков DroidDeck нет |
| Seccomp + `SIGSYS` и сохранение сигнала | fake-chroot-ng, DroidDeck/PRoot-патчи | собственный BPF + `SECCOMP_RET_TRAP`; виртуализация `rt_sigprocmask`/`rt_sigaction`, приватный altstack; `ADR 0002` |
| `/proc`-синтез | fake-chroot-ng (расширенный), PRoot `mountinfo`, proot-distro `sysdata.py` | `/proc/self/{status,maps,cmdline,environ,auxv}`, `/proc/{mounts,stat,loadavg,uptime}` и `--fake-proc-stat`; `/proc/self/mountinfo` и общий реестр `--shared-proc` не реализованы |
| `/dev` whitelist и синтетический `getdents` | fake-chroot-ng | whitelist устройств и дописывание имён в `src/trap.c`; широкий bind `/dev` не нужен |
| `termios2`, `TIOCGSID`, `NETLINK_AUDIT` | fake-chroot-ng README | `src/trap.c`: `TCGETS2`/`TCSETS2*` → `TCGETS`/`TCSETS*`, `TIOCGSID` → `getsid`, audit-netlink → `EPROTONOSUPPORT` |
| Abstract `AF_UNIX` и длинные pathname | fake-chroot-ng (изоляция), PRoot/DroidDeck (длинные имена) | opt-in `--isolate-abstract-sockets` с тегом по rootfs; длинные pathname через alias в приватном `rt_dir`; по умолчанию sharing |
| Snapshot и userspace overlay | uProot (`--lower`, `--upper`, `--ephemeral`, `--diff`) | `--ephemeral`/`--upper`/`--diff` и ленивый `--overlay=DIR` с `.fp-wh`; это полные/послойные копии, не kernel overlay |
| SysV IPC / `--ashmem-memfd` | PRoot (`--sysvipc`, `--ashmem-memfd`), fake-chroot-ng (broker) | не эмулируется; на Android `SECCOMP_RET_KILL`; флаги приняты как no-op ради `PD_PROOT_BIN`; ADR 0006 |
| Android-blocked syscalls | PRoot-патчи DroidDeck, fake-chroot-ng | собственные `ENOSYS`/legacy fallback (`openat2`, `renameat2`, `faccessat2`, `fchmodat2`, `close_range`, `statx`) и safe-copy через memfd |
| Android-упаковка и запуск из `nativeLibraryDir` | DroidDeck `NativeGuest`/`libddexec.so` | `fastproot-loader` можно запускать из `nativeLibraryDir`; в README/ARCHITECTURE пока зафиксирован проверенный путь `targetSdk = 28`, 29+ не заявляется |

## termux/proot и termux/proot-distro

- [termux/proot](https://github.com/termux/proot) — классический `ptrace`-транслятор;
  трейсер останавливает каждый syscall на входе и выходе, включая сырые
  `svc #0` в статических и JIT-бинарниках, и может менять вызов/эмулировать
  результат. Это даёт перехват шире, чем `LD_PRELOAD` или `seccomp`, но ценой
  двух остановов на syscall и одного последовательного цикла `event_loop()`.
  В Termux-форке есть `--sysvipc`: эмуляция SysV shared memory (в разных
  сборках через `libandroid-shmem` или собственную реализацию), не создающая
  настоящих kernel-объектов и namespace-границ.
- [termux/proot-distro](https://github.com/termux/proot-distro) — готовые rootfs,
  bind-mounts Android-разделов (`/system`, `/apex`, `/vendor`, `/linkerconfig`),
  хранилище `/sdcard` и фейковые файлы `/proc`/`/sys` из `proot_distro/sysdata.py`.
  Опции `--isolated` и `--minimal` управляют объёмом проброса хоста.

Что уже есть в fastproot: селективный bind-профиль, синтез
`/proc/{stat,loadavg,uptime,cmdline,environ,auxv,mounts}`, совместимость с флагами
`proot-distro login`, более полная трансляция `openat2` (включая `BENEATH`,
`IN_ROOT`, `NO_MAGICLINKS`, `NO_SYMLINKS`, `NO_XDEV`, `CACHED`). В
`scripts/fp-rootfs` реализованы готовые профили `--isolated`
(только базовые `/dev`, `/proc`, `/sys`; без автоматических
`/system`/`/apex`/`/vendor`) и `--minimal` (он же плюс
`--no-android-compat --fake-proc-stat=off`), с приоритетом явных
`--shared-tmp`/`--shared-home`; покрытие — `tests/fp_rootfs.sh`.

### Где модели расходятся

| Аспект | Termux PRoot (`ptrace`) | fastproot (без `ptrace`) |
|---|---|---|
| Перехват | остановка на каждом syscall, включая статику/JIT | seccomp BPF + `svc`-патч + preload; отмеченные nr идут в `SIGSYS`, остальные — нативно или Tier 0 |
| SysV IPC | `--sysvipc` эмулирует `shm*` (не реальные kernel-объекты) | не перехватывает и не эмулирует; на Android `shmget`/`semget`/`msgget` убиваются платформенным `SECCOMP_RET_KILL`; `--sysvipc` — принятый no-op |
| `ptrace(2)` | занят трейсером процесса/конфликтует с вложенной отладкой | не перехватывается; гостевой `gdb` работает с `handle SIGSYS nostop noprint pass` для trap-путей |
| Стоимость | 2 останова на syscall, узкое место в одном трейсере | нативные Tier 0; `svc`-патч/preload/`SIGSYS` — без смены процесса |
| Namespaces/mount | не даёт; эмулирует только видимые пути и часть ответов | не даёт; fail-closed `ENOSYS` |
| Rootfs | готовый rootfs снаружи | готовый rootfs снаружи (`-r PATH`); поставка — пользователь, `proot-distro` или `scripts/fp-rootfs`, не runtime |

Вывод: PRoot может закрыть отдельные дыры вроде SysV shared memory ценой
постоянного трейсера; fastproot не пытается подменить ядро и оставляет такие
вызовы нативными (на Linux-хосте, если политика их разрешает) либо
недоступными (на Android). Это записано в ADR 0001 и ADR 0006; менять модель
надо отдельным ADR, а не ожиданием, что seccomp-стек обойдёт `RET_KILL`.

## sylirre/fake-chroot-ng

[chroot-ng](https://github.com/sylirre/fake-chroot-ng) — близкий по духу
container: seccomp `RET_TRAP` + `SIGSYS` вместо ptrace, собственный
freestanding ELF loader, AArch64, Apache-2.0. В README и `docs/DESIGN.md` описаны
функции, которые fastproot уже частично реализует или держит в roadmap:

- полноценная виртуализация `/proc`: скрытие host-процессов, синтез
  `mounts`/`mountinfo`/`maps`/`status`, общий реестр процессов для
  `--shared-proc`;
- `/dev` как whitelist (`null`, `zero`, `full`, `random`, `urandom`, `tty`,
  `ptmx`, `pts/*`, `shm/*`, `fd/*`), а не широкий bind `/dev`; `getdents64`
  дописывает синтетические имена и точки bind-монтирования;
- изоляция abstract `AF_UNIX`-сокетов по rootfs с опцией
  `--share-abstract-sockets`, а также сохранение длинных pathname-сокетов
  (в fastproot — через стабильный alias в приватном runtime-каталоге, переживающий закрытие bind-fd);
- эмуляция `rtnetlink` для Android-доменов, где ядро отвечает `EACCES`;
- SysV IPC (shm/sem/msg) через per-namespace broker на `memfd`/`ashmem`,
  POSIX mq → `ENOSYS`;
- эмуляция `ptrace(2)` внутри гостя (`strace`, `gdb`, вложенный `proot`);
- явная граница модели угроз: containment, а не sandbox; гость делит
  адресное пространство с runtime.

В fastproot уже реализованы `maps`/`status`, whitelist `/dev` с синтетическим
getdents, `termios2`/`TIOCGSID`, `NETLINK_AUDIT` и opt-in abstract `AF_UNIX`,
а также длинные pathname-сокеты. `/proc/self/mountinfo` и общий реестр
процессов `--shared-proc` пока не реализованы. Host `ptrace` не
перехватывается и остаётся доступен гостю (для `gdb` на trap-путях нужно
`handle SIGSYS nostop noprint pass`); chroot-ng эмулирует вложенный `ptrace` для
isolated-процессов, тогда как fastproot сознательно оставляет реальный.
Эмуляция `rtnetlink` и SysV IPC через broker в текущую модель не входят:
SysV IPC на Android упирается в платформенный `SECCOMP_RET_KILL` (ADR 0006),
а mount/namespaces остаются fail-closed `ENOSYS`; для их появления нужна
другая модель перехвата, а не расширение seccomp-слоя.

## Droid-Deck/DroidDeck

[DroidDeck](https://github.com/Droid-Deck/DroidDeck) — Android-приложение
(GPL-3.0), запускающее Steam/Linux-окружение; это не библиотека и не runtime,
но его `docs/development/proot-performance.md`, `proroot-analysis.md` и
`NativeGuest.kt` полезны как независимая проверка дизайна:

- `ProotFastPath`/`libddfastpath.so` и патчи `tools/proot/patches/0001–0029`
  добавляют к `ptrace`-PRoot быстрый preload и in-process relay для path-
  вызовов; замеры показывают стоимость `SIGSYS` ~0.83 µs против 6–60 µs у
  `ptrace`/seccomp-user-notify и подтверждают, что проверку IP/аргументов
  в BPF нужно ставить после диспетчеризации по номеру syscall.
- `NativeGuest` (`libddnatv-hook.so`, `libddexec.so`) запускает glibc напрямую
  на Android: hook делает трансляцию путей и exec, `ElfSeccompPatch` заранее
  патчит `ld.so`/`libc` для `rseq`, `set_robust_list`, `clone3` и termios2.
  Это полезный ориентир для `--no-svc-patch`/будущего снижения цены Tier C, но
  в fastproot код и бинарные патчи DroidDeck не включены.
- `libddexec.so` показывает, как Android-приложение с `targetSdk >= 29` может
  запускать ELF из data-каталога через loader в `nativeLibraryDir`; в
  fastproot `fastproot-loader` уже можно запускать из `nativeLibraryDir`, но
  поддержка сценария 29+ пока не проверена E2E и не обещается в README.
- `proroot-analysis.md` разбирает проприетарный `coderredlab/proroot`: его
  бинарники и код в fastproot не используются и не поставляются; из анализа
  взяты только общие идеи in-process `svc` relay/SIGSYS fallback, уже
  реализованные собственным `svc_patch.c`/`trap.c`.

Не берём из DroidDeck: Steam/FEX/Proton-обвязку, GPU/audio/HUD, env-ключи
`PROOT_FP_*`/`DDNATV_*` как формат конфигурации (в fastproot есть приватный
`FP_CFG_FD`/`FP_CFG_FILE`) и привязку к конкретным Android-пакетам.

## wahyuzero/uproot

[uProot](https://github.com/wahyuzero/uproot) — ещё один ptrace-free runtime для
Android/Termux и обычного Linux (MPL-2.0, один статический бинарник, ранний
статус). Полезные идеи:

- userspace OverlayFS: `--lower`, `--upper`, `--ephemeral`, `--diff`;
- исполнение с `/sdcard` и перенос hardlink-проектов из `proot-distro`;
- resource controls (`--max-procs`, `--anti-lmkd`, `--fake-ram`, `--cpu-pin`)
  и опциональный GPU sidecar;
- заявленная поддержка 4/16 KiB страниц (16 KiB на устройствах пока требует
  проверки) и бенчмарки на реальных устройствах.

Для fastproot это образец для слоёв: `--ephemeral`, `--upper=DIR`, `--diff` и
userspace `--overlay=DIR` (ленивый copy-up с whiteout-маркерами и слиянием
каталогов) уже реализованы. Это не kernel overlay: изменённые файлы lower
копируются целиком, а `FICLONE`/`copy_file_range` используются только как
ускорение снимков. GPU-слой и resource controls — отдельные продуктовые
функции, не часть path engine, и в текущий объём не входят.

## termux/termux-exec

[termux-exec-package](https://github.com/termux/termux-exec-package) решает
shebang/`execve` через `LD_PRELOAD` и прямой loader. Ограничение известно:
статически слинкованные ELF и программы с raw `svc #0` не перехватываются.
fastproot уже закрывает эту нишу Tier A (preload), Tier B (`svc`-патчинг) и
Tier C (`SIGSYS`); из проектов стоит сохранять совместимость с `$PREFIX` и
`termux-exec` при запуске Termux-инструментов, не полагаясь на preload как
единственный механизм.

## bubblewrap и пространства имён

[bubblewrap](https://github.com/containers/bubblewrap) и `unshare`/`chroot`
дают настоящие mount namespaces, но на Android app-домене без root и
user namespaces они недоступны. Поэтому fastproot продолжает полагаться на
пользовательскую трансляцию путей и трактует изоляцию как containment, а не как
границу безопасности.

## Ближайший план

- Реализовано: `/proc/self/status`/`maps`, `openat2 RESOLVE_NO_XDEV` (по
  `st_dev` и virtual mount domain настроенных bind-ов, включая bind на одной
  ФС), `NO_SYMLINKS`, общий RO-inode реестр и `SCM_RIGHTS`-пин,
  `memfd_create`+`execveat`, gate всех non-thread `clone` с изоляцией
  fork-детей (включая glibc `posix_spawn` и default JDK `ProcessBuilder`),
  clone-потоки получают собственный altstack, `/dev` whitelist + синтетический
  `getdents64`, opt-in изоляция abstract `AF_UNIX` (`--isolate-abstract-sockets` /
  `--share-abstract-sockets`), pathname `AF_UNIX` >108 байт через стабильный
  приватный runtime alias, snapshot-режимы `--ephemeral`/`--upper=DIR` с `--diff`,
  сохранением hardlink/FIFO/mtime/xattr и ускорением `FICLONE` →
  `copy_file_range` → `read/write`.
- Реализовано: userspace `--overlay=DIR` (ленивый copy-up с whiteout-маркерами
  и слиянием каталогов).
- Вне текущего объёма: настоящий kernel overlay/CoW без копирования открытых
  файлов, Android 16 KiB E2E и APK instrumentation, resource controls,
  `rtnetlink`-эмуляция, SysV/POSIX-mq broker и эмуляция guest `ptrace`.
  Последние четыре требуют другой модели перехвата (ptrace/LD_PRELOAD/демон);
  реальный `ptrace` при этом остаётся доступен отладчику гостя, см.
  [ADR 0006](../adr/0006-no-sysv-ipc.md) и [`LIMITATIONS.md`](../../LIMITATIONS.md).
