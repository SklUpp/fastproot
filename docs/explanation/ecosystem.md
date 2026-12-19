# Экосистема и заимствуемые идеи

Сравнение с соседними rootless-реализациями для Android/Termux. Цель — не копировать
код, а зафиксировать, какие архитектурные идеи стоит перенести в fastproot.

## termux/proot и termux/proot-distro

- [termux/proot](https://github.com/termux/proot) — классический ptrace-транслятор;
  seccomp-фильтр используется только для ускорения и перехвата части системных
  вызовов, а не для замены ptrace. В `src/tracee/seccomp.c` `openat2` сводится к
  `openat` с потерей большинства `resolve`-флагов (кроме специальной обработки
  `RESOLVE_IN_ROOT`).
- [termux/proot-distro](https://github.com/termux/proot-distro) — готовые rootfs,
  bind-mounts Android-разделов (`/system`, `/apex`, `/vendor`, `/linkerconfig`),
  хранилище `/sdcard` и фейковые файлы `/proc`/`/sys` из `proot_distro/sysdata.py`.
  Опции `--isolated` и `--minimal` управляют объёмом проброса хоста.

Что уже есть в fastproot: селективный bind-профиль, синтез
`/proc/{stat,loadavg,uptime,cmdline,environ,auxv,mounts}`, совместимость с флагами
`proot-distro login`, более полная трансляция `openat2` (включая `BENEATH`,
`IN_ROOT`, `NO_MAGICLINKS`, `NO_SYMLINKS`, `CACHED`). В `scripts/fp-rootfs`
реализованы готовые профили `--isolated` (только базовые `/dev`, `/proc`, `/sys`;
без автоматических `/system`/`/apex`/`/vendor`) и `--minimal` (он же плюс
`--no-android-compat --fake-proc-stat=off`), с приоритетом явных
`--shared-tmp`/`--shared-home`; покрытие — `tests/fp_rootfs.sh`.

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
getdents, opt-in abstract `AF_UNIX` и длинные pathname-сокеты. Остаются
эмуляция `rtnetlink`, guest `ptrace`/debugger и явный ADR для оставшихся
namespace-поверхностей; SysV IPC остаётся осознанно fail-closed (см. ADR 0006),
пока не появится per-namespace broker.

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

Для fastproot это в первую очередь образец для `--ephemeral`/слоёв: сейчас
изменяемый rootfs копируется целиком, а userspace overlay или
`FICLONE`/`copy_file_range`-baseline дал бы мгновенный старт и откат.
GPU-слой и resource controls — отдельные продуктовые функции, не часть
path engine.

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
- Реализовано: userspace `--overlay=DIR` (ленивый copy-up с whiteout-маркерами и слиянием каталогов); остаётся истинный kernel overlay/CoW без копирования открытых файлов,
  реальный Android 16 KiB E2E и APK instrumentation. Вне текущего объёма:
  resource controls, rtnetlink-эмуляция, SysV/POSIX-mq broker и guest
  `ptrace`/debugger.
