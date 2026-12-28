# Экосистема и заимствованные идеи

Сравнение с соседними rootless-реализациями для Android/Termux. Код upstream в
fastproot не вендорится: используются интерфейсы, CLI-совместимость и
архитектурные идеи. Сторонние лицензии и таблица происхождения по файлам —
в [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

## Что и откуда

| Проект | Что учитывается в fastproot | Граница |
|---|---|---|
| [proot-me/PRoot](https://github.com/proot-me/PRoot), [termux/proot](https://github.com/termux/proot) | CLI и bind-модель (`-r`, `-b`, `-w`, `-0`, `-i`, `-k`, `-L`), эталон `ptrace` и бенчмарки, идеи `fake_id0`, `link2symlink`/скрытых файлов, `mountinfo` | собственные `path.c`, `trap.c`; исходники и патчи не включаются |
| [termux/proot-distro](https://github.com/termux/proot-distro) | раскладка `$PREFIX/var/lib/proot-distro/installed-rootfs`, имена команд, флаги `--distro`, `--clean-env`, `--shared-tmp`, `--termux-home`, идеи профилей и lifecycle | `scripts/fp-rootfs` — самостоятельная реализация; код не копировался |
| [sylirre/fake-chroot-ng](https://github.com/sylirre/fake-chroot-ng) | seccomp `RET_TRAP` → `SIGSYS`, freestanding loader, `svc`-патчинг, `/dev` whitelist с синтетическим `getdents`, `/proc`, abstract `AF_UNIX`, `termios2`/`TIOCGSID`, `NETLINK_AUDIT` | собственные `loader.c`, `svc_patch.c`, `trap.c`; файлы и `NOTICE` не включены |
| [wahyuzero/uproot](https://github.com/wahyuzero/uproot) | userspace-слои (`--lower`, `--upper`, `--ephemeral`, `--diff`), идея одного freestanding-бинарника | `src/overlay.c` и snapshot-режимы реализованы отдельно |
| [termux/termux-exec-package](https://github.com/termux/termux-exec-package) | идея `LD_PRELOAD` для shebang/loader | собственный `libfp_preload.so`; Tier B/C добавлены отдельно |
| [Droid-Deck/DroidDeck](https://github.com/Droid-Deck/DroidDeck) | независимый ориентир: preload/fast path, `svc`-relay, патчи `ld.so`/`libc`, запуск из `nativeLibraryDir` | код, патчи и env-формат (`PROOT_FP_*`, `DDNATV_*`) не включены |
| [coderredlab/proroot](https://github.com/coderredlab/proroot) | только разбор общих идей из вторичного анализа DroidDeck | проприетарные бинарники не поставляются и не используются |
| [containers/bubblewrap](https://github.com/containers/bubblewrap) | объяснение модели mount namespaces | не заимствуется: на Android namespaces недоступны приложению |

В `scripts/fp-rootfs` эта граница зафиксирована комментарием `Ideas only ...
no code copied`. Внешние исходники, библиотеки, патчи, бинарники и `NOTICE`
upstream в репозитории отсутствуют. Собственный `LICENSE` у fastproot пока не
указан; условия переиспользования его кода не объявлены.

## Механизмы

| Механизм | Upstream-ориентир | Реализация fastproot |
|---|---|---|
| CLI, rootfs и bind-ы | PRoot, proot-distro | `src/fastproot.c`, `scripts/fp-rootfs`: совместимый разбор; `--kill-on-exit` управляет adopted-потомками; `--sysvipc`, `--ashmem-memfd`, `--shared-tmp` — принятые no-op |
| Трансляция путей | PRoot `path/`, `binding.c` | `src/path.c`: bind-таблица, `:ro`, `openat2` scope, magic links, overlay-хуки |
| `fake_id0` | PRoot `extension/fake_id0` | `src/trap.c`: `fake_set*id`, виртуальные uid/gid и проверки владения |
| `link2symlink` | PRoot `link2symlink`, `hidden_files` | `.fp.l2s.*`, скрытие backing-файлов в `getdents64`, `st_nlink=2`; адаптивный fallback включён по умолчанию |
| `svc #0` relay | fake-chroot-ng, DroidDeck | `src/svc_patch.c`: патч главного ELF и `PT_INTERP`, relay в ±128 MiB, Build-ID-кэш; `--no-svc-patch` |
| Preload | termux-exec, DroidDeck | freestanding `libfp_preload.so` (Tier A), подключается для glibc/musl и снимается для bionic/static |
| Seccomp + `SIGSYS` | fake-chroot-ng, PRoot/DroidDeck-патчи | BPF + `SECCOMP_RET_TRAP`, виртуализация `rt_sigprocmask`/`rt_sigaction`, приватный altstack |
| `/proc` и `/dev` | fake-chroot-ng, proot-distro `sysdata.py` | синтез `/proc/self/{status,maps,cmdline,environ,auxv}`, `/proc/{mounts,stat,loadavg,uptime}`, whitelist `/dev`; `--fake-proc-stat` |
| Termios/audit | fake-chroot-ng | `TCGETS2`/`TCSETS2*` → `TCGETS`/`TCSETS*`, `TIOCGSID` → `getsid`, `NETLINK_AUDIT` → `EPROTONOSUPPORT` |
| Long `AF_UNIX` | fake-chroot-ng, PRoot/DroidDeck | opt-in `--isolate-abstract-sockets`; длинные pathname через alias в приватном `rt_dir`, по умолчанию sharing |
| Snapshot/overlay | uProot | `--ephemeral`/`--upper` — полные userspace-копии; `--overlay=DIR` — ленивый copy-up с `.fp-wh`; не kernel overlay |
| SysV IPC / `--ashmem-memfd` | PRoot, fake-chroot-ng | kernel-вызовы не эмулируются: на Android `SECCOMP_RET_KILL` ([ADR 0006](../adr/0006-no-sysv-ipc.md)); `libfp_preload.so` перехватывает libc `shmget`/`shmat`/`shmdt`/`shmctl` через file-backed SHM ([ADR 0010](../adr/0010-file-backed-sysv-shm.md)); `--ashmem-memfd` остаётся no-op |
| Android fallback | PRoot/DroidDeck | собственные `ENOSYS`/legacy fallbacks (`openat2`, `renameat2`, `faccessat2`, `fchmodat2`, `statx`, `close_range`) и memfd safe-copy |

Не реализованы: `/proc/self/mountinfo`, `--shared-proc`, `rtnetlink`, POSIX
mq broker, kernel-level SysV IPC, guest `ptrace`, kernel overlay/CoW. Причины и
последствия — в [`LIMITATIONS.md`](../../LIMITATIONS.md),
[`KERNELS.md`](../../KERNELS.md), [ADR 0006](../adr/0006-no-sysv-ipc.md) и
[ADR 0010](../adr/0010-file-backed-sysv-shm.md).

## PRoot vs fastproot

| Аспект | Termux PRoot (`ptrace`) | fastproot (seccomp + in-process) |
|---|---|---|
| Перехват | остановка на каждом syscall, включая статику/JIT | Tier 0 нативно; `svc`-патч (Tier B); `SIGSYS` (Tier C); preload (Tier A) |
| `ptrace(2)` | занят трейсером | не перехватывается; гостевой `gdb` работает с `handle SIGSYS nostop noprint pass` |
| SysV IPC | `--sysvipc` эмулирует shared memory без kernel-объектов | kernel-вызовы не перехватывает; libc-обёртки `shm*` эмулируются в `libfp_preload.so` через file-backed SHM ([ADR 0010](../adr/0010-file-backed-sysv-shm.md)); Android убивает прямой вызов через `SECCOMP_RET_KILL` |
| Namespaces | не даёт, эмулирует отдельные пути | не даёт; fail-closed `ENOSYS` |
| Rootfs | готовый rootfs снаружи | готовый rootfs снаружи (`-r PATH`), lifecycle — `fp-rootfs` |

`ptrace`-транслятор может закрыть больше вызовов ценой постоянного трейсера и
узкого `event_loop()`. fastproot оставляет hot path внутри процесса и не пытается
обойти платформенный `SECCOMP_RET_KILL`; менять модель нужно новым ADR.

## Другие проекты

- **fake-chroot-ng:** близкий seccomp-`SIGSYS` + freestanding loader. В fastproot
  уже есть `maps`/`status`, `/dev` whitelist, termios/audit и opt-in abstract
  `AF_UNIX`; вложенный `ptrace` и SysV broker сознательно не эмулируются.
- **uProot:** показывает ценность слоёв и одного бинарника; GPU-слой и resource
  controls не входят в path engine и в текущий объём.
- **termux-exec:** закрывает shebang/loader через preload, но не ловит static ELF
  и raw `svc #0`; поэтому fastproot сохраняет Tier A/B/C и совместимость с
  `$PREFIX`/`termux-exec`.
- **DroidDeck:** независимая проверка дизайна. `ProotFastPath`/`NativeGuest`
  используют preload + патчи `ld.so`/`libc` (`rseq`, `set_robust_list`, `clone3`,
  `termios2`) и loader из `nativeLibraryDir`. Из него берём только идеи; код и
  патчи не включены. `fastproot-loader` можно запускать из `nativeLibraryDir`, но
  сценарий `targetSdk >= 29` пока не проверен E2E и не заявлен в README.
- **bubblewrap / namespaces:** дают настоящие mount namespaces, недоступные
  app-домену Android без root; поэтому изоляция fastproot — containment, не
  security boundary.
