# Сторонние лицензии и заимствование кода

Дата сверки: 2026-12-20. Этот файл фиксирует только сторонние лицензии и
происхождение идей/интерфейсов; он **не является лицензией самого fastproot**.
В репозитории нет файла лицензии для собственного кода fastproot, поэтому
условия его переиспользования пока не объявлены.

## Что находится в репозитории

- Внешний код, заголовки, библиотеки, патчи, бинарники, `COPYING`, `LICENSE` и
  `NOTICE` сторонних проектов в репозиторий не добавлены.
- Все файлы `src/`, `include/`, `contrib/` и `scripts/` — локальная реализация
  fastproot. Внешние проекты используются как источники идей, CLI-соглашений и
  эталонов сравнения, а не как вендоренный код.
- Rootfs-образы и пакеты для тестовых матриц загружаются во время проверки и в
  репозитории не поставляются; к ним применяются лицензии соответствующих
  дистрибутивов и пакетов.

## Сторонние проекты

| Проект и ссылка | Авторы/правообладатели | SPDX | Текст лицензии upstream | Что учитывается в fastproot | Код/бинарники в репо |
|---|---|---|---|---|---|
| [proot-me/PRoot](https://github.com/proot-me/PRoot), [termux/proot](https://github.com/termux/proot) | PRoot: Cédric Vincent, STMicroelectronics и участники; Termux-форк: Termux contributors | `GPL-2.0-or-later` | [PRoot COPYING](https://github.com/proot-me/PRoot/blob/master/COPYING), [termux/proot COPYING](https://github.com/termux/proot/blob/master/COPYING) | модель трансляции путей и bind'ов, эталон `ptrace`, CLI (`-r`, `-b`, `-w`, `-0`, `-i`, `-k`, `-L`, `--kill-on-exit`), идеи `fake_id0`, `link2symlink`/`hidden_files`, `mountinfo`; без SysV IPC | нет |
| [termux/proot-distro](https://github.com/termux/proot-distro) | Sylirre, Termux contributors | `GPL-3.0-or-later` | [LICENSE](https://github.com/termux/proot-distro/blob/master/LICENSE) | раскладка `$PREFIX/var/lib/proot-distro/installed-rootfs`, имена команд, флаги `--distro`, `--clean-env`, `--shared-tmp`, `--termux-home`, идеи профилей и lifecycle | нет; `scripts/fp-rootfs` — независимая реализация |
| [sylirre/fake-chroot-ng](https://github.com/sylirre/fake-chroot-ng) | Sylirre и авторы chroot-ng | `Apache-2.0` | [LICENSE](https://github.com/sylirre/fake-chroot-ng/blob/main/LICENSE) | seccomp `RET_TRAP` → `SIGSYS`, freestanding loader, `svc`-патчинг, `/dev` whitelist с синтетическим `getdents64`, идеи `/proc` и abstract `AF_UNIX`, `termios2`/`TIOCGSID`, `NETLINK_AUDIT` | нет; `NOTICE` upstream не включён |
| [wahyuzero/uproot](https://github.com/wahyuzero/uproot) | wahyuzero и участники | `MPL-2.0` | [LICENSE](https://github.com/wahyuzero/uproot/blob/main/LICENSE) | userspace layers (`--ephemeral`, `--upper`, `--diff`, overlay) и идея одного freestanding-бинарника | нет |
| [termux/termux-exec-package](https://github.com/termux/termux-exec-package) | Termux contributors | `Apache-2.0` (код), `MIT` (документация/сайт) | [LICENSE](https://github.com/termux/termux-exec-package/blob/master/LICENSE) | идея `LD_PRELOAD` для shebang/loader; Tier A/B/C в fastproot собственные | нет |
| [Droid-Deck/DroidDeck](https://github.com/Droid-Deck/DroidDeck) | DroidDeck contributors | `GPL-3.0` | [LICENSE](https://github.com/Droid-Deck/DroidDeck/blob/main/LICENSE) | независимый ориентир: `ProotFastPath`, `NativeGuest`/`libddexec.so`, `ElfSeccompPatch`, in-process `svc`-подход | нет; код и патчи не включались |
| [coderredlab/proroot](https://github.com/coderredlab/proroot) | coderredlab | проприетарная (анализ через DroidDeck) | нет разрешительной лицензии на перераспространение | только идеи из вторичного анализа DroidDeck; бинарники не включались и не использовались | нет |
| [containers/bubblewrap](https://github.com/containers/bubblewrap) | containers/bubblewrap contributors | `LGPL-2.1-or-later` | [COPYING](https://github.com/containers/bubblewrap/blob/main/COPYING) | только сравнение модели mount namespaces; код не заимствуется | нет |

Полные тексты лицензий upstream доступны по ссылкам. Поскольку upstream-код не
распространяется в этом репозитории, его тексты здесь не продублированы. При
добавлении стороннего кода потребуется включить полный текст его лицензии,
уведомления об авторских правах и соблюсти copyleft-требования (особенно для
`GPL-*`, `MPL-2.0`, `LGPL-*`).

## Заимствование механизмов по файлам fastproot

| Файл/область | Происхождение идей | Реализация |
|---|---|---|
| `src/fastproot.c` | CLI и совместимость с PRoot/proot-distro; `--sysvipc`, `--ashmem-memfd`, `--shared-tmp`, `-p` приняты как no-op; `--kill-on-exit` реализует управление adopted-потомками | собственный лаунчер и seccomp BPF |
| `src/path.c` | модель трансляции путей PRoot, `BENEATH`/`IN_ROOT`/`NO_XDEV`/magic links | собственная реализация |
| `src/trap.c`, `src/cred.c`, `src/fake_proc.c` | идеи `fake_id0`, `link2symlink`/скрытых backing-файлов, `termios2`, `TIOCGSID`, `NETLINK_AUDIT`, синтеза `/proc`/`/dev` из fake-chroot-ng/PRoot/proot-distro | собственная реализация; код не копировался |
| `src/preload.c` | идея `LD_PRELOAD` из termux-exec и как независимый ориентир DroidDeck | собственный freestanding preload |
| `src/svc_patch.c` | идея предстартового `svc #0`-relay (fake-chroot-ng, DroidDeck/`proroot`-анализ) | собственный патчер с Build-ID-кэшем |
| `src/overlay.c` | идеи userspace snapshot/overlay из uProot (`--ephemeral`, `--upper`, `--diff`) | собственная реализация с `.fp-wh`-маркерами |
| `scripts/fp-rootfs` | имена/раскладка/профили proot-distro, идеи слоёв uProot; в строке 3 зафиксировано `Ideas only ... no code copied` | независимая реализация lifecycle |
| `contrib/android/Fastproot.kt`, `contrib/fastproot.1` | Android-упаковка и CLI-интерфейс; ссылки на `nativeLibraryDir`/`targetSdk = 28` проверены в этом репозитории | собственная обвязка и man-страница |
| `docs/explanation/ecosystem.md` | сводное сравнение upstream-идей, лицензий и границ заимствования | описание, не код |
| `tests/` | собственные тесты fastproot; rootfs-фикстуры загружаются из внешних источников во время запуска | код тестов локальный |

DroidDeck и производный от него разбор `proroot` упомянуты как справочные
материалы и независимая проверка архитектуры; исходники, патчи, бинарники и
`NOTICE` DroidDeck/proroot в fastproot отсутствуют. `bubblewrap` упомянут только
для объяснения недоступной на Android модели mount namespaces.
