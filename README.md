# fastproot

Слой выполнения Linux-программ без `ptrace` поверх готового `aarch64` rootfs
(Android / Termux и обычный Linux). Это не дистрибутив, не виртуальная машина и
не песочница: лаунчер, ELF/shebang-загрузчик и runtime транслируют пути и
syscall'ы гостю из уже подготовленного rootfs. Подробное устройство см. в
[`ARCHITECTURE.md`](./ARCHITECTURE.md), ограничения — в
[`LIMITATIONS.md`](./LIMITATIONS.md), сравнение с PRoot и соседними runtime —
в [`docs/explanation/ecosystem.md`](./docs/explanation/ecosystem.md), карта
документации и правила — в [`docs/README.md`](./docs/README.md), решения — в
[`docs/adr/`](./docs/adr/).

## Роль слоя и требования к rootfs

`fastproot` работает как инструментальный слой (`launcher + loader +
path/syscall runtime`) поверх заранее подготовленного rootfs. Он не создаёт и
не наполняет rootfs: `libc`, динамический интерпретатор, пакеты, `/etc` и
прикладные утилиты должны уже быть внутри.

Что нужно готовому rootfs:

- хост — Android/Termux или Linux `aarch64` с поддержкой `seccomp`-фильтров
  (без root на хосте); для 16 KiB страниц и особенностей Android см.
  `KERNELS.md`;
- архитектура и ABI — Linux `aarch64`; x86/x86_64 и 32-bit не поддерживаются
  (встроенного QEMU нет);
- динамические ELF требуют своего `PT_INTERP` и библиотек внутри rootfs
  (`ld-linux-aarch64` для glibc, `ld-musl-aarch64` для musl); статические ELF
  самодостаточны; скрипты `#!` требуют интерпретатор внутри rootfs с правом
  исполнения;
- rootfs должен быть читаем и исполняем процессом хоста; для записи нужен
  writable rootfs, writable bind (`-b`), либо один из режимов
  `--ephemeral`/`--upper=DIR`/`--overlay=DIR`;
- `-r PATH` принимает любой распакованный rootfs; `--distro=NAME` — только
  удобный путь к rootfs установленного `proot-distro`; `scripts/fp-rootfs` —
  опциональная обвязка жизненного цикла (скачивание, backup/restore, doctor);
- проверка готовности: `fastproot --doctor -r PATH` (shell, `os-release`,
  loader/preload, tmp, gate/seccomp) и `fastproot --probe`.

Границы слоя: транслируются пользовательские syscall'ы, пути, `/proc`/`/dev`
заглушки, ELF/shebang и состояние процессов. Слой не даёт kernel
namespaces/mount, не эмулирует SysV IPC (на Android app-uid его убивает
платформенный `SECCOMP_RET_KILL`; Termux PRoot с `ptrace` и `--sysvipc` — другая
модель с другой ценой, см. `docs/explanation/ecosystem.md` и ADR 0006), не
запускает чужие архитектуры и не является границей безопасности. Хост-ограничения
и матрица ядер — в [`LIMITATIONS.md`](./LIMITATIONS.md) и
[`KERNELS.md`](./KERNELS.md).

## Быстрый старт в Termux

1. Установка зависимостей и сборка (нужны `clang`, `make`; `patchelf` опционален):
```sh
pkg install -y clang make
make -C fastproot install   # ставит fastproot в $PREFIX/bin и loader/preload в $PREFIX/libexec/fastproot
fastproot --probe           # проверка loader, preload, FP_GATE_ADDR и seccomp (JSON)
```
2. Запуск уже установленного `proot-distro` rootfs (или любого распакованного `aarch64` Debian/Ubuntu/Alpine):
```sh
# Admin-профиль (apt, dpkg, apk — виртуальный root + link2symlink)
fastproot --clean-env --distro=debian -0 -L -k 6.6.0-fastproot --umask=022 \
  -w /root /bin/bash

# То же с явным путём к rootfs вместо --distro=NAME
fastproot --clean-env -0 -L -k 6.6.0-fastproot --umask=022 \
  -r "$PREFIX/var/lib/proot-distro/installed-rootfs/debian" -w /root /bin/bash

# Dev-профиль (cargo, rustc, npm, node, python — максимальная скорость, без -0 / -L)
fastproot -r /path/to/rootfs -b /dev -b /proc -b "$PWD:/work" -w /work /usr/bin/env cargo test
```
Удаление из `$PREFIX`: `make -C fastproot uninstall`.

## Быстрый старт в собственном Android-приложении (`targetSdk = 28`)

### Почему важно `targetSdk = 28` (`targetSdkVersion = 28`)
- С Android 10 (API 29, `targetSdk >= 29`) SELinux запрещает `execve()` файлов из приватного хранилища приложения (`app_data_file` — `filesDir`/`cacheDir`), возвращая `EACCES`.
- При **`targetSdk = 28`** (и `useLegacyPackaging = true` / `android:extractNativeLibs="true"`):
  1. Сами бинарники `fastproot` лежат в `jniLibs/arm64-v8a/lib*.so` (метка SELinux `apk_data_file` в `nativeLibraryDir`, запуск разрешён на всех версиях Android).
  2. Распакованные в `filesDir` гостевые утилиты, скрипты и собираемые пользователем бинарники (`gcc`/`cargo`/`node`/`dpkg`) не упираются в блокировку `app_data_file:execute` при прямом запуске или при передаче в `fastproot` — и работают без Termux и root.
- **Примечание про Google Play vs локальные/sideload APK**: для Google Play (где требуется высокий `targetSdk >= 34`) `libfastproot.so` и `libfastproot_loader.so` всё равно стартуют из `nativeLibraryDir` (`useLegacyPackaging = true`), а гостевые ELF загружаются загрузчиком через `mmap`, но прямой `execve` бинарников из `filesDir` ОС заблокирует — поэтому для агентских, dev- и shell-приложений рекомендуется `targetSdk = 28`.

### 1. Сборка `jniLibs` и размещение в Android-проекте
```sh
make -C fastproot android-jnilibs
cp -r fastproot/bin/jnilibs/arm64-v8a app/src/main/jniLibs/
```
В `app/src/main/jniLibs/arm64-v8a/` должны оказаться три файла:
- `libfastproot.so` (CLI-лаунчер и `seccomp`-супервизор; без `RUNPATH` на Termux)
- `libfastproot_loader.so` (`static-pie` ELF-загрузчик, 0 `DT_NEEDED`)
- `libfp_preload.so` (Tier A `LD_PRELOAD` для `glibc` и `musl`, 0 `DT_NEEDED`)

### 2. Конфигурация Gradle и Manifest
```kotlin
// app/build.gradle.kts
android {
    defaultConfig {
        targetSdk = 28
        ndk { abiFilters += "arm64-v8a" }
    }
    packaging {
        jniLibs { useLegacyPackaging = true }
    }
}
```
```xml
<!-- AndroidManifest.xml -->
<application android:extractNativeLibs="true" ...>
```

### 3. Preflight (`--probe`) и запуск из Kotlin / Rust
Обязательных `-b /dev -b /proc` передавать не нужно: виртуальные `/dev/{null,zero,full,urandom,random,tty,ptmx,pts/*,fd,stdin,stdout,stderr}`, `/proc/{self/*,thread-self/*,<pid>/*,sys/*,cpuinfo,meminfo,...}`, `/linkerconfig/ld.config.txt` и `/etc/resolv.conf` поднимаются автоматически.

```kotlin
// Kotlin (preflight + запуск гостя без Termux)
val fp = File(context.applicationInfo.nativeLibraryDir, "libfastproot.so").absolutePath
val probe = ProcessBuilder(fp, "--probe").start()

val pb = ProcessBuilder(
    fp, "-0", "-L", "-k", "6.6.0-fastproot", "--umask=022",
    "-r", rootfsDir.absolutePath, "-w", "/root",
    "/bin/sh", "-c", "id && uname -r"
)
pb.environment().apply {
    put("FP_TMP_DIR", context.cacheDir.absolutePath) // кэш .fp-svc-* и сокеты/shm
    put("FP_DNS", "1.1.1.1 8.8.8.8")                 // DNS из ConnectivityManager
    put("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
}
val proc = pb.start()
```

Готовая обёртка без внешних зависимостей — [`contrib/android/Fastproot.kt`](./contrib/android/Fastproot.kt) (`probe()`, `collectDns()`, `buildCommand()`; JSON парсится через `org.json` из Android SDK):

```kotlin
import dev.fastproot.android.*

val preflight = probe(context)   // data class ProbeResult + rawJson
if (preflight.ok) {
    buildCommand(
        context, rootfsDir,
        argv = listOf("/bin/sh", "-c", "id && uname -r"),
        fakeRoot = true, link2symlink = true,
        kernelRelease = "6.6.0-fastproot", cleanEnv = true,
    ).start()
}
```
```rust
// Rust (tokio::process::Command или std::process::Command в io.ag)
let mut cmd = std::process::Command::new(native_lib_dir.join("libfastproot.so"));
cmd.args(["-0", "-L", "--umask=022", "-r", rootfs_path, "-w", "/work", "/bin/sh", "-c", cmdline])
   .env("FP_TMP_DIR", cache_dir)
   .env("FP_DNS", dns_list)
   .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
```
- Сигналы `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGWINCH` пробрасываются гостю, в дочернем процессе выставлен `PR_SET_PDEATHSIG(SIGKILL)`, временные файлы `.fp-{cfg,ldcfg,resolv,shm}-*` удаляются при отмене.

## Сборка и тесты

```sh
make -C fastproot                 # бинарники в fastproot/bin/
make -C fastproot install         # установка в $PREFIX/bin и $PREFIX/libexec/fastproot
make -C fastproot android-jnilibs # раскладка bin/jnilibs/arm64-v8a/lib*.so для APK
make -C fastproot test            # быстрый набор (static, sockets, Alpine, Debian, node, cargo)
make -C fastproot lint            # статический анализ (shellcheck, если установлен)
make -C fastproot docs-check      # проверка ссылок и документации (отдельная цель)
make -C fastproot golden          # полный golden-прогон + бенчмарки vs proot
tests/compat_matrix.sh             # ftruncate RO, removed cwd, openat2 scope, memfd execveat
```
Расширенные наборы (rootfs-образы рядом с проектом в `tests/envs/roots/`, см. `tests/ENVIRONMENTS.md`):
```sh
tests/envs/prepare_envs.sh --check      # какие окружения готовы (--install/--force)
tests/tools_matrix.sh --all             # нативные тулзы в Debian/Ubuntu/Alpine (gcc, git, sqlite3, ...)
tests/workloads_matrix.sh                     # capability-gated universal workloads: POSIX shell, overlay/snapshot, большие каталоги, опциональные tool-группы
tests/chains.sh                         # связки: pipe/tar/fork/make/exec/openssl/sqlite/rsync
tests/deep.sh                           # threads, 5k файлов, FIFO, сокеты, mmap, flock, signals, rlimit, svc-cap
tests/perf_matrix.sh                    # те же нагрузки proot vs fastproot (min of 3)
tests/run_all.sh                        # всё подряд с единым вердиктом
```
Артефакты:
- `fastproot/bin/fastproot` — CLI-лаунчер и установщик `seccomp` BPF.
- `fastproot/bin/fastproot-loader` — freestanding `static-pie` ELF-загрузчик и диспетчер (без зависимостей от `libc`).
- `fastproot/bin/libfp_preload.so` — freestanding Tier A `LD_PRELOAD`-библиотека для `glibc` и `musl` (автоматически подключается/снимается `fastproot-loader` по `PT_INTERP`).
- `fastproot/bin/jnilibs/arm64-v8a/{libfastproot.so,libfastproot_loader.so,libfp_preload.so}` — готовая раскладка для Android APK (`nativeLibraryDir`, без `RUNPATH` на Termux).

CI/релиз: [`.github/workflows/release.yml`](./.github/workflows/release.yml) на `ubuntu-24.04-arm` (тег `v*` или ручной запуск) собирает `fastproot-linux-arm64.tar.gz` (host `glibc`), `fastproot-termux-arm64.tar.gz` (`bin/fastproot` + `libexec/fastproot/*`) и `fastproot-android-jnilibs-arm64-v8a.zip` (`arm64-v8a/lib*.so`), затем прикладывает их вместе с `SHA256SUMS.txt` к GitHub Release.

Android/Termux-артефакты кросс-собираются с `--target=aarch64-linux-android28`: заголовки и `crt*.o` берутся из Termux `ndk-sysroot`, `libc.so`/`libdl.so` — пустые stub-библиотеки с нужным `SONAME`, а символы разрешает `/system/bin/linker64` на устройстве. Актуальные импорты линкуются через `--unresolved-symbols=ignore-all`; итог проверяется `readelf` (bionic `INTERP`, `NEEDED libc.so`, отсутствие `ld-linux`), а отдельный job `user-smoke` запускает опубликованный Linux-архив «как пользователь» из чистого окружения.

## Опции CLI
- `-r, --rootfs=PATH` — корень гостевой ФС (по умолчанию `/`)
- `-b, --bind=HOST[:GUEST]` — bind-маунт каталога/файла хоста в гостя (отсутствующие промежуточные каталоги в `rootfs` синтезируются автоматически)
- `-w, --pwd=PATH` — стартовый рабочий каталог внутри гостя
- `-0, --root-id` — эмуляция `uid=0/gid=0`
- `-i, --change-id=UID[:GID]` — эмуляция произвольных `UID`/`GID` (`GID` по умолчанию равен `UID`)
- `-k, --kernel-release=REL` — эмуляция `utsname.release` без отключения vDSO
- `-L, --link2symlink` — эмуляция hardlink через symlink при `EACCES`/`EPERM` (адаптивный fallback включён по умолчанию: настоящий `linkat` пробуется первым, symlink используется только при отказе ФС; `--no-link2symlink` отключает fallback) (через скрытый `.fp.l2s.*` с сохранением данных после `unlink`, прозрачным `lstat`/`stat` (включая `st_nlink=2`), фильтрацией `.fp.l2s.*` в `getdents64` и очисткой на `rmdir`)
- `useradd`/`groupadd`/`adduser`/`dpkg --configure` с postinst-скриптами работают как в обычном дистрибутиве: Android запрещает `NETLINK_AUDIT` сокеты и настоящие hardlink, поэтому `socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT)` отвечает `EPROTONOSUPPORT` (libaudit/shadow-utils считают, что аудита в ядре нет, и продолжают), а адаптивный link2symlink (или явный `-L`) отдаёт `nlink=2` для эмулированных hardlink (протокол блокировок `shadow`, иначе `useradd: lock file already used`)
- `--umask=MODE` — стартовый `umask` для гостя (восьмеричный, например `022`)
- `--clean-env` — запускать гостя с чистым окружением: унаследованные `LD_*`/`LD_LIBRARY_PATH` и прочие переменные хоста не протекают (устраняет `CANNOT LINK EXECUTABLE`)
- `--distro=NAME` — взять rootfs установленного `proot-distro` (`$PREFIX/var/lib/proot-distro/installed-rootfs/NAME`) вместо `-r PATH`; ошибка подскажет, если rootfs не установлен
- `PD_PROOT_BIN=/path/to/fastproot proot-distro login NAME` — CLI-совместимый запуск вместо proot: реально поддержаны `--kill-on-exit`/`--no-kill-on-exit` (`--kill-on-exit` завершает adopted фоновых потомков через subreaper; без него runtime-каталог фонового гостя сохраняется), `--link2symlink`/`-L`, `--kernel-release=\Linux\host\rel\...\`, `--change-id=`, `--rootfs=`, `--cwd=`, `--bind=`; `--sysvipc`, `--no-sysvipc`, `--ashmem-memfd`, `--shared-tmp`, `-p` принимаются только как no-op для совместимости (SysV IPC не эмулируется, `/tmp` самим CLI не bind-ится; `--shared-tmp` реализуется в `scripts/fp-rootfs login/run`); `-q` (чужой ELF) отклоняется явно (см. ADR 0006)
- `--loader=PATH`, `--preload=PATH` — явные пути к загрузчику и preload-библиотеке (плюс `FASTPROOT_LOADER`/`FASTPROOT_PRELOAD`)
- `FASTPROOT_DEBUG=1` — печатать keyed-диагностику загрузчика в stderr (`fastproot: <key>: ...`); фатальные ключи печатаются всегда
- `--no-svc-patch` — отключить бинарный патчинг `svc #0` (оставить Tier C `SECCOMP_RET_TRAP` / Tier A preload)
- `--no-preload` — отключить Tier A `libfp_preload.so` для `glibc`/`musl`
- `-b SRC:GUEST:ro` — read-only bind: open на запись, unlink/rename/mkdir/chmod/chown/utimens/truncate/ftruncate/xattr отвечают `EROFS`
- `--fake-proc-stat=on|off` — синтезировать `/proc/stat`, `/proc/loadavg`, `/proc/uptime` на уровне open/stat/access вместо `EACCES` от Android SELinux для всех гостей (по умолчанию `on`; `off` — поведение ядра)
- `--no-android-compat` — отключить виртуальные `/linkerconfig/ld.config.txt`, `/dev/*`, `/proc/*`, авто-оверрайд `/etc/resolv.conf`
- `--isolate-abstract-sockets` / `--share-abstract-sockets` — opt-in тегирование abstract `AF_UNIX` имён по конфигурации rootfs (17-байтный префикс; имя гостя до 90 байт), по умолчанию имена общие с хостом (`share`). Изоляция полезна для сервисов, но ломает ожидания X11/Steam, которые намеренно используют общие abstract endpoints
- pathname `AF_UNIX` с гостевым путём, который в host-пространстве длиннее 108 байт, получает короткий alias в приватном runtime-каталоге (вне rootfs и bind-источников): `<unix_dir>/.fp-ux-<hash>/<basename>`, общий для процессов этого runtime и удаляемый после выхода; `getsockname`/`getpeername`/`recvmsg` возвращают исходный гостевой путь. Если приватный каталог недоступен или alias не помещается, используется прежний одноразовый `/proc/self/fd/N/...` fallback
- `--track-close` — трапить `close(2)` и сбрасывать кэши/учёт guest fd при успешном закрытии; медленнее, по умолчанию выключено (см. `LIMITATIONS.md`, H5)
- `--overlay=DIR` — ленивый copy-up overlay: `DIR` — верхний слой (создаётся пустым), чтение идёт из `-r` без копирования, первый write (open на запись/создание) копирует файл наверх, удаления создают whiteout в `DIR/.fp-wh`; листинги объединяют оба слоя; это не kernel overlay и требует явного `-r`, а изменяемые файлы lower (включая библиотеки) копируются целиком при записи
- `--ephemeral` — запустить гостя в временной полной копии rootfs (приватный runtime-каталог внутри `tmp_dir`), удаляемой после выхода; файлы, каталоги и symlink'и копируются с сохранением режимов (каталоги временно открываются на запись, поэтому деревья с 0555/0500 без файловых ошибок), с попыткой `FICLONE`, затем `copy_file_range`, затем `read/write`
- `--upper=DIR` — запустить в постоянной snapshot-директории (если она пуста, инициализируется из `-r`; иначе используется как есть). Это полный снимок дерева, а не kernel overlay; сохраняются режимы, symlink'и, FIFO, mtime и hardlink-идентичность (при поддержке `link()`), sockets/device nodes пропускаются
- `--diff` — после `--ephemeral`/`--upper` напечатать `A`/`D`/`M` для добавленных/удалённых/изменённых путей относительно исходного rootfs (сравнение по типу/режиму/размеру/mtime)
- `FASTPROOT_DEBUG=1 FASTPROOT_DIAG_FILE=PATH` — журнал каждого перехваченного syscall в JSON-строках (`{"fastproot":"trap","nr":…,"ret":…}`); `--diag=json` переключает прочие сообщения на JSON
- `/proc/self/{cmdline,environ,auxv,mounts}` и `/proc/mounts` синтезируются из argv/envp/auxv гостя и таблицы binds, поэтому гостевые `ps` и `df` видят гостевые значения, а не загрузчик; in-guest `gdb` видит trap-остановки `SIGSYS`; для отладки trap-образов используйте `handle SIGSYS nostop noprint pass` (см. `LIMITATIONS.md`)
- `/dev` при `android_compat` — whitelist-зона: корень `/dev` берётся из rootfs (или синтезируется, если его нет), а отсутствующие `null/zero/full/random/urandom/tty/ptmx/console/pts/shm/fd/stdin/stdout/stderr` дописываются в `getdents64` с соответствующим `d_type`. Если путь не покрыт явным bind, эти имена транслируются на host-устройства (или `/proc/self/fd`, `shm_dir` для `/dev/shm`) и при `O_CREAT` не создают файлы внутри rootfs; явный `-b SRC:/dev` остаётся совместимым и имеет приоритет
- `--probe` — быстрая preflight-проверка (JSON: `ok`, `abi`, `cfg_abi`, `page_size`, `loader`, `preload`, `gate_ok`, `seccomp_ok`, `link2symlink`, `tiers{bpf,preload,svc}`, `svc{nrs,cache_gen}`, `features`) для старта Android-агента
- `--doctor` — человекочитаемая preflight-диагностика rootfs (`bin/sh`, `os-release`), loader/preload, tmp, gate/seccomp, фич и Android-compat; код возврата `1` при ошибке
- `--version`, `-v, --verbose`, `-h, --help`

## Проверенные возможности и замеры (`aarch64`, Android Linux `5.4.147`)
- **Золотой набор (`make -C fastproot golden`)**:
  - `20,000 × stat()`: `proot 874.94 ms` → `fastproot 65.40 ms` (`--no-svc-patch 68.60 ms`)
  - `20,000 × stat(ENOENT)`: `proot 1195.68 ms` → `fastproot 54.09 ms` (`--no-svc-patch 58.07 ms`)
  - `20,000 × open()+close()`: `proot 1672.62 ms` → `fastproot 90.71 ms` (`--no-svc-patch 92.31 ms`)
  - `find /usr` в Debian (`6,038` записей): `proot 435 ms` → `fastproot 61 ms` (`--no-preload 67 ms`; `make test`: `proot 785 ms` → `fastproot 53 ms`)
  - `cargo test` (2 крейта + `build.rs`, cold / noop): `proot 1431 ms / 283 ms` → `fastproot 1152 ms / 165 ms`
  - `Android APK jniLibs`: `--probe`, zero-bind `/dev` + `/proc/<pid>` + `FP_DNS`, `SIGTERM` без утечки временных файлов
  - `Alpine (musl)` + `Debian Trixie (glibc)` + `Ubuntu 25.10 (Questing)`: Tier A `LD_PRELOAD` для `glibc` и `musl` (`ld-musl-aarch64`), `accept4`/`recvfrom`/`recvmsg` (`SCM_RIGHTS` + `AF_UNIX`), `O_TMPFILE` (ссылку через `linkat(AT_EMPTY_PATH)` создаёт только при наличии прав; на Android без `CAP_DAC_READ_SEARCH` — `ENOENT`, см. `KERNELS.md`), `creat`/`creat64`, `-i uid[:gid]`, `--clean-env`, `--distro=NAME`, fail-closed блок (`io_uring_*`, `mount`, `unshare`, `setns`, `open_by_handle_at`, `fanotify_mark`), `_FORTIFY_SOURCE=2`.
  - `rust-agent` паттерны: `l2s` (`git gc --prune=now`, `git fsck --strict`, `rmdir`) + `open(O_NOFOLLOW)` + `renameat2(RENAME_NOREPLACE)` + `fcntl(F_DUPFD_CLOEXEC)` + `UnixDatagram::recv_from` + 4-thread `fork()+setsid()+execve()`, 8-поточный walk+read по `/data/data/com.termux/files/home/rust-agent` (`200` dirs / `1,172` files): `proot 429.87 ms` → `fastproot 16.06 ms` (**26.8×**), `cargo metadata`: `114 ms` (`native 86 ms`, `proot 127 ms`)
- **Инструменты внутри `fastproot`**: Debian Trixie (`apt-get`, `dpkg`, `python3.13`, `git gc/fsck`, `curl`, `jq`, `sqlite3`, `file`, `perl`, `openssl`), Ubuntu 25.10 (`apt 3.1.6`, `dpkg 1.22.21`, zero-bind + `--clean-env` + `--no-preload` + `--no-svc-patch`), Termux `node v24.22.2`, `rustc`/`cargo 1.99.1` (`UnixDatagram::recv_from`).
- **Новая совместимость**: `memfd_create` + `execveat(AT_EMPTY_PATH)` для ELF (загрузчик мапит переданный fd), `openat2` с `RESOLVE_BENEATH`/`IN_ROOT`/`NO_MAGICLINKS`/`NO_SYMLINKS`/`NO_XDEV`/`CACHED` (границы настроенных bind-ов на одной ФС учитываются как virtual mount domain), корректный glibc `posix_spawn` и default JDK `ProcessBuilder` через gate всех non-thread `clone`, `getcwd()` после удаления cwd возвращает `ENOENT`, `ftruncate(fd)` на read-only bind возвращает `EROFS`, общий RO-inode реестр `.fp-ro-*` переживает `SCM_RIGHTS` и rename через writable alias; `argv/envp` до 1 MiB через приватный `mmap`. Добавлены whitelist `/dev` + синтетический `getdents64`, opt-in изоляция abstract `AF_UNIX` (`--isolate-abstract-sockets`), snapshot-режимы `--ephemeral`/`--upper`/`--diff`. Покрыто `tests/compat_matrix.sh`.; pathname `AF_UNIX` длиннее 108 байт получает общий короткий alias в `tmp_dir` (`/.fp-ux-<hash>/<basename>`), переживающий закрытие fd и другой процесс

## Troubleshooting
- **`CANNOT LINK EXECUTABLE`** — в гостя протекли переменные хоста (`LD_LIBRARY_PATH`, `LD_PRELOAD`, `LIBRARY_PATH` и т.п.). Запускайте с `--clean-env` (или `env -i fastproot ...`); обёртка `contrib/android/Fastproot.kt` делает это через `cleanEnv = true`.
- **Тихий `exit 127` от `fastproot`** — больше не молчит: при неудаче резолва/загрузки гостевого бинарника или его интерпретатора в `stderr` печатается `fastproot: cannot execute '<guest>': No such file or directory`, `cannot load guest binary '<host>'` либо `cannot resolve/load interpreter '<path>'`. Частая причина — host-путь вместо гостевого (команда должна быть путём внутри `-r`).
- **`EACCES` при запуске на Android 10+** — SELinux запрещает `execve` из `app_data_file`. Нужны `targetSdk = 28`, `packaging { jniLibs { useLegacyPackaging = true } }`, `android:extractNativeLibs="true"`, а бинарники — в `jniLibs/arm64-v8a` (`nativeLibraryDir`).
- **`ENOEXEC`** — гостевая программа собрана под 32-bit `armhf`. `fastproot` поддерживает только `aarch64`; ставьте arm64 rootfs (`proot-distro install --architecture aarch64 <name>` или arm64-образ).
- **`--distro=NAME`: rootfs не найден** — `proot-distro` не установлен или дистрибутив не развёрнут: `pkg install proot-distro && proot-distro install NAME`, либо укажите `-r /path/to/rootfs` вручную.
