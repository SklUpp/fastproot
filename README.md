# fastproot

Беc-`ptrace`, адаптивная замена `PRoot` для `aarch64` Android / Linux.
Подробное устройство см. в [`ARCHITECTURE.md`](./ARCHITECTURE.md).

## Сборка и тесты

```sh
make -C fastproot
make -C fastproot android-jnilibs
make -C fastproot test
make -C fastproot golden
```
Артефакты:
- `fastproot/bin/fastproot` — CLI-лаунчер и установщик `seccomp` BPF.
- `fastproot/bin/fastproot-loader` — freestanding `static-pie` ELF-загрузчик и диспетчер (без зависимостей от `libc`).
- `fastproot/bin/libfp_preload.so` — freestanding Tier A `LD_PRELOAD`-библиотека для `glibc` и `musl` (автоматически подключается/снимается `fastproot-loader` по `PT_INTERP`).
- `fastproot/bin/jnilibs/arm64-v8a/{libfastproot.so,libfastproot_loader.so,libfp_preload.so}` — готовая раскладка для Android APK (`nativeLibraryDir`, без `RUNPATH` на Termux).
## Запуск

```sh
# Dev-профиль (cargo, rustc, npm, node, python — максимальная скорость, без -0 / -L)
fastproot -r /path/to/rootfs -b /dev -b /proc -w /work /usr/bin/env cargo test

# Admin-профиль (apt / dpkg)
fastproot -0 -L -k 6.6.0-fastproot --umask=022 -r /path/to/rootfs -b /dev -b /proc -w /root /bin/bash
```

Поддерживаемые опции:
- `-r, --rootfs=PATH` — корень гостевой ФС (по умолчанию `/`)
- `-b, --bind=HOST[:GUEST]` — bind-маунт каталога/файла хоста в гостя (отсутствующие промежуточные каталоги в `rootfs` синтезируются автоматически)
- `-w, --pwd=PATH` — стартовый рабочий каталог внутри гостя
- `-0, --root-id` — эмуляция `uid=0/gid=0`
- `-i, --change-id=UID[:GID]` — эмуляция произвольных `UID`/`GID` (`GID` по умолчанию равен `UID`)
- `-k, --kernel-release=REL` — эмуляция `utsname.release` без отключения vDSO
- `-L, --link2symlink` — эмуляция hardlink через symlink при `EACCES`/`EPERM` (через скрытый `.fp.l2s.*` с сохранением данных после `unlink` и прозрачным `lstat`)
- `--umask=MODE` — стартовый `umask` для гостя (восьмеричный, например `022`)
- `--loader=PATH`, `--preload=PATH` — явные пути к загрузчику и preload-библиотеке (плюс `FASTPROOT_LOADER`/`FASTPROOT_PRELOAD`)
- `--no-svc-patch` — отключить бинарный патчинг `svc #0` (оставить Tier C `SECCOMP_RET_TRAP` / Tier A preload)
- `--no-preload` — отключить Tier A `libfp_preload.so` для `glibc`/`musl`
- `--no-android-compat` — отключить виртуальные `/linkerconfig/ld.config.txt`, `/dev/*`, `/proc/*`, авто-оверрайд `/etc/resolv.conf`
- `--probe` — быстрая preflight-проверка (JSON: `ok`, `abi`, `page_size`, `loader`, `preload`, `gate_ok`, `seccomp_ok`) для старта Android-агента
- `--version`, `-v, --verbose`, `-h, --help`

## Интеграция в Android APK (Rust agent `io.ag`)
- Упаковка в `jniLibs/arm64-v8a/` (`useLegacyPackaging = true`): `libfastproot.so` + `libfastproot_loader.so` + `libfp_preload.so` (в `nativeLibraryDir`, метка SELinux `apk_data_file`, `execve` работает на всех API).
- Переменные среды для Rust-супервизора: `FP_TMP_DIR` / `PROOT_TMP_DIR` (кэш и временные файлы, без зависимости от `/data/data/com.termux`), `FP_DNS` / `FP_RESOLV_CONF` (DNS-серверы из Kotlin `ConnectivityManager`).
- Работает без обязательных `-b /dev -b /proc` (авто-фолбэк `/dev/{null,zero,full,urandom,random,tty,ptmx,pts/*,fd,stdin,stdout,stderr}` и `/proc/{self/*,thread-self/*,<pid>/*,sys/*,cpuinfo,meminfo,...}`).
- Проброс `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGWINCH` в гостя + `PR_SET_PDEATHSIG(SIGKILL)` + очистка временных файлов при отмене хода.

## Проверенные возможности и замеры (`aarch64`, Android Linux `5.4.147`)
- **Золотой набор (`make -C fastproot golden`)**:
  - `20,000 × stat()`: `proot 961.33 ms` → `fastproot 57.75 ms` (`--no-svc-patch 59.28 ms`)
  - `20,000 × stat(ENOENT)`: `proot 850.49 ms` → `fastproot 53.16 ms` (`--no-svc-patch 57.44 ms`)
  - `20,000 × open()+close()`: `proot 2335.43 ms` → `fastproot 88.88 ms` (`--no-svc-patch 87.36 ms`)
  - `find /usr` в Debian (`6,038` записей): `proot 392 ms` → `fastproot 72 ms` (`--no-preload 64 ms`; `make test`: `proot 876 ms` → `fastproot 60 ms`)
  - `cargo test` (2 крейта + `build.rs`, cold / noop): `proot 1422 ms / 253 ms` → `fastproot 1013 ms / 163 ms`
  - `Android APK jniLibs`: `--probe`, zero-bind `/dev` + `/proc/<pid>` + `FP_DNS`, `SIGTERM` без утечки временных файлов
  - `Alpine (musl)` + `Debian Trixie (glibc)`: Tier A `LD_PRELOAD` для `glibc` и `musl` (`ld-musl-aarch64`), `accept4`/`recvmsg` (`SCM_RIGHTS` + `AF_UNIX`), `-i uid[:gid]`, fail-closed блок (`io_uring_*`, `mount`, `unshare`, `setns`, `open_by_handle_at`, `fanotify_mark`), `_FORTIFY_SOURCE=2` (`__readlink_chk`/`__readlinkat_chk`/`__getcwd_chk`).
  - `rust-agent` паттерны: `l2s` + `open(O_NOFOLLOW)` + `renameat2(RENAME_NOREPLACE)` + `fcntl(F_DUPFD_CLOEXEC)` + 4-thread `fork()+setsid()+execve()`, 8-поточный walk+read по `/data/data/com.termux/files/home/rust-agent` (`200` dirs / `1,172` files): `proot 429.87 ms` → `fastproot 16.06 ms` (**26.8×**), `cargo metadata`: `114 ms` (`native 86 ms`, `proot 127 ms`)
- **Debian Trixie (`glibc`) внутри `fastproot`**: `apt-get update` + `apt-get install python3 git jq sqlite3 file curl`, `python3.13` (`subprocess.run` / `os.posix_spawn` через эмуляцию `close_range` на Linux `< 5.9`), `git init/add/commit/gc/log`, `curl` HTTPS (`HTTP/2 200` без `-b resolv.conf`), `jq`, `sqlite3`, `file`, `perl`, `openssl`, `dpkg-query`.
