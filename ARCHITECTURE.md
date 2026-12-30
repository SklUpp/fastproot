# fastproot — архитектура

Короткое описание устройства. Контракты состояния — в
[`docs/STATE-MODEL.md`](docs/STATE-MODEL.md), границы и обходные пути — в
[`LIMITATIONS.md`](LIMITATIONS.md), совместимость ядер — в [`KERNELS.md`](KERNELS.md).

## 1. Назначение и границы

`fastproot` запускает Linux-программы для `aarch64` из готового rootfs без
`root`, `ptrace` и виртуальной машины. Он работает в Android/Termux и на Linux
`aarch64`; это runtime-слой над существующим rootfs, а не дистрибутив.

- Динамический ELF требует свой `PT_INTERP` и библиотеки внутри `-r PATH`;
  статический ELF работает без них; скрипт требует интерпретатор в rootfs.
- Нет QEMU, 32-bit и x86_64, kernel namespaces/mount, настоящего root,
  SysV IPC и sandbox-границы для того же UID.
- Гостевые `/proc` и `/dev` синтезируются; read-only bind и overlay не меняют
  исходный rootfs.
- `scripts/fp-rootfs` и `--distro=NAME` — опциональные обвязки вокруг `-r`.

В отличие от `ptrace`-трансляторов (Termux PRoot), fastproot переводит горячую
трансляцию внутрь процесса гостя и оставляет `ptrace` свободным. Цена — нельзя
обойти платформенный `SECCOMP_RET_KILL` (ADR 0001, ADR 0006). Сравнение и
заимствованные идеи — в [`docs/explanation/ecosystem.md`](docs/explanation/ecosystem.md).

## 2. Поток запуска

```text
fastproot (CLI-лаунчер)
 ├─ разбирает -r, -b HOST[:GUEST[:ro]], -w, -0, -k, --link2symlink
 ├─ сортирует bind-ы по длине guest-префикса
 ├─ для --ephemeral/--upper делает полный userspace-снимок
 ├─ пишет FpConfig в приватный rt_dir (FP_CFG_FD + FP_CFG_FILE)
 ├─ ставит seccomp BPF (Tier 0 allowlist + gate check + RET_TRAP)
 └─ execve(fastproot-loader, ...)
          │
          ▼
fastproot-loader (static PIE, -nostdlib, без libc)
 ├─ саморелокация .rela.dyn/.relr.dyn
 ├─ page trampoline FP_GATE_ADDR=0x4000000000, dispatch offset 64
 ├─ scratch-пул, altstack 128 KiB, обработчик SIGSYS
 ├─ shebang/PATH/ELF + PT_INTERP, mmap PT_LOAD и BSS
 ├─ svc-patch главного ELF и PT_INTERP (Build-ID cache)
 └─ auxv/стек → entry (PT_INTERP или static _start)
```

`FpConfig` версионируется: `FP_VERSION = 3`, `FP_LAUNCH_ABI = 9` (payload переменной длины: заголовок + фиксированная часть + ровно `nbinds` записей привязок). Несовпадение
ABI отвергается загрузчиком; `--probe` экспортирует `cfg_abi`.

## 3. Три уровня перехвата (без `ptrace`)

| Уровень | Механизм | Покрытие | Цена |
|---|---|---|---|
| **Tier 0** | `SECCOMP_RET_ALLOW` в BPF по `nr` | `read`, `write`, `futex`, `close`, `lseek`, `pread64`, `pwrite64`, `ppoll`, `epoll_pwait`, `clock_gettime`, `rt_sigreturn`, `getpid`, `gettid`, `sendto(dest=NULL)`, `recvfrom(src=NULL)`, `ioctl` (кроме `TCGETS2`/`TCSETS2*`/`TIOCGSID`) | нативно, ~0 ns |
| **Tier A** | freestanding `LD_PRELOAD` `libfp_preload.so` | glibc/musl: `open*`, `stat*`, `dup*`, `accept*`, `recvfrom/msg`, xattr, `mknod`, `chroot` | call внутри процесса |
| **Tier B** | патч `svc #0` в main ELF и `PT_INTERP` + relay в ±128 MiB | `glibc`/`musl`/static ELF с распознанным `mov x8, #imm` | ~0.1–0.6 µs |
| **Tier C** | `SECCOMP_RET_TRAP` → `SIGSYS` + виртуализация `rt_sigprocmask`/`rt_sigaction` | `.so`, Go, `Bionic`, JIT, неподдержанные `svc`, `clone(CLONE_THREAD)` (все `clone(220)`), заблокированные Android вызовы (`ioctl` `TCGETS2`/`TCSETS2`/`TCSETSW2`/`TCSETSF2`/`TIOCGSID`) | ~0.83 µs |

`ioctl` не целиком Tier 0: ранняя проверка в BPF (`src/launcher_bpf.c`,
`early_ioctl_insns`) по `args[1]` направляет в `check_gate` → `RET_TRAP`
только запросы `TCGETS2`, `TCSETS2`, `TCSETSW2`, `TCSETSF2` и `TIOCGSID`
(`include/fp_sys.h`), которые Android/SELinux запрещает на app-ptys.
Обработчик (`src/trap.c`, `FP_NR_ioctl`) эмулирует termios2 через
разрешённые `TCGETS`/`TCSETS*` (`ioctl_termios2`), а `TIOCGSID` при
`EACCES` заполняет из `getsid(0)`; остальные `ioctl` (GPU и прочие) BPF
пропускает нативно в Tier 0.

Ключевые инварианты:

- BPF проверяет IP gate-страницы только для перехватываемых `nr`, чтобы не
  ломать seccomp-кэш ядра; проверка IP идёт после диспетчеризации по номеру
  syscall, аргументы проверяются в BPF/обработчике.
- Все non-thread `clone` (включая explicit-stack `CLONE_VM|CLONE_VFORK`) идут
  через обработчик. Однопоточный explicit-stack vfork сохраняет shared-mm через
  NULL-stack clone с восстановлением `uc->sp`; многопоточный вызывающий
  (`/proc/self/task`) и остальные explicit-stack clone понижаются до
  private-mm fork-like clone.
- `svc`-патч сканирует не более 8192 сайтов и 64 MiB; хвост работает через
  Tier C. `execve` не теряет scratch-слот и освобождает его до входа в
  разделяемый mm при vfork.
- Гостевые `argv/envp` до 16 KiB остаются на стеке обработчика, большие блоки
  до 1 MiB — в приватном `mmap`, выше — `E2BIG`.
- `SIGSYS`-обработчик async-signal-safe: только GPR/NZCV, без SIMD/FP,
  ограниченные CAS/spinlock-и, слоты scratch вместо `malloc`.
- Ошибки границ (`PT_LOAD` за EOF, неизвестный `nr`, запрещённые flags)
  закрываются `ENOSYS`/`EFAULT`/`ENOEXEC`, а не частичным выполнением.

Полный разбор владения `g_state`, `g_cwd_*`, `g_vdirs`, `g_fdcache`,
`g_ro_ino`, altstack и vfork — в [`docs/STATE-MODEL.md`](docs/STATE-MODEL.md).

## 4. Пути, кэши и совместимость

- **Трансляция:** bind-таблица сортируется по длине guest-пути; fallback —
  rootfs. Промежуточные каталоги bind-ов синтезируются в
  `stat`/`openat`/`getdents64`. Двухпутевые вызовы (`renameat2`, `linkat`)
  сохраняют первый путь до перевода второго.
- **Кэши:** `g_dirfd_safe` (быстрый `openat`/`statx` по dirfd), 512-слотовый
  lock-free `dircache` с `cntvct_el0`, 64-слотовый `O_PATH`-кэш fds; `dup`/
  `dup3`/`F_DUPFD*`/`close_range` инвалидируют связанные записи. Ошибка
  истечения или гонка ведут к обычному path walker, не к выходу за rootfs.
- **Read-only bind (`:ro`):** проверка по inode до и после path fallback; общий
  append-only реестр `$TMP_DIR/.fp-ro-<hash>` покрывает `SCM_RIGHTS` и
  кросс-процессные rename; переполнение — fail-closed.
- **`/proc`:** `/proc/<pid>/root/...` не выпускается за rootfs; magic links
  `/proc/self/fd`, `/self/cwd`, `exe` обрабатываются отдельно; `status`, `maps`,
  `cmdline`, `environ`, `auxv`, `mounts`, `stat`, `loadavg`, `uptime`
  синтезируются в trap-слое. `mountinfo` и `--shared-proc` не реализованы.
- **`/dev` и `/dev/shm`:** whitelist `/dev` с синтетическим `getdents64`;
  `/dev/shm` виртуализируется в `rt_dir/.fp-shm-*`; явный `-b` приоритетнее.
- **`AF_UNIX`:** opt-in `--isolate-abstract-sockets` тегирует имена по
  rootfs/bind-конфигурации; длинные pathname идут через приватный alias
  (`<unix_dir>/.fp-ux-<hash>/<basename>`); sharing по умолчанию.
- **Android fallback:** `openat2`, `renameat2` (только flags=0), `statx`,
  `faccessat2`, `fchmodat2`, `close_range` имеют помеченные fallback'и на
  `ENOSYS`; валидация аргументов идёт до fallback, fail-closed сохраняется.
- **`--link2symlink`:** `linkat` нативно, fallback на `.fp.l2s.*` symlink только
  при `EACCES`/`EPERM`; включён по умолчанию, `--no-link2symlink` отключает.
- **Слои:** `--ephemeral`/`--upper` — полные userspace-копии с ускорением
  `FICLONE`/`copy_file_range`; `--overlay=DIR` — ленивый copy-up с whiteout в
  `DIR/.fp-wh` и слиянием каталогов в `getdents64`; голый `--overlay` —
  временный upper в приватном runtime-каталоге (как `--ephemeral`). Это не
  kernel overlay. `--diff` после `--ephemeral`/`--upper`/`--overlay` печатает
  `A`/`M`/`D` по эффективному дереву против исходного rootfs.

## 5. Компоненты

| Блок | Файлы | Ответственность |
|---|---|---|
| Лаунчер | `src/fastproot.c` | CLI и разбор аргументов, bind-сортировка, `FpConfig`, fork/exec, сигналы и subreaper, временные/`rt_dir`-каталоги и очистка |
| BPF и диагностика лаунчера | `src/launcher_bpf.c`, `src/launcher_probe.c` | seccomp BPF (Tier 0 allowlist, gate check, ранний `ioctl`); gate page, `--probe` JSON, `--doctor` |
| Снимки и diff | `src/launcher_snap.c` | полный userspace-снимок (`--ephemeral`/`--upper`), `--diff` и overlay-diff, hardlink/xattr |
| Загрузчик | `src/loader.c`, `src/loader_entry.S` | static PIE relocation, `FP_GATE_ADDR`, ELF/`PT_INTERP`/BSS, стек/auxv, `SIGSYS`, `svc`-патч |
| Trap runtime | `src/trap.c`, `src/scratch.c`, `src/vdir.c`, `src/sock_unix.c`, `src/fake_proc.c`, `src/ro_bind.c`, `src/cred.c` | диспетчеризация `SIGSYS`, path/syscall policy, `/dev`, vfork; scratch-пул, dirfd-identity, unix-сокеты, синтез `/proc`, `:ro`-реестр, fake-id |
| Trap helpers | `src/clone.c`, `src/dents.c`, `src/guest_mem.c`, `src/sigframe.c` | `clone3`/vfork snapshot и altstack-пул, `getdents64` фильтрация и overlay-слияние, проверка/safe-copy гостевой памяти, arm64 signal-frame `extra_context` |
| DAC и l2s | `src/dac.c`, `src/l2s.c` | fake-id0 `CAP_DAC_OVERRIDE` (eligibility, widen-slots, EACCES retry); link2symlink verdict-кэш, конвертация и GC backing-файлов |
| Overlay | `src/overlay.c` | userspace lazy overlay `--overlay=DIR`: copy-up, whiteouts, per-thread режим записи |
| Path engine | `src/path.c` | `guest↔host`, bind-ы, кэши, `compat_fallback_host`, l2s-развёртка |
| SVC patcher | `src/svc_patch.c` | скан `PT_LOAD/PF_X`, relay, Build-ID-кэш |
| Preload | `src/preload.c`, `src/preload_shm.c` | freestanding `libfp_preload.so`; файловая эмуляция SysV SHM под гостевым `/dev/shm` (ADR 0010) |
| Конфиг/диагностика | `include/fp_config.h`, `fp_runtime.h`, `fp_limits.h`, `fp_diag.h`, `fp_nr_table.h`, `fp_sys.h`, `src/features.c`, `src/nr_policy.c` | ABI, лимиты, nr-политика, probe и keyed/JSON-диагностика |

## 6. Android-приложение

- `make android-jnilibs` собирает `libfastproot.so`, `libfastproot_loader.so`,
  `libfp_preload.so` для `jniLibs/arm64-v8a/`; `targetSdk = 28`,
  `extractNativeLibs = true`/`useLegacyPackaging = true`.
- Лаунчер ищет loader рядом с `/proc/self/exe` (`nativeLibraryDir`), в
  `../libexec/fastproot/` после `make install`, либо по `--loader=`/
  `FASTPROOT_LOADER`. `--probe` проверяет loader, preload, gate и seccomp и
  отдаёт JSON.
- `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGWINCH` пробрасываются гостю; `SIGTTOU`/
  `SIGTTIN` игнорируются в родителе; обработчики ставятся до snapshot и
  прерывают копирование. В ребёнке — `PR_SET_PDEATHSIG(SIGKILL)`; launcher
  становится subreaper и с `--kill-on-exit` убивает adopted-потомков.
- `tmp_dir`: `FP_TMP_DIR` → `PROOT_TMP_DIR` → `TMPDIR` → `<rootfs>/tmp`
  (обычный запуск) → Termux fallback. `rt_dir` — приватный `mkdtemp` внутри
  `tmp_dir` для `cfg`, `shm`, `ldconfig`, `resolv.conf`, synthetic proc,
  RO-registry и snapshot; удаляется после diff/cleanup, кроме живых daemon.
- DNS: `FP_DNS` → `FP_RESOLV_CONF` → fallback; `/etc/resolv.conf`
  подменяется только при отсутствии или заглушке `127.0.0.53`.
- Без `-b /dev -b /proc` закрываются `/dev`-устройства и базовые
  `/proc`-файлы; `targetSdk >= 29` c `execve` из `app_data_file` не обещан.

## 7. Производительность

Замеры на Termux ARM64, Linux 5.4.147 (исторический ориентир; на целевом
устройстве используйте `make perf-gate` и `tests/perf_matrix.sh`):

| Сценарий | `proot` | `fastproot` | `fastproot --no-svc-patch` |
|---|---:|---:|---:|
| 20 000 × `stat()` | 961 ms | **58 ms** | 59 ms |
| 20 000 × `open()+close()` | 2335 ms | **89 ms** | 87 ms |
| `find /usr` (6038 записей) | 392 ms | **72 ms** | — |
| 8-thread walk+read | 430 ms | **16 ms (26.8×)** | — |

Внешние инструменты в Debian Trixie (без `-b /dev` и `resolv.conf`):
`apt-get update/install`, `python3`, `git`, `curl`, `jq`, `sqlite3`, `perl`,
`openssl` — проверены в golden/workloads.

## 8. Решения и качество

ADR — в [`docs/adr/`](docs/adr/); полный список и поиск — отдельный индекс
[`docs/README.md`](docs/README.md). Основные решения: 0001 (без `ptrace`), 0002
(три уровня), 0003 (proc-identity), 0004 (RO по inode), 0005 (fail-closed
syscalls), 0006 (без SysV IPC), 0007 (gate check), 0008 (ABI versioning),
0009 (CAP_DAC_OVERRIDE под fake_id0), 0010 (file-backed SysV SHM в preload),
0011 (targetSdk 34/35 W^X и `--wx-so-fallback`).

| Цель | Проверка |
|---|---|
| Корректность путей и безопасности | `tests/security_path.sh`, `tests/compat_matrix.sh`, `tests/fallback_runtime.sh` |
| Поведение и регрессии | `tests/golden_suite.sh`, `tests/workloads_matrix.sh`, `tests/fp_rootfs.sh` |
| Покрытие unit-слоя | `tests/unit/run.sh` + `llvm-cov` |
| Диагностика | `tests/probe_test.sh`, `FASTPROOT_DEBUG=1` |
| 16 KiB ELF | CI проверяет `p_align >= 0x4000`; ручной probe — `tests/kernel_probe.sh` |
| Производительность | `make perf-gate`, `tests/perf_matrix.sh` |

Главные риски: not a security boundary; `svc`-патч только на старте exec; гонки
и переполнение path-кэшей/`vdir`; Android phantom-killer и `targetSdk >= 29`;
недоступность syscall на Android и вложенного `ptrace`; ограниченное покрытие
`llvm-cov`. Полный перечень — [`LIMITATIONS.md`](LIMITATIONS.md).

## 9. Глоссарий

| Термин | Значение |
|---|---|
| **guest / host** | Guest — процесс и пути внутри rootfs; host — реальная ФС и ядро Android/Linux |
| **bind** | `HOST[:GUEST[:ro]]`; гость видит `GUEST`, промежуточные каталоги синтезируются |
| **Tier 0 / A / B / C** | нативный allowlist / preload / `svc`-патч / `SIGSYS` |
| **allow-gate** | страница `FP_GATE_ADDR` с проверкой IP в BPF; внутренние вызовы runtime идут через неё |
| **l2s** | адаптивный link-to-symlink fallback `.fp.l2s.*` |
| **vroot** | виртуальный `chroot`-префикс `__FP_ROOT`, скрытый из `getcwd`/`readlink` |
| **rt_dir** | приватный runtime-каталог лаунчера (`.fp-rt-*`) |
