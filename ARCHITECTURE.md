# fastproot — Архитектура и документация решения

## 1. Назначение
`fastproot` — беc-`ptrace`, адаптивная замена `PRoot` для `aarch64` Linux / Android (Termux и мобильные среды без `root` и `user_namespaces`).

Решает главную проблему классического `PRoot` (`15–60 µs` на каждый перехваченный syscall из-за двух межъядерных wake-up к внешнему процессу-трассировщику и узкого горлышка одного потока `event_loop()`), переводя трансляцию путей и системных вызовов внутрь процесса гостя.

---

## 2. Топология и поток запуска

```text
fastproot (CLI-лаунчер)
 ├── Разбирает -r <rootfs>, -b <host:guest>, -w <cwd>, -0, -k <rel>, --link2symlink
 ├── Сортирует bind-маунты по убыванию длины guest-префикса
 ├── Записывает FpConfig во временный файл + открытый fd (FP_CFG_FD / FP_CFG_FILE)
 ├── Ставит seccomp BPF фильтр (диспетчер по nr -> проверка allow-gate IP)
 └── Делает execve(fastproot-loader, ...)
         │
         ▼
fastproot-loader (static PIE, -nostdlib, без зависимости от glibc/musl/Bionic)
 ├── Саморелокация .rela.dyn/.relr.dyn (R_AARCH64_RELATIVE) по __ehdr_start;
     гостевые static-PIE релоцируют себя сами (как `ldconfig`), loader их не трогает
 ├── Мапит страницу-трамплин allow-gate по фиксированному адресу FP_GATE_ADDR (0x4000000000)
 ├── Инициализирует пул scratch-слотов (mmap, lock-free CAS, async-signal-safe)
 ├── Ставит обработчик SIGSYS (SA_SIGINFO | SA_NODEFER | SA_RESTORER)
 ├── Резолвит целевой бинарник: shebang (#!), PATH, ELF + PT_INTERP
 ├── Мапит PT_LOAD-сегменты (с обнулением хвоста BSS до конца страницы) и строит auxv/стек
 ├── Выполняет предстартовый svc-patch по PF_X (и кэширует по NT_GNU_BUILD_ID)
 └── Передаёт управление на _start гостя (PT_INTERP или static entry)
```

---

## 3. Адаптивная трёхуровневая модель перехвата (без `ptrace`)

| Слой | Механизм | Кого покрывает | Цена вызова |
|---|---|---|---|
| **Tier 0** | `SECCOMP_RET_ALLOW` в BPF сразу по `nr` | `read`, `write`, `futex`, `ppoll`, `epoll`, `ioctl`, non-exec `mprotect`/`mmap`, `clock_gettime` | **0 ns** (нативно + kernel seccomp bitmap cache) |
| **Tier B** | Предстартовый бинарный патчинг `svc #0` только в exec-образе (`svc_patch.c`) + relay-страница в `±128 MiB` | Главный ELF + `PT_INTERP` (`glibc`/`musl`/static `PF_X`) с известным `mov x8, #imm` | **~0.1–0.6 µs** (без ухода в ядро на trap) |
| **Tier C** | Внутрипроцессный `SECCOMP_RET_TRAP` (`SIGSYS`) + виртуализация `rt_sigprocmask`/`rt_sigaction` | Общие библиотеки (`dlopen`/`.so`), статические `Go`/`busybox`, JIT, непатченные `svc #0`, Android-blocked `rseq`/`faccessat2`/`openat2` | **~0.83 µs** (без смены процесса) |

### Критические инварианты корректности
1. **Порядок проверок в seccomp BPF (`fastproot.c`)**:
   - В начале фильтра стоит быстрый whitelist 14 самых горячих нативных Tier 0 syscalls (`read`, `write`, `futex`, `close`, `lseek`, `pread64`, `pwrite64`, `ppoll`, `epoll_pwait`, `clock_gettime`, `rt_sigreturn`, `getpid`, `gettid`, `ioctl`), ранний выход для `sendto(..., dest_addr == NULL)`, ранний выход для `clone` с `CLONE_VM` **или с явным `child_stack`** (сброс lock'ов выполняется только для fork-подобного `clone(0, ..., NULL)` в `SIGSYS`-обработчике), и ранний выход для `fcntl` кроме `F_DUPFD`/`F_DUPFD_CLOEXEC`.
   - `fp_svc_patch_elf` патчит только главный ELF и `PT_INTERP` при старте процесса (пропускает анонимные `mmap`/`mprotect`, общие `.so` и execute-only сегменты, восстанавливает исходные права страниц).
   - Синтетические записи bind-моунтов в `getdents64` выдаются курсором (`emitted`) и продолжаются на следующем вызове, если буфер гостя мал; после EOF ядра каталог больше не опрашивается (некоторые Android-ядра сбрасывают `f_pos` каталога в 0 на EOF → бесконечная выдача), `done` ставится только после полной выдачи. Слот хранит `used`-флаг (fd 0 — валидный каталог) и `dev/ino`; так как `close` не трапится, перед выдачей (и для синтетики, и для реального bind-родителя) `fstat` сверяет личность: номер, переиспользованный сокетом/pipe, получает штатный ответ ядра (`ENOTDIR`), а не фейковые записи. Позиция EOF запоминается (`eof_pos`): если `lseek` увёл `f_pos` — это `rewinddir`/`seekdir`, состояние сбрасывается. На ядрах, которые сами сбрасывают `f_pos` в 0 на EOF, повторный проход неотличим от EOF и может вернуть пусто (ограничение задокументировано).
   - `dup`/`dup3`/`fcntl(F_DUPFD*)` клонируют vdir-состояние (`vdir_alias`): синтетический каталог на дубликате не показывает host `tmp_dir`, а реальный сохраняет bind-записи. Отслеживается до 64 каталогов-родителей bind'ов; переполнение таблицы или имя компонента ≥64 байт молча лишают каталог синтетических записей.
   - `/proc/<pid>/root/...` не прокидывается в host (`proc_escape_subpath`): иначе подпуть читал бы файлы вне rootfs. `/proc/self/fd/N` и `/proc/self/cwd` остаются passthrough — это те же дескрипторы/cwd процесса.
   - `fdcache`: при неудачном захвате слота в `fp_fdcache_drop_dirfd` слот «отравляется» (`poisoned=1`) вместо правки полей: владелец лока может прямо сейчас записывать `dirfd/epoch/hash`, и его запись перекрыла бы обнуление. Отравленный слот переиспользуется следующим `fdcache_pin`/invalidate (обнуляет ключ, `dirfd` осиротевает и **никогда** не закрывается — им может владеть гость). Так guest-номер не резолвится как кэш даже при гонке.
   - `clone` с явным стеком (любое из двух слов `args[1] != 0`) остаётся нативным; эмулируется только fork-подобный `clone(flags, NULL, …)`.
   - `FP_CFG_VERSION` (`FP_VERSION=3`) валидируется при загрузке `FpConfig`; отказ маппинга `FP_GATE_ADDR` завершает загрузчик с кодом `126`.
   - Загрузчик отвергает `PT_LOAD` с `p_filesz`, выходящим за размер файла (иначе SIGBUS на первом чтении за EOF), и публикует `phdr_vaddr` только если вся таблица `phdr` лежит внутри файлового диапазона своего `PT_LOAD` (иначе `svc_patch` читал бы header ниже отображения). `svc_patch` покрывает `PT_NOTE` только читаемым `PT_LOAD` (`PF_R`) и прерывает обход, если `nsz+dsz == 0`; смещения из Build-ID кэша проверяются без переполнения (`fsz >= 4 && off - base <= fsz - 4`). `open_tree` возвращает `ENOSYS` (иначе гость получил бы host-dirfd, который транслятор не видит), а `openat` по dirfd вне rootfs и вне bind-хостов — `EACCES`. `/proc/<self|tid>[/task/<tid>]/root...` не прокидывается в host ни через override, ни через walker; `/proc/self/root` резолвится в гостевой корень. Синтетический каталог сверяет `dev/ino` слота (и при `dup`), поэтому номер, переиспользованный сокетом или pipe, получает штатный `ENOTDIR`.
   - `/proc/self/fd/<N>/<rest>` резолвится через `readlink` дескриптора и де-трансляцию (иначе это была бы лазейка в обход `EACCES` для dirfd); `openat` по dirfd, который не де-транслируется, отклоняется `EACCES`, кроме compat-пространств: их host-имя маппится обратно в гостевое (`/proc`, `/dev`, `/sys`, `/apex`, `/linkerconfig` — тождественно, `shm_dir` → `/dev/shm`) и дальше идёт обычный walker, поэтому `..` клампится, а `/proc/<pid>/root`-гвард остаётся в силе (raw-конкатенации host-пути нет). Писатели `vroot` сериализуются отдельным CAS-локом с записью tid-владельца: `chroot` из гостевого обработчика сигнала, прервавшего собственный `set` (owner == my_tid), публикует без лока; чужой владелец всегда отпускает лок (критическая секция — один `strcpy`), а после щедрого предела спина (мёртвый/отменённый владелец либо owner ещё не опубликован) публикация идёт без лока — предпочтителен редкий разрыв, чем вечное зависание, который `fork`-ребёнок снимает (иначе следующий `chroot` завис бы на мёртвом владельце); данные при этом не требуют починки. в гостевой корень, а его no-follow `stat`/`statx` синтезируется как `S_IFLNK` (иначе `lstat` врал бы `ENOENT`).
   - Гейт-страница защищена от патча при любом пересечении диапазона, а не только когда диапазон начинается внутри неё.
   - Post-fork: порванный (нечётный seq) `cwd` пересобирается из host `getcwd` + де-трансляции; публикация — прямой записью seq (CAS в ребёнке навсегда бы залип: поток-писатель не существует). Читатели `fp_cwd_get` крутятся ограниченно (4096 спинов) и затем копируют возможно порванный буфер — вместо вечного зависания в обработчике SIGSYS (остаточный риск: порванный `cwd` после вытеснения писателя; см. ограничения).
   - Ограничение exec-блока: `argv+envp` ≤ ~1800 указателей (16 KiB на стеке обработчика, чтобы вместе с кадром `SIGSYS` уложиться в 32 KiB `gsignal`); больше → `-E2BIG`.
   - Если гостевой altstack меньше 24 KiB (например, 8 KiB `SIGSTKSZ` crash-handler), обработчик переключает `sp` на прерванный гостевой стек и на время dispatch блокирует все маскируемые сигналы (`rt_sigprocmask(SIG_BLOCK)`), иначе вложенный сигнал занял бы верх altstack и затёр оставленный там кадр `SIGSYS`; маску возвращает `rt_sigreturn`. Снять сам altstack из обработчика нельзя: `sigaltstack()` возвращает `EPERM`, пока `sp` лежит на нём. Без altstack (обычный C-поток) кадр и обработчик и так живут на гостевом стеке.
   - `CLONE_VM|CLONE_VFORK` без собственного altstack ≥24 KiB (или без scratch-слота) транслируется в обычный `fork` — POSIX разрешает реализовывать `vfork()` через `fork()`, и только так ребёнок не затирает кадр замороженного родителя. При настоящем `vfork` родитель подменяет ребёнку `uc_stack` на приватный `vs->stack_pad` (32 KiB) и восстанавливает его после `clone`, а состояние родителя (`r/ids`, `dumpable`, `umask`, vroot, cwd, dirfd-кэш) снапшотится в строковые поля слота `vs` и возвращается после пробуждения, чтобы `SysProcAttr{Chroot,Credential}` в ребёнке не протекали в родителя.
   - `fp_exec_in_process` берёт scratch-слот и 16 KiB стек-блок; при `vfork`/`posix_spawn` (`CLONE_VM`, разделяемый mm) успешный `execve` не возвращается, поэтому слот освобождается **до** `execve`, а блок живёт на стеке вызывающего — иначе каждый spawn оставлял бы занятый слот (128 spawn'ов → `-ENOMEM` на первом же перехваченном syscall) и VMA в родителе, а `execve` читал бы `argv` из уже переиспользованного слота (`EFAULT`).
   - Префикс chroot (`vroot`) снимается единым `fp_vroot_strip` в `getcwd`, `readlink /proc/self/{cwd,exe}` и `AT_EXECFN`, чтобы гость не видел хост-путь.
   - `vroot` хранится в двух буферах с атомарным индексом: писатель заполняет неактивный слот и лишь затем публикует его, поэтому читатель и `fork`-ребёнок всегда видят целый префикс; починка в ребёнке не нужна, `chroot`-префикс наследуется.
   - Проверка `instruction_pointer ∈ [FP_GATE_ADDR, FP_GATE_ADDR + page_size)` выполняется **только внутри перехватываемых `nr`**, чтобы не ломать кэш решений seccomp в ядре Linux.
2. **Трёхуровневый перехват (Tier A + Tier B + Tier C)**:
   - **Tier A (`libfp_preload.so`)**: freestanding `LD_PRELOAD`-библиотека без зависимостей от `libc`, автоматически подключаемая `fastproot-loader` для `glibc` (`ld-linux-aarch64`) и `musl` (`ld-musl-aarch64`), и автоматически снимаемая (по точному `:`-токену) при переходе на `Bionic` или статические бинарники. Проецируется через виртуальный путь `/.fp/libfp_preload.so`, включает wrappers для `open*`/`creat*`/`*stat*`/`_chk`/`dup*`/`accept*`/`recvfrom`/`recvmsg`/`*xattr`/`mknod*`/`chroot`/`prctl` и вызывает `fp_preload_dispatch` напрямую через `FP_GATE_ADDR + 64` без `SIGSYS`.
   - **Tier B (`svc_patch.c`)**: сканирование `PT_LOAD`/`PF_X` до `8192` сайтов `svc #0` в exec-образе (при достижении лимита один раз печатается предупреждение: хвостовые сайты остались бы непропатченными и их syscall'ы ушли бы в ядро с гостевыми путями) (до `64 MiB`, lookback `12`, `static` таблицы, учет `ldp`/`ldpsw`/`ldnp` + writeback `Rn==x8`; между `mov x8, #nr` и `svc` допускаются инструкции подготовки аргументов: `adrp`, `add/sub` (imm и shifted, 32/64), `ldr` literal, `ldrb/ldrh`, `movk`, `stp/str/stur`, — иначе компилятор, выносящий `mov x8` вверх, терял сайт и syscall уходил в медленный `SIGSYS`-путь, покрывает также `fstat`/`get*id`/`uname`/`rt_sig*`/`prctl`/`recvfrom`) с версионированным Build-ID кэшем (`3U << 8`), поиском relay-окна по `/proc/self/maps` / `relay_hint`, проверкой многопоточности через `/proc/self/stat` и постраничным групповым `mprotect(RWX)` вместо поэлементных `pwrite64`.
   - **Tier C (`SECCOMP_RET_TRAP`)**: универсальный fallback для разделяемых `.so`, `Go`, `Bionic`, `syscall()` и неподдержанных `svc #0`.
3. **Виртуализация `SIGSYS` (`rt_sigprocmask`, `rt_sigaction`) и `prctl`**:
   - Библиотеки (`glibc` в `pthread_create`/`posix_spawn`, `Go`) массово блокируют все сигналы через `rt_sigprocmask`. `trap.c` вырезает бит `SIGSYS` (`31`) из масок, а `fp_sigsys_handler` обновляет `uc->uc_sigmask[0]` напрямую до `rt_sigreturn`.
   - `prctl(PR_GET_SECCOMP)` виртуализируется в `0` (скрывает внешний фильтр от гостей).
4. **Async-signal-safe scratch-слоты, `vfork`, `close_range`, динамический `execve` и чистое окружение**:
   - Обработчик `SIGSYS` компилируется с `-mgeneral-regs-only`; трамплин `fp_svc_entry` сохраняет 256 байт GPR/NZCV-фрейма (без SIMD/FP).
   - `fp_loader_main` скрывает внутренние `__FP_*`/`FP_CFG_*` из гостевого `environ`, а `fp_exec_in_process` собирает `argv`/`envp` на стековом пуле `16 KiB` (ошибка `-E2BIG` при переполнении, без утечки VMA в `vfork`/`posix_spawn`), сохраняет виртуальный `chroot` (`__FP_ROOT`) и креды (`__FP_IDS`), ре-инжектит конфиг при `execve(..., NULL)` / `env -i` и ограничивает поиск `PATH` только первичным CLI-запуском.
   - `close_range` сбрасывает `O_PATH` dirfd кэш, очищает `g_dirfd_safe`/`g_vdirs` и эмулируется через хостовый `/proc/self/fd` на ядрах Linux `< 5.9` (`-ENOSYS`).
   - Стек гостя строится на реальном ядерном `[stack]` VMA ниже `orig_sp`; эмулируется `brk` (до `256 MiB` с `MADV_DONTNEED` при сжатии), пробрасывается vDSO (`AT_SYSINFO_EHDR`).

---

## 4. Подсистема путей, кэширования и совместимости (`path.c`, `trap.c`)

* **Трансляция `guest ↔ host`**: таблица bind-маунтов отсортирована по убыванию длины guest-пути; fallback — `rootfs`. Отсутствующие в `rootfs` промежуточные каталоги bind-маунтов синтезируются автоматически в `stat`/`openat`/`getdents64`.
* **Двухпутевые syscall'ы**: `fp_translate_path_stat` использует `host1/guest1/host2/guest2` как собственные рабочие курсоры обхода, поэтому `renameat`, `renameat2` и `linkat` сохраняют уже переведённый первый путь в `xhost1`/`xguest1` перед переводом второго. Иначе второй перевод затирает первый, и `apk` (install через `O_TMPFILE` + `renameat(dirfd, …)`) получает `EXDEV`/`ENOENT` на каждом файле пакета.
* **Трёхуровневый кэш директорий (`path.c`, `trap.c`)**:
  - `g_dirfd_safe[1024]`: zero-scratch 1-syscall fastpath для `newfstatat(dirfd, name)`, `statx(dirfd, name)` и `openat(dirfd, name)` по безопасным открытым каталогам (с инвалидацией на `dup`/`dup3`/`fcntl(F_DUPFD*)`/`close_range`/`chroot`), ускоряющий `find /usr` до `58 ms` и 8-поточный обход `rust-agent` до `16 ms`. Тот же `dup`/`dup3`/`fcntl(F_DUPFD*)` сбрасывает и совпавший `dirfd` в 64-слотовом `O_PATH`-кэше (`fp_fdcache_drop_dirfd`, fd не закрывается — им теперь владеет гость).
  - 512-слотовый 2-way lock-free `dircache` на per-slot CAS seqlock и аппаратном таймере `cntvct_el0` (без `clock_gettime`), плюс `128` scratch-слотов и post-fork (`!(flags & CLONE_VM)`) сброс внутренних блокировок/слотов.
  - 64-слотовый потокобезопасный кэш открытых `O_PATH` `dirfd` (`fd >= 8192` с refcount и защитой от `-EBADF`), позволяющий `openat`/`newfstatat` пропускать проход 10+ префиксных инодов ядра.
  - `try_fast_clean` работает для абсолютных и относительных `AT_FDCWD` путей (включая нормализацию `./` и `//`): `openat` идёт за **1 syscall** (`openat(..., flags | O_NOFOLLOW)` с fallback на `-ELOOP`), `newfstatat`/`statx` переиспользуют быстрый путь (включая `ENOENT`/`ENOTDIR`) за **1 syscall**, а промах `/a/b/c` при кэшированном `/a/b` проверяется одним `newfstatat`.
* **Android / Linux совместимость (`--android-compat`, включено по умолчанию)**:
  - Виртуальные `/linkerconfig/ld.config.txt` (убирает `WARNING: linker:` от Android `linker64`), `/dev/shm` → `tmp_dir/.fp-shm-*`, фолбэк `/dev/{null,zero,urandom,random}`, `/proc` и `/proc/sys` через единый `compat_fallback_host` (используется в `open_tail`, `chdir`, `chroot`, `truncate`, `statfs`, `utimensat`, `*xattr`, `inotify_add_watch`), авто-оверрайд `/etc/resolv.conf` при отсутствии файла или заглушке `127.0.0.53`.
  - `rseq`, `futex_waitv`, `set_robust_list`, `get_robust_list`, `clone3`, `open_tree`, `io_uring_{setup,enter,register}`, `name_to_handle_at`, `open_by_handle_at`, `mount`, `umount2`, `pivot_root`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`, `unshare`, `setns`, `fanotify_mark` → `-ENOSYS` (fail-closed).
  - `socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT)` → `EPROTONOSUPPORT` (Android SELinux запрещает audit-netlink приложению; libaudit и shadow-utils трактуют этот errno как «ядро без аудита» и продолжают, тогда как `EACCES` роняет `useradd`/`groupadd` с `Cannot open audit interface`); `ioctl(TCGETS2/TCSETS2/TIOCGSID)` на app pty эмулируется через семейство `TCGETS/TCSETS`, которое политика разрешает; `faccessat2` → `faccessat`, `fchmodat2` → `fchmodat`, `openat2(resolve==0)` → `openat` (с оверрайдами и preload), `O_TMPFILE` и `linkat(AT_EMPTY_PATH)` (без ложной `dirfd`/`vdir` регистрации; на Android линковка такого fd без `CAP_DAC_READ_SEARCH` даёт `ENOENT` — см. `KERNELS.md`), `accept`/`accept4`/`recvfrom`/`recvmsg` (единый `copy_out_sock_addr` с `sockaddr_storage` и детрансляцией `AF_UNIX` + очистка `vdir`/`dirfd` для `SCM_RIGHTS`), `utimensat(NULL)`/`futimens`, виртуальный `chroot` (при `fake_id0 && euid==0`, с проверкой `/proc/<pid>/root` после снятия vroot-префикса), `--umask=MODE`, `-i uid[:gid]` (эмуляция произвольных кредов с 32-битным sentinel `(uid_t)-1`), `--clean-env` (allowlist-изоляция хостового `environ`), `--distro=NAME` (профиль `proot-distro` с переопределением явными флагами).
  - `--link2symlink` (rename в скрытый `.fp.l2s.*` + два symlink и прозрачная развёртка в `lstat`/`statx`/`openat(..., O_NOFOLLOW)` и маскировка в `readlinkat`; развёртка запоминает попадание в backing-файл (FpScratch::l2s_hit), и `newfstatat`/`statx` без `NOFOLLOW` возвращают `st_nlink=2`, потому что протокол блокировок `shadow` проверяет именно `stat(lock).st_nlink == 2` — без этого `useradd: lock file already used (nlink: 1)`), корректно переживает `link` + `unlink(old)` + `O_NOFOLLOW` в `git`, `dpkg`, `rust-agent`), `-0` / `-i uid[:gid]` (`fake_id0`, включая `fstat`/`fchown`/`set*id`/`getgroups`), `-k <rel>`.
* **Единый загрузчик для всех ABI (`glibc`, `musl`, `Bionic`, static ELF)**: `fastproot-loader` не зависит от `libc`, читает `PT_INTERP` загружаемого бинарника и маршрутизирует `LD_PRELOAD` (`/.fp/libfp_preload.so`) в `glibc` и `musl` процессы, автоматически снимая его по точному токену при переходе через `execve` на `Bionic` или статические бинарники.
* **Dev-профиль** (без `-0` / `-L`): максимальная скорость для сборок (`cargo`, `rustc`, `npm`, `node`, `python3`, `gcc`).
* **Admin-профиль** (`-0 -L -k 6.6.0-fastproot --umask=022`): пакетные менеджеры (`apt`, `dpkg`, `apk`) с виртуальным `uid/gid 0`, эмуляцией `hardlink` → `symlink` на SELinux-ограниченных ФС и чистым окружением.

---

## 6. Ограничения и модель угроз

* **Не является границей безопасности против недоверенного кода**: любой код внутри процесса может вызвать `allow-gate` (`0x4000000000`) напрямую, минуя трансляцию путей (same-UID модель для доверенных инструментов разработчика).
* **Архитектура**: текущая реализация нацелена на **ARM64 (`aarch64`)** нативных гостей (без 32-bit эмуляции / QEMU user-mode).
* **`execve` / `fork`**: переключение адресного пространства остаётся ядерным `execve` на `fastproot-loader`; частые спавны коротких shell-команд нужно перехватывать на уровне `brush` in-process.
* **Обновление бинарного патча (`svc-patch`)**: выполняется только при старте exec-образа (главный ELF + `PT_INTERP`) в однопоточном режиме (`is_single_threaded()`); runtime `dlopen`/shared `.so`, сегменты `> 64 MiB` и анонимные `mmap` обслуживаются Tier A/Tier C без сканирования на `mmap`/`mprotect`.
---

## 7. Интеграция в единое Android-приложение (Rust Agent `io.ag`)

1. **Упаковка `jniLibs/arm64-v8a/` (`make -C fastproot android-jnilibs`) и `targetSdk = 28`**:
   - `libfastproot.so`, `libfastproot_loader.so`, `libfp_preload.so` без `RUNPATH` на Termux (`libc.so` + `libdl.so` только для `libfastproot.so`; 0 `DT_NEEDED` для loader/preload).
   - `libfastproot.so` ищет `libfastproot_loader.so` / `fastproot-loader` рядом с `/proc/self/exe` (в `ApplicationInfo.nativeLibraryDir`, `apk_data_file`), в `../libexec/fastproot/` (после `make install` в Termux), либо через `--loader=` / `FASTPROOT_LOADER`. Для быстрого подключения в Kotlin прилагается готовый `contrib/android/Fastproot.kt` (`probe()`, `collectDns()`, `buildCommand()`), а для сборки артефактов без ручной настройки — `.github/workflows/release.yml` (`ubuntu-24.04-arm`).
   - В `build.gradle.kts` рекомендуется `targetSdk = 28` и `jniLibs.useLegacyPackaging = true` (`android:extractNativeLibs="true"`): на Android 10+ (`targetSdk >= 29`) SELinux запрещает `execve` бинарников из `app_data_file` (`filesDir`/`cacheDir`), тогда как при `targetSdk = 28` распакованный rootfs и пользовательские инструменты работают без `EACCES`.
   - `libfastproot.so --probe` проверяет loader, preload, `FP_GATE_ADDR` и `seccomp` (в форкнутом процессе) и отдаёт JSON.
   - `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGWINCH` пробрасываются гостю, `SIGTTOU`/`SIGTTIN` игнорируются в родителе, в ребёнке ставится `PR_SET_PDEATHSIG(SIGKILL)` (нет зомби даже при `SIGKILL` на лаунчер), временные файлы (`.fp-cfg-*`, `.fp-ldcfg-*`, `.fp-resolv-*`, `.fp-shm-*`) удаляются при выходе; кэш `.fp-svc-*` сохраняется в `FP_TMP_DIR`.
3. **Среда Android-приложения без Termux**:
   - `tmp_dir`: `FP_TMP_DIR` → `PROOT_TMP_DIR` → `TMPDIR` → `<rootfs>/tmp` → Termux fallback (если доступен) → `/tmp`.
   - `DNS`: `FP_DNS` (из `ConnectivityManager`) → `FP_RESOLV_CONF` → Termux/fallback `8.8.8.8 / 1.1.1.1`; авто-оверрайд `/etc/resolv.conf`, если файл отсутствует или содержит `127.0.0.53`.
   - Нулевые обязательные bind'ы: `/dev/{null,zero,full,urandom,random,tty,ptmx,pts/*,fd,stdin,stdout,stderr}` и `/proc/{self/*,thread-self/*,<pid>/*,sys/*,cpuinfo,meminfo,stat,uptime,version,loadavg}` прозрачно эмулируются даже при запуске вида `libfastproot.so -r <rootfs> -0 -L -w <ws> <cmd>` без `-b /dev -b /proc`.
---

## 8. Замеренная производительность (Termux ARM64, Linux 5.4.147)

### Золотой набор `make -C fastproot golden` + реальные замеры на `rust-agent`
| Тест | `proot` (`termux/proot`) | `fastproot` (полный стек) | `fastproot --no-svc-patch` |
|---|---:|---:|---:|
| `20,000` × `stat()` | `961.33 ms` | **`57.75 ms`** | `59.28 ms` |
| `20,000` × `stat()` (`ENOENT`) | `850.49 ms` | **`53.16 ms`** | `57.44 ms` |
| `20,000` × `open()+close()` | `2335.43 ms` | **`88.88 ms`** | `87.36 ms` |
| `find /usr` в Debian (`6,038` записей) | `392 ms` | **`72 ms`** (`--no-preload 64 ms`; `run_tests`: `60 ms`) | — |
| `cargo test` (2 крейта + `build.rs`, cold / noop) | `1422 ms` / `253 ms` | **`1013 ms` / `163 ms`** | — |
| 8-thread `rust-agent` walk+read (`200` dirs / `1,172` files) | `429.87 ms` | **`16.06 ms` (`26.8×`)** | — |
| `cargo metadata` на `rust-agent` (offline) | `127 ms` | **`114 ms`** (`native 86 ms`) | `111 ms` |
### Проверенные внешние GNU/Linux-инструменты внутри Debian Trixie (`fastproot` без `-b /dev` и `-b resolv.conf`)
- `apt-get update` + `apt-get install -y --no-install-recommends python3 git jq sqlite3 file curl` (`dpkg` + `py3compile` + `ldconfig`, `0` ошибок)
- `python3.13` (`subprocess.check_output(["/usr/bin/dpkg", ...])`, `sqlite3`, `threading`), `git` (`init`/`add`/`commit`/`gc`/`log`), `curl` (`HTTP/2 200` на `deb.debian.org`), `jq`, `sqlite3`, `file`, `perl`, `openssl`, `dpkg-query` (проверены под `strace -f -c`).
