# Проверка на физическом Android-устройстве

Чек-лист для ручной проверки fastproot на реальном устройстве: заполните
матрицу, приложите сырой вывод `tests/kernel_probe.sh` и отметьте результат
каждого пункта. Это дополнение к [`KERNELS.md`](../../KERNELS.md), а не
автоматический тест: на физическом устройстве проверяются свойства, которые
нельзя достоверно воспроизвести в CI (SELinux, seccomp zygote, `/proc`,
page size, BTI, noexec-политики).

Перед началом соберите бинарники (`make all`) и подготовьте rootfs:

```sh
make all
bash scripts/fp-rootfs install debian    # или существующий rootfs
ROOT="$PREFIX/var/lib/proot-distro/installed-rootfs/debian"
FP="$PWD/bin/fastproot"
```

## Матрица устройств

Заполните по одной строке на каждое проверенное устройство/сборку.

| Устройство | Ядро (`uname -r`) | Страница (`getconf PAGESIZE`) | targetSdk | SELinux (`getenforce`) | Дата | Тестировщик |
|---|---|---|---|---|---|---|
|  |  |  |  |  |  |  |
|  |  |  |  |  |  |  |

`targetSdk` смотрите в `dumpsys package <package> | grep targetSdk`, режим
SELinux — в `getenforce` (или `/sys/fs/selinux/enforce`).

## Сводка результатов

| Код | Проверка | PASS/FAIL/N/A | Вывод или примечание |
|---|---|---|---|
| P1 | `uname -r`, `getconf PAGESIZE`, сырой `kernel_probe.sh` |  |  |
| P2 | Zygote/seccomp: `openat2`, `clone3`, `futex_waitv` |  |  |
| P3 | `/proc/uptime` = `EACCES` и синтез `--fake-proc-stat` |  |  |
| P4 | noexec app-private exec → anon-copy |  |  |
| P5 | FEAT_BTI (`AT_HWCAP2`, бит 17) и гость с BTI landing pads |  |  |
| P6 | 16 KiB: `PT_LOAD p_align >= 0x4000` |  |  |
| P7 | Ядро 4.4: минимум, fallback и probe |  |  |
| P8 | Phantom process killer (Android 12+) |  |  |

## P1. Базовые параметры и `kernel_probe.sh`

Запишите `uname -r`, `getconf PAGESIZE` (native) и сырой вывод скрипта:

```sh
uname -r
getconf PAGESIZE
FPK_ROOTS="$(dirname "$ROOT")" FPK_ENVS=debian bash tests/kernel_probe.sh
```

`kernel_probe.sh` не читает `$ROOT`: он берёт корни из `FPK_ROOTS` (по
умолчанию `tests/envs/roots`) и список из `FPK_ENVS` (по умолчанию
`debian-trixie alpine`). Поэтому каталог с подготовленным rootfs передаётся
через `FPK_ROOTS`, а имя подкаталога — через `FPK_ENVS` (пример выше).
Каталоги `tests/envs/roots` в gitignore и восстанавливаются/готовятся
`tests/envs/prepare_envs.sh` (или `scripts/fp-rootfs install`).

Скрипт запускает `tests/envs/kernel_probe.c` по одному процессу на пробу:
сначала нативно, затем внутри гостя через
`$FP --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" ...`. Поэтому `SIGSYS`
убивает только одну пробу. Проверьте в выводе строки `uname_r`,
`getconf_pagesize`, `auxv_pagesz`, `openat2`, `statx`, `faccessat2`,
`fchmodat2`, `clone3`, `futex_waitv`, `rseq`, `memfd_create`, `memfd_exec`,
`pidfd_open`, `io_uring_setup`, `landlock_create_ruleset`,
`map_shadow_stack`, `netlink_audit_socket`, `proc_uptime`, `dev_shm`,
`hardlink`, `otmpfile_open`, `otmpfile_linkat`, `odirect`.

Сырой вывод приложите целиком к issue/ADR при любом расхождении с таблицами
[`KERNELS.md`](../../KERNELS.md); не пересказывайте его вручную.

## P2. Zygote/seccomp-фильтр

На Android приложение ограничивает не версия ядра, а seccomp-фильтр
zygote/app: нативные вызовы из современных ядер могут получить `SIGSYS` до
fastproot. Зафиксируйте в выводе `kernel_probe.sh` для каждого из
`openat2`, `clone3`, `futex_waitv`:

- нативную строку (`rc=31 (SIGSYS(seccomp))` или `errno=...`);
- строку гостя (имя из `FPK_ENVS`, например `debian`) и её `rc`/`errno`.

Ожидаемая картина на Android: нативно эти вызовы могут завершаться `SIGSYS`
или `ENOSYS` даже на ядре, где они реализованы; внутри fastproot pathname-
вызовы (`openat2`) переводятся в legacy-вызовы, `futex_waitv` отвечает по
feature-probe (`ENOSYS` при отсутствии поддержки), а простые формы `clone3`
транслируются в `clone`; неподдерживаемые формы fail-closed: ненулевые
`pidfd`/`set_tid`/`cgroup` дают `ENOSYS`, а `CLONE_PIDFD`, биты `flags >= 32`,
ненулевой младший байт exit signal и `exit_signal > 64` — `EINVAL`.
Запишите фактический errno/сигнал, а не ожидаемый.

## P3. `/proc/uptime` и `--fake-proc-stat`

На Android app uid часто получает `EACCES` на `/proc/uptime`, `/proc/stat` и
`/proc/loadavg` из-за SELinux. Проверьте три состояния:

```sh
# 1. Нативно, от uid приложения (ожидается EACCES на Android).
head -c 64 /proc/uptime

# 2. В госте с синтезом (поведение по умолчанию: --fake-proc-stat=on).
"$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" -b /proc \
    /bin/sh -c 'cat /proc/uptime; cat /proc/loadavg; head -n 3 /proc/stat'

# 3. В госте с отключённым синтезом: должно вернуться нативное поведение.
"$FP" --clean-env -0 -L -k 6.6.0-fastproot --fake-proc-stat=off -r "$ROOT" -b /proc \
    /bin/sh -c 'cat /proc/uptime'
```

Без `-b /proc` `ENOENT` вместо нативного `EACCES` возможен только в режиме
`--fake-proc-stat=off`: тогда `fake_proc_open` возвращает `-1`, и запрос уходит
в `$ROOT/proc/uptime`. При включённом по умолчанию синтезе `/proc` всё равно
обслуживается через compat-fallback `proc_resolves_to_host`
(`fake_proc.c:43-45`), если копии в rootfs нет или она нечитаема.

Запишите: нативный errno, вывод синтеза (числа, а не пустота/ошибка) и
поведение с `--fake-proc-stat=off`. Ошибка `EACCES` в шаге 3 на Android —
ожидаемый результат, а не регрессия fastproot (см. [`LIMITATIONS.md`](../../LIMITATIONS.md)).

## P4. noexec и анонимная копия образа

Когда ядро/SELinux запрещает file-backed `PROT_EXEC` `mmap` (например,
app-private путь при `targetSdk >= 29` или noexec-политика), загрузчик
`loader.c` получает `EACCES`/`EPERM` на `mmap` сегмента, сбрасывает
резервирование анонимным `PROT_NONE`-маппингом и копирует образ целиком в
анонимную память (`map_elf_fd`, путь `copy_path`). Проверьте исполнение
гостевого бинарника из app-private rootfs:

```sh
"$FP" --clean-env -0 -L -k 6.6.0-fastproot -r "$ROOT" /bin/sh -c 'echo ok'
```

Чтобы увидеть, что образ исполняется из анонимной копии, а не из
file-backed mapping, запустите долгоживущий гостевой процесс и посмотрите его
`/proc/<PID>/maps` на хосте: исполняемые сегменты гостевого ELF будут
анонимными (`r-xp` без пути rootfs), а не привязанными к файлу. Если
устройство не воспроизводит `EACCES` на app-private пути (например,
`targetSdk = 28` разрешает исполнение), отметьте `N/A` и приложите нативный
результат `mmap(PROT_EXEC)` для файла из app-private каталога.

Дополнительно для W^X/execmod на `targetSdk 34/35` проверьте
`--wx-so-fallback` (см. [ADR 0011](../adr/0011-targetsdk34-wx-mapping.md)) и
запишите, понадобился ли он. В CI путь `noexec`/`memfd_noexec` покрыт
`tests/negative_runtime.sh`; на физическом устройстве важна именно
SELinux/noexec-причина `EACCES`.

## P5. BTI: `AT_HWCAP2`, landing pads и принудительная проверка

Зафиксируйте, поддерживает ли устройство BTI и как ведёт себя гость:

1. Прочитайте `AT_HWCAP2` (и для полноты `AT_HWCAP`) в native и в госте.
   `HWCAP2_BTI` — бит 17 (`1UL << 17`) именно в `AT_HWCAP2`; в `AT_HWCAP`
   этого бита нет. Также сохраните строку `Features` из `/proc/cpuinfo`, если
   она есть. Минимальный helper:

   ```c
   #include <stdio.h>
   #include <sys/auxv.h>
   int main(void) {
       unsigned long h1 = getauxval(AT_HWCAP);
       unsigned long h2 = getauxval(AT_HWCAP2);
       printf("AT_HWCAP=0x%lx AT_HWCAP2=0x%lx HWCAP2_BTI=%d\n",
              h1, h2, !!(h2 & (1UL << 17)));
       return 0;
   }
   ```

   Соберите его нативно и запустите в госте (статический бинарник удобнее
   положить в rootfs).

2. Соберите гостевой ELF с BTI landing pads
   (`-mbranch-protection=bti` или `-mbranch-protection=standard`), проверьте
   наличие свойства `AARCH64_FEATURE_1_BTI` (`aarch64 feature: BTI`) через
   `readelf -n <binary>`, затем запустите его через fastproot.

3. Запишите: `HWCAP2_BTI` (0/1), наличие `bti` в `/proc/cpuinfo`, код возврата
   или сигнал гостевого бинарника. Бинарники самого fastproot собираются с
   `-mbranch-protection=none`, поэтому при включённом BTI проверяется именно
   взаимодействие ядра, загрузчика и гостевого кода; не делайте вывод по
   одному значению `HWCAP2_BTI`.

## P6. 16 KiB: `PT_LOAD p_align >= 0x4000`

На 16 KiB-устройстве (`getconf PAGESIZE` = 16384) проверьте выравнивание
сегментов:

```sh
getconf PAGESIZE
readelf -lW bin/fastproot bin/fastproot-loader bin/libfp_preload.so
readelf -lW "$ROOT/bin/sh"              # и другие ключевые ELF гостя
```

Для каждого `PT_LOAD` запишите `p_align`: требование — `p_align >= 0x4000`,
`p_offset` сравним с `p_vaddr` по модулю размера страницы, два `PT_LOAD` не
делят одну страницу. В `kernel_probe.sh` также сверьте `auxv_pagesz` и
`getconf_pagesize` гостя с хостом. Настоящий 16 KiB smoke — ручной шаг:
запустите `/bin/sh`, `apt-get` и `busybox` (если установлены) и зафиксируйте
результат.

## P7. Ядро 4.4

Минимум поддержки — Linux 4.4 (`arm64`). В CI 4.4 моделируется синтетически
через `tests/ci_android_44.sh` и `tests/android_emu_harness.c` (seccomp-профили
`linux-4.4` и `android-zygote`); на физическом 4.4-устройстве проверьте и
запишите:

- `uname -r` — `4.4.x`; `getconf PAGESIZE` — 4096;
- сырой вывод `bash tests/kernel_probe.sh` (многие вызовы `ENOSYS`/`SIGSYS`
  нативно; гостевые fallback-ветки должны работать);
- `openat2`/`clone3`/`futex_waitv` в нативном и гостевом разделах probe (P2);
- `/proc/uptime`: нативный `EACCES` и синтез через `--fake-proc-stat=on`, а
  также поведение с `--fake-proc-stat=off` (P3).

Помните, что на ядрах < 4.17 `MAP_FIXED_NOREPLACE` игнорируется; загрузчик
проверяет фактический адрес и возвращает `ENOEXEC` при несовпадении.

## P8. Phantom process killer (Android 12+)

ОС может убивать лишние дочерние процессы приложения (глобальный лимит около
32, плюс CPU/freezer). Это не ошибка fastproot: при массовом fan-out потомки
могут исчезать без диагностики. Зафиксируйте, наблюдалось ли это в ваших
тестах, и опишите условия (число потомков, нагрузка). Для проверки снижайте
fan-out, запускайте daemon с `--clean-env` и явными путями; отключение монитора
в настройках устройства — решение владельца устройства, а не обязательный
шаг чек-листа.
