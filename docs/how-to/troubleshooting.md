# Troubleshooting

Начните с `fastproot --doctor -r PATH` и `fastproot --probe`: они проверяют
rootfs, загрузчик, `seccomp` и доступные tier'ы перехвата.

| Симптом | Решение |
|---|---|
| `CANNOT LINK EXECUTABLE` | Добавьте `--clean-env`: в гостя протекли `LD_*`/`LD_LIBRARY_PATH`. |
| `exit 127`, `cannot execute/load` | Проверьте гостевой путь внутри `-r` и выполните `fastproot --doctor -r PATH`. |
| `EACCES` на Android 10+ | Укажите `targetSdk = 28`, `useLegacyPackaging = true`, `extractNativeLibs = true` и бинарники в `jniLibs/arm64-v8a`. |
| `ENOEXEC` | Нужен `aarch64` ELF/интерпретатор; 32-bit и x86 не поддерживаются. |
| `--distro=NAME` не находит rootfs | Установите его через `proot-distro install NAME` или укажите `-r /path/to/rootfs`. |
| `shmget`/`semget`/`msgget` недоступны | SysV IPC не эмулируется; используйте file-backed mappings, `memfd_create` или pipes. |
| Остались `.fp-rt-*` в temp | Каталоги живых фоновых потомков сохраняются; неиспользуемые старше 5 секунд удаляются при следующем запуске с тем же `FP_TMP_DIR`. |

Границы платформы и ядер описаны в [`LIMITATIONS.md`](../../LIMITATIONS.md) и
[`KERNELS.md`](../../KERNELS.md); флаги — в [CLI reference](../reference/cli.md).
