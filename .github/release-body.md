## Что внутри

Готовые артефакты fastproot для Android/Termux и Linux `aarch64`.
Контрольные суммы — `SHA256SUMS.txt`.

| Файл | Для чего |
|---|---|
| `fastproot_<version>_arm64.deb` | Debian/Ubuntu/Linux `arm64`, glibc: `/usr/bin/fastproot`, `/usr/libexec/fastproot/`, man, bash completion |
| `fastproot-linux-arm64.tar.gz` | Тот же Linux-бинарник без установки пакета |
| `fastproot_<version>_aarch64.deb` | Termux `dpkg -i`; раскладка под `$PREFIX` |
| `fastproot-termux-arm64.tar.gz` | Termux без пакетного менеджера |
| `fastproot-android-jnilibs-arm64-v8a.zip` | Интеграция в APK: `arm64-v8a/*.so` и `kotlin/Fastproot.kt` |

## Установка

### Debian/Ubuntu `arm64`

```sh
sudo dpkg -i fastproot_<version>_arm64.deb
fastproot --doctor -r /path/to/rootfs
```

Или распакуйте `fastproot-linux-arm64.tar.gz` и добавьте `bin/fastproot` в `PATH`.

### Termux

```sh
dpkg -i fastproot_<version>_aarch64.deb
# или распакуйте fastproot-termux-arm64.tar.gz:
# mkdir -p "$PREFIX/opt" && tar -C "$PREFIX/opt" -xzf fastproot-termux-arm64.tar.gz
# ln -sf "$PREFIX/opt/fastproot-termux-arm64/bin/fastproot" "$PREFIX/bin/fastproot"
fastproot --doctor -r /path/to/rootfs
```

### Android-приложение

Распакуйте `fastproot-android-jnilibs-arm64-v8a.zip`: `.so` из `arm64-v8a/`
положите в `jniLibs/arm64-v8a/`, `kotlin/Fastproot.kt` — в `app/src/main/java/`.
Нужны `targetSdk = 28`, `extractNativeLibs = true`; подробности и пример запуска —
в README.

## Проверка и документация

```sh
sha256sum -c SHA256SUMS.txt
```

Требования, быстрый старт, границы и ссылки на документацию — в
[README](https://github.com/SklUpp/fastproot/blob/main/README.md).
Сторонние лицензии и происхождение идей — в
[THIRD_PARTY_NOTICES.md](https://github.com/SklUpp/fastproot/blob/main/THIRD_PARTY_NOTICES.md).
