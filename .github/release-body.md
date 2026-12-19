## Что внутри

Готовые артефакты fastproot для Android/Termux и Linux `aarch64`.
Контрольные суммы — `SHA256SUMS.txt`.

| Файл | Для чего |
|---|---|
| `install.sh` | Установщик для Linux `arm64`/Termux: скачивает и проверяет `.deb`, затем ставит его |
| `fastproot_arm64.deb` / `fastproot_<version>_arm64.deb` | Debian/Ubuntu/Linux `arm64`, glibc: `/usr/bin/fastproot`, `/usr/libexec/fastproot/`, man, bash completion |
| `fastproot-linux-arm64.tar.gz` | Тот же Linux-бинарник без установки пакета |
| `fastproot_aarch64.deb` / `fastproot_<version>_aarch64.deb` | Termux `dpkg -i`; раскладка под `$PREFIX` |
| `fastproot-termux-arm64.tar.gz` | Termux без пакетного менеджера |
| `fastproot-android-jnilibs-arm64-v8a.zip` | Интеграция в APK: `arm64-v8a/*.so` и `kotlin/Fastproot.kt` |

## Установка

`dpkg -i` и `apt install` устанавливают уже скачанный локальный файл и не
загружают его с GitHub. Команды ниже скачивают последний релиз через
`releases/latest/download/...`.

### Скриптом

`install.sh` выбирает `.deb` для Linux `arm64` или Termux, проверяет сумму и
устанавливает пакет; rootfs он не ставит. Для закреплённой версии:
`bash install.sh --tag v0.1.0`; только скачать и проверить:
`bash install.sh --download-only`.

```sh
curl -fsSLO https://github.com/SklUpp/fastproot/releases/latest/download/install.sh
bash install.sh
```

### Debian/Ubuntu `arm64`

Нужны хост `aarch64` с glibc, `apt` и `sudo`; rootfs в пакет не входит.

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot_arm64.deb"
curl -fLO "$BASE/SHA256SUMS.txt"
grep " fastproot_arm64.deb\$" SHA256SUMS.txt | sha256sum -c -
sudo apt install ./fastproot_arm64.deb
fastproot --doctor -r /path/to/rootfs
```

Или скачайте `fastproot-linux-arm64.tar.gz` и распакуйте:

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot-linux-arm64.tar.gz"
tar -xzf fastproot-linux-arm64.tar.gz
./fastproot-linux-arm64/bin/fastproot --probe
```

### Termux

Нужны Android `aarch64` и Termux; root/sudo не требуются, rootfs в пакет не
входит.

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot_aarch64.deb"
curl -fLO "$BASE/SHA256SUMS.txt"
grep " fastproot_aarch64.deb\$" SHA256SUMS.txt | sha256sum -c -
dpkg -i ./fastproot_aarch64.deb
fastproot --probe
```

Без `dpkg`:

```sh
BASE=https://github.com/SklUpp/fastproot/releases/latest/download
curl -fLO "$BASE/fastproot-termux-arm64.tar.gz"
mkdir -p "$PREFIX/opt"
tar -C "$PREFIX/opt" -xzf fastproot-termux-arm64.tar.gz
ln -sf "$PREFIX/opt/fastproot-termux-arm64/bin/fastproot" "$PREFIX/bin/fastproot"
```

### Android-приложение

Распакуйте `fastproot-android-jnilibs-arm64-v8a.zip`: `.so` из `arm64-v8a/`
положите в `jniLibs/arm64-v8a/`, `kotlin/Fastproot.kt` — в `app/src/main/java/`.
Нужны `targetSdk = 28`, `extractNativeLibs = true`; zip не содержит APK и
rootfs. Подробности и пример запуска — в README.

## Проверка и документация

Если скачаны все ассеты релиза:

```sh
sha256sum -c SHA256SUMS.txt
```

Требования, быстрый старт, границы и ссылки на документацию — в
[README](https://github.com/SklUpp/fastproot/blob/main/README.md).
Сторонние лицензии и происхождение идей — в
[THIRD_PARTY_NOTICES.md](https://github.com/SklUpp/fastproot/blob/main/THIRD_PARTY_NOTICES.md).
