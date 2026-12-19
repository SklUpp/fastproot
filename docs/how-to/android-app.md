# Android-приложение

Для запуска `fastproot` из Android-приложения нужны `targetSdk = 28` и
`extractNativeLibs = true`: с Android 10 SELinux запрещает `execve`
бинарников из `filesDir` (`app_data_file`), а файлы из
`jniLibs/arm64-v8a` (`nativeLibraryDir`) запускаются.

```sh
make android-jnilibs
cp -r bin/jnilibs/arm64-v8a app/src/main/jniLibs/
```

В `jniLibs/arm64-v8a` должны быть `libfastproot.so`, `libfastproot_loader.so`
и `libfp_preload.so`. В `build.gradle.kts` задайте `targetSdk = 28`,
`abiFilters += "arm64-v8a"`, `jniLibs { useLegacyPackaging = true }`.

```kotlin
val fp = File(context.applicationInfo.nativeLibraryDir, "libfastproot.so").absolutePath
ProcessBuilder(fp, "--probe").start()

ProcessBuilder(
    fp, "--clean-env", "-0", "-L", "-k", "6.6.0-fastproot",
    "--umask=022", "-r", rootfsDir.absolutePath, "-w", "/root",
    "/bin/sh", "-c", "id && uname -r"
).apply {
    environment()["FP_TMP_DIR"] = context.cacheDir.absolutePath
    environment()["FP_DNS"] = "1.1.1.1 8.8.8.8"
}.start()
```

Готовая обёртка — [`contrib/android/Fastproot.kt`](../../contrib/android/Fastproot.kt).
Сигналы `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGWINCH` пробрасываются гостю, в
дочернем процессе стоит `PR_SET_PDEATHSIG(SIGKILL)`. Конфиг, SHM, снимки и
overlay-состояние лежат в приватном `.fp-rt-*` внутри `FP_TMP_DIR`; каталог
удаляется при штатном выходе или сигналах, сохраняется для живых фоновых
потомков, а неиспользуемые старше 5 секунд удаляются при следующем запуске с
тем же `FP_TMP_DIR`.
