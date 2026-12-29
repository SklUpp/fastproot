package dev.fastproot.android

import android.content.Context
import android.net.ConnectivityManager
import org.json.JSONObject
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Thin, dependency-free wrapper for the fastproot binaries shipped in an APK's
 * `jniLibs/arm64-v8a` (see README: minSdk >= 26, targetSdk = 28,
 * `useLegacyPackaging = true`, `android:extractNativeLibs="true"`).
 *
 * Drop this file into an app as-is; it only needs the Android SDK.
 */

private const val DEFAULT_PATH =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

fun binaryPath(context: Context): File =
    File(context.applicationInfo.nativeLibraryDir, "libfastproot.so")

data class ProbeResult(
    val ok: Boolean,
    val abi: String,
    val pageSize: Int,
    val loader: String,
    val preload: String,
    val gateOk: Boolean,
    val seccompOk: Boolean,
    val rawJson: String,
    val link2symlink: Boolean = true,
    val dirEpoch: String = "unknown",
)

/** Runs `fastproot --probe` and parses its JSON preflight report. */
fun probe(context: Context): ProbeResult {
    val raw = runCatching {
        val proc = ProcessBuilder(binaryPath(context).absolutePath, "--probe").apply {
            environment()["FP_TMP_DIR"] = context.cacheDir.absolutePath
            redirectErrorStream(true)
        }.start()
        var timedOut = false
        try {
            // Read on a separate thread with a deadline: a blocking
            // readText() here could never be interrupted by the waitFor
            // below if the probe wedged with stdout still open.
            val text = CompletableFuture.supplyAsync {
                proc.inputStream.bufferedReader().use { it.readText() }
            }.get(10, TimeUnit.SECONDS)
            text.trim().lineSequence().last { it.startsWith("{") }
        } catch (e: TimeoutException) {
            // Wedged probe: kill it now and skip the second 10s waitFor
            // in finally; rethrowing maps to the unknown-probe result.
            timedOut = true
            proc.destroyForcibly()
            throw e
        } finally {
            // Never leak the probe process (or hang the caller on it):
            // reap within a bound, forcibly destroy past it.  Destroying
            // also closes the reader thread's stream on timeout.
            if (!timedOut && !proc.waitFor(10, TimeUnit.SECONDS)) proc.destroyForcibly()
        }
    }.getOrNull() ?: return ProbeResult(false, "unknown", 0, "", "", false, false, "")

    return runCatching {
        val json = JSONObject(raw)
        ProbeResult(
            ok = json.optBoolean("ok"),
            abi = json.optString("abi", "unknown"),
            pageSize = json.optInt("page_size"),
            loader = json.optString("loader"),
            preload = json.optString("preload"),
            gateOk = json.optBoolean("gate_ok"),
            seccompOk = json.optBoolean("seccomp_ok"),
            rawJson = raw,
            // The launcher prints link2symlink as a JSON number (0/1);
            // JSONObject.optBoolean does not convert Integer values and
            // would always return the default true, even for 0.
            link2symlink = json.optInt("link2symlink", 1) != 0,
            dirEpoch = json.optString("dir_epoch", "unknown"),
        )
    }.getOrElse {
        ProbeResult(false, "unknown", 0, "", "", false, false, raw)
    }
}

/** DNS servers of the active network, or a public fallback. Needs ACCESS_NETWORK_STATE. */
fun collectDns(context: Context): List<String> {
    val addrs = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val props = cm?.activeNetwork?.let { cm.getLinkProperties(it) }
        props?.dnsServers
            ?.mapNotNull { it.hostAddress }
            ?.map { it.substringBefore('%') } // strip IPv6 zone ids
            ?.filter { it != "::1" && !it.startsWith("127.") }
            ?.distinct()
            .orEmpty()
    }.getOrDefault(emptyList())
    return addrs.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
}

/**
 * Builds a fully configured [ProcessBuilder] for the guest command [argv].
 * Defaults: no fake root, adaptive link2symlink (fallback enabled, same as
 * fastproot's default), umask 022, `/` as cwd.
 */
fun buildCommand(
    context: Context,
    rootfsDir: File,
    argv: List<String> = listOf("/bin/sh"),
    fakeRoot: Boolean = false,
    link2symlink: Boolean = true,
    kernelRelease: String? = null,
    umask: String? = "022",
    cleanEnv: Boolean = false,
    workDir: String = "/",
    binds: List<String> = emptyList(),
    dns: List<String> = collectDns(context),
    wxSoFallback: Boolean = false,
): ProcessBuilder {
    val cmd = mutableListOf(binaryPath(context).absolutePath)
    if (fakeRoot) cmd += "-0"
    if (link2symlink) cmd += "-L" else cmd += "--no-link2symlink"
    if (wxSoFallback) cmd += "--wx-so-fallback"
    if (kernelRelease != null) cmd += listOf("-k", kernelRelease)
    if (umask != null) cmd += "--umask=$umask"
    if (cleanEnv) cmd += "--clean-env"
    cmd += listOf("-r", rootfsDir.absolutePath)
    cmd += listOf("-w", workDir)
    for (bind in binds) cmd += listOf("-b", bind)
    cmd += "--"
    cmd += argv

    return ProcessBuilder(cmd).apply {
        environment().apply {
            clear() // leak nothing from the app process into the guest
            put("FP_TMP_DIR", context.cacheDir.absolutePath)
            put("FP_DNS", dns.joinToString(" "))
            put("PATH", DEFAULT_PATH)
        }
    }
}
