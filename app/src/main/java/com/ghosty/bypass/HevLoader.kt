package com.ghosty.bypass

import android.os.Build
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream

/**
 * Downloads and loads the hev-socks5-tunnel native library at runtime.
 *
 * The library is shipped inside the hev-socks5-tunnel.aar release asset
 * (https://github.com/heiher/hev-socks5-tunnel). The AAR cannot be committed
 * to the repo (release assets live on a CDN that is not reachable from the
 * build sandbox), so the app fetches it on first connect, extracts the .so for
 * the device ABI, and System.load()s it. The loaded library registers its JNI
 * natives to hev.htproxy.TProxyService (see that class).
 *
 * The downloaded AAR and extracted .so are cached in the app's private files
 * dir so subsequent connects start instantly without re-downloading.
 */
object HevLoader {
    private const val HEV_VERSION = "2.21.0"
    private const val AAR_URL =
        "https://github.com/heiher/hev-socks5-tunnel/releases/download/$HEV_VERSION/hev-socks5-tunnel.aar"
    private const val LIB_NAME = "libhev-socks5-tunnel.so"

    @Volatile
    private var loaded: Boolean = false

    /** Ensure the native library is downloaded, extracted and loaded. */
    fun ensureLoaded(context: android.content.Context): Boolean {
        if (loaded) return true
        val soFile = soFile(context)
        if (!soFile.exists() || soFile.length() < 10_000) {
            runCatching { downloadAndExtract(context, soFile) }
                .onFailure { e ->
                    e.printStackTrace()
                    throw RuntimeException("Не удалось получить форвардер туннеля: ${e.message}", e)
                }
        }
        runCatching { System.load(soFile.absolutePath) }
            .onFailure { e ->
                e.printStackTrace()
                throw RuntimeException("Не удалось загрузить форвардер туннеля: ${e.message}", e)
            }
        loaded = true
        return true
    }

    private fun soFile(context: android.content.Context): File =
        File(context.filesDir, LIB_NAME)

    /** Download the AAR (a zip) and extract the .so for the current ABI. */
    private fun downloadAndExtract(context: android.content.Context, out: File) {
        val abi = currentAbi()
        val aarFile = File(context.filesDir, "hev-$HEV_VERSION.aar")
        download(AAR_URL, aarFile)
        ZipInputStream(aarFile.inputStream().buffered()).use { zis ->
            var entry: ZipEntry? = zis.nextEntry
            while (entry != null) {
                val name = entry.name ?: ""
                if (name.endsWith("/$LIB_NAME") && name.contains(abi)) {
                    out.outputStream().use { zis.copyTo(it) }
                    break
                }
                entry = zis.nextEntry
            }
        }
        aarFile.delete()
        if (!out.exists() || out.length() < 10_000) {
            throw RuntimeException("Для этой архитектуры ($abi) нет native-библиотеки hev")
        }
    }

    private fun currentAbi(): String = when {
        Build.SUPPORTED_ABIS.contains("arm64-v8a") -> "arm64-v8a"
        Build.SUPPORTED_ABIS.contains("armeabi-v7a") -> "armeabi-v7a"
        Build.SUPPORTED_ABIS.contains("x86_64") -> "x86_64"
        Build.SUPPORTED_ABIS.contains("x86") -> "x86"
        else -> "arm64-v8a"
    }

    private fun download(url: String, out: File) {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 30_000
            readTimeout = 60_000
            instanceFollowRedirects = true
            requestMethod = "GET"
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw RuntimeException("Скачивание форвардера вернуло HTTP $code")
            }
            conn.inputStream.use { input -> out.outputStream().use { input.copyTo(it) } }
        } finally {
            conn.disconnect()
        }
    }
}
