package com.ghosty.bypass

import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

/**
 * Downloads files with multiple mirror fallbacks.
 *
 * GitHub Release assets redirect to release-assets.githubusercontent.com /
 * objects.githubusercontent.com, which is frequently blocked or throttled in
 * some regions (notably RU). A direct download therefore often fails even
 * though the GitHub page itself is reachable. This downloader tries the
 * original URL first, then a list of GitHub proxy mirrors, so the core
 * binaries (sing-box, hev-socks5-tunnel .so) can be fetched reliably.
 */
object MirrorDownloader {

    /** GitHub release proxy mirrors, tried in order after the direct URL. */
    private val mirrors = listOf(
        "https://gh-proxy.com/",
        "https://ghproxy.net/",
        "https://mirror.ghproxy.com/",
        "https://gh.api.99988866.xyz/",
        "https://ghps.cc/",
        "https://gh.llkk.cc/"
    )

    /**
     * Downloads [url] to [out], trying the direct URL and each mirror.
     * Returns true on success. Throws only if every source fails (with the
     * last error), so callers can report a meaningful message.
     */
    fun download(url: String, out: File, connectTimeoutMs: Int = 30_000, readTimeoutMs: Int = 120_000): Boolean {
        val sources = buildList {
            add(url)
            for (m in mirrors) add(m + url)
        }
        var lastError: Exception? = null
        for (source in sources) {
            try {
                if (tryDownload(source, out, connectTimeoutMs, readTimeoutMs)) {
                    return true
                }
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw lastError ?: RuntimeException("Не удалось скачать файл: $url")
    }

    private fun tryDownload(url: String, out: File, connectTimeoutMs: Int, readTimeoutMs: Int): Boolean {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = connectTimeoutMs
            readTimeout = readTimeoutMs
            instanceFollowRedirects = true
            requestMethod = "GET"
            setRequestProperty("User-Agent", "Ghosty/1.0")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                // Mirror returned an error page (e.g. 403) — try next source.
                return false
            }
            conn.inputStream.use { input: InputStream ->
                out.outputStream().use { out -> input.copyTo(out) }
            }
            return out.exists() && out.length() > 0
        } finally {
            conn.disconnect()
        }
    }
}
