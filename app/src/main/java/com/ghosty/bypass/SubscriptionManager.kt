package com.ghosty.bypass

import com.ghosty.bypass.core.AntiDpiConfig
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ConfigValidator
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import java.net.HttpURLConnection
import java.net.URL

/** Public feeds are candidate sources; Ghosty independently probes candidates before saving. */
object SubscriptionManager {
    private const val MAX_PUBLIC_CONFIGS = 500
    private const val REPO = "igareck/vpn-configs-for-russia"

    private val FILES = listOf(
        "BLACK_VLESS_RUS_mobile.txt",
        "Vless-Reality-White-Lists-Rus-Mobile.txt",
        "BLACK_SS+All_RUS.txt"
    )

    /** Downloads all feeds at once. Blocking: call from a background thread. */
    fun fetch(): List<ProxyConfig> = runBlocking(Dispatchers.IO) {
        val merged = LinkedHashMap<String, ProxyConfig>()
        FILES.map { file -> async { fetchFile(file) } }
            .awaitAll()
            .flatten()
            .forEach { merged.putIfAbsent(it.id, it) }
        merged.values.take(MAX_PUBLIC_CONFIGS)
    }

    private fun fetchFile(file: String): List<ProxyConfig> {
        // The CDN mirror is used when GitHub itself cannot be reached.
        val urls = listOf(
            "https://raw.githubusercontent.com/$REPO/refs/heads/main/$file",
            "https://cdn.jsdelivr.net/gh/$REPO@main/$file"
        )
        for (url in urls) {
            val parsed = runCatching { fetchSource(url) }.getOrDefault(emptyList())
            if (parsed.isNotEmpty()) return parsed
        }
        return emptyList()
    }

    private fun fetchSource(url: String): List<ProxyConfig> {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 5_000
            readTimeout = 8_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "Ghosty/1.0 Android")
        }
        return try {
            val text = connection.inputStream.bufferedReader().use { it.readText() }
            SubscriptionParser.parse(text).filter { ConfigValidator.isValid(it) }
        } finally {
            connection.disconnect()
        }
    }
}

object AntiDpiProvider {
    fun get(mode: String): AntiDpiSettings = when (mode) {
        "aggressive" -> AntiDpiConfig.aggressive()
        "off" -> AntiDpiConfig.off()
        else -> AntiDpiConfig.balanced()
    }
}
