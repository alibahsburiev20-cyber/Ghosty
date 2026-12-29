package com.ghosty.bypass

import com.ghosty.bypass.core.AntiDpiConfig
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ConfigValidator
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import java.net.HttpURLConnection
import java.net.URL

/**
 * Loads public community relays. The first feed publishes a rolling list of
 * configs that its maintainers periodically probe; the second is a fallback.
 * Ghosty still performs its own live SOCKS5 CONNECT probe before connecting.
 */
object SubscriptionManager {
    private const val MAX_PUBLIC_CONFIGS = 100
    private val DEFAULT_SOURCES = listOf(
        // Public list with a separately published verified bundle.
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt",
        // Existing community feed tested from inside Russia.
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt"
    )

    /** Fetch up to 100 unique, parser-compatible public configurations. */
    fun fetch(): List<ProxyConfig> {
        val merged = LinkedHashMap<String, ProxyConfig>()
        for (source in DEFAULT_SOURCES) {
            val parsed = runCatching { fetchSource(source) }.getOrDefault(emptyList())
            for (config in parsed) {
                merged.putIfAbsent(config.id, config)
                if (merged.size >= MAX_PUBLIC_CONFIGS) break
            }
            if (merged.size >= MAX_PUBLIC_CONFIGS) break
        }
        return merged.values.toList()
    }

    /** Explicit single-subscription fetch retained for callers/tests. */
    fun fetch(url: String): List<ProxyConfig> = fetchSource(url).take(MAX_PUBLIC_CONFIGS)

    private fun fetchSource(url: String): List<ProxyConfig> {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 12_000
            readTimeout = 20_000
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
