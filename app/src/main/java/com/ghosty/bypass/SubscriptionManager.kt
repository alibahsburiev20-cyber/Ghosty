package com.ghosty.bypass

import com.ghosty.bypass.core.AntiDpiConfig
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ConfigValidator
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import java.net.HttpURLConnection
import java.net.URL

/** Public feeds are candidate sources; Ghosty independently probes candidates before saving. */
object SubscriptionManager {
    private const val MAX_PUBLIC_CONFIGS = 500
    private const val IGARECK = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main"

    // Order matters: once the limit is reached, later sources are not read.
    private val DEFAULT_SOURCES = listOf(
        "$IGARECK/Vless-Reality-White-Lists-Rus-Mobile.txt",
        "$IGARECK/BLACK_VLESS_RUS_mobile.txt",
        "$IGARECK/BLACK_SS+All_RUS.txt",
        "https://radarhub.top/v2ray.txt",
        "https://raw.githubusercontent.com/imnocrew/vpn-configs/master/top200.txt",
        "https://raw.githubusercontent.com/imnocrew/vpn-configs/master/top100-vless.txt",
        "https://raw.githubusercontent.com/imnocrew/vpn-configs/master/top200-ss.txt",
        "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified.txt"
    )

    /** Fetch up to 500 unique configurations supported by Ghosty's current sing-box adapter. */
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

    fun fetch(url: String): List<ProxyConfig> = fetchSource(url).take(MAX_PUBLIC_CONFIGS)

    private fun fetchSource(url: String): List<ProxyConfig> {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 12_000
            readTimeout = 25_000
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
