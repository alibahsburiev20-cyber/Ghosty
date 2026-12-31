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
    private const val MAX_PUBLIC_CONFIGS = 600

    private class Feed(val repo: String, val path: String)

    // Auto-collectors on GitHub; all of them were being updated on 2026-12-31.
    private val FEEDS = listOf(
        Feed("igareck/vpn-configs-for-russia", "BLACK_VLESS_RUS_mobile.txt"),
        Feed("igareck/vpn-configs-for-russia", "Vless-Reality-White-Lists-Rus-Mobile.txt"),
        Feed("igareck/vpn-configs-for-russia", "BLACK_SS+All_RUS.txt"),
        Feed("kort0881/vpn-checker-backend", "checked/RU_Best/ru_white_all_BLACK.txt"),
        Feed("kort0881/vpn-checker-backend", "checked/RU_Best/ru_white_all_WHITE.txt"),
        Feed("zieng2/wl", "vless_lite.txt"),
        Feed("zieng2/wl", "vless_universal.txt"),
        Feed("morpheusadam/v2ray-config", "subs/bundles/verified.txt"),
        Feed("0xRadikal/Free-v2ray-Configs", "top100.txt")
    )

    /** Downloads all feeds at once. Blocking: call from a background thread. */
    fun fetch(): List<ProxyConfig> = runBlocking(Dispatchers.IO) {
        val lists = FEEDS.map { feed -> async { fetchFeed(feed) } }.awaitAll()
        val merged = LinkedHashMap<String, ProxyConfig>()
        // One from each feed in turn, so that a large feed cannot fill the whole limit.
        val longest = lists.maxOfOrNull { it.size } ?: 0
        for (index in 0 until longest) {
            for (list in lists) {
                list.getOrNull(index)?.let { merged.putIfAbsent(it.id, it) }
            }
        }
        merged.values.take(MAX_PUBLIC_CONFIGS)
    }

    private fun fetchFeed(feed: Feed): List<ProxyConfig> {
        // The CDN mirror is used when GitHub itself cannot be reached.
        val urls = listOf(
            "https://raw.githubusercontent.com/${feed.repo}/refs/heads/main/${feed.path}",
            "https://cdn.jsdelivr.net/gh/${feed.repo}@main/${feed.path}"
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
