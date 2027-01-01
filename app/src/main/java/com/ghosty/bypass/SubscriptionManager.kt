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

/**
 * Collects every public, auto-updated proxy subscription reachable on the
 * internet and merges them into a single deduplicated candidate list.
 *
 * Each feed is an independent source (a GitHub raw file or a direct
 * subscription URL). Feeds are fetched in parallel; each is tried on the
 * primary host first, then CDN mirrors, then the alternate branch. The
 * merged list is capped at [MAX_PUBLIC_CONFIGS]. Ghosty independently probes
 * every candidate before connecting, so unreachable/dead entries are filtered
 * at connect time — including a feed is harmless if some of its nodes are dead.
 */
object SubscriptionManager {
    private const val MAX_PUBLIC_CONFIGS = 2000
    private const val CACHE_TTL_MS = 5 * 60_000L

    @Volatile private var cached: List<ProxyConfig> = emptyList()
    @Volatile private var cachedAt = 0L
    @Volatile private var cachedWhitelist = false

    private class Feed(val repo: String, val path: String, val whitelist: Boolean = false)

    // --- GitHub-hosted auto-updated collectors (raw.githubusercontent.com) ---
    private val FEEDS = listOf(
        // igareck — the canonical, auto-checked RU collection (black + white lists).
        Feed("igareck/vpn-configs-for-russia", "BLACK_VLESS_RUS_mobile.txt"),
        Feed("igareck/vpn-configs-for-russia", "BLACK_VLESS_RUS.txt"),
        Feed("igareck/vpn-configs-for-russia", "BLACK_SS+All_RUS.txt"),
        Feed("igareck/vpn-configs-for-russia", "Vless-Reality-White-Lists-Rus-Mobile.txt", true),
        Feed("igareck/vpn-configs-for-russia", "WHITE-CIDR-RU-all.txt", true),
        Feed("igareck/vpn-configs-for-russia", "WHITE-SNI-RU-all.txt", true),
        // kort0881 — per-protocol, RU-filtered, auto-checked.
        Feed("kort0881/vpn-vless-configs-russia", "githubmirror/clean/vless.txt"),
        Feed("kort0881/vpn-vless-configs-russia", "githubmirror/clean/vmess.txt"),
        Feed("kort0881/vpn-vless-configs-russia", "githubmirror/clean/trojan.txt"),
        Feed("kort0881/vpn-vless-configs-russia", "githubmirror/clean/ss.txt"),
        Feed("kort0881/vpn-vless-configs-russia", "githubmirror/ru-sni/vless_ru.txt"),
        // kort0881 checker backend (RU best, white/black).
        Feed("kort0881/vpn-checker-backend", "checked/RU_Best/ru_white_all_BLACK.txt"),
        Feed("kort0881/vpn-checker-backend", "checked/RU_Best/ru_white_all_WHITE.txt", true),
        // zieng2 white lists.
        Feed("zieng2/wl", "vless_lite.txt", true),
        Feed("zieng2/wl", "vless_universal.txt", true),
        // morpheusadam — daily rebuilt, measured subscriptions.
        Feed("morpheusadam/v2ray-config", "subs/bundles/verified.txt"),
        Feed("morpheusadam/v2ray-config", "subs/bundles/vless.txt"),
        // 0xRadikal.
        Feed("0xRadikal/Free-v2ray-Configs", "top100.txt"),
        // sevcator — per-protocol subscriptions.
        Feed("sevcator/5ubscrpt10n", "protocols/vl.txt"),
        Feed("sevcator/5ubscrpt10n", "protocols/vm.txt"),
        Feed("sevcator/5ubscrpt10n", "protocols/tr.txt"),
        Feed("sevcator/5ubscrpt10n", "protocols/ss.txt"),
        // TelegaVPN — auto-updated every 30 min, base64 for-russia.
        Feed("TelegaVPN/free-vpn-keys", "sub/base64/for-russia.txt"),
        // Epodonios — bulk, per-protocol.
        Feed("Epodonios/v2ray-configs", "All_Configs_Sub.txt"),
        Feed("Epodonios/v2ray-configs", "Splitted-By-Protocol/vless.txt"),
        Feed("Epodonios/v2ray-configs", "Splitted-By-Protocol/vmess.txt"),
        Feed("Epodonios/v2ray-configs", "Splitted-By-Protocol/ss.txt"),
        Feed("Epodonios/v2ray-configs", "Splitted-By-Protocol/trojan.txt"),
        // 3inker — auto collector + TCP-checked, split by region.
        Feed("3inker/v2ray-subscription", "all_ru.txt"),
        Feed("3inker/v2ray-subscription", "all_not_ru.txt"),
        // Leon406 SubCrawler — per-protocol share files (branch: master).
        Feed("Leon406/SubCrawler", "sub/share/vless"),
        Feed("Leon406/SubCrawler", "sub/share/ss"),
        Feed("Leon406/SubCrawler", "sub/share/tr"),
        // Pawdroid free servers (branch: main, file "sub").
        Feed("Pawdroid/Free-servers", "sub"),
        // imnocrew top lists.
        Feed("imnocrew/vpn-configs", "top200.txt"),
        Feed("imnocrew/vpn-configs", "top100-vless.txt"),
        Feed("imnocrew/vpn-configs", "top200-ss.txt")
    )

    // --- Direct subscription URLs (not following repo/main/path pattern) ---
    private val DIRECT_URLS = listOf(
        "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/10ium-telegram-configs-collector-trojan",
        "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/10ium-telegram-configs-collector-vless",
        "https://raw.githubusercontent.com/10Dream/sub-mod/main/sub/base64/10ium-telegram-configs-collector-vmess"
    )

    /**
     * Downloads all feeds + direct URLs at once. Blocking: call from a background thread.
     *
     * Results are cached for [CACHE_TTL_MS], so a refresh shortly after a fetch is instant
     * (lightning speed) while a stale cache is transparently refetched. When [useWhitelist]
     * is true, white-list feeds are prioritized — used when the detector finds an in-RU
     * white-list block and we need bypass-optimized nodes.
     */
    fun fetch(useWhitelist: Boolean = false): List<ProxyConfig> = runBlocking(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        if (cached.isNotEmpty() && now - cachedAt < CACHE_TTL_MS && cachedWhitelist == useWhitelist)
            return@runBlocking cached

        val ordered = if (useWhitelist) FEEDS.sortedByDescending { it.whitelist } else FEEDS
        val sources = ordered.map { async { fetchFeed(it) } } +
            DIRECT_URLS.map { async { fetchDirect(it) } }
        val lists = sources.awaitAll()
        val merged = LinkedHashMap<String, ProxyConfig>()
        // One from each feed in turn, so a single huge feed cannot fill the whole limit.
        val longest = lists.maxOfOrNull { it.size } ?: 0
        for (index in 0 until longest) {
            for (list in lists) {
                list.getOrNull(index)?.let { merged.putIfAbsent(it.id, it) }
            }
        }
        val result = merged.values.take(MAX_PUBLIC_CONFIGS)
        cached = result
        cachedAt = now
        cachedWhitelist = useWhitelist
        result
    }

    private fun fetchFeed(feed: Feed): List<ProxyConfig> {
        // Try each branch, then CDN mirrors, until one returns parseable configs.
        val branches = listOf("refs/heads/main", "refs/heads/master")
        for (branch in branches) {
            val urls = listOf(
                "https://raw.githubusercontent.com/${feed.repo}/$branch/${feed.path}",
                "https://cdn.jsdelivr.net/gh/${feed.repo}@${branch.removePrefix("refs/heads/")}/${feed.path}"
            )
            for (url in urls) {
                val parsed = runCatching { fetchSource(url) }.getOrDefault(emptyList())
                if (parsed.isNotEmpty()) return parsed
            }
        }
        return emptyList()
    }

    private fun fetchDirect(url: String): List<ProxyConfig> {
        val parsed = runCatching { fetchSource(url) }.getOrDefault(emptyList())
        if (parsed.isNotEmpty()) return parsed
        // Fallback mirror for direct URLs.
        return runCatching { fetchSource("https://cdn.jsdelivr.net/gh/${directToRepo(url)}") }
            .getOrDefault(emptyList())
    }

    private fun directToRepo(url: String): String =
        url.substringAfter("https://raw.githubusercontent.com/")
            .replace("refs/heads/", "@")

    private fun fetchSource(url: String): List<ProxyConfig> {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 8_000
            readTimeout = 15_000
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
