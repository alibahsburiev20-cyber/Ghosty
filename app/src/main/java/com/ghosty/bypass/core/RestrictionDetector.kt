package com.ghosty.bypass.core

import java.net.HttpURLConnection
import java.net.URL

/**
 * Detects which kind of network restriction the device currently faces, by probing
 * directly (no proxy) a foreign host and a Russian host.
 *
 * The result tells the supervisor whether to auto-pick a routing mode:
 *  - if foreign is blocked but RU works, that's an in-RU **white-list** block, so we
 *    switch to [VpnMode.WHITELIST_BYPASS] and hunt white-list bypass nodes;
 *  - if RU is blocked but foreign works, that's a foreign-traffic restriction, so we
 *    use [VpnMode.FOREIGN_BYPASS];
 *  - if both are slow/dead the connection is generally bad — keep the user's mode.
 */
object RestrictionDetector {

    private const val FOREIGN_HOST = "https://www.cloudflare.com/cdn-cgi/trace"
    private const val RU_HOST = "https://yandex.ru/"

    enum class Restriction { NONE, WHITELIST_BLOCK, FOREIGN_RESTRICTION, GENERIC_BAD }

    /** Probes both hosts directly and classifies the restriction. Blocking: call on a bg thread. */
    fun detect(timeoutMs: Long = 4000): Restriction {
        val foreign = directProbe(FOREIGN_HOST, timeoutMs)
        val ru = directProbe(RU_HOST, timeoutMs)
        return when {
            foreign == null && ru != null -> Restriction.WHITELIST_BLOCK
            ru == null && foreign != null -> Restriction.FOREIGN_RESTRICTION
            foreign == null && ru == null -> Restriction.GENERIC_BAD
            else -> Restriction.NONE
        }
    }

    /** Returns true if a direct request succeeded, false if blocked/slow/dead. */
    private fun directProbe(url: String, timeoutMs: Long): Boolean = runCatching {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = timeoutMs.toInt()
            readTimeout = timeoutMs.toInt()
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "Ghosty/1.0 Android")
            requestMethod = "GET"
        }
        try {
            conn.responseCode in 200..399
        } finally {
            conn.disconnect()
        }
    }.getOrDefault(false)

    /** Maps a detected restriction to the routing mode that bypasses it. */
    fun modeFor(restriction: Restriction): VpnMode = when (restriction) {
        Restriction.WHITELIST_BLOCK -> VpnMode.WHITELIST_BYPASS
        Restriction.FOREIGN_RESTRICTION -> VpnMode.FOREIGN_BYPASS
        Restriction.NONE, Restriction.GENERIC_BAD -> VpnMode.STANDARD
    }

    /** Whether the restriction needs white-list bypass nodes. */
    fun needsWhitelist(restriction: Restriction): Boolean = restriction == Restriction.WHITELIST_BLOCK
}
