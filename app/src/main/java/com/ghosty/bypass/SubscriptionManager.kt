package com.ghosty.bypass

import com.ghosty.bypass.core.AntiDpiConfig
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ConfigValidator
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import java.net.URL

/** Fetches and validates a public, RU-tested subscription (free community relays). */
object SubscriptionManager {
    // igareck/vpn-configs-for-russia — auto-tested inside RF every 2-4h, free.
    private const val DEFAULT_SUB =
        "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/refs/heads/main/BLACK_VLESS_RUS_mobile.txt"

    fun fetch(url: String = DEFAULT_SUB): List<ProxyConfig> {
        val text = URL(url).readText()
        return SubscriptionParser.parse(text).filter { ConfigValidator.isValid(it) }
    }
}

object AntiDpiProvider {
    fun get(mode: String): AntiDpiSettings = when (mode) {
        "aggressive" -> AntiDpiConfig.aggressive()
        "off" -> AntiDpiConfig.off()
        else -> AntiDpiConfig.balanced()
    }
}
