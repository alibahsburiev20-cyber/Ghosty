package com.ghosty.bypass.core

/**
 * The three routing modes (the app's three "sections").
 *
 * They differ in WHICH traffic is sent through the proxy outbound and which
 * node list is used:
 *
 *  - [STANDARD] "Просто ВПН": tunnel everything through the proxy. True VPN
 *    behavior — all traffic (foreign and RU) is encrypted and leaves via the
 *    proxy. Uses black-list nodes (work everywhere).
 *
 *  - [WHITELIST_BYPASS] "Обход белых списков": for RKN white-list blocking
 *    INSIDE Russia. RU domains are routed through the proxy (so whitelisted
 *    blocked RU sites become reachable), foreign domains go direct. Uses
 *    white-list nodes, which are tuned to bypass the strongest in-RU blocks.
 *
 *  - [FOREIGN_BYPASS] "Зарубежный трафик": for restrictions on foreign
 *    traffic. Foreign domains are routed through the proxy, RU domains go
 *    direct. Uses black-list nodes (foreign-optimized).
 */
enum class VpnMode(val key: String, val label: String, val useWhitelist: Boolean) {
    STANDARD("standard", "Просто ВПН", useWhitelist = false),
    WHITELIST_BYPASS("whitelist", "Обход белых списков", useWhitelist = true),
    FOREIGN_BYPASS("foreign", "Зарубежный трафик", useWhitelist = false);

    companion object {
        fun fromKey(key: String?): VpnMode = entries.firstOrNull { it.key == key } ?: STANDARD
    }
}

/**
 * The "шифратор" (privacy / obfuscation level).
 *
 * Content is already encrypted end-to-end by the proxy protocols
 * (VLESS Reality/TLS, VMess TLS, Trojan, Shadowsocks), so a server operator
 * cannot read which sites were visited. What this level controls is how much
 * metadata and traffic-pattern information is hidden from the operator and
 * from deep-packet inspection:
 *
 *  - [OFF] no extra obfuscation.
 *  - [STANDARD] balanced TLS fragmentation + padding.
 *  - [MAX] maximum: TLS fragmentation, padding, and preference for Reality
 *    nodes (which make the connection indistinguishable from a normal TLS
 *    session to a legitimate site). Encrypted DNS is always used so DNS
 *    queries never leak to the network.
 */
enum class PrivacyLevel(val key: String, val label: String) {
    OFF("off", "Без шифрования"),
    STANDARD("standard", "Шифрование"),
    MAX("max", "Шифрование + максимум");

    fun toAntiDpi(): AntiDpiSettings = when (this) {
        OFF -> AntiDpiConfig.off()
        STANDARD -> AntiDpiConfig.balanced()
        MAX -> AntiDpiConfig.aggressive()
    }

    companion object {
        fun fromKey(key: String?): PrivacyLevel = entries.firstOrNull { it.key == key } ?: OFF
    }
}
