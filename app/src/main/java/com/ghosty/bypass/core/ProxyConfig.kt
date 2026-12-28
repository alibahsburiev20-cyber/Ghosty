package com.ghosty.bypass.core

/**
 * Protocol-agnostic representation of a single proxy node parsed from a subscription.
 * Pure Kotlin — no Android dependencies, so it is unit-testable on the JVM.
 */
data class ProxyConfig(
    val id: String,
    val protocol: Protocol,
    val name: String,
    val server: String,
    val port: Int,
    val uuid: String? = null,
    val password: String? = null,
    val sni: String? = null,
    val security: String? = null,
    val network: String? = null,
    val raw: String
) {
    enum class Protocol { VLESS, VMESS, SHADOWSOCKS, TROJAN, UNKNOWN }
}
