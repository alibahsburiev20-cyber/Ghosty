package com.ghosty.bypass.core

/**
 * Protocol-agnostic representation of a single proxy node parsed from a subscription.
 * Pure Kotlin — no Android dependencies, so it is unit-testable on the JVM.
 *
 * New fields (transport, security params, etc.) are parsed from the URI query
 * string / vmess JSON so the sing-box config generator can build a correct
 * outbound for VLESS reality/ws/grpc/xhttp, VMESS, SS and trojan nodes.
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
    val raw: String,
    val transport: String? = null,
    val path: String? = null,
    val serviceName: String? = null,
    val fingerprint: String? = null,
    val publicKey: String? = null,
    val shortId: String? = null,
    val flow: String? = null,
    val host: String? = null
) {
    enum class Protocol { VLESS, VMESS, SHADOWSOCKS, TROJAN, UNKNOWN }
}
