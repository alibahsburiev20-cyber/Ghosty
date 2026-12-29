package com.ghosty.bypass.core

/**
 * Generates a sing-box configuration with a local SOCKS5 inbound (no TUN).
 *
 * The TUN is created by Android's VpnService and forwarded to this SOCKS5
 * inbound by the hev-socks5-tunnel helper, so sing-box never needs to create a
 * TUN interface itself (which is impossible on Android without root).
 *
 * The outbound is built per protocol and per transport/security so VLESS
 * reality/ws/grpc/xhttp, VMESS, shadowsocks and trojan nodes all connect.
 *
 * Pure Kotlin — no Android dependencies, so it is unit-testable on the JVM.
 */
object SingboxConfig {

    const val SOCKS_PORT = 1080

    /** Generates a config whose SOCKS5 inbound listens on [socksPort] (defaults to [SOCKS_PORT]). */
    fun generate(config: ProxyConfig, antiDpi: AntiDpiSettings, socksPort: Int = SOCKS_PORT): String {
        return """
        {
          "log": { "level": "info" },
          "dns": {
            "servers": [
              { "tag": "remote-dns", "address": "1.1.1.1", "detour": "proxy" },
              { "tag": "ru-dns", "address": "8.8.8.8" }
            ],
            "rules": [
              { "domain_suffix": [".ru", ".su", ".rf"], "server": "ru-dns" }
            ]
          },
          "inbounds": [
            {
              "type": "socks",
              "tag": "socks",
              "listen": "127.0.0.1",
              "listen_port": ${socksPort},
              "sniff": true,
              "sniff_override_destination": true
            }
          ],
          "outbounds": [
            ${buildOutbound(config, antiDpi)},
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" }
          ],
          "route": {
            "rules": [
              { "domain_suffix": [".ru", ".su", ".rf"], "action": "direct" },
              { "ip_is_private": true, "action": "direct" }
            ],
            "final": "proxy",
            "auto_detect_interface": true
          }
        }
        """.trimIndent()
    }

    private fun buildOutbound(c: ProxyConfig, antiDpi: AntiDpiSettings): String {
        return when (c.protocol) {
            ProxyConfig.Protocol.VLESS -> vlessOutbound(c, antiDpi)
            ProxyConfig.Protocol.VMESS -> vmessOutbound(c, antiDpi)
            ProxyConfig.Protocol.SHADOWSOCKS -> ssOutbound(c)
            ProxyConfig.Protocol.TROJAN -> trojanOutbound(c)
            else -> """{ "type": "direct", "tag": "proxy" }"""
        }
    }

    private fun vlessOutbound(c: ProxyConfig, antiDpi: AntiDpiSettings): String {
        val lines = mutableListOf<String>()
        lines.add("\"type\": \"vless\"")
        lines.add("\"tag\": \"proxy\"")
        lines.add("\"server\": \"${esc(c.server)}\"")
        lines.add("\"port\": ${c.port}")
        lines.add("\"uuid\": \"${esc(c.uuid ?: "")}\"")
        if (!c.flow.isNullOrEmpty()) lines.add("\"flow\": \"${esc(c.flow)}\"")
        lines.add("\"packet_encoding\": \"xudp\"")
        lines.add(tlsBlock(c, antiDpi))
        val t = transportBlock(c)
        if (t != null) lines.add(t)
        return jsonObject(lines)
    }

    private fun vmessOutbound(c: ProxyConfig, antiDpi: AntiDpiSettings): String {
        val lines = mutableListOf<String>()
        lines.add("\"type\": \"vmess\"")
        lines.add("\"tag\": \"proxy\"")
        lines.add("\"server\": \"${esc(c.server)}\"")
        lines.add("\"port\": ${c.port}")
        lines.add("\"uuid\": \"${esc(c.uuid ?: "")}\"")
        lines.add("\"security\": \"auto\"")
        lines.add(tlsBlock(c, antiDpi))
        val t = transportBlock(c)
        if (t != null) lines.add(t)
        return jsonObject(lines)
    }

    private fun ssOutbound(c: ProxyConfig): String {
        val lines = mutableListOf<String>()
        lines.add("\"type\": \"ss\"")
        lines.add("\"tag\": \"proxy\"")
        lines.add("\"server\": \"${esc(c.server)}\"")
        lines.add("\"port\": ${c.port}")
        lines.add("\"method\": \"${esc(c.security ?: "aes-256-gcm")}\"")
        lines.add("\"password\": \"${esc(c.password ?: "")}\"")
        return jsonObject(lines)
    }

    private fun trojanOutbound(c: ProxyConfig): String {
        val lines = mutableListOf<String>()
        lines.add("\"type\": \"trojan\"")
        lines.add("\"tag\": \"proxy\"")
        lines.add("\"server\": \"${esc(c.server)}\"")
        lines.add("\"port\": ${c.port}")
        lines.add("\"password\": \"${esc(c.password ?: "")}\"")
        lines.add(tlsBlock(c, AntiDpiSettings(false, 0, false, false, false)))
        return jsonObject(lines)
    }

    /** Builds the "tls": { ... } block for vless/vmess/trojan. */
    private fun tlsBlock(c: ProxyConfig, antiDpi: AntiDpiSettings): String {
        val security = c.security ?: "tls"
        val sni = esc(c.sni ?: c.server)
        val fp = esc(c.fingerprint ?: "chrome")
        return when (security) {
            "reality" -> """
            "tls": {
              "enabled": true,
              "server_name": "$sni",
              "utls": { "enabled": true, "fingerprint": "$fp" },
              "reality": { "enabled": true, "public_key": "${esc(c.publicKey ?: "")}", "short_id": "${esc(c.shortId ?: "")}" }
            }""".trimIndent()
            "tls" -> {
                val frag = if (antiDpi.tlsFragment) ",\n              \"fragment\": true" else ""
                """
                "tls": {
                  "enabled": true,
                  "server_name": "$sni",
                  "utls": { "enabled": true, "fingerprint": "$fp" }$frag
                }""".trimIndent()
            }
            else -> """"tls": { "enabled": false }"""
        }
    }

    /** Builds the "transport": { ... } block, or null for plain tcp. */
    private fun transportBlock(c: ProxyConfig): String? {
        val t = c.transport
        if (t.isNullOrEmpty() || t == "tcp") return null
        val path = esc(c.path ?: "/")
        val host = esc(c.host ?: c.sni ?: c.server)
        return when (t) {
            "ws" -> """
            "transport": {
              "type": "ws",
              "path": "$path",
              "headers": { "Host": "$host" }
            }""".trimIndent()
            "grpc" -> """
            "transport": {
              "type": "grpc",
              "service_name": "${esc(c.serviceName ?: "")}",
              "permit_without_stream": true
            }""".trimIndent()
            "xhttp", "h2", "http" -> """
            "transport": {
              "type": "http",
              "path": "$path",
              "host": ["$host"]
            }""".trimIndent()
            else -> """"transport": { "type": "$t" }"""
        }
    }

    private fun jsonObject(lines: List<String>): String =
        "{\n  " + lines.joinToString(",\n  ") + "\n}"

    private fun esc(s: String?): String =
        (s ?: "").replace("\\", "\\\\").replace("\"", "\\\"")
}
