package com.ghosty.bypass.core

/**
 * Generates a sing-box 1.14.12 configuration with a local SOCKS5 inbound (no TUN).
 *
 * The TUN is created by Android's VpnService and forwarded to this SOCKS5
 * inbound by the hev-socks5-tunnel helper, so sing-box never needs to create a
 * TUN interface itself (which is impossible on Android without root).
 *
 * The config follows the sing-box 1.14.12 schema:
 *  - outbound port field is `server_port` (not `port`);
 *  - DNS uses the new `servers` array (`type`/`server`/`detour`/`tag`);
 *  - inbound has no `sniff` / `sniff_override_destination`;
 *  - shadowsocks outbound type is `shadowsocks` (not `ss`);
 *  - route uses `sniff` action + `hijack-dns` logical rule + `default_domain_resolver`.
 *
 * Pure Kotlin — no Android dependencies, so it is unit-testable on the JVM.
 */
object SingboxConfig {

    const val SOCKS_PORT = 1080

    /**
     * Generates a config whose SOCKS5 inbound listens on [socksPort] (defaults to [SOCKS_PORT]).
     *
     * [mode] selects the routing strategy (the app's three sections):
     *  - [VpnMode.STANDARD] tunnels everything through the proxy;
     *  - [VpnMode.WHITELIST_BYPASS] routes RU domains through the proxy (for
     *    in-RU white-list blocking), foreign domains direct;
     *  - [VpnMode.FOREIGN_BYPASS] routes foreign domains through the proxy (for
     *    foreign-traffic restrictions), RU domains direct.
     *
     * [privacy] controls the anti-DPI obfuscation level (the "шифратор").
     */
    fun generate(
        config: ProxyConfig,
        mode: VpnMode = VpnMode.STANDARD,
        privacy: PrivacyLevel = PrivacyLevel.OFF,
        socksPort: Int = SOCKS_PORT
    ): String {
        val antiDpi = privacy.toAntiDpi()
        return """
        {
          "log": { "level": "info" },
          "dns": {
            "servers": [
              { "type": "https", "tag": "remote-dns", "server": "1.1.1.1", "detour": "proxy" },
              { "type": "udp", "tag": "ru-dns", "server": "77.88.8.8" }
            ],
            "rules": [
              { "domain_suffix": [".ru", ".su", ".xn--p1ai"], "server": "ru-dns" }
            ],
            "final": "remote-dns"
          },
          "inbounds": [
            {
              "type": "socks",
              "tag": "socks",
              "listen": "127.0.0.1",
              "listen_port": ${socksPort}
            }
          ],
          "outbounds": [
            ${buildOutbound(config, antiDpi)},
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" }
          ],
          "route": ${buildRoute(mode)}
        }
        """.trimIndent()
    }

    /** Builds the "route" object according to the routing [mode]. */
    private fun buildRoute(mode: VpnMode): String {
        val ru = listOf(".ru", ".su", ".xn--p1ai")
        val ruSuffix = ru.joinToString(", ") { "\"$it\"" }
        val rules = mutableListOf<String>(
            "{ \"action\": \"sniff\" }",
            "{ \"type\": \"logical\", \"mode\": \"or\", \"rules\": [ { \"protocol\": \"dns\" }, { \"port\": 53 } ], \"action\": \"hijack-dns\" }",
            "{ \"ip_is_private\": true, \"outbound\": \"direct\" }"
        )
        val finalOutbound = when (mode) {
            // Everything through the proxy: a true VPN tunnel.
            VpnMode.STANDARD -> "proxy"
            // RU domains via proxy (bypass in-RU white-list blocks), foreign direct.
            VpnMode.WHITELIST_BYPASS -> {
                rules.add("{ \"domain_suffix\": [$ruSuffix], \"outbound\": \"proxy\" }")
                "direct"
            }
            // Foreign domains via proxy (bypass foreign-traffic restriction), RU direct.
            VpnMode.FOREIGN_BYPASS -> {
                rules.add("{ \"domain_suffix\": [$ruSuffix], \"outbound\": \"direct\" }")
                "proxy"
            }
        }
        return """
        {
          "rules": [
          ${rules.joinToString(",\n          ")}
          ],
          "final": "$finalOutbound",
          "default_domain_resolver": "ru-dns"
        }
        """.trimIndent()
    }

    private fun buildOutbound(c: ProxyConfig, antiDpi: AntiDpiSettings): String {
        return when (c.protocol) {
            ProxyConfig.Protocol.VLESS -> vlessOutbound(c, antiDpi)
            ProxyConfig.Protocol.VMESS -> vmessOutbound(c, antiDpi)
            ProxyConfig.Protocol.SHADOWSOCKS -> ssOutbound(c)
            ProxyConfig.Protocol.TROJAN -> trojanOutbound(c, antiDpi)
            else -> """{ "type": "direct", "tag": "proxy" }"""
        }
    }

    private fun vlessOutbound(c: ProxyConfig, antiDpi: AntiDpiSettings): String {
        val lines = mutableListOf<String>()
        lines.add("\"type\": \"vless\"")
        lines.add("\"tag\": \"proxy\"")
        lines.add("\"server\": \"${esc(c.server)}\"")
        lines.add("\"server_port\": ${c.port}")
        lines.add("\"uuid\": \"${esc(c.uuid ?: "")}\"")
        if (!c.flow.isNullOrEmpty()) lines.add("\"flow\": \"${esc(c.flow)}\"")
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
        lines.add("\"server_port\": ${c.port}")
        lines.add("\"uuid\": \"${esc(c.uuid ?: "")}\"")
        lines.add("\"security\": \"auto\"")
        lines.add(tlsBlock(c, antiDpi))
        val t = transportBlock(c)
        if (t != null) lines.add(t)
        return jsonObject(lines)
    }

    private fun ssOutbound(c: ProxyConfig): String {
        val lines = mutableListOf<String>()
        lines.add("\"type\": \"shadowsocks\"")
        lines.add("\"tag\": \"proxy\"")
        lines.add("\"server\": \"${esc(c.server)}\"")
        lines.add("\"server_port\": ${c.port}")
        lines.add("\"method\": \"${esc(c.security ?: "aes-256-gcm")}\"")
        lines.add("\"password\": \"${esc(c.password ?: "")}\"")
        return jsonObject(lines)
    }

    private fun trojanOutbound(c: ProxyConfig, antiDpi: AntiDpiSettings): String {
        val lines = mutableListOf<String>()
        lines.add("\"type\": \"trojan\"")
        lines.add("\"tag\": \"proxy\"")
        lines.add("\"server\": \"${esc(c.server)}\"")
        lines.add("\"server_port\": ${c.port}")
        lines.add("\"password\": \"${esc(c.password ?: "")}\"")
        // Trojan runs over TLS unless a node says otherwise.
        lines.add(tlsBlock(c, antiDpi, c.security ?: "tls"))
        return jsonObject(lines)
    }

    /**
     * Builds the "tls": { ... } block for vless/vmess/trojan.
     * VLESS/VMess nodes without TLS/reality get "tls": { "enabled": false } — they do NOT
     * receive TLS by default, so plain nodes stay plain.
     */
    private fun tlsBlock(c: ProxyConfig, antiDpi: AntiDpiSettings, security: String? = c.security): String {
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
            else -> """ "tls": { "enabled": false }"""
        }
    }

    /**
     * Builds the "transport": { ... } block, or null for plain tcp.
     * `type=raw` is treated as plain tcp (returns null). `xhttp` is not
     * supported by sing-box 1.14.12 and is filtered out upstream, but if it
     * ever reaches here it is treated as plain tcp rather than emitting an
     * invalid transport.
     */
    private fun transportBlock(c: ProxyConfig): String? {
        val t = c.transport
        if (t.isNullOrEmpty() || t == "tcp" || t == "raw") return null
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
            "http", "h2" -> """
            "transport": {
              "type": "http",
              "path": "$path",
              "host": ["$host"]
            }""".trimIndent()
            else -> """ "transport": { "type": "$t" }"""
        }
    }

    private fun jsonObject(lines: List<String>): String =
        "{\n  " + lines.joinToString(",\n  ") + "\n}"

    private fun esc(s: String?): String =
        (s ?: "").replace("\\", "\\\\").replace("\"", "\\\"")
}
