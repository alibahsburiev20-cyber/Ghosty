package com.ghosty.bypass.core

import org.junit.Assert.*
import org.junit.Test

class SingboxConfigTest {

    private fun vless(
        security: String? = "tls",
        transport: String? = "ws",
        sni: String? = "example.com",
        path: String? = "/ws",
        host: String? = "example.com",
        flow: String? = null,
        pbk: String? = null,
        sid: String? = null,
        fp: String? = null
    ) = ProxyConfig(
        id = "v", protocol = ProxyConfig.Protocol.VLESS, name = "n",
        server = "1.2.3.4", port = 443, uuid = "uuid-1",
        sni = sni, security = security, network = transport,
        transport = transport, path = path, host = host, flow = flow,
        fingerprint = fp, publicKey = pbk, shortId = sid, raw = ""
    )

    @Test
    fun hasSocksInbound() {
        val cfg = SingboxConfig.generate(vless(), privacy = PrivacyLevel.STANDARD)
        assertTrue(cfg.contains("\"type\": \"socks\""))
        assertTrue(cfg.contains("127.0.0.1"))
        assertTrue(cfg.contains(SingboxConfig.SOCKS_PORT.toString()))
    }

    @Test
    fun inboundHasNoSniffFields() {
        // The legacy inbound fields are gone; the route "sniff" action is still expected.
        val cfg = SingboxConfig.generate(vless(), privacy = PrivacyLevel.STANDARD)
        assertFalse(cfg.contains("\"sniff\":"))
        assertFalse(cfg.contains("sniff_override_destination"))
    }

    @Test
    fun dnsUsesNewServersFormat() {
        val cfg = SingboxConfig.generate(vless(), privacy = PrivacyLevel.STANDARD)
        assertTrue(cfg.contains("\"dns\""))
        assertTrue(cfg.contains("\"type\": \"https\""))
        assertTrue(cfg.contains("\"detour\": \"proxy\""))
        // old "address" DNS field must be gone.
        assertFalse(cfg.contains("\"address\": \"1.1.1.1\""))
    }

    @Test
    fun routeHasSniffAndHijackDns() {
        val cfg = SingboxConfig.generate(vless(), privacy = PrivacyLevel.STANDARD)
        assertTrue(cfg.contains("\"action\": \"sniff\""))
        assertTrue(cfg.contains("hijack-dns"))
        assertTrue(cfg.contains("default_domain_resolver"))
    }

    @Test
    fun vlessWsOutbound() {
        val cfg = SingboxConfig.generate(vless(transport = "ws", path = "/ws", host = "ex.com"), privacy = PrivacyLevel.STANDARD)
        assertTrue(cfg.contains("\"type\": \"vless\""))
        assertTrue(cfg.contains("\"transport\""))
        assertTrue(cfg.contains("\"type\": \"ws\""))
        assertTrue(cfg.contains("\"path\": \"/ws\""))
        assertTrue(cfg.contains("\"Host\": \"ex.com\""))
    }

    @Test
    fun outboundUsesServerPortNotPort() {
        val cfg = SingboxConfig.generate(vless(), privacy = PrivacyLevel.STANDARD)
        assertTrue("outbound port field must be server_port", cfg.contains("\"server_port\": 443"))
        assertFalse("\"port\": 443 must not appear in outbounds", cfg.contains("\"port\": 443"))
    }

    @Test
    fun vlessRealityOutbound() {
        val cfg = SingboxConfig.generate(
            vless(security = "reality", transport = null, pbk = "pubkey", sid = "abcd"),
            privacy = PrivacyLevel.MAX
        )
        assertTrue(cfg.contains("\"reality\""))
        assertTrue(cfg.contains("\"public_key\": \"pubkey\""))
        assertTrue(cfg.contains("\"short_id\": \"abcd\""))
        assertFalse("reality must not emit fragment", cfg.contains("\"fragment\""))
    }

    @Test
    fun vlessTlsFragmentWhenEnabled() {
        val cfg = SingboxConfig.generate(vless(security = "tls"), privacy = PrivacyLevel.MAX)
        assertTrue(cfg.contains("\"fragment\": true"))
    }

    @Test
    fun nodeWithoutTlsStaysPlain() {
        // A node with no security must NOT receive TLS by default.
        val cfg = SingboxConfig.generate(vless(security = null, transport = null), privacy = PrivacyLevel.STANDARD)
        assertTrue(cfg.contains("\"tls\": { \"enabled\": false }"))
        assertFalse(cfg.contains("\"server_name\": \"example.com\""))
    }

    @Test
    fun ssOutboundUsesShadowsocksType() {
        val ss = ProxyConfig(
            id = "s", protocol = ProxyConfig.Protocol.SHADOWSOCKS, name = "n",
            server = "9.9.9.9", port = 8388, password = "pass",
            security = "aes-256-gcm", raw = ""
        )
        val cfg = SingboxConfig.generate(ss, privacy = PrivacyLevel.STANDARD)
        assertTrue(cfg.contains("\"type\": \"shadowsocks\""))
        assertFalse(cfg.contains("\"type\": \"ss\""))
        assertTrue(cfg.contains("\"method\": \"aes-256-gcm\""))
        assertTrue(cfg.contains("\"password\": \"pass\""))
    }

    @Test
    fun trojanOutbound() {
        val t = ProxyConfig(
            id = "t", protocol = ProxyConfig.Protocol.TROJAN, name = "n",
            server = "2.2.2.2", port = 443, password = "pw",
            sni = "sni.com", raw = ""
        )
        val cfg = SingboxConfig.generate(t, privacy = PrivacyLevel.STANDARD)
        assertTrue(cfg.contains("\"type\": \"trojan\""))
        assertTrue(cfg.contains("\"password\": \"pw\""))
        assertTrue(cfg.contains("\"server_name\": \"sni.com\""))
    }

    @Test
    fun rawTransportIsTreatedAsTcp() {
        // type=raw must not emit a transport block (treated as plain tcp).
        val cfg = SingboxConfig.generate(vless(transport = "raw"), privacy = PrivacyLevel.STANDARD)
        assertFalse(cfg.contains("\"transport\""))
    }

    @Test
    fun socksPortIsConfigurable() {
        val cfg = SingboxConfig.generate(vless(), privacy = PrivacyLevel.STANDARD, socksPort = 21080)
        assertTrue("config should carry the custom SOCKS port", cfg.contains("\"listen_port\": 21080"))
        assertFalse("default port should not appear", cfg.contains("\"listen_port\": ${SingboxConfig.SOCKS_PORT}"))
    }

    @Test
    fun standardModeTunnelsEverything() {
        val cfg = SingboxConfig.generate(vless(), mode = VpnMode.STANDARD, privacy = PrivacyLevel.STANDARD)
        assertTrue("STANDARD: all traffic final outbound is proxy", cfg.contains("\"final\": \"proxy\""))
        // STANDARD has no per-RU routing rule (the DNS block always carries a .ru rule).
        assertFalse("STANDARD: RU must not be force-proxied",
            cfg.contains("\"domain_suffix\": [\".ru\", \".su\", \".xn--p1ai\"], \"outbound\": \"proxy\""))
        assertFalse("STANDARD: RU must not be force-directed",
            cfg.contains("\"domain_suffix\": [\".ru\", \".su\", \".xn--p1ai\"], \"outbound\": \"direct\""))
    }

    @Test
    fun whitelistBypassRoutesRuViaProxy() {
        val cfg = SingboxConfig.generate(vless(), mode = VpnMode.WHITELIST_BYPASS, privacy = PrivacyLevel.STANDARD)
        assertTrue("WHITELIST_BYPASS: RU forced through proxy",
            cfg.contains("\"domain_suffix\": [\".ru\", \".su\", \".xn--p1ai\"], \"outbound\": \"proxy\""))
        assertTrue("WHITELIST_BYPASS: foreign final outbound is direct", cfg.contains("\"final\": \"direct\""))
    }

    @Test
    fun foreignBypassRoutesRuDirect() {
        val cfg = SingboxConfig.generate(vless(), mode = VpnMode.FOREIGN_BYPASS, privacy = PrivacyLevel.STANDARD)
        assertTrue("FOREIGN_BYPASS: RU forced direct",
            cfg.contains("\"domain_suffix\": [\".ru\", \".su\", \".xn--p1ai\"], \"outbound\": \"direct\""))
        assertTrue("FOREIGN_BYPASS: foreign final outbound is proxy", cfg.contains("\"final\": \"proxy\""))
    }

    @Test
    fun privacyOffEmitsNoFragment() {
        val cfg = SingboxConfig.generate(vless(security = "tls"), privacy = PrivacyLevel.OFF)
        assertFalse("OFF: no TLS fragment", cfg.contains("\"fragment\": true"))
    }
}
