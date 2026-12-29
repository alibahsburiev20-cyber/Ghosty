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

    private fun antiDpi(tlsFragment: Boolean = false) =
        AntiDpiSettings(false, 0, tlsFragment, false, false)

    @Test
    fun hasSocksInbound() {
        val cfg = SingboxConfig.generate(vless(), antiDpi())
        assertTrue(cfg.contains("\"type\": \"socks\""))
        assertTrue(cfg.contains("127.0.0.1"))
        assertTrue(cfg.contains(SingboxConfig.SOCKS_PORT.toString()))
    }

    @Test
    fun vlessWsOutbound() {
        val cfg = SingboxConfig.generate(vless(transport = "ws", path = "/ws", host = "ex.com"), antiDpi())
        assertTrue(cfg.contains("\"type\": \"vless\""))
        assertTrue(cfg.contains("\"transport\""))
        assertTrue(cfg.contains("\"type\": \"ws\""))
        assertTrue(cfg.contains("\"path\": \"/ws\""))
        assertTrue(cfg.contains("\"Host\": \"ex.com\""))
    }

    @Test
    fun vlessRealityOutbound() {
        val cfg = SingboxConfig.generate(
            vless(security = "reality", transport = null, pbk = "pubkey", sid = "abcd"), antiDpi()
        )
        assertTrue(cfg.contains("\"reality\""))
        assertTrue(cfg.contains("\"public_key\": \"pubkey\""))
        assertTrue(cfg.contains("\"short_id\": \"abcd\""))
        assertFalse("reality must not emit fragment", cfg.contains("\"fragment\""))
    }

    @Test
    fun vlessTlsFragmentWhenEnabled() {
        val cfg = SingboxConfig.generate(vless(security = "tls"), antiDpi(tlsFragment = true))
        assertTrue(cfg.contains("\"fragment\": true"))
    }

    @Test
    fun ssOutbound() {
        val ss = ProxyConfig(
            id = "s", protocol = ProxyConfig.Protocol.SHADOWSOCKS, name = "n",
            server = "9.9.9.9", port = 8388, password = "pass",
            security = "aes-256-gcm", raw = ""
        )
        val cfg = SingboxConfig.generate(ss, antiDpi())
        assertTrue(cfg.contains("\"type\": \"ss\""))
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
        val cfg = SingboxConfig.generate(t, antiDpi())
        assertTrue(cfg.contains("\"type\": \"trojan\""))
        assertTrue(cfg.contains("\"password\": \"pw\""))
        assertTrue(cfg.contains("\"server_name\": \"sni.com\""))
    }

    @Test
    fun socksPortIsConfigurable() {
        val cfg = SingboxConfig.generate(vless(), antiDpi(), socksPort = 21080)
        assertTrue("config should carry the custom SOCKS port", cfg.contains("\"listen_port\": 21080"))
        assertFalse("default port should not appear", cfg.contains("\"listen_port\": ${SingboxConfig.SOCKS_PORT}"))
    }
}
