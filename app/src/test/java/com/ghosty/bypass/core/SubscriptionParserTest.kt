package com.ghosty.bypass.core

import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class SubscriptionParserTest {

    @Test
    fun parsesVless() {
        val line = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=example.com&type=ws#MyNode"
        val list = SubscriptionParser.parse(line)
        assertEquals(1, list.size)
        val c = list[0]
        assertEquals(ProxyConfig.Protocol.VLESS, c.protocol)
        assertEquals("1.2.3.4", c.server)
        assertEquals(443, c.port)
        assertEquals("example.com", c.sni)
        assertEquals("MyNode", c.name)
    }

    @Test
    fun parsesVmess() {
        val vmess = """{"v":"2","ps":"Node","add":"5.6.7.8","port":"8080","id":"uuid-abc","aid":"0","scy":"auto","net":"tcp","sni":"x.com"}"""
        val b64 = Base64.getEncoder().encodeToString(vmess.toByteArray())
        val list = SubscriptionParser.parse("vmess://$b64")
        assertEquals(1, list.size)
        val c = list[0]
        assertEquals(ProxyConfig.Protocol.VMESS, c.protocol)
        assertEquals("5.6.7.8", c.server)
        assertEquals(8080, c.port)
        assertEquals("uuid-abc", c.uuid)
    }

    @Test
    fun parsesShadowsocks() {
        val userinfo = Base64.getEncoder().encodeToString("aes-256-gcm:secretpass".toByteArray())
        val line = "ss://$userinfo@9.9.9.9:8388#SSNode"
        val list = SubscriptionParser.parse(line)
        assertEquals(1, list.size)
        val c = list[0]
        assertEquals(ProxyConfig.Protocol.SHADOWSOCKS, c.protocol)
        assertEquals("9.9.9.9", c.server)
        assertEquals(8388, c.port)
        assertEquals("secretpass", c.password)
        assertEquals("aes-256-gcm", c.security)
    }

    @Test
    fun parsesBase64Subscription() {
        val lines = listOf(
            "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls#A",
            "trojan://pass@2.2.2.2:443#B"
        )
        val b64 = Base64.getEncoder().encodeToString(lines.joinToString("\n").toByteArray())
        val list = SubscriptionParser.parse(b64)
        assertEquals(2, list.size)
        assertTrue(list.any { it.protocol == ProxyConfig.Protocol.TROJAN })
    }

    @Test
    fun returnsEmptyForGarbage() {
        assertTrue(SubscriptionParser.parse("").isEmpty())
        assertTrue(SubscriptionParser.parse("not a config at all ???").isEmpty())
    }

    @Test
    fun filtersXhttpVlessNodes() {
        // sing-box 1.14.12 does not support xhttp — such nodes must be dropped.
        val xhttp = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=xhttp#X"
        val tcp = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=tcp#T"
        val list = SubscriptionParser.parse("$xhttp\n$tcp")
        assertEquals(1, list.size)
        assertEquals("T", list[0].name)
    }

    @Test
    fun filtersXhttpVmessNodes() {
        val vmess = """{"v":"2","ps":"X","add":"5.6.7.8","port":"8080","id":"uuid-abc","net":"xhttp"}"""
        val b64 = Base64.getEncoder().encodeToString(vmess.toByteArray())
        val list = SubscriptionParser.parse("vmess://$b64")
        assertTrue("xhttp vmess must be filtered", list.isEmpty())
    }

    @Test
    fun skipsUnparseableLinesWithoutFailing() {
        // A mix of valid, malformed and unknown lines — only valid ones survive.
        val good = "trojan://pass@2.2.2.2:443#B"
        val bad = "vless://not-a-real-node@#garbage"
        val unknown = "http://example.com"
        val list = SubscriptionParser.parse("$good\n$bad\n$unknown")
        assertEquals(1, list.size)
        assertEquals("B", list[0].name)
    }

    @Test
    fun rawTransportIsParsedAsTcp() {
        val line = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&type=raw#R"
        val list = SubscriptionParser.parse(line)
        assertEquals(1, list.size)
        assertEquals("raw", list[0].transport)
    }
}
