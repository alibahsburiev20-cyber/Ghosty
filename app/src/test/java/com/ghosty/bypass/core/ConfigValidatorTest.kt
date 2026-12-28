package com.ghosty.bypass.core

import org.junit.Assert.*
import org.junit.Test

class ConfigValidatorTest {

    private fun sample(
        protocol: ProxyConfig.Protocol,
        server: String = "h",
        port: Int = 443,
        uuid: String? = "u",
        password: String? = "p",
        security: String? = "aes-256-gcm"
    ) = ProxyConfig("id", protocol, "n", server, port, uuid, password, null, security, null, "raw")

    @Test
    fun validVlessPasses() {
        assertTrue(ConfigValidator.isValid(sample(ProxyConfig.Protocol.VLESS)))
    }

    @Test
    fun invalidPortFails() {
        assertFalse(ConfigValidator.isValid(sample(ProxyConfig.Protocol.VLESS, port = 70000)))
    }

    @Test
    fun unknownProtocolFails() {
        assertFalse(ConfigValidator.isValid(sample(ProxyConfig.Protocol.UNKNOWN)))
    }
}
