package com.ghosty.bypass.core

/** Validates that a parsed config has the minimum fields required to connect. */
object ConfigValidator {
    fun isValid(c: ProxyConfig): Boolean {
        if (c.protocol == ProxyConfig.Protocol.UNKNOWN) return false
        if (c.server.isBlank()) return false
        if (c.port !in 1..65535) return false
        return when (c.protocol) {
            ProxyConfig.Protocol.VLESS -> !c.uuid.isNullOrBlank()
            ProxyConfig.Protocol.VMESS -> !c.uuid.isNullOrBlank()
            ProxyConfig.Protocol.SHADOWSOCKS -> !c.password.isNullOrBlank() && !c.security.isNullOrBlank()
            ProxyConfig.Protocol.TROJAN -> !c.password.isNullOrBlank()
            else -> false
        }
    }
}
