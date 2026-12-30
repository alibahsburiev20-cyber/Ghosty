package com.ghosty.bypass.core

import java.util.Base64

/**
 * Parses proxy subscriptions into [ProxyConfig]s.
 *
 * Handles the formats found in public RU subscriptions (igareck et al.):
 *  - raw URI lines: vless://, vmess://, ss://, trojan://
 *  - a whole subscription wrapped in base64 (newline-joined URIs)
 *  - vmess:// with a base64-encoded JSON body
 *
 * For vless:// the query string is parsed into transport/security/realty/ws/grpc
 * fields so a correct sing-box outbound can be generated.
 *
 * Pure Kotlin, JVM-testable.
 */
object SubscriptionParser {

    fun parse(text: String): List<ProxyConfig> {
        if (text.isBlank()) return emptyList()
        val trimmed = text.trim()
        val decoded = safeDecodeBase64(trimmed)
        val source = if (decoded != null && looksLikeConfigs(decoded)) decoded else trimmed
        return source.lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            // One malformed line must not discard the whole subscription.
            .mapNotNull { line -> runCatching { parseLine(line) }.getOrNull() }
    }

    private fun parseLine(line: String): ProxyConfig? = when {
        line.startsWith("vless://") -> parseVless(line)
        line.startsWith("vmess://") -> parseVmess(line)
        line.startsWith("ss://") -> parseShadowsocks(line)
        line.startsWith("trojan://") -> parseTrojan(line)
        else -> null
    }

    private fun parseVless(line: String): ProxyConfig? {
        val withoutScheme = line.removePrefix("vless://")
        val name = decodeName(withoutScheme.substringAfterLast('#', "")) ?: "vless"
        val noName = if (withoutScheme.contains('#')) withoutScheme.substringBeforeLast('#') else withoutScheme
        val query = noName.substringAfter('?', "")
        val authority = noName.substringBefore('?')
        val uuid = authority.substringBefore('@')
        val hostPort = authority.substringAfter('@')
        val server = hostPort.substringBefore(':')
        val port = hostPort.substringAfter(':').removeSuffix("/").toIntOrNull() ?: return null
        val transport = queryParam(query, "type")
        // sing-box 1.14.12 does not support the xhttp transport — drop those nodes.
        if (transport == "xhttp") return null
        return ProxyConfig(
            id = "vless-$uuid-$server-$port",
            protocol = ProxyConfig.Protocol.VLESS,
            name = name,
            server = server,
            port = port,
            uuid = uuid,
            sni = queryParam(query, "sni"),
            security = queryParam(query, "security"),
            network = transport,
            transport = transport,
            path = queryParam(query, "path"),
            serviceName = queryParam(query, "serviceName"),
            fingerprint = queryParam(query, "fp"),
            publicKey = queryParam(query, "pbk"),
            shortId = queryParam(query, "sid"),
            flow = queryParam(query, "flow"),
            host = queryParam(query, "host"),
            raw = line
        )
    }

    private fun parseVmess(line: String): ProxyConfig? {
        val b64 = line.removePrefix("vmess://")
        val json = safeDecodeBase64(b64) ?: return null
        val server = jsonField(json, "add") ?: return null
        val port = jsonField(json, "port")?.toIntOrNull() ?: return null
        val id = jsonField(json, "id") ?: return null
        val name = jsonField(json, "ps") ?: "vmess"
        val transport = jsonField(json, "net")
        // sing-box 1.14.12 does not support the xhttp transport — drop those nodes.
        if (transport == "xhttp") return null
        return ProxyConfig(
            id = "vmess-$id-$server-$port",
            protocol = ProxyConfig.Protocol.VMESS,
            name = name,
            server = server,
            port = port,
            uuid = id,
            sni = jsonField(json, "sni"),
            security = jsonField(json, "tls"),
            transport = transport,
            path = jsonField(json, "path"),
            host = jsonField(json, "host"),
            fingerprint = jsonField(json, "fp"),
            raw = line
        )
    }

    private fun parseShadowsocks(line: String): ProxyConfig? {
        val withoutScheme = line.removePrefix("ss://")
        val name = decodeName(withoutScheme.substringAfterLast('#', "")) ?: "ss"
        val noName = if (withoutScheme.contains('#')) withoutScheme.substringBeforeLast('#') else withoutScheme
        val body = noName.substringBefore('?').removeSuffix("/")
        // Legacy links encode the whole "method:password@host:port" part in base64.
        val authority = if (body.contains('@')) body else safeDecodeBase64(body) ?: body
        val at = authority.lastIndexOf('@')
        if (at < 0) return null
        val userinfo = authority.substring(0, at)
        val plain = if (userinfo.contains(':')) userinfo else safeDecodeBase64(userinfo) ?: decodeName(userinfo) ?: return null
        val (method, pass) = plain.split(':', limit = 2)
        val hostPort = authority.substring(at + 1)
        val server = hostPort.substringBefore(':')
        val port = hostPort.substringAfter(':').toIntOrNull() ?: return null
        return ProxyConfig(
            id = "ss-$method-$server-$port",
            protocol = ProxyConfig.Protocol.SHADOWSOCKS,
            name = name,
            server = server,
            port = port,
            password = pass,
            security = method,
            raw = line
        )
    }

    private fun parseTrojan(line: String): ProxyConfig? {
        val withoutScheme = line.removePrefix("trojan://")
        val name = decodeName(withoutScheme.substringAfterLast('#', "")) ?: "trojan"
        val noName = if (withoutScheme.contains('#')) withoutScheme.substringBeforeLast('#') else withoutScheme
        val authority = noName.substringBefore('?')
        val at = authority.indexOf('@')
        if (at < 0) return null
        val pass = authority.substring(0, at)
        val hostPort = authority.substring(at + 1)
        val server = hostPort.substringBefore(':')
        val port = hostPort.substringAfter(':').removeSuffix("/").toIntOrNull() ?: return null
        return ProxyConfig(
            id = "trojan-$pass-$server-$port",
            protocol = ProxyConfig.Protocol.TROJAN,
            name = name,
            server = server,
            port = port,
            password = pass,
            sni = queryParam(noName.substringAfter('?', ""), "sni"),
            raw = line
        )
    }

    /** Query values arrive percent-encoded (a ws path "/ws" is written "%2Fws"). */
    private fun queryParam(query: String, key: String): String? =
        query.split('&').firstOrNull { it.substringBefore('=') == key }
            ?.substringAfter('=')
            ?.let { decodeName(it) }

    private fun jsonField(json: String, key: String): String? {
        // VMess exporters commonly encode port/aid as JSON numbers, while
        // other fields are strings. Accept both representations.
        val regex = """"$key"\s*:\s*(?:"([^"]*)"|([0-9]+))""".toRegex()
        val match = regex.find(json) ?: return null
        return match.groupValues[1].ifEmpty { match.groupValues[2] }
    }

    private fun looksLikeConfigs(text: String): Boolean =
        text.lines().any { l ->
            val t = l.trim()
            t.startsWith("vless://") || t.startsWith("vmess://") ||
                t.startsWith("ss://") || t.startsWith("trojan://")
        }

    private fun safeDecodeBase64(s: String): String? = runCatching {
        val norm = s.replace(" ", "").replace("\n", "").replace("\r", "")
        val bytes = runCatching { Base64.getDecoder().decode(norm) }
            .getOrElse { Base64.getUrlDecoder().decode(norm) }
        bytes.toString(Charsets.UTF_8)
    }.getOrNull()

    private fun decodeName(raw: String): String? =
        raw.takeIf { it.isNotEmpty() }?.let { runCatching { java.net.URLDecoder.decode(it, "UTF-8") }.getOrNull()  }
}
