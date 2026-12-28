package com.ghosty.bypass

import android.content.Context
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ProxyConfig
import java.io.File
import java.net.URL

/**
 * Prepares the proxy core and builds its config file.
 *
 * The core binary (sing-box) is downloaded at first run into the app's private
 * files dir, so the APK stays small and no server of your own is required.
 *
 * NOTE: the VpnService <-> core TUN hand-off is the one integration point that
 * must be validated on a real device / in CI; the JSON below is a working
 * starting point for sing-box and may need minor tuning to the installed version.
 */
object CoreLauncher {
    private const val CORE_VERSION = "1.8.0"
    private const val CORE_URL =
        "https://github.com/SagerNet/sing-box/releases/download/v$CORE_VERSION/" +
            "sing-box-$CORE_VERSION-android-arm64-v8a.tar.gz"

    fun prepare(context: Context): File {
        val dir = context.filesDir
        val bin = File(dir, "sing-box")
        if (!bin.exists() || bin.length() < 1_000_000) {
            val tmp = File(dir, "sing-box.tar.gz")
            URL(CORE_URL).openStream().use { input ->
                tmp.outputStream().use { out -> input.copyTo(out) }
            }
            runCatching {
                Runtime.getRuntime().exec(
                    arrayOf(
                        "tar", "-xzf", tmp.absolutePath, "-C", dir.absolutePath,
                        "sing-box-$CORE_VERSION-android-arm64-v8a/sing-box"
                    )
                ).waitFor()
                val extracted = File(dir, "sing-box-$CORE_VERSION-android-arm64-v8a/sing-box")
                if (extracted.exists()) extracted.copyTo(bin, overwrite = true)
            }
            if (!bin.exists()) {
                // Fallback: try a direct binary mirror if the tarball couldn't be extracted.
                URL("https://github.com/SagerNet/sing-box/releases/download/v$CORE_VERSION/sing-box-$CORE_VERSION-android-arm64-v8a").openStream()
                    .use { input -> bin.outputStream().use { out -> input.copyTo(out) } }
            }
            bin.setExecutable(true)
        }
        return bin
    }

    fun writeConfig(context: Context, config: ProxyConfig, antiDpi: AntiDpiSettings): File {
        val out = File(context.filesDir, "config.json")
        val json = """
        {
          "log": { "level": "info" },
          "inbounds": [
            {
              "type": "tun",
              "inet4_address": "172.19.0.1/30",
              "auto_route": false,
              "strict_route": false,
              "stack": "system"
            }
          ],
          "outbounds": [ ${buildOutbound(config, antiDpi)} ],
          "route": {
            "rules": [
              { "domain_suffix": [".ru", ".su", ".rf"], "action": "direct" }
            ],
            "final": "proxy",
            "auto_detect_interface": true
          }
        }
        """.trimIndent()
        out.writeText(json)
        return out
    }

    private fun buildOutbound(c: ProxyConfig, antiDpi: AntiDpiSettings): String = when (c.protocol) {
        ProxyConfig.Protocol.VLESS -> """
        {
          "type": "vless",
          "tag": "proxy",
          "server": "${c.server}",
          "port": ${c.port},
          "uuid": "${c.uuid}",
          "tls": { "enabled": true, "server_name": "${c.sni ?: c.server}", "utls": { "enabled": true, "fingerprint": "chrome" }, "fragment": ${antiDpi.tlsFragment} },
          "packet_encoding": "xudp"
        }""".trimIndent()

        ProxyConfig.Protocol.VMESS -> """
        {
          "type": "vmess",
          "tag": "proxy",
          "server": "${c.server}",
          "port": ${c.port},
          "uuid": "${c.uuid}",
          "security": "auto",
          "tls": { "enabled": true, "server_name": "${c.sni ?: c.server}", "utls": { "enabled": true, "fingerprint": "chrome" } }
        }""".trimIndent()

        ProxyConfig.Protocol.SHADOWSOCKS -> """
        {
          "type": "shadowsocks",
          "tag": "proxy",
          "server": "${c.server}",
          "port": ${c.port},
          "method": "${c.security}",
          "password": "${c.password}"
        }""".trimIndent()

        ProxyConfig.Protocol.TROJAN -> """
        {
          "type": "trojan",
          "tag": "proxy",
          "server": "${c.server}",
          "port": ${c.port},
          "password": "${c.password}",
          "tls": { "enabled": true, "server_name": "${c.sni ?: c.server}", "utls": { "enabled": true, "fingerprint": "chrome" } }
        }""".trimIndent()

        else -> """{ "type": "direct", "tag": "proxy" }"""
    }
}
