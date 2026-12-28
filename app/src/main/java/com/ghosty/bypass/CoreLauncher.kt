package com.ghosty.bypass

import android.content.Context
import android.os.Build
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ProxyConfig
import java.io.File
import java.io.InputStream
import java.net.URL
import java.util.zip.GZIPInputStream

/**
 * Prepares the proxy core and builds its config file.
 *
 * The core binary (sing-box) is downloaded at first run into the app's private
 * files dir, so the APK stays small and no server of your own is required.
 *
 * Android has no `tar` binary, so the .tar.gz asset is decompressed and
 * extracted with a small pure-Java reader (gzip via GZIPInputStream, tar
 * parsed by hand). The asset is selected by the device ABI (arm64 / amd64).
 *
 * NOTE: the VpnService <-> core TUN hand-off is the one integration point that
 * must be validated on a real device / in CI; the JSON below is a working
 * starting point for sing-box and may need minor tuning to the installed version.
 */
object CoreLauncher {
    private const val CORE_VERSION = "1.8.0"

    private val candidates: List<String> = when {
        Build.SUPPORTED_ABIS.contains("arm64-v8a") ->
            listOf("arm64")
        Build.SUPPORTED_ABIS.contains("x86_64") ->
            listOf("amd64")
        else -> listOf("arm64", "amd64")
    }

    private fun assetUrl(abi: String): String =
        "https://github.com/SagerNet/sing-box/releases/download/v$CORE_VERSION/" +
            "sing-box-$CORE_VERSION-android-$abi.tar.gz"

    fun prepare(context: Context): File {
        val dir = context.filesDir
        val bin = File(dir, "sing-box")
        if (bin.exists() && bin.length() > 1_000_000) return bin

        var lastError: Exception? = null
        for (abi in candidates) {
            try {
                val tmp = File(dir, "sing-box-$abi.tar.gz")
                URL(assetUrl(abi)).openStream().use { input ->
                    tmp.outputStream().use { out -> input.copyTo(out) }
                }
                GZIPInputStream(tmp.inputStream().buffered()).use { gz ->
                    val match: (String) -> Boolean = { name ->
                        // name looks like "sing-box-1.8.0-android-$abi/sing-box"
                        name.substringAfterLast('/') == "sing-box"
                    }
                    extractTarEntry(gz, "sing-box", match)?.let { extracted ->
                        extracted.copyTo(bin, overwrite = true)
                    }
                }
                tmp.delete()
                if (bin.exists() && bin.length() > 1_000_000) {
                    bin.setExecutable(true, false)
                    return bin
                }
            } catch (e: Exception) {
                lastError = e
                e.printStackTrace()
            }
        }
        throw lastError ?: RuntimeException("Ядро sing-box не найдено для этой архитектуры")
    }

    /**
     * Minimal tar reader: iterates 512-byte header blocks, finds the entry
     * whose path matches [match], and copies its data to [onData]. Returns the
     * written data (as a File written by [writer]) or null if not found.
     *
     * Tar layout: header 512 bytes (name@0, size@124 as octal ASCII,
     * type@156), then file data padded to 512-byte boundary.
     */
    private fun extractTarEntry(
        input: InputStream,
        targetName: String,
        match: (String) -> Boolean,
        writer: (File) -> Unit = {}
    ): File? {
        val outDir = File(System.getProperty("java.io.tmpdir"), "ghosty-tar")
        outDir.mkdirs()
        val out = File(outDir, targetName)
        val header = ByteArray(512)
        var found = false
        while (true) {
            val read = readFully(input, header)
            if (read < 512) break // end of archive / short read
            val name = header.copyOfRange(0, 100).toString(Charsets.US_ASCII)
                .trimEnd(0.toChar()).trim()
            if (name.isEmpty()) continue
            val sizeField = header.copyOfRange(124, 136).toString(Charsets.US_ASCII)
                .trim()
            val size = sizeField.toLongOrNull()?.let { parseOctal(it) } ?: 0L
            if (match(name)) {
                val buf = ByteArray(minOf(size.toInt(), 8192).coerceAtLeast(1))
                var remaining = size
                out.outputStream().use { os ->
                    while (remaining > 0) {
                        val want = minOf(buf.size.toLong(), remaining).toInt()
                        val got = input.read(buf, 0, want)
                        if (got < 0) break
                        os.write(buf, 0, got)
                        remaining -= got
                    }
                }
                // pad to 512 boundary
                var pad = ((size + 511) / 512) * 512 - size
                while (pad > 0) {
                    val skipped = input.skip(pad).toInt()
                    if (skipped <= 0) break
                    pad -= skipped
                }
                found = true
                break
            } else {
                // skip this entry's data
                var skip = ((size + 511) / 512) * 512
                while (skip > 0) {
                    val s = input.skip(skip).toInt()
                    if (s <= 0) {
                        // fall back to byte-by-byte
                        if (input.read() < 0) break
                        skip -= 1
                    } else {
                        skip -= s
                    }
                }
            }
        }
        return if (found) out else null
    }

    private fun readFully(input: InputStream, buf: ByteArray): Int {
        var total = 0
        while (total < buf.size) {
            val n = input.read(buf, total, buf.size - total)
            if (n < 0) break
            total += n
        }
        return total
    }

    private fun parseOctal(s: String): Long {
        val digits = s.filter { it in '0'..'7' }
        return if (digits.isEmpty()) 0L else digits.toLong(8)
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
