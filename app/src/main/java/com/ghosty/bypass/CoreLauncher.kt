package com.ghosty.bypass

import android.content.Context
import android.os.Build
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SingboxConfig
import java.io.File
import java.io.InputStream
import java.util.zip.GZIPInputStream
import kotlin.concurrent.withLock

/**
 * Prepares the proxy core (sing-box) and the hev-socks5-tunnel helper config.
 *
 * sing-box is downloaded at first run into the app's private files dir and runs
 * as a subprocess with a SOCKS5 inbound (127.0.0.1:1080). The TUN is created by
 * Android's VpnService and forwarded to that SOCKS5 inbound by the
 * hev-socks5-tunnel library (integrated as an AAR), which reads/writes the
 * VpnService file descriptor in-process.
 *
 * Android has no `tar` binary, so the sing-box .tar.gz asset is decompressed and
 * extracted with a small pure-Java reader. The asset is selected by ABI.
 */
object CoreLauncher {
    private const val CORE_VERSION = "1.14.12"

    /** Serializes the sing-box download across parallel probes. */
    private val PREPARED_LOCK = java.util.concurrent.locks.ReentrantLock()

    private val candidates: List<String> = when {
        Build.SUPPORTED_ABIS.contains("arm64-v8a") -> listOf("arm64")
        Build.SUPPORTED_ABIS.contains("x86_64") -> listOf("amd64")
        else -> listOf("arm64", "amd64")
    }

    private fun assetUrl(abi: String): String =
        "https://github.com/SagerNet/sing-box/releases/download/v$CORE_VERSION/" +
            "sing-box-$CORE_VERSION-android-$abi.tar.gz"

    fun prepare(context: Context): File {
        val dir = context.filesDir
        val bin = File(dir, "sing-box")
        if (bin.exists() && bin.length() > 1_000_000) return bin

        // Many probes run in parallel on first connect; without a lock they all
        // try to download the same tar.gz at once, which can corrupt the file.
        return PREPARED_LOCK.withLock {
            // Re-check inside the lock: another thread may have finished while we waited.
            if (bin.exists() && bin.length() > 1_000_000) return@withLock bin

            var lastError: Exception? = null
            for (abi in candidates) {
                try {
                    val tmp = File(dir, "sing-box-$abi.tar.gz")
                    MirrorDownloader.download(assetUrl(abi), tmp)
                    GZIPInputStream(tmp.inputStream().buffered()).use { gz ->
                        val match: (String) -> Boolean = { name ->
                            name.substringAfterLast('/') == "sing-box"
                        }
                        extractTarEntry(gz, "sing-box", match)?.let { extracted ->
                            extracted.copyTo(bin, overwrite = true)
                        }
                    }
                    tmp.delete()
                    if (bin.exists() && bin.length() > 1_000_000) {
                        bin.setExecutable(true, false)
                        return@withLock bin
                    }
                } catch (e: Exception) {
                    lastError = e
                    e.printStackTrace()
                }
            }
            throw lastError ?: RuntimeException("Ядро sing-box не найдено для этой архитектуры")
        }
    }

    /** Writes the sing-box config (SOCKS inbound + proxy outbound) to a file. */
    fun writeConfig(
        context: Context,
        config: ProxyConfig,
        antiDpi: AntiDpiSettings,
        socksPort: Int = SingboxConfig.SOCKS_PORT,
        configName: String = "config.json"
    ): File {
        val out = File(context.filesDir, configName)
        out.writeText(SingboxConfig.generate(config, antiDpi, socksPort))
        return out
    }

    /** Writes the hev-socks5-tunnel YAML config used by TProxyStartService. */
    fun writeHevConfig(context: Context, socksPort: Int = SingboxConfig.SOCKS_PORT): File {
        val out = File(context.filesDir, "hev.yml")
        val yaml = """
        tunnel:
          mtu: 1500
          ipv4: 172.19.0.1
          multi-queue: false
        socks5:
          address: 127.0.0.1
          port: ${socksPort}
          udp: udp
          domain-address-type: unspec
        misc:
          log-level: warn
        """.trimIndent()
        out.writeText(yaml)
        return out
    }

    /**
     * Minimal tar reader: iterates 512-byte header blocks, finds the entry whose
     * path matches [match], copies its data, and returns the written File or null.
     */
    private fun extractTarEntry(
        input: InputStream,
        targetName: String,
        match: (String) -> Boolean
    ): File? {
        val outDir = File(System.getProperty("java.io.tmpdir"), "ghosty-tar")
        outDir.mkdirs()
        val out = File(outDir, targetName)
        val header = ByteArray(512)
        var found = false
        while (true) {
            val read = readFully(input, header)
            if (read < 512) break
            val name = header.copyOfRange(0, 100).toString(Charsets.US_ASCII)
                .trimEnd(0.toChar()).trim()
            if (name.isEmpty()) continue
            val sizeField = header.copyOfRange(124, 136).toString(Charsets.US_ASCII).trim()
            val size = parseOctal(sizeField)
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
                var pad = ((size + 511) / 512) * 512 - size
                while (pad > 0) {
                    val skipped = input.skip(pad)
                    if (skipped <= 0) break
                    pad -= skipped
                }
                found = true
                break
            } else {
                var skip = ((size + 511) / 512) * 512
                while (skip > 0) {
                    val s = input.skip(skip)
                    if (s <= 0) {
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
}
