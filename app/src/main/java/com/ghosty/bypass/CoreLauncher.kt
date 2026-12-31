package com.ghosty.bypass

import android.content.Context
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.PrivacyLevel
import com.ghosty.bypass.core.SingboxConfig
import com.ghosty.bypass.core.VpnMode
import java.io.File

/**
 * Prepares the proxy core (sing-box) and the hev-socks5-tunnel helper config.
 *
 * The sing-box binary ships inside the APK as a native library
 * (`libsingbox.so` in `jniLibs/`), extracted by the system to
 * `applicationInfo.nativeLibraryDir`. Running a binary straight from `filesDir`
 * is forbidden on targetSdk 29+ (error=13, Permission denied), so we launch the
 * copy the system placed in the native library dir. The TUN is created by
 * Android's VpnService and forwarded to this SOCKS5 inbound by the
 * hev-socks5-tunnel library (also shipped as a native lib), which reads/writes
 * the VpnService file descriptor in-process.
 */
object CoreLauncher {

    /** Absolute path to the sing-box binary the system extracted from the APK. */
    fun prepare(context: Context): File {
        val bin = File(context.applicationInfo.nativeLibraryDir, "libsingbox.so")
        if (!bin.exists() || bin.length() < 1_000_000) {
            throw RuntimeException("Ядро sing-box не найдено в APK: ${bin.absolutePath}")
        }
        return bin
    }

    /** Writes the sing-box config (SOCKS inbound + proxy outbound) to a file. */
    fun writeConfig(
        context: Context,
        config: ProxyConfig,
        mode: VpnMode = VpnMode.STANDARD,
        privacy: PrivacyLevel = PrivacyLevel.OFF,
        socksPort: Int = SingboxConfig.SOCKS_PORT,
        configName: String = "config.json"
    ): File {
        val out = File(context.filesDir, configName)
        out.writeText(SingboxConfig.generate(config, mode, privacy, socksPort))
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
}
