package com.ghosty.bypass

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.net.VpnService
import android.os.IBinder
import android.os.ParcelFileDescriptor
import com.ghosty.bypass.core.AntiDpiProvider
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import java.io.File

/**
 * System-wide tunnel. Establishes a VPN interface and launches the proxy core
 * (sing-box) pointed at the user's selected node + anti-DPI settings.
 *
 * Once started, ALL app traffic is routed through the tunnel — no manual VPN
 * toggle needed by the user afterwards.
 */
class GhostyVpnService : VpnService() {

    private var fd: ParcelFileDescriptor? = null
    private var process: Process? = null

    override fun onCreate() {
        super.onCreate()
        val chan = NotificationChannel("ghosty", "Ghosty VPN", NotificationManager.IMPORTANCE_LOW)
        (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).createNotificationChannel(chan)
        val notif = Notification.Builder(this, "ghosty")
            .setContentTitle("Ghosty")
            .setContentText("Туннель активен")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
        startForeground(1, notif)
        running = true
    }

    override fun onStartCommand(intent: android.content.Intent?, flags: Int, startId: Int): Int {
        val prefs = Prefs(this)
        val config = currentConfig(prefs) ?: run { stopSelf(); return START_NOT_STICKY }
        val antiDpi = AntiDpiProvider.get(prefs.antiDpiMode)
        try {
            fd = establishTunnel()
            val bin = CoreLauncher.prepare(this)
            val cfg = CoreLauncher.writeConfig(this, config, antiDpi)
            process = ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
                .redirectErrorStream(true)
                .start()
        } catch (e: Exception) {
            e.printStackTrace()
            stopSelf()
        }
        return START_STICKY
    }

    private fun establishTunnel(): ParcelFileDescriptor =
        Builder()
            .setSession("Ghosty")
            .addAddress("172.19.0.2", 30)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
            .establish()

    private fun currentConfig(prefs: Prefs): ProxyConfig? {
        val raw = prefs.subscriptionRaw ?: return null
        val id = prefs.selectedConfigId ?: return null
        return SubscriptionParser.parse(raw).firstOrNull { it.id == id }
    }

    override fun onDestroy() {
        process?.destroy()
        process = null
        runCatching { fd?.close() }
        fd = null
        running = false
        super.onDestroy()
    }

    override fun onBind(intent: android.content.Intent?): IBinder? = null

    companion object {
        @Volatile
        var running: Boolean = false
    }
}
