package com.ghosty.bypass

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * System-wide tunnel. Establishes a VPN interface and launches the proxy core
 * (sing-box) pointed at the user's selected node + anti-DPI settings.
 *
 * Once started, ALL app traffic is routed through the tunnel — no manual VPN
 * toggle needed by the user afterwards.
 *
 * VPN consent is granted by the Activity via VpnService.prepare() before this
 * service is started. On Android 14+ the service declares foregroundServiceType
 * "specialUse" (VPN is not covered by a dedicated type) and startForeground()
 * is called with that type so it does not throw MissingForegroundServiceTypeException.
 * Heavy work (downloading the core) runs off the main thread to avoid ANRs.
 */
class GhostyVpnService : VpnService() {

    private var fd: ParcelFileDescriptor? = null
    private var process: Process? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        val chan = NotificationChannel("ghosty", "Ghosty VPN", NotificationManager.IMPORTANCE_LOW)
        (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).createNotificationChannel(chan)
        val notif = Notification.Builder(this, "ghosty")
            .setContentTitle("Ghosty")
            .setContentText("Туннель активен")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
        // On Android 14+ startForeground() must pass an explicit service type,
        // otherwise MissingForegroundServiceTypeException crashes the process.
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        try {
            if (type != 0) startForeground(1, notif, type) else startForeground(1, notif)
        } catch (e: Exception) {
            e.printStackTrace()
            report(false, "Не удалось запустить туннель: ${e.message}")
            stopSelf()
        }
    }

    override fun onStartCommand(intent: android.content.Intent?, flags: Int, startId: Int): Int {
        val prefs = Prefs(this)
        val config = currentConfig(prefs)
            ?: run { report(false, "Список узлов пуст — нажмите «Обновить узлы»"); stopSelf(); return START_NOT_STICKY }
        val antiDpi = AntiDpiProvider.get(prefs.antiDpiMode)

        // establish() is fast and must run promptly; it throws if consent was
        // not granted (it is granted via VpnService.prepare() before start).
        val tun = try {
            establishTunnel() ?: throw RuntimeException("Не удалось создать VPN-интерфейс")
        } catch (e: Exception) {
            e.printStackTrace()
            report(false, "Ошибка VPN: ${e.message}")
            stopSelf()
            return START_NOT_STICKY
        }
        fd = tun

        // Heavy work — download + launch the proxy core — off the main thread.
        scope.launch {
            try {
                val bin = CoreLauncher.prepare(this@GhostyVpnService)
                val cfg = CoreLauncher.writeConfig(this@GhostyVpnService, config, antiDpi)
                process = ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
                    .redirectErrorStream(true)
                    .start()
                report(true, null)
            } catch (e: Exception) {
                e.printStackTrace()
                report(false, e.message ?: "Ошибка загрузки ядра")
                stopSelf()
            }
        }
        return START_STICKY
    }

    private fun establishTunnel(): ParcelFileDescriptor? =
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
        scope.cancel()
        process?.destroy()
        process = null
        runCatching { fd?.close() }
        fd = null
        report(false, null)
        super.onDestroy()
    }

    override fun onBind(intent: android.content.Intent?): IBinder? = null

    companion object {
        @Volatile
        var running: Boolean = false
        @Volatile
        var statusError: String? = null
        var statusListener: ((Boolean, String?) -> Unit)? = null

        internal fun report(isRunning: Boolean, error: String?) {
            running = isRunning
            statusError = error
            statusListener?.invoke(isRunning, error)
        }
    }
}
