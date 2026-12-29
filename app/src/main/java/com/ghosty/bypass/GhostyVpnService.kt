package com.ghosty.bypass

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import com.ghosty.bypass.core.ConfigScheduler
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.SubscriptionParser
import hev.htproxy.TProxyService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * System-wide tunnel.
 *
 * Flow:
 *  1. VpnService.Builder.establish() creates the TUN interface (fd). This is the
 *     ONLY way to get a TUN on non-root Android.
 *  2. sing-box runs as a subprocess with a local SOCKS5 inbound
 *     (127.0.0.1:1080) carrying the selected proxy outbound — it never creates a
 *     TUN itself (impossible without root on Android).
 *  3. hev-socks5-tunnel (native .so, loaded in-process) bridges the TUN fd to
 *     that SOCKS5 inbound: it reads packets from the TUN fd and forwards them
 *     to sing-box's SOCKS5 server, and relays replies back into the TUN. The fd
 *     is passed directly into native code via JNI — no subprocess, no fd
 *     inheritance problems.
 *
 * If the active node fails (sing-box exits), the [ConfigScheduler] rotates to
 * the next node and retries, so a single dead config never kills the tunnel.
 *
 * Once started, ALL app traffic is routed through the tunnel. On Android 14+
 * the service declares foregroundServiceType "specialUse" and startForeground()
 * is called with that type so it does not throw MissingForegroundServiceTypeException.
 *
 * Heavy work (downloading the core + hev .so) runs off the main thread to avoid ANRs.
 */
class GhostyVpnService : VpnService() {

    private var fd: ParcelFileDescriptor? = null
    private var process: Process? = null
    private var stopping = false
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
        val allConfigs = SubscriptionParser.parse(prefs.subscriptionRaw ?: "")
        if (allConfigs.isEmpty()) {
            report(false, "Список узлов пуст — нажмите «Обновить узлы»")
            stopSelf()
            return START_NOT_STICKY
        }
        val antiDpi = AntiDpiProvider.get(prefs.antiDpiMode)
        val scheduler = ConfigScheduler(allConfigs)
        // Start from the user-selected node (or the first), then rotate on failure.
        val startId = prefs.selectedConfigId
        val initial = allConfigs.firstOrNull { it.id == startId } ?: allConfigs.first()

        // 1. Create the TUN interface. Consent is granted via VpnService.prepare().
        val tun = try {
            establishTunnel() ?: throw RuntimeException("Не удалось создать VPN-интерфейс")
        } catch (e: Exception) {
            e.printStackTrace()
            report(false, "Ошибка VPN: ${e.message}")
            stopSelf()
            return START_NOT_STICKY
        }
        fd = tun

        // 2+3. Heavy work — download cores, launch sing-box, start the TUN forwarder.
        scope.launch {
            try {
                // Load the hev native bridge (downloads + extracts .so on first run).
                HevLoader.ensureLoaded(this@GhostyVpnService)

                var current: ProxyConfig? = initial
                var retries = 0
                while (current != null && retries < allConfigs.size && !stopping) {
                    runNode(current, antiDpi, tun)
                    // runNode blocks until sing-box exits. If we got here, the
                    // node failed (or the service is stopping). Rotate to next.
                    if (stopping) break
                    retries++
                    runCatching { process?.destroy() }
                    runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
                    Thread.sleep(500)
                    current = scheduler.rotate(current)
                }
                if (!stopping) {
                    report(false, "Все узлы недоступны — обновите список")
                    stopSelf()
                }
            } catch (e: Exception) {
                e.printStackTrace()
                report(false, e.message ?: "Ошибка загрузки ядра")
                stopSelf()
            }
        }
        return START_STICKY
    }

    /**
     * Launches sing-box for [config] and starts the hev forwarder, then blocks
     * until sing-box exits.
     *
     * When the node is healthy, sing-box stays alive and this call blocks
     * indefinitely in [Process.waitFor]; [onDestroy] cancels the coroutine and
     * destroys the process to unblock it. If sing-box exits on its own (bad
     * config, unreachable node, crash) this returns, reporting the failure so
     * the caller rotates to the next node. Always returns false — the caller
     * distinguishes healthy teardown via the [stopping] flag.
     */
    private fun runNode(
        config: ProxyConfig,
        antiDpi: com.ghosty.bypass.core.AntiDpiSettings,
        tun: ParcelFileDescriptor
    ): Boolean {
        val bin = CoreLauncher.prepare(this)
        val cfg = CoreLauncher.writeConfig(this, config, antiDpi)
        // Redirect stdout/stderr to a file — otherwise sing-box blocks once the
        // OS pipe buffer fills, silently killing the tunnel. The log helps
        // diagnose outbound failures.
        val logFile = java.io.File(filesDir, "singbox.log")
        process = ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
            .directory(filesDir)
            .redirectErrorStream(true)
            .redirectOutput(logFile)
            .start()

        // Give sing-box a moment to bind its SOCKS5 listener before hev connects.
        Thread.sleep(800)

        val hevCfg = CoreLauncher.writeHevConfig(this)
        val started = TProxyService.TProxyStartService(hevCfg.absolutePath, tun.fd)
        if (!started) {
            process?.destroy()
            return false
        }
        report(true, null)

        // Block until sing-box exits. If it exits on its own, the node/config
        // failed — report failure so the caller rotates. The healthy case never
        // returns here (it blocks until the service is destroyed).
        val exit = process!!.waitFor()
        report(false, "Ядро вышло (code=$exit) — переключение на следующий узел")
        return false
    }

    private fun establishTunnel(): ParcelFileDescriptor? =
        Builder()
            .setSession("Ghosty")
            .addAddress("172.19.0.2", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.19.0.1")
            .setMtu(1500)
            .establish()

    override fun onDestroy() {
        stopping = true
        runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
        process?.destroy()
        process = null
        runCatching { fd?.close() }
        fd = null
        report(false, null)
        scope.cancel()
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
