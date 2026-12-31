package com.ghosty.bypass

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.PrivacyLevel
import com.ghosty.bypass.core.SingboxConfig
import com.ghosty.bypass.core.Socks5Probe
import com.ghosty.bypass.core.SubscriptionParser
import com.ghosty.bypass.core.VpnMode
import hev.htproxy.TProxyService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * System-wide tunnel.
 *
 * The nodes were already checked by the app, so connecting does not scan the list again:
 * sing-box is started for the chosen (or fastest) node, a page is loaded through it, and
 * only then is the TUN interface opened and bridged to it by hev-socks5-tunnel. If the
 * node stops working, sing-box is restarted with the next one while the TUN stays up.
 */
class GhostyVpnService : VpnService() {

    private var fd: ParcelFileDescriptor? = null
    @Volatile private var process: Process? = null
    @Volatile private var stopping = false
    private var worker: Job? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        val chan = NotificationChannel("ghosty", "Ghosty VPN", NotificationManager.IMPORTANCE_LOW)
        (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).createNotificationChannel(chan)
        val notif = Notification.Builder(this, "ghosty")
            .setContentTitle("Ghosty")
            .setContentText("VPN")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()
        val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0
        try {
            if (type != 0) startForeground(1, notif, type) else startForeground(1, notif)
        } catch (e: Exception) {
            e.printStackTrace()
            shutdown("Не удалось запустить туннель: ${e.message}")
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // An active VPN is bound by the system, so stopService() alone would not end it.
        if (intent?.action == ACTION_STOP) {
            shutdown(null)
            return START_NOT_STICKY
        }
        if (!stopping && worker?.isActive == true) return START_NOT_STICKY
        stopping = false
        active = true

        val prefs = Prefs(this)
        val chosen = prefs.selectedConfigId
        val mode = prefs.vpnMode
        val privacy = prefs.privacyLevel
        val nodes = SubscriptionParser.parse(prefs.subscriptionRaw ?: "")
            .sortedBy { if (it.id == chosen) 0 else 1 }
        if (nodes.isEmpty()) {
            shutdown("Нет проверенных серверов — нажмите «Обновить узлы»")
            return START_NOT_STICKY
        }

        worker = scope.launch {
            try {
                connect(nodes, mode, privacy)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                e.printStackTrace()
                shutdown(e.message ?: e.javaClass.simpleName)
            }
        }
        return START_NOT_STICKY
    }

    private fun connect(nodes: List<ProxyConfig>, mode: VpnMode, privacy: PrivacyLevel) {
        val bin = CoreLauncher.prepare(this)
        for ((index, node) in nodes.withIndex()) {
            if (stopping) return
            report(false, "Проверка: сервер ${index + 1} из ${nodes.size}…")

            val cfg = CoreLauncher.writeConfig(this, node, mode, privacy, SingboxConfig.SOCKS_PORT)
            val proc = ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
                .directory(filesDir)
                .redirectErrorStream(true)
                .redirectOutput(File(filesDir, "singbox.log"))
                .start()
            process = proc

            if (Socks5Probe.waitForPort("127.0.0.1", SingboxConfig.SOCKS_PORT, 3000) && works() && openTunnel()) {
                report(true, null)
                watch(proc)
            }
            proc.destroy()
            proc.waitFor(2, TimeUnit.SECONDS)
        }
        if (!stopping) shutdown("Ни один сервер не ответил — нажмите «Обновить узлы»")
    }

    private fun works(): Boolean =
        runCatching { NodeProber.httpThroughProxy(SingboxConfig.SOCKS_PORT, 6000) }.getOrNull() != null

    /** Blocks while the node is healthy: returns after two failed checks or if sing-box exits. */
    private fun watch(proc: Process) {
        var misses = 0
        while (!stopping && misses < 2) {
            if (proc.waitFor(20, TimeUnit.SECONDS)) return
            misses = if (works()) 0 else misses + 1
        }
    }

    /** Opens the TUN and starts the forwarder once; later node switches reuse both. */
    @Synchronized
    private fun openTunnel(): Boolean {
        if (stopping) return false
        if (fd != null) return true
        // Our own app (and so sing-box) stays outside the VPN to avoid a traffic loop.
        val tun = Builder()
            .setSession("Ghosty")
            .addAddress("172.19.0.2", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
            .addDisallowedApplication(packageName)
            .establish() ?: throw RuntimeException("Android не дал создать VPN-интерфейс")
        fd = tun
        HevLoader.ensureLoaded()
        val hevCfg = CoreLauncher.writeHevConfig(this, SingboxConfig.SOCKS_PORT)
        if (!TProxyService.TProxyStartService(hevCfg.absolutePath, tun.fd)) {
            throw RuntimeException("Не запустился hev-socks5-tunnel")
        }
        return true
    }

    /** Releases everything once. [error] stays on screen instead of being replaced by "off". */
    @Synchronized
    private fun shutdown(error: String?) {
        if (!stopping) {
            stopping = true
            runCatching { TProxyService.TProxyStopService() }
            runCatching { process?.destroy() }
            process = null
            runCatching { fd?.close() }
            fd = null
            active = false
            report(false, error)
        }
        stopSelf()
    }

    override fun onRevoke() {
        shutdown(null)
    }

    override fun onDestroy() {
        shutdown(null)
        scope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    companion object {
        const val ACTION_STOP = "com.ghosty.bypass.STOP"

        /** True while connecting or connected. */
        @Volatile
        var active: Boolean = false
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
