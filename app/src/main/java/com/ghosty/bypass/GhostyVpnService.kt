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
import hev.htproxy.TProxyService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.File

/**
 * System-wide tunnel — fast parallel connect.
 *
 * Flow:
 *  1. [NodeProber] probes ALL nodes concurrently by spawning short-lived
 *     sing-box processes (each on its own SOCKS5 port + its own config file)
 *     and issuing a real SOCKS5 CONNECT through them. The first node that
 *     actually carries traffic wins. This needs NO TUN interface, so the VPN
 *     never flickers on/off while probing.
 *  2. Once a working node is found, [establishTunnel] creates the TUN interface
 *     (the ONLY way to get a TUN on non-root Android) and hev-socks5-tunnel
 *     (native .so, loaded in-process) bridges the TUN fd to sing-box's SOCKS5
 *     inbound via JNI — no subprocess, no fd-inheritance problems.
 *  3. sing-box runs as a subprocess with a local SOCKS5 inbound carrying the
 *     winner's proxy outbound; it never creates a TUN itself.
 *
 * If the active node later fails (sing-box exits), it re-probes for another
 * working node so a single dead config never kills the tunnel.
 *
 * On Android 14+ the service declares foregroundServiceType "specialUse" and
 * startForeground() is called with that type so it does not throw
 * MissingForegroundServiceTypeException. Heavy work runs off the main thread.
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
            .setContentText("Подключение…")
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
        val allConfigs = loadConfigs(prefs)
        if (allConfigs.isEmpty()) {
            report(false, "Список узлов пуст — нажмите «Обновить узлы»")
            stopSelf()
            return START_NOT_STICKY
        }
        val antiDpi = AntiDpiProvider.get(prefs.antiDpiMode)

        // Heavy work — probe nodes in parallel, download cores, launch sing-box.
        scope.launch {
            try {
                report(false, "Проверка узлов…")

                // 1. Probe all nodes in parallel. Returns the first working node.
                val winner = NodeProber.probeAll(this@GhostyVpnService, allConfigs, antiDpi)
                if (winner == null) {
                    report(false, "Нет доступных узлов — обновите список")
                    stopSelf()
                    return@launch
                }

                // 2. A working node is found — now bring up the VPN interface.
                val tun = try {
                    establishTunnel() ?: throw RuntimeException("Не удалось создать VPN-интерфейс")
                } catch (e: Exception) {
                    e.printStackTrace()
                    report(false, "Ошибка VPN: ${e.message}")
                    stopSelf()
                    return@launch
                }
                fd = tun

                // 3. Load the hev native bridge, then run sing-box + hev for the winner.
                HevLoader.ensureLoaded()
                runNode(winner, antiDpi, tun)
                // runNode blocks until sing-box exits (node failed). Re-probe for a new node.
                if (stopping) return@launch
                if (!reconnect(allConfigs, antiDpi, tun, winner)) {
                    report(false, "Все узлы недоступны — обновите список")
                    stopSelf()
                }
            } catch (e: Exception) {
                // CancellationException (e.g. when the scope is cancelled on
                // teardown) is normal shutdown, not a real error — do not show
                // it as "Ошибка: job" and do not force-stop the service.
                if (e is kotlinx.coroutines.CancellationException) {
                    return@launch
                }
                e.printStackTrace()
                report(false, e.message ?: "Ошибка загрузки ядра")
                stopSelf()
            }
        }
        return START_STICKY
    }

    /**
     * Re-probes [allConfigs] excluding [dead], then runs the new winner on the
     * existing [tun]. Returns true if a working node was found and took over;
     * false if every node failed (caller should stop).
     */
    private suspend fun reconnect(
        allConfigs: List<ProxyConfig>,
        antiDpi: com.ghosty.bypass.core.AntiDpiSettings,
        tun: ParcelFileDescriptor,
        dead: ProxyConfig
    ): Boolean {
        // A successful probe does not guarantee that the native TUN bridge can
        // start. Keep excluding failed nodes and continue until one stays up
        // or every candidate has been attempted.
        val excluded = mutableSetOf(dead.id)
        while (!stopping) {
            val candidates = allConfigs.filter { it.id !in excluded }
            if (candidates.isEmpty()) return false

            report(false, "Проверка оставшихся узлов…")
            val next = NodeProber.probeAll(this, candidates, antiDpi) ?: return false
            excluded.add(next.id)

            runCatching { process?.destroy() }
            runCatching {
                if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService()
            }

            // runNode blocks while the tunnel is healthy. If it returns, that
            // node failed during startup or later died; try another one.
            runNode(next, antiDpi, tun)
        }
        return false
    }

    /**
     * Launches sing-box for [config] (SOCKS5 on [SOCKS_PORT]) and starts the hev
     * forwarder, then blocks until sing-box exits.
     *
     * When healthy, sing-box stays alive and this blocks indefinitely in
     * [Process.waitFor]; [onDestroy] cancels the coroutine and destroys the
     * process to unblock it. If sing-box exits on its own the node failed and
     * the caller re-probes.
     */
    private fun runNode(
        config: ProxyConfig,
        antiDpi: com.ghosty.bypass.core.AntiDpiSettings,
        tun: ParcelFileDescriptor
    ): Boolean {
        val bin = CoreLauncher.prepare(this)
        val cfg = CoreLauncher.writeConfig(this, config, antiDpi, com.ghosty.bypass.core.SingboxConfig.SOCKS_PORT)
        // Redirect stdout/stderr to a file — otherwise sing-box blocks once the
        // OS pipe buffer fills, silently killing the tunnel. The log helps
        // diagnose outbound failures.
        val logFile = File(filesDir, "singbox.log")
        val proc = try {
            ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
                .directory(filesDir)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
        } catch (e: Exception) {
            e.printStackTrace()
            report(false, "Не удалось запустить ядро: ${e.message}")
            return false
        }
        process = proc

        // Wait for the SOCKS5 listener to come up instead of a fixed sleep.
        if (!com.ghosty.bypass.core.Socks5Probe.waitForPort(
            "127.0.0.1", com.ghosty.bypass.core.SingboxConfig.SOCKS_PORT, 5000
        )) {
            runCatching { proc.destroy() }
            report(false, "Ядро не запустилось — переключение на следующий узел")
            return false
        }

        val hevCfg = CoreLauncher.writeHevConfig(this, com.ghosty.bypass.core.SingboxConfig.SOCKS_PORT)
        val started = TProxyService.TProxyStartService(hevCfg.absolutePath, tun.fd)
        if (!started) {
            runCatching { proc.destroy() }
            return false
        }
        report(true, null)

        val exit = try {
            proc.waitFor()
        } catch (e: Exception) {
            // InterruptedException or teardown — treat as a normal exit so we
            // rotate rather than surfacing a raw error.
            -1
        }
        report(false, "Ядро вышло (code=$exit) — переключение на следующий узел")
        return false
    }

    private fun loadConfigs(prefs: Prefs): List<ProxyConfig> {
        // Prefer a user subscription; otherwise fall back to the bundled list.
        val raw = prefs.subscriptionRaw
            ?: readBundledSubscription()
        return SubscriptionParser.parse(raw ?: "")
    }

    private fun readBundledSubscription(): String? = try {
        assets.open("nodes.txt").bufferedReader().use { it.readText() }
    } catch (e: Exception) {
        null
    }

    private fun establishTunnel(): ParcelFileDescriptor? {
        // Exclude our own app from the VPN: otherwise sing-box's own traffic
        // loops back into the TUN, never reaching the proxy (a traffic loop).
        val selfPkg = packageName
        return Builder()
            .setSession("Ghosty")
            .addAddress("172.19.0.2", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setMtu(1500)
            .addDisallowedApplication(selfPkg)
            .establish()
    }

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
