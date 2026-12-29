package com.ghosty.bypass

import android.content.Context
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.Socks5Probe
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.util.concurrent.atomic.AtomicInteger

/**
 * Probes many proxy nodes in parallel and returns the first one that actually
 * carries traffic, so connecting is fast instead of walking nodes one-by-one.
 *
 * Each node is tested by spawning a throwaway sing-box process whose SOCKS5
 * inbound listens on a unique local port, then issuing a real SOCKS5 CONNECT
 * through it to a known target. The first node to succeed wins; all other probe
 * processes are killed immediately. Probing needs no TUN interface, so the VPN
 * only comes up after a working node is confirmed — the "VPN turns on then
 * drops" failure mode is eliminated.
 *
 * Uses a standalone [SupervisorJob] scope (not [kotlinx.coroutines.coroutineScope])
 * so that cancelling the remaining probes never throws a CancellationException
 * back to the caller — that was the source of the "Ошибка: job" failure.
 */
object NodeProber {

    private val portCursor = AtomicInteger(20000)

    private fun nextPort(): Int = portCursor.getAndIncrement().coerceIn(20000, 60000)

    /**
     * Probes [configs] concurrently (at most [maxConcurrent] sing-box processes
     * at once) and returns the first working [ProxyConfig], or null if none
     * succeed within [totalTimeoutMs].
     */
    suspend fun probeAll(
        context: Context,
        configs: List<ProxyConfig>,
        antiDpi: AntiDpiSettings,
        maxConcurrent: Int = 32,
        targetHost: String = "1.1.1.1",
        targetPort: Int = 80,
        perNodeTimeoutMs: Long = 2500,
        totalTimeoutMs: Long = 12000
    ): ProxyConfig? {
        // Standalone SupervisorJob scope: cancelling children here is clean and
        // does NOT propagate a CancellationException to the caller.
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val semaphore = Semaphore(maxConcurrent)
        val winner = MutableStateFlow<ProxyConfig?>(null)

        val jobs = configs.map { config ->
            scope.launch {
                semaphore.acquire()
                try {
                    if (winner.value != null) return@launch
                    val latency = probeNode(
                        context, config, antiDpi, nextPort(),
                        targetHost, targetPort, perNodeTimeoutMs
                    )
                    if (latency != null) {
                        winner.compareAndSet(null, config)
                    }
                } finally {
                    semaphore.release()
                }
            }
        }

        val best = try {
            withTimeoutOrNull(totalTimeoutMs) {
                winner.first { it != null }
            }
        } finally {
            // Cancel remaining probes + scope cleanly. SupervisorJob means this
            // never throws back into the caller.
            jobs.forEach { it.cancel() }
            scope.cancel()
        }
        return best
    }

    /**
     * Spawns a short-lived sing-box for [config] on [socksPort], waits for its
     * SOCKS5 listener, and probes it. Returns latency in ms or null. The sing-box
     * process is always destroyed before returning.
     */
    private suspend fun probeNode(
        context: Context,
        config: ProxyConfig,
        antiDpi: AntiDpiSettings,
        socksPort: Int,
        targetHost: String,
        targetPort: Int,
        timeoutMs: Long
    ): Long? = withContext(Dispatchers.IO) {
        val bin = CoreLauncher.prepare(context)
        // Unique config + log files per probe so parallel sing-box processes
        // never read/write the same files (that race made every probe fail).
        val cfg = CoreLauncher.writeConfig(context, config, antiDpi, socksPort, "probe-$socksPort.json")
        val logFile = File(context.filesDir, "probe-$socksPort.log")
        val proc = try {
            ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
                .directory(context.filesDir)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
        } catch (e: Exception) {
            return@withContext null
        }
        try {
            if (!Socks5Probe.waitForPort("127.0.0.1", socksPort, 1500)) {
                return@withContext null
            }
            Socks5Probe.probe("127.0.0.1", socksPort, targetHost, targetPort, timeoutMs)
        } finally {
            runCatching { proc.destroy() }
            runCatching { proc.waitFor(1, java.util.concurrent.TimeUnit.SECONDS) }
        }
    }
}
