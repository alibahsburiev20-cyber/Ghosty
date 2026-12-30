package com.ghosty.bypass

import android.content.Context
import com.ghosty.bypass.core.AntiDpiSettings
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.Socks5Probe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.DataInputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger

/** Real sing-box outbound probes. */
object NodeProber {
    @Volatile
    var lastProbeTimedOut: Boolean = false
        private set

    private const val CHECK_HOST = "www.gstatic.com"

    private val portCursor = AtomicInteger(20000)
    private fun nextPort(): Int = 20000 + ((portCursor.getAndIncrement() - 20000) % 40000)

    /** Test every candidate and return all that pass, sorted by measured latency. */
    suspend fun probeWorking(
        context: Context,
        configs: List<ProxyConfig>,
        antiDpi: AntiDpiSettings,
        maxConcurrent: Int = 12,
        perNodeTimeoutMs: Long = 5000,
        totalTimeoutMs: Long = 300000
    ): List<ProxyConfig> {
        if (configs.isEmpty()) return emptyList()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val semaphore = Semaphore(maxConcurrent)
        val passed = Collections.synchronizedList(mutableListOf<Pair<Long, ProxyConfig>>())
        val jobs = configs.map { config ->
            scope.launch {
                semaphore.acquire()
                try {
                    val latency = probeNode(context, config, antiDpi, nextPort(), perNodeTimeoutMs)
                    if (latency != null) passed.add(latency to config)
                } finally {
                    semaphore.release()
                }
            }
        }
        val completed = try {
            withTimeoutOrNull(totalTimeoutMs) {
                jobs.joinAll()
                true
            } ?: false
        } finally {
            jobs.forEach { it.cancel() }
            scope.cancel()
        }
        lastProbeTimedOut = !completed
        return synchronized(passed) { passed.sortedBy { it.first }.map { it.second } }
    }

    /** Fast connection path: stop when the first working node is found. */
    suspend fun probeAll(
        context: Context,
        configs: List<ProxyConfig>,
        antiDpi: AntiDpiSettings,
        maxConcurrent: Int = 8,
        perNodeTimeoutMs: Long = 5000,
        totalTimeoutMs: Long = 60000
    ): ProxyConfig? {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val semaphore = Semaphore(maxConcurrent)
        val winner = MutableStateFlow<ProxyConfig?>(null)
        val jobs = configs.map { config ->
            scope.launch {
                semaphore.acquire()
                try {
                    if (winner.value != null) return@launch
                    val latency = probeNode(context, config, antiDpi, nextPort(), perNodeTimeoutMs)
                    if (latency != null) winner.compareAndSet(null, config)
                } finally {
                    semaphore.release()
                }
            }
        }
        val best = try {
            withTimeoutOrNull(totalTimeoutMs) { winner.first { it != null } }
        } finally {
            jobs.forEach { it.cancel() }
            scope.cancel()
        }
        return best
    }

    private suspend fun probeNode(
        context: Context,
        config: ProxyConfig,
        antiDpi: AntiDpiSettings,
        socksPort: Int,
        timeoutMs: Long
    ): Long? = withContext(Dispatchers.IO) {
        val cfgName = "probe-$socksPort.json"
        val logFile = File(context.filesDir, "probe-$socksPort.log")
        var proc: Process? = null
        try {
            val bin = CoreLauncher.prepare(context)
            val cfg = CoreLauncher.writeConfig(context, config, antiDpi, socksPort, cfgName)
            val started = ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
                .directory(context.filesDir)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
            proc = started
            if (!Socks5Probe.waitForPort("127.0.0.1", socksPort, 1500)) null
            else httpThroughProxy(socksPort, timeoutMs)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // An uncaught exception inside launch would kill the whole app.
            e.printStackTrace()
            null
        } finally {
            proc?.let { p ->
                runCatching { p.destroy() }
                runCatching { p.waitFor(1, java.util.concurrent.TimeUnit.SECONDS) }
            }
            File(context.filesDir, cfgName).delete()
            logFile.delete()
        }
    }

    /**
     * Loads a tiny page through the SOCKS5 inbound and returns the time it took, or null.
     * A successful CONNECT reply alone proves nothing: sing-box sends it before it dials
     * the node, because it has to read the first bytes in order to sniff them.
     */
    private fun httpThroughProxy(socksPort: Int, timeoutMs: Long): Long? {
        val start = System.nanoTime()
        return Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 1000)
            socket.soTimeout = timeoutMs.toInt()
            val out = socket.getOutputStream()
            val input = DataInputStream(socket.getInputStream())

            out.write(byteArrayOf(5, 1, 0))
            if (input.readUnsignedByte() != 5 || input.readUnsignedByte() != 0) return null

            val name = CHECK_HOST.toByteArray()
            out.write(byteArrayOf(5, 1, 0, 3, name.size.toByte()) + name + byteArrayOf(0, 80))
            val head = ByteArray(4)
            input.readFully(head)
            if (head[1].toInt() != 0) return null
            val addressLength = when (head[3].toInt()) {
                1 -> 4
                4 -> 16
                3 -> input.readUnsignedByte()
                else -> return null
            }
            input.readFully(ByteArray(addressLength + 2))

            out.write("GET /generate_204 HTTP/1.1\r\nHost: $CHECK_HOST\r\nConnection: close\r\n\r\n".toByteArray())
            out.flush()
            val status = ByteArray(12)
            input.readFully(status)
            if (String(status) == "HTTP/1.1 204") (System.nanoTime() - start) / 1_000_000 else null
        }
    }
}
