package com.ghosty.bypass

import android.content.Context
import com.ghosty.bypass.core.PrivacyLevel
import com.ghosty.bypass.core.ProxyConfig
import com.ghosty.bypass.core.Socks5Probe
import com.ghosty.bypass.core.VpnMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.DataInputStream
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/** Real sing-box outbound probes. */
object NodeProber {
    private const val CHECK_HOST = "www.gstatic.com"

    private val portCursor = AtomicInteger(20000)
    private fun nextPort(): Int = 20000 + ((portCursor.getAndIncrement() - 20000) % 40000)

    /**
     * Returns up to [wanted] working nodes, fastest first. [onFound] is called from a
     * background thread each time another node passes, so the UI does not wait for the end.
     */
    suspend fun probeWorking(
        context: Context,
        configs: List<ProxyConfig>,
        privacy: PrivacyLevel,
        wanted: Int = 30,
        totalTimeoutMs: Long = 90_000,
        onFound: (List<ProxyConfig>) -> Unit = {}
    ): List<ProxyConfig> {
        if (configs.isEmpty()) return emptyList()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        // A plain TCP connect is cheap and weeds out dead servers before sing-box is started.
        val reachability = Semaphore(80)
        val probes = Semaphore(16)
        val passed = mutableListOf<Pair<Long, ProxyConfig>>()
        fun sorted() = passed.sortedBy { it.first }.map { it.second }
        val enough = CompletableDeferred<Unit>()
        val jobs = configs.map { config ->
            scope.launch {
                if (!reachability.withPermit { tcpOpen(config) }) return@launch
                probes.withPermit {
                    if (enough.isCompleted) return@withPermit
                    val latency = probeNode(context, config, privacy, nextPort(), 5000) ?: return@withPermit
                    synchronized(passed) {
                        if (passed.size < wanted) {
                            passed.add(latency to config)
                            onFound(sorted())
                        }
                        if (passed.size >= wanted) enough.complete(Unit)
                    }
                }
            }
        }
        scope.launch {
            jobs.joinAll()
            enough.complete(Unit)
        }
        try {
            withTimeoutOrNull(totalTimeoutMs) { enough.await() }
        } finally {
            scope.cancel()
        }
        return synchronized(passed) { sorted() }
    }

    private fun tcpOpen(config: ProxyConfig): Boolean = runCatching {
        Socket().use { it.connect(InetSocketAddress(config.server, config.port), 2000) }
    }.isSuccess

    /**
     * Measures a single node's latency through the proxy (ms), or null if it is dead/slow.
     * Used by the background speed monitor to decide whether another candidate is faster
     * than the one currently in use.
     */
    suspend fun measureSpeed(
        context: Context,
        config: ProxyConfig,
        privacy: PrivacyLevel
    ): Long? = withContext(Dispatchers.IO) {
        val socksPort = nextPort()
        val cfgName = "speed-$socksPort.json"
        val logFile = File(context.filesDir, "speed-$socksPort.log")
        var proc: Process? = null
        try {
            val bin = CoreLauncher.prepare(context)
            val cfg = CoreLauncher.writeConfig(context, config, VpnMode.STANDARD, privacy, socksPort, cfgName)
            proc = ProcessBuilder(bin.absolutePath, "run", "-c", cfg.absolutePath)
                .directory(context.filesDir)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
            if (!Socks5Probe.waitForPort("127.0.0.1", socksPort, 1500)) null
            else httpThroughProxy(socksPort, 4000)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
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

    private suspend fun probeNode(
        context: Context,
        config: ProxyConfig,
        privacy: PrivacyLevel,
        socksPort: Int,
        timeoutMs: Long
    ): Long? = withContext(Dispatchers.IO) {
        val cfgName = "probe-$socksPort.json"
        val logFile = File(context.filesDir, "probe-$socksPort.log")
        var proc: Process? = null
        try {
            val bin = CoreLauncher.prepare(context)
            // Probe in STANDARD mode: a genuine "all traffic via proxy" check.
            val cfg = CoreLauncher.writeConfig(context, config, VpnMode.STANDARD, privacy, socksPort, cfgName)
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
    internal fun httpThroughProxy(socksPort: Int, timeoutMs: Long): Long? {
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
