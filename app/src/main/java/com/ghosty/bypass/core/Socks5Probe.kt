package com.ghosty.bypass.core

import java.net.InetSocketAddress
import java.net.Socket

/**
 * Minimal SOCKS5 client used to test whether a node actually carries traffic.
 *
 * It performs the SOCKS5 handshake (no-auth) against a local SOCKS5 inbound and
 * issues a CONNECT to a known target (e.g. 1.1.1.1:80). If sing-box can reach
 * the target through the selected node, the CONNECT succeeds and we return the
 * round-trip latency in milliseconds. Any failure (refused, timeout, bad reply)
 * returns null, meaning the node is dead for this target.
 *
 * Pure Kotlin / java.net — no Android dependency, so it is unit-testable on the
 * JVM against a local SOCKS5 server. Uses DataInputStream.readFully instead of
 * InputStream.readNBytes (only available from API 33) so it runs on minSdk 24.
 */
object Socks5Probe {

    /**
     * Probes the SOCKS5 server at [host]:[port] by CONNECTing to
     * [targetHost]:[targetPort]. Returns latency in ms, or null on failure.
     */
    fun probe(
        host: String,
        port: Int,
        targetHost: String,
        targetPort: Int,
        timeoutMs: Long = 4000
    ): Long? {
        val start = System.nanoTime()
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(host, port), timeoutMs.toInt())
            socket.soTimeout = timeoutMs.toInt()
            val out = socket.getOutputStream()
            val din = java.io.DataInputStream(socket.getInputStream())

            // 1. Greeting: VER=5, 1 method, method 0 (no auth).
            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            val greeting = ByteArray(2)
            din.readFully(greeting)
            if (greeting[0].toInt() != 5) return null
            if (greeting[1].toInt() != 0) return null // server demands auth we cannot provide

            // 2. CONNECT request for an IPv4 target.
            val req = ByteArray(4 + 4 + 2)
            req[0] = 5              // VER
            req[1] = 1              // CMD = CONNECT
            req[2] = 0              // RSV
            req[3] = 1              // ATYP = IPv4 (1 = IPv4; 3 = domain name)
            val ip = java.net.InetAddress.getByName(targetHost).address
            System.arraycopy(ip, 0, req, 4, 4)
            req[8] = (targetPort ushr 8).toByte()
            req[9] = (targetPort and 0xff).toByte()
            out.write(req)
            out.flush()

            // 3. Reply: VER, REP, RSV, ATYP + bound addr/port.
            val rep = ByteArray(4)
            din.readFully(rep)
            if (rep[0].toInt() != 5) return null
            if (rep[1].toInt() != 0) return null // SOCKS error code
            return (System.nanoTime() - start) / 1_000_000
        } catch (e: Exception) {
            return null
        } finally {
            runCatching { socket.close() }
        }
    }

    /**
     * Waits until a TCP port on [host] is accepting connections, polling at
     * [intervalMs]. Returns true once open, false on timeout. Used to wait for
     * sing-box's SOCKS5 listener to come up before probing it.
     */
    fun waitForPort(host: String, port: Int, timeoutMs: Long = 3000, intervalMs: Long = 100): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val socket = Socket()
            try {
                socket.connect(InetSocketAddress(host, port), intervalMs.toInt())
                return true
            } catch (e: Exception) {
                // not yet listening — retry
            } finally {
                runCatching { socket.close() }
            }
            try { Thread.sleep(intervalMs) } catch (e: Exception) { /* ignore */ }
        }
        return false
    }
}
