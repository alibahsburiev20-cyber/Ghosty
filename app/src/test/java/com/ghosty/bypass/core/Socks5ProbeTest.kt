package com.ghosty.bypass.core

import org.junit.Assert.*
import org.junit.Test
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class Socks5ProbeTest {

    /** Minimal SOCKS5 server that accepts no-auth and replies success to CONNECT. */
    private class FakeSocks5 : Runnable {
        val socket = ServerSocket(0)
        val port: Int = socket.localPort
        @Volatile var started = false
        @Volatile var observedAddressType: Int = -1
        private val ready = CountDownLatch(1)

        override fun run() {
            ready.countDown()
            started = true
            socket.use { ss ->
                ss.accept().use { s ->
                    val inp = s.getInputStream()
                    val out = s.getOutputStream()
                    val greeting = inp.readNBytes(3)
                    // reply: VER=5, METHOD=0 (no auth)
                    out.write(byteArrayOf(5, 0))
                    out.flush()
                    val req = inp.readNBytes(4)
                    if (req.size == 4) {
                        observedAddressType = req[3].toInt() and 0xff
                        val addressBytes = when (observedAddressType) {
                            1 -> 4
                            3 -> inp.read().takeIf { it >= 0 } ?: 0
                            4 -> 16
                            else -> 0
                        }
                        if (observedAddressType == 3) inp.readNBytes(addressBytes)
                        else if (addressBytes > 0) inp.readNBytes(addressBytes)
                        inp.readNBytes(2) // destination port
                    }
                    if (req.size == 4 && req[1].toInt() == 1) {
                        // success reply: VER, REP=0, RSV, ATYP=IPv4 + 0.0.0.0:0
                        out.write(byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                        out.flush()
                    }
                }
            }
        }

        fun awaitStart(ms: Long = 2000): Boolean = ready.await(ms, TimeUnit.MILLISECONDS)
    }

    @Test
    fun probeSucceedsThroughLocalSocks5() {
        val fake = FakeSocks5()
        Thread(fake).start()
        assertTrue("fake server did not start", fake.awaitStart())

        val latency = Socks5Probe.probe("127.0.0.1", fake.port, "1.1.1.1", 80, 2000)
        assertNotNull("probe should succeed through a working SOCKS5", latency)
        assertEquals("IPv4 targets must use SOCKS5 ATYP=1", 1, fake.observedAddressType)
        assertTrue("latency should be >= 0", latency!! >= 0)
    }

    @Test
    fun probeFailsOnClosedPort() {
        // Bind then close a port so nothing is listening.
        val ss = ServerSocket(0)
        val port = ss.localPort
        ss.close()
        val latency = Socks5Probe.probe("127.0.0.1", port, "1.1.1.1", 80, 500)
        assertNull("probe should fail when nothing listens", latency)
    }

    @Test
    fun waitForPortDetectsOpenPort() {
        val ss = ServerSocket(0)
        val port = ss.localPort
        val ok = Socks5Probe.waitForPort("127.0.0.1", port, 1000, 50)
        ss.close()
        assertTrue("waitForPort should see the open port", ok)
    }

    @Test
    fun waitForPortTimesOutOnClosedPort() {
        val ss = ServerSocket(0)
        val port = ss.localPort
        ss.close()
        val ok = Socks5Probe.waitForPort("127.0.0.1", port, 300, 50)
        assertFalse("waitForPort should time out on a closed port", ok)
    }
}
