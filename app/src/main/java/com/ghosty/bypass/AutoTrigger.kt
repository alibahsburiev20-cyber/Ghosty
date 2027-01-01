package com.ghosty.bypass

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import androidx.core.content.ContextCompat
import com.ghosty.bypass.core.RestrictionDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Auto-enables the VPN when the device connects to a network that restricts or
 * throttles access. It listens for network changes; on a new connection it probes
 * directly (no proxy) and, if a restriction is found, starts GhostyVpnService.
 *
 * Consent is required: if the user has never granted the VPN dialog, auto-start is
 * skipped (the system will not let a VPN start without consent). Once granted, the
 * VPN can be auto-started without re-prompting.
 */
class AutoTrigger(private val context: Context) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var manager: ConnectivityManager? = null
    private var cooldownUntil = 0L

    fun start() {
        if (manager != null) return
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        manager = cm
        val request = NetworkRequest.Builder().build()
        val netCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                // Small debounce so a flapping link doesn't trigger repeated checks.
                job?.cancel()
                job = scope.launch {
                    delay(1500)
                    maybeTrigger(network)
                }
            }
        }
        callback = netCallback
        runCatching { cm.registerNetworkCallback(request, netCallback) }
    }

    fun stop() {
        callback?.let { runCatching { manager?.unregisterNetworkCallback(it) } }
        callback = null
        manager = null
        job?.cancel()
        scope.cancel()
    }

    private suspend fun maybeTrigger(network: Network) {
        val prefs = Prefs(context)
        if (!prefs.autoTrigger) return
        if (GhostyVpnService.active) return
        // Cooldown so we don't restart on every detection.
        if (System.currentTimeMillis() < cooldownUntil) return

        val restriction = RestrictionDetector.detect()
        if (restriction == RestrictionDetector.Restriction.NONE) return

        // Consent gate: if the VPN dialog has not been granted, we cannot auto-start.
        if (android.net.VpnService.prepare(context) != null) return

        cooldownUntil = System.currentTimeMillis() + 60_000
        startVpn()
    }

    private fun startVpn() {
        // Foreground service so Android allows starting the VPN from the background.
        val intent = Intent(context, GhostyVpnService::class.java)
        runCatching { ContextCompat.startForegroundService(context, intent) }
    }
}
