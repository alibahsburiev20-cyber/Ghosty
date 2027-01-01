package com.ghosty.bypass

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.ghosty.bypass.core.PrivacyLevel
import com.ghosty.bypass.core.SubscriptionParser

/**
 * Periodic background worker that refreshes the working-server list even when the app
 * is not in the foreground. It re-fetches the public subscriptions, re-probes them
 * (real sing-box checks, not just TCP), and saves the fresh working set — so fresh
 * servers are ready the moment the VPN is turned on.
 *
 * Runs on WorkManager's background executor; survives process death and is rescheduled
 * by the system. (When the phone is fully powered off nothing runs — that is a hardware
 * limit, not an app one.)
 */
class ServerRefreshWorker(
    context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result = try {
        val prefs = Prefs(applicationContext)
        var all = runCatching { SubscriptionManager.fetch() }.getOrDefault(emptyList())
        if (all.isEmpty()) {
            all = runCatching {
                val text = applicationContext.assets.open("nodes.txt")
                    .bufferedReader().use { it.readText() }
                SubscriptionParser.parse(text)
            }.getOrDefault(emptyList())
        }
        val found = NodeProber.probeWorking(
            applicationContext, all, PrivacyLevel.STANDARD, wanted = 30, totalTimeoutMs = 90_000
        ) { partial ->
            prefs.subscriptionRaw = partial.joinToString("\n") { it.raw }
        }
        prefs.subscriptionRaw = found.joinToString("\n") { it.raw }
        Result.success()
    } catch (e: Exception) {
        e.printStackTrace()
        // Retry later rather than dropping the refresh.
        Result.retry()
    }
}
