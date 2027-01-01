package com.ghosty.bypass

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

/**
 * Schedules the periodic [ServerRefreshWorker] that keeps the working-server list fresh
 * in the background. WorkManager guarantees it runs on a schedule and reschedules it
 * after process death / reboots (when constraints allow).
 */
object ServerRefreshScheduler {
    private const val WORK_NAME = "ghosty-server-refresh"

    fun schedule(context: Context) {
        val request = PeriodicWorkRequestBuilder<ServerRefreshWorker>(
            repeatInterval = 30, TimeUnit.MINUTES
        ).setConstraints(
            androidx.work.Constraints.Builder()
                .setRequiresNetworkType(androidx.work.NetworkType.CONNECTED)
                .build()
        ).build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request
        )
    }
}
