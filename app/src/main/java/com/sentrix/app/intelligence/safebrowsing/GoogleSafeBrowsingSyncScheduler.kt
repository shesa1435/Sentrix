package com.sentrix.app.intelligence.safebrowsing

import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequest
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.PeriodicWorkRequest
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import java.util.concurrent.TimeUnit

data class GoogleSafeBrowsingSyncSnapshot(
    val status: GoogleSafeBrowsingStatusSnapshot,
    val isManualSyncQueuedOrRunning: Boolean,
    val isPeriodicSyncRunning: Boolean
) {
    val isSyncInProgress: Boolean
        get() = isManualSyncQueuedOrRunning || isPeriodicSyncRunning
}

/**
 * Coordinates consent-gated WorkManager periodic and manual synchronization for
 * Google Safe Browsing v5 Real-Time Mode hash lists.
 */
class GoogleSafeBrowsingSyncScheduler(
    private val workManager: WorkManager,
    private val store: GoogleSafeBrowsingStore,
    private val config: GoogleSafeBrowsingConfig
) {
    fun syncScheduleWithConsent() {
        val current = store.currentStatus()
        if (current.enabledByUser && config.isApiKeyConfigured) {
            workManager.enqueueUniquePeriodicWork(
                PERIODIC_WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                buildPeriodicSyncRequest()
            )
        } else {
            workManager.cancelUniqueWork(PERIODIC_WORK_NAME)
            workManager.cancelUniqueWork(MANUAL_WORK_NAME)
        }
    }

    fun setUserEnabled(enabled: Boolean) {
        store.setUserEnabled(enabled)
        if (!enabled) {
            store.clearPrefixCache()
        }
        syncScheduleWithConsent()
    }

    fun triggerManualSync() {
        val current = store.currentStatus()
        if (!current.enabledByUser || !config.isApiKeyConfigured) {
            return
        }
        workManager.enqueueUniqueWork(
            MANUAL_WORK_NAME,
            ExistingWorkPolicy.KEEP,
            buildManualSyncRequest()
        )
    }

    fun observeState(): Flow<GoogleSafeBrowsingSyncSnapshot> = combine(
        workManager.getWorkInfosForUniqueWorkFlow(MANUAL_WORK_NAME),
        workManager.getWorkInfosForUniqueWorkFlow(PERIODIC_WORK_NAME),
        store.status
    ) { manualInfos, periodicInfos, status ->
        val manualActive = manualInfos.any {
            it.state == WorkInfo.State.ENQUEUED ||
                it.state == WorkInfo.State.RUNNING ||
                it.state == WorkInfo.State.BLOCKED
        }
        val periodicRunning = periodicInfos.any { it.state == WorkInfo.State.RUNNING }
        GoogleSafeBrowsingSyncSnapshot(
            status = status,
            isManualSyncQueuedOrRunning = manualActive,
            isPeriodicSyncRunning = periodicRunning
        )
    }

    companion object {
        const val PERIODIC_WORK_NAME = "sentrix_google_safe_browsing_periodic_sync"
        const val MANUAL_WORK_NAME = "sentrix_google_safe_browsing_manual_sync"
        const val TAG_PERIODIC_SYNC = "gsb_hashlist_periodic"
        const val TAG_MANUAL_SYNC = "gsb_hashlist_manual"
        const val PERIODIC_INTERVAL_HOURS = 12L
        const val PERIODIC_FLEX_HOURS = 2L
        const val BACKOFF_DELAY_SECONDS = 30L

        fun defaultNetworkConstraints(): Constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()

        fun buildPeriodicSyncRequest(): PeriodicWorkRequest =
            PeriodicWorkRequestBuilder<GoogleSafeBrowsingSyncWorker>(
                PERIODIC_INTERVAL_HOURS,
                TimeUnit.HOURS,
                PERIODIC_FLEX_HOURS,
                TimeUnit.HOURS
            )
                .setConstraints(defaultNetworkConstraints())
                .setBackoffCriteria(
                    BackoffPolicy.EXPONENTIAL,
                    BACKOFF_DELAY_SECONDS,
                    TimeUnit.SECONDS
                )
                .addTag(TAG_PERIODIC_SYNC)
                .build()

        fun buildManualSyncRequest(): OneTimeWorkRequest =
            OneTimeWorkRequestBuilder<GoogleSafeBrowsingSyncWorker>()
                .setConstraints(defaultNetworkConstraints())
                .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
                .setBackoffCriteria(
                    BackoffPolicy.EXPONENTIAL,
                    BACKOFF_DELAY_SECONDS,
                    TimeUnit.SECONDS
                )
                .addTag(TAG_MANUAL_SYNC)
                .build()
    }
}
