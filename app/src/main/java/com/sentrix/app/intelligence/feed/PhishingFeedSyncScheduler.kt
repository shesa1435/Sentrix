package com.sentrix.app.intelligence.feed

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
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseStore
import com.sentrix.app.intelligence.local.PhishingDatabaseHealth
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import java.util.concurrent.TimeUnit

data class ThreatFeedSyncSnapshot(
    val metadata: FeedSyncMetadata,
    val databaseHealth: PhishingDatabaseHealth,
    val activeRecordCount: Int,
    val isManualSyncQueuedOrRunning: Boolean,
    val isPeriodicSyncRunning: Boolean,
    val feedConfiguration: PhishingFeedConfiguration
) {
    val isSyncInProgress: Boolean
        get() = isManualSyncQueuedOrRunning || isPeriodicSyncRunning
}

/**
 * Schedules background and manual phishing feed synchronization using WorkManager.
 *
 * Network policy:
 * - Uses [NetworkType.CONNECTED] so both Wi-Fi and mobile data connections are eligible.
 * - Uses [ExistingPeriodicWorkPolicy.KEEP] and [ExistingWorkPolicy.KEEP] to prevent
 *   duplicate or overlapping synchronization jobs.
 * - Uses exponential backoff (`30s` initial delay) for retryable transient failures.
 */
class PhishingFeedSyncScheduler(
    private val workManager: WorkManager,
    private val statusStore: ThreatFeedSyncStatusStore,
    private val databaseStore: LocalPhishingDatabaseStore,
    private val feedConfiguration: PhishingFeedConfiguration
) {
    fun ensurePeriodicSyncScheduled() {
        workManager.enqueueUniquePeriodicWork(
            PERIODIC_WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            buildPeriodicSyncRequest()
        )
    }

    fun triggerManualSync() {
        workManager.enqueueUniqueWork(
            MANUAL_WORK_NAME,
            ExistingWorkPolicy.KEEP,
            buildManualSyncRequest()
        )
    }

    fun observeSyncState(): Flow<ThreatFeedSyncSnapshot> = combine(
        workManager.getWorkInfosForUniqueWorkFlow(MANUAL_WORK_NAME),
        workManager.getWorkInfosForUniqueWorkFlow(PERIODIC_WORK_NAME),
        statusStore.metadata
    ) { manualInfos, periodicInfos, metadata ->
        val dbStatus = databaseStore.status()
        val manualActive = manualInfos.any {
            it.state == WorkInfo.State.ENQUEUED ||
                it.state == WorkInfo.State.RUNNING ||
                it.state == WorkInfo.State.BLOCKED
        }
        val periodicRunning = periodicInfos.any { it.state == WorkInfo.State.RUNNING }
        ThreatFeedSyncSnapshot(
            metadata = metadata,
            databaseHealth = dbStatus.health,
            activeRecordCount = dbStatus.activeRecordCount,
            isManualSyncQueuedOrRunning = manualActive,
            isPeriodicSyncRunning = periodicRunning,
            feedConfiguration = feedConfiguration
        )
    }

    companion object {
        const val PERIODIC_WORK_NAME = "sentrix_phishing_feed_periodic_sync"
        const val MANUAL_WORK_NAME = "sentrix_phishing_feed_manual_sync"
        const val TAG_PERIODIC_SYNC = "phishing_feed_periodic"
        const val TAG_MANUAL_SYNC = "phishing_feed_manual"
        const val PERIODIC_INTERVAL_HOURS = 12L
        const val PERIODIC_FLEX_HOURS = 2L
        const val BACKOFF_DELAY_SECONDS = 30L

        fun defaultNetworkConstraints(): Constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()

        fun buildPeriodicSyncRequest(): PeriodicWorkRequest =
            PeriodicWorkRequestBuilder<PhishingFeedSyncWorker>(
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
            OneTimeWorkRequestBuilder<PhishingFeedSyncWorker>()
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
