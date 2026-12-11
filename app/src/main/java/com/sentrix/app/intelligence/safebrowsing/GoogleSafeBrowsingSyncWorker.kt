package com.sentrix.app.intelligence.safebrowsing

import android.content.Context
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import kotlinx.coroutines.CancellationException

/**
 * Background WorkManager worker that synchronizes Google Safe Browsing v5 Real-Time Mode
 * hash lists (`gc-32b` and threat prefix lists) when user consent is active and an API key
 * is configured.
 */
@HiltWorker
class GoogleSafeBrowsingSyncWorker @AssistedInject constructor(
    @Assisted appContext: Context,
    @Assisted workerParams: WorkerParameters,
    private val client: GoogleSafeBrowsingClient,
    private val store: GoogleSafeBrowsingStore,
    private val config: GoogleSafeBrowsingConfig
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val status = store.currentStatus()
        if (!status.enabledByUser || !config.isApiKeyConfigured) {
            return Result.success(
                workDataOf(KEY_DIAGNOSTIC to "Google Safe Browsing sync skipped (disabled or unconfigured).")
            )
        }

        return try {
            val succeeded = client.syncHashLists(force = false)
            if (succeeded) {
                val updated = store.currentStatus()
                Result.success(
                    workDataOf(
                        KEY_GLOBAL_CACHE_COUNT to updated.globalCacheEntriesCount,
                        KEY_THREAT_LIST_COUNT to updated.threatListEntriesCount
                    )
                )
            } else if (runAttemptCount < MAX_RETRY_ATTEMPTS) {
                Result.retry()
            } else {
                val diagnostic = store.currentStatus().lastErrorSummary
                    ?: "Google Safe Browsing hash list sync failed."
                Result.failure(workDataOf(KEY_DIAGNOSTIC to diagnostic))
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Throwable) {
            if (runAttemptCount < MAX_RETRY_ATTEMPTS) {
                Result.retry()
            } else {
                Result.failure(
                    workDataOf(KEY_DIAGNOSTIC to "Google Safe Browsing hash list sync failed.")
                )
            }
        }
    }

    companion object {
        const val MAX_RETRY_ATTEMPTS = 3
        const val KEY_GLOBAL_CACHE_COUNT = "gsb_global_cache_count"
        const val KEY_THREAT_LIST_COUNT = "gsb_threat_list_count"
        const val KEY_DIAGNOSTIC = "gsb_diagnostic"
    }
}
