package com.sentrix.app.intelligence.feed

import android.content.Context
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject
import kotlinx.coroutines.CancellationException

@HiltWorker
class PhishingFeedSyncWorker @AssistedInject constructor(
    @Assisted appContext: Context,
    @Assisted workerParams: WorkerParameters,
    private val orchestrator: PhishingFeedSyncOrchestrator
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        return try {
            val outcome = orchestrator.syncFeeds()
            mapOutcomeToResult(outcome = outcome, runAttemptCount = runAttemptCount)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (throwable: Throwable) {
            if (runAttemptCount < MAX_RETRY_ATTEMPTS) {
                Result.retry()
            } else {
                Result.failure(
                    workDataOf(
                        KEY_DIAGNOSTIC to (throwable.message ?: "Feed synchronization worker failed.")
                    )
                )
            }
        }
    }

    companion object {
        const val MAX_RETRY_ATTEMPTS = 3
        const val KEY_ACTIVE_RECORDS = "active_records"
        const val KEY_DIAGNOSTIC = "diagnostic"

        fun mapOutcomeToResult(
            outcome: FeedSyncOutcome,
            runAttemptCount: Int
        ): Result = when (outcome) {
            is FeedSyncOutcome.Success -> Result.success(
                workDataOf(KEY_ACTIVE_RECORDS to outcome.totalActiveRecords)
            )

            is FeedSyncOutcome.PartialSuccess -> Result.success(
                workDataOf(
                    KEY_ACTIVE_RECORDS to outcome.totalActiveRecords,
                    KEY_DIAGNOSTIC to outcome.warning
                )
            )

            is FeedSyncOutcome.RetryableFailure -> {
                if (runAttemptCount < MAX_RETRY_ATTEMPTS) {
                    Result.retry()
                } else {
                    Result.failure(workDataOf(KEY_DIAGNOSTIC to outcome.reason))
                }
            }

            is FeedSyncOutcome.PermanentFailure -> {
                Result.failure(workDataOf(KEY_DIAGNOSTIC to outcome.reason))
            }
        }
    }
}
