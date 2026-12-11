package com.sentrix.app.intelligence

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.work.Configuration
import androidx.work.ListenableWorker
import androidx.work.NetworkType
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import com.sentrix.app.intelligence.feed.FeedDownloadResult
import com.sentrix.app.intelligence.feed.FeedFetchRequest
import com.sentrix.app.intelligence.feed.PhishTankFeedParser
import com.sentrix.app.intelligence.feed.PhishingFeedConfiguration
import com.sentrix.app.intelligence.feed.PhishingFeedSyncOrchestrator
import com.sentrix.app.intelligence.feed.PhishingFeedSyncScheduler
import com.sentrix.app.intelligence.feed.PhishingFeedSyncWorker
import com.sentrix.app.intelligence.feed.PhishingFeedTransport
import com.sentrix.app.intelligence.feed.ThreatFeedSyncStatusStore
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseStore
import com.sentrix.app.intelligence.local.PhishingDatabaseHealth
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class PhishingFeedSyncWorkerTest {

    private lateinit var context: Context
    private lateinit var testDir: File

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        testDir = File(context.noBackupFilesDir, "threat_intel_worker_test")
        testDir.deleteRecursively()
        testDir.mkdirs()
    }

    @After
    fun tearDown() {
        testDir.deleteRecursively()
    }

    @Test
    fun workerRetriesOnTransientFailureAndSucceedsWhilePreservingDatabase() = runTest {
        val dbStore = LocalPhishingDatabaseStore(File(testDir, "phishing_intel.db"))
        val statusStore = ThreatFeedSyncStatusStore(testDir)
        val parser = PhishTankFeedParser(UrlNormalizer(PublicSuffixList.default()))

        var response: FeedDownloadResult = FeedDownloadResult.Downloaded(
            bytes = """
                [
                  {
                    "phish_id": 9001,
                    "url": "https://worker-phish.example.com/auth",
                    "submission_time": "2026-01-01T10:00:00Z",
                    "verified": "yes",
                    "verification_time": "2026-01-01T11:00:00Z",
                    "online": "yes"
                  }
                ]
            """.trimIndent().toByteArray(),
            isGzipped = false,
            eTag = "\"w1\""
        )

        val orchestrator = PhishingFeedSyncOrchestrator(
            transport = object : PhishingFeedTransport {
                override suspend fun fetch(request: FeedFetchRequest): FeedDownloadResult = response
            },
            parsers = listOf(parser),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration()
        )

        val workerFactory = object : WorkerFactory() {
            override fun createWorker(
                appContext: Context,
                workerClassName: String,
                workerParameters: WorkerParameters
            ): ListenableWorker = PhishingFeedSyncWorker(appContext, workerParameters, orchestrator)
        }

        val firstWorker = TestListenableWorkerBuilder<PhishingFeedSyncWorker>(context)
            .setWorkerFactory(workerFactory)
            .build()
        val firstResult = firstWorker.doWork()
        assertTrue(firstResult is ListenableWorker.Result.Success)
        assertEquals(PhishingDatabaseHealth.READY, dbStore.status().health)
        assertEquals(1, dbStore.status().activeRecordCount)

        // Rate limit / 509 -> Result.retry() and existing DB remains intact.
        response = FeedDownloadResult.RetryableFailure("HTTP 509", 509)
        val retryWorker = TestListenableWorkerBuilder<PhishingFeedSyncWorker>(context)
            .setWorkerFactory(workerFactory)
            .setRunAttemptCount(0)
            .build()
        assertEquals(ListenableWorker.Result.retry(), retryWorker.doWork())
        assertEquals(1, dbStore.status().activeRecordCount)

        // Exceeding max retry attempts -> Result.failure() and DB still preserved.
        val exhaustedWorker = TestListenableWorkerBuilder<PhishingFeedSyncWorker>(context)
            .setWorkerFactory(workerFactory)
            .setRunAttemptCount(PhishingFeedSyncWorker.MAX_RETRY_ATTEMPTS)
            .build()
        assertTrue(exhaustedWorker.doWork() is ListenableWorker.Result.Failure)
        assertEquals(1, dbStore.status().activeRecordCount)
    }

    @Test
    fun schedulerEnqueuesUniquePeriodicAndManualWorkWithConnectedNetworkPolicy() {
        val dbStore = LocalPhishingDatabaseStore(File(testDir, "phishing_intel.db"))
        val statusStore = ThreatFeedSyncStatusStore(testDir)
        val orchestrator = PhishingFeedSyncOrchestrator(
            transport = object : PhishingFeedTransport {
                override suspend fun fetch(request: FeedFetchRequest): FeedDownloadResult =
                    FeedDownloadResult.RetryableFailure("offline test")
            },
            parsers = emptyList(),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration()
        )

        val testConfig = Configuration.Builder()
            .setWorkerFactory(
                object : WorkerFactory() {
                    override fun createWorker(
                        appContext: Context,
                        workerClassName: String,
                        workerParameters: WorkerParameters
                    ): ListenableWorker =
                        PhishingFeedSyncWorker(appContext, workerParameters, orchestrator)
                }
            )
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, testConfig)
        val workManager = WorkManager.getInstance(context)

        val scheduler = PhishingFeedSyncScheduler(
            workManager = workManager,
            statusStore = statusStore,
            databaseStore = dbStore,
            feedConfiguration = PhishingFeedConfiguration()
        )

        scheduler.ensurePeriodicSyncScheduled()
        scheduler.ensurePeriodicSyncScheduled()
        val periodicInfos = workManager.getWorkInfosForUniqueWork(
            PhishingFeedSyncScheduler.PERIODIC_WORK_NAME
        ).get()
        assertEquals(1, periodicInfos.size)
        assertEquals(NetworkType.CONNECTED, periodicInfos.single().constraints.requiredNetworkType)

        scheduler.triggerManualSync()
        scheduler.triggerManualSync()
        val manualInfos = workManager.getWorkInfosForUniqueWork(
            PhishingFeedSyncScheduler.MANUAL_WORK_NAME
        ).get()
        assertEquals(1, manualInfos.size)
        assertEquals(NetworkType.CONNECTED, manualInfos.single().constraints.requiredNetworkType)
        assertTrue(
            manualInfos.single().state == WorkInfo.State.ENQUEUED ||
                manualInfos.single().state == WorkInfo.State.RUNNING ||
                manualInfos.single().state == WorkInfo.State.FAILED
        )
    }
}
