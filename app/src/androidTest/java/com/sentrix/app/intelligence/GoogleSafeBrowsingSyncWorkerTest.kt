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
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingClient
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingConfig
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingHashListName
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingRiceDecoder
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingStore
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingSyncScheduler
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingSyncWorker
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingTransport
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingUrlExpressionGenerator
import com.sentrix.app.intelligence.safebrowsing.ParsedHashListUpdate
import com.sentrix.app.intelligence.safebrowsing.RiceDeltaEncoded32
import com.sentrix.app.intelligence.safebrowsing.SafeBrowsingHttpResult
import com.sentrix.app.intelligence.safebrowsing.SearchHashesResult
import com.sentrix.app.scanner.PublicSuffixList
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.ByteBuffer

@RunWith(AndroidJUnit4::class)
class GoogleSafeBrowsingSyncWorkerTest {

    private lateinit var context: Context
    private lateinit var testDir: File

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        testDir = File(context.noBackupFilesDir, "gsb_worker_test")
        testDir.deleteRecursively()
        testDir.mkdirs()
    }

    @After
    fun tearDown() {
        testDir.deleteRecursively()
    }

    @Test
    fun workerSkipsWhenDisabledAndRetriesOrSucceedsWhenEnabled() = runTest {
        val config = GoogleSafeBrowsingConfig(apiKey = "worker-test-key")
        val store = GoogleSafeBrowsingStore(testDir, config)
        val generator = GoogleSafeBrowsingUrlExpressionGenerator(PublicSuffixList.default())

        val prefixBytes = ByteBuffer.allocate(4).putInt(0x12345678).array()
        val checksum = GoogleSafeBrowsingRiceDecoder.computeListSha256Checksum(listOf(prefixBytes))
        var shouldSucceed = true
        var batchCalls = 0

        val transport = object : GoogleSafeBrowsingTransport {
            override suspend fun searchHashes(
                apiKey: String,
                hashPrefixesBase64Url: List<String>
            ): SafeBrowsingHttpResult<SearchHashesResult> =
                SafeBrowsingHttpResult.Success(SearchHashesResult(emptyList(), 300_000L))

            override suspend fun batchGetHashLists(
                apiKey: String,
                listNames: List<GoogleSafeBrowsingHashListName>,
                versionsByName: Map<GoogleSafeBrowsingHashListName, ByteArray>,
                maxUpdateEntries: Int,
                maxDatabaseEntries: Int
            ): SafeBrowsingHttpResult<List<ParsedHashListUpdate>> {
                batchCalls++
                return if (shouldSucceed) {
                    SafeBrowsingHttpResult.Success(
                        listOf(
                            ParsedHashListUpdate(
                                name = "se-4b",
                                versionBytes = byteArrayOf(1),
                                partialUpdate = false,
                                compressedRemovals = null,
                                minimumWaitDurationMillis = 60_000L,
                                sha256ChecksumBytes = checksum,
                                additionsFourBytes = RiceDeltaEncoded32(
                                    firstValue = 0x12345678L,
                                    riceParameter = 4,
                                    entriesCount = 0,
                                    encodedData = ByteArray(0)
                                ),
                                additionsThirtyTwoBytes = null
                            )
                        )
                    )
                } else {
                    SafeBrowsingHttpResult.HttpError(503, "HTTP 503: Unavailable")
                }
            }
        }

        val client = GoogleSafeBrowsingClient(config, store, transport, generator)
        val workerFactory = object : WorkerFactory() {
            override fun createWorker(
                appContext: Context,
                workerClassName: String,
                workerParameters: WorkerParameters
            ): ListenableWorker = GoogleSafeBrowsingSyncWorker(
                appContext,
                workerParameters,
                client,
                store,
                config
            )
        }

        // Disabled by default -> returns success without network calls
        val skippedWorker = TestListenableWorkerBuilder<GoogleSafeBrowsingSyncWorker>(context)
            .setWorkerFactory(workerFactory)
            .build()
        assertTrue(skippedWorker.doWork() is ListenableWorker.Result.Success)
        assertEquals(0, batchCalls)

        // Enable -> syncs hash list
        store.setUserEnabled(true)
        val successWorker = TestListenableWorkerBuilder<GoogleSafeBrowsingSyncWorker>(context)
            .setWorkerFactory(workerFactory)
            .build()
        assertTrue(successWorker.doWork() is ListenableWorker.Result.Success)
        assertEquals(1, batchCalls)
        assertEquals(1, store.currentStatus().threatListEntriesCount)

        // Failure with force/expired wait -> retry, then failure after MAX_RETRY_ATTEMPTS
        shouldSucceed = false
        store.clearHashLists()
        val retryWorker = TestListenableWorkerBuilder<GoogleSafeBrowsingSyncWorker>(context)
            .setWorkerFactory(workerFactory)
            .setRunAttemptCount(0)
            .build()
        assertEquals(ListenableWorker.Result.retry(), retryWorker.doWork())

        val exhaustedWorker = TestListenableWorkerBuilder<GoogleSafeBrowsingSyncWorker>(context)
            .setWorkerFactory(workerFactory)
            .setRunAttemptCount(GoogleSafeBrowsingSyncWorker.MAX_RETRY_ATTEMPTS)
            .build()
        assertTrue(exhaustedWorker.doWork() is ListenableWorker.Result.Failure)
    }

    @Test
    fun schedulerRespectsOptInConsentAndCancelsOnDisable() {
        val config = GoogleSafeBrowsingConfig(apiKey = "scheduler-test-key")
        val store = GoogleSafeBrowsingStore(testDir, config)
        val generator = GoogleSafeBrowsingUrlExpressionGenerator(PublicSuffixList.default())
        val client = GoogleSafeBrowsingClient(
            config = config,
            store = store,
            transport = object : GoogleSafeBrowsingTransport {
                override suspend fun searchHashes(
                    apiKey: String,
                    hashPrefixesBase64Url: List<String>
                ): SafeBrowsingHttpResult<SearchHashesResult> =
                    SafeBrowsingHttpResult.NetworkOrParseError("offline test")

                override suspend fun batchGetHashLists(
                    apiKey: String,
                    listNames: List<GoogleSafeBrowsingHashListName>,
                    versionsByName: Map<GoogleSafeBrowsingHashListName, ByteArray>,
                    maxUpdateEntries: Int,
                    maxDatabaseEntries: Int
                ): SafeBrowsingHttpResult<List<ParsedHashListUpdate>> =
                    SafeBrowsingHttpResult.NetworkOrParseError("offline test")
            },
            expressionGenerator = generator
        )

        val testConfig = Configuration.Builder()
            .setWorkerFactory(
                object : WorkerFactory() {
                    override fun createWorker(
                        appContext: Context,
                        workerClassName: String,
                        workerParameters: WorkerParameters
                    ): ListenableWorker = GoogleSafeBrowsingSyncWorker(
                        appContext,
                        workerParameters,
                        client,
                        store,
                        config
                    )
                }
            )
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, testConfig)
        val workManager = WorkManager.getInstance(context)
        val scheduler = GoogleSafeBrowsingSyncScheduler(workManager, store, config)

        // Default off -> no periodic or manual work scheduled
        scheduler.syncScheduleWithConsent()
        assertTrue(
            workManager.getWorkInfosForUniqueWork(GoogleSafeBrowsingSyncScheduler.PERIODIC_WORK_NAME)
                .get()
                .isEmpty()
        )

        // Opt-in enabled -> schedules unique periodic and manual work with NetworkType.CONNECTED
        scheduler.setUserEnabled(true)
        scheduler.triggerManualSync()
        val periodic = workManager
            .getWorkInfosForUniqueWork(GoogleSafeBrowsingSyncScheduler.PERIODIC_WORK_NAME)
            .get()
        assertEquals(1, periodic.size)
        assertEquals(NetworkType.CONNECTED, periodic.single().constraints.requiredNetworkType)

        val manual = workManager
            .getWorkInfosForUniqueWork(GoogleSafeBrowsingSyncScheduler.MANUAL_WORK_NAME)
            .get()
        assertEquals(1, manual.size)
        assertEquals(NetworkType.CONNECTED, manual.single().constraints.requiredNetworkType)

        // Opt-out -> cancels scheduled work
        scheduler.setUserEnabled(false)
        val afterDisable = workManager
            .getWorkInfosForUniqueWork(GoogleSafeBrowsingSyncScheduler.PERIODIC_WORK_NAME)
            .get()
        assertTrue(afterDisable.all { it.state == WorkInfo.State.CANCELLED })
    }
}
