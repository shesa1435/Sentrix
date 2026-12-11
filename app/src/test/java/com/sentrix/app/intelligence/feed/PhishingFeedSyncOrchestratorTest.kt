package com.sentrix.app.intelligence.feed

import androidx.work.ListenableWorker
import androidx.work.NetworkType
import com.sentrix.app.analysis.ScanInput
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.intelligence.ThreatIntelligenceVerdict
import com.sentrix.app.intelligence.ThreatLookupRequest
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseStore
import com.sentrix.app.intelligence.local.LocalPhishingThreatProvider
import com.sentrix.app.intelligence.local.PhishingDatabaseHealth
import com.sentrix.app.intelligence.local.PhishingRecordBuilder
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import com.sentrix.app.scanner.UrlScanner
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import kotlin.time.Duration.Companion.milliseconds

class PhishingFeedSyncOrchestratorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val normalizer = UrlNormalizer(PublicSuffixList.default())
    private val phishTankParser = PhishTankFeedParser(normalizer)
    private val openPhishParser = OpenPhishFeedParser(normalizer)

    @Test
    fun openPhishRemainsDisabledByDefaultInOrchestratorAndClearsAnyOldCache() = runTest {
        val now = 10_000L
        val intelDir = File(tempFolder.root, "intel")
        val dbStore = LocalPhishingDatabaseStore(File(intelDir, "phishing_intel.db"), clock = { now })
        val statusStore = ThreatFeedSyncStatusStore(intelDir)

        // Seed an old OpenPhish cache file to verify disabled provider cache is cleared & never installed.
        val oldOpenPhishRecord = PhishingRecordBuilder.forExactUrl(
            urlText = "https://stale-openphish.example.com/login",
            sourceId = PhishingFeedProvider.OPENPHISH.sourceId,
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        assertTrue(statusStore.saveProviderCache(PhishingFeedProvider.OPENPHISH, listOf(oldOpenPhishRecord), now))

        val requestedUrls = mutableListOf<String>()
        val transport = FakeFeedTransport { req ->
            requestedUrls += req.url
            when (req.provider) {
                PhishingFeedProvider.PHISHTANK -> FeedDownloadResult.Downloaded(
                    bytes = phishTankJson("https://phish-active.example.com/verify", 555L).toByteArray(),
                    isGzipped = false,
                    eTag = "\"pt-etag-1\""
                )

                PhishingFeedProvider.OPENPHISH -> error("OpenPhish must never be fetched when disabled")
            }
        }

        val orchestrator = PhishingFeedSyncOrchestrator(
            transport = transport,
            parsers = listOf(phishTankParser, openPhishParser),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration(),
            clock = { now }
        )

        val outcome = orchestrator.syncFeeds()
        assertTrue(outcome is FeedSyncOutcome.Success)
        assertEquals(1, requestedUrls.size)
        assertEquals("https://data.phishtank.com/data/online-valid.json.gz", requestedUrls.single())

        val snapshot = statusStore.currentMetadata().providers[PhishingFeedProvider.OPENPHISH.sourceId]
        assertEquals(ProviderSyncStatus.DISABLED_LICENSE_RESTRICTED, snapshot?.status)
        assertEquals(0, snapshot?.activeRecordCount)
        assertEquals(null, statusStore.loadValidActiveProviderCache(PhishingFeedProvider.OPENPHISH, now))

        // Only PhishTank record is present in phishing_intel.db.
        assertEquals(1, dbStore.status().activeRecordCount)
    }

    @Test
    fun keyedPhishTankSyncNeverLeaksAppKeyOrRawUrlsToMetadataOrDatabase() = runTest {
        val now = 20_000L
        val secretKey = "my_private_pt_key_77"
        val intelDir = File(tempFolder.root, "intel_keyed")
        val dbStore = LocalPhishingDatabaseStore(File(intelDir, "phishing_intel.db"), clock = { now })
        val statusStore = ThreatFeedSyncStatusStore(intelDir)
        val requestedUrls = mutableListOf<String>()

        val transport = FakeFeedTransport { req ->
            requestedUrls += req.url
            FeedDownloadResult.Downloaded(
                bytes = phishTankJson("https://phish-secret-target.example.com/login?id=99", 888L)
                    .toByteArray(),
                isGzipped = false,
                eTag = "\"etag-keyed\""
            )
        }

        val orchestrator = PhishingFeedSyncOrchestrator(
            transport = transport,
            parsers = listOf(phishTankParser),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration(phishtankAppKey = secretKey),
            clock = { now }
        )

        val outcome = orchestrator.syncFeeds()
        assertTrue(outcome is FeedSyncOutcome.Success)
        assertEquals(
            "https://data.phishtank.com/data/$secretKey/online-valid.json.gz",
            requestedUrls.single()
        )

        val metadataFileText = File(intelDir, "sync_metadata.json").readText()
        val dbRawText = File(intelDir, "phishing_intel.db").readBytes().toString(Charsets.ISO_8859_1)
        assertFalse(metadataFileText.contains(secretKey))
        assertFalse(metadataFileText.contains("phish-secret-target.example.com"))
        assertFalse(dbRawText.contains(secretKey))
        assertFalse(dbRawText.contains("phish-secret-target.example.com"))
    }

    @Test
    fun failedInvalidOrRateLimitedUpdatesPreserveLastKnownGoodDatabase() = runTest {
        var now = 30_000L
        val intelDir = File(tempFolder.root, "intel_preserve")
        val dbStore = LocalPhishingDatabaseStore(File(intelDir, "phishing_intel.db"), clock = { now })
        val statusStore = ThreatFeedSyncStatusStore(intelDir)

        var nextResponse: FeedDownloadResult = FeedDownloadResult.Downloaded(
            bytes = phishTankJson("https://known-phish.example.com/auth", 101L).toByteArray(),
            isGzipped = false,
            eTag = "\"v1\""
        )

        val transport = FakeFeedTransport { nextResponse }
        val orchestrator = PhishingFeedSyncOrchestrator(
            transport = transport,
            parsers = listOf(phishTankParser),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration(),
            clock = { now }
        )

        assertTrue(orchestrator.syncFeeds() is FeedSyncOutcome.Success)
        assertEquals(1, dbStore.status().activeRecordCount)

        // 1) HTTP 509 rate limit -> RetryableFailure, existing DB preserved.
        now += 1_000L
        nextResponse = FeedDownloadResult.RetryableFailure("PhishTank rate-limited request (HTTP 509).", 509)
        val rateLimited = orchestrator.syncFeeds()
        assertTrue(rateLimited is FeedSyncOutcome.RetryableFailure)
        assertTrue((rateLimited as FeedSyncOutcome.RetryableFailure).preservedExistingDatabase)
        assertEquals(PhishingDatabaseHealth.READY, dbStore.status().health)
        assertEquals(1, dbStore.status().activeRecordCount)

        // 2) Captive-portal HTML payload -> PermanentFailure, existing DB preserved.
        now += 1_000L
        nextResponse = FeedDownloadResult.Downloaded("<html>Login</html>".toByteArray(), isGzipped = false)
        val malformed = orchestrator.syncFeeds()
        assertTrue(malformed is FeedSyncOutcome.PermanentFailure)
        assertTrue((malformed as FeedSyncOutcome.PermanentFailure).preservedExistingDatabase)
        assertEquals(1, dbStore.status().activeRecordCount)

        // 3) HTTP 304 Not Modified -> Success using preserved DB and cache.
        now += 1_000L
        nextResponse = FeedDownloadResult.NotModified("\"v1\"")
        val notModified = orchestrator.syncFeeds()
        assertTrue(notModified is FeedSyncOutcome.Success)
        assertEquals(1, (notModified as FeedSyncOutcome.Success).totalActiveRecords)
        assertEquals(1, dbStore.status().activeRecordCount)
    }

    @Test
    fun syncHandlesUrlRevocationConcurrentCallsAndAuthorizedMultiFeedMerge() = runTest {
        var now = 40_000L
        val intelDir = File(tempFolder.root, "intel_merge")
        val dbStore = LocalPhishingDatabaseStore(File(intelDir, "phishing_intel.db"), clock = { now })
        val statusStore = ThreatFeedSyncStatusStore(intelDir)

        var phishTankPayload = phishTankJson("https://revoked-later.example.com/login", 201L)
        val openPhishPayload = "https://openphish-hit.example.org/wallet\n"

        val transport = FakeFeedTransport { req ->
            delay(20.milliseconds)
            when (req.provider) {
                PhishingFeedProvider.PHISHTANK -> FeedDownloadResult.Downloaded(
                    phishTankPayload.toByteArray(),
                    isGzipped = false,
                    eTag = "\"pt-1\""
                )

                PhishingFeedProvider.OPENPHISH -> FeedDownloadResult.Downloaded(
                    openPhishPayload.toByteArray(),
                    isGzipped = false,
                    eTag = "\"op-1\""
                )
            }
        }

        val orchestrator = PhishingFeedSyncOrchestrator(
            transport = transport,
            parsers = listOf(phishTankParser, openPhishParser),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration(openPhishWrittenPermissionGranted = true),
            clock = { now }
        )

        // Concurrent sync calls serialize cleanly.
        val concurrentOutcomes = listOf(
            async { orchestrator.syncFeeds() },
            async { orchestrator.syncFeeds() }
        ).awaitAll()
        assertTrue(concurrentOutcomes.all { it is FeedSyncOutcome.Success })
        assertEquals(2, dbStore.status().activeRecordCount)

        // Next sync removes revoked-later.example.com and replaces with new-phish.example.com;
        // OpenPhish fails with 500 -> falls back to cached OpenPhish record (PartialSuccess).
        now += 5_000L
        phishTankPayload = phishTankJson("https://new-phish.example.com/login", 202L)
        val fallbackTransport = FakeFeedTransport { req ->
            when (req.provider) {
                PhishingFeedProvider.PHISHTANK -> FeedDownloadResult.Downloaded(
                    phishTankPayload.toByteArray(),
                    isGzipped = false,
                    eTag = "\"pt-2\""
                )

                PhishingFeedProvider.OPENPHISH -> FeedDownloadResult.RetryableFailure("500", 500)
            }
        }
        val partialOrchestrator = PhishingFeedSyncOrchestrator(
            transport = fallbackTransport,
            parsers = listOf(phishTankParser, openPhishParser),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration(openPhishWrittenPermissionGranted = true),
            clock = { now }
        )
        val partialOutcome = partialOrchestrator.syncFeeds()
        assertTrue(partialOutcome is FeedSyncOutcome.PartialSuccess)
        assertEquals(2, dbStore.status().activeRecordCount)

        // Revoked URL must no longer match; new URL must match.
        val provider = LocalPhishingThreatProvider(dbStore, StandardTestDispatcher(testScheduler), clock = { now })
        val revokedKeys = (normalizer.parseAndNormalize("https://revoked-later.example.com/login") as UrlParseResult.Valid)
            .normalized.lookupKeys
        val newKeys = (normalizer.parseAndNormalize("https://new-phish.example.com/login") as UrlParseResult.Valid)
            .normalized.lookupKeys

        val revokedLookup = provider.lookup(ThreatLookupRequest(com.sentrix.app.analysis.ScanSource.URL, listOf(revokedKeys)))
        val newLookup = provider.lookup(ThreatLookupRequest(com.sentrix.app.analysis.ScanSource.URL, listOf(newKeys)))
        assertTrue(revokedLookup.matches.isEmpty())
        assertEquals(1, newLookup.matches.size)
        assertEquals(ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL, newLookup.matches.single().verdict)
    }

    @Test
    fun constrainedTrustPolicyIntegratesWithPipelineAndRejectsUnknownSources() = runTest {
        val now = 50_000L
        val intelDir = File(tempFolder.root, "intel_pipeline")
        val dbStore = LocalPhishingDatabaseStore(File(intelDir, "phishing_intel.db"), clock = { now })
        val statusStore = ThreatFeedSyncStatusStore(intelDir)

        val transport = FakeFeedTransport { req ->
            when (req.provider) {
                PhishingFeedProvider.PHISHTANK -> FeedDownloadResult.Downloaded(
                    phishTankJson("https://pt-only.example.com/verify", 301L).toByteArray(),
                    isGzipped = false
                )

                PhishingFeedProvider.OPENPHISH -> FeedDownloadResult.Downloaded(
                    "https://op-only.example.org/update\n".toByteArray(),
                    isGzipped = false
                )
            }
        }

        val orchestrator = PhishingFeedSyncOrchestrator(
            transport = transport,
            parsers = listOf(phishTankParser, openPhishParser),
            databaseStore = dbStore,
            statusStore = statusStore,
            feedConfiguration = PhishingFeedConfiguration(openPhishWrittenPermissionGranted = true),
            clock = { now }
        )
        assertTrue(orchestrator.syncFeeds() is FeedSyncOutcome.Success)

        val provider = LocalPhishingThreatProvider(
            databaseStore = dbStore,
            ioDispatcher = StandardTestDispatcher(testScheduler),
            clock = { now }
        )
        val urlScanner = UrlScanner(normalizer)
        val pipeline = ThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = MessageScanner(urlScanner),
            threatAnalyzer = ThreatAnalyzer(),
            intelligenceProviders = listOf(provider)
        )

        // Isolated PhishTank hit -> constrained weight 45 -> MEDIUM (requires corroboration for HIGH).
        val ptResult = pipeline.analyze(ScanInput.Url("https://pt-only.example.com/verify"), now)
        assertEquals(ThreatLevel.MEDIUM, ptResult.threatLevel)
        assertEquals(45, ptResult.riskScore)
        assertTrue(ptResult.indicators.detected.any {
            it.type == ThreatIndicatorType.REPORTED_PHISHING_URL &&
                it.summary.contains("no cryptographic feed signature", ignoreCase = true)
        })

        // PhishTank hit + userinfo heuristic (20) -> 65 -> HIGH.
        val ptCorroborated = pipeline.analyze(ScanInput.Url("https://user:pass@pt-only.example.com/verify"), now)
        assertEquals(ThreatLevel.HIGH, ptCorroborated.threatLevel)
        assertEquals(65, ptCorroborated.riskScore)

        // Isolated OpenPhish hit -> constrained weight 35 -> MEDIUM.
        val opResult = pipeline.analyze(ScanInput.Url("https://op-only.example.org/update"), now)
        assertEquals(ThreatLevel.MEDIUM, opResult.threatLevel)
        assertEquals(35, opResult.riskScore)

        // Untrusted sourceId must remain INCONCLUSIVE / non-actionable.
        val untrustedDb = LocalPhishingDatabaseStore(File(tempFolder.root, "untrusted.db"), clock = { now })
        val untrustedRecord = PhishingRecordBuilder.forExactUrl(
            urlText = "https://untrusted.example.net/auth",
            sourceId = "untrusted-feed",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        untrustedDb.installRecords(listOf(untrustedRecord), createdAtEpochMillis = now)
        val untrustedPipeline = ThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = MessageScanner(urlScanner),
            threatAnalyzer = ThreatAnalyzer(),
            intelligenceProviders = listOf(
                LocalPhishingThreatProvider(untrustedDb, StandardTestDispatcher(testScheduler), clock = { now })
            )
        )
        val untrustedScan = untrustedPipeline.analyze(ScanInput.Url("https://untrusted.example.net/auth"), now)
        assertEquals(ThreatLevel.UNKNOWN, untrustedScan.threatLevel)
        assertEquals(0, untrustedScan.riskScore)
    }

    @Test
    fun workerOutcomeMappingAndSchedulerConstraintsMatchStage6EPolicy() {
        val meta = FeedSyncMetadata()
        assertTrue(
            PhishingFeedSyncWorker.mapOutcomeToResult(FeedSyncOutcome.Success(10, meta), 0)
                is ListenableWorker.Result.Success
        )
        assertTrue(
            PhishingFeedSyncWorker.mapOutcomeToResult(FeedSyncOutcome.PartialSuccess(5, "warn", meta), 0)
                is ListenableWorker.Result.Success
        )
        assertEquals(
            ListenableWorker.Result.retry(),
            PhishingFeedSyncWorker.mapOutcomeToResult(FeedSyncOutcome.RetryableFailure("509", true, meta), 0)
        )
        assertTrue(
            PhishingFeedSyncWorker.mapOutcomeToResult(
                FeedSyncOutcome.RetryableFailure("509", true, meta),
                PhishingFeedSyncWorker.MAX_RETRY_ATTEMPTS
            ) is ListenableWorker.Result.Failure
        )
        assertTrue(
            PhishingFeedSyncWorker.mapOutcomeToResult(FeedSyncOutcome.PermanentFailure("403", true, meta), 0)
                is ListenableWorker.Result.Failure
        )

        val constraints = PhishingFeedSyncScheduler.defaultNetworkConstraints()
        assertEquals(NetworkType.CONNECTED, constraints.requiredNetworkType)
        val periodic = PhishingFeedSyncScheduler.buildPeriodicSyncRequest()
        assertEquals(NetworkType.CONNECTED, periodic.workSpec.constraints.requiredNetworkType)
        val manual = PhishingFeedSyncScheduler.buildManualSyncRequest()
        assertEquals(NetworkType.CONNECTED, manual.workSpec.constraints.requiredNetworkType)
    }

    private fun phishTankJson(url: String, phishId: Long): String = """
        [
          {
            "phish_id": $phishId,
            "url": "$url",
            "submission_time": "2026-01-01T10:00:00Z",
            "verified": "yes",
            "verification_time": "2026-01-01T11:00:00Z",
            "online": "yes"
          }
        ]
    """.trimIndent()

    private class FakeFeedTransport(
        private val handler: suspend (FeedFetchRequest) -> FeedDownloadResult
    ) : PhishingFeedTransport {
        override suspend fun fetch(request: FeedFetchRequest): FeedDownloadResult = handler(request)
    }
}
