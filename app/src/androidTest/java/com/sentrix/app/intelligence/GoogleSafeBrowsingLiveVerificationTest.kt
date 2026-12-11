package com.sentrix.app.intelligence

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.sentrix.app.BuildConfig
import com.sentrix.app.analysis.ScanInput
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingClient
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingConfig
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingEvaluation
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingLastCheckOutcome
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingServiceState
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingStore
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingThreatProvider
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingThreatType
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingUrlExpressionGenerator
import com.sentrix.app.intelligence.safebrowsing.HttpsGoogleSafeBrowsingClient
import com.sentrix.app.intelligence.safebrowsing.SafeBrowsingHttpResult
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import com.sentrix.app.scanner.UrlScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL

@RunWith(AndroidJUnit4::class)
class GoogleSafeBrowsingLiveVerificationTest {

    private lateinit var context: Context
    private lateinit var testDir: File
    private lateinit var psl: PublicSuffixList
    private lateinit var urlNormalizer: UrlNormalizer
    private lateinit var expressionGenerator: GoogleSafeBrowsingUrlExpressionGenerator

    private data class CapturedRequestMeta(
        val protocol: String,
        val host: String,
        val path: String,
        val queryWithoutKey: String
    )

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        testDir = File(context.noBackupFilesDir, "gsb_live_verify_test")
        testDir.deleteRecursively()
        testDir.mkdirs()
        psl = PublicSuffixList.default()
        urlNormalizer = UrlNormalizer(psl)
        expressionGenerator = GoogleSafeBrowsingUrlExpressionGenerator(psl)
    }

    @After
    fun tearDown() {
        testDir.deleteRecursively()
    }

    @Test
    fun liveHashesSearch_handlesThreatMatchCleanUrlCacheAndEndpointPrivacy() = runTest {
        val apiKey = BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY
        Assume.assumeTrue(
            "Skipping live Google Safe Browsing test because no API key is configured",
            apiKey.isNotBlank()
        )

        val capturedRequests = mutableListOf<CapturedRequestMeta>()
        val transport = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.IO,
            connectionFactory = { url ->
                val sanitizedQuery = (url.query ?: "")
                    .split("&")
                    .filterNot { it.startsWith("key=") }
                    .joinToString("&")
                capturedRequests += CapturedRequestMeta(
                    protocol = url.protocol,
                    host = url.host,
                    path = url.path,
                    queryWithoutKey = sanitizedQuery
                )
                url.openConnection() as HttpURLConnection
            }
        )

        val config = GoogleSafeBrowsingConfig(apiKey = apiKey)
        val store = GoogleSafeBrowsingStore(testDir, config)
        assertFalse(store.currentStatus().enabledByUser)
        assertTrue(store.currentStatus().apiKeyConfigured)

        store.setUserEnabled(true)
        var nowMillis = System.currentTimeMillis()
        val client = GoogleSafeBrowsingClient(
            config = config,
            store = store,
            transport = transport,
            expressionGenerator = expressionGenerator,
            clock = { nowMillis }
        )

        // 1. Live known phishing test URL (Google Safe Browsing test URL)
        val phishingUrl = "https://testsafebrowsing.appspot.com/s/phishing.html"
        val phishingFirst = client.evaluateUrl(phishingUrl)
        assertTrue(
            "Expected Unsafe match for phishing test URL, got $phishingFirst",
            phishingFirst is GoogleSafeBrowsingEvaluation.Unsafe
        )
        val unsafeFirst = phishingFirst as GoogleSafeBrowsingEvaluation.Unsafe
        assertFalse(unsafeFirst.resolvedViaCache)
        assertTrue(
            unsafeFirst.details.any {
                it.threatType == GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING
            }
        )
        assertEquals(GoogleSafeBrowsingLastCheckOutcome.UNSAFE_MATCH, store.currentStatus().lastCheckOutcome)
        assertEquals(1, capturedRequests.size)

        val req1 = capturedRequests.first()
        assertEquals("https", req1.protocol)
        assertEquals("safebrowsing.googleapis.com", req1.host)
        assertEquals("/v5/hashes:search", req1.path)
        assertFalse(req1.path.contains("urls:search"))
        assertTrue(req1.queryWithoutKey.contains("hashPrefixes="))
        assertFalse(req1.queryWithoutKey.contains("testsafebrowsing", ignoreCase = true))
        assertFalse(req1.queryWithoutKey.contains("appspot", ignoreCase = true))
        assertFalse(req1.queryWithoutKey.contains("phishing", ignoreCase = true))

        // 2. Cache duration handling: immediate second lookup resolves via cache with 0 network calls
        nowMillis += 1_000L
        val phishingCached = client.evaluateUrl(phishingUrl)
        assertTrue(phishingCached is GoogleSafeBrowsingEvaluation.Unsafe)
        assertTrue((phishingCached as GoogleSafeBrowsingEvaluation.Unsafe).resolvedViaCache)
        assertEquals(1, capturedRequests.size)

        // 3. Full ThreatAnalysisPipeline integration with live cached/verified signal
        val provider = GoogleSafeBrowsingThreatProvider(client, Dispatchers.IO)
        val urlScanner = UrlScanner(urlNormalizer)
        val pipeline = ThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = MessageScanner(urlScanner),
            threatAnalyzer = ThreatAnalyzer(),
            intelligenceProviders = listOf(provider)
        )
        val scanResult = pipeline.analyze(
            input = ScanInput.Url(phishingUrl),
            analyzedAtEpochMillis = nowMillis
        )
        assertEquals(ThreatLevel.HIGH, scanResult.threatLevel)
        assertTrue(
            scanResult.indicators.detected.any {
                it.type == ThreatIndicatorType.GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING
            }
        )
        assertFalse(scanResult.indicators.detected.any { it.summary.contains(apiKey) })

        // 4. Live known malware test URL
        val malwareUrl = "https://testsafebrowsing.appspot.com/s/malware.html"
        val malwareEval = client.evaluateUrl(malwareUrl)
        assertTrue(
            "Expected Unsafe match for malware test URL, got $malwareEval",
            malwareEval is GoogleSafeBrowsingEvaluation.Unsafe
        )
        assertTrue(
            (malwareEval as GoogleSafeBrowsingEvaluation.Unsafe).details.any {
                it.threatType == GoogleSafeBrowsingThreatType.MALWARE
            }
        )
        assertEquals(2, capturedRequests.size)

        // 5. Live clean URL -> Safe (network), then Safe (cached)
        val cleanUrl = "https://example.com/"
        val cleanFirst = client.evaluateUrl(cleanUrl)
        assertTrue(
            "Expected Safe result for example.com, got $cleanFirst",
            cleanFirst is GoogleSafeBrowsingEvaluation.Safe
        )
        assertFalse((cleanFirst as GoogleSafeBrowsingEvaluation.Safe).resolvedViaCache)
        assertEquals(3, capturedRequests.size)

        nowMillis += 5_000L
        val cleanCached = client.evaluateUrl(cleanUrl)
        assertTrue(cleanCached is GoogleSafeBrowsingEvaluation.Safe)
        assertTrue((cleanCached as GoogleSafeBrowsingEvaluation.Safe).resolvedViaCache)
        assertEquals(3, capturedRequests.size)
        assertFalse(
            capturedRequests.last().queryWithoutKey.contains("example.com", ignoreCase = true)
        )

        // 6. Cache expiration (>30m freshness limit for unsafe matches): must re-query live API
        nowMillis += 31L * 60L * 1000L
        val phishingExpired = client.evaluateUrl(phishingUrl)
        assertTrue(phishingExpired is GoogleSafeBrowsingEvaluation.Unsafe)
        assertFalse((phishingExpired as GoogleSafeBrowsingEvaluation.Unsafe).resolvedViaCache)
        assertEquals(4, capturedRequests.size)
    }

    @Test
    fun liveBatchGetHashLists_syncsRealTimeListsAndEvaluatesLocally() = runTest {
        val apiKey = BuildConfig.GOOGLE_SAFE_BROWSING_API_KEY
        Assume.assumeTrue(
            "Skipping live Google Safe Browsing hashLists test because no API key is configured",
            apiKey.isNotBlank()
        )

        val capturedPaths = mutableListOf<String>()
        val transport = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.IO,
            connectionFactory = { url ->
                capturedPaths += url.path
                url.openConnection() as HttpURLConnection
            }
        )
        val config = GoogleSafeBrowsingConfig(apiKey = apiKey)
        val store = GoogleSafeBrowsingStore(testDir, config).apply { setUserEnabled(true) }
        val client = GoogleSafeBrowsingClient(
            config = config,
            store = store,
            transport = transport,
            expressionGenerator = expressionGenerator
        )

        val synced = client.syncHashLists(force = true)
        val status = store.currentStatus()
        assertTrue(
            "Expected live hashLists:batchGet sync to succeed, lastError=${status.lastErrorSummary}",
            synced
        )
        assertTrue(capturedPaths.contains("/v5/hashLists:batchGet"))
        assertTrue(status.localHashListsSynced)
        assertEquals(GoogleSafeBrowsingServiceState.READY_REALTIME_MODE, status.serviceState)
        assertTrue(store.hasCompleteRealTimeHashLists())
        assertTrue(status.globalCacheEntriesCount > 0)
        assertTrue(status.threatListEntriesCount > 0)

        // Evaluate clean URL & phishing test URL using live Real-Time Mode lists
        val cleanResult = client.evaluateUrl("https://example.com/")
        assertTrue("Expected Safe for example.com, got $cleanResult", cleanResult is GoogleSafeBrowsingEvaluation.Safe)

        val phishingResult = client.evaluateUrl("https://testsafebrowsing.appspot.com/s/phishing.html")
        assertTrue(
            "Expected Unsafe for phishing test URL, got $phishingResult",
            phishingResult is GoogleSafeBrowsingEvaluation.Unsafe
        )
    }

    @Test
    fun liveInvalidApiKey_returnsHttpErrorAndFailsSafelyWithoutLeakingKey() = runTest {
        val invalidKey = "sentrix-invalid-verification-key-test"
        val transport = HttpsGoogleSafeBrowsingClient(ioDispatcher = Dispatchers.IO)

        val directResult = transport.searchHashes(invalidKey, listOf("AAAAAQ"))
        assertTrue(
            "Expected HttpError for invalid key, got $directResult",
            directResult is SafeBrowsingHttpResult.HttpError
        )
        val httpError = directResult as SafeBrowsingHttpResult.HttpError
        assertTrue("Expected 400 or 403 HTTP status, got ${httpError.code}", httpError.code in setOf(400, 403))
        assertFalse(httpError.summary.contains(invalidKey))

        val invalidConfig = GoogleSafeBrowsingConfig(apiKey = invalidKey)
        val store = GoogleSafeBrowsingStore(testDir, invalidConfig).apply { setUserEnabled(true) }
        val client = GoogleSafeBrowsingClient(
            config = invalidConfig,
            store = store,
            transport = transport,
            expressionGenerator = expressionGenerator
        )
        val provider = GoogleSafeBrowsingThreatProvider(client, Dispatchers.IO)

        val valid = urlNormalizer.parseAndNormalize("https://example.com/") as UrlParseResult.Valid
        val lookupResult = provider.lookup(
            ThreatLookupRequest(
                source = com.sentrix.app.analysis.ScanSource.URL,
                urlKeys = listOf(valid.normalized.lookupKeys)
            )
        )
        assertEquals(LookupStatus.UNAVAILABLE, lookupResult.status)
        assertTrue(lookupResult.matches.isEmpty())
        assertFalse(store.currentStatus().lastErrorSummary.orEmpty().contains(invalidKey))
    }

    @Test
    fun networkTimeoutAndConnectionFailure_failSafelyWithoutMarkingSafe() = runTest {
        val dummyKey = "dummy-timeout-verification-key"
        val timeoutTransport = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.IO,
            connectionFactory = { _: URL -> throw SocketTimeoutException("Simulated read timeout") }
        )
        val connectFailTransport = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.IO,
            connectionFactory = { _: URL -> throw ConnectException("Simulated unreachable host") }
        )

        val config = GoogleSafeBrowsingConfig(apiKey = dummyKey)
        val storeTimeout = GoogleSafeBrowsingStore(File(testDir, "timeout"), config).apply { setUserEnabled(true) }
        val timeoutClient = GoogleSafeBrowsingClient(config, storeTimeout, timeoutTransport, expressionGenerator)
        val timeoutEval = timeoutClient.evaluateUrl("https://example.com/")
        assertTrue(timeoutEval is GoogleSafeBrowsingEvaluation.Unavailable)
        assertFalse((timeoutEval as GoogleSafeBrowsingEvaluation.Unavailable).reason.contains(dummyKey))

        val storeConnect = GoogleSafeBrowsingStore(File(testDir, "connect"), config).apply { setUserEnabled(true) }
        val connectClient = GoogleSafeBrowsingClient(config, storeConnect, connectFailTransport, expressionGenerator)
        val connectEval = connectClient.evaluateUrl("https://example.com/")
        assertTrue(connectEval is GoogleSafeBrowsingEvaluation.Unavailable)
        assertFalse((connectEval as GoogleSafeBrowsingEvaluation.Unavailable).reason.contains(dummyKey))
    }
}
