package com.sentrix.app.intelligence.safebrowsing

import com.sentrix.app.analysis.ScanInput
import com.sentrix.app.analysis.ScanSource
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.intelligence.LookupStatus
import com.sentrix.app.intelligence.ThreatLookupRequest
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseStore
import com.sentrix.app.intelligence.local.LocalPhishingThreatProvider
import com.sentrix.app.intelligence.local.PhishingRecordBuilder
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import com.sentrix.app.scanner.UrlScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.util.Base64

class GoogleSafeBrowsingClientAndProviderTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val psl = PublicSuffixList.default()
    private val urlNormalizer = UrlNormalizer(psl)
    private val expressionGenerator = GoogleSafeBrowsingUrlExpressionGenerator(psl)

    private fun lookupRequestFor(url: String): ThreatLookupRequest {
        val valid = urlNormalizer.parseAndNormalize(url) as UrlParseResult.Valid
        return ThreatLookupRequest(
            source = ScanSource.URL,
            urlKeys = listOf(valid.normalized.lookupKeys)
        )
    }

    @Test
    fun skippedWhenDisabledOrApiKeyMissingWithoutNetworkCalls() = runTest {
        val storeDir = File(tempFolder.root, "gsb_disabled")
        val transport = RecordingTransport()

        val disabledStore = GoogleSafeBrowsingStore(
            baseDirectory = storeDir,
            config = GoogleSafeBrowsingConfig(apiKey = "test-api-key")
        )
        val disabledClient = GoogleSafeBrowsingClient(
            config = GoogleSafeBrowsingConfig(apiKey = "test-api-key"),
            store = disabledStore,
            transport = transport,
            expressionGenerator = expressionGenerator
        )
        val disabledProvider = GoogleSafeBrowsingThreatProvider(disabledClient, Dispatchers.Unconfined)

        val request = lookupRequestFor("https://example.com/login")
        val disabledResult = disabledProvider.lookup(request)
        assertEquals(LookupStatus.SKIPPED, disabledResult.status)
        assertTrue(disabledResult.matches.isEmpty())
        assertEquals(0, transport.searchCalls)

        val missingKeyStore = GoogleSafeBrowsingStore(
            baseDirectory = File(tempFolder.root, "gsb_nokey"),
            config = GoogleSafeBrowsingConfig(apiKey = "")
        ).apply { setUserEnabled(true) }
        val missingKeyClient = GoogleSafeBrowsingClient(
            config = GoogleSafeBrowsingConfig(apiKey = ""),
            store = missingKeyStore,
            transport = transport,
            expressionGenerator = expressionGenerator
        )
        val missingKeyProvider = GoogleSafeBrowsingThreatProvider(missingKeyClient, Dispatchers.Unconfined)
        val missingKeyResult = missingKeyProvider.lookup(request)
        assertEquals(LookupStatus.SKIPPED, missingKeyResult.status)
        assertEquals(0, transport.searchCalls)
    }

    @Test
    fun cachesEmptyResultsUpTo24HoursAndEnforces30MinuteFreshnessForUnsafeMatches() = runTest {
        var nowMillis = 1_000_000L
        val store = GoogleSafeBrowsingStore(
            baseDirectory = File(tempFolder.root, "gsb_cache"),
            config = GoogleSafeBrowsingConfig(apiKey = "test-key")
        ).apply { setUserEnabled(true) }

        val unsafeUrl = "https://bad-phish.example.com/login"
        val unsafeGen = expressionGenerator.generate(unsafeUrl)!!
        val targetFullHashHex = unsafeGen.fullHashHexSet.first()

        val safeUrl = "https://clean-site.example.org/home"

        val transport = RecordingTransport(
            searchResponder = { prefixes ->
                val targetPrefix = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(targetFullHashHex.hexToByteArrayOrNull()!!.copyOfRange(0, 4))
                if (targetPrefix in prefixes) {
                    SafeBrowsingHttpResult.Success(
                        SearchHashesResult(
                            fullHashes = listOf(
                                FullHashMatch(
                                    fullHashHex = targetFullHashHex,
                                    details = listOf(
                                        FullHashDetail(
                                            threatType = GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING
                                        )
                                    )
                                )
                            ),
                            cacheDurationMillis = 60L * 60L * 1000L // server says 60m, ToS caps unsafe use at 30m
                        )
                    )
                } else {
                    SafeBrowsingHttpResult.Success(
                        SearchHashesResult(
                            fullHashes = emptyList(),
                            cacheDurationMillis = 48L * 60L * 60L * 1000L // capped to 24h for empty
                        )
                    )
                }
            }
        )

        val client = GoogleSafeBrowsingClient(
            config = GoogleSafeBrowsingConfig(apiKey = "test-key"),
            store = store,
            transport = transport,
            expressionGenerator = expressionGenerator,
            clock = { nowMillis }
        )

        // 1. Safe lookup populates negative cache (capped at 24h)
        val safe1 = client.evaluateUrl(safeUrl)
        assertTrue(safe1 is GoogleSafeBrowsingEvaluation.Safe)
        assertEquals(1, transport.searchCalls)

        nowMillis += 23L * 60L * 60L * 1000L // +23h: still cached
        val safe2 = client.evaluateUrl(safeUrl)
        assertTrue(safe2 is GoogleSafeBrowsingEvaluation.Safe && safe2.resolvedViaCache)
        assertEquals(1, transport.searchCalls)

        nowMillis += 2L * 60L * 60L * 1000L // +25h total (>24h cap): expired, re-queries
        val safe3 = client.evaluateUrl(safeUrl)
        assertTrue(safe3 is GoogleSafeBrowsingEvaluation.Safe && !safe3.resolvedViaCache)
        assertEquals(2, transport.searchCalls)

        // 2. Unsafe lookup obeys strict 30-min freshness even when cacheDuration is 60m
        val unsafe1 = client.evaluateUrl(unsafeUrl)
        assertTrue(unsafe1 is GoogleSafeBrowsingEvaluation.Unsafe && !unsafe1.resolvedViaCache)
        assertEquals(3, transport.searchCalls)

        nowMillis += 20L * 60L * 1000L // +20m: cached hit valid
        val unsafe2 = client.evaluateUrl(unsafeUrl)
        assertTrue(unsafe2 is GoogleSafeBrowsingEvaluation.Unsafe && unsafe2.resolvedViaCache)
        assertEquals(3, transport.searchCalls)

        nowMillis += 15L * 60L * 1000L // +35m (>30m freshness): must re-query server
        val unsafe3 = client.evaluateUrl(unsafeUrl)
        assertTrue(unsafe3 is GoogleSafeBrowsingEvaluation.Unsafe && !unsafe3.resolvedViaCache)
        assertEquals(4, transport.searchCalls)
    }

    @Test
    fun usesLocalListModeWhenGlobalCacheMatchesAndFiltersPrefixes() = runTest {
        val nowMillis = 10_000L
        val store = GoogleSafeBrowsingStore(
            baseDirectory = File(tempFolder.root, "gsb_realtime_lists"),
            config = GoogleSafeBrowsingConfig(apiKey = "test-key")
        ).apply { setUserEnabled(true) }

        val urlInGcButNotThreatList = "https://global-cache-safe.example.com/app"
        val urlInGcAndThreatList = "https://phish-hit.example.com/signin"

        val safeGen = expressionGenerator.generate(urlInGcButNotThreatList)!!
        val hitGen = expressionGenerator.generate(urlInGcAndThreatList)!!
        val hitFullHash = hitGen.expressionHashes.first()
        val hitPrefix = hitFullHash.copyOfRange(0, 4)

        val gcHashes = listOf(safeGen.expressionHashes.first(), hitFullHash)
            .sortedWith(GoogleSafeBrowsingRiceDecoder.UNSIGNED_BYTE_ARRAY_COMPARATOR)
        store.saveHashList(
            StoredHashList(
                listName = GoogleSafeBrowsingHashListName.GLOBAL_CACHE,
                versionBytes = byteArrayOf(1),
                sortedHashes = gcHashes,
                sha256Checksum = GoogleSafeBrowsingRiceDecoder.computeListSha256Checksum(gcHashes)
            )
        )
        GoogleSafeBrowsingHashListName.ALL_THREAT_LISTS.forEach { threatList ->
            val listHashes = if (threatList == GoogleSafeBrowsingHashListName.SOCIAL_ENGINEERING_4B) {
                listOf(hitPrefix)
            } else {
                emptyList()
            }
            store.saveHashList(
                StoredHashList(
                    listName = threatList,
                    versionBytes = byteArrayOf(1),
                    sortedHashes = listHashes,
                    sha256Checksum = GoogleSafeBrowsingRiceDecoder.computeListSha256Checksum(listHashes)
                )
            )
        }
        assertTrue(store.hasCompleteRealTimeHashLists())

        val transport = RecordingTransport(
            searchResponder = { prefixes ->
                // Only the 1 matching prefix should have been queried!
                assertEquals(1, prefixes.size)
                SafeBrowsingHttpResult.Success(
                    SearchHashesResult(
                        fullHashes = listOf(
                            FullHashMatch(
                                fullHashHex = hitFullHash.toHexLower(),
                                details = listOf(
                                    FullHashDetail(
                                        threatType = GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING,
                                        attributes = listOf(GoogleSafeBrowsingThreatAttribute.CANARY)
                                    )
                                )
                            )
                        ),
                        cacheDurationMillis = 300_000L
                    )
                )
            }
        )

        val client = GoogleSafeBrowsingClient(
            config = GoogleSafeBrowsingConfig(apiKey = "test-key"),
            store = store,
            transport = transport,
            expressionGenerator = expressionGenerator,
            clock = { nowMillis }
        )

        // In gc-32b, absent from all 4b threat lists -> resolved locally with ZERO hashes:search calls!
        val localSafe = client.evaluateUrl(urlInGcButNotThreatList)
        assertTrue(localSafe is GoogleSafeBrowsingEvaluation.Safe && localSafe.resolvedViaLocalList)
        assertEquals(0, transport.searchCalls)

        // In gc-32b AND in se-4b -> queries only the matching prefix and returns Unsafe (CANARY)
        val provider = GoogleSafeBrowsingThreatProvider(client, Dispatchers.Unconfined)
        val lookupResult = provider.lookup(lookupRequestFor(urlInGcAndThreatList))
        assertEquals(1, transport.searchCalls)
        assertEquals(LookupStatus.SUCCESS, lookupResult.status)
        val match = lookupResult.matches.single()
        assertEquals(ThreatIndicatorType.GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING, match.indicatorType)
        assertEquals(GoogleSafeBrowsingThreatProvider.CONSTRAINED_ATTRIBUTE_WEIGHT, match.riskWeight)
        assertTrue(match.summary.contains("suspected", ignoreCase = true))
    }

    @Test
    fun respectsMinimumWaitDurationAndHandlesHttpErrorsSafelyWithoutLeakingKey() = runTest {
        var nowMillis = 50_000L
        val secretKey = "SUPER_SECRET_GSB_KEY_XYZ"
        val store = GoogleSafeBrowsingStore(
            baseDirectory = File(tempFolder.root, "gsb_sync"),
            config = GoogleSafeBrowsingConfig(apiKey = secretKey)
        ).apply { setUserEnabled(true) }

        val prefixVal = 0x11223344
        val prefixBytes = ByteBuffer.allocate(4).putInt(prefixVal).array()
        val seChecksum = GoogleSafeBrowsingRiceDecoder.computeListSha256Checksum(listOf(prefixBytes))

        val transport = RecordingTransport(
            searchResponder = {
                SafeBrowsingHttpResult.HttpError(429, "HTTP 429: Quota or rate limit exceeded")
            },
            batchResponder = {
                SafeBrowsingHttpResult.Success(
                    listOf(
                        ParsedHashListUpdate(
                            name = "se-4b",
                            versionBytes = byteArrayOf(7),
                            partialUpdate = false,
                            compressedRemovals = null,
                            minimumWaitDurationMillis = 120_000L,
                            sha256ChecksumBytes = seChecksum,
                            additionsFourBytes = RiceDeltaEncoded32(
                                firstValue = prefixVal.toLong() and 0xFFFFFFFFL,
                                riceParameter = 4,
                                entriesCount = 0,
                                encodedData = ByteArray(0)
                            ),
                            additionsThirtyTwoBytes = null
                        )
                    )
                )
            }
        )

        val client = GoogleSafeBrowsingClient(
            config = GoogleSafeBrowsingConfig(apiKey = secretKey),
            store = store,
            transport = transport,
            expressionGenerator = expressionGenerator,
            clock = { nowMillis }
        )

        assertTrue(client.syncHashLists(force = false))
        assertEquals(1, transport.batchCalls)

        // Within minimumWaitDuration -> skipped cleanly
        nowMillis += 60_000L
        assertTrue(client.syncHashLists(force = false))
        assertEquals(1, transport.batchCalls)

        // Past minimumWaitDuration -> syncs again
        nowMillis += 70_000L
        assertTrue(client.syncHashLists(force = false))
        assertEquals(2, transport.batchCalls)

        // HTTP 429 fails safely as UNAVAILABLE without leaking API key
        val evalResult = client.evaluateUrl("https://rate-limited.example.com")
        assertTrue(evalResult is GoogleSafeBrowsingEvaluation.Unavailable)
        val statusSnapshot = store.currentStatus()
        assertFalse(statusSnapshot.lastErrorSummary.orEmpty().contains(secretKey))
    }

    @Test
    fun coexistsWithLocalPhishingDatabaseInThreatAnalysisPipeline() = runTest {
        val localDbStore = LocalPhishingDatabaseStore(File(tempFolder.root, "phishing_intel.db"))
        val phishRecord = PhishingRecordBuilder.forExactUrl(
            urlText = "https://phishtank-only.example.com/verify",
            sourceId = com.sentrix.app.intelligence.feed.PhishingFeedProvider.PHISHTANK.sourceId,
            recordedAtEpochMillis = 1_000L,
            urlNormalizer = urlNormalizer
        )!!
        localDbStore.installRecords(listOf(phishRecord), createdAtEpochMillis = 1_000L)
        val localProvider = LocalPhishingThreatProvider(localDbStore, Dispatchers.Unconfined)

        val gsbStore = GoogleSafeBrowsingStore(
            baseDirectory = File(tempFolder.root, "gsb_coexist"),
            config = GoogleSafeBrowsingConfig(apiKey = "test-key")
        ).apply { setUserEnabled(true) }

        val gsbOnlyUrl = "https://gsb-only-malware.example.org/payload.apk"
        val gsbGen = expressionGenerator.generate(gsbOnlyUrl)!!
        val gsbFullHashHex = gsbGen.fullHashHexSet.first()

        val gsbClient = GoogleSafeBrowsingClient(
            config = GoogleSafeBrowsingConfig(apiKey = "test-key"),
            store = gsbStore,
            transport = RecordingTransport(
                searchResponder = { prefixes ->
                    val targetPrefix = Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(gsbFullHashHex.hexToByteArrayOrNull()!!.copyOfRange(0, 4))
                    if (targetPrefix in prefixes) {
                        SafeBrowsingHttpResult.Success(
                            SearchHashesResult(
                                fullHashes = listOf(
                                    FullHashMatch(
                                        fullHashHex = gsbFullHashHex,
                                        details = listOf(
                                            FullHashDetail(threatType = GoogleSafeBrowsingThreatType.MALWARE)
                                        )
                                    )
                                ),
                                cacheDurationMillis = 300_000L
                            )
                        )
                    } else {
                        SafeBrowsingHttpResult.Success(SearchHashesResult(emptyList(), 300_000L))
                    }
                }
            ),
            expressionGenerator = expressionGenerator
        )
        val gsbProvider = GoogleSafeBrowsingThreatProvider(gsbClient, Dispatchers.Unconfined)

        val urlScanner = UrlScanner(urlNormalizer)
        val pipeline = ThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = MessageScanner(urlScanner),
            threatAnalyzer = ThreatAnalyzer(),
            intelligenceProviders = listOf(localProvider, gsbProvider)
        )

        // 1. PhishTank-only scan produces REPORTED_PHISHING_URL (weight 45 -> MEDIUM) and NO Google indicator
        val phishResult = pipeline.analyze(ScanInput.Url("https://phishtank-only.example.com/verify"))
        assertEquals(ThreatLevel.MEDIUM, phishResult.threatLevel)
        assertEquals(45, phishResult.riskScore)
        assertTrue(phishResult.indicators.detected.any { it.type == ThreatIndicatorType.REPORTED_PHISHING_URL })
        assertFalse(phishResult.indicators.detected.any { it.type.isGoogleSafeBrowsing })

        // 2. GSB-only malware scan produces GOOGLE_SAFE_BROWSING_MALWARE
        val gsbResult = pipeline.analyze(ScanInput.Url(gsbOnlyUrl))
        assertEquals(ThreatLevel.HIGH, gsbResult.threatLevel)
        val gsbIndicator = gsbResult.indicators.detected.firstOrNull {
            it.type == ThreatIndicatorType.GOOGLE_SAFE_BROWSING_MALWARE
        }
        assertNotNull(gsbIndicator)
        assertTrue(gsbIndicator!!.type.isGoogleSafeBrowsing)
    }

    private class RecordingTransport(
        private val searchResponder: (List<String>) -> SafeBrowsingHttpResult<SearchHashesResult> = {
            SafeBrowsingHttpResult.Success(SearchHashesResult(emptyList(), 300_000L))
        },
        private val batchResponder: () -> SafeBrowsingHttpResult<List<ParsedHashListUpdate>> = {
            SafeBrowsingHttpResult.Success(emptyList())
        }
    ) : GoogleSafeBrowsingTransport {
        var searchCalls: Int = 0
        var batchCalls: Int = 0

        override suspend fun searchHashes(
            apiKey: String,
            hashPrefixesBase64Url: List<String>
        ): SafeBrowsingHttpResult<SearchHashesResult> {
            searchCalls++
            return searchResponder(hashPrefixesBase64Url)
        }

        override suspend fun batchGetHashLists(
            apiKey: String,
            listNames: List<GoogleSafeBrowsingHashListName>,
            versionsByName: Map<GoogleSafeBrowsingHashListName, ByteArray>,
            maxUpdateEntries: Int,
            maxDatabaseEntries: Int
        ): SafeBrowsingHttpResult<List<ParsedHashListUpdate>> {
            batchCalls++
            return batchResponder()
        }
    }
}
