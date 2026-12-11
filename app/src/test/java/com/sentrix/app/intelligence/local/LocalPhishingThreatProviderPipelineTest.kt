package com.sentrix.app.intelligence.local

import com.sentrix.app.analysis.ScanInput
import com.sentrix.app.analysis.ScanSource
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.di.AnalysisModule
import com.sentrix.app.di.ThreatIntelligenceModule
import com.sentrix.app.domain.usecase.AnalyzeMessageUseCase
import com.sentrix.app.domain.usecase.AnalyzeUrlUseCase
import com.sentrix.app.intelligence.LookupStatus
import com.sentrix.app.intelligence.ThreatIntelligenceProvider
import com.sentrix.app.intelligence.ThreatIntelligenceVerdict
import com.sentrix.app.intelligence.ThreatLookupRequest
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import com.sentrix.app.scanner.UrlScanner
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class LocalPhishingThreatProviderPipelineTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val normalizer = UrlNormalizer(PublicSuffixList.default())

    @Test
    fun missingOrCorruptedDatabaseNeverCrashesOrMarksUrlsSafe() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val missingStore = LocalPhishingDatabaseStore(File(tempFolder.root, "missing.db"))
        val provider = LocalPhishingThreatProvider(missingStore, ioDispatcher = dispatcher)

        val directLookup = provider.lookup(
            ThreatLookupRequest(
                source = ScanSource.URL,
                urlKeys = listOf(validKeys("https://example.com/login"))
            )
        )
        assertEquals(LookupStatus.UNAVAILABLE, directLookup.status)
        assertTrue(directLookup.matches.isEmpty())

        val pipeline = buildPipeline(provider)
        val cleanResult = pipeline.analyze(
            input = ScanInput.Url("https://example.com/login"),
            analyzedAtEpochMillis = 100L
        )
        assertEquals(ThreatLevel.UNKNOWN, cleanResult.threatLevel)
        assertEquals(0, cleanResult.riskScore)
        assertTrue(
            cleanResult.explanations.any {
                it.contains("not a guarantee that the content is safe", ignoreCase = true)
            }
        )

        // Heuristic-flagged URLs retain their local heuristics when the DB is unavailable.
        val shortenerResult = pipeline.analyze(
            input = ScanInput.Url("https://bit.ly/promo"),
            analyzedAtEpochMillis = 101L
        )
        assertEquals(ThreatLevel.LOW, shortenerResult.threatLevel)
        assertEquals(15, shortenerResult.riskScore)

        // Corrupted file behaves identically without crashing.
        val corruptFile = File(tempFolder.root, "corrupt.db").apply {
            writeBytes("CORRUPTED".toByteArray())
        }
        val corruptProvider = LocalPhishingThreatProvider(
            LocalPhishingDatabaseStore(corruptFile),
            ioDispatcher = dispatcher
        )
        val corruptPipeline = buildPipeline(corruptProvider)
        val corruptResult = corruptPipeline.analyze(
            input = ScanInput.Url("https://example.com/login"),
            analyzedAtEpochMillis = 102L
        )
        assertEquals(ThreatLevel.UNKNOWN, corruptResult.threatLevel)
        assertEquals(0, corruptResult.riskScore)
    }

    @Test
    fun emptyDatabaseMissLeavesUrlUnknownAndNotMarkedSafe() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val store = LocalPhishingDatabaseStore(File(tempFolder.root, "empty.db"), clock = { 1_000L })
        store.installRecords(emptyList(), createdAtEpochMillis = 1_000L)

        val provider = LocalPhishingThreatProvider(store, ioDispatcher = dispatcher, clock = { 1_000L })
        val directLookup = provider.lookup(
            ThreatLookupRequest(
                source = ScanSource.URL,
                urlKeys = listOf(validKeys("https://example.com/"))
            )
        )
        assertEquals(LookupStatus.SUCCESS, directLookup.status)
        assertTrue(directLookup.matches.isEmpty())

        val pipeline = buildPipeline(provider)
        val result = pipeline.analyze(ScanInput.Url("https://example.com/"), analyzedAtEpochMillis = 1_000L)
        assertEquals(ThreatLevel.UNKNOWN, result.threatLevel)
        assertEquals(0, result.riskScore)
        assertEquals(0.0, result.confidence, 0.001)
    }

    @Test
    fun exactUrlAndHostnameMatchesIntegrateWithPipelineAndPreservePrivacy() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val now = 5_000L
        val store = LocalPhishingDatabaseStore(File(tempFolder.root, "intel.db"), clock = { now })

        val exactUrlRecord = PhishingRecordBuilder.forExactUrl(
            urlText = "https://signin-alert.co.uk/auth?session=1",
            threatCategory = PhishingThreatCategory.CREDENTIAL_HARVESTING,
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        val hostnameRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "xn--exmple-4nf.com",
            threatCategory = PhishingThreatCategory.IMPERSONATION,
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        store.installRecords(listOf(exactUrlRecord, hostnameRecord), createdAtEpochMillis = now)

        val provider = LocalPhishingThreatProvider(store, ioDispatcher = dispatcher, clock = { now })
        val pipeline = buildPipeline(provider)
        val analyzeUrl = AnalyzeUrlUseCase(pipeline)
        val analyzeMessage = AnalyzeMessageUseCase(pipeline)

        val rawSecretUrl = "https://alice:secretPass@SIGNIN-ALERT.CO.UK:443/auth?session=1#otp999"
        val urlResult = analyzeUrl.analyze(rawSecretUrl, analyzedAtEpochMillis = now)

        // REPORTED_PHISHING_URL (60) + SUSPICIOUS_URL from user-info segment (20) = 80
        assertEquals(ThreatLevel.HIGH, urlResult.threatLevel)
        assertEquals(80, urlResult.riskScore)
        assertTrue(
            urlResult.indicators.detected.any {
                it.type == ThreatIndicatorType.REPORTED_PHISHING_URL
            }
        )
        assertTrue(
            urlResult.indicators.detected.any {
                it.type == ThreatIndicatorType.SUSPICIOUS_URL
            }
        )

        val urlText = (urlResult.indicators.detected.map { it.summary } +
            urlResult.explanations +
            urlResult.recommendations).joinToString()
        listOf("alice", "secretPass", "signin-alert", "session=1", "otp999", rawSecretUrl).forEach { secret ->
            assertFalse("Sensitive token '$secret' leaked in ScanResult", urlText.contains(secret, ignoreCase = true))
        }

        // Message containing Unicode IDN phishing host combines local heuristics + DB match.
        val rawMessage = "Verify account now at https://ex\u0430mple.com/login before suspension"
        val messageResult = analyzeMessage.analyze(rawMessage, analyzedAtEpochMillis = now + 1)
        assertEquals(ThreatLevel.HIGH, messageResult.threatLevel)
        assertTrue(messageResult.riskScore >= 60)
        assertTrue(
            messageResult.indicators.detected.any {
                it.type == ThreatIndicatorType.REPORTED_PHISHING_URL
            }
        )
        assertTrue(
            messageResult.indicators.detected.any {
                it.type == ThreatIndicatorType.LOOKALIKE_DOMAIN
            }
        )
        val msgText = (messageResult.indicators.detected.map { it.summary } +
            messageResult.explanations +
            messageResult.recommendations).joinToString()
        assertFalse(msgText.contains("ex\u0430mple.com"))
        assertFalse(msgText.contains("xn--exmple-4nf.com"))
    }

    @Test
    fun registrableDomainMatchNeverDeclaresUrlMaliciousOrSafeAlone() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val now = 8_000L
        val store = LocalPhishingDatabaseStore(File(tempFolder.root, "domain_only.db"), clock = { now })

        val domainRecord = PhishingRecordBuilder.forRegistrableDomain(
            domainOrUrl = "shared-infra.co.in",
            threatCategory = PhishingThreatCategory.SUSPICIOUS_INFRASTRUCTURE,
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        store.installRecords(listOf(domainRecord), createdAtEpochMillis = now)

        val provider = LocalPhishingThreatProvider(store, ioDispatcher = dispatcher, clock = { now })
        val directResult = provider.lookup(
            ThreatLookupRequest(
                source = ScanSource.URL,
                urlKeys = listOf(validKeys("https://mail.shared-infra.co.in/portal"))
            )
        )
        assertEquals(LookupStatus.SUCCESS, directResult.status)
        assertEquals(ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL, directResult.matches.single().verdict)
        assertEquals(ThreatIndicatorType.SUSPICIOUS_URL, directResult.matches.single().indicatorType)

        val pipeline = buildPipeline(provider)
        val scanResult = pipeline.analyze(
            input = ScanInput.Url("https://mail.shared-infra.co.in/portal"),
            analyzedAtEpochMillis = now
        )

        // Must remain LOW (20), NEVER HIGH (malicious) on registrable-domain match alone.
        assertEquals(ThreatLevel.LOW, scanResult.threatLevel)
        assertEquals(20, scanResult.riskScore)
    }

    @Test
    fun diProviderFactoriesConstructWorkingPipelineWithLocalPhishingProvider() = runTest {
        val now = 12_000L
        val dbFile = File(tempFolder.root, "di_check.db")
        val psl = ThreatIntelligenceModule.providePublicSuffixList()
        val urlNormalizer = AnalysisModule.provideUrlNormalizer(psl)
        val urlScanner = AnalysisModule.provideUrlScanner(urlNormalizer)
        val messageScanner = AnalysisModule.provideMessageScanner(urlScanner)
        val threatAnalyzer = AnalysisModule.provideThreatAnalyzer(AnalysisModule.provideRiskClassifier())
        val store = LocalPhishingDatabaseStore(dbFile, clock = { now })
        val record = PhishingRecordBuilder.forHostname(
            hostOrUrl = "di-phish.co.uk",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = urlNormalizer
        )!!
        store.installRecords(listOf(record), createdAtEpochMillis = now)

        val provider = LocalPhishingThreatProvider(
            databaseStore = store,
            ioDispatcher = StandardTestDispatcher(testScheduler),
            clock = { now }
        )
        val pipeline = AnalysisModule.provideThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = messageScanner,
            threatAnalyzer = threatAnalyzer,
            intelligenceProviders = setOf(provider)
        )
        val useCase = AnalysisModule.provideAnalyzeUrlUseCase(urlScanner, threatAnalyzer, pipeline)

        val result = useCase.analyze("https://di-phish.co.uk/login", analyzedAtEpochMillis = now)
        assertEquals(ThreatLevel.HIGH, result.threatLevel)
        assertEquals(60, result.riskScore)
    }

    private fun buildPipeline(provider: ThreatIntelligenceProvider): ThreatAnalysisPipeline {
        val urlScanner = UrlScanner(normalizer)
        return ThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = MessageScanner(urlScanner),
            threatAnalyzer = ThreatAnalyzer(),
            intelligenceProviders = listOf(provider)
        )
    }

    private fun validKeys(url: String) =
        (normalizer.parseAndNormalize(url) as UrlParseResult.Valid).normalized.lookupKeys
}
