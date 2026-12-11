package com.sentrix.app.analysis

import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.domain.usecase.AnalyzeMessageUseCase
import com.sentrix.app.domain.usecase.AnalyzeUrlUseCase
import com.sentrix.app.intelligence.LookupStatus
import com.sentrix.app.intelligence.ThreatIntelligenceMatch
import com.sentrix.app.intelligence.ThreatIntelligenceProvider
import com.sentrix.app.intelligence.ThreatIntelligenceResult
import com.sentrix.app.intelligence.ThreatIntelligenceSourceType
import com.sentrix.app.intelligence.ThreatIntelligenceVerdict
import com.sentrix.app.intelligence.ThreatLookupRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatAnalysisPipelineTest {

    @Test
    fun urlAndMessageInputsRouteThroughCommonPipelineWithCentralScoring() = runTest {
        val pipeline = ThreatAnalysisPipeline()

        val urlResult = pipeline.analyze(
            input = ScanInput.Url("https://bit.ly/deal"),
            analyzedAtEpochMillis = 100L
        )
        assertEquals(ScanTargetType.URL, urlResult.targetType)
        assertEquals(ThreatLevel.LOW, urlResult.threatLevel)
        assertEquals(15, urlResult.riskScore)
        assertEquals(0.30, urlResult.confidence, 0.001)

        val messageResult = pipeline.analyze(
            input = ScanInput.Message("Forward your OTP now: https://bit.ly/deal"),
            analyzedAtEpochMillis = 200L
        )
        assertEquals(ScanTargetType.MESSAGE, messageResult.targetType)
        assertEquals(ThreatLevel.HIGH, messageResult.threatLevel)
        assertEquals(75, messageResult.riskScore)
        assertEquals(0.55, messageResult.confidence, 0.001)
    }

    @Test
    fun futureSourcesReachCommonAnalysisPipelineWithoutDuplicatingScoring() = runTest {
        val requestsSeen = mutableListOf<ThreatLookupRequest>()
        val localDbProvider = RecordingProvider(
            providerId = "local-phishing-db",
            sourceType = ThreatIntelligenceSourceType.LOCAL_DATABASE,
            requestsSeen = requestsSeen
        ) { request ->
            if (request.urlKeys.any { it.normalizedHost == "phish.example" }) {
                listOf(
                    ThreatIntelligenceMatch(
                        providerId = "local-phishing-db",
                        sourceType = ThreatIntelligenceSourceType.LOCAL_DATABASE,
                        verdict = ThreatIntelligenceVerdict.VERIFIED_MATCH,
                        indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
                        summary = "Normalized destination matched a verified local phishing feed record.",
                        recordValidated = true
                    )
                )
            } else {
                emptyList()
            }
        }

        val pipeline = ThreatAnalysisPipeline(intelligenceProviders = listOf(localDbProvider))

        val smsResult = pipeline.analyze(
            input = ScanInput.Message(
                messageText = "Urgent: verify your account at https://phish.example/login",
                source = ScanSource.SMS
            ),
            analyzedAtEpochMillis = 300L
        )
        assertEquals(ScanSource.SMS, requestsSeen.single().source)
        assertEquals(ScanTargetType.MESSAGE, smsResult.targetType)
        assertEquals(ThreatLevel.HIGH, smsResult.threatLevel)
        assertEquals(60, smsResult.riskScore)

        val qrResult = pipeline.analyze(
            input = ScanInput.Structured(
                source = ScanSource.QR,
                targetType = ScanTargetType.URL,
                candidateUrls = listOf("https://phish.example/pay")
            ),
            analyzedAtEpochMillis = 301L
        )
        assertEquals(ScanSource.QR, requestsSeen.last().source)
        assertEquals(ScanTargetType.URL, qrResult.targetType)
        assertEquals(ThreatLevel.HIGH, qrResult.threatLevel)
        assertEquals(60, qrResult.riskScore)

        val ocrResult = pipeline.analyze(
            input = ScanInput.Message(
                messageText = "Enter your UPI PIN to claim refund",
                source = ScanSource.SCREENSHOT_OCR
            ),
            analyzedAtEpochMillis = 302L
        )
        assertEquals(ScanTargetType.MESSAGE, ocrResult.targetType)
        assertEquals(ThreatLevel.HIGH, ocrResult.threatLevel)
        assertEquals(70, ocrResult.riskScore)

        val notificationResult = pipeline.analyze(
            input = ScanInput.Message(
                messageText = "Notice from delivery partner",
                source = ScanSource.NOTIFICATION
            ),
            analyzedAtEpochMillis = 303L
        )
        assertEquals(ThreatLevel.UNKNOWN, notificationResult.threatLevel)
        assertEquals(0.0, notificationResult.confidence, 0.001)
    }

    @Test
    fun multipleIntelligenceProvidersContributeEvidenceWithoutBreakingClassifierRules() = runTest {
        val localProvider = object : ThreatIntelligenceProvider {
            override val providerId = "local-db"
            override val sourceType = ThreatIntelligenceSourceType.LOCAL_DATABASE
            override suspend fun lookup(request: ThreatLookupRequest) = ThreatIntelligenceResult(
                providerId = providerId,
                matches = listOf(
                    ThreatIntelligenceMatch(
                        providerId = providerId,
                        sourceType = sourceType,
                        verdict = ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL,
                        indicatorType = ThreatIndicatorType.SUSPICIOUS_URL,
                        summary = "Host matched a local suspicious-infrastructure indicator.",
                        riskWeight = 20,
                        recordValidated = true
                    )
                )
            )
        }
        val onlineProvider = object : ThreatIntelligenceProvider {
            override val providerId = "online-rep"
            override val sourceType = ThreatIntelligenceSourceType.ONLINE_REPUTATION
            override suspend fun lookup(request: ThreatLookupRequest) = ThreatIntelligenceResult(
                providerId = providerId,
                matches = listOf(
                    ThreatIntelligenceMatch(
                        providerId = providerId,
                        sourceType = sourceType,
                        verdict = ThreatIntelligenceVerdict.VERIFIED_MATCH,
                        indicatorType = ThreatIndicatorType.LOOKALIKE_DOMAIN,
                        summary = "Reputation record flagged a lookalike domain pattern.",
                        riskWeight = 35,
                        recordValidated = true
                    )
                )
            )
        }

        val pipeline = ThreatAnalysisPipeline(
            intelligenceProviders = listOf(localProvider, onlineProvider)
        )
        val result = pipeline.analyze(
            input = ScanInput.Url("https://bit.ly/promo"),
            analyzedAtEpochMillis = 400L
        )

        // SHORTENED_URL (15) + SUSPICIOUS_URL (20) + LOOKALIKE_DOMAIN (35) = 70 (HIGH), 3 types in URL category:
        // confidence = 0.30 + (3 - 1) * 0.15 + (1 - 1) * 0.10 = 0.60
        assertEquals(ThreatLevel.HIGH, result.threatLevel)
        assertEquals(70, result.riskScore)
        assertEquals(0.60, result.confidence, 0.001)
        assertEquals(3, result.indicators.uniqueActionableTypeCount)
    }

    @Test
    fun unvalidatedHashMatchesAndInconclusiveResultsAreNeverActionableProof() = runTest {
        val unvalidatedProvider = object : ThreatIntelligenceProvider {
            override val providerId = "hash-only-provider"
            override val sourceType = ThreatIntelligenceSourceType.LOCAL_DATABASE
            override suspend fun lookup(request: ThreatLookupRequest) = ThreatIntelligenceResult(
                providerId = providerId,
                matches = listOf(
                    ThreatIntelligenceMatch(
                        providerId = providerId,
                        sourceType = sourceType,
                        verdict = ThreatIntelligenceVerdict.VERIFIED_MATCH,
                        indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
                        summary = "Hash matched before record verification.",
                        recordValidated = false
                    ),
                    ThreatIntelligenceMatch(
                        providerId = providerId,
                        sourceType = sourceType,
                        verdict = ThreatIntelligenceVerdict.INCONCLUSIVE,
                        indicatorType = ThreatIndicatorType.SUSPICIOUS_URL,
                        summary = "Inconclusive intelligence record.",
                        recordValidated = true
                    )
                )
            )
        }

        val pipeline = ThreatAnalysisPipeline(intelligenceProviders = listOf(unvalidatedProvider))
        val result = pipeline.analyze(
            input = ScanInput.Url("https://example.com/guide"),
            analyzedAtEpochMillis = 500L
        )

        assertEquals(ThreatLevel.UNKNOWN, result.threatLevel)
        assertEquals(0, result.riskScore)
        assertEquals(0.0, result.confidence, 0.001)
        assertTrue(result.indicators.detected.isEmpty())
    }

    @Test
    fun failingIntelligenceProviderDoesNotBreakLocalHeuristicAnalysis() = runTest {
        val crashingProvider = object : ThreatIntelligenceProvider {
            override val providerId = "crashing-provider"
            override val sourceType = ThreatIntelligenceSourceType.LOCAL_DATABASE
            override suspend fun lookup(request: ThreatLookupRequest): ThreatIntelligenceResult {
                error("Simulated provider failure")
            }
        }
        val unavailableProvider = object : ThreatIntelligenceProvider {
            override val providerId = "unavailable-provider"
            override val sourceType = ThreatIntelligenceSourceType.ONLINE_REPUTATION
            override suspend fun lookup(request: ThreatLookupRequest) = ThreatIntelligenceResult(
                providerId = providerId,
                matches = listOf(
                    ThreatIntelligenceMatch(
                        providerId = providerId,
                        sourceType = sourceType,
                        verdict = ThreatIntelligenceVerdict.VERIFIED_MATCH,
                        indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
                        summary = "Should be ignored when status is UNAVAILABLE.",
                        recordValidated = true
                    )
                ),
                status = LookupStatus.UNAVAILABLE
            )
        }

        val pipeline = ThreatAnalysisPipeline(
            intelligenceProviders = listOf(crashingProvider, unavailableProvider)
        )
        val result = pipeline.analyze(
            input = ScanInput.Url("https://bit.ly/example"),
            analyzedAtEpochMillis = 600L
        )

        assertEquals(ThreatLevel.LOW, result.threatLevel)
        assertEquals(15, result.riskScore)
        assertEquals(listOf(ThreatIndicatorType.SHORTENED_URL), result.indicators.detected.map { it.type })
    }

    @Test(expected = CancellationException::class)
    fun cancellationExceptionPropagatesFromIntelligenceProvider() = runTest {
        val cancellingProvider = object : ThreatIntelligenceProvider {
            override val providerId = "cancelling"
            override val sourceType = ThreatIntelligenceSourceType.LOCAL_DATABASE
            override suspend fun lookup(request: ThreatLookupRequest): ThreatIntelligenceResult {
                throw CancellationException("Cancelled")
            }
        }

        ThreatAnalysisPipeline(intelligenceProviders = listOf(cancellingProvider))
            .analyze(ScanInput.Url("https://example.com"))
    }

    @Test
    fun malformedUrlsSkipIntelligenceLookupAndPreserveUnknownAssessment() = runTest {
        var lookupCalled = false
        val spyProvider = object : ThreatIntelligenceProvider {
            override val providerId = "spy"
            override val sourceType = ThreatIntelligenceSourceType.LOCAL_DATABASE
            override suspend fun lookup(request: ThreatLookupRequest): ThreatIntelligenceResult {
                lookupCalled = true
                return ThreatIntelligenceResult(providerId = providerId)
            }
        }

        val pipeline = ThreatAnalysisPipeline(intelligenceProviders = listOf(spyProvider))
        val result = pipeline.analyze(
            input = ScanInput.Url("https://999.1.1.1/login"),
            analyzedAtEpochMillis = 700L
        )

        assertFalse(lookupCalled)
        assertEquals(ThreatLevel.UNKNOWN, result.threatLevel)
        assertEquals(0, result.riskScore)
        assertEquals(0.0, result.confidence, 0.001)
    }

    @Test
    fun useCasesStripSensitiveRawUrlsAndCredentialsFromAllResultStrings() = runTest {
        val pipeline = ThreatAnalysisPipeline()
        val analyzeUrl = AnalyzeUrlUseCase(pipeline)
        val analyzeMessage = AnalyzeMessageUseCase(pipeline)

        val sensitiveUrl = "https://alice:hunter2@bit.ly/reset%2Fauth?otp=991122#secret"
        val urlResult = analyzeUrl.analyze(sensitiveUrl, analyzedAtEpochMillis = 800L)
        val urlText = (urlResult.indicators.detected.map { it.summary } +
            urlResult.explanations +
            urlResult.recommendations).joinToString()

        listOf("alice", "hunter2", "bit.ly", "reset", "991122", "secret", sensitiveUrl).forEach { secret ->
            assertFalse("Secret '$secret' leaked in URL scan result", urlText.contains(secret))
        }

        val sensitiveMessage =
            "Send your password s3cr3t and OTP 654321 via https://alice:pass@192.168.1.50/pay"
        val msgResult = analyzeMessage.analyze(sensitiveMessage, analyzedAtEpochMillis = 801L)
        val msgText = (msgResult.indicators.detected.map { it.summary } +
            msgResult.explanations +
            msgResult.recommendations).joinToString()

        listOf("s3cr3t", "654321", "alice", "192.168.1.50", sensitiveMessage).forEach { secret ->
            assertFalse("Secret '$secret' leaked in message scan result", msgText.contains(secret))
        }
    }

    private class RecordingProvider(
        override val providerId: String,
        override val sourceType: ThreatIntelligenceSourceType,
        private val requestsSeen: MutableList<ThreatLookupRequest>,
        private val matcher: (ThreatLookupRequest) -> List<ThreatIntelligenceMatch>
    ) : ThreatIntelligenceProvider {
        override suspend fun lookup(request: ThreatLookupRequest): ThreatIntelligenceResult {
            requestsSeen += request
            return ThreatIntelligenceResult(
                providerId = providerId,
                matches = matcher(request),
                status = LookupStatus.SUCCESS
            )
        }
    }
}
