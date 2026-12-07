package com.sentrix.app.domain.usecase

import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import org.junit.Assert.assertEquals
import org.junit.Test

class AnalyzeUseCasesTest {
    private val analyzeUrl = AnalyzeUrlUseCase()
    private val analyzeMessage = AnalyzeMessageUseCase()

    @Test
    fun ordinaryUrlProducesUnknownAssessmentWithoutEvidence() {
        val result = analyzeUrl("https://example.com/guide", analyzedAtEpochMillis = 100L)

        assertEquals(ScanTargetType.URL, result.targetType)
        assertEquals(emptyList<ThreatIndicatorType>(), result.indicators.detected.types())
        assertEquals(ThreatLevel.UNKNOWN, result.threatLevel)
        assertEquals(0, result.riskScore)
        assertEquals(0.0, result.confidence, 0.001)
    }

    @Test
    fun shortenedUrlProducesExpectedAssessment() {
        val result = analyzeUrl("https://bit.ly/example", analyzedAtEpochMillis = 101L)

        assertEquals(ScanTargetType.URL, result.targetType)
        assertEquals(listOf(ThreatIndicatorType.SHORTENED_URL), result.indicators.detected.types())
        assertEquals(ThreatLevel.LOW, result.threatLevel)
        assertEquals(15, result.riskScore)
        assertEquals(0.30, result.confidence, 0.001)
        assertEquals(101L, result.analyzedAtEpochMillis)
    }

    @Test
    fun emptyUrlPreservesUnknownAssessment() {
        val result = analyzeUrl("", analyzedAtEpochMillis = 102L)

        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), result.indicators.detected.types())
        assertEquals(ThreatLevel.UNKNOWN, result.threatLevel)
        assertEquals(0, result.riskScore)
        assertEquals(0.0, result.confidence, 0.001)
    }

    @Test
    fun ordinaryMessageProducesUnknownAssessmentWithoutEvidence() {
        val result = analyzeMessage("Lunch is at 1 PM.", analyzedAtEpochMillis = 103L)

        assertEquals(ScanTargetType.MESSAGE, result.targetType)
        assertEquals(emptyList<ThreatIndicatorType>(), result.indicators.detected.types())
        assertEquals(ThreatLevel.UNKNOWN, result.threatLevel)
        assertEquals(0, result.riskScore)
        assertEquals(0.0, result.confidence, 0.001)
    }

    @Test
    fun otpRequestProducesHighRiskUsingExistingClassifierRules() {
        val result = analyzeMessage("Forward the OTP to complete verification.", analyzedAtEpochMillis = 104L)

        assertEquals(listOf(ThreatIndicatorType.OTP_REQUEST), result.indicators.detected.types())
        assertEquals(ThreatLevel.HIGH, result.threatLevel)
        assertEquals(60, result.riskScore)
        assertEquals(0.30, result.confidence, 0.001)
    }

    @Test
    fun shortenedUrlInMessagePreservesUrlEvidence() {
        val result = analyzeMessage("Open https://bit.ly/example", analyzedAtEpochMillis = 105L)

        assertEquals(ScanTargetType.MESSAGE, result.targetType)
        assertEquals(listOf(ThreatIndicatorType.SHORTENED_URL), result.indicators.detected.types())
        assertEquals(ThreatLevel.LOW, result.threatLevel)
        assertEquals(15, result.riskScore)
        assertEquals(0.30, result.confidence, 0.001)
    }

    @Test
    fun multipleIndependentMessageIndicatorsArePreserved() {
        val result = analyzeMessage(
            "Your account will be suspended today. Send your password and OTP immediately.",
            analyzedAtEpochMillis = 106L
        )

        assertEquals(
            listOf(
                ThreatIndicatorType.URGENT_LANGUAGE,
                ThreatIndicatorType.CREDENTIAL_REQUEST,
                ThreatIndicatorType.OTP_REQUEST
            ),
            result.indicators.detected.types()
        )
        assertEquals(ThreatLevel.HIGH, result.threatLevel)
        assertEquals(100, result.riskScore)
        assertEquals(0.70, result.confidence, 0.001)
        assertEquals(106L, result.analyzedAtEpochMillis)
    }

    private fun List<com.sentrix.app.analysis.ThreatIndicator>.types(): List<ThreatIndicatorType> =
        map { it.type }
}
