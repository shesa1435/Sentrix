package com.sentrix.app.analysis

import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatAnalysisTest {
    private val classifier = RiskClassifier()
    private val analyzer = ThreatAnalyzer(classifier)

    @Test
    fun emptyEvidenceIsUnknownWithZeroConfidence() {
        val classification = classifier.classify(ThreatIndicators())

        assertEquals(ThreatLevel.UNKNOWN, classification.threatLevel)
        assertEquals(0, classification.riskScore)
        assertEquals(0.0, classification.confidence, 0.001)
    }

    @Test
    fun unclassifiedZeroWeightEvidenceIsUnknown() {
        val indicators = ThreatIndicators(
            listOf(ThreatIndicator(ThreatIndicatorType.UNKNOWN, "Scanner could not classify this pattern."))
        )

        val classification = classifier.classify(indicators)

        assertEquals(ThreatLevel.UNKNOWN, classification.threatLevel)
        assertFalse(indicators.hasActionableEvidence)
    }

    @Test
    fun shortenedUrlIsLowRisk() {
        val classification = classifier.classify(
            ThreatIndicators(listOf(ThreatIndicator(ThreatIndicatorType.SHORTENED_URL, "Destination is obscured.")))
        )

        assertEquals(ThreatLevel.LOW, classification.threatLevel)
        assertEquals(15, classification.riskScore)
        assertEquals(0.30, classification.confidence, 0.001)
    }

    @Test
    fun lookalikeDomainIsMediumRisk() {
        val classification = classifier.classify(
            ThreatIndicators(listOf(ThreatIndicator(ThreatIndicatorType.LOOKALIKE_DOMAIN, "Domain resembles a known brand.")))
        )

        assertEquals(ThreatLevel.MEDIUM, classification.threatLevel)
        assertEquals(35, classification.riskScore)
    }

    @Test
    fun otpRequestIsHighRisk() {
        val classification = classifier.classify(
            ThreatIndicators(listOf(ThreatIndicator(ThreatIndicatorType.OTP_REQUEST, "Requests a one-time passcode.")))
        )

        assertEquals(ThreatLevel.HIGH, classification.threatLevel)
        assertEquals(60, classification.riskScore)
    }

    @Test
    fun repeatedEvidenceDoesNotInflateRiskScore() {
        val indicators = ThreatIndicators(
            listOf(
                ThreatIndicator(ThreatIndicatorType.SHORTENED_URL, "First shortened link."),
                ThreatIndicator(ThreatIndicatorType.SHORTENED_URL, "Second shortened link.")
            )
        )

        assertEquals(15, indicators.riskScore)
        assertEquals(1, indicators.uniqueActionableTypeCount)
    }

    @Test
    fun confidenceIncreasesWithIndependentEvidenceWithoutChangingSeverityMeaning() {
        val oneSignal = classifier.classify(
            ThreatIndicators(listOf(ThreatIndicator(ThreatIndicatorType.LOOKALIKE_DOMAIN, "Brand-like domain.")))
        )
        val multipleSignals = classifier.classify(
            ThreatIndicators(
                listOf(
                    ThreatIndicator(ThreatIndicatorType.LOOKALIKE_DOMAIN, "Brand-like domain."),
                    ThreatIndicator(ThreatIndicatorType.URGENT_LANGUAGE, "Creates time pressure.")
                )
            )
        )

        assertEquals(ThreatLevel.MEDIUM, oneSignal.threatLevel)
        assertEquals(ThreatLevel.MEDIUM, multipleSignals.threatLevel)
        assertTrue(multipleSignals.confidence > oneSignal.confidence)
        assertEquals(0.55, multipleSignals.confidence, 0.001)
    }

    @Test
    fun analysisPreservesStructuredEvidenceAndProvidedTimestamp() {
        val indicators = ThreatIndicators(
            listOf(ThreatIndicator(ThreatIndicatorType.PAYMENT_REQUEST, "Requests an unexpected payment."))
        )

        val result = analyzer.analyze(
            targetType = ScanTargetType.MESSAGE,
            indicators = indicators,
            analyzedAtEpochMillis = 42L
        )

        assertEquals(ScanTargetType.MESSAGE, result.targetType)
        assertEquals(42L, result.analyzedAtEpochMillis)
        assertEquals(indicators, result.indicators)
        assertEquals(ThreatLevel.MEDIUM, result.threatLevel)
    }

    @Test
    fun unknownAnalysisWarnsWithoutClaimingSafety() {
        val result = analyzer.analyze(
            targetType = ScanTargetType.URL,
            indicators = ThreatIndicators(),
            analyzedAtEpochMillis = 1L
        )

        assertTrue(result.explanations.any { it.contains("not a guarantee", ignoreCase = true) })
        assertTrue(result.recommendations.any { it.contains("Do not share passwords") })
        assertFalse(result.explanations.any { it.contains("safe", ignoreCase = true) && !it.contains("not", ignoreCase = true) })
    }

    @Test
    fun highRiskAnalysisProvidesProtectiveRecommendation() {
        val result = analyzer.analyze(
            targetType = ScanTargetType.MESSAGE,
            indicators = ThreatIndicators(
                listOf(ThreatIndicator(ThreatIndicatorType.UPI_PIN_REQUEST, "Requests a UPI PIN."))
            ),
            analyzedAtEpochMillis = 1L
        )

        assertEquals(ThreatLevel.HIGH, result.threatLevel)
        assertTrue(result.explanations.any { it.contains("UPI PIN request") })
        assertTrue(result.recommendations.any { it.contains("Do not open links") })
    }

    @Test
    fun analysisExplanationsUseCorrectSingularAndPluralGrammar() {
        val singleResult = analyzer.analyze(
            targetType = ScanTargetType.URL,
            indicators = ThreatIndicators(
                listOf(ThreatIndicator(ThreatIndicatorType.SHORTENED_URL, "Shortened URL."))
            ),
            analyzedAtEpochMillis = 1L
        )
        assertEquals(
            "Detected 1 type of actionable evidence across 1 category.",
            singleResult.explanations.first()
        )

        val multiSameCategoryResult = analyzer.analyze(
            targetType = ScanTargetType.URL,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(ThreatIndicatorType.SHORTENED_URL, "Shortened URL."),
                    ThreatIndicator(ThreatIndicatorType.IP_ADDRESS_URL, "IP host.")
                )
            ),
            analyzedAtEpochMillis = 2L
        )
        assertEquals(
            "Detected 2 types of actionable evidence across 1 category.",
            multiSameCategoryResult.explanations.first()
        )

        val multiCategoryResult = analyzer.analyze(
            targetType = ScanTargetType.MESSAGE,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(ThreatIndicatorType.URGENT_LANGUAGE, "Urgency."),
                    ThreatIndicator(ThreatIndicatorType.OTP_REQUEST, "OTP."),
                    ThreatIndicator(ThreatIndicatorType.SHORTENED_URL, "Short link.")
                )
            ),
            analyzedAtEpochMillis = 3L
        )
        assertEquals(
            "Detected 3 types of actionable evidence across 3 categories.",
            multiCategoryResult.explanations.first()
        )
    }
}
