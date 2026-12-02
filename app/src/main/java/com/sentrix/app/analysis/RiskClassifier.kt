package com.sentrix.app.analysis

import com.sentrix.app.data.ThreatLevel

/**
 * The deterministic result of classifying detected evidence. Confidence represents
 * confidence in this assessment, not the severity of the threat.
 */
data class RiskClassification(
    val threatLevel: ThreatLevel,
    val riskScore: Int,
    val confidence: Double
) {
    init {
        require(riskScore in 0..ThreatIndicators.MAX_RISK_SCORE) {
            "Risk score must be between 0 and ${ThreatIndicators.MAX_RISK_SCORE}."
        }
        require(confidence in 0.0..1.0) { "Confidence must be between 0.0 and 1.0." }
    }
}

/**
 * Rule-based classifier with stable thresholds. It does not infer that content is
 * safe: absent actionable evidence produces UNKNOWN with zero confidence.
 */
class RiskClassifier {
    fun classify(indicators: ThreatIndicators): RiskClassification {
        val score = indicators.riskScore
        val threatLevel = when {
            score >= HIGH_RISK_THRESHOLD -> ThreatLevel.HIGH
            score >= MEDIUM_RISK_THRESHOLD -> ThreatLevel.MEDIUM
            score > 0 -> ThreatLevel.LOW
            else -> ThreatLevel.UNKNOWN
        }

        return RiskClassification(
            threatLevel = threatLevel,
            riskScore = score,
            confidence = confidenceFor(indicators)
        )
    }

    private fun confidenceFor(indicators: ThreatIndicators): Double {
        if (!indicators.hasActionableEvidence) return 0.0

        val confidence = BASE_CONFIDENCE +
            (indicators.uniqueActionableTypeCount - 1) * ADDITIONAL_TYPE_CONFIDENCE +
            (indicators.actionableCategoryCount - 1) * ADDITIONAL_CATEGORY_CONFIDENCE

        return confidence.coerceAtMost(MAX_CONFIDENCE)
    }

    private companion object {
        const val MEDIUM_RISK_THRESHOLD = 30
        const val HIGH_RISK_THRESHOLD = 60
        const val BASE_CONFIDENCE = 0.30
        const val ADDITIONAL_TYPE_CONFIDENCE = 0.15
        const val ADDITIONAL_CATEGORY_CONFIDENCE = 0.10
        const val MAX_CONFIDENCE = 0.90
    }
}
