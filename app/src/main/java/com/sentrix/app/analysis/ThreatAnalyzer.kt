package com.sentrix.app.analysis

import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel

/**
 * Converts structured scanner evidence into an explainable, privacy-preserving
 * [ScanResult]. This class has no Android or UI dependencies.
 */
class ThreatAnalyzer(
    private val riskClassifier: RiskClassifier = RiskClassifier()
) {
    fun analyze(
        targetType: ScanTargetType,
        indicators: ThreatIndicators,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult {
        val classification = riskClassifier.classify(indicators)

        return ScanResult(
            targetType = targetType,
            analyzedAtEpochMillis = analyzedAtEpochMillis,
            threatLevel = classification.threatLevel,
            confidence = classification.confidence,
            riskScore = classification.riskScore,
            indicators = indicators,
            explanations = explanationsFor(indicators, classification.threatLevel),
            recommendations = recommendationsFor(classification.threatLevel)
        )
    }

    private fun explanationsFor(
        indicators: ThreatIndicators,
        threatLevel: ThreatLevel
    ): List<String> {
        if (!indicators.hasActionableEvidence) {
            return listOf(
                "No actionable threat indicators were detected.",
                "This result is not a guarantee that the content is safe."
            )
        }

        return buildList {
            val typeCount = indicators.uniqueActionableTypeCount
            val categoryCount = indicators.actionableCategoryCount
            val typeWord = if (typeCount == 1) "type" else "types"
            val categoryWord = if (categoryCount == 1) "category" else "categories"
            add(
                "Detected $typeCount $typeWord of actionable evidence " +
                    "across $categoryCount $categoryWord."
            )
            indicators.actionable.forEach { indicator ->
                add("${indicator.type.label.replaceFirstChar { it.uppercase() }}: ${indicator.summary}")
            }
            add("Overall assessment: ${threatLevel.name.lowercase().replaceFirstChar { it.uppercase() }} risk.")
        }
    }

    private fun recommendationsFor(threatLevel: ThreatLevel): List<String> = when (threatLevel) {
        ThreatLevel.UNKNOWN -> listOf(
            "Verify the sender or destination independently before interacting.",
            "Do not share passwords, OTPs, UPI PINs, or other credentials."
        )

        ThreatLevel.LOW -> listOf(
            "Treat the content with caution and verify the sender or destination independently.",
            "Do not share passwords, OTPs, UPI PINs, or other credentials."
        )

        ThreatLevel.MEDIUM -> listOf(
            "Avoid opening links or completing payments until the request is independently verified.",
            "Do not share passwords, OTPs, UPI PINs, or other credentials."
        )

        ThreatLevel.HIGH -> listOf(
            "Do not open links, download files, send money, or share credentials in response to this content.",
            "Report or block the sender if the request appears fraudulent."
        )
    }
}
