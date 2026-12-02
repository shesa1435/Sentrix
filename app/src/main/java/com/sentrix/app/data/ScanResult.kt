package com.sentrix.app.data

import com.sentrix.app.analysis.ThreatIndicators

/**
 * Identifies the kind of content inspected without persisting the sensitive source
 * content itself.
 */
enum class ScanTargetType {
    URL,
    MESSAGE
}

/**
 * Immutable output of the threat-analysis engine.
 *
 * This uses primitives, enums, and epoch milliseconds for future Room persistence.
 * A Room implementation will need type converters for [indicators], [explanations],
 * and [recommendations].
 */
data class ScanResult(
    val targetType: ScanTargetType,
    val analyzedAtEpochMillis: Long,
    val threatLevel: ThreatLevel,
    val confidence: Double,
    val riskScore: Int,
    val indicators: ThreatIndicators,
    val explanations: List<String>,
    val recommendations: List<String>
) {
    init {
        require(analyzedAtEpochMillis >= 0L) { "Analysis time must be non-negative." }
        require(confidence in 0.0..1.0) { "Confidence must be between 0.0 and 1.0." }
        require(riskScore in 0..ThreatIndicators.MAX_RISK_SCORE) {
            "Risk score must be between 0 and ${ThreatIndicators.MAX_RISK_SCORE}."
        }
    }
}
