package com.sentrix.app.analysis

import com.sentrix.app.data.ScanTargetType

/**
 * Origin of content entering the unified threat-analysis pipeline.
 *
 * Separating [ScanSource] from persisted [ScanTargetType] lets future Stage 6
 * sources (SMS, notifications, QR codes, screenshot OCR) reuse the common pipeline
 * without altering Room v2 schemas or UI target types prematurely.
 */
enum class ScanSource {
    URL,
    MESSAGE,
    SMS,
    NOTIFICATION,
    QR,
    SCREENSHOT_OCR;

    fun defaultTargetType(): ScanTargetType = when (this) {
        URL -> ScanTargetType.URL
        MESSAGE,
        SMS,
        NOTIFICATION,
        QR,
        SCREENSHOT_OCR -> ScanTargetType.MESSAGE
    }
}

/**
 * Unified input payload submitted to [ThreatAnalysisPipeline].
 */
sealed interface ScanInput {
    val source: ScanSource
    val targetType: ScanTargetType

    data class Url(
        val urlText: String,
        override val source: ScanSource = ScanSource.URL,
        override val targetType: ScanTargetType = ScanTargetType.URL
    ) : ScanInput

    data class Message(
        val messageText: String,
        override val source: ScanSource = ScanSource.MESSAGE,
        override val targetType: ScanTargetType = source.defaultTargetType()
    ) : ScanInput

    /**
     * Source-specific extracted payload for future or test extractors that supply
     * pre-extracted local indicators alongside candidate URLs for common normalization
     * and threat-intelligence lookup.
     */
    data class Structured(
        override val source: ScanSource,
        override val targetType: ScanTargetType = source.defaultTargetType(),
        val preExtractedIndicators: List<ThreatIndicator> = emptyList(),
        val candidateUrls: List<String> = emptyList()
    ) : ScanInput
}
