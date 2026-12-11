package com.sentrix.app.domain.usecase

import com.sentrix.app.analysis.ScanInput
import com.sentrix.app.analysis.ScanSource
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.scanner.MessageScanner

/**
 * Connects local message evidence extraction and URL normalization with
 * [ThreatAnalysisPipeline] and the central threat-analysis engine. It does not
 * retain, log, or transmit the submitted message.
 */
class AnalyzeMessageUseCase(
    private val messageScanner: MessageScanner = MessageScanner(),
    private val threatAnalyzer: ThreatAnalyzer = ThreatAnalyzer(),
    private val pipeline: ThreatAnalysisPipeline = ThreatAnalysisPipeline(
        messageScanner = messageScanner,
        threatAnalyzer = threatAnalyzer
    )
) {
    constructor(pipeline: ThreatAnalysisPipeline) : this(
        messageScanner = MessageScanner(),
        threatAnalyzer = ThreatAnalyzer(),
        pipeline = pipeline
    )

    operator fun invoke(
        message: String,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult =
        threatAnalyzer.analyze(
            targetType = ScanTargetType.MESSAGE,
            indicators = messageScanner.scan(message),
            analyzedAtEpochMillis = analyzedAtEpochMillis
        )

    suspend fun analyze(
        message: String,
        source: ScanSource = ScanSource.MESSAGE,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult =
        pipeline.analyze(
            input = ScanInput.Message(messageText = message, source = source),
            analyzedAtEpochMillis = analyzedAtEpochMillis
        )
}
