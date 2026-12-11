package com.sentrix.app.domain.usecase

import com.sentrix.app.analysis.ScanInput
import com.sentrix.app.analysis.ScanSource
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.scanner.UrlScanner

/**
 * Connects local URL evidence extraction and normalization with [ThreatAnalysisPipeline]
 * and the central threat-analysis engine. It does not retain, log, or transmit the
 * submitted URL.
 */
class AnalyzeUrlUseCase(
    private val urlScanner: UrlScanner = UrlScanner(),
    private val threatAnalyzer: ThreatAnalyzer = ThreatAnalyzer(),
    private val pipeline: ThreatAnalysisPipeline = ThreatAnalysisPipeline(
        urlScanner = urlScanner,
        threatAnalyzer = threatAnalyzer
    )
) {
    constructor(pipeline: ThreatAnalysisPipeline) : this(
        urlScanner = UrlScanner(),
        threatAnalyzer = ThreatAnalyzer(),
        pipeline = pipeline
    )

    operator fun invoke(
        urlText: String,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult =
        threatAnalyzer.analyze(
            targetType = ScanTargetType.URL,
            indicators = urlScanner.scan(urlText),
            analyzedAtEpochMillis = analyzedAtEpochMillis
        )

    suspend fun analyze(
        urlText: String,
        source: ScanSource = ScanSource.URL,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult =
        pipeline.analyze(
            input = ScanInput.Url(urlText = urlText, source = source),
            analyzedAtEpochMillis = analyzedAtEpochMillis
        )
}
