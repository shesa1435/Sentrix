package com.sentrix.app.domain.usecase

import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.scanner.UrlScanner

/**
 * Connects local URL evidence extraction with the existing threat-analysis engine.
 * It does not retain, log, or transmit the submitted URL.
 */
class AnalyzeUrlUseCase(
    private val urlScanner: UrlScanner = UrlScanner(),
    private val threatAnalyzer: ThreatAnalyzer = ThreatAnalyzer()
) {
    operator fun invoke(
        urlText: String,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult =
        threatAnalyzer.analyze(
            targetType = ScanTargetType.URL,
            indicators = urlScanner.scan(urlText),
            analyzedAtEpochMillis = analyzedAtEpochMillis
        )
}
