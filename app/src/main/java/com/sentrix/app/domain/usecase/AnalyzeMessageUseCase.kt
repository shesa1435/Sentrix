package com.sentrix.app.domain.usecase

import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.scanner.MessageScanner

/**
 * Connects local message evidence extraction with the existing threat-analysis engine.
 * It does not retain, log, or transmit the submitted message.
 */
class AnalyzeMessageUseCase(
    private val messageScanner: MessageScanner = MessageScanner(),
    private val threatAnalyzer: ThreatAnalyzer = ThreatAnalyzer()
) {
    operator fun invoke(
        message: String,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult =
        threatAnalyzer.analyze(
            targetType = ScanTargetType.MESSAGE,
            indicators = messageScanner.scan(message),
            analyzedAtEpochMillis = analyzedAtEpochMillis
        )
}
