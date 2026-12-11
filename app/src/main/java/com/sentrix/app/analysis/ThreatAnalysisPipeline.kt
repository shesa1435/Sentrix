package com.sentrix.app.analysis

import com.sentrix.app.data.ScanResult
import com.sentrix.app.intelligence.LookupStatus
import com.sentrix.app.intelligence.ThreatIntelligenceMatch
import com.sentrix.app.intelligence.ThreatIntelligenceProvider
import com.sentrix.app.intelligence.ThreatIntelligenceVerdict
import com.sentrix.app.intelligence.ThreatLookupRequest
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.UrlParseResult
import com.sentrix.app.scanner.UrlScanner
import kotlinx.coroutines.CancellationException

/**
 * Unified threat-analysis pipeline:
 *
 * Input Source -> Source-specific Extraction -> Normalization ->
 * Threat Intelligence Lookup Interface -> Threat Indicators ->
 * Threat Analyzer -> Risk Classifier -> Scan Result
 */
class ThreatAnalysisPipeline(
    private val urlScanner: UrlScanner = UrlScanner(),
    private val messageScanner: MessageScanner = MessageScanner(urlScanner),
    private val threatAnalyzer: ThreatAnalyzer = ThreatAnalyzer(),
    private val intelligenceProviders: List<ThreatIntelligenceProvider> = emptyList()
) {
    suspend fun analyze(
        input: ScanInput,
        analyzedAtEpochMillis: Long = System.currentTimeMillis()
    ): ScanResult {
        val extraction = extractAndNormalize(input)
        val intelligenceIndicators = lookupIntelligence(
            source = input.source,
            extraction = extraction
        )

        val combinedIndicators = buildList {
            addAll(extraction.localIndicators)
            addAll(intelligenceIndicators)
        }

        return threatAnalyzer.analyze(
            targetType = input.targetType,
            indicators = ThreatIndicators(combinedIndicators),
            analyzedAtEpochMillis = analyzedAtEpochMillis
        )
    }

    private fun extractAndNormalize(input: ScanInput): ExtractedAndNormalized = when (input) {
        is ScanInput.Url -> {
            val inspection = urlScanner.inspect(input.urlText)
            val validUrls = listOfNotNull(
                (inspection.parseResult as? UrlParseResult.Valid)?.normalized
            )
            ExtractedAndNormalized(
                localIndicators = inspection.indicators.detected,
                normalizedUrls = validUrls
            )
        }

        is ScanInput.Message -> {
            val inspection = messageScanner.inspect(input.messageText)
            val validUrls = inspection.urlInspections.mapNotNull { urlInspection ->
                (urlInspection.parseResult as? UrlParseResult.Valid)?.normalized
            }
            ExtractedAndNormalized(
                localIndicators = inspection.indicators.detected,
                normalizedUrls = validUrls
            )
        }

        is ScanInput.Structured -> {
            val urlInspections = input.candidateUrls
                .distinct()
                .map(urlScanner::inspect)
            val validUrls = urlInspections.mapNotNull { urlInspection ->
                (urlInspection.parseResult as? UrlParseResult.Valid)?.normalized
            }
            val merged = buildList {
                addAll(input.preExtractedIndicators)
                urlInspections.forEach { addAll(it.indicators.detected) }
            }.distinctBy { it.type }

            ExtractedAndNormalized(
                localIndicators = merged,
                normalizedUrls = validUrls
            )
        }
    }

    private suspend fun lookupIntelligence(
        source: ScanSource,
        extraction: ExtractedAndNormalized
    ): List<ThreatIndicator> {
        if (intelligenceProviders.isEmpty() || extraction.normalizedUrls.isEmpty()) {
            return emptyList()
        }

        val lookupKeys = extraction.normalizedUrls
            .map { it.lookupKeys }
            .distinctBy { it.canonicalUrl }

        val request = ThreatLookupRequest(
            source = source,
            urlKeys = lookupKeys
        )

        return buildList {
            intelligenceProviders.forEach { provider ->
                val result = try {
                    provider.lookup(request)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Throwable) {
                    null
                }

                if (result != null && result.status == LookupStatus.SUCCESS) {
                    result.matches.forEach { match ->
                        toActionableIndicatorOrNull(match)?.let(::add)
                    }
                }
            }
        }.distinctBy { it.type to it.summary }
    }

    private fun toActionableIndicatorOrNull(match: ThreatIntelligenceMatch): ThreatIndicator? {
        if (!match.recordValidated) {
            return null
        }
        return when (match.verdict) {
            ThreatIntelligenceVerdict.VERIFIED_MATCH,
            ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL -> ThreatIndicator(
                type = match.indicatorType,
                summary = match.summary,
                riskWeight = match.riskWeight
            )

            ThreatIntelligenceVerdict.INCONCLUSIVE -> null
        }
    }

    private data class ExtractedAndNormalized(
        val localIndicators: List<ThreatIndicator>,
        val normalizedUrls: List<com.sentrix.app.scanner.NormalizedUrl>
    )
}
