package com.sentrix.app.scanner

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.analysis.ThreatIndicators

data class UrlInspectionResult(
    val parseResult: UrlParseResult,
    val indicators: ThreatIndicators
)

/**
 * Performs deterministic, local-only checks on user-provided URL text.
 *
 * The scanner delegates validation, normalization, domain extraction, and
 * canonicalization to [UrlNormalizer] and never follows links, makes network
 * requests, or retains the submitted URL. Its output is evidence, not a
 * statement that a URL is safe or malicious.
 */
class UrlScanner(
    private val urlNormalizer: UrlNormalizer = UrlNormalizer()
) {
    fun inspect(urlText: String): UrlInspectionResult {
        val parseResult = urlNormalizer.parseAndNormalize(urlText)
        val indicators = when (parseResult) {
            is UrlParseResult.Invalid -> unknownEvidence(parseResult.diagnosticMessage)

            is UrlParseResult.NonWebScheme -> ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.SUSPICIOUS_URL,
                        summary = "URL uses a non-web scheme."
                    )
                )
            )

            is UrlParseResult.Valid -> {
                val signals = parseResult.signals
                ThreatIndicators(
                    buildList {
                        if (signals.hasUserInfo) {
                            add(
                                ThreatIndicator(
                                    type = ThreatIndicatorType.SUSPICIOUS_URL,
                                    summary = "URL contains a user-info segment that can obscure its destination."
                                )
                            )
                        }

                        if (signals.isIpAddress) {
                            add(
                                ThreatIndicator(
                                    type = ThreatIndicatorType.IP_ADDRESS_URL,
                                    summary = "URL uses an IP address instead of a domain name."
                                )
                            )
                        }

                        if (signals.isUrlShortener) {
                            add(
                                ThreatIndicator(
                                    type = ThreatIndicatorType.SHORTENED_URL,
                                    summary = "URL uses a shortening service that can hide its final destination."
                                )
                            )
                        }

                        if (signals.isInternationalizedOrPunycode) {
                            add(
                                ThreatIndicator(
                                    type = ThreatIndicatorType.LOOKALIKE_DOMAIN,
                                    summary = "Hostname contains an internationalized label that can resemble another domain."
                                )
                            )
                        }

                        if (signals.hasEncodedDelimiter) {
                            add(
                                ThreatIndicator(
                                    type = ThreatIndicatorType.SUSPICIOUS_URL,
                                    summary = "URL contains encoded delimiter characters that can obscure its structure."
                                )
                            )
                        }
                    }
                )
            }
        }

        return UrlInspectionResult(
            parseResult = parseResult,
            indicators = indicators
        )
    }

    fun scan(urlText: String): ThreatIndicators = inspect(urlText).indicators

    private fun unknownEvidence(summary: String): ThreatIndicators =
        ThreatIndicators(
            listOf(
                ThreatIndicator(
                    type = ThreatIndicatorType.UNKNOWN,
                    summary = summary
                )
            )
        )
}
