package com.sentrix.app.scanner

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.analysis.ThreatIndicatorType
import java.net.URI
import java.net.URISyntaxException
import java.util.Locale

/**
 * Performs deterministic, local-only checks on user-provided URL text.
 *
 * The scanner does not follow links, make network requests, or retain the submitted
 * URL. Its output is evidence, not a statement that a URL is safe or malicious.
 */
class UrlScanner {
    fun scan(urlText: String): ThreatIndicators {
        val input = urlText.trim()
        if (input.isEmpty()) {
            return unknownEvidence("URL input is empty.")
        }

        val uri = try {
            URI(input)
        } catch (_: URISyntaxException) {
            return unknownEvidence("URL format is invalid.")
        }

        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme.isNullOrBlank()) {
            return unknownEvidence("URL is missing a scheme.")
        }

        if (scheme !in WEB_SCHEMES) {
            return ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.SUSPICIOUS_URL,
                        summary = "URL uses a non-web scheme."
                    )
                )
            )
        }

        val host = uri.host
            ?.trimEnd('.')
            ?.lowercase(Locale.ROOT)
            ?.takeIf { it.isNotBlank() }
            ?: return unknownEvidence("URL is missing a valid hostname.")

        return ThreatIndicators(
            buildList {
                if (uri.userInfo != null) {
                    add(
                        ThreatIndicator(
                            type = ThreatIndicatorType.SUSPICIOUS_URL,
                            summary = "URL contains a user-info segment that can obscure its destination."
                        )
                    )
                }

                if (isIpAddress(host)) {
                    add(
                        ThreatIndicator(
                            type = ThreatIndicatorType.IP_ADDRESS_URL,
                            summary = "URL uses an IP address instead of a domain name."
                        )
                    )
                }

                if (isUrlShortener(host)) {
                    add(
                        ThreatIndicator(
                            type = ThreatIndicatorType.SHORTENED_URL,
                            summary = "URL uses a shortening service that can hide its final destination."
                        )
                    )
                }

                if (containsPunycodeLabel(host)) {
                    add(
                        ThreatIndicator(
                            type = ThreatIndicatorType.LOOKALIKE_DOMAIN,
                            summary = "Hostname contains an internationalized label that can resemble another domain."
                        )
                    )
                }

                if (containsEncodedDelimiter(uri)) {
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

    private fun unknownEvidence(summary: String): ThreatIndicators =
        ThreatIndicators(
            listOf(
                ThreatIndicator(
                    type = ThreatIndicatorType.UNKNOWN,
                    summary = summary
                )
            )
        )

    private fun isUrlShortener(host: String): Boolean =
        URL_SHORTENER_DOMAINS.any { shortener ->
            host == shortener || host.endsWith(".$shortener")
        }

    private fun containsPunycodeLabel(host: String): Boolean =
        host.split('.').any { label -> label.startsWith(PUNYCODE_PREFIX) }

    private fun containsEncodedDelimiter(uri: URI): Boolean =
        listOfNotNull(uri.rawPath, uri.rawQuery, uri.rawFragment)
            .any { component -> ENCODED_DELIMITER.containsMatchIn(component) }

    private fun isIpAddress(host: String): Boolean {
        val normalizedHost = host.removePrefix("[").removeSuffix("]")
        return isIpv4Address(normalizedHost) || isIpv6Literal(normalizedHost)
    }

    private fun isIpv4Address(host: String): Boolean {
        val parts = host.split('.')
        return parts.size == 4 && parts.all { part ->
            part.matches(IPV4_PART) && part.toIntOrNull() in 0..255
        }
    }

    private fun isIpv6Literal(host: String): Boolean =
        ':' in host && host.matches(IPV6_LITERAL)

    private companion object {
        val WEB_SCHEMES = setOf("http", "https")
        val URL_SHORTENER_DOMAINS = setOf(
            "bit.ly",
            "buff.ly",
            "cutt.ly",
            "is.gd",
            "lnkd.in",
            "ow.ly",
            "rb.gy",
            "rebrand.ly",
            "shorturl.at",
            "t.co",
            "tiny.one",
            "tinyurl.com"
        )
        val ENCODED_DELIMITER = Regex("%(?:2f|5c|3f|23|40|25)", RegexOption.IGNORE_CASE)
        val IPV4_PART = Regex("""\d{1,3}""")
        val IPV6_LITERAL = Regex("""[0-9a-fA-F:.]+""")
        const val PUNYCODE_PREFIX = "xn--"
    }
}
