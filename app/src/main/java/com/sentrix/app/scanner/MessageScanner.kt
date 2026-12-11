package com.sentrix.app.scanner

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.analysis.ThreatIndicatorType
import java.util.Locale

data class MessageInspectionResult(
    val indicators: ThreatIndicators,
    val urlInspections: List<UrlInspectionResult>
)

/**
 * Performs deterministic, local-only checks on user-provided message text.
 *
 * The scanner emits explainable warning signals rather than declaring a message
 * malicious or safe. It neither logs nor retains the message or extracted URLs.
 */
class MessageScanner(
    private val urlScanner: UrlScanner = UrlScanner()
) {
    fun inspect(message: String): MessageInspectionResult {
        val input = message.trim()
        if (input.isEmpty()) {
            return MessageInspectionResult(
                indicators = ThreatIndicators(
                    listOf(
                        ThreatIndicator(
                            type = ThreatIndicatorType.UNKNOWN,
                            summary = "Message input is empty."
                        )
                    )
                ),
                urlInspections = emptyList()
            )
        }

        val urlInspections = extractUrls(input).map { url ->
            urlScanner.inspect(url)
        }

        val indicators = buildList {
            if (containsDirectPattern(input, URGENCY_PATTERNS)) {
                add(
                    ThreatIndicator(
                        type = ThreatIndicatorType.URGENT_LANGUAGE,
                        summary = "Message uses urgency or an account-access threat to pressure action."
                    )
                )
            }

            if (containsDirectPattern(input, CREDENTIAL_REQUEST_PATTERNS)) {
                add(
                    ThreatIndicator(
                        type = ThreatIndicatorType.CREDENTIAL_REQUEST,
                        summary = "Message requests account credentials or a secret authentication detail."
                    )
                )
            }

            if (containsDirectPattern(input, OTP_REQUEST_PATTERNS)) {
                add(
                    ThreatIndicator(
                        type = ThreatIndicatorType.OTP_REQUEST,
                        summary = "Message requests a one-time password or verification code."
                    )
                )
            }

            if (containsDirectPattern(input, UPI_PIN_REQUEST_PATTERNS)) {
                add(
                    ThreatIndicator(
                        type = ThreatIndicatorType.UPI_PIN_REQUEST,
                        summary = "Message requests a UPI PIN, including as a condition to receive money."
                    )
                )
            }

            if (containsDirectPattern(input, PAYMENT_REQUEST_PATTERNS)) {
                add(
                    ThreatIndicator(
                        type = ThreatIndicatorType.PAYMENT_REQUEST,
                        summary = "Message requests an unexpected payment, fee, or advance deposit."
                    )
                )
            }

            if (containsDirectPattern(input, MALWARE_DOWNLOAD_PATTERNS)) {
                add(
                    ThreatIndicator(
                        type = ThreatIndicatorType.MALWARE_DOWNLOAD_REQUEST,
                        summary = "Message instructs the recipient to install an unofficial app or APK."
                    )
                )
            }

            urlInspections.forEach { inspection ->
                addAll(inspection.indicators.detected)
            }
        }

        return MessageInspectionResult(
            indicators = ThreatIndicators(indicators.distinctBy { it.type }),
            urlInspections = urlInspections
        )
    }

    fun scan(message: String): ThreatIndicators = inspect(message).indicators

    private fun containsDirectPattern(input: String, patterns: List<Regex>): Boolean =
        patterns.any { pattern ->
            pattern.findAll(input).any { match ->
                !hasEducationalOrWarningContext(input, match.range.first)
            }
        }

    private fun hasEducationalOrWarningContext(input: String, matchStart: Int): Boolean {
        val contextStart = (matchStart - CONTEXT_LENGTH).coerceAtLeast(0)
        val context = input.substring(contextStart, matchStart).lowercase(Locale.ROOT)
        return EDUCATIONAL_CONTEXT.containsMatchIn(context)
    }

    private fun extractUrls(input: String): List<String> =
        URL_PATTERN.findAll(input)
            .map { match -> match.value.trimEnd(*TRAILING_URL_PUNCTUATION) }
            .filter { it.isNotEmpty() }
            .distinct()
            .toList()

    private companion object {
        const val CONTEXT_LENGTH = 48
        val TRAILING_URL_PUNCTUATION = charArrayOf('.', ',', ';', ':', '!', '?', ')', ']', '}')

        val URL_PATTERN = Regex("""https?://[^\s<>()\[\]{}"']+""", RegexOption.IGNORE_CASE)

        val EDUCATIONAL_CONTEXT = Regex(
            """\b(?:never|do\s+not|don't|avoid|should\s+not|must\s+not|warning|beware|reminder)\b""",
            RegexOption.IGNORE_CASE
        )

        val URGENCY_PATTERNS = listOf(
            Regex(
                """\b(?:account|profile|card)\b.{0,60}\b(?:will\s+be\s+)?(?:suspended|blocked|disabled|locked)\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:act|respond|verify|update|click|pay|confirm)\b.{0,24}\b(?:immediately|urgent(?:ly)?|now|today)\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:within|before)\s+\d+\s+(?:minutes?|hours?|days?)\b.{0,48}\b(?:verify|update|pay|respond|click|confirm)\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:verify|update|pay|respond|click|confirm)\b.{0,48}\b(?:within|before)\s+\d+\s+(?:minutes?|hours?|days?)\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:legal\s+action|arrest|lose\s+access|permanently\s+blocked)\b.{0,48}\b(?:verify|update|pay|respond|click|confirm)\b""",
                RegexOption.IGNORE_CASE
            )
        )

        val CREDENTIAL_REQUEST_PATTERNS = listOf(
            Regex(
                """\b(?:share|send|provide|enter|reveal|confirm|submit|update)\s+(?:your\s+)?(?:password|login\s+(?:details|credentials)|credentials|secret\s+(?:answer|details))\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:username|user\s*id)\s+(?:and|&)\s+(?:your\s+)?password\b""",
                RegexOption.IGNORE_CASE
            )
        )

        val OTP_REQUEST_PATTERNS = listOf(
            Regex(
                """\b(?:share|send|forward|provide|enter|reveal|tell)\s+(?:us\s+)?(?:your\s+|the\s+)?(?:otp|one[-\s]?time\s+(?:password|code)|verification\s+code)\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:share|send|forward|provide|enter|reveal|tell)\b.{0,48}\b(?:otp|one[-\s]?time\s+(?:password|code)|verification\s+code)\b""",
                RegexOption.IGNORE_CASE
            )
        )

        val UPI_PIN_REQUEST_PATTERNS = listOf(
            Regex(
                """\b(?:share|send|provide|enter|reveal|use)\s+(?:your\s+)?upi\s*pin\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:receive|get|claim)\s+(?:the\s+)?money\b.{0,64}\b(?:enter|use)\s+(?:your\s+)?upi\s*pin\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:enter|use)\s+(?:your\s+)?upi\s*pin\b.{0,64}\b(?:receive|get|claim)\s+(?:the\s+)?money\b""",
                RegexOption.IGNORE_CASE
            )
        )

        val PAYMENT_REQUEST_PATTERNS = listOf(
            Regex(
                """\b(?:pay|send|transfer|deposit)\s+(?:an?\s+|the\s+)?(?:processing|release|activation|advance|verification)?\s*(?:fee|charge|amount|money|deposit)\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:claim\s+(?:your\s+)?(?:reward|refund|prize)|you(?:'|’)ve\s+won|congratulations)\b.{0,96}\b(?:pay|fee|charge|deposit)\b""",
                RegexOption.IGNORE_CASE
            )
        )

        val MALWARE_DOWNLOAD_PATTERNS = listOf(
            Regex(
                """\b(?:download|install)\s+(?:this\s+|the\s+|our\s+)?(?:apk|application|app)\b.{0,96}\b(?:receive|claim|unlock|activate|continue|verify)\b""",
                RegexOption.IGNORE_CASE
            ),
            Regex(
                """\b(?:download|install)\b.{0,64}\b(?:unofficial|unknown|third[-\s]?party|outside\s+(?:the\s+)?play\s+store)\b""",
                RegexOption.IGNORE_CASE
            )
        )
    }
}
