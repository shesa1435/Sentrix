package com.sentrix.app.scanner

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicatorType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlScannerTest {
    private val scanner = UrlScanner()

    @Test
    fun ordinaryHttpAndHttpsUrlsProduceNoIndicators() {
        listOf(
            "http://example.com/news",
            "https://www.example.com/path?ref=home"
        ).forEach { url ->
            assertTrue(scanner.scan(url).detected.isEmpty())
        }
    }

    @Test
    fun emptyInputProducesUnknownEvidence() {
        val evidence = scanner.scan("   ").detected

        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), evidence.types())
        assertEquals("URL input is empty.", evidence.single().summary)
    }

    @Test
    fun malformedUrlProducesUnknownEvidence() {
        val evidence = scanner.scan("https://exa mple.com").detected

        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), evidence.types())
        assertEquals("URL format is invalid.", evidence.single().summary)
    }

    @Test
    fun urlWithoutSchemeProducesUnknownEvidence() {
        val evidence = scanner.scan("example.com/path").detected

        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), evidence.types())
        assertEquals("URL is missing a scheme.", evidence.single().summary)
    }

    @Test
    fun nonWebSchemeProducesSuspiciousUrlEvidence() {
        val evidence = scanner.scan("javascript:alert(1)").detected

        assertEquals(listOf(ThreatIndicatorType.SUSPICIOUS_URL), evidence.types())
        assertEquals("URL uses a non-web scheme.", evidence.single().summary)
    }

    @Test
    fun ipAddressHostProducesIpAddressEvidence() {
        val evidence = scanner.scan("https://192.168.1.25/login").detected

        assertEquals(listOf(ThreatIndicatorType.IP_ADDRESS_URL), evidence.types())
        assertFalse(evidence.single().summary.contains("192.168.1.25"))
    }

    @Test
    fun shortenedUrlProducesShortenerEvidence() {
        val evidence = scanner.scan("https://bit.ly/example").detected

        assertEquals(listOf(ThreatIndicatorType.SHORTENED_URL), evidence.types())
        assertFalse(evidence.single().summary.contains("bit.ly"))
    }

    @Test
    fun userInfoHostnameStructureProducesSuspiciousUrlEvidence() {
        val evidence = scanner.scan("https://trusted.example@evil.example/login").detected

        assertEquals(listOf(ThreatIndicatorType.SUSPICIOUS_URL), evidence.types())
        assertTrue(evidence.single().summary.contains("user-info"))
        assertFalse(evidence.single().summary.contains("trusted.example"))
    }

    @Test
    fun punycodeHostnameProducesLookalikeDomainEvidence() {
        val evidence = scanner.scan("https://xn--e1afmkfd.xn--p1ai/").detected

        assertEquals(listOf(ThreatIndicatorType.LOOKALIKE_DOMAIN), evidence.types())
    }

    @Test
    fun encodedDelimiterProducesSuspiciousUrlEvidence() {
        val evidence = scanner.scan("https://example.com/%2Flogin%3Fcontinue").detected

        assertEquals(listOf(ThreatIndicatorType.SUSPICIOUS_URL), evidence.types())
        assertFalse(evidence.single().summary.contains("%2F"))
    }

    @Test
    fun ordinaryUrlWithNoSuspiciousPatternDoesNotProduceUnknownEvidence() {
        val evidence = scanner.scan("https://example.org/guide").detected

        assertTrue(evidence.isEmpty())
    }

    @Test
    fun unicodeInternationalizedDomainProducesLookalikeEvidenceWithoutExposingHost() {
        val evidence = scanner.scan("https://ex\u0430mple.com/login").detected

        assertEquals(listOf(ThreatIndicatorType.LOOKALIKE_DOMAIN), evidence.types())
        assertFalse(evidence.single().summary.contains("xn--"))
        assertFalse(evidence.single().summary.contains("ex\u0430mple"))
    }

    @Test
    fun uppercaseSubdomainAndTrailingDotShortenersAreDetected() {
        listOf(
            "HTTPS://BIT.LY/example",
            "https://m.bit.ly/example",
            "https://tinyurl.com./example"
        ).forEach { url ->
            assertEquals(listOf(ThreatIndicatorType.SHORTENED_URL), scanner.scan(url).detected.types())
        }
    }

    @Test
    fun malformedIpAndInvalidPortProduceUnknownEvidence() {
        val badIp = scanner.scan("https://999.1.1.1/login").detected
        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), badIp.types())

        val badPort = scanner.scan("https://example.com:99999/login").detected
        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), badPort.types())
    }

    private fun List<ThreatIndicator>.types(): List<ThreatIndicatorType> = map { it.type }
}
