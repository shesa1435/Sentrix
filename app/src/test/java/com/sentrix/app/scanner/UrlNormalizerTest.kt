package com.sentrix.app.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlNormalizerTest {
    private val normalizer = UrlNormalizer()

    @Test
    fun validHttpAndHttpsUrlsNormalizeHostSchemeAndEmptyPath() {
        val result = normalizer.parseAndNormalize("  HTTPS://WWW.Example.COM/Path?Ref=Home  ")
            as UrlParseResult.Valid

        assertEquals("https", result.normalized.scheme)
        assertEquals("www.example.com", result.normalized.normalizedHost)
        assertEquals("example.com", result.normalized.registrableDomain)
        assertEquals("www", result.normalized.subdomain)
        assertEquals(443, result.normalized.effectivePort)
        assertNull(result.normalized.explicitPort)
        assertFalse(result.normalized.isNonDefaultPort)
        assertEquals("https://www.example.com/Path?Ref=Home", result.normalized.canonicalUrl)
        assertFalse(result.signals.isInternationalizedOrPunycode)
    }

    @Test
    fun trailingDotAndEmptyPathNormalizeCleanly() {
        val result = normalizer.parseAndNormalize("http://Example.ORG.")
            as UrlParseResult.Valid

        assertEquals("example.org", result.normalized.normalizedHost)
        assertEquals("example.org", result.normalized.registrableDomain)
        assertNull(result.normalized.subdomain)
        assertEquals(80, result.normalized.effectivePort)
        assertEquals("http://example.org/", result.normalized.canonicalUrl)
    }

    @Test
    fun defaultPortsAreOmittedAndNonDefaultPortsArePreserved() {
        val httpDefault = normalizer.parseAndNormalize("http://example.com:80/login")
            as UrlParseResult.Valid
        assertEquals(80, httpDefault.normalized.effectivePort)
        assertNull(httpDefault.normalized.explicitPort)
        assertFalse(httpDefault.normalized.isNonDefaultPort)
        assertEquals("http://example.com/login", httpDefault.normalized.canonicalUrl)

        val httpsDefault = normalizer.parseAndNormalize("https://example.com:443/login")
            as UrlParseResult.Valid
        assertEquals(443, httpsDefault.normalized.effectivePort)
        assertNull(httpsDefault.normalized.explicitPort)
        assertFalse(httpsDefault.normalized.isNonDefaultPort)
        assertEquals("https://example.com/login", httpsDefault.normalized.canonicalUrl)

        val customPort = normalizer.parseAndNormalize("https://example.com:8443/login?a=1")
            as UrlParseResult.Valid
        assertEquals(8443, customPort.normalized.effectivePort)
        assertEquals(8443, customPort.normalized.explicitPort)
        assertTrue(customPort.normalized.isNonDefaultPort)
        assertTrue(customPort.signals.isNonDefaultPort)
        assertEquals("https://example.com:8443/login?a=1", customPort.normalized.canonicalUrl)
    }

    @Test
    fun subdomainAndMultiPartPublicSuffixExtractionWorks() {
        val multiSub = normalizer.parseAndNormalize("https://auth.mail.example.com/session")
            as UrlParseResult.Valid
        assertEquals("example.com", multiSub.normalized.registrableDomain)
        assertEquals("auth.mail", multiSub.normalized.subdomain)

        val ukDomain = normalizer.parseAndNormalize("https://login.bank.co.uk/verify")
            as UrlParseResult.Valid
        assertEquals("bank.co.uk", ukDomain.normalized.registrableDomain)
        assertEquals("login", ukDomain.normalized.subdomain)

        val apexInDomain = normalizer.parseAndNormalize("https://portal.co.in")
            as UrlParseResult.Valid
        assertEquals("portal.co.in", apexInDomain.normalized.registrableDomain)
        assertNull(apexInDomain.normalized.subdomain)

        val auDomain = normalizer.parseAndNormalize("https://secure.bank.com.au/auth")
            as UrlParseResult.Valid
        assertEquals("bank.com.au", auDomain.normalized.registrableDomain)
        assertEquals("secure", auDomain.normalized.subdomain)

        val multiTenantHosting = normalizer.parseAndNormalize("https://phish-page.github.io/form")
            as UrlParseResult.Valid
        assertEquals("phish-page.github.io", multiTenantHosting.normalized.registrableDomain)
        assertNull(multiTenantHosting.normalized.subdomain)

        val barePublicSuffix = normalizer.parseAndNormalize("https://co.uk/")
            as UrlParseResult.Valid
        assertNull(barePublicSuffix.normalized.registrableDomain)
        assertNull(barePublicSuffix.normalized.subdomain)

        val localhost = normalizer.parseAndNormalize("http://localhost:8080/test")
            as UrlParseResult.Valid
        assertEquals("localhost", localhost.normalized.normalizedHost)
        assertNull(localhost.normalized.registrableDomain)
        assertNull(localhost.normalized.subdomain)
    }

    @Test
    fun userInfoAndFragmentAreStrippedFromCanonicalLookupUrl() {
        val result = normalizer.parseAndNormalize(
            "https://alice:secretPass@portal.example.com/auth?step=2#section"
        ) as UrlParseResult.Valid

        assertTrue(result.signals.hasUserInfo)
        assertEquals("https://portal.example.com/auth?step=2", result.normalized.canonicalUrl)
        assertFalse(result.normalized.canonicalUrl.contains("alice"))
        assertFalse(result.normalized.canonicalUrl.contains("secretPass"))
        assertFalse(result.normalized.canonicalUrl.contains("section"))
    }

    @Test
    fun encodedDelimitersPreservePathAndTriggerSignal() {
        val result = normalizer.parseAndNormalize(
            "https://example.com/%2Flogin%3Fnext%3D1"
        ) as UrlParseResult.Valid

        assertTrue(result.signals.hasEncodedDelimiter)
        assertEquals("https://example.com/%2Flogin%3Fnext%3D1", result.normalized.canonicalUrl)
    }

    @Test
    fun ipV4AndIpV6LiteralHostsNormalizeWithoutRegistrableDomain() {
        val ipv4 = normalizer.parseAndNormalize("https://192.168.1.25/login")
            as UrlParseResult.Valid
        assertTrue(ipv4.signals.isIpAddress)
        assertEquals("192.168.1.25", ipv4.normalized.normalizedHost)
        assertNull(ipv4.normalized.registrableDomain)
        assertNull(ipv4.normalized.subdomain)

        val ipv6 = normalizer.parseAndNormalize("http://[2001:DB8::1]:8080/status")
            as UrlParseResult.Valid
        assertTrue(ipv6.signals.isIpAddress)
        assertEquals("[2001:db8::1]", ipv6.normalized.normalizedHost)
        assertEquals(8080, ipv6.normalized.explicitPort)
        assertEquals("http://[2001:db8::1]:8080/status", ipv6.normalized.canonicalUrl)
    }

    @Test
    fun punycodeAndUnicodeIdnHostsNormalizeToPunycodeAndFlagLookalike() {
        val punycode = normalizer.parseAndNormalize("https://XN--E1AFMKFD.XN--P1AI/")
            as UrlParseResult.Valid
        assertTrue(punycode.signals.isInternationalizedOrPunycode)
        assertEquals("xn--e1afmkfd.xn--p1ai", punycode.normalized.normalizedHost)

        // Cyrillic 'а' inside otherwise Latin-looking hostname
        val unicodeHomograph = normalizer.parseAndNormalize("https://ex\u0430mple.com/login")
            as UrlParseResult.Valid
        assertTrue(unicodeHomograph.signals.isInternationalizedOrPunycode)
        assertTrue(unicodeHomograph.normalized.normalizedHost.startsWith("xn--"))
        assertEquals("xn--exmple-4nf.com", unicodeHomograph.normalized.normalizedHost)
        assertTrue(unicodeHomograph.normalized.canonicalUrl.startsWith("https://xn--"))
    }

    @Test
    fun shortenerDetectionHandlesCaseSubdomainsAndTrailingDot() {
        listOf(
            "https://BIT.LY/offer",
            "https://m.bit.ly/offer",
            "https://tinyurl.com./promo"
        ).forEach { url ->
            val parsed = normalizer.parseAndNormalize(url) as UrlParseResult.Valid
            assertTrue("Expected shortener signal for $url", parsed.signals.isUrlShortener)
        }
    }

    @Test
    fun lookupKeysProduceDeterministicSha256Hashes() {
        val first = (normalizer.parseAndNormalize("HTTPS://User@Example.COM:443/path?a=1#frag")
            as UrlParseResult.Valid).normalized.lookupKeys
        val second = (normalizer.parseAndNormalize("https://example.com/path?a=1")
            as UrlParseResult.Valid).normalized.lookupKeys

        assertEquals(first, second)
        assertEquals(64, first.urlSha256.length)
        assertEquals(64, first.hostSha256.length)
        assertEquals(64, first.registrableDomainSha256?.length)
        assertTrue(first.urlSha256.all { it in '0'..'9' || it in 'a'..'f' })
        assertNotEquals(first.urlSha256, first.hostSha256)
    }

    @Test
    fun malformedUrlsAreRejectedExplicitlyAndNeverTreatedAsValid() {
        val cases = listOf(
            "" to InvalidUrlReason.EMPTY,
            "   " to InvalidUrlReason.EMPTY,
            "https://exa mple.com" to InvalidUrlReason.INVALID_FORMAT,
            "https://example.com/\nline" to InvalidUrlReason.INVALID_FORMAT,
            "example.com/path" to InvalidUrlReason.MISSING_SCHEME,
            "https:///path" to InvalidUrlReason.MISSING_HOST,
            "https://:443/path" to InvalidUrlReason.MISSING_HOST,
            "https://example.com:0/path" to InvalidUrlReason.INVALID_PORT,
            "https://example.com:70000/path" to InvalidUrlReason.INVALID_PORT,
            "https://999.1.1.1/login" to InvalidUrlReason.INVALID_HOST,
            "https://-bad.example.com/login" to InvalidUrlReason.INVALID_HOST,
            "https://foo..bar.com/login" to InvalidUrlReason.INVALID_HOST
        )

        cases.forEach { (input, expectedReason) ->
            val result = normalizer.parseAndNormalize(input)
            assertTrue("Expected Invalid for '$input' but was $result", result is UrlParseResult.Invalid)
            assertEquals("Wrong reason for '$input'", expectedReason, (result as UrlParseResult.Invalid).reason)
        }
    }

    @Test
    fun nonWebSchemesAreReportedWithoutThrowing() {
        listOf("javascript:alert(1)", "file:///etc/passwd", "ftp://files.example.com/a").forEach { input ->
            val result = normalizer.parseAndNormalize(input)
            assertTrue("Expected NonWebScheme for '$input'", result is UrlParseResult.NonWebScheme)
        }
    }
}
