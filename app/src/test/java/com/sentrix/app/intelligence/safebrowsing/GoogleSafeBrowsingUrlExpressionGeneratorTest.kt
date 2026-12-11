package com.sentrix.app.intelligence.safebrowsing

import com.sentrix.app.scanner.PublicSuffixList
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

class GoogleSafeBrowsingUrlExpressionGeneratorTest {

    private val generator = GoogleSafeBrowsingUrlExpressionGenerator(PublicSuffixList.default())

    @Test
    fun generatesOfficialGoogleExampleHostAndPathExpressions() {
        val simple = generator.generate("http://a.b.com/1/2.html?param=1")
        assertNotNull(simple)
        assertEquals(
            listOf(
                "a.b.com/1/2.html?param=1",
                "a.b.com/1/2.html",
                "a.b.com/",
                "a.b.com/1/",
                "b.com/1/2.html?param=1",
                "b.com/1/2.html",
                "b.com/",
                "b.com/1/"
            ),
            simple!!.expressions
        )

        val deepHost = generator.generate("http://a.b.c.d.e.f.com/1.html")
        assertNotNull(deepHost)
        assertEquals(
            listOf(
                "a.b.c.d.e.f.com/1.html",
                "a.b.c.d.e.f.com/",
                "c.d.e.f.com/1.html",
                "c.d.e.f.com/",
                "d.e.f.com/1.html",
                "d.e.f.com/",
                "e.f.com/1.html",
                "e.f.com/",
                "f.com/1.html",
                "f.com/"
            ),
            deepHost!!.expressions
        )

        val ipv4 = generator.generate("http://1.2.3.4/1/")
        assertNotNull(ipv4)
        assertEquals(
            listOf(
                "1.2.3.4/1/",
                "1.2.3.4/"
            ),
            ipv4!!.expressions
        )
    }

    @Test
    fun respectsPublicSuffixListAndCapsPathDepthAndTotalExpressions() {
        val multiLabelTld = generator.generate("https://login.sub.example.co.uk/a/b/c/d/e.html?q=1")
        assertNotNull(multiLabelTld)
        assertTrue(multiLabelTld!!.expressions.any { it.startsWith("example.co.uk/") })
        assertFalse(multiLabelTld.expressions.any { it.startsWith("co.uk/") })
        // Path prefix cap: exact+query, exact, /, /a/, /a/b/, /a/b/c/ (not /a/b/c/d/)
        assertFalse(multiLabelTld.expressions.any { it.endsWith("/a/b/c/d/") })

        val capped = generator.generate("https://1.2.3.4.5.example.com/a/b/c/d/e/f.html?p=1")
        assertNotNull(capped)
        assertTrue(capped!!.expressions.size <= 30)
    }

    @Test
    fun canonicalizesWhitespaceFragmentsEscapingPathsHostsAndIpVariants() {
        val tabCrLfAndFragment = generator.canonicalizeUrl(
            "https://exa\tmple.\rcom/\npath/./sub/../page?x=/../keep#secret-fragment"
        )
        assertNotNull(tabCrLfAndFragment)
        assertEquals("https://example.com/path/page?x=/../keep", tabCrLfAndFragment!!.fullCanonicalUrl)

        val doubleEscaped = generator.canonicalizeUrl("http://example.com/%2520%2561%23test")
        assertNotNull(doubleEscaped)
        assertEquals("http://example.com/%20a%23test", doubleEscaped!!.fullCanonicalUrl)

        val messyDots = generator.canonicalizeUrl("http://..a...b.com../")
        assertEquals("http://a.b.com/", messyDots?.fullCanonicalUrl)

        val hexIpv4 = generator.canonicalizeUrl("http://0x7f.0.0.1/test")
        assertEquals("http://127.0.0.1/test", hexIpv4?.fullCanonicalUrl)

        val octalIpv4 = generator.canonicalizeUrl("http://0177.0.0.1/test")
        assertEquals("http://127.0.0.1/test", octalIpv4?.fullCanonicalUrl)

        val dwordIpv4 = generator.canonicalizeUrl("http://2130706433/test")
        assertEquals("http://127.0.0.1/test", dwordIpv4?.fullCanonicalUrl)

        val ipv4Mapped = generator.canonicalizeUrl("http://[::ffff:192.0.2.128]/login")
        assertEquals("http://192.0.2.128/login", ipv4Mapped?.fullCanonicalUrl)

        val nat64 = generator.canonicalizeUrl("http://[64:ff9b::192.0.2.128]/login")
        assertEquals("http://192.0.2.128/login", nat64?.fullCanonicalUrl)

        val ipv6Rfc5952 = generator.canonicalizeUrl("http://[2001:0DB8:0000:0000:0001:0000:0000:0001]/")
        assertEquals("http://[2001:db8::1:0:0:1]/", ipv6Rfc5952?.fullCanonicalUrl)

        val idn = generator.canonicalizeUrl("https://münchen.de/home")
        assertEquals("https://xn--mnchen-3ya.de/home", idn?.fullCanonicalUrl)
    }

    @Test
    fun derivesSha256FullHashesAndFourBytePrefixes() {
        val generated = generator.generate("https://testsafebrowsing.appspot.com/s/phishing.html")!!
        val expectedFullHash = MessageDigest.getInstance("SHA-256")
            .digest("testsafebrowsing.appspot.com/s/phishing.html".toByteArray(Charsets.UTF_8))

        assertTrue(generated.fullHashHexSet.contains(expectedFullHash.toHexLower()))
        assertTrue(generated.hashPrefixes.all { it.size == 4 })
        assertTrue(generated.uniquePrefixBase64UrlList.all { !it.contains('=') && it.length == 6 })
    }

    @Test
    fun rejectsNonHttpSchemesAndBlankUrls() {
        assertNull(generator.generate(""))
        assertNull(generator.generate("ftp://example.com/file"))
        assertNull(generator.generate("javascript:alert(1)"))
    }
}
