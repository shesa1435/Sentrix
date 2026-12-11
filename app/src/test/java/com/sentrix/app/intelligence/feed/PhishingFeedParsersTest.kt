package com.sentrix.app.intelligence.feed

import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.intelligence.local.PhishingMatchScope
import com.sentrix.app.intelligence.local.PhishingRecordStatus
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream

class PhishingFeedParsersTest {

    private val urlNormalizer = UrlNormalizer(PublicSuffixList.default())
    private val phishTankParser = PhishTankFeedParser(urlNormalizer)
    private val openPhishParser = OpenPhishFeedParser(urlNormalizer)
    private val now = 1_765_000_000_000L

    @Test
    fun phishTankParserParsesPlainJsonAndGzipAndFiltersInvalidEntries() {
        val secretUrl = "https://login-check.example.com:443/Auth?token=secret123#frag"
        val json = """
            [
              {
                "phish_id": 1001,
                "url": "$secretUrl",
                "submission_time": "2026-01-01T10:00:00Z",
                "verified": "yes",
                "verification_time": "2026-01-01T11:00:00Z",
                "online": "yes"
              },
              {
                "phish_id": 1002,
                "url": "https://unverified.example.org/login",
                "verified": "no",
                "online": "yes"
              },
              {
                "phish_id": 1003,
                "url": "https://offline.example.org/login",
                "verified": "yes",
                "online": "no"
              },
              {
                "phish_id": -5,
                "url": "https://badid.example.org/login",
                "verified": "yes",
                "online": "yes"
              },
              {
                "phish_id": 1004,
                "url": "javascript:alert(1)",
                "verified": "yes",
                "online": "yes"
              }
            ]
        """.trimIndent()

        val plainResult = phishTankParser.parse(json.toByteArray(Charsets.UTF_8), now, isGzipped = false)
        assertTrue(plainResult is FeedParseResult.Success)
        plainResult as FeedParseResult.Success
        assertEquals(1, plainResult.records.size)
        assertEquals(5, plainResult.totalEntriesSeen)
        assertEquals(4, plainResult.skippedEntriesCount)

        val record = plainResult.records.single()
        val expectedHash = (urlNormalizer.parseAndNormalize(secretUrl) as UrlParseResult.Valid)
            .normalized.lookupKeys.urlSha256
        assertEquals(PhishingMatchScope.EXACT_URL, record.scope)
        assertEquals(expectedHash, record.lookupKeySha256)
        assertEquals(ThreatIndicatorType.REPORTED_PHISHING_URL, record.indicatorType)
        assertEquals(PhishingFeedProvider.PHISHTANK.sourceId, record.sourceId)
        assertEquals(PhishingRecordStatus.ACTIVE, record.status)
        assertEquals(now + PhishTankFeedParser.PHISHTANK_RECORD_TTL_MILLIS, record.expiresAtEpochMillis)
        assertFalse(record.metadataNote.contains("login-check.example.com", ignoreCase = true))
        assertFalse(record.metadataNote.contains("secret123", ignoreCase = true))

        val gzipped = gzip(json.toByteArray(Charsets.UTF_8))
        val gzipResult = phishTankParser.parse(gzipped, now, isGzipped = true)
        assertTrue(gzipResult is FeedParseResult.Success)
        assertEquals(record.lookupKeySha256, (gzipResult as FeedParseResult.Success).records.single().lookupKeySha256)
    }

    @Test
    fun phishTankParserRejectsEmptyHtmlMalformedJsonAndTruncatedGzip() {
        assertTrue(phishTankParser.parse(ByteArray(0), now) is FeedParseResult.Invalid)
        assertTrue(
            phishTankParser.parse("<html><body>Rate limited</body></html>".toByteArray(), now)
                is FeedParseResult.Invalid
        )
        assertTrue(phishTankParser.parse("[]".toByteArray(), now) is FeedParseResult.Invalid)
        assertTrue(phishTankParser.parse("[{\"phish_id\": 1".toByteArray(), now) is FeedParseResult.Invalid)

        val truncatedGzip = gzip("[{\"phish_id\":1}]".toByteArray()).copyOf(8)
        assertTrue(phishTankParser.parse(truncatedGzip, now, isGzipped = true) is FeedParseResult.Invalid)
    }

    @Test
    fun openPhishParserParsesValidTextFeedAndRejectsHtmlOrExcessiveMalformedLines() {
        val feedText = """
            # OpenPhish Community Feed
            https://phish-one.example.com/signin?id=42
            http://phish-two.example.org/bank/login#frag
            not-a-valid-url
        """.trimIndent()

        val result = openPhishParser.parse(feedText.toByteArray(Charsets.UTF_8), now)
        assertTrue(result is FeedParseResult.Success)
        result as FeedParseResult.Success
        assertEquals(2, result.records.size)
        assertEquals(3, result.totalEntriesSeen)
        assertEquals(1, result.skippedEntriesCount)
        assertTrue(result.records.all { it.scope == PhishingMatchScope.EXACT_URL })
        assertTrue(result.records.all { it.sourceId == PhishingFeedProvider.OPENPHISH.sourceId })
        assertTrue(result.records.none { it.metadataNote.contains("phish-one", ignoreCase = true) })

        // Reject HTML, JSON, empty, and >50% malformed feeds.
        assertTrue(openPhishParser.parse(ByteArray(0), now) is FeedParseResult.Invalid)
        assertTrue(
            openPhishParser.parse("<!DOCTYPE html><html>error</html>".toByteArray(), now)
                is FeedParseResult.Invalid
        )
        assertTrue(
            openPhishParser.parse("{\"error\":\"blocked\"}".toByteArray(), now)
                is FeedParseResult.Invalid
        )
        val mostlyMalformed = """
            https://valid.example.com/login
            bad-line-1
            bad-line-2
            bad-line-3
        """.trimIndent()
        assertTrue(
            openPhishParser.parse(mostlyMalformed.toByteArray(Charsets.UTF_8), now)
                is FeedParseResult.Invalid
        )
    }

    @Test
    fun feedConfigurationValidatesKeysAndEnforcesOpenPhishDefaultGate() {
        val defaultConfig = PhishingFeedConfiguration()
        assertTrue(defaultConfig.isEnabled(PhishingFeedProvider.PHISHTANK))
        assertFalse(defaultConfig.isEnabled(PhishingFeedProvider.OPENPHISH))
        assertFalse(defaultConfig.hasPhishTankAppKey)
        assertEquals(
            "https://data.phishtank.com/data/online-valid.json.gz",
            defaultConfig.resolveFeedUrl(PhishingFeedProvider.PHISHTANK)
        )

        val keyedConfig = PhishingFeedConfiguration(
            phishtankAppKey = "valid_app_key-123",
            openPhishWrittenPermissionGranted = true
        )
        assertTrue(keyedConfig.hasPhishTankAppKey)
        assertTrue(keyedConfig.isEnabled(PhishingFeedProvider.OPENPHISH))
        assertEquals(
            "https://data.phishtank.com/data/valid_app_key-123/online-valid.json.gz",
            keyedConfig.resolveFeedUrl(PhishingFeedProvider.PHISHTANK)
        )

        val injectedKeyConfig = PhishingFeedConfiguration(phishtankAppKey = "bad/path/../key")
        assertNull(injectedKeyConfig.sanitizedPhishTankKey())
        assertEquals(
            "https://data.phishtank.com/data/online-valid.json.gz",
            injectedKeyConfig.resolveFeedUrl(PhishingFeedProvider.PHISHTANK)
        )
    }

    private fun gzip(bytes: ByteArray): ByteArray =
        ByteArrayOutputStream().use { out ->
            GZIPOutputStream(out).use { it.write(bytes) }
            out.toByteArray()
        }
}
