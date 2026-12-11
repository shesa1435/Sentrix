package com.sentrix.app.intelligence.feed

import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HttpsPhishingFeedClientTest {

    @Test
    fun clientRejectsNonHttpsUrlsAndNonAllowlistedHostsWithoutConnecting() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val client = HttpsPhishingFeedClient(ioDispatcher = dispatcher)

        val httpResult = client.fetch(
            FeedFetchRequest(
                provider = PhishingFeedProvider.PHISHTANK,
                url = "http://data.phishtank.com/data/online-valid.json.gz"
            )
        )
        assertTrue(httpResult is FeedDownloadResult.PermanentFailure)

        val untrustedHostResult = client.fetch(
            FeedFetchRequest(
                provider = PhishingFeedProvider.PHISHTANK,
                url = "https://untrusted-mirror.example.com/online-valid.json.gz"
            )
        )
        assertTrue(untrustedHostResult is FeedDownloadResult.PermanentFailure)

        val secretKey = "super_secret_app_key_999"
        val badWithKeyResult = client.fetch(
            FeedFetchRequest(
                provider = PhishingFeedProvider.PHISHTANK,
                url = "http://data.phishtank.com/data/$secretKey/online-valid.json.gz"
            )
        )
        assertTrue(badWithKeyResult is FeedDownloadResult.PermanentFailure)
        val message = (badWithKeyResult as FeedDownloadResult.PermanentFailure).reason
        assertFalse(message.contains(secretKey))
    }

    @Test
    fun allowlistIncludesOnlyOfficialProviderHosts() {
        assertTrue("data.phishtank.com" in HttpsPhishingFeedClient.ALLOWED_FEED_HOSTS)
        assertTrue("raw.githubusercontent.com" in HttpsPhishingFeedClient.ALLOWED_FEED_HOSTS)
        assertTrue("openphish.com" in HttpsPhishingFeedClient.ALLOWED_FEED_HOSTS)
        assertFalse("example.com" in HttpsPhishingFeedClient.ALLOWED_FEED_HOSTS)
    }
}
