package com.sentrix.app.intelligence.safebrowsing

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

class HttpsGoogleSafeBrowsingClientTest {

    @Test
    fun enforcesHttpsAllowlistedHostAndParsesResponsesWithoutLeakingApiKey() = runTest {
        val secretKey = "PRIVATE_KEY_DO_NOT_LEAK"
        var capturedUrl: URL? = null

        val client = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.Unconfined,
            connectionFactory = { url ->
                capturedUrl = url
                FakeHttpUrlConnection(
                    url = url,
                    code = 200,
                    body = """{"fullHashes":[],"cacheDuration":"300s"}"""
                )
            }
        )

        val ok = client.searchHashes(secretKey, listOf("AAAAAQ"))
        assertTrue(ok is SafeBrowsingHttpResult.Success)
        assertEquals("https", capturedUrl?.protocol)
        assertEquals("safebrowsing.googleapis.com", capturedUrl?.host)
        assertTrue(capturedUrl?.path?.endsWith("/hashes:search") == true)
        assertTrue(capturedUrl?.query?.contains("hashPrefixes=AAAAAQ") == true)

        val blockedClient = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.Unconfined,
            baseUrl = "https://evil.example.com/v5"
        )
        val blocked = blockedClient.searchHashes(secretKey, listOf("AAAAAQ"))
        assertTrue(blocked is SafeBrowsingHttpResult.NetworkOrParseError)

        val errorClient = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.Unconfined,
            connectionFactory = { url ->
                FakeHttpUrlConnection(url = url, code = 403, body = "Forbidden $secretKey")
            }
        )
        val forbidden = errorClient.searchHashes(secretKey, listOf("AAAAAQ"))
        assertTrue(forbidden is SafeBrowsingHttpResult.HttpError)
        assertEquals(403, (forbidden as SafeBrowsingHttpResult.HttpError).code)
        assertFalse(forbidden.summary.contains(secretKey))

        val timeoutClient = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.Unconfined,
            connectionFactory = { throw java.net.SocketTimeoutException("timeout $secretKey") }
        )
        val timeout = timeoutClient.searchHashes(secretKey, listOf("AAAAAQ"))
        assertTrue(timeout is SafeBrowsingHttpResult.NetworkOrParseError)
        assertFalse((timeout as SafeBrowsingHttpResult.NetworkOrParseError).summary.contains(secretKey))

        val connectFailClient = HttpsGoogleSafeBrowsingClient(
            ioDispatcher = Dispatchers.Unconfined,
            connectionFactory = { throw java.net.ConnectException("unreachable $secretKey") }
        )
        val connectFail = connectFailClient.searchHashes(secretKey, listOf("AAAAAQ"))
        assertTrue(connectFail is SafeBrowsingHttpResult.NetworkOrParseError)
        assertFalse((connectFail as SafeBrowsingHttpResult.NetworkOrParseError).summary.contains(secretKey))
    }

    private class FakeHttpUrlConnection(
        url: URL,
        private val code: Int,
        private val body: String
    ) : HttpURLConnection(url) {
        override fun disconnect() = Unit
        override fun usingProxy(): Boolean = false
        override fun connect() = Unit
        override fun getResponseCode(): Int = code
        override fun getInputStream(): InputStream = ByteArrayInputStream(body.toByteArray(Charsets.UTF_8))
        override fun getErrorStream(): InputStream = ByteArrayInputStream(body.toByteArray(Charsets.UTF_8))
    }
}
