package com.sentrix.app.intelligence.feed

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.net.UnknownHostException
import java.util.Locale
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException

data class FeedFetchRequest(
    val provider: PhishingFeedProvider,
    val url: String = provider.officialFeedUrl,
    val eTag: String? = null
)

sealed interface FeedDownloadResult {
    data class Downloaded(
        val bytes: ByteArray,
        val isGzipped: Boolean,
        val eTag: String? = null
    ) : FeedDownloadResult

    data class NotModified(
        val eTag: String? = null
    ) : FeedDownloadResult

    data class RetryableFailure(
        val reason: String,
        val httpStatusCode: Int? = null
    ) : FeedDownloadResult

    data class PermanentFailure(
        val reason: String,
        val httpStatusCode: Int? = null
    ) : FeedDownloadResult
}

/**
 * Abstraction for HTTPS feed transport so sync orchestration can be tested without network calls.
 */
interface PhishingFeedTransport {
    suspend fun fetch(request: FeedFetchRequest): FeedDownloadResult
}

/**
 * Strict HTTPS-only transport client using [HttpsURLConnection].
 *
 * Security boundaries:
 * - Rejects non-HTTPS URLs and redirects to non-HTTPS or non-allowlisted hosts.
 * - Uses platform TLS certificate and hostname verification with zero custom overrides.
 * - Sends a descriptive `User-Agent` (required by PhishTank) and optional `If-None-Match` ETag.
 * - Rejects incomplete downloads (`bytesRead != Content-Length`) and oversized payloads.
 * - Never sends user-submitted URLs, messages, or history data.
 */
class HttpsPhishingFeedClient(
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMillis: Int = DEFAULT_READ_TIMEOUT_MS
) : PhishingFeedTransport {

    override suspend fun fetch(request: FeedFetchRequest): FeedDownloadResult =
        withContext(ioDispatcher) {
            try {
                executeWithRedirects(request)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: SocketTimeoutException) {
                FeedDownloadResult.RetryableFailure("Connection timed out while fetching ${request.provider.displayName}.")
            } catch (_: UnknownHostException) {
                FeedDownloadResult.RetryableFailure("Network host could not be resolved for ${request.provider.displayName}.")
            } catch (_: SSLException) {
                FeedDownloadResult.PermanentFailure("TLS verification failed for ${request.provider.displayName}.")
            } catch (io: IOException) {
                FeedDownloadResult.RetryableFailure(
                    io.message?.takeIf { it.isNotBlank() }?.let {
                        "Network I/O failure for ${request.provider.displayName}: $it"
                    } ?: "Network I/O failure while fetching ${request.provider.displayName}."
                )
            } catch (_: Throwable) {
                FeedDownloadResult.RetryableFailure("Unexpected transport failure while fetching ${request.provider.displayName}.")
            }
        }

    private fun executeWithRedirects(request: FeedFetchRequest): FeedDownloadResult {
        var currentUri = parseAndValidateFeedUri(request.url)
            ?: return FeedDownloadResult.PermanentFailure(
                "Feed URL must use HTTPS on an allowlisted official host."
            )

        for (redirectCount in 0..MAX_REDIRECTS) {
            val connection = (URL(currentUri.toString()).openConnection() as? HttpsURLConnection)
                ?: return FeedDownloadResult.PermanentFailure("Feed connection did not use HTTPS.")

            try {
                connection.instanceFollowRedirects = false
                connection.requestMethod = "GET"
                connection.connectTimeout = connectTimeoutMillis
                connection.readTimeout = readTimeoutMillis
                connection.useCaches = false
                connection.setRequestProperty("User-Agent", USER_AGENT)
                connection.setRequestProperty("Accept-Encoding", "identity")
                if (redirectCount == 0 && !request.eTag.isNullOrBlank()) {
                    connection.setRequestProperty("If-None-Match", request.eTag)
                }

                connection.connect()
                val statusCode = connection.responseCode
                val responseETag = connection.getHeaderField("ETag")?.trim()?.takeIf { it.isNotEmpty() }

                when (statusCode) {
                    HttpURLConnection.HTTP_OK -> {
                        val contentLength = connection.contentLengthLong
                        if (contentLength > MAX_DOWNLOAD_BYTES) {
                            return FeedDownloadResult.PermanentFailure(
                                "Feed payload exceeded maximum allowed size.",
                                statusCode
                            )
                        }
                        val bytes = connection.inputStream.use { input ->
                            readBoundedBytes(input, MAX_DOWNLOAD_BYTES)
                        } ?: return FeedDownloadResult.PermanentFailure(
                            "Feed download exceeded maximum allowed size.",
                            statusCode
                        )

                        if (contentLength >= 0L && bytes.size.toLong() != contentLength) {
                            return FeedDownloadResult.RetryableFailure(
                                "Feed download was incomplete (${bytes.size} of $contentLength bytes).",
                                statusCode
                            )
                        }

                        val contentEncoding = connection.contentEncoding?.lowercase(Locale.ROOT).orEmpty()
                        val isGzipped = contentEncoding.contains("gzip") ||
                            currentUri.path.orEmpty().lowercase(Locale.ROOT).endsWith(".gz")

                        return FeedDownloadResult.Downloaded(
                            bytes = bytes,
                            isGzipped = isGzipped,
                            eTag = responseETag
                        )
                    }

                    HttpURLConnection.HTTP_NOT_MODIFIED -> {
                        return FeedDownloadResult.NotModified(eTag = responseETag ?: request.eTag)
                    }

                    HttpURLConnection.HTTP_MOVED_PERM,
                    HttpURLConnection.HTTP_MOVED_TEMP,
                    HttpURLConnection.HTTP_SEE_OTHER,
                    307,
                    308 -> {
                        val location = connection.getHeaderField("Location")
                            ?: return FeedDownloadResult.PermanentFailure(
                                "Redirect response missing Location header.",
                                statusCode
                            )
                        val resolved = runCatching { currentUri.resolve(location) }.getOrNull()
                        val validated = resolved?.let { parseAndValidateFeedUri(it.toString()) }
                            ?: return FeedDownloadResult.PermanentFailure(
                                "Rejected redirect to non-HTTPS or non-allowlisted host.",
                                statusCode
                            )
                        currentUri = validated
                    }

                    429, 509 -> {
                        return FeedDownloadResult.RetryableFailure(
                            "${request.provider.displayName} rate-limited request (HTTP $statusCode).",
                            statusCode
                        )
                    }

                    in 500..599 -> {
                        return FeedDownloadResult.RetryableFailure(
                            "${request.provider.displayName} server error (HTTP $statusCode).",
                            statusCode
                        )
                    }

                    else -> {
                        return FeedDownloadResult.PermanentFailure(
                            "${request.provider.displayName} rejected request (HTTP $statusCode).",
                            statusCode
                        )
                    }
                }
            } finally {
                connection.disconnect()
            }
        }

        return FeedDownloadResult.PermanentFailure("Exceeded maximum HTTPS redirect count.")
    }

    private fun parseAndValidateFeedUri(rawUrl: String): URI? {
        val uri = runCatching { URI(rawUrl) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        val host = uri.host?.lowercase(Locale.ROOT) ?: return null
        if (host !in ALLOWED_FEED_HOSTS) return null
        return uri
    }

    private fun readBoundedBytes(
        input: java.io.InputStream,
        maxBytes: Int
    ): ByteArray? {
        val buffer = ByteArray(8192)
        val output = ByteArrayOutputStream()
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            total += read
            if (total > maxBytes) return null
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }

    companion object {
        const val USER_AGENT = "phishtank/sentrix-android"
        private const val DEFAULT_CONNECT_TIMEOUT_MS = 15_000
        private const val DEFAULT_READ_TIMEOUT_MS = 30_000
        private const val MAX_REDIRECTS = 3
        private const val MAX_DOWNLOAD_BYTES = 24 * 1024 * 1024

        val ALLOWED_FEED_HOSTS: Set<String> = setOf(
            "data.phishtank.com",
            "openphish.com",
            "www.openphish.com",
            "raw.githubusercontent.com",
            "objects.githubusercontent.com"
        )
    }
}
