package com.sentrix.app.intelligence.safebrowsing

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.Base64
import javax.net.ssl.HttpsURLConnection

sealed interface SafeBrowsingHttpResult<out T> {
    data class Success<T>(val data: T) : SafeBrowsingHttpResult<T>
    data class HttpError(val code: Int, val summary: String) : SafeBrowsingHttpResult<Nothing>
    data class NetworkOrParseError(val summary: String) : SafeBrowsingHttpResult<Nothing>
}

interface GoogleSafeBrowsingTransport {
    suspend fun searchHashes(
        apiKey: String,
        hashPrefixesBase64Url: List<String>
    ): SafeBrowsingHttpResult<SearchHashesResult>

    suspend fun batchGetHashLists(
        apiKey: String,
        listNames: List<GoogleSafeBrowsingHashListName>,
        versionsByName: Map<GoogleSafeBrowsingHashListName, ByteArray>,
        maxUpdateEntries: Int = GoogleSafeBrowsingConstants.DEFAULT_MAX_UPDATE_ENTRIES,
        maxDatabaseEntries: Int = GoogleSafeBrowsingConstants.DEFAULT_MAX_DATABASE_ENTRIES
    ): SafeBrowsingHttpResult<List<ParsedHashListUpdate>>
}

/**
 * Strict HTTPS transport for Google Safe Browsing API v5 using [HttpsURLConnection].
 *
 * Security & privacy invariants:
 * - Only connects over HTTPS to `safebrowsing.googleapis.com`.
 * - Disables automatic redirects (`instanceFollowRedirects = false`).
 * - Bounded timeouts and payload sizes.
 * - Never includes API keys or query strings in returned diagnostics or exceptions.
 */
class HttpsGoogleSafeBrowsingClient(
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val baseUrl: String = GoogleSafeBrowsingConstants.BASE_URL,
    private val connectionFactory: (URL) -> HttpURLConnection = { url ->
        url.openConnection() as HttpURLConnection
    }
) : GoogleSafeBrowsingTransport {

    override suspend fun searchHashes(
        apiKey: String,
        hashPrefixesBase64Url: List<String>
    ): SafeBrowsingHttpResult<SearchHashesResult> {
        if (apiKey.isBlank()) {
            return SafeBrowsingHttpResult.NetworkOrParseError("API key is missing.")
        }
        if (hashPrefixesBase64Url.isEmpty() || hashPrefixesBase64Url.size > MAX_PREFIXES_PER_REQUEST) {
            return SafeBrowsingHttpResult.NetworkOrParseError(
                "Invalid hash prefix batch size (${hashPrefixesBase64Url.size})."
            )
        }

        val queryBuilder = StringBuilder()
        queryBuilder.append("key=").append(urlEncode(apiKey.trim()))
        hashPrefixesBase64Url.forEach { prefix ->
            queryBuilder.append("&hashPrefixes=").append(urlEncode(prefix))
        }
        val endpoint = "$baseUrl/hashes:search?$queryBuilder"

        return executeGet(endpoint, MAX_HASH_SEARCH_RESPONSE_BYTES) { bodyBytes, contentType ->
            GoogleSafeBrowsingResponseParser.parseSearchHashesResponse(bodyBytes, contentType)
        }
    }

    override suspend fun batchGetHashLists(
        apiKey: String,
        listNames: List<GoogleSafeBrowsingHashListName>,
        versionsByName: Map<GoogleSafeBrowsingHashListName, ByteArray>,
        maxUpdateEntries: Int,
        maxDatabaseEntries: Int
    ): SafeBrowsingHttpResult<List<ParsedHashListUpdate>> {
        if (apiKey.isBlank()) {
            return SafeBrowsingHttpResult.NetworkOrParseError("API key is missing.")
        }
        if (listNames.isEmpty()) {
            return SafeBrowsingHttpResult.NetworkOrParseError("No hash list names requested.")
        }

        val queryBuilder = StringBuilder()
        queryBuilder.append("key=").append(urlEncode(apiKey.trim()))
        listNames.distinct().forEach { listName ->
            queryBuilder.append("&names=").append(urlEncode(listName.wireName))
        }
        versionsByName.values
            .filter { it.isNotEmpty() }
            .forEach { versionBytes ->
                val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(versionBytes)
                queryBuilder.append("&version=").append(urlEncode(encoded))
            }
        if (maxUpdateEntries >= 1024) {
            queryBuilder.append("&sizeConstraints.maxUpdateEntries=").append(maxUpdateEntries)
        }
        if (maxDatabaseEntries > 0) {
            queryBuilder.append("&sizeConstraints.maxDatabaseEntries=").append(maxDatabaseEntries)
        }

        val endpoint = "$baseUrl/hashLists:batchGet?$queryBuilder"
        return executeGet(endpoint, MAX_BATCH_GET_RESPONSE_BYTES) { bodyBytes, contentType ->
            GoogleSafeBrowsingResponseParser.parseBatchGetHashListsResponse(bodyBytes, contentType)
        }
    }

    private suspend fun <T> executeGet(
        endpoint: String,
        maxBytes: Int,
        parser: (ByteArray, String?) -> T?
    ): SafeBrowsingHttpResult<T> = withContext(ioDispatcher) {
        val url = runCatching { URL(endpoint) }.getOrNull()
            ?: return@withContext SafeBrowsingHttpResult.NetworkOrParseError("Invalid Safe Browsing endpoint URL.")

        if (!url.protocol.equals("https", ignoreCase = true) ||
            !url.host.equals(ALLOWED_HOST, ignoreCase = true)
        ) {
            return@withContext SafeBrowsingHttpResult.NetworkOrParseError(
                "Blocked non-allowlisted Safe Browsing endpoint."
            )
        }

        var connection: HttpURLConnection? = null
        try {
            connection = connectionFactory(url).apply {
                if (this !is HttpsURLConnection && !url.protocol.equals("https", ignoreCase = true)) {
                    throw SecurityException("HTTPS connection required.")
                }
                requestMethod = "GET"
                instanceFollowRedirects = false
                useCaches = false
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                setRequestProperty("Accept", "application/x-protobuf, application/json;q=0.9")
                setRequestProperty("User-Agent", USER_AGENT)
            }

            val code = connection.responseCode
            if (code == HttpURLConnection.HTTP_OK) {
                val bodyBytes = connection.inputStream.use { readBoundedBytes(it, maxBytes) }
                    ?: return@withContext SafeBrowsingHttpResult.NetworkOrParseError(
                        "Safe Browsing response exceeded size limit."
                    )
                val parsed = parser(bodyBytes, connection.contentType)
                    ?: return@withContext SafeBrowsingHttpResult.NetworkOrParseError(
                        "Safe Browsing response could not be parsed."
                    )
                return@withContext SafeBrowsingHttpResult.Success(parsed)
            }

            val errorSummary = when (code) {
                400 -> "HTTP 400: Invalid Safe Browsing request"
                401, 403 -> "HTTP $code: API key rejected or unauthorized"
                429 -> "HTTP 429: Quota or rate limit exceeded"
                in 500..599 -> "HTTP $code: Safe Browsing service temporarily unavailable"
                else -> "HTTP $code: Unexpected Safe Browsing response"
            }
            SafeBrowsingHttpResult.HttpError(code = code, summary = errorSummary)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Throwable) {
            SafeBrowsingHttpResult.NetworkOrParseError("Network error while contacting Safe Browsing.")
        } finally {
            runCatching { connection?.disconnect() }
        }
    }

    private fun readBoundedBytes(input: InputStream, maxBytes: Int): ByteArray? {
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        val out = ByteArrayOutputStream()
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            total += read
            if (total > maxBytes) return null
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    private fun urlEncode(value: String): String =
        URLEncoder.encode(value, Charsets.UTF_8.name())

    private companion object {
        const val ALLOWED_HOST = "safebrowsing.googleapis.com"
        const val USER_AGENT = "Sentrix-Android/1.0 (GoogleSafeBrowsing-v5)"
        const val CONNECT_TIMEOUT_MS = 10_000
        const val READ_TIMEOUT_MS = 15_000
        const val MAX_PREFIXES_PER_REQUEST = 1000
        const val MAX_HASH_SEARCH_RESPONSE_BYTES = 1 * 1024 * 1024
        const val MAX_BATCH_GET_RESPONSE_BYTES = 16 * 1024 * 1024
    }
}
