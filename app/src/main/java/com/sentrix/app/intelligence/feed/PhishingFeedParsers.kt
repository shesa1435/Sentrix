package com.sentrix.app.intelligence.feed

import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.intelligence.local.PhishingIndicatorRecord
import com.sentrix.app.intelligence.local.PhishingMatchScope
import com.sentrix.app.intelligence.local.PhishingRecordStatus
import com.sentrix.app.intelligence.local.PhishingRecordValidator
import com.sentrix.app.intelligence.local.PhishingThreatCategory
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.time.Instant
import java.util.Locale
import java.util.zip.GZIPInputStream

/**
 * Deterministic, privacy-preserving parsers for official PhishTank and OpenPhish feeds.
 *
 * Security invariants:
 * - Never emits raw URLs into [PhishingIndicatorRecord.metadataNote] or error messages.
 * - Emits only [PhishingMatchScope.EXACT_URL] SHA-256 records so shared hosting domains
 *   are not blanketed by a single reported URL.
 * - Rejects HTML, XML, error pages, truncated archives, empty feeds, and feeds whose
 *   malformed ratio indicates corruption or captive-portal tampering.
 */
interface PhishingFeedParser {
    val provider: PhishingFeedProvider

    fun parse(
        rawBytes: ByteArray,
        nowEpochMillis: Long,
        isGzipped: Boolean = false
    ): FeedParseResult
}

class PhishTankFeedParser(
    private val urlNormalizer: UrlNormalizer
) : PhishingFeedParser {

    override val provider: PhishingFeedProvider = PhishingFeedProvider.PHISHTANK

    override fun parse(
        rawBytes: ByteArray,
        nowEpochMillis: Long,
        isGzipped: Boolean
    ): FeedParseResult {
        if (rawBytes.isEmpty()) {
            return FeedParseResult.Invalid(provider, "PhishTank feed response was empty.")
        }

        val jsonBytes = if (isGzipped || hasGzipMagic(rawBytes)) {
            decompressGzipBounded(rawBytes)
                ?: return FeedParseResult.Invalid(
                    provider,
                    "PhishTank compressed archive failed decompression or exceeded size limit."
                )
        } else {
            rawBytes
        }

        val text = runCatching { String(jsonBytes, Charsets.UTF_8).trim() }
            .getOrNull()
            ?.takeIf { it.isNotEmpty() }
            ?: return FeedParseResult.Invalid(provider, "PhishTank feed payload was empty.")

        if (!text.startsWith("[")) {
            return FeedParseResult.Invalid(
                provider,
                "PhishTank feed payload did not contain a JSON array."
            )
        }

        val rootElement = try {
            JSON.parseToJsonElement(text)
        } catch (_: Throwable) {
            return FeedParseResult.Invalid(
                provider,
                "PhishTank JSON payload was malformed or truncated."
            )
        }

        val array = rootElement as? JsonArray
            ?: return FeedParseResult.Invalid(
                provider,
                "PhishTank root JSON element was not an array."
            )

        if (array.isEmpty()) {
            return FeedParseResult.Invalid(provider, "PhishTank feed array contained zero entries.")
        }

        val parsedRecords = ArrayList<PhishingIndicatorRecord>(array.size.coerceAtMost(8192))
        var skippedCount = 0

        for (element in array) {
            val record = parseEntry(element, nowEpochMillis)
            if (record != null) {
                parsedRecords += record
            } else {
                skippedCount++
            }
        }

        if (parsedRecords.isEmpty()) {
            return FeedParseResult.Invalid(
                provider,
                "PhishTank feed contained no valid verified online phishing URLs."
            )
        }

        val deduplicated = PhishingRecordValidator.deduplicate(parsedRecords, nowEpochMillis)
        return FeedParseResult.Success(
            provider = provider,
            records = deduplicated,
            totalEntriesSeen = array.size,
            skippedEntriesCount = skippedCount
        )
    }

    private fun parseEntry(
        element: JsonElement,
        nowEpochMillis: Long
    ): PhishingIndicatorRecord? {
        val obj = element as? JsonObject ?: return null

        val phishId = (obj["phish_id"] as? JsonPrimitive)?.contentOrNull?.trim()
            ?.toLongOrNull()?.takeIf { it > 0L }
            ?: return null

        val verified = (obj["verified"] as? JsonPrimitive)?.contentOrNull?.trim()
            ?.lowercase(Locale.ROOT)
        val online = (obj["online"] as? JsonPrimitive)?.contentOrNull?.trim()
            ?.lowercase(Locale.ROOT)
        if (verified != "yes" || online != "yes") {
            return null
        }

        val rawUrl = (obj["url"] as? JsonPrimitive)?.contentOrNull?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: return null

        val parsedUrl = urlNormalizer.parseAndNormalize(rawUrl) as? UrlParseResult.Valid
            ?: return null

        val recordedAt = parseTimestamp(
            verificationTime = (obj["verification_time"] as? JsonPrimitive)?.contentOrNull,
            submissionTime = (obj["submission_time"] as? JsonPrimitive)?.contentOrNull,
            fallbackEpochMillis = nowEpochMillis
        ) ?: return null

        val effectiveRecordedAt = recordedAt.coerceAtMost(nowEpochMillis)
        val expiresAt = nowEpochMillis + PHISHTANK_RECORD_TTL_MILLIS
        val note = "phishtank-id=$phishId;transport=tls;verified=yes;no-sig"
            .take(PhishingRecordValidator.MAX_METADATA_NOTE_LENGTH)

        val candidate = PhishingIndicatorRecord(
            scope = PhishingMatchScope.EXACT_URL,
            lookupKeySha256 = parsedUrl.normalized.lookupKeys.urlSha256,
            indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
            threatCategory = PhishingThreatCategory.PHISHING,
            sourceId = provider.sourceId,
            status = PhishingRecordStatus.ACTIVE,
            recordedAtEpochMillis = effectiveRecordedAt,
            expiresAtEpochMillis = expiresAt,
            confidenceHint = PHISHTANK_CONFIDENCE_HINT,
            metadataNote = note
        )

        return if (PhishingRecordValidator.validateStructure(candidate) == null) {
            candidate
        } else {
            null
        }
    }

    private fun parseTimestamp(
        verificationTime: String?,
        submissionTime: String?,
        fallbackEpochMillis: Long
    ): Long? {
        val candidate = verificationTime?.trim()?.takeIf { it.isNotEmpty() }
            ?: submissionTime?.trim()?.takeIf { it.isNotEmpty() }
            ?: return fallbackEpochMillis

        return runCatching {
            Instant.parse(candidate).toEpochMilli().takeIf { it >= 0L }
        }.getOrNull()
    }

    private fun hasGzipMagic(bytes: ByteArray): Boolean =
        bytes.size >= 2 && bytes[0] == 0x1F.toByte() && bytes[1] == 0x8B.toByte()

    private fun decompressGzipBounded(compressedBytes: ByteArray): ByteArray? = runCatching {
        GZIPInputStream(ByteArrayInputStream(compressedBytes)).use { gzip ->
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            var totalRead = 0
            while (true) {
                val count = gzip.read(buffer)
                if (count == -1) break
                totalRead += count
                if (totalRead > MAX_DECOMPRESSED_BYTES) {
                    return null
                }
                output.write(buffer, 0, count)
            }
            output.toByteArray()
        }
    }.getOrNull()

    companion object {
        const val PHISHTANK_RECORD_TTL_MILLIS = 7L * 24L * 60L * 60L * 1000L
        private const val PHISHTANK_CONFIDENCE_HINT = 75
        private const val MAX_DECOMPRESSED_BYTES = 48 * 1024 * 1024
        private val JSON = Json { ignoreUnknownKeys = true }
    }
}

class OpenPhishFeedParser(
    private val urlNormalizer: UrlNormalizer
) : PhishingFeedParser {

    override val provider: PhishingFeedProvider = PhishingFeedProvider.OPENPHISH

    override fun parse(
        rawBytes: ByteArray,
        nowEpochMillis: Long,
        isGzipped: Boolean
    ): FeedParseResult {
        if (rawBytes.isEmpty()) {
            return FeedParseResult.Invalid(provider, "OpenPhish feed response was empty.")
        }
        if (rawBytes.size > MAX_FEED_BYTES) {
            return FeedParseResult.Invalid(provider, "OpenPhish feed exceeded maximum size.")
        }

        val text = runCatching { String(rawBytes, Charsets.UTF_8) }.getOrNull()
            ?: return FeedParseResult.Invalid(provider, "OpenPhish feed could not be decoded.")

        val trimmedStart = text.trimStart().lowercase(Locale.ROOT)
        if (trimmedStart.startsWith("<!doctype") ||
            trimmedStart.startsWith("<html") ||
            trimmedStart.startsWith("<?xml") ||
            trimmedStart.startsWith("{") ||
            trimmedStart.startsWith("[")
        ) {
            return FeedParseResult.Invalid(
                provider,
                "OpenPhish response appeared to be HTML/XML/JSON rather than feed.txt."
            )
        }

        val lines = text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toList()

        if (lines.isEmpty()) {
            return FeedParseResult.Invalid(provider, "OpenPhish feed contained zero URL lines.")
        }

        val parsedRecords = ArrayList<PhishingIndicatorRecord>(lines.size.coerceAtMost(4096))
        var skippedCount = 0
        val expiresAt = nowEpochMillis + OPENPHISH_RECORD_TTL_MILLIS

        for (line in lines) {
            val parsedUrl = urlNormalizer.parseAndNormalize(line) as? UrlParseResult.Valid
            if (parsedUrl == null) {
                skippedCount++
                continue
            }

            val candidate = PhishingIndicatorRecord(
                scope = PhishingMatchScope.EXACT_URL,
                lookupKeySha256 = parsedUrl.normalized.lookupKeys.urlSha256,
                indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
                threatCategory = PhishingThreatCategory.PHISHING,
                sourceId = provider.sourceId,
                status = PhishingRecordStatus.ACTIVE,
                recordedAtEpochMillis = nowEpochMillis,
                expiresAtEpochMillis = expiresAt,
                confidenceHint = OPENPHISH_CONFIDENCE_HINT,
                metadataNote = "openphish-https;transport=tls;community-no-sig"
            )
            if (PhishingRecordValidator.validateStructure(candidate) == null) {
                parsedRecords += candidate
            } else {
                skippedCount++
            }
        }

        if (parsedRecords.isEmpty()) {
            return FeedParseResult.Invalid(
                provider,
                "OpenPhish feed contained zero valid web URLs."
            )
        }

        if (skippedCount * 2 > lines.size) {
            return FeedParseResult.Invalid(
                provider,
                "OpenPhish feed had excessive malformed lines ($skippedCount/${lines.size})."
            )
        }

        val deduplicated = PhishingRecordValidator.deduplicate(parsedRecords, nowEpochMillis)
        return FeedParseResult.Success(
            provider = provider,
            records = deduplicated,
            totalEntriesSeen = lines.size,
            skippedEntriesCount = skippedCount
        )
    }

    companion object {
        const val OPENPHISH_RECORD_TTL_MILLIS = 3L * 24L * 60L * 60L * 1000L
        private const val OPENPHISH_CONFIDENCE_HINT = 55
        private const val MAX_FEED_BYTES = 16 * 1024 * 1024
    }
}
