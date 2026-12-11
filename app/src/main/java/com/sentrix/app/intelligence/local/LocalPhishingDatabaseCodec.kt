package com.sentrix.app.intelligence.local

import com.sentrix.app.analysis.ThreatIndicatorType
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.security.MessageDigest

sealed interface DatabaseReadResult {
    data class Success(
        val metadata: PhishingDatabaseMetadata,
        val records: List<PhishingIndicatorRecord>
    ) : DatabaseReadResult

    data object Missing : DatabaseReadResult

    data class InvalidOrCorrupted(val reason: String) : DatabaseReadResult
}

/**
 * Binary codec and integrity validator for Sentrix local phishing database (`SXDB` v1).
 *
 * Binary layout:
 * - `magic` (4 bytes): ASCII `"SXDB"`
 * - `schemaVersion` (4 bytes, big-endian Int): `1`
 * - `createdAtEpochMillis` (8 bytes, big-endian Long): non-negative creation time
 * - `feedSummary` (4-byte byte length + UTF-8 bytes, max 128 chars)
 * - `recordCount` (4 bytes, big-endian Int): `0..MAX_RECORDS`
 * - `payloadSha256` (32 bytes): SHA-256 digest of the exact serialized payload bytes
 * - `payload` (remaining bytes): `recordCount` serialized [PhishingIndicatorRecord] entries
 *
 * Every read verifies magic bytes, schema version, bounded lengths, SHA-256 payload digest,
 * per-record structural invariants, and exact end-of-stream with zero trailing bytes.
 */
object LocalPhishingDatabaseCodec {
    const val SCHEMA_VERSION = 1
    const val MAX_RECORDS = 500_000
    const val MAX_FEED_SUMMARY_LENGTH = 128
    const val MAX_DATABASE_FILE_BYTES = 64 * 1024 * 1024 // 64 MiB

    private val MAGIC_BYTES = byteArrayOf('S'.code.toByte(), 'X'.code.toByte(), 'D'.code.toByte(), 'B'.code.toByte())
    private const val SHA256_BYTE_LENGTH = 32
    private const val HEX_DIGEST_BYTE_LENGTH = 64
    private const val MAX_ENUM_NAME_BYTES = 64
    private const val MAX_SOURCE_ID_BYTES = 128
    private const val MAX_FEED_SUMMARY_BYTES = 512
    private const val MAX_METADATA_NOTE_BYTES = 640
    private const val MIN_HEADER_BYTES = 4 + 4 + 8 + 4 + 4 + 32

    fun encode(
        records: List<PhishingIndicatorRecord>,
        createdAtEpochMillis: Long,
        feedSummary: String = "local-snapshot",
        nowEpochMillis: Long = createdAtEpochMillis
    ): ByteArray {
        require(createdAtEpochMillis >= 0L) { "Created timestamp must be non-negative." }
        val cleanSummary = feedSummary.trim()
        require(cleanSummary.isNotEmpty() && cleanSummary.length <= MAX_FEED_SUMMARY_LENGTH) {
            "Feed summary must be between 1 and $MAX_FEED_SUMMARY_LENGTH characters."
        }
        require(cleanSummary.none { it.isISOControl() }) {
            "Feed summary must not contain control characters."
        }

        records.forEach { record ->
            val validationError = PhishingRecordValidator.validateStructure(record)
            require(validationError == null) {
                validationError ?: "Invalid phishing indicator record."
            }
        }

        val deduplicated = PhishingRecordValidator.deduplicate(records, nowEpochMillis)
        require(deduplicated.size <= MAX_RECORDS) {
            "Record count ${deduplicated.size} exceeds maximum $MAX_RECORDS."
        }

        val payloadBytes = serializePayload(deduplicated)
        val payloadDigest = MessageDigest.getInstance("SHA-256").digest(payloadBytes)

        val output = ByteArrayOutputStream(MIN_HEADER_BYTES + cleanSummary.length + payloadBytes.size)
        DataOutputStream(output).use { stream ->
            stream.write(MAGIC_BYTES)
            stream.writeInt(SCHEMA_VERSION)
            stream.writeLong(createdAtEpochMillis)
            writeBoundedUtf8(stream, cleanSummary, MAX_FEED_SUMMARY_BYTES)
            stream.writeInt(deduplicated.size)
            stream.write(payloadDigest)
            stream.write(payloadBytes)
            stream.flush()
        }
        return output.toByteArray()
    }

    fun readAndValidate(file: File): DatabaseReadResult {
        if (!file.exists()) {
            return DatabaseReadResult.Missing
        }
        if (!file.isFile) {
            return DatabaseReadResult.InvalidOrCorrupted("Database path is not a regular file.")
        }
        val length = file.length()
        if (length == 0L) {
            return DatabaseReadResult.InvalidOrCorrupted("Database file is empty (0 bytes).")
        }
        if (length < MIN_HEADER_BYTES || length > MAX_DATABASE_FILE_BYTES) {
            return DatabaseReadResult.InvalidOrCorrupted(
                "Database file size ($length bytes) is outside valid bounds."
            )
        }

        val bytes = try {
            file.readBytes()
        } catch (_: Throwable) {
            return DatabaseReadResult.InvalidOrCorrupted("Unable to read database file.")
        }
        return decodeAndValidate(bytes)
    }

    fun decodeAndValidate(bytes: ByteArray): DatabaseReadResult {
        if (bytes.size < MIN_HEADER_BYTES || bytes.size > MAX_DATABASE_FILE_BYTES) {
            return DatabaseReadResult.InvalidOrCorrupted(
                "Database payload size (${bytes.size} bytes) is outside valid bounds."
            )
        }

        return try {
            val stream = DataInputStream(ByteArrayInputStream(bytes))

            val magic = ByteArray(MAGIC_BYTES.size)
            stream.readFully(magic)
            if (!magic.contentEquals(MAGIC_BYTES)) {
                return DatabaseReadResult.InvalidOrCorrupted("Unrecognized database header magic.")
            }

            val schemaVersion = stream.readInt()
            if (schemaVersion != SCHEMA_VERSION) {
                return DatabaseReadResult.InvalidOrCorrupted(
                    "Unsupported database schema version: $schemaVersion."
                )
            }

            val createdAtEpochMillis = stream.readLong()
            if (createdAtEpochMillis < 0L) {
                return DatabaseReadResult.InvalidOrCorrupted("Negative database creation timestamp.")
            }

            val feedSummary = readBoundedUtf8(stream, MAX_FEED_SUMMARY_BYTES, MAX_FEED_SUMMARY_LENGTH)
                ?.takeIf { summary -> summary.isNotBlank() && summary.none { it.isISOControl() } }
                ?: return DatabaseReadResult.InvalidOrCorrupted("Invalid feed summary metadata.")

            val recordCount = stream.readInt()
            if (recordCount !in 0..MAX_RECORDS) {
                return DatabaseReadResult.InvalidOrCorrupted("Invalid record count: $recordCount.")
            }

            val expectedSha256 = ByteArray(SHA256_BYTE_LENGTH)
            stream.readFully(expectedSha256)

            val remainingCount = stream.available()
            val payloadBytes = ByteArray(remainingCount)
            stream.readFully(payloadBytes)

            val actualSha256 = MessageDigest.getInstance("SHA-256").digest(payloadBytes)
            if (!MessageDigest.isEqual(actualSha256, expectedSha256)) {
                return DatabaseReadResult.InvalidOrCorrupted(
                    "Database integrity checksum verification failed."
                )
            }

            val payloadStream = DataInputStream(ByteArrayInputStream(payloadBytes))
            val records = ArrayList<PhishingIndicatorRecord>(recordCount.coerceAtMost(1024))
            repeat(recordCount) { index ->
                val record = readRecord(payloadStream)
                    ?: return DatabaseReadResult.InvalidOrCorrupted(
                        "Malformed phishing record at index $index."
                    )
                val validationError = PhishingRecordValidator.validateStructure(record)
                if (validationError != null) {
                    return DatabaseReadResult.InvalidOrCorrupted(
                        "Invalid phishing record at index $index: $validationError"
                    )
                }
                records += record
            }

            if (payloadStream.available() != 0) {
                return DatabaseReadResult.InvalidOrCorrupted(
                    "Unexpected trailing bytes detected in database payload."
                )
            }

            DatabaseReadResult.Success(
                metadata = PhishingDatabaseMetadata(
                    schemaVersion = schemaVersion,
                    createdAtEpochMillis = createdAtEpochMillis,
                    feedSummary = feedSummary,
                    recordCount = records.size,
                    payloadSha256Hex = toHex(actualSha256)
                ),
                records = records
            )
        } catch (_: EOFException) {
            DatabaseReadResult.InvalidOrCorrupted("Database file is truncated or incomplete.")
        } catch (_: Throwable) {
            DatabaseReadResult.InvalidOrCorrupted("Failed to parse local phishing database.")
        }
    }

    private fun serializePayload(records: List<PhishingIndicatorRecord>): ByteArray {
        val output = ByteArrayOutputStream(records.size * 128)
        DataOutputStream(output).use { stream ->
            for (record in records) {
                stream.writeByte(record.scope.code.toInt())
                stream.write(record.lookupKeySha256.toByteArray(Charsets.US_ASCII))
                writeBoundedUtf8(stream, record.indicatorType.name, MAX_ENUM_NAME_BYTES)
                stream.writeByte(record.threatCategory.code.toInt())
                writeBoundedUtf8(stream, record.sourceId, MAX_SOURCE_ID_BYTES)
                stream.writeByte(record.status.code.toInt())
                stream.writeLong(record.recordedAtEpochMillis)
                stream.writeLong(record.expiresAtEpochMillis ?: -1L)
                stream.writeByte(record.confidenceHint)
                writeBoundedUtf8(stream, record.metadataNote, MAX_METADATA_NOTE_BYTES)
            }
            stream.flush()
        }
        return output.toByteArray()
    }

    private fun readRecord(stream: DataInputStream): PhishingIndicatorRecord? {
        val scope = PhishingMatchScope.fromCode(stream.readByte()) ?: return null

        val hashBytes = ByteArray(HEX_DIGEST_BYTE_LENGTH)
        stream.readFully(hashBytes)
        val lookupKeySha256 = String(hashBytes, Charsets.US_ASCII)

        val indicatorTypeName = readBoundedUtf8(stream, MAX_ENUM_NAME_BYTES, MAX_ENUM_NAME_BYTES)
            ?: return null
        val indicatorType = ThreatIndicatorType.entries.firstOrNull { it.name == indicatorTypeName }
            ?: return null

        val threatCategory = PhishingThreatCategory.fromCode(stream.readByte()) ?: return null
        val sourceId = readBoundedUtf8(
            stream,
            MAX_SOURCE_ID_BYTES,
            PhishingRecordValidator.MAX_SOURCE_ID_LENGTH
        ) ?: return null
        val status = PhishingRecordStatus.fromCode(stream.readByte()) ?: return null

        val recordedAt = stream.readLong()
        val rawExpiresAt = stream.readLong()
        val expiresAt = when {
            rawExpiresAt == -1L -> null
            rawExpiresAt >= 0L -> rawExpiresAt
            else -> return null
        }

        val confidenceHint = stream.readUnsignedByte()
        val metadataNote = readBoundedUtf8(
            stream,
            MAX_METADATA_NOTE_BYTES,
            PhishingRecordValidator.MAX_METADATA_NOTE_LENGTH
        ) ?: return null

        return PhishingIndicatorRecord(
            scope = scope,
            lookupKeySha256 = lookupKeySha256,
            indicatorType = indicatorType,
            threatCategory = threatCategory,
            sourceId = sourceId,
            status = status,
            recordedAtEpochMillis = recordedAt,
            expiresAtEpochMillis = expiresAt,
            confidenceHint = confidenceHint,
            metadataNote = metadataNote
        )
    }

    private fun writeBoundedUtf8(
        stream: DataOutputStream,
        value: String,
        maxBytes: Int
    ) {
        val utf8 = value.toByteArray(Charsets.UTF_8)
        require(utf8.size <= maxBytes) { "Encoded string exceeds $maxBytes bytes." }
        stream.writeInt(utf8.size)
        stream.write(utf8)
    }

    private fun readBoundedUtf8(
        stream: DataInputStream,
        maxBytes: Int,
        maxChars: Int
    ): String? {
        val length = stream.readInt()
        if (length !in 0..maxBytes || length > stream.available()) {
            return null
        }
        val bytes = ByteArray(length)
        stream.readFully(bytes)
        val decoded = String(bytes, Charsets.UTF_8)
        return decoded.takeIf { it.length <= maxChars }
    }

    private fun toHex(bytes: ByteArray): String {
        val hexChars = HEX_CHARS
        return buildString(bytes.size * 2) {
            bytes.forEach { byte ->
                val unsigned = byte.toInt() and 0xFF
                append(hexChars[unsigned ushr 4])
                append(hexChars[unsigned and 0x0F])
            }
        }
    }

    private val HEX_CHARS = "0123456789abcdef".toCharArray()
}
