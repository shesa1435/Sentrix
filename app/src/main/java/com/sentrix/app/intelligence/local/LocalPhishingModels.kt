package com.sentrix.app.intelligence.local

import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import java.util.Locale

enum class PhishingMatchScope(val code: Byte) {
    EXACT_URL(1),
    HOSTNAME(2),
    REGISTRABLE_DOMAIN(3);

    companion object {
        fun fromCode(code: Byte): PhishingMatchScope? =
            entries.firstOrNull { it.code == code }
    }
}

enum class PhishingThreatCategory(val code: Byte, val displayLabel: String) {
    PHISHING(1, "phishing"),
    CREDENTIAL_HARVESTING(2, "credential harvesting"),
    MALWARE_DISTRIBUTION(3, "malware distribution"),
    IMPERSONATION(4, "brand impersonation"),
    FINANCIAL_SCAM(5, "financial scam"),
    SUSPICIOUS_INFRASTRUCTURE(6, "suspicious infrastructure");

    companion object {
        fun fromCode(code: Byte): PhishingThreatCategory? =
            entries.firstOrNull { it.code == code }
    }
}

enum class PhishingRecordStatus(val code: Byte) {
    ACTIVE(1),
    EXPIRED(2),
    REVOKED(3),
    INVALID(4);

    companion object {
        fun fromCode(code: Byte): PhishingRecordStatus? =
            entries.firstOrNull { it.code == code }
    }
}

/**
 * Privacy-preserving local phishing-intelligence record.
 *
 * Stores only deterministic SHA-256 lookup keys ([lookupKeySha256]) and structured threat
 * metadata; raw URLs, credentials, fragments, and user-submitted payloads are never stored.
 */
data class PhishingIndicatorRecord(
    val scope: PhishingMatchScope,
    val lookupKeySha256: String,
    val indicatorType: ThreatIndicatorType,
    val threatCategory: PhishingThreatCategory,
    val sourceId: String,
    val status: PhishingRecordStatus = PhishingRecordStatus.ACTIVE,
    val recordedAtEpochMillis: Long,
    val expiresAtEpochMillis: Long? = null,
    val confidenceHint: Int = 80,
    val metadataNote: String = ""
)

data class PhishingDatabaseMetadata(
    val schemaVersion: Int,
    val createdAtEpochMillis: Long,
    val feedSummary: String,
    val recordCount: Int,
    val payloadSha256Hex: String
)

enum class PhishingDatabaseHealth {
    MISSING,
    EMPTY,
    READY,
    CORRUPTED
}

data class LocalPhishingDatabaseStatus(
    val health: PhishingDatabaseHealth,
    val metadata: PhishingDatabaseMetadata? = null,
    val activeRecordCount: Int = 0,
    val diagnosticReason: String? = null
)

data class LocalPhishingMatch(
    val scope: PhishingMatchScope,
    val record: PhishingIndicatorRecord
)

/**
 * Validates record invariants before records are persisted or exposed to lookup.
 */
object PhishingRecordValidator {
    const val MAX_SOURCE_ID_LENGTH = 64
    const val MAX_METADATA_NOTE_LENGTH = 160

    private val SHA256_HEX_REGEX = Regex("""^[0-9a-f]{64}$""")
    private val SOURCE_ID_REGEX = Regex("""^[a-z0-9._-]{1,64}$""")
    private val RAW_URL_REGEX = Regex("""https?://""", RegexOption.IGNORE_CASE)

    val ALLOWED_INDICATOR_TYPES: Set<ThreatIndicatorType> = setOf(
        ThreatIndicatorType.REPORTED_PHISHING_URL,
        ThreatIndicatorType.SUSPICIOUS_URL,
        ThreatIndicatorType.LOOKALIKE_DOMAIN,
        ThreatIndicatorType.IP_ADDRESS_URL,
        ThreatIndicatorType.SHORTENED_URL,
        ThreatIndicatorType.MALWARE_DOWNLOAD_REQUEST
    )

    fun validateStructure(record: PhishingIndicatorRecord): String? {
        if (!SHA256_HEX_REGEX.matches(record.lookupKeySha256)) {
            return "Lookup key must be a 64-character lowercase SHA-256 hex digest."
        }
        if (!SOURCE_ID_REGEX.matches(record.sourceId)) {
            return "Source ID must contain only lowercase alphanumeric, '.', '_', or '-' characters."
        }
        if (record.indicatorType !in ALLOWED_INDICATOR_TYPES) {
            return "Indicator type ${record.indicatorType.name} is not valid for phishing intelligence."
        }
        if (record.recordedAtEpochMillis < 0L) {
            return "Recorded timestamp must be non-negative."
        }
        if (record.expiresAtEpochMillis != null &&
            record.expiresAtEpochMillis < record.recordedAtEpochMillis
        ) {
            return "Expiration timestamp must not precede recorded timestamp."
        }
        if (record.confidenceHint !in 0..100) {
            return "Confidence hint must be between 0 and 100."
        }
        if (record.metadataNote.length > MAX_METADATA_NOTE_LENGTH) {
            return "Metadata note exceeds $MAX_METADATA_NOTE_LENGTH characters."
        }
        if (record.metadataNote.any { it.isISOControl() }) {
            return "Metadata note must not contain control characters."
        }
        if (RAW_URL_REGEX.containsMatchIn(record.metadataNote)) {
            return "Metadata note must not contain raw URLs."
        }
        return null
    }

    fun isCurrentlyActive(
        record: PhishingIndicatorRecord,
        nowEpochMillis: Long
    ): Boolean =
        record.status == PhishingRecordStatus.ACTIVE &&
            (record.expiresAtEpochMillis == null || record.expiresAtEpochMillis > nowEpochMillis)

    fun deduplicate(
        records: List<PhishingIndicatorRecord>,
        nowEpochMillis: Long = System.currentTimeMillis()
    ): List<PhishingIndicatorRecord> {
        if (records.isEmpty()) return emptyList()
        val deduped = LinkedHashMap<Pair<PhishingMatchScope, String>, PhishingIndicatorRecord>(records.size)
        for (candidate in records) {
            val key = candidate.scope to candidate.lookupKeySha256
            val existing = deduped[key]
            if (existing == null || shouldReplace(existing, candidate, nowEpochMillis)) {
                deduped[key] = candidate
            }
        }
        return deduped.values.toList()
    }

    private fun shouldReplace(
        existing: PhishingIndicatorRecord,
        candidate: PhishingIndicatorRecord,
        nowEpochMillis: Long
    ): Boolean {
        val candidateActive = isCurrentlyActive(candidate, nowEpochMillis)
        val existingActive = isCurrentlyActive(existing, nowEpochMillis)
        if (candidateActive != existingActive) return candidateActive

        if (candidate.recordedAtEpochMillis != existing.recordedAtEpochMillis) {
            return candidate.recordedAtEpochMillis > existing.recordedAtEpochMillis
        }
        if (candidate.confidenceHint != existing.confidenceHint) {
            return candidate.confidenceHint > existing.confidenceHint
        }
        return candidate.sourceId < existing.sourceId
    }
}

/**
 * Helper for building normalized, SHA-256-keyed [PhishingIndicatorRecord] instances from
 * URL, hostname, or registrable-domain strings without storing raw destinations.
 */
object PhishingRecordBuilder {
    fun forExactUrl(
        urlText: String,
        threatCategory: PhishingThreatCategory = PhishingThreatCategory.PHISHING,
        sourceId: String,
        recordedAtEpochMillis: Long,
        expiresAtEpochMillis: Long? = null,
        indicatorType: ThreatIndicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
        status: PhishingRecordStatus = PhishingRecordStatus.ACTIVE,
        confidenceHint: Int = 85,
        metadataNote: String = "",
        urlNormalizer: UrlNormalizer = UrlNormalizer()
    ): PhishingIndicatorRecord? {
        val parsed = urlNormalizer.parseAndNormalize(urlText) as? UrlParseResult.Valid ?: return null
        return PhishingIndicatorRecord(
            scope = PhishingMatchScope.EXACT_URL,
            lookupKeySha256 = parsed.normalized.lookupKeys.urlSha256,
            indicatorType = indicatorType,
            threatCategory = threatCategory,
            sourceId = sourceId.trim().lowercase(Locale.ROOT),
            status = status,
            recordedAtEpochMillis = recordedAtEpochMillis,
            expiresAtEpochMillis = expiresAtEpochMillis,
            confidenceHint = confidenceHint,
            metadataNote = metadataNote.trim()
        )
    }

    fun forHostname(
        hostOrUrl: String,
        threatCategory: PhishingThreatCategory = PhishingThreatCategory.PHISHING,
        sourceId: String,
        recordedAtEpochMillis: Long,
        expiresAtEpochMillis: Long? = null,
        indicatorType: ThreatIndicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
        status: PhishingRecordStatus = PhishingRecordStatus.ACTIVE,
        confidenceHint: Int = 85,
        metadataNote: String = "",
        urlNormalizer: UrlNormalizer = UrlNormalizer()
    ): PhishingIndicatorRecord? {
        val trimmed = hostOrUrl.trim()
        if (trimmed.isEmpty()) return null
        val candidateUrl = if ("://" in trimmed) trimmed else "https://$trimmed"
        val parsed = urlNormalizer.parseAndNormalize(candidateUrl) as? UrlParseResult.Valid ?: return null
        return PhishingIndicatorRecord(
            scope = PhishingMatchScope.HOSTNAME,
            lookupKeySha256 = parsed.normalized.lookupKeys.hostSha256,
            indicatorType = indicatorType,
            threatCategory = threatCategory,
            sourceId = sourceId.trim().lowercase(Locale.ROOT),
            status = status,
            recordedAtEpochMillis = recordedAtEpochMillis,
            expiresAtEpochMillis = expiresAtEpochMillis,
            confidenceHint = confidenceHint,
            metadataNote = metadataNote.trim()
        )
    }

    fun forRegistrableDomain(
        domainOrUrl: String,
        threatCategory: PhishingThreatCategory = PhishingThreatCategory.SUSPICIOUS_INFRASTRUCTURE,
        sourceId: String,
        recordedAtEpochMillis: Long,
        expiresAtEpochMillis: Long? = null,
        status: PhishingRecordStatus = PhishingRecordStatus.ACTIVE,
        confidenceHint: Int = 50,
        metadataNote: String = "",
        urlNormalizer: UrlNormalizer = UrlNormalizer(),
        publicSuffixList: PublicSuffixList = PublicSuffixList.default()
    ): PhishingIndicatorRecord? {
        val trimmed = domainOrUrl.trim()
        if (trimmed.isEmpty()) return null
        val candidateUrl = if ("://" in trimmed) trimmed else "https://$trimmed"
        val parsed = urlNormalizer.parseAndNormalize(candidateUrl) as? UrlParseResult.Valid ?: return null
        val registrableDomain = parsed.normalized.registrableDomain ?: return null
        val registrableHash = parsed.normalized.lookupKeys.registrableDomainSha256 ?: return null
        if (publicSuffixList.isPublicSuffix(registrableDomain)) return null

        return PhishingIndicatorRecord(
            scope = PhishingMatchScope.REGISTRABLE_DOMAIN,
            lookupKeySha256 = registrableHash,
            indicatorType = ThreatIndicatorType.SUSPICIOUS_URL,
            threatCategory = threatCategory,
            sourceId = sourceId.trim().lowercase(Locale.ROOT),
            status = status,
            recordedAtEpochMillis = recordedAtEpochMillis,
            expiresAtEpochMillis = expiresAtEpochMillis,
            confidenceHint = confidenceHint,
            metadataNote = metadataNote.trim()
        )
    }
}
