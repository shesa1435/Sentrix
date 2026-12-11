package com.sentrix.app.intelligence.feed

import com.sentrix.app.intelligence.ThreatIntelligenceVerdict
import com.sentrix.app.intelligence.local.PhishingIndicatorRecord

enum class PhishingFeedProvider(
    val sourceId: String,
    val displayName: String,
    val officialFeedUrl: String,
    val updateCadenceSummary: String,
    val licenseSummary: String
) {
    PHISHTANK(
        sourceId = "phishtank-https",
        displayName = "PhishTank",
        officialFeedUrl = "https://data.phishtank.com/data/online-valid.json.gz",
        updateCadenceSummary = "Updated hourly by PhishTank. Keyless downloads are rate-limited to a few fetches/day (HTTP 509); an optional app key enables higher-frequency fetches and unlimited HEAD ETag checks (new registrations closed).",
        licenseSummary = "Cisco Talos / OpenDNS PhishTank Terms of Use (Cisco EULA; API/feed Data available without charge for commercial & non-commercial use, as-is; site terms page footer notes CC BY-SA 2.5)."
    ),
    OPENPHISH(
        sourceId = "openphish-https",
        displayName = "OpenPhish Community",
        officialFeedUrl = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        updateCadenceSummary = "Updated every 12 hours. Disabled by default until prior written permission from OpenPhish is configured.",
        licenseSummary = "OpenPhish Terms of Use: personal/non-commercial research only; prohibits security operations, detection, automation, product development, and customer protection without prior written permission from OpenPhish."
    )
}

/**
 * Runtime configuration for external phishing threat-intelligence feeds.
 *
 * Security & licensing boundaries:
 * - [phishtankAppKey] is optional and sourced only from untracked local build configuration
 *   (`local.properties` / Gradle property / environment variable), never hardcoded or logged.
 * - [openPhishWrittenPermissionGranted] defaults to `false`; OpenPhish Community Feed downloads
 *   remain disabled unless explicit prior written authorization is configured.
 */
data class PhishingFeedConfiguration(
    val phishtankAppKey: String? = null,
    val openPhishWrittenPermissionGranted: Boolean = false
) {
    fun isEnabled(provider: PhishingFeedProvider): Boolean = when (provider) {
        PhishingFeedProvider.PHISHTANK -> true
        PhishingFeedProvider.OPENPHISH -> openPhishWrittenPermissionGranted
    }

    fun sanitizedPhishTankKey(): String? = phishtankAppKey
        ?.trim()
        ?.takeIf { it.isNotEmpty() && VALID_KEY_REGEX.matches(it) }

    val hasPhishTankAppKey: Boolean
        get() = sanitizedPhishTankKey() != null

    fun resolveFeedUrl(provider: PhishingFeedProvider): String = when (provider) {
        PhishingFeedProvider.PHISHTANK -> {
            val key = sanitizedPhishTankKey()
            if (key != null) {
                "https://data.phishtank.com/data/$key/online-valid.json.gz"
            } else {
                provider.officialFeedUrl
            }
        }

        PhishingFeedProvider.OPENPHISH -> provider.officialFeedUrl
    }

    private companion object {
        val VALID_KEY_REGEX = Regex("^[A-Za-z0-9_-]{4,128}$")
    }
}

/**
 * Authenticity model distinguishing transport security, local storage checksums,
 * cryptographic signatures, and local curated fixtures.
 */
enum class FeedAuthenticityLevel {
    LOCAL_CURATED,
    CRYPTOGRAPHICALLY_SIGNED,
    HTTPS_TRANSPORT_ONLY
}

enum class FeedProvenanceVerdict {
    LOCAL_VERIFIED,
    CONSTRAINED_SUSPICIOUS_SIGNAL,
    UNTRUSTED_OR_UNKNOWN
}

data class FeedSourceTrust(
    val sourceId: String,
    val authenticityLevel: FeedAuthenticityLevel,
    val provenanceVerdict: FeedProvenanceVerdict,
    val constrainedRiskWeight: Int,
    val summaryDescription: String
)

/**
 * Constrained trust policy for local phishing database entries.
 *
 * Neither PhishTank nor OpenPhish distributes detached PGP/GPG signatures or signed
 * manifests for their public feeds. Transport uses strict HTTPS/TLS and local snapshots
 * use SHA-256 storage integrity checks (`SXDB` v1), which detect local corruption only
 * and must never be treated as proof of external feed cryptographic authenticity.
 */
object PhishingFeedTrustPolicy {
    const val PHISHTANK_SOURCE_ID = "phishtank-https"
    const val OPENPHISH_SOURCE_ID = "openphish-https"
    const val PHISHTANK_CONSTRAINED_WEIGHT = 45
    const val OPENPHISH_CONSTRAINED_WEIGHT = 35

    private val LOCAL_CURATED_SOURCE_IDS = setOf("curated-local", "android-test")

    val TRUSTED_EXTERNAL_SOURCE_IDS: Set<String> = setOf(
        PHISHTANK_SOURCE_ID,
        OPENPHISH_SOURCE_ID
    )

    fun evaluateSource(sourceId: String): FeedSourceTrust = when (sourceId) {
        PHISHTANK_SOURCE_ID -> FeedSourceTrust(
            sourceId = sourceId,
            authenticityLevel = FeedAuthenticityLevel.HTTPS_TRANSPORT_ONLY,
            provenanceVerdict = FeedProvenanceVerdict.CONSTRAINED_SUSPICIOUS_SIGNAL,
            constrainedRiskWeight = PHISHTANK_CONSTRAINED_WEIGHT,
            summaryDescription = "PhishTank HTTPS feed (transport-verified only; no cryptographic feed signature)"
        )

        OPENPHISH_SOURCE_ID -> FeedSourceTrust(
            sourceId = sourceId,
            authenticityLevel = FeedAuthenticityLevel.HTTPS_TRANSPORT_ONLY,
            provenanceVerdict = FeedProvenanceVerdict.CONSTRAINED_SUSPICIOUS_SIGNAL,
            constrainedRiskWeight = OPENPHISH_CONSTRAINED_WEIGHT,
            summaryDescription = "OpenPhish HTTPS community feed (transport-verified only; no cryptographic feed signature)"
        )

        in LOCAL_CURATED_SOURCE_IDS -> FeedSourceTrust(
            sourceId = sourceId,
            authenticityLevel = FeedAuthenticityLevel.LOCAL_CURATED,
            provenanceVerdict = FeedProvenanceVerdict.LOCAL_VERIFIED,
            constrainedRiskWeight = 60,
            summaryDescription = "Verified local curated database entry"
        )

        else -> FeedSourceTrust(
            sourceId = sourceId,
            authenticityLevel = FeedAuthenticityLevel.HTTPS_TRANSPORT_ONLY,
            provenanceVerdict = FeedProvenanceVerdict.UNTRUSTED_OR_UNKNOWN,
            constrainedRiskWeight = 0,
            summaryDescription = "Unrecognized feed source provenance"
        )
    }

    fun verdictFor(trust: FeedSourceTrust): ThreatIntelligenceVerdict = when (trust.provenanceVerdict) {
        FeedProvenanceVerdict.LOCAL_VERIFIED -> ThreatIntelligenceVerdict.VERIFIED_MATCH
        FeedProvenanceVerdict.CONSTRAINED_SUSPICIOUS_SIGNAL -> ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL
        FeedProvenanceVerdict.UNTRUSTED_OR_UNKNOWN -> ThreatIntelligenceVerdict.INCONCLUSIVE
    }
}

sealed interface FeedParseResult {
    data class Success(
        val provider: PhishingFeedProvider,
        val records: List<PhishingIndicatorRecord>,
        val totalEntriesSeen: Int,
        val skippedEntriesCount: Int
    ) : FeedParseResult

    data class Invalid(
        val provider: PhishingFeedProvider,
        val reason: String
    ) : FeedParseResult
}

enum class ProviderSyncStatus {
    NEVER_SYNCED,
    UPDATED,
    NOT_MODIFIED,
    USED_CACHED_FALLBACK,
    DISABLED_LICENSE_RESTRICTED,
    FAILED
}

data class ProviderSyncSnapshot(
    val providerId: String,
    val status: ProviderSyncStatus,
    val lastAttemptEpochMillis: Long? = null,
    val lastSuccessEpochMillis: Long? = null,
    val activeRecordCount: Int = 0,
    val eTag: String? = null,
    val lastError: String? = null
)

enum class OverallFeedSyncStatus {
    NEVER_SYNCED,
    SUCCEEDED,
    PARTIAL_SUCCESS,
    RETRY_NEEDED,
    FAILED
}

data class FeedSyncMetadata(
    val overallStatus: OverallFeedSyncStatus = OverallFeedSyncStatus.NEVER_SYNCED,
    val lastAttemptEpochMillis: Long? = null,
    val lastSuccessEpochMillis: Long? = null,
    val totalInstalledActiveRecords: Int = 0,
    val providers: Map<String, ProviderSyncSnapshot> = emptyMap(),
    val lastDiagnosticMessage: String? = null
)

sealed interface FeedSyncOutcome {
    data class Success(
        val totalActiveRecords: Int,
        val metadata: FeedSyncMetadata
    ) : FeedSyncOutcome

    data class PartialSuccess(
        val totalActiveRecords: Int,
        val warning: String,
        val metadata: FeedSyncMetadata
    ) : FeedSyncOutcome

    data class RetryableFailure(
        val reason: String,
        val preservedExistingDatabase: Boolean,
        val metadata: FeedSyncMetadata
    ) : FeedSyncOutcome

    data class PermanentFailure(
        val reason: String,
        val preservedExistingDatabase: Boolean,
        val metadata: FeedSyncMetadata
    ) : FeedSyncOutcome
}
