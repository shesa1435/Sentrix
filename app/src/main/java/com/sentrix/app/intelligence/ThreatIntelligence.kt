package com.sentrix.app.intelligence

import com.sentrix.app.analysis.ScanSource
import com.sentrix.app.analysis.ThreatIndicatorType

/**
 * Deterministic, privacy-preserving lookup keys derived from a normalized web URL.
 *
 * Hashing contract (used when Stage 6D/6E/6H lookup providers query by hash):
 * - Input bytes: UTF-8 encoding of the normalized value.
 * - Algorithm: SHA-256 formatted as 64 lowercase hexadecimal characters.
 * - [urlSha256] hashes [canonicalUrl] (normalized scheme/host/default-port/path/query,
 *   without fragment or user-info).
 * - [hostSha256] hashes [normalizedHost] (lowercase ASCII Punycode without trailing dot).
 * - [registrableDomainSha256] hashes [registrableDomain] when available.
 *
 * Implementations must never persist or log [canonicalUrl] or raw submitted URLs.
 */
data class ThreatLookupKeys(
    val canonicalUrl: String,
    val normalizedHost: String,
    val registrableDomain: String?,
    val urlSha256: String,
    val hostSha256: String,
    val registrableDomainSha256: String?
)

/**
 * Lookup request dispatched by the unified threat-analysis pipeline to registered
 * threat-intelligence providers.
 */
data class ThreatLookupRequest(
    val source: ScanSource,
    val urlKeys: List<ThreatLookupKeys>
)

enum class ThreatIntelligenceSourceType {
    LOCAL_DATABASE,
    ONLINE_REPUTATION
}

enum class ThreatIntelligenceVerdict {
    VERIFIED_MATCH,
    SUSPICIOUS_SIGNAL,
    INCONCLUSIVE
}

/**
 * Single finding returned by a [ThreatIntelligenceProvider].
 *
 * A match is treated as actionable evidence only when [recordValidated] is `true` and
 * [verdict] is [ThreatIntelligenceVerdict.VERIFIED_MATCH] or
 * [ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL]. Unvalidated hash matches must never
 * be treated as proof of maliciousness or raise risk scores.
 */
data class ThreatIntelligenceMatch(
    val providerId: String,
    val sourceType: ThreatIntelligenceSourceType,
    val verdict: ThreatIntelligenceVerdict,
    val indicatorType: ThreatIndicatorType,
    val summary: String,
    val riskWeight: Int = indicatorType.defaultWeight,
    val recordValidated: Boolean
) {
    init {
        require(providerId.isNotBlank()) { "Provider ID must not be blank." }
        require(summary.isNotBlank()) { "Match summary must not be blank." }
        require(riskWeight in 0..100) { "Risk weight must be between 0 and 100." }
    }
}

enum class LookupStatus {
    SUCCESS,
    UNAVAILABLE,
    SKIPPED,
    ERROR
}

data class ThreatIntelligenceResult(
    val providerId: String,
    val matches: List<ThreatIntelligenceMatch> = emptyList(),
    val status: LookupStatus = LookupStatus.SUCCESS
) {
    init {
        require(providerId.isNotBlank()) { "Provider ID must not be blank." }
    }
}

/**
 * Extensible contract for local phishing databases (Stage 6D/6E) and optional
 * consent-gated online reputation lookups (Stage 6H).
 */
interface ThreatIntelligenceProvider {
    val providerId: String
    val sourceType: ThreatIntelligenceSourceType

    suspend fun lookup(request: ThreatLookupRequest): ThreatIntelligenceResult
}
