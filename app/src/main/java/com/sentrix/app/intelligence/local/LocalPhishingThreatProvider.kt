package com.sentrix.app.intelligence.local

import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.intelligence.LookupStatus
import com.sentrix.app.intelligence.ThreatIntelligenceMatch
import com.sentrix.app.intelligence.ThreatIntelligenceProvider
import com.sentrix.app.intelligence.ThreatIntelligenceResult
import com.sentrix.app.intelligence.ThreatIntelligenceSourceType
import com.sentrix.app.intelligence.ThreatIntelligenceVerdict
import com.sentrix.app.intelligence.ThreatLookupRequest
import com.sentrix.app.intelligence.feed.FeedProvenanceVerdict
import com.sentrix.app.intelligence.feed.PhishingFeedTrustPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Offline-first [ThreatIntelligenceProvider] backed by [LocalPhishingDatabaseStore].
 *
 * Matching and provenance rules:
 * - [FeedProvenanceVerdict.LOCAL_VERIFIED] records (`curated-local`, `android-test`) emit
 *   [ThreatIntelligenceVerdict.VERIFIED_MATCH] for exact URL or hostname matches.
 * - [FeedProvenanceVerdict.CONSTRAINED_SUSPICIOUS_SIGNAL] external HTTPS feeds (`phishtank-https`,
 *   `openphish-https`) emit [ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL] with constrained
 *   weights because they are transport-only feeds without cryptographic signatures.
 * - [PhishingMatchScope.REGISTRABLE_DOMAIN] records emit only
 *   [ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL] ([ThreatIndicatorType.SUSPICIOUS_URL]) and
 *   never declare a URL malicious or safe on their own.
 * - [FeedProvenanceVerdict.UNTRUSTED_OR_UNKNOWN] records yield [ThreatIntelligenceVerdict.INCONCLUSIVE]
 *   with `recordValidated = false` and remain non-actionable.
 * - Missing, 0-byte, or corrupted database states yield [LookupStatus.UNAVAILABLE] without
 *   crashing scanning or marking URLs safe.
 */
class LocalPhishingThreatProvider(
    private val databaseStore: LocalPhishingDatabaseStore,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val clock: () -> Long = System::currentTimeMillis
) : ThreatIntelligenceProvider {

    override val providerId: String = PROVIDER_ID

    override val sourceType: ThreatIntelligenceSourceType =
        ThreatIntelligenceSourceType.LOCAL_DATABASE

    override suspend fun lookup(request: ThreatLookupRequest): ThreatIntelligenceResult {
        if (request.urlKeys.isEmpty()) {
            return ThreatIntelligenceResult(
                providerId = providerId,
                matches = emptyList(),
                status = LookupStatus.SUCCESS
            )
        }

        return try {
            withContext(ioDispatcher) {
                val now = clock()
                val collectedMatches = mutableListOf<ThreatIntelligenceMatch>()

                for (urlKey in request.urlKeys) {
                    when (val outcome = databaseStore.lookup(urlKey, now)) {
                        is LocalDatabaseLookupOutcome.Unavailable -> {
                            return@withContext ThreatIntelligenceResult(
                                providerId = providerId,
                                matches = emptyList(),
                                status = LookupStatus.UNAVAILABLE
                            )
                        }

                        is LocalDatabaseLookupOutcome.Ready -> {
                            outcome.matches.forEach { localMatch ->
                                collectedMatches += toThreatIntelligenceMatch(localMatch)
                            }
                        }
                    }
                }

                ThreatIntelligenceResult(
                    providerId = providerId,
                    matches = collectedMatches.distinctBy { it.indicatorType to it.summary },
                    status = LookupStatus.SUCCESS
                )
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Throwable) {
            ThreatIntelligenceResult(
                providerId = providerId,
                matches = emptyList(),
                status = LookupStatus.ERROR
            )
        }
    }

    private fun toThreatIntelligenceMatch(localMatch: LocalPhishingMatch): ThreatIntelligenceMatch {
        val categoryLabel = localMatch.record.threatCategory.displayLabel
        val trust = PhishingFeedTrustPolicy.evaluateSource(localMatch.record.sourceId)

        if (trust.provenanceVerdict == FeedProvenanceVerdict.UNTRUSTED_OR_UNKNOWN) {
            return ThreatIntelligenceMatch(
                providerId = providerId,
                sourceType = sourceType,
                verdict = ThreatIntelligenceVerdict.INCONCLUSIVE,
                indicatorType = ThreatIndicatorType.UNKNOWN,
                summary = "Local phishing record provenance could not be verified and remains non-actionable.",
                riskWeight = 0,
                recordValidated = false
            )
        }

        if (localMatch.scope == PhishingMatchScope.REGISTRABLE_DOMAIN) {
            return ThreatIntelligenceMatch(
                providerId = providerId,
                sourceType = sourceType,
                verdict = ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL,
                indicatorType = ThreatIndicatorType.SUSPICIOUS_URL,
                summary = "Destination shares a registrable domain with a locally flagged " +
                    "$categoryLabel indicator; verify independently.",
                riskWeight = ThreatIndicatorType.SUSPICIOUS_URL.defaultWeight,
                recordValidated = true
            )
        }

        val scopeLabel = if (localMatch.scope == PhishingMatchScope.EXACT_URL) {
            "Normalized URL"
        } else {
            "Normalized hostname"
        }

        return if (trust.provenanceVerdict == FeedProvenanceVerdict.CONSTRAINED_SUSPICIOUS_SIGNAL) {
            ThreatIntelligenceMatch(
                providerId = providerId,
                sourceType = sourceType,
                verdict = ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL,
                indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
                summary = "$scopeLabel matched a ${trust.summaryDescription}. " +
                    "Verify independently before interacting.",
                riskWeight = trust.constrainedRiskWeight,
                recordValidated = true
            )
        } else {
            ThreatIntelligenceMatch(
                providerId = providerId,
                sourceType = sourceType,
                verdict = ThreatIntelligenceVerdict.VERIFIED_MATCH,
                indicatorType = localMatch.record.indicatorType,
                summary = "$scopeLabel matched a verified local $categoryLabel database entry.",
                riskWeight = localMatch.record.indicatorType.defaultWeight,
                recordValidated = true
            )
        }
    }

    companion object {
        const val PROVIDER_ID = "local_phishing_db"
    }
}
