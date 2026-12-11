package com.sentrix.app.intelligence.safebrowsing

import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.intelligence.LookupStatus
import com.sentrix.app.intelligence.ThreatIntelligenceMatch
import com.sentrix.app.intelligence.ThreatIntelligenceProvider
import com.sentrix.app.intelligence.ThreatIntelligenceResult
import com.sentrix.app.intelligence.ThreatIntelligenceSourceType
import com.sentrix.app.intelligence.ThreatIntelligenceVerdict
import com.sentrix.app.intelligence.ThreatLookupRequest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Consent-gated online reputation [ThreatIntelligenceProvider] backed by Google Safe Browsing v5
 * Real-Time Mode ([GoogleSafeBrowsingClient]).
 *
 * Privacy & compliance invariants:
 * - Remains disabled (`LookupStatus.SKIPPED`) until the user explicitly opts in via Settings.
 * - Sends only 4-byte SHA-256 hash prefixes to `safebrowsing.googleapis.com/v5/hashes:search`.
 * - Never sends full URLs, messages, OTPs, PINs, or secrets.
 * - Uses qualifying language ("suspected", "potentially") and constrained weights for
 *   `CANARY` / `FRAME_ONLY` attributes.
 * - Fails safely (`LookupStatus.UNAVAILABLE` / `LookupStatus.ERROR`) without marking URLs safe.
 */
class GoogleSafeBrowsingThreatProvider(
    private val client: GoogleSafeBrowsingClient,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) : ThreatIntelligenceProvider {

    override val providerId: String = PROVIDER_ID

    override val sourceType: ThreatIntelligenceSourceType =
        ThreatIntelligenceSourceType.ONLINE_REPUTATION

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
                val matches = mutableListOf<ThreatIntelligenceMatch>()
                var sawSuccess = false
                var sawUnavailable = false
                var sawSkipped = false

                for (urlKey in request.urlKeys) {
                    when (val evaluation = client.evaluateUrl(urlKey.canonicalUrl)) {
                        GoogleSafeBrowsingEvaluation.Disabled,
                        GoogleSafeBrowsingEvaluation.ApiKeyMissing -> {
                            sawSkipped = true
                        }

                        is GoogleSafeBrowsingEvaluation.Safe -> {
                            sawSuccess = true
                        }

                        is GoogleSafeBrowsingEvaluation.Unsafe -> {
                            sawSuccess = true
                            evaluation.details.forEach { detail ->
                                toThreatIntelligenceMatch(detail)?.let { matches += it }
                            }
                        }

                        is GoogleSafeBrowsingEvaluation.Unavailable -> {
                            sawUnavailable = true
                        }
                    }
                }

                val status = when {
                    matches.isNotEmpty() || sawSuccess -> LookupStatus.SUCCESS
                    sawUnavailable -> LookupStatus.UNAVAILABLE
                    sawSkipped -> LookupStatus.SKIPPED
                    else -> LookupStatus.UNAVAILABLE
                }

                ThreatIntelligenceResult(
                    providerId = providerId,
                    matches = matches.distinctBy { it.indicatorType to it.summary },
                    status = status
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

    private fun toThreatIntelligenceMatch(detail: FullHashDetail): ThreatIntelligenceMatch? {
        if (!detail.threatType.isActionable || detail.attributes.any { !it.isRecognized }) {
            return null
        }

        val isCanary = GoogleSafeBrowsingThreatAttribute.CANARY in detail.attributes
        val isFrameOnly = GoogleSafeBrowsingThreatAttribute.FRAME_ONLY in detail.attributes
        val isConstrainedAttribute = isCanary || isFrameOnly

        val indicatorType = when (detail.threatType) {
            GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING ->
                ThreatIndicatorType.GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING

            GoogleSafeBrowsingThreatType.MALWARE ->
                ThreatIndicatorType.GOOGLE_SAFE_BROWSING_MALWARE

            GoogleSafeBrowsingThreatType.UNWANTED_SOFTWARE ->
                ThreatIndicatorType.GOOGLE_SAFE_BROWSING_UNWANTED_SOFTWARE

            GoogleSafeBrowsingThreatType.POTENTIALLY_HARMFUL_APPLICATION ->
                ThreatIndicatorType.GOOGLE_SAFE_BROWSING_PHA

            GoogleSafeBrowsingThreatType.THREAT_TYPE_UNSPECIFIED,
            GoogleSafeBrowsingThreatType.UNKNOWN -> return null
        }

        val baseDescription = when (detail.threatType) {
            GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING ->
                "Destination matched a Google Safe Browsing v5 entry indicating suspected social engineering (deceptive or phishing site); verify independently."

            GoogleSafeBrowsingThreatType.MALWARE ->
                "Destination matched a Google Safe Browsing v5 entry indicating suspected malware that may harm your device; avoid opening or downloading files."

            GoogleSafeBrowsingThreatType.UNWANTED_SOFTWARE ->
                "Destination matched a Google Safe Browsing v5 entry indicating potentially unwanted software; verify before proceeding."

            GoogleSafeBrowsingThreatType.POTENTIALLY_HARMFUL_APPLICATION ->
                "Destination matched a Google Safe Browsing v5 entry indicating a suspected potentially harmful Android application; do not install unverified packages."

            GoogleSafeBrowsingThreatType.THREAT_TYPE_UNSPECIFIED,
            GoogleSafeBrowsingThreatType.UNKNOWN -> return null
        }

        val summary = when {
            isCanary && isFrameOnly -> "$baseDescription (Canary, frame-only advisory signal.)"
            isCanary -> "$baseDescription (Canary advisory signal.)"
            isFrameOnly -> "$baseDescription (Frame-only advisory signal.)"
            else -> baseDescription
        }

        val riskWeight = if (isConstrainedAttribute) {
            CONSTRAINED_ATTRIBUTE_WEIGHT
        } else {
            indicatorType.defaultWeight
        }

        return ThreatIntelligenceMatch(
            providerId = providerId,
            sourceType = sourceType,
            verdict = ThreatIntelligenceVerdict.SUSPICIOUS_SIGNAL,
            indicatorType = indicatorType,
            summary = summary,
            riskWeight = riskWeight,
            recordValidated = true
        )
    }

    companion object {
        const val PROVIDER_ID = "google_safe_browsing_v5"
        const val CONSTRAINED_ATTRIBUTE_WEIGHT = 20
    }
}
