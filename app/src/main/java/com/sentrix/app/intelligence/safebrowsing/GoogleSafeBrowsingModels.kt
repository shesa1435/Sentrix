package com.sentrix.app.intelligence.safebrowsing

import kotlinx.serialization.Serializable

/**
 * Runtime build configuration for Google Safe Browsing v5.
 *
 * The API key is read from untracked build configuration (`local.properties` or
 * environment variables), never hardcoded in source control, logged, or displayed in UI.
 */
data class GoogleSafeBrowsingConfig(
    val apiKey: String? = null
) {
    fun sanitizedApiKey(): String? = apiKey
        ?.trim()
        ?.takeIf { it.isNotEmpty() && !it.any(Char::isWhitespace) }

    val isApiKeyConfigured: Boolean
        get() = sanitizedApiKey() != null
}

enum class GoogleSafeBrowsingThreatType {
    THREAT_TYPE_UNSPECIFIED,
    MALWARE,
    SOCIAL_ENGINEERING,
    UNWANTED_SOFTWARE,
    POTENTIALLY_HARMFUL_APPLICATION,
    UNKNOWN;

    val isActionable: Boolean
        get() = this == MALWARE ||
            this == SOCIAL_ENGINEERING ||
            this == UNWANTED_SOFTWARE ||
            this == POTENTIALLY_HARMFUL_APPLICATION

    companion object {
        fun fromWire(value: String?): GoogleSafeBrowsingThreatType = when (value) {
            "MALWARE" -> MALWARE
            "SOCIAL_ENGINEERING" -> SOCIAL_ENGINEERING
            "UNWANTED_SOFTWARE" -> UNWANTED_SOFTWARE
            "POTENTIALLY_HARMFUL_APPLICATION" -> POTENTIALLY_HARMFUL_APPLICATION
            "THREAT_TYPE_UNSPECIFIED" -> THREAT_TYPE_UNSPECIFIED
            else -> UNKNOWN
        }
    }
}

enum class GoogleSafeBrowsingThreatAttribute {
    THREAT_ATTRIBUTE_UNSPECIFIED,
    CANARY,
    FRAME_ONLY,
    UNKNOWN;

    val isRecognized: Boolean
        get() = this == CANARY || this == FRAME_ONLY

    companion object {
        fun fromWire(value: String?): GoogleSafeBrowsingThreatAttribute = when (value) {
            "CANARY" -> CANARY
            "FRAME_ONLY" -> FRAME_ONLY
            "THREAT_ATTRIBUTE_UNSPECIFIED" -> THREAT_ATTRIBUTE_UNSPECIFIED
            else -> UNKNOWN
        }
    }
}

/**
 * Official Google Safe Browsing v5 Real-Time Mode hash lists (`Local.Database`).
 */
enum class GoogleSafeBrowsingHashListName(
    val wireName: String,
    val hashLengthBytes: Int,
    val isGlobalCache: Boolean,
    val threatType: GoogleSafeBrowsingThreatType?
) {
    GLOBAL_CACHE(
        wireName = "gc-32b",
        hashLengthBytes = 32,
        isGlobalCache = true,
        threatType = null
    ),
    SOCIAL_ENGINEERING_4B(
        wireName = "se-4b",
        hashLengthBytes = 4,
        isGlobalCache = false,
        threatType = GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING
    ),
    MALWARE_4B(
        wireName = "mw-4b",
        hashLengthBytes = 4,
        isGlobalCache = false,
        threatType = GoogleSafeBrowsingThreatType.MALWARE
    ),
    UNWANTED_SOFTWARE_4B(
        wireName = "uws-4b",
        hashLengthBytes = 4,
        isGlobalCache = false,
        threatType = GoogleSafeBrowsingThreatType.UNWANTED_SOFTWARE
    ),
    UNWANTED_SOFTWARE_ANDROID_4B(
        wireName = "uwsa-4b",
        hashLengthBytes = 4,
        isGlobalCache = false,
        threatType = GoogleSafeBrowsingThreatType.UNWANTED_SOFTWARE
    ),
    PHA_4B(
        wireName = "pha-4b",
        hashLengthBytes = 4,
        isGlobalCache = false,
        threatType = GoogleSafeBrowsingThreatType.POTENTIALLY_HARMFUL_APPLICATION
    );

    companion object {
        val ALL_THREAT_LISTS: List<GoogleSafeBrowsingHashListName> =
            entries.filter { !it.isGlobalCache }

        fun fromWireName(wireName: String): GoogleSafeBrowsingHashListName? =
            entries.firstOrNull { it.wireName == wireName }
    }
}

@Serializable
data class FullHashDetail(
    val threatType: GoogleSafeBrowsingThreatType,
    val attributes: List<GoogleSafeBrowsingThreatAttribute> = emptyList()
)

@Serializable
data class FullHashMatch(
    val fullHashHex: String,
    val details: List<FullHashDetail>
)

data class SearchHashesResult(
    val fullHashes: List<FullHashMatch>,
    val cacheDurationMillis: Long
)

data class RiceDeltaEncoded32(
    val firstValue: Long,
    val riceParameter: Int,
    val entriesCount: Int,
    val encodedData: ByteArray
)

data class RiceDeltaEncoded256(
    val firstValueParts: LongArray,
    val riceParameter: Int,
    val entriesCount: Int,
    val encodedData: ByteArray
)

data class ParsedHashListUpdate(
    val name: String,
    val versionBytes: ByteArray,
    val partialUpdate: Boolean,
    val compressedRemovals: RiceDeltaEncoded32?,
    val minimumWaitDurationMillis: Long,
    val sha256ChecksumBytes: ByteArray?,
    val additionsFourBytes: RiceDeltaEncoded32?,
    val additionsThirtyTwoBytes: RiceDeltaEncoded256?
)

enum class GoogleSafeBrowsingServiceState {
    DISABLED_BY_USER,
    API_KEY_NOT_CONFIGURED,
    READY_REALTIME_MODE,
    READY_HASH_PREFIX_CACHE_FALLBACK,
    UNAVAILABLE
}

enum class GoogleSafeBrowsingLastCheckOutcome {
    NONE,
    SAFE_LOCAL_LIST,
    SAFE_CACHED,
    SAFE_REALTIME,
    UNSAFE_MATCH,
    UNAVAILABLE_OR_ERROR
}

data class GoogleSafeBrowsingStatusSnapshot(
    val enabledByUser: Boolean = false,
    val apiKeyConfigured: Boolean = false,
    val localHashListsSynced: Boolean = false,
    val globalCacheEntriesCount: Int = 0,
    val threatListEntriesCount: Int = 0,
    val lastHashListSyncEpochMillis: Long? = null,
    val nextAllowedHashListSyncEpochMillis: Long = 0L,
    val lastLookupEpochMillis: Long? = null,
    val lastCheckOutcome: GoogleSafeBrowsingLastCheckOutcome = GoogleSafeBrowsingLastCheckOutcome.NONE,
    val lastErrorSummary: String? = null
) {
    val serviceState: GoogleSafeBrowsingServiceState
        get() = when {
            !enabledByUser -> GoogleSafeBrowsingServiceState.DISABLED_BY_USER
            !apiKeyConfigured -> GoogleSafeBrowsingServiceState.API_KEY_NOT_CONFIGURED
            lastCheckOutcome == GoogleSafeBrowsingLastCheckOutcome.UNAVAILABLE_OR_ERROR &&
                !localHashListsSynced -> GoogleSafeBrowsingServiceState.UNAVAILABLE
            localHashListsSynced -> GoogleSafeBrowsingServiceState.READY_REALTIME_MODE
            else -> GoogleSafeBrowsingServiceState.READY_HASH_PREFIX_CACHE_FALLBACK
        }
}

sealed interface GoogleSafeBrowsingEvaluation {
    data object Disabled : GoogleSafeBrowsingEvaluation
    data object ApiKeyMissing : GoogleSafeBrowsingEvaluation
    data class Safe(
        val resolvedViaLocalList: Boolean,
        val resolvedViaCache: Boolean
    ) : GoogleSafeBrowsingEvaluation

    data class Unsafe(
        val details: List<FullHashDetail>,
        val resolvedViaCache: Boolean
    ) : GoogleSafeBrowsingEvaluation

    data class Unavailable(val reason: String) : GoogleSafeBrowsingEvaluation
}

object GoogleSafeBrowsingConstants {
    const val BASE_URL = "https://safebrowsing.googleapis.com/v5"
    const val MAX_CACHE_EXTENSION_EMPTY_MILLIS = 24L * 60L * 60L * 1000L
    const val MAX_UNSAFE_FRESHNESS_MILLIS = 30L * 60L * 1000L
    const val DEFAULT_MAX_UPDATE_ENTRIES = 8192
    const val DEFAULT_MAX_DATABASE_ENTRIES = 65536
    const val ADVISORY_URL = "https://developers.google.com/safe-browsing/v4/advisory"
    const val LEARN_MORE_SOCIAL_ENGINEERING_URL =
        "https://developers.google.com/search/docs/monitor-debug/security/social-engineering"
    const val LEARN_MORE_MALWARE_URL =
        "https://developers.google.com/search/docs/monitor-debug/security/malware"
    const val LEARN_MORE_PHA_URL =
        "https://developers.google.com/android/play-protect/potentially-harmful-applications"
}
