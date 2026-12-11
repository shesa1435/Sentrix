package com.sentrix.app.intelligence.safebrowsing

import java.util.Base64

/**
 * Implements Google Safe Browsing v5 Real-Time Mode evaluation and hash-list synchronization.
 *
 * Evaluation follows the official v5 Real-Time Mode flow:
 * 1. Canonicalize URL & derive up to 30 host-suffix/path-prefix SHA-256 hashes + 4-byte prefixes.
 * 2. When local Real-Time Mode hash lists (`gc-32b` + `se-4b`, `mw-4b`, `uws-4b`, `uwsa-4b`,
 *    `pha-4b`) are synced and valid, check `gc-32b` first; if matched (`UNSURE`), execute Local
 *    List Mode by filtering uncached 4-byte prefixes against the local threat lists before
 *    querying `hashes:search`.
 * 3. Otherwise, resolve any valid cached 4-byte prefixes (honoring `cacheDuration` and the 30-min
 *    freshness limit), query remaining uncached 4-byte prefixes via `hashes:search`, cache all
 *    queried prefixes, and compare returned 32-byte full hashes locally.
 */
class GoogleSafeBrowsingClient(
    private val config: GoogleSafeBrowsingConfig,
    private val store: GoogleSafeBrowsingStore,
    private val transport: GoogleSafeBrowsingTransport,
    private val expressionGenerator: GoogleSafeBrowsingUrlExpressionGenerator,
    private val clock: () -> Long = System::currentTimeMillis
) {
    suspend fun evaluateUrl(url: String): GoogleSafeBrowsingEvaluation {
        val status = store.currentStatus()
        if (!status.enabledByUser) {
            return GoogleSafeBrowsingEvaluation.Disabled
        }
        val apiKey = config.sanitizedApiKey()
            ?: return GoogleSafeBrowsingEvaluation.ApiKeyMissing

        val generated = expressionGenerator.generate(url)
            ?: return GoogleSafeBrowsingEvaluation.Unavailable("URL could not be canonicalized for Safe Browsing.")

        val now = clock()
        val fullHashHexSet = generated.fullHashHexSet

        val hasRealTimeLists = store.hasCompleteRealTimeHashLists()
        if (hasRealTimeLists) {
            val globalCache = store.getHashList(GoogleSafeBrowsingHashListName.GLOBAL_CACHE)
            val foundInGlobalCache = globalCache != null &&
                generated.expressionHashes.any { globalCache.contains(it) }
            if (foundInGlobalCache) {
                return evaluateLocalListMode(
                    apiKey = apiKey,
                    generated = generated,
                    fullHashHexSet = fullHashHexSet,
                    now = now
                )
            }
        }

        // Real-Time path: check local prefix cache first, then query hashes:search for misses.
        val uncachedPrefixes = mutableListOf<ByteArray>()
        val uncachedPrefixHex = mutableListOf<String>()

        for (prefixBytes in generated.hashPrefixes) {
            val prefixHex = prefixBytes.toHexLower()
            when (val cached = store.lookupPrefix(prefixHex, now)) {
                PrefixCacheLookup.Miss -> {
                    uncachedPrefixes += prefixBytes
                    uncachedPrefixHex += prefixHex
                }

                is PrefixCacheLookup.Hit -> {
                    val matchedDetails = findMatchingDetails(cached.fullHashes, fullHashHexSet)
                    if (matchedDetails.isNotEmpty()) {
                        store.recordLookupOutcome(
                            outcome = GoogleSafeBrowsingLastCheckOutcome.UNSAFE_MATCH,
                            checkedAtEpochMillis = now
                        )
                        return GoogleSafeBrowsingEvaluation.Unsafe(
                            details = matchedDetails,
                            resolvedViaCache = true
                        )
                    }
                }
            }
        }

        if (uncachedPrefixes.isEmpty()) {
            store.recordLookupOutcome(
                outcome = GoogleSafeBrowsingLastCheckOutcome.SAFE_CACHED,
                checkedAtEpochMillis = now
            )
            return GoogleSafeBrowsingEvaluation.Safe(
                resolvedViaLocalList = false,
                resolvedViaCache = true
            )
        }

        return queryHashesSearchAndResolve(
            apiKey = apiKey,
            uncachedPrefixes = uncachedPrefixes,
            uncachedPrefixHex = uncachedPrefixHex,
            fullHashHexSet = fullHashHexSet,
            now = now
        )
    }

    private suspend fun evaluateLocalListMode(
        apiKey: String,
        generated: GeneratedUrlHashes,
        fullHashHexSet: Set<String>,
        now: Long
    ): GoogleSafeBrowsingEvaluation {
        val threatLists = GoogleSafeBrowsingHashListName.ALL_THREAT_LISTS
            .mapNotNull { store.getHashList(it) }
        val uncachedMatchingThreatList = mutableListOf<ByteArray>()
        val uncachedMatchingHex = mutableListOf<String>()

        for (prefixBytes in generated.hashPrefixes) {
            val prefixHex = prefixBytes.toHexLower()
            when (val cached = store.lookupPrefix(prefixHex, now)) {
                PrefixCacheLookup.Miss -> {
                    if (threatLists.any { it.contains(prefixBytes) }) {
                        uncachedMatchingThreatList += prefixBytes
                        uncachedMatchingHex += prefixHex
                    }
                }

                is PrefixCacheLookup.Hit -> {
                    val matchedDetails = findMatchingDetails(cached.fullHashes, fullHashHexSet)
                    if (matchedDetails.isNotEmpty()) {
                        store.recordLookupOutcome(
                            outcome = GoogleSafeBrowsingLastCheckOutcome.UNSAFE_MATCH,
                            checkedAtEpochMillis = now
                        )
                        return GoogleSafeBrowsingEvaluation.Unsafe(
                            details = matchedDetails,
                            resolvedViaCache = true
                        )
                    }
                }
            }
        }

        if (uncachedMatchingThreatList.isEmpty()) {
            store.recordLookupOutcome(
                outcome = GoogleSafeBrowsingLastCheckOutcome.SAFE_LOCAL_LIST,
                checkedAtEpochMillis = now
            )
            return GoogleSafeBrowsingEvaluation.Safe(
                resolvedViaLocalList = true,
                resolvedViaCache = false
            )
        }

        return queryHashesSearchAndResolve(
            apiKey = apiKey,
            uncachedPrefixes = uncachedMatchingThreatList,
            uncachedPrefixHex = uncachedMatchingHex,
            fullHashHexSet = fullHashHexSet,
            now = now
        )
    }

    private suspend fun queryHashesSearchAndResolve(
        apiKey: String,
        uncachedPrefixes: List<ByteArray>,
        uncachedPrefixHex: List<String>,
        fullHashHexSet: Set<String>,
        now: Long
    ): GoogleSafeBrowsingEvaluation {
        val base64Prefixes = uncachedPrefixes.map {
            Base64.getUrlEncoder().withoutPadding().encodeToString(it)
        }
        return when (val httpResult = transport.searchHashes(apiKey, base64Prefixes)) {
            is SafeBrowsingHttpResult.Success -> {
                val searchResult = httpResult.data
                store.putPrefixSearchResult(
                    queriedPrefixesHex = uncachedPrefixHex,
                    result = searchResult,
                    nowEpochMillis = now
                )
                val matchedDetails = findMatchingDetails(searchResult.fullHashes, fullHashHexSet)
                if (matchedDetails.isNotEmpty()) {
                    store.recordLookupOutcome(
                        outcome = GoogleSafeBrowsingLastCheckOutcome.UNSAFE_MATCH,
                        checkedAtEpochMillis = now
                    )
                    GoogleSafeBrowsingEvaluation.Unsafe(
                        details = matchedDetails,
                        resolvedViaCache = false
                    )
                } else {
                    store.recordLookupOutcome(
                        outcome = GoogleSafeBrowsingLastCheckOutcome.SAFE_REALTIME,
                        checkedAtEpochMillis = now
                    )
                    GoogleSafeBrowsingEvaluation.Safe(
                        resolvedViaLocalList = false,
                        resolvedViaCache = false
                    )
                }
            }

            is SafeBrowsingHttpResult.HttpError -> {
                store.recordLookupOutcome(
                    outcome = GoogleSafeBrowsingLastCheckOutcome.UNAVAILABLE_OR_ERROR,
                    checkedAtEpochMillis = now,
                    errorSummary = httpResult.summary
                )
                GoogleSafeBrowsingEvaluation.Unavailable(httpResult.summary)
            }

            is SafeBrowsingHttpResult.NetworkOrParseError -> {
                store.recordLookupOutcome(
                    outcome = GoogleSafeBrowsingLastCheckOutcome.UNAVAILABLE_OR_ERROR,
                    checkedAtEpochMillis = now,
                    errorSummary = httpResult.summary
                )
                GoogleSafeBrowsingEvaluation.Unavailable(httpResult.summary)
            }
        }
    }

    suspend fun syncHashLists(force: Boolean = false): Boolean {
        val status = store.currentStatus()
        if (!status.enabledByUser) return false
        val apiKey = config.sanitizedApiKey() ?: return false
        val now = clock()
        if (!force && now < status.nextAllowedHashListSyncEpochMillis) {
            return true
        }

        val allLists = GoogleSafeBrowsingHashListName.entries
        val versionsByName = buildMap {
            allLists.forEach { listName ->
                store.getHashList(listName)?.versionBytes?.takeIf { it.isNotEmpty() }?.let { version ->
                    put(listName, version)
                }
            }
        }

        val httpResult = transport.batchGetHashLists(
            apiKey = apiKey,
            listNames = allLists,
            versionsByName = versionsByName
        )

        return when (httpResult) {
            is SafeBrowsingHttpResult.Success -> {
                var maxWaitDurationMillis = 0L
                var allSucceeded = true

                httpResult.data.forEach { update ->
                    val listName = GoogleSafeBrowsingHashListName.fromWireName(update.name)
                        ?: return@forEach
                    if (update.minimumWaitDurationMillis > maxWaitDurationMillis) {
                        maxWaitDurationMillis = update.minimumWaitDurationMillis
                    }

                    val existing = store.getHashList(listName)
                    val existingHashes = if (update.partialUpdate) {
                        existing?.sortedHashes ?: emptyList()
                    } else {
                        emptyList()
                    }

                    val updatedHashes = GoogleSafeBrowsingRiceDecoder.applyHashListUpdate(
                        existingSortedHashes = existingHashes,
                        hashLengthBytes = listName.hashLengthBytes,
                        update = update
                    )

                    if (updatedHashes == null) {
                        allSucceeded = false
                        // Checksum or delta mismatch: reset corrupted local state for this list.
                        return@forEach
                    }

                    val checksum = update.sha256ChecksumBytes
                        ?: GoogleSafeBrowsingRiceDecoder.computeListSha256Checksum(updatedHashes)
                    val saved = store.saveHashList(
                        StoredHashList(
                            listName = listName,
                            versionBytes = update.versionBytes,
                            sortedHashes = updatedHashes,
                            sha256Checksum = checksum
                        )
                    )
                    if (!saved) {
                        allSucceeded = false
                    }
                }

                val nextAllowed = now + maxWaitDurationMillis
                store.recordHashListSyncOutcome(
                    syncedAtEpochMillis = now,
                    nextAllowedSyncEpochMillis = nextAllowed,
                    errorSummary = if (allSucceeded) {
                        null
                    } else {
                        "One or more Safe Browsing hash lists failed checksum validation."
                    }
                )
                allSucceeded
            }

            is SafeBrowsingHttpResult.HttpError -> {
                store.recordHashListSyncOutcome(
                    syncedAtEpochMillis = now,
                    nextAllowedSyncEpochMillis = now,
                    errorSummary = httpResult.summary
                )
                false
            }

            is SafeBrowsingHttpResult.NetworkOrParseError -> {
                store.recordHashListSyncOutcome(
                    syncedAtEpochMillis = now,
                    nextAllowedSyncEpochMillis = now,
                    errorSummary = httpResult.summary
                )
                false
            }
        }
    }

    private fun findMatchingDetails(
        fullHashes: List<FullHashMatch>,
        expressionFullHashesHex: Set<String>
    ): List<FullHashDetail> =
        fullHashes
            .filter { it.fullHashHex in expressionFullHashesHex }
            .flatMap { it.details }
            .distinct()
}
