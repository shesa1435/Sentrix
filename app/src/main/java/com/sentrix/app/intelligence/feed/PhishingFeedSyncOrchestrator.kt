package com.sentrix.app.intelligence.feed

import com.sentrix.app.intelligence.local.DatabaseInstallResult
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseStore
import com.sentrix.app.intelligence.local.PhishingDatabaseHealth
import com.sentrix.app.intelligence.local.PhishingIndicatorRecord
import com.sentrix.app.intelligence.local.PhishingRecordValidator
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Coordinates safe offline-first synchronization from enabled threat-intelligence feeds into
 * [LocalPhishingDatabaseStore].
 *
 * Guarantees:
 * - Serializes concurrent/overlapping sync runs via [syncMutex].
 * - Enforces [PhishingFeedConfiguration] licensing gates (OpenPhish disabled by default without
 *   written authorization).
 * - Rejects invalid, empty, HTML, or truncated feeds before touching `phishing_intel.db`.
 * - Preserves the last known-good local database on every network, HTTP, or parse failure.
 * - Retains non-expired validated provider caches on `304 Not Modified` or single-provider outage.
 * - Records sanitized sync timestamps, ETag state, and diagnostic summaries without raw URLs or keys.
 */
class PhishingFeedSyncOrchestrator(
    private val transport: PhishingFeedTransport,
    private val parsers: List<PhishingFeedParser>,
    private val databaseStore: LocalPhishingDatabaseStore,
    private val statusStore: ThreatFeedSyncStatusStore,
    private val feedConfiguration: PhishingFeedConfiguration = PhishingFeedConfiguration(),
    private val clock: () -> Long = System::currentTimeMillis
) {
    private val syncMutex = Mutex()

    suspend fun syncFeeds(): FeedSyncOutcome = syncMutex.withLock {
        val now = clock()
        val previousMetadata = statusStore.currentMetadata()
        val previousSnapshots = previousMetadata.providers
        val existingDbStatus = databaseStore.status()
        val hasWorkingExistingDb = existingDbStatus.health == PhishingDatabaseHealth.READY &&
            existingDbStatus.activeRecordCount > 0

        val providerOutcomes = LinkedHashMap<PhishingFeedProvider, ProviderSyncAttemptResult>()

        for (parser in parsers) {
            val provider = parser.provider
            val prevSnapshot = previousSnapshots[provider.sourceId]
            if (!feedConfiguration.isEnabled(provider)) {
                statusStore.clearProviderCache(provider)
                providerOutcomes[provider] = ProviderSyncAttemptResult(
                    snapshot = ProviderSyncSnapshot(
                        providerId = provider.sourceId,
                        status = ProviderSyncStatus.DISABLED_LICENSE_RESTRICTED,
                        lastAttemptEpochMillis = now,
                        lastSuccessEpochMillis = prevSnapshot?.lastSuccessEpochMillis,
                        activeRecordCount = 0,
                        eTag = null,
                        lastError = DISABLED_OPENPHISH_REASON
                    ),
                    activeRecordsForSnapshot = emptyList(),
                    isRetryableFailure = false,
                    failureReason = null,
                    isEnabled = false
                )
                continue
            }

            val cachedRecords = statusStore.loadValidActiveProviderCache(provider, now)
            val requestETag = if (cachedRecords != null) prevSnapshot?.eTag else null

            val attempt = syncSingleProvider(
                parser = parser,
                previousSnapshot = prevSnapshot,
                cachedActiveRecords = cachedRecords,
                eTag = requestETag,
                nowEpochMillis = now
            )
            providerOutcomes[provider] = attempt
        }

        val updatedSnapshots = LinkedHashMap<String, ProviderSyncSnapshot>(previousSnapshots)
        providerOutcomes.forEach { (provider, attempt) ->
            updatedSnapshots[provider.sourceId] = attempt.snapshot
        }
        for (provider in PhishingFeedProvider.entries) {
            if (!feedConfiguration.isEnabled(provider) && !providerOutcomes.containsKey(provider)) {
                statusStore.clearProviderCache(provider)
                updatedSnapshots[provider.sourceId] = ProviderSyncSnapshot(
                    providerId = provider.sourceId,
                    status = ProviderSyncStatus.DISABLED_LICENSE_RESTRICTED,
                    lastAttemptEpochMillis = now,
                    lastSuccessEpochMillis = previousSnapshots[provider.sourceId]?.lastSuccessEpochMillis,
                    activeRecordCount = 0,
                    eTag = null,
                    lastError = DISABLED_OPENPHISH_REASON
                )
            }
        }

        val enabledOutcomes = providerOutcomes.values.filter { it.isEnabled }
        if (enabledOutcomes.isEmpty()) {
            val metadata = FeedSyncMetadata(
                overallStatus = OverallFeedSyncStatus.FAILED,
                lastAttemptEpochMillis = now,
                lastSuccessEpochMillis = previousMetadata.lastSuccessEpochMillis,
                totalInstalledActiveRecords = existingDbStatus.activeRecordCount,
                providers = updatedSnapshots,
                lastDiagnosticMessage = "No phishing feed providers are enabled."
            )
            statusStore.saveMetadata(metadata)
            return@withLock FeedSyncOutcome.PermanentFailure(
                reason = "No phishing feed providers are enabled.",
                preservedExistingDatabase = hasWorkingExistingDb,
                metadata = metadata
            )
        }

        val anyFreshUpdateOrNotModified = enabledOutcomes.any {
            it.snapshot.status == ProviderSyncStatus.UPDATED ||
                it.snapshot.status == ProviderSyncStatus.NOT_MODIFIED
        }
        val anyRetryableFailure = enabledOutcomes.any { it.isRetryableFailure }
        val failureReasons = enabledOutcomes.mapNotNull { it.failureReason }

        val mergedActiveRecords = enabledOutcomes
            .flatMap { it.activeRecordsForSnapshot }
            .filter { PhishingRecordValidator.isCurrentlyActive(it, now) }
            .let { PhishingRecordValidator.deduplicate(it, now) }

        val allNotModifiedWithWorkingDb = enabledOutcomes.all {
            it.snapshot.status == ProviderSyncStatus.NOT_MODIFIED
        } && hasWorkingExistingDb

        if (allNotModifiedWithWorkingDb) {
            val metadata = FeedSyncMetadata(
                overallStatus = OverallFeedSyncStatus.SUCCEEDED,
                lastAttemptEpochMillis = now,
                lastSuccessEpochMillis = now,
                totalInstalledActiveRecords = existingDbStatus.activeRecordCount,
                providers = updatedSnapshots,
                lastDiagnosticMessage = "Enabled feeds up to date (HTTP 304 Not Modified)."
            )
            statusStore.saveMetadata(metadata)
            return@withLock FeedSyncOutcome.Success(
                totalActiveRecords = existingDbStatus.activeRecordCount,
                metadata = metadata
            )
        }

        val hasFreshDownload = enabledOutcomes.any {
            it.snapshot.status == ProviderSyncStatus.UPDATED
        }

        if (!hasFreshDownload && !anyFreshUpdateOrNotModified) {
            val failureMessage = failureReasons.firstOrNull() ?: "All enabled phishing feed updates failed."
            val status = if (anyRetryableFailure) {
                OverallFeedSyncStatus.RETRY_NEEDED
            } else {
                OverallFeedSyncStatus.FAILED
            }
            val metadata = FeedSyncMetadata(
                overallStatus = status,
                lastAttemptEpochMillis = now,
                lastSuccessEpochMillis = previousMetadata.lastSuccessEpochMillis,
                totalInstalledActiveRecords = existingDbStatus.activeRecordCount,
                providers = updatedSnapshots,
                lastDiagnosticMessage = failureMessage
            )
            statusStore.saveMetadata(metadata)
            return@withLock if (anyRetryableFailure) {
                FeedSyncOutcome.RetryableFailure(
                    reason = failureMessage,
                    preservedExistingDatabase = hasWorkingExistingDb,
                    metadata = metadata
                )
            } else {
                FeedSyncOutcome.PermanentFailure(
                    reason = failureMessage,
                    preservedExistingDatabase = hasWorkingExistingDb,
                    metadata = metadata
                )
            }
        }

        if (mergedActiveRecords.isEmpty()) {
            val failureMessage = failureReasons.firstOrNull()
                ?: "Downloaded feeds produced zero valid active phishing indicators."
            val metadata = FeedSyncMetadata(
                overallStatus = if (anyRetryableFailure) {
                    OverallFeedSyncStatus.RETRY_NEEDED
                } else {
                    OverallFeedSyncStatus.FAILED
                },
                lastAttemptEpochMillis = now,
                lastSuccessEpochMillis = previousMetadata.lastSuccessEpochMillis,
                totalInstalledActiveRecords = existingDbStatus.activeRecordCount,
                providers = updatedSnapshots,
                lastDiagnosticMessage = failureMessage
            )
            statusStore.saveMetadata(metadata)
            return@withLock if (anyRetryableFailure) {
                FeedSyncOutcome.RetryableFailure(
                    reason = failureMessage,
                    preservedExistingDatabase = hasWorkingExistingDb,
                    metadata = metadata
                )
            } else {
                FeedSyncOutcome.PermanentFailure(
                    reason = failureMessage,
                    preservedExistingDatabase = hasWorkingExistingDb,
                    metadata = metadata
                )
            }
        }

        val feedSummary = providerOutcomes.entries
            .filter { it.value.isEnabled && it.value.activeRecordsForSnapshot.isNotEmpty() }
            .joinToString("+") { it.key.sourceId }
            .take(128)
            .ifEmpty { "feeds-sync" }

        val installResult = databaseStore.installRecords(
            records = mergedActiveRecords,
            feedSummary = feedSummary,
            createdAtEpochMillis = now
        )

        return@withLock when (installResult) {
            is DatabaseInstallResult.Installed -> {
                val hasFailures = failureReasons.isNotEmpty()
                val overallStatus = if (hasFailures) {
                    OverallFeedSyncStatus.PARTIAL_SUCCESS
                } else {
                    OverallFeedSyncStatus.SUCCEEDED
                }
                val diagnostic = if (hasFailures) {
                    "Updated with partial feed warning: ${failureReasons.joinToString("; ")}"
                } else {
                    "Synced ${installResult.activeRecordCount} active phishing URLs."
                }
                val metadata = FeedSyncMetadata(
                    overallStatus = overallStatus,
                    lastAttemptEpochMillis = now,
                    lastSuccessEpochMillis = now,
                    totalInstalledActiveRecords = installResult.activeRecordCount,
                    providers = updatedSnapshots,
                    lastDiagnosticMessage = diagnostic
                )
                statusStore.saveMetadata(metadata)
                if (hasFailures) {
                    FeedSyncOutcome.PartialSuccess(
                        totalActiveRecords = installResult.activeRecordCount,
                        warning = diagnostic,
                        metadata = metadata
                    )
                } else {
                    FeedSyncOutcome.Success(
                        totalActiveRecords = installResult.activeRecordCount,
                        metadata = metadata
                    )
                }
            }

            is DatabaseInstallResult.Rejected -> {
                handleFailedDatabaseInstall(
                    reason = installResult.reason,
                    previousMetadata = previousMetadata,
                    updatedSnapshots = updatedSnapshots,
                    now = now
                )
            }

            is DatabaseInstallResult.Failed -> {
                handleFailedDatabaseInstall(
                    reason = installResult.reason,
                    previousMetadata = previousMetadata,
                    updatedSnapshots = updatedSnapshots,
                    now = now
                )
            }
        }
    }

    private fun handleFailedDatabaseInstall(
        reason: String,
        previousMetadata: FeedSyncMetadata,
        updatedSnapshots: Map<String, ProviderSyncSnapshot>,
        now: Long
    ): FeedSyncOutcome.PermanentFailure {
        val refreshedStatus = databaseStore.status()
        val preserved = refreshedStatus.health == PhishingDatabaseHealth.READY &&
            refreshedStatus.activeRecordCount > 0
        val metadata = FeedSyncMetadata(
            overallStatus = OverallFeedSyncStatus.FAILED,
            lastAttemptEpochMillis = now,
            lastSuccessEpochMillis = previousMetadata.lastSuccessEpochMillis,
            totalInstalledActiveRecords = refreshedStatus.activeRecordCount,
            providers = updatedSnapshots,
            lastDiagnosticMessage = reason
        )
        statusStore.saveMetadata(metadata)
        return FeedSyncOutcome.PermanentFailure(
            reason = reason,
            preservedExistingDatabase = preserved,
            metadata = metadata
        )
    }

    private suspend fun syncSingleProvider(
        parser: PhishingFeedParser,
        previousSnapshot: ProviderSyncSnapshot?,
        cachedActiveRecords: List<PhishingIndicatorRecord>?,
        eTag: String?,
        nowEpochMillis: Long
    ): ProviderSyncAttemptResult {
        val provider = parser.provider
        val fetchResult = transport.fetch(
            FeedFetchRequest(
                provider = provider,
                url = feedConfiguration.resolveFeedUrl(provider),
                eTag = eTag
            )
        )

        return when (fetchResult) {
            is FeedDownloadResult.NotModified -> {
                if (cachedActiveRecords != null) {
                    ProviderSyncAttemptResult(
                        snapshot = ProviderSyncSnapshot(
                            providerId = provider.sourceId,
                            status = ProviderSyncStatus.NOT_MODIFIED,
                            lastAttemptEpochMillis = nowEpochMillis,
                            lastSuccessEpochMillis = previousSnapshot?.lastSuccessEpochMillis
                                ?: nowEpochMillis,
                            activeRecordCount = cachedActiveRecords.size,
                            eTag = fetchResult.eTag ?: previousSnapshot?.eTag,
                            lastError = null
                        ),
                        activeRecordsForSnapshot = cachedActiveRecords,
                        isRetryableFailure = false,
                        failureReason = null
                    )
                } else {
                    // Server returned 304 without a valid local cache; treat as retryable without ETag.
                    ProviderSyncAttemptResult(
                        snapshot = ProviderSyncSnapshot(
                            providerId = provider.sourceId,
                            status = ProviderSyncStatus.FAILED,
                            lastAttemptEpochMillis = nowEpochMillis,
                            lastSuccessEpochMillis = previousSnapshot?.lastSuccessEpochMillis,
                            activeRecordCount = 0,
                            eTag = null,
                            lastError = "Received 304 Not Modified without a valid local cache."
                        ),
                        activeRecordsForSnapshot = emptyList(),
                        isRetryableFailure = true,
                        failureReason = "${provider.displayName} returned 304 without cached data."
                    )
                }
            }

            is FeedDownloadResult.Downloaded -> {
                when (val parseResult = parser.parse(
                    rawBytes = fetchResult.bytes,
                    nowEpochMillis = nowEpochMillis,
                    isGzipped = fetchResult.isGzipped
                )) {
                    is FeedParseResult.Success -> {
                        val validTypedRecords = parseResult.records.filter { record ->
                            record.sourceId == provider.sourceId &&
                                PhishingRecordValidator.validateStructure(record) == null
                        }
                        if (validTypedRecords.isEmpty()) {
                            return fallbackOrFail(
                                provider = provider,
                                previousSnapshot = previousSnapshot,
                                cachedActiveRecords = cachedActiveRecords,
                                errorReason = "${provider.displayName} contained no valid records after provenance check.",
                                retryable = false,
                                nowEpochMillis = nowEpochMillis
                            )
                        }

                        statusStore.saveProviderCache(
                            provider = provider,
                            records = validTypedRecords,
                            createdAtEpochMillis = nowEpochMillis
                        )

                        ProviderSyncAttemptResult(
                            snapshot = ProviderSyncSnapshot(
                                providerId = provider.sourceId,
                                status = ProviderSyncStatus.UPDATED,
                                lastAttemptEpochMillis = nowEpochMillis,
                                lastSuccessEpochMillis = nowEpochMillis,
                                activeRecordCount = validTypedRecords.size,
                                eTag = fetchResult.eTag,
                                lastError = null
                            ),
                            activeRecordsForSnapshot = validTypedRecords,
                            isRetryableFailure = false,
                            failureReason = null
                        )
                    }

                    is FeedParseResult.Invalid -> fallbackOrFail(
                        provider = provider,
                        previousSnapshot = previousSnapshot,
                        cachedActiveRecords = cachedActiveRecords,
                        errorReason = parseResult.reason,
                        retryable = false,
                        nowEpochMillis = nowEpochMillis
                    )
                }
            }

            is FeedDownloadResult.RetryableFailure -> fallbackOrFail(
                provider = provider,
                previousSnapshot = previousSnapshot,
                cachedActiveRecords = cachedActiveRecords,
                errorReason = fetchResult.reason,
                retryable = true,
                nowEpochMillis = nowEpochMillis
            )

            is FeedDownloadResult.PermanentFailure -> fallbackOrFail(
                provider = provider,
                previousSnapshot = previousSnapshot,
                cachedActiveRecords = cachedActiveRecords,
                errorReason = fetchResult.reason,
                retryable = false,
                nowEpochMillis = nowEpochMillis
            )
        }
    }

    private fun fallbackOrFail(
        provider: PhishingFeedProvider,
        previousSnapshot: ProviderSyncSnapshot?,
        cachedActiveRecords: List<PhishingIndicatorRecord>?,
        errorReason: String,
        retryable: Boolean,
        nowEpochMillis: Long
    ): ProviderSyncAttemptResult {
        val status = if (cachedActiveRecords != null) {
            ProviderSyncStatus.USED_CACHED_FALLBACK
        } else {
            ProviderSyncStatus.FAILED
        }
        return ProviderSyncAttemptResult(
            snapshot = ProviderSyncSnapshot(
                providerId = provider.sourceId,
                status = status,
                lastAttemptEpochMillis = nowEpochMillis,
                lastSuccessEpochMillis = previousSnapshot?.lastSuccessEpochMillis,
                activeRecordCount = cachedActiveRecords?.size ?: 0,
                eTag = previousSnapshot?.eTag,
                lastError = errorReason
            ),
            activeRecordsForSnapshot = cachedActiveRecords.orEmpty(),
            isRetryableFailure = retryable,
            failureReason = errorReason
        )
    }

    private data class ProviderSyncAttemptResult(
        val snapshot: ProviderSyncSnapshot,
        val activeRecordsForSnapshot: List<PhishingIndicatorRecord>,
        val isRetryableFailure: Boolean,
        val failureReason: String?,
        val isEnabled: Boolean = true
    )

    private companion object {
        const val DISABLED_OPENPHISH_REASON =
            "Disabled by licensing gate: OpenPhish Community Feed requires prior written permission for product/detection use."
    }
}
