package com.sentrix.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.sentrix.app.intelligence.feed.OverallFeedSyncStatus
import com.sentrix.app.intelligence.feed.PhishingFeedConfiguration
import com.sentrix.app.intelligence.feed.PhishingFeedProvider
import com.sentrix.app.intelligence.feed.PhishingFeedSyncScheduler
import com.sentrix.app.intelligence.feed.ProviderSyncSnapshot
import com.sentrix.app.intelligence.feed.ThreatFeedSyncSnapshot
import com.sentrix.app.intelligence.local.PhishingDatabaseHealth
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingConfig
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingLastCheckOutcome
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingServiceState
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingSyncScheduler
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingSyncSnapshot
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import javax.inject.Inject

data class GoogleSafeBrowsingUiState(
    val enabledByUser: Boolean = false,
    val apiKeyConfigured: Boolean = false,
    val serviceState: GoogleSafeBrowsingServiceState = GoogleSafeBrowsingServiceState.DISABLED_BY_USER,
    val localHashListsSynced: Boolean = false,
    val globalCacheEntriesCount: Int = 0,
    val threatListEntriesCount: Int = 0,
    val lastHashListSyncEpochMillis: Long? = null,
    val lastLookupEpochMillis: Long? = null,
    val lastCheckOutcome: GoogleSafeBrowsingLastCheckOutcome = GoogleSafeBrowsingLastCheckOutcome.NONE,
    val lastErrorSummary: String? = null,
    val isSyncInProgress: Boolean = false,
    val isManualSyncQueuedOrRunning: Boolean = false
)

data class ThreatFeedUiState(
    val overallStatus: OverallFeedSyncStatus = OverallFeedSyncStatus.NEVER_SYNCED,
    val databaseHealth: PhishingDatabaseHealth = PhishingDatabaseHealth.MISSING,
    val activeRecordCount: Int = 0,
    val lastAttemptEpochMillis: Long? = null,
    val lastSuccessEpochMillis: Long? = null,
    val lastDiagnosticMessage: String? = null,
    val isSyncInProgress: Boolean = false,
    val isManualSyncQueuedOrRunning: Boolean = false,
    val phishtankHasAppKey: Boolean = false,
    val phishtankSnapshot: ProviderSyncSnapshot? = null,
    val openPhishEnabled: Boolean = false,
    val openPhishSnapshot: ProviderSyncSnapshot? = null,
    val googleSafeBrowsing: GoogleSafeBrowsingUiState = GoogleSafeBrowsingUiState()
)

@HiltViewModel
class ThreatFeedSettingsViewModel @Inject constructor(
    private val syncScheduler: PhishingFeedSyncScheduler,
    feedConfiguration: PhishingFeedConfiguration,
    private val googleSafeBrowsingSyncScheduler: GoogleSafeBrowsingSyncScheduler,
    googleSafeBrowsingConfig: GoogleSafeBrowsingConfig
) : ViewModel() {

    val uiState: StateFlow<ThreatFeedUiState> = combine(
        syncScheduler.observeSyncState(),
        googleSafeBrowsingSyncScheduler.observeState()
    ) { feedSnapshot, gsbSnapshot ->
        feedSnapshot.toUiState(gsbSnapshot)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = ThreatFeedUiState(
            phishtankHasAppKey = feedConfiguration.hasPhishTankAppKey,
            openPhishEnabled = feedConfiguration.isEnabled(PhishingFeedProvider.OPENPHISH),
            googleSafeBrowsing = GoogleSafeBrowsingUiState(
                apiKeyConfigured = googleSafeBrowsingConfig.isApiKeyConfigured
            )
        )
    )

    fun triggerManualSync() {
        syncScheduler.triggerManualSync()
    }

    fun setGoogleSafeBrowsingEnabled(enabled: Boolean) {
        googleSafeBrowsingSyncScheduler.setUserEnabled(enabled)
    }

    fun triggerGoogleSafeBrowsingManualSync() {
        googleSafeBrowsingSyncScheduler.triggerManualSync()
    }

    private fun ThreatFeedSyncSnapshot.toUiState(
        gsbSnapshot: GoogleSafeBrowsingSyncSnapshot
    ): ThreatFeedUiState = ThreatFeedUiState(
        overallStatus = metadata.overallStatus,
        databaseHealth = databaseHealth,
        activeRecordCount = activeRecordCount,
        lastAttemptEpochMillis = metadata.lastAttemptEpochMillis,
        lastSuccessEpochMillis = metadata.lastSuccessEpochMillis,
        lastDiagnosticMessage = metadata.lastDiagnosticMessage,
        isSyncInProgress = isSyncInProgress,
        isManualSyncQueuedOrRunning = isManualSyncQueuedOrRunning,
        phishtankHasAppKey = feedConfiguration.hasPhishTankAppKey,
        phishtankSnapshot = metadata.providers[PhishingFeedProvider.PHISHTANK.sourceId],
        openPhishEnabled = feedConfiguration.isEnabled(PhishingFeedProvider.OPENPHISH),
        openPhishSnapshot = metadata.providers[PhishingFeedProvider.OPENPHISH.sourceId],
        googleSafeBrowsing = gsbSnapshot.toUiState()
    )

    private fun GoogleSafeBrowsingSyncSnapshot.toUiState(): GoogleSafeBrowsingUiState =
        GoogleSafeBrowsingUiState(
            enabledByUser = status.enabledByUser,
            apiKeyConfigured = status.apiKeyConfigured,
            serviceState = status.serviceState,
            localHashListsSynced = status.localHashListsSynced,
            globalCacheEntriesCount = status.globalCacheEntriesCount,
            threatListEntriesCount = status.threatListEntriesCount,
            lastHashListSyncEpochMillis = status.lastHashListSyncEpochMillis,
            lastLookupEpochMillis = status.lastLookupEpochMillis,
            lastCheckOutcome = status.lastCheckOutcome,
            lastErrorSummary = status.lastErrorSummary,
            isSyncInProgress = isSyncInProgress,
            isManualSyncQueuedOrRunning = isManualSyncQueuedOrRunning
        )
}
