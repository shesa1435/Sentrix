package com.sentrix.app.ui.screens.settings

import androidx.annotation.DrawableRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentrix.app.R
import com.sentrix.app.intelligence.feed.OverallFeedSyncStatus
import com.sentrix.app.intelligence.feed.PhishingFeedProvider
import com.sentrix.app.intelligence.feed.ProviderSyncStatus
import com.sentrix.app.intelligence.local.PhishingDatabaseHealth
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingLastCheckOutcome
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingServiceState
import com.sentrix.app.ui.theme.SentrixTheme
import com.sentrix.app.ui.viewmodel.GoogleSafeBrowsingUiState
import com.sentrix.app.ui.viewmodel.ThreatFeedSettingsViewModel
import com.sentrix.app.ui.viewmodel.ThreatFeedUiState
import java.text.DateFormat
import java.util.Date

@Composable
fun SettingsScreen(
    contentPadding: PaddingValues = PaddingValues(),
    viewModel: ThreatFeedSettingsViewModel = hiltViewModel()
) {
    val feedUiState by viewModel.uiState.collectAsStateWithLifecycle()
    SettingsScreenContent(
        contentPadding = contentPadding,
        feedUiState = feedUiState,
        onManualSyncClick = viewModel::triggerManualSync,
        onGoogleSafeBrowsingToggle = viewModel::setGoogleSafeBrowsingEnabled,
        onGoogleSafeBrowsingManualSyncClick = viewModel::triggerGoogleSafeBrowsingManualSync
    )
}

@Composable
fun SettingsScreenContent(
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues(),
    feedUiState: ThreatFeedUiState = ThreatFeedUiState(),
    onManualSyncClick: () -> Unit = {},
    onGoogleSafeBrowsingToggle: (Boolean) -> Unit = {},
    onGoogleSafeBrowsingManualSyncClick: () -> Unit = {}
) {
    val layoutDirection = LocalLayoutDirection.current

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(bottom = contentPadding.calculateBottomPadding())
            .consumeWindowInsets(contentPadding),
        contentPadding = PaddingValues(
            start = contentPadding.calculateStartPadding(layoutDirection) + 16.dp,
            top = contentPadding.calculateTopPadding() + 14.dp,
            end = contentPadding.calculateEndPadding(layoutDirection) + 16.dp,
            bottom = 20.dp
        ),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = "Settings & Privacy",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Text(
                    text = "Verified on-device security, feed sync, and storage guarantees",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        item {
            SettingsGroupCard(title = "Privacy Architecture") {
                SettingsDetailRow(
                    iconRes = R.drawable.ic_shield_check,
                    title = "Deterministic Local Analysis",
                    description = "URL and message threat inspection runs on-device using local heuristics and an offline phishing indicator database."
                )
                HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
                SettingsDetailRow(
                    iconRes = R.drawable.ic_lock_local,
                    title = "Redacted History Persistence",
                    description = "Completed scan summaries are saved locally with structured threat levels, scores, and indicator summaries only. Original messages, full URLs, passwords, OTPs, and UPI PINs are never persisted."
                )
                HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
                SettingsDetailRow(
                    iconRes = R.drawable.ic_nav_history,
                    title = "Device-Only Database Backup Rules",
                    description = "Local Room database files (sentrix.db), offline threat intelligence (phishing_intel.db), and Safe Browsing caches are excluded from cloud backup and device transfer."
                )
            }
        }

        item {
            ThreatIntelligenceSyncCard(
                feedUiState = feedUiState,
                onManualSyncClick = onManualSyncClick
            )
        }

        item {
            GoogleSafeBrowsingSettingsCard(
                state = feedUiState.googleSafeBrowsing,
                onToggleEnabled = onGoogleSafeBrowsingToggle,
                onManualSyncClick = onGoogleSafeBrowsingManualSyncClick
            )
        }

        item {
            SettingsGroupCard(title = "Application Information") {
                SettingsKeyValueRow(
                    label = "Engine Mode",
                    value = "Local-First + Optional Safe Browsing v5"
                )
                HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
                SettingsKeyValueRow(label = "Scan History Storage", value = "Room v2 (sentrix.db)")
                HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
                SettingsKeyValueRow(label = "Phishing DB Format", value = "SXDB v1 (SHA-256)")
                HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
                SettingsKeyValueRow(label = "Version", value = "1.0")
            }
        }
    }
}

@Composable
private fun ThreatIntelligenceSyncCard(
    feedUiState: ThreatFeedUiState,
    onManualSyncClick: () -> Unit
) {
    val dbHealthLabel = when (feedUiState.databaseHealth) {
        PhishingDatabaseHealth.READY -> "Ready (${feedUiState.activeRecordCount} active)"
        PhishingDatabaseHealth.EMPTY -> "Installed (0 records)"
        PhishingDatabaseHealth.MISSING -> "Not Installed"
        PhishingDatabaseHealth.CORRUPTED -> "Corrupted (Ignored)"
    }
    val syncStatusLabel = when {
        feedUiState.isManualSyncQueuedOrRunning -> "Manual Sync Active"
        feedUiState.isSyncInProgress -> "Background Sync Active"
        else -> when (feedUiState.overallStatus) {
            OverallFeedSyncStatus.NEVER_SYNCED -> "Not Synced Yet"
            OverallFeedSyncStatus.SUCCEEDED -> "Up to Date"
            OverallFeedSyncStatus.PARTIAL_SUCCESS -> "Partial Update"
            OverallFeedSyncStatus.RETRY_NEEDED -> "Retry Scheduled"
            OverallFeedSyncStatus.FAILED -> "Last Sync Failed"
        }
    }
    val formattedLastSuccess = remember(feedUiState.lastSuccessEpochMillis) {
        feedUiState.lastSuccessEpochMillis?.let {
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it))
        } ?: "Never"
    }
    val phishTankMode = if (feedUiState.phishtankHasAppKey) {
        "Active (Application Key Configured)"
    } else {
        "Active (Keyless • Rate-Limited)"
    }
    val openPhishStatus = if (feedUiState.openPhishEnabled) {
        val statusText = when (feedUiState.openPhishSnapshot?.status) {
            ProviderSyncStatus.UPDATED -> "Updated"
            ProviderSyncStatus.NOT_MODIFIED -> "Up to Date"
            ProviderSyncStatus.USED_CACHED_FALLBACK -> "Cached Fallback"
            ProviderSyncStatus.FAILED -> "Last Fetch Failed"
            else -> "Enabled"
        }
        "Authorized ($statusText)"
    } else {
        "Disabled (Prior Written Permission Required)"
    }

    SettingsGroupCard(title = "Local Threat Intelligence") {
        SettingsKeyValueRow(label = "Database Status", value = dbHealthLabel)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "Sync State", value = syncStatusLabel)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "Last Updated", value = formattedLastSuccess)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "Sync Network Policy", value = "Wi-Fi & Mobile Data (12h)")
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            feedUiState.lastDiagnosticMessage?.takeIf { it.isNotBlank() }?.let { message ->
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Button(
                onClick = onManualSyncClick,
                enabled = !feedUiState.isSyncInProgress,
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.small
            ) {
                Text(
                    text = if (feedUiState.isSyncInProgress) {
                        "Syncing Threat Feeds..."
                    } else {
                        "Sync Threat Feeds"
                    }
                )
            }
        }

        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsDetailRow(
            iconRes = R.drawable.ic_shield_check,
            title = "${PhishingFeedProvider.PHISHTANK.displayName} • $phishTankMode",
            description = "Constrained signal only (HTTPS transport, no cryptographic feed signature; SHA-256 checks local storage integrity only). Keyless downloads are rate-limited (HTTP 509). ${PhishingFeedProvider.PHISHTANK.licenseSummary}"
        )
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsDetailRow(
            iconRes = R.drawable.ic_info_outline,
            title = "${PhishingFeedProvider.OPENPHISH.displayName} • $openPhishStatus",
            description = "Disabled by default because OpenPhish Community Feed terms prohibit detection, automation, product development, and customer protection without prior written permission. Feed sync never uploads personal URLs or scan history."
        )
    }
    Spacer(modifier = Modifier.height(2.dp))
}

@Composable
private fun GoogleSafeBrowsingSettingsCard(
    state: GoogleSafeBrowsingUiState,
    onToggleEnabled: (Boolean) -> Unit,
    onManualSyncClick: () -> Unit
) {
    val serviceStateLabel = when (state.serviceState) {
        GoogleSafeBrowsingServiceState.DISABLED_BY_USER -> "Disabled (Opt-In Off)"
        GoogleSafeBrowsingServiceState.API_KEY_NOT_CONFIGURED -> "API Key Required"
        GoogleSafeBrowsingServiceState.READY_REALTIME_MODE -> "Ready (Real-Time Mode)"
        GoogleSafeBrowsingServiceState.READY_HASH_PREFIX_CACHE_FALLBACK ->
            "Ready (Prefix + Cache Fallback)"
        GoogleSafeBrowsingServiceState.UNAVAILABLE -> "Unavailable (Offline Fallback)"
    }
    val apiKeyLabel = if (state.apiKeyConfigured) "Configured" else "Not Configured"
    val hashListsLabel = if (state.localHashListsSynced) {
        "${state.globalCacheEntriesCount} global / ${state.threatListEntriesCount} threat"
    } else {
        "Not Synced Yet"
    }
    val lastSyncLabel = remember(state.lastHashListSyncEpochMillis) {
        state.lastHashListSyncEpochMillis?.let {
            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(it))
        } ?: "Never"
    }
    val lastCheckLabel = when (state.lastCheckOutcome) {
        GoogleSafeBrowsingLastCheckOutcome.NONE -> "None"
        GoogleSafeBrowsingLastCheckOutcome.SAFE_LOCAL_LIST -> "No threat (Local List)"
        GoogleSafeBrowsingLastCheckOutcome.SAFE_CACHED -> "No threat (Cached)"
        GoogleSafeBrowsingLastCheckOutcome.SAFE_REALTIME -> "No threat (Real-Time)"
        GoogleSafeBrowsingLastCheckOutcome.UNSAFE_MATCH -> "Suspected threat matched"
        GoogleSafeBrowsingLastCheckOutcome.UNAVAILABLE_OR_ERROR -> "Unavailable / Error"
    }

    SettingsGroupCard(title = "Google Safe Browsing v5 (Opt-In)") {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(3.dp)
            ) {
                Text(
                    text = "Enable Real-Time URL Reputation",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "Optional online lookup sending only 4-byte SHA-256 hash prefixes of normalized URLs to safebrowsing.googleapis.com. Raw URLs, messages, OTPs, and PINs are never sent.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Switch(
                checked = state.enabledByUser,
                onCheckedChange = onToggleEnabled,
                modifier = Modifier.semantics {
                    contentDescription = "Enable Google Safe Browsing v5"
                }
            )
        }

        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "Service Status", value = serviceStateLabel)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "API Key", value = apiKeyLabel)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "Hash Lists (gc-32b / 4b)", value = hashListsLabel)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "Last List Sync", value = lastSyncLabel)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsKeyValueRow(label = "Last Check", value = lastCheckLabel)
        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            state.lastErrorSummary?.takeIf { it.isNotBlank() }?.let { error ->
                Text(
                    text = error,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            OutlinedButton(
                onClick = onManualSyncClick,
                enabled = state.enabledByUser && state.apiKeyConfigured && !state.isSyncInProgress,
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.small
            ) {
                Text(
                    text = if (state.isSyncInProgress) {
                        "Syncing Safe Browsing Lists..."
                    } else {
                        "Sync Safe Browsing Lists"
                    }
                )
            }
        }

        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
        SettingsDetailRow(
            iconRes = R.drawable.ic_info_outline,
            title = "Accuracy & Usage Disclosure",
            description = "Pre-enablement notice: Google makes no guarantees as to the absolute accuracy of Safe Browsing advisories; false positives and false negatives can occur. Enabled strictly for personal, non-commercial use."
        )
    }
}

@Composable
private fun SettingsGroupCard(
    title: String,
    content: @Composable () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.primary
        )
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surfaceContainer,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                content()
            }
        }
    }
}

@Composable
private fun SettingsDetailRow(
    @DrawableRes iconRes: Int,
    title: String,
    description: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(MaterialTheme.colorScheme.primaryContainer),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(18.dp)
            )
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = description,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun SettingsKeyValueRow(
    label: String,
    value: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyLarge,
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF070B14)
@Composable
private fun SettingsScreenPreview() {
    SentrixTheme {
        SettingsScreenContent()
    }
}
