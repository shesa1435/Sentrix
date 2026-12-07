package com.sentrix.app.ui.screens.home

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentrix.app.R
import com.sentrix.app.data.SavedScan
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.ui.components.CompactQuickActionTile
import com.sentrix.app.ui.components.SecurityScoreCard
import com.sentrix.app.ui.components.ThreatLevelBadge
import com.sentrix.app.ui.theme.SentrixTheme
import com.sentrix.app.ui.viewmodel.HistoryUiState
import com.sentrix.app.ui.viewmodel.HistoryViewModel
import java.text.DateFormat
import java.util.Date

@Composable
fun HomeScreen(
    onScanUrl: () -> Unit,
    onScanMessage: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenScanDetail: (Long) -> Unit,
    contentPadding: PaddingValues = PaddingValues(),
    viewModel: HistoryViewModel = hiltViewModel()
) {
    val historyState by viewModel.uiState.collectAsStateWithLifecycle()

    HomeScreenContent(
        historyState = historyState,
        contentPadding = contentPadding,
        onAnalyzeUrlClick = onScanUrl,
        onAnalyzeMessageClick = onScanMessage,
        onOpenHistoryClick = onOpenHistory,
        onOpenScanDetail = onOpenScanDetail
    )
}

@Composable
fun HomeScreenContent(
    historyState: HistoryUiState,
    onAnalyzeUrlClick: () -> Unit,
    onAnalyzeMessageClick: () -> Unit,
    onOpenHistoryClick: () -> Unit,
    onOpenScanDetail: (Long) -> Unit,
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues()
) {
    val layoutDirection = LocalLayoutDirection.current
    val scans = historyState.scans
    val latestScan = scans.firstOrNull()
    val elevatedFindingsCount = scans.count { scan ->
        scan.result.threatLevel == ThreatLevel.HIGH || scan.result.threatLevel == ThreatLevel.MEDIUM
    }
    val recentScans = remember(scans) { scans.take(2) }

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
            HomeHeader()
        }

        item {
            SecurityScoreCard(
                title = "Local Threat Posture",
                subtitle = if (latestScan != null) {
                    "Latest local scan risk assessment"
                } else {
                    "Ready for local URL & message inspection"
                },
                scoreText = latestScan?.result?.riskScore?.toString() ?: "--",
                scoreCaption = if (latestScan != null) "Risk" else "Ready",
                totalSavedScans = scans.size,
                elevatedFindingsCount = elevatedFindingsCount,
                latestThreatLevel = latestScan?.result?.threatLevel,
                scoreProgress = latestScan?.result?.riskScore?.div(100f)
            )
        }

        item {
            Text(
                text = "Quick Scan",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                CompactQuickActionTile(
                    title = "Analyze URL",
                    subtitle = "Check domains, IPs, and shorteners",
                    iconRes = R.drawable.ic_link_scan,
                    accentColor = MaterialTheme.colorScheme.primary,
                    onClick = onAnalyzeUrlClick,
                    modifier = Modifier.weight(1f)
                )
                CompactQuickActionTile(
                    title = "Analyze Message",
                    subtitle = "Detect OTP, PIN, and urgency traps",
                    iconRes = R.drawable.ic_message_scan,
                    accentColor = MaterialTheme.colorScheme.secondary,
                    onClick = onAnalyzeMessageClick,
                    modifier = Modifier.weight(1f)
                )
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Recent Scans",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                if (scans.isNotEmpty()) {
                    TextButton(onClick = onOpenHistoryClick) {
                        Text("View All")
                    }
                }
            }
        }

        if (recentScans.isEmpty()) {
            item {
                EmptyRecentActivityCard(onStartScan = onAnalyzeUrlClick)
            }
        } else {
            items(
                items = recentScans,
                key = { it.id }
            ) { scan ->
                RecentScanPreviewCard(
                    scan = scan,
                    onClick = { onOpenScanDetail(scan.id) }
                )
            }
        }

        item {
            PrivacyBoundaryCard()
        }
    }
}

@Composable
private fun HomeHeader() {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            Text(
                text = "Sentrix",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
            Text(
                text = "Local Cybersecurity Assistant",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }

        Surface(
            shape = RoundedCornerShape(999.dp),
            color = MaterialTheme.colorScheme.primaryContainer,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f))
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Icon(
                    painter = painterResource(R.drawable.ic_lock_local),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(14.dp)
                )
                Text(
                    text = "On-Device",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

@Composable
private fun RecentScanPreviewCard(
    scan: SavedScan,
    onClick: () -> Unit
) {
    val formattedTime = remember(scan.result.analyzedAtEpochMillis) {
        DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
            .format(Date(scan.result.analyzedAtEpochMillis))
    }
    val targetIcon = when (scan.result.targetType) {
        ScanTargetType.URL -> R.drawable.ic_link_scan
        ScanTargetType.MESSAGE -> R.drawable.ic_message_scan
    }
    val targetLabel = scan.annotation?.label?.takeIf { it.isNotBlank() } ?: when (scan.result.targetType) {
        ScanTargetType.URL -> "URL Scan"
        ScanTargetType.MESSAGE -> "Message Scan"
    }

    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                painter = painterResource(targetIcon),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(20.dp)
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = targetLabel,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "Risk ${scan.result.riskScore}/100 • $formattedTime",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            ThreatLevelBadge(
                threatLevel = scan.result.threatLevel,
                compact = true
            )
        }
    }
}

@Composable
private fun EmptyRecentActivityCard(onStartScan: () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = "No saved scans yet",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "Run a local URL or message check.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            OutlinedButton(
                onClick = onStartScan,
                shape = MaterialTheme.shapes.small,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary)
            ) {
                Text("Scan")
            }
        }
    }
}

@Composable
private fun PrivacyBoundaryCard() {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_info_outline),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.secondary,
                modifier = Modifier.size(18.dp)
            )
            Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(
                    text = "Zero Raw Content Storage",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "Saved history retains redacted threat summaries only and excludes raw messages, complete URLs, passwords, OTPs, and UPI PINs.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF070B14)
@Composable
private fun HomeScreenPreview() {
    SentrixTheme {
        HomeScreenContent(
            historyState = HistoryUiState(isLoading = false),
            onAnalyzeUrlClick = {},
            onAnalyzeMessageClick = {},
            onOpenHistoryClick = {},
            onOpenScanDetail = {}
        )
    }
}
