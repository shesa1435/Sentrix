package com.sentrix.app.ui.screens.history

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentrix.app.R
import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.data.SavedScan
import com.sentrix.app.data.ScanAnnotation
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.ui.components.ThreatLevelBadge
import com.sentrix.app.ui.theme.SentrixTheme
import com.sentrix.app.ui.viewmodel.HistoryUiState
import com.sentrix.app.ui.viewmodel.HistoryViewModel
import java.text.DateFormat
import java.util.Date
import kotlin.math.roundToInt

@Composable
fun HistoryScreen(
    onOpenScanDetail: (Long) -> Unit,
    contentPadding: PaddingValues = PaddingValues(),
    viewModel: HistoryViewModel = hiltViewModel()
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()

    HistoryScreenContent(
        uiState = uiState,
        contentPadding = contentPadding,
        onSelectFilter = viewModel::setThreatLevelFilter,
        onOpenScanDetail = onOpenScanDetail,
        onDeleteScan = viewModel::deleteScan,
        onRequestClearAll = viewModel::requestClearAll,
        onDismissClearAll = viewModel::dismissClearAll,
        onConfirmClearAll = viewModel::confirmClearAll,
        onClearError = viewModel::clearError
    )
}

@Composable
fun HistoryScreenContent(
    uiState: HistoryUiState,
    onSelectFilter: (ThreatLevel?) -> Unit,
    onOpenScanDetail: (Long) -> Unit,
    onDeleteScan: (Long) -> Unit,
    onRequestClearAll: () -> Unit,
    onDismissClearAll: () -> Unit,
    onConfirmClearAll: () -> Unit,
    onClearError: () -> Unit,
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues()
) {
    val layoutDirection = LocalLayoutDirection.current
    val horizontalStart = contentPadding.calculateStartPadding(layoutDirection) + 16.dp
    val horizontalEnd = contentPadding.calculateEndPadding(layoutDirection) + 16.dp

    if (uiState.isClearAllConfirmationVisible) {
        AlertDialog(
            onDismissRequest = onDismissClearAll,
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            title = {
                Text(
                    text = "Clear Scan History?",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )
            },
            text = {
                Text(
                    text = "This permanently removes all saved local scan summaries and personal annotations from this device.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            },
            confirmButton = {
                TextButton(
                    onClick = onConfirmClearAll,
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Text("Clear All")
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissClearAll) {
                    Text("Cancel")
                }
            }
        )
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(bottom = contentPadding.calculateBottomPadding())
            .consumeWindowInsets(contentPadding),
        contentPadding = PaddingValues(
            top = contentPadding.calculateTopPadding() + 14.dp,
            bottom = 20.dp
        ),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            HistoryHeader(
                totalCount = uiState.scans.size,
                onRequestClearAll = onRequestClearAll,
                modifier = Modifier.padding(start = horizontalStart, end = horizontalEnd)
            )
        }

        item {
            ThreatFilterRow(
                selectedFilter = uiState.selectedFilter,
                onSelectFilter = onSelectFilter,
                horizontalPadding = PaddingValues(start = horizontalStart, end = horizontalEnd)
            )
        }

        if (uiState.errorMessage != null) {
            item {
                ErrorBanner(
                    message = uiState.errorMessage,
                    onDismiss = onClearError,
                    modifier = Modifier.padding(start = horizontalStart, end = horizontalEnd)
                )
            }
        }

        when {
            uiState.isLoading -> {
                item {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 48.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                    }
                }
            }

            uiState.filteredScans.isEmpty() -> {
                item {
                    EmptyHistoryCard(
                        hasFilter = uiState.selectedFilter != null,
                        modifier = Modifier.padding(start = horizontalStart, end = horizontalEnd)
                    )
                }
            }

            else -> {
                items(
                    items = uiState.filteredScans,
                    key = { it.id }
                ) { scan ->
                    SavedScanHistoryCard(
                        scan = scan,
                        onClick = { onOpenScanDetail(scan.id) },
                        onDelete = { onDeleteScan(scan.id) },
                        modifier = Modifier.padding(start = horizontalStart, end = horizontalEnd)
                    )
                }
            }
        }
    }
}

@Composable
private fun HistoryHeader(
    totalCount: Int,
    onRequestClearAll: () -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = "Scan History",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
            Text(
                text = when (totalCount) {
                    0 -> "Stored locally on this device"
                    1 -> "1 saved scan summary"
                    else -> "$totalCount saved scan summaries"
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (totalCount > 0) {
            TextButton(
                onClick = onRequestClearAll,
                colors = ButtonDefaults.textButtonColors(
                    contentColor = MaterialTheme.colorScheme.error
                )
            ) {
                Text("Clear All")
            }
        }
    }
}

@Composable
private fun ThreatFilterRow(
    selectedFilter: ThreatLevel?,
    onSelectFilter: (ThreatLevel?) -> Unit,
    horizontalPadding: PaddingValues
) {
    val options: List<Pair<ThreatLevel?, String>> = listOf(
        null to "All",
        ThreatLevel.HIGH to "High",
        ThreatLevel.MEDIUM to "Medium",
        ThreatLevel.LOW to "Low",
        ThreatLevel.UNKNOWN to "Unknown"
    )

    LazyRow(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = horizontalPadding,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(options) { (level, label) ->
            val selected = selectedFilter == level
            val containerColor = if (selected) {
                MaterialTheme.colorScheme.primaryContainer
            } else {
                MaterialTheme.colorScheme.surfaceContainer
            }
            val labelColor = if (selected) {
                MaterialTheme.colorScheme.onPrimaryContainer
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            }
            val borderColor = if (selected) {
                MaterialTheme.colorScheme.primary.copy(alpha = 0.5f)
            } else {
                SentrixTheme.colors.subtleBorder
            }

            Surface(
                selected = selected,
                onClick = { onSelectFilter(level) },
                modifier = Modifier.semantics { role = Role.Checkbox },
                shape = MaterialTheme.shapes.small,
                color = containerColor,
                border = BorderStroke(1.dp, borderColor)
            ) {
                Box(
                    modifier = Modifier
                        .heightIn(min = 32.dp)
                        .padding(horizontal = 11.dp, vertical = 6.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        color = labelColor,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            }
        }
    }
}

@Composable
private fun SavedScanHistoryCard(
    scan: SavedScan,
    onClick: () -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier
) {
    val formattedTimestamp = remember(scan.result.analyzedAtEpochMillis) {
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
            .format(Date(scan.result.analyzedAtEpochMillis))
    }
    val confidencePercent = (scan.result.confidence * 100.0).roundToInt()
    val targetLabel = when (scan.result.targetType) {
        ScanTargetType.URL -> "URL Scan"
        ScanTargetType.MESSAGE -> "Message Scan"
    }
    val targetIcon = when (scan.result.targetType) {
        ScanTargetType.URL -> R.drawable.ic_link_scan
        ScanTargetType.MESSAGE -> R.drawable.ic_message_scan
    }

    Surface(
        onClick = onClick,
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    painter = painterResource(targetIcon),
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = targetLabel,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = formattedTimestamp,
                        style = MaterialTheme.typography.labelSmall,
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

            val summaryText = scan.result.explanations.firstOrNull()
            if (summaryText != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = summaryText,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }

            val annotation = scan.annotation
            if (annotation != null) {
                Spacer(modifier = Modifier.height(8.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp)
                    ) {
                        if (annotation.label.isNotBlank()) {
                            Text(
                                text = annotation.label,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.secondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        if (annotation.note.isNotBlank()) {
                            Text(
                                text = annotation.note,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
            HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                val indicatorCount = scan.result.indicators.detected.size
                val indicatorLabel = if (indicatorCount == 1) "indicator" else "indicators"
                Text(
                    text = "Risk ${scan.result.riskScore}/100 • $confidencePercent% conf. • $indicatorCount $indicatorLabel",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                IconButton(
                    onClick = onDelete,
                    modifier = Modifier.size(36.dp)
                ) {
                    Icon(
                        painter = painterResource(R.drawable.ic_delete_outline),
                        contentDescription = "Delete saved scan",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun EmptyHistoryCard(
    hasFilter: Boolean,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_nav_history),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(30.dp)
            )
            Text(
                text = if (hasFilter) "No Matching Scans" else "No Saved History",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = if (hasFilter) {
                    "Try selecting another threat level filter."
                } else {
                    "Completed URL and message scan summaries are saved locally here without raw content."
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun ErrorBanner(
    message: String,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.errorContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.4f))
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.weight(1f)
            )
            TextButton(onClick = onDismiss) {
                Text("Dismiss")
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF070B14, widthDp = 360)
@Preview(showBackground = true, backgroundColor = 0xFF070B14, widthDp = 300)
@Composable
private fun HistoryScreenPreview() {
    val sampleScan = SavedScan(
        id = 1L,
        result = ScanResult(
            targetType = ScanTargetType.MESSAGE,
            analyzedAtEpochMillis = 1_765_000_000_000L,
            threatLevel = ThreatLevel.HIGH,
            confidence = 0.75,
            riskScore = 70,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.OTP_REQUEST,
                        summary = "Message requests an OTP."
                    )
                )
            ),
            explanations = listOf("Message asks for a verification code and urges immediate action."),
            recommendations = listOf("Never share OTP codes.")
        ),
        annotation = ScanAnnotation(
            label = "Suspicious Bank Alert",
            note = "Blocked sender locally.",
            updatedAtEpochMillis = 1_765_000_100_000L
        )
    )
    SentrixTheme {
        HistoryScreenContent(
            uiState = HistoryUiState(
                scans = listOf(sampleScan),
                filteredScans = listOf(sampleScan),
                isLoading = false
            ),
            onSelectFilter = {},
            onOpenScanDetail = {},
            onDeleteScan = {},
            onRequestClearAll = {},
            onDismissClearAll = {},
            onConfirmClearAll = {},
            onClearError = {}
        )
    }
}
