package com.sentrix.app.ui.screens.scanner

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentrix.app.R
import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.ui.components.GoogleSafeBrowsingAttributionCard
import com.sentrix.app.ui.components.ThreatLevelBadge
import com.sentrix.app.ui.theme.SentrixTheme
import com.sentrix.app.ui.viewmodel.AnalysisStatus
import com.sentrix.app.ui.viewmodel.PersistenceStatus
import com.sentrix.app.ui.viewmodel.ScanUiState
import com.sentrix.app.ui.viewmodel.ScanViewModel
import java.text.DateFormat
import java.util.Date
import kotlin.math.roundToInt

@Composable
fun ScanResultScreen(
    viewModel: ScanViewModel,
    onNavigateBack: () -> Unit,
    onScanAnother: () -> Unit,
    onOpenSavedScan: (Long) -> Unit
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()

    ScanResultScreenContent(
        uiState = uiState,
        onNavigateBack = onNavigateBack,
        onRetrySave = viewModel::retrySave,
        onScanAnother = {
            viewModel.clearResult()
            onScanAnother()
        },
        onOpenSavedScan = onOpenSavedScan
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanResultScreenContent(
    uiState: ScanUiState,
    onNavigateBack: () -> Unit,
    onRetrySave: () -> Unit,
    onScanAnother: () -> Unit,
    onOpenSavedScan: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Text(
                            text = "Scan Result",
                            style = MaterialTheme.typography.titleLarge,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    navigationIcon = {
                        IconButton(onClick = onNavigateBack) {
                            Icon(
                                painter = painterResource(R.drawable.ic_arrow_back),
                                contentDescription = "Back"
                            )
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.background,
                        titleContentColor = MaterialTheme.colorScheme.onBackground,
                        navigationIconContentColor = MaterialTheme.colorScheme.onBackground
                    )
                )
                HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
            }
        }
    ) { innerPadding ->
        val completed = uiState.analysisStatus as? AnalysisStatus.Completed
        if (completed == null) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(24.dp),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text(
                        text = "No Active Scan Result",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Button(onClick = onNavigateBack) {
                        Text("Return to Scanner")
                    }
                }
            }
            return@Scaffold
        }

        val result = completed.result
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(
                horizontal = 16.dp,
                vertical = 12.dp
            ),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                PersistenceStatusBanner(
                    status = uiState.persistenceStatus,
                    onRetrySave = onRetrySave,
                    onOpenSavedScan = onOpenSavedScan
                )
            }

            item {
                ScanResultSummaryCard(result = result)
            }

            if (result.indicators.detected.any { it.type.isGoogleSafeBrowsing }) {
                item {
                    GoogleSafeBrowsingAttributionCard(indicators = result.indicators.detected)
                }
            }

            item {
                IndicatorsCard(indicators = result.indicators.detected)
            }

            item {
                BulletSectionCard(
                    title = "Analysis Explanations",
                    items = result.explanations
                )
            }

            item {
                BulletSectionCard(
                    title = "Recommended Actions",
                    items = result.recommendations
                )
            }

            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    val savedId = (uiState.persistenceStatus as? PersistenceStatus.Saved)?.scanId
                    if (savedId != null) {
                        OutlinedButton(
                            onClick = { onOpenSavedScan(savedId) },
                            modifier = Modifier.weight(1f),
                            shape = MaterialTheme.shapes.medium,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
                        ) {
                            Text("Edit Note")
                        }
                    }
                    Button(
                        onClick = onScanAnother,
                        modifier = Modifier.weight(1f),
                        shape = MaterialTheme.shapes.medium,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.primary,
                            contentColor = MaterialTheme.colorScheme.onPrimary
                        )
                    ) {
                        Text("Scan Another")
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
            }
        }
    }
}

@Composable
internal fun PersistenceStatusBanner(
    status: PersistenceStatus,
    onRetrySave: () -> Unit,
    onOpenSavedScan: (Long) -> Unit
) {
    when (status) {
        PersistenceStatus.Idle -> Unit

        PersistenceStatus.Saving -> {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "Saving redacted summary to local history...",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        is PersistenceStatus.Saved -> {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.medium,
                color = SentrixTheme.colors.lowRisk.container,
                border = BorderStroke(1.dp, SentrixTheme.colors.lowRisk.border)
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_check_circle),
                            contentDescription = null,
                            tint = SentrixTheme.colors.lowRisk.accent,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = "Saved locally (raw input excluded)",
                            style = MaterialTheme.typography.bodyMedium,
                            color = SentrixTheme.colors.lowRisk.onContainer
                        )
                    }
                    TextButton(onClick = { onOpenSavedScan(status.scanId) }) {
                        Text("Details")
                    }
                }
            }
        }

        is PersistenceStatus.Failed -> {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.medium,
                color = MaterialTheme.colorScheme.errorContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f))
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_warning),
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = status.message,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer
                        )
                    }
                    TextButton(onClick = onRetrySave) {
                        Icon(
                            painter = painterResource(R.drawable.ic_refresh),
                            contentDescription = null,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(modifier = Modifier.size(4.dp))
                        Text("Retry Save")
                    }
                }
            }
        }
    }
}

@Composable
internal fun ScanResultSummaryCard(result: ScanResult) {
    val formattedTime = remember(result.analyzedAtEpochMillis) {
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
            .format(Date(result.analyzedAtEpochMillis))
    }
    val confidencePercent = (result.confidence * 100.0).roundToInt()
    val riskAccent = when (result.threatLevel) {
        ThreatLevel.HIGH -> SentrixTheme.colors.highRisk.accent
        ThreatLevel.MEDIUM -> SentrixTheme.colors.mediumRisk.accent
        ThreatLevel.LOW -> SentrixTheme.colors.lowRisk.accent
        ThreatLevel.UNKNOWN -> SentrixTheme.colors.unknownRisk.accent
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    Text(
                        text = when (result.targetType) {
                            ScanTargetType.URL -> "URL Analysis"
                            ScanTargetType.MESSAGE -> "Message Analysis"
                        },
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = formattedTime,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                ThreatLevelBadge(threatLevel = result.threatLevel)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "Risk Score",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "${result.riskScore} / 100",
                        style = MaterialTheme.typography.headlineSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    LinearProgressIndicator(
                        progress = { (result.riskScore / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(999.dp)),
                        color = riskAccent,
                        trackColor = MaterialTheme.colorScheme.outlineVariant
                    )
                }

                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text(
                        text = "Confidence",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = "$confidencePercent%",
                        style = MaterialTheme.typography.headlineSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    LinearProgressIndicator(
                        progress = { result.confidence.toFloat().coerceIn(0f, 1f) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(999.dp)),
                        color = MaterialTheme.colorScheme.primary,
                        trackColor = MaterialTheme.colorScheme.outlineVariant
                    )
                }
            }

            if (result.threatLevel == ThreatLevel.UNKNOWN) {
                Text(
                    text = "Unknown risk reflects insufficient actionable evidence, not a confirmation of safety.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
internal fun IndicatorsCard(indicators: List<ThreatIndicator>) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = "Detected Indicators (${indicators.size})",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface
            )

            if (indicators.isEmpty()) {
                Text(
                    text = "No specific threat indicators matched local rules.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                indicators.forEachIndexed { index, indicator ->
                    if (index > 0) {
                        HorizontalDivider(color = SentrixTheme.colors.subtleBorder)
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = indicator.type.label.replaceFirstChar { it.uppercase() },
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = MaterialTheme.colorScheme.surfaceContainerHighest
                            ) {
                                Text(
                                    text = "+${indicator.riskWeight}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                                )
                            }
                        }
                        Text(
                            text = indicator.summary,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun BulletSectionCard(
    title: String,
    items: List<String>
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            items.forEach { item ->
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Text(
                        text = "•",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = item,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF070B14)
@Composable
private fun ScanResultScreenPreview() {
    SentrixTheme {
        ScanResultScreenContent(
            uiState = ScanUiState(
                analysisStatus = AnalysisStatus.Completed(
                    scanKey = 1L,
                    result = ScanResult(
                        targetType = ScanTargetType.MESSAGE,
                        analyzedAtEpochMillis = 1_765_000_000_000L,
                        threatLevel = ThreatLevel.HIGH,
                        confidence = 0.55,
                        riskScore = 60,
                        indicators = ThreatIndicators(
                            listOf(
                                ThreatIndicator(
                                    type = ThreatIndicatorType.OTP_REQUEST,
                                    summary = "Message requests a one-time password or verification code."
                                ),
                                ThreatIndicator(
                                    type = ThreatIndicatorType.URGENT_LANGUAGE,
                                    summary = "Message uses urgency to pressure immediate action."
                                )
                            )
                        ),
                        explanations = listOf(
                            "Detected 2 types of actionable evidence across 1 category.",
                            "Overall assessment: High risk."
                        ),
                        recommendations = listOf(
                            "Do not open links or share OTPs in response to this content."
                        )
                    )
                ),
                persistenceStatus = PersistenceStatus.Failed("Could not save scan to local history.")
            ),
            onNavigateBack = {},
            onRetrySave = {},
            onScanAnother = {},
            onOpenSavedScan = {}
        )
    }
}
