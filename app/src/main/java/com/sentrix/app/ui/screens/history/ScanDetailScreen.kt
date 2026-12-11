package com.sentrix.app.ui.screens.history

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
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
import com.sentrix.app.ui.components.GoogleSafeBrowsingAttributionCard
import com.sentrix.app.ui.screens.scanner.BulletSectionCard
import com.sentrix.app.ui.screens.scanner.IndicatorsCard
import com.sentrix.app.ui.screens.scanner.ScanResultSummaryCard
import com.sentrix.app.ui.theme.SentrixTheme
import com.sentrix.app.ui.viewmodel.AnnotationEditorState
import com.sentrix.app.ui.viewmodel.HistoryViewModel
import kotlinx.coroutines.flow.map

sealed interface ScanDetailLoadState {
    data object Loading : ScanDetailLoadState
    data class Loaded(val scan: SavedScan) : ScanDetailLoadState
    data object Missing : ScanDetailLoadState
}

@Composable
fun ScanDetailScreen(
    scanId: Long,
    onNavigateBack: () -> Unit,
    viewModel: HistoryViewModel = hiltViewModel()
) {
    val detailState by remember(scanId, viewModel) {
        viewModel.observeSavedScan(scanId).map { scan ->
            if (scan != null) {
                ScanDetailLoadState.Loaded(scan)
            } else {
                ScanDetailLoadState.Missing
            }
        }
    }.collectAsStateWithLifecycle(initialValue = ScanDetailLoadState.Loading)

    val historyUiState by viewModel.uiState.collectAsStateWithLifecycle()

    ScanDetailScreenContent(
        detailState = detailState,
        annotationEditor = historyUiState.annotationEditor?.takeIf { it.scanId == scanId },
        errorMessage = historyUiState.errorMessage,
        onNavigateBack = onNavigateBack,
        onStartEditAnnotation = viewModel::startEditingAnnotation,
        onUpdateLabel = viewModel::updateAnnotationLabel,
        onUpdateNote = viewModel::updateAnnotationNote,
        onSaveAnnotation = viewModel::saveEditingAnnotation,
        onDismissAnnotationEditor = viewModel::dismissAnnotationEditor,
        onDeleteAnnotation = { viewModel.deleteAnnotation(scanId) },
        onDeleteScan = {
            viewModel.deleteScan(scanId)
            onNavigateBack()
        },
        onClearError = viewModel::clearError
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanDetailScreenContent(
    detailState: ScanDetailLoadState,
    annotationEditor: AnnotationEditorState?,
    errorMessage: String?,
    onNavigateBack: () -> Unit,
    onStartEditAnnotation: (SavedScan) -> Unit,
    onUpdateLabel: (String) -> Unit,
    onUpdateNote: (String) -> Unit,
    onSaveAnnotation: () -> Unit,
    onDismissAnnotationEditor: () -> Unit,
    onDeleteAnnotation: () -> Unit,
    onDeleteScan: () -> Unit,
    onClearError: () -> Unit,
    modifier: Modifier = Modifier
) {
    var confirmDeleteVisible by remember { mutableStateOf(false) }

    if (confirmDeleteVisible) {
        AlertDialog(
            onDismissRequest = { confirmDeleteVisible = false },
            containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            title = {
                Text(
                    text = "Delete Saved Scan?",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )
            },
            text = {
                Text(
                    text = "This removes the saved threat summary and its personal annotation from local history.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmDeleteVisible = false
                        onDeleteScan()
                    },
                    colors = ButtonDefaults.textButtonColors(
                        contentColor = MaterialTheme.colorScheme.error
                    )
                ) {
                    Text("Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteVisible = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (annotationEditor != null) {
        AnnotationEditorDialog(
            editor = annotationEditor,
            onLabelChange = onUpdateLabel,
            onNoteChange = onUpdateNote,
            onSave = onSaveAnnotation,
            onDismiss = onDismissAnnotationEditor
        )
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Text(
                            text = "Scan Details",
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
                    actions = {
                        if (detailState is ScanDetailLoadState.Loaded) {
                            IconButton(onClick = { confirmDeleteVisible = true }) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_delete_outline),
                                    contentDescription = "Delete scan",
                                    tint = MaterialTheme.colorScheme.error
                                )
                            }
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
        when (detailState) {
            ScanDetailLoadState.Loading -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding),
                    contentAlignment = Alignment.Center
                ) {
                    CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                }
            }

            ScanDetailLoadState.Missing -> {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                        .padding(24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = "Scan Entry Unavailable",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                        Text(
                            text = "This saved scan may have been deleted.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Button(onClick = onNavigateBack) {
                            Text("Back to History")
                        }
                    }
                }
            }

            is ScanDetailLoadState.Loaded -> {
                val scan = detailState.scan
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                        .consumeWindowInsets(innerPadding),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    if (errorMessage != null) {
                        item {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = MaterialTheme.shapes.small,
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
                                    Text(
                                        text = errorMessage,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                        modifier = Modifier.weight(1f)
                                    )
                                    TextButton(onClick = onClearError) {
                                        Text("Dismiss")
                                    }
                                }
                            }
                        }
                    }

                    item {
                        PersonalAnnotationCard(
                            scan = scan,
                            onEditClick = { onStartEditAnnotation(scan) },
                            onDeleteClick = onDeleteAnnotation
                        )
                    }

                    item {
                        ScanResultSummaryCard(result = scan.result)
                    }

                    if (scan.result.indicators.detected.any { it.type.isGoogleSafeBrowsing }) {
                        item {
                            GoogleSafeBrowsingAttributionCard(
                                indicators = scan.result.indicators.detected
                            )
                        }
                    }

                    item {
                        IndicatorsCard(indicators = scan.result.indicators.detected)
                    }

                    item {
                        BulletSectionCard(
                            title = "Analysis Explanations",
                            items = scan.result.explanations
                        )
                    }

                    item {
                        BulletSectionCard(
                            title = "Recommended Actions",
                            items = scan.result.recommendations
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun PersonalAnnotationCard(
    scan: SavedScan,
    onEditClick: () -> Unit,
    onDeleteClick: () -> Unit
) {
    val annotation = scan.annotation
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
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
                        text = "Personal Note",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Editable locally • Analysis findings remain immutable",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (annotation != null) {
                        TextButton(onClick = onDeleteClick) {
                            Text("Remove")
                        }
                    }
                    OutlinedButton(
                        onClick = onEditClick,
                        shape = MaterialTheme.shapes.small,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary)
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_edit),
                            contentDescription = null,
                            modifier = Modifier.size(15.dp)
                        )
                        Spacer(modifier = Modifier.size(6.dp))
                        Text(if (annotation == null) "Add Note" else "Edit")
                    }
                }
            }

            if (annotation == null) {
                Text(
                    text = "Add a short personal label or reminder for this scan (avoid saving passwords, OTPs, or secrets).",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.small,
                    color = MaterialTheme.colorScheme.surfaceContainerLow,
                    border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        if (annotation.label.isNotBlank()) {
                            Text(
                                text = annotation.label,
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.secondary
                            )
                        }
                        if (annotation.note.isNotBlank()) {
                            Text(
                                text = annotation.note,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AnnotationEditorDialog(
    editor: AnnotationEditorState,
    onLabelChange: (String) -> Unit,
    onNoteChange: (String) -> Unit,
    onSave: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = { if (!editor.isSaving) onDismiss() },
        containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
        title = {
            Text(
                text = "Edit Personal Note",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = editor.label,
                    onValueChange = onLabelChange,
                    enabled = !editor.isSaving,
                    singleLine = true,
                    label = { Text("Label") },
                    placeholder = { Text("e.g., Bank SMS Alert") },
                    supportingText = {
                        Text("${editor.label.length}/${HistoryViewModel.MAX_LABEL_LENGTH}")
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outline
                    )
                )
                OutlinedTextField(
                    value = editor.note,
                    onValueChange = onNoteChange,
                    enabled = !editor.isSaving,
                    minLines = 3,
                    maxLines = 5,
                    label = { Text("Note") },
                    placeholder = { Text("Optional context or action taken") },
                    supportingText = {
                        Text("${editor.note.length}/${HistoryViewModel.MAX_NOTE_LENGTH}")
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = MaterialTheme.colorScheme.outline
                    )
                )
            }
        },
        confirmButton = {
            Button(
                onClick = onSave,
                enabled = !editor.isSaving
            ) {
                Text(if (editor.isSaving) "Saving..." else "Save")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !editor.isSaving
            ) {
                Text("Cancel")
            }
        }
    )
}

@Preview(showBackground = true, backgroundColor = 0xFF070B14)
@Composable
private fun ScanDetailScreenPreview() {
    val sampleScan = SavedScan(
        id = 1L,
        result = ScanResult(
            targetType = ScanTargetType.URL,
            analyzedAtEpochMillis = 1_765_000_000_000L,
            threatLevel = ThreatLevel.MEDIUM,
            confidence = 0.30,
            riskScore = 35,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.IP_ADDRESS_URL,
                        summary = "URL uses an IP address instead of a domain name."
                    )
                )
            ),
            explanations = listOf("Detected 1 type of actionable evidence."),
            recommendations = listOf("Avoid opening links until verified.")
        ),
        annotation = ScanAnnotation(
            label = "Router Admin Check",
            note = "Verified on local network.",
            updatedAtEpochMillis = 1_765_000_100_000L
        )
    )
    SentrixTheme {
        ScanDetailScreenContent(
            detailState = ScanDetailLoadState.Loaded(sampleScan),
            annotationEditor = null,
            errorMessage = null,
            onNavigateBack = {},
            onStartEditAnnotation = {},
            onUpdateLabel = {},
            onUpdateNote = {},
            onSaveAnnotation = {},
            onDismissAnnotationEditor = {},
            onDeleteAnnotation = {},
            onDeleteScan = {},
            onClearError = {}
        )
    }
}
