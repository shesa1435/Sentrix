package com.sentrix.app.ui.screens.scanner

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.sentrix.app.R
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.ui.components.ThreatLevelBadge
import com.sentrix.app.ui.theme.SentrixTheme
import com.sentrix.app.ui.viewmodel.AnalysisStatus
import com.sentrix.app.ui.viewmodel.ScanUiState
import com.sentrix.app.ui.viewmodel.ScanViewModel

@Composable
fun ScannerScreen(
    initialTargetType: ScanTargetType,
    viewModel: ScanViewModel,
    onNavigateBack: () -> Unit,
    onNavigateToResult: () -> Unit
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    var appliedInitialTarget by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(initialTargetType) {
        if (!appliedInitialTarget) {
            viewModel.selectTargetType(initialTargetType)
            appliedInitialTarget = true
        }
    }

    LaunchedEffect(uiState.pendingResultNavigation) {
        if (uiState.pendingResultNavigation) {
            viewModel.consumeResultNavigation()
            onNavigateToResult()
        }
    }

    ScannerScreenContent(
        uiState = uiState,
        onNavigateBack = onNavigateBack,
        onSelectTargetType = viewModel::selectTargetType,
        onInputChange = viewModel::updateInputText,
        onAnalyzeClick = viewModel::analyze,
        onClearClick = {
            viewModel.updateInputText("")
            viewModel.clearResult()
        },
        onViewLastResult = onNavigateToResult
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScannerScreenContent(
    uiState: ScanUiState,
    onNavigateBack: () -> Unit,
    onSelectTargetType: (ScanTargetType) -> Unit,
    onInputChange: (String) -> Unit,
    onAnalyzeClick: () -> Unit,
    onClearClick: () -> Unit,
    onViewLastResult: () -> Unit,
    modifier: Modifier = Modifier
) {
    val isAnalyzing = uiState.analysisStatus is AnalysisStatus.Analyzing

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Text(
                            text = "Threat Scanner",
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
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = MaterialTheme.colorScheme.primaryContainer,
                            modifier = Modifier.padding(end = 12.dp)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp)
                            ) {
                                Icon(
                                    painter = painterResource(R.drawable.ic_lock_local),
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(13.dp)
                                )
                                Text(
                                    text = "Local",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer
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
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            TargetModeSelector(
                selectedTarget = uiState.targetType,
                enabled = !isAnalyzing,
                onSelectTarget = onSelectTargetType
            )

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.large,
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.Top
                    ) {
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Text(
                                text = when (uiState.targetType) {
                                    ScanTargetType.URL -> "Suspicious URL"
                                    ScanTargetType.MESSAGE -> "Suspicious Message"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = when (uiState.targetType) {
                                    ScanTargetType.URL -> "Check domains, IP hosts, encoded paths, and shorteners locally."
                                    ScanTargetType.MESSAGE -> "Check SMS, chat, or email text for urgency, OTP, and UPI PIN traps."
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (uiState.inputText.isNotEmpty() && !isAnalyzing) {
                            Text(
                                text = "Clear",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .clickable(onClick = onClearClick)
                                    .padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }

                    OutlinedTextField(
                        value = uiState.inputText,
                        onValueChange = onInputChange,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !isAnalyzing,
                        isError = uiState.inputError != null,
                        minLines = if (uiState.targetType == ScanTargetType.URL) 4 else 7,
                        maxLines = if (uiState.targetType == ScanTargetType.URL) 6 else 11,
                        placeholder = {
                            Text(
                                text = when (uiState.targetType) {
                                    ScanTargetType.URL -> "https://example.com/verify-account"
                                    ScanTargetType.MESSAGE -> "Paste suspicious SMS, email, or chat message here..."
                                },
                                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                            )
                        },
                        supportingText = if (uiState.inputError != null) {
                            {
                                Text(
                                    text = uiState.inputError,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodyMedium
                                )
                            }
                        } else {
                            null
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = if (uiState.targetType == ScanTargetType.URL) {
                                KeyboardType.Uri
                            } else {
                                KeyboardType.Text
                            },
                            imeAction = if (uiState.targetType == ScanTargetType.URL) {
                                ImeAction.Done
                            } else {
                                ImeAction.Default
                            }
                        ),
                        keyboardActions = KeyboardActions(
                            onDone = { onAnalyzeClick() }
                        ),
                        shape = MaterialTheme.shapes.medium,
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            unfocusedContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            disabledContainerColor = MaterialTheme.colorScheme.surfaceContainerLow,
                            focusedBorderColor = MaterialTheme.colorScheme.primary,
                            unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant,
                            errorBorderColor = MaterialTheme.colorScheme.error,
                            focusedTextColor = MaterialTheme.colorScheme.onSurface,
                            unfocusedTextColor = MaterialTheme.colorScheme.onSurface
                        )
                    )

                    HorizontalDivider(color = SentrixTheme.colors.subtleBorder)

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_lock_local),
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.size(15.dp)
                        )
                        Text(
                            text = "Processed locally on-device. Raw URLs, messages, passwords, OTPs, and UPI PINs are never saved.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }

            Button(
                onClick = onAnalyzeClick,
                enabled = !isAnalyzing,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
                shape = MaterialTheme.shapes.medium,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                )
            ) {
                if (isAnalyzing) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(20.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary
                    )
                    Spacer(modifier = Modifier.size(10.dp))
                    Text(
                        text = "Analyzing Locally...",
                        style = MaterialTheme.typography.labelLarge
                    )
                } else {
                    Text(
                        text = when (uiState.targetType) {
                            ScanTargetType.URL -> "Analyze URL"
                            ScanTargetType.MESSAGE -> "Analyze Message"
                        },
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            }

            when (val status = uiState.analysisStatus) {
                is AnalysisStatus.Error -> {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.errorContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f))
                    ) {
                        Row(
                            modifier = Modifier.padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(
                                painter = painterResource(R.drawable.ic_warning),
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error,
                                modifier = Modifier.size(20.dp)
                            )
                            Text(
                                text = status.message,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }

                is AnalysisStatus.Completed -> {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.surfaceContainerLow,
                        border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = "Last Scan Ready",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                ThreatLevelBadge(
                                    threatLevel = status.result.threatLevel,
                                    compact = true
                                )
                            }
                            OutlinedButton(
                                onClick = onViewLastResult,
                                shape = MaterialTheme.shapes.small,
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary)
                            ) {
                                Text("View Result")
                            }
                        }
                    }
                }

                AnalysisStatus.Idle, AnalysisStatus.Analyzing -> Unit
            }
        }
    }
}

@Composable
private fun TargetModeSelector(
    selectedTarget: ScanTargetType,
    enabled: Boolean,
    onSelectTarget: (ScanTargetType) -> Unit
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
        border = BorderStroke(1.dp, SentrixTheme.colors.subtleBorder)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            ModeTab(
                label = "URL Scan",
                iconRes = R.drawable.ic_link_scan,
                selected = selectedTarget == ScanTargetType.URL,
                enabled = enabled,
                onClick = { onSelectTarget(ScanTargetType.URL) },
                modifier = Modifier.weight(1f)
            )
            ModeTab(
                label = "Message Scan",
                iconRes = R.drawable.ic_message_scan,
                selected = selectedTarget == ScanTargetType.MESSAGE,
                enabled = enabled,
                onClick = { onSelectTarget(ScanTargetType.MESSAGE) },
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun ModeTab(
    label: String,
    iconRes: Int,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val containerColor = if (selected) {
        MaterialTheme.colorScheme.primaryContainer
    } else {
        MaterialTheme.colorScheme.surfaceContainerLow
    }
    val contentColor = if (selected) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }

    Box(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(containerColor)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(vertical = 11.dp, horizontal = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                painter = painterResource(iconRes),
                contentDescription = null,
                tint = contentColor,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                color = contentColor,
                maxLines = 1,
                softWrap = false
            )
        }
    }
}

@Preview(showBackground = true, backgroundColor = 0xFF070B14)
@Composable
private fun ScannerScreenPreview() {
    SentrixTheme {
        ScannerScreenContent(
            uiState = ScanUiState(
                targetType = ScanTargetType.URL,
                inputText = "https://bit.ly/verify-login"
            ),
            onNavigateBack = {},
            onSelectTargetType = {},
            onInputChange = {},
            onAnalyzeClick = {},
            onClearClick = {},
            onViewLastResult = {}
        )
    }
}
