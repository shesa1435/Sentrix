package com.sentrix.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.unit.dp
import com.sentrix.app.R
import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.data.SavedScan
import com.sentrix.app.data.ScanAnnotation
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingServiceState
import com.sentrix.app.ui.components.BottomNavItem
import com.sentrix.app.ui.components.BottomNavigationBar
import com.sentrix.app.ui.components.SecurityScoreCard
import com.sentrix.app.ui.components.ThreatLevelBadge
import com.sentrix.app.ui.screens.history.HistoryScreenContent
import com.sentrix.app.ui.screens.history.ScanDetailLoadState
import com.sentrix.app.ui.screens.history.ScanDetailScreenContent
import com.sentrix.app.ui.screens.home.HomeScreenContent
import com.sentrix.app.ui.screens.scanner.ScanResultScreenContent
import com.sentrix.app.ui.screens.scanner.ScannerScreenContent
import com.sentrix.app.ui.screens.settings.SettingsScreenContent
import com.sentrix.app.ui.theme.SentrixTheme
import com.sentrix.app.ui.viewmodel.AnalysisStatus
import com.sentrix.app.ui.viewmodel.AnnotationEditorState
import com.sentrix.app.ui.viewmodel.GoogleSafeBrowsingUiState
import com.sentrix.app.ui.viewmodel.HistoryUiState
import com.sentrix.app.ui.viewmodel.PersistenceStatus
import com.sentrix.app.ui.viewmodel.ScanUiState
import com.sentrix.app.ui.viewmodel.ThreatFeedUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class SentrixUiFoundationTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun homeScreenDisplaysPostureAndQuickScanActions() {
        var urlClicked = false
        var messageClicked = false
        composeRule.setContent {
            SentrixTheme {
                HomeScreenContent(
                    historyState = HistoryUiState(isLoading = false),
                    onAnalyzeUrlClick = { urlClicked = true },
                    onAnalyzeMessageClick = { messageClicked = true },
                    onOpenHistoryClick = {},
                    onOpenScanDetail = {}
                )
            }
        }

        composeRule.onNodeWithText("Sentrix").assertIsDisplayed()
        composeRule.onNodeWithText("Local Threat Posture").assertIsDisplayed()
        composeRule.onNodeWithText("Analyze URL").performClick()
        composeRule.onNodeWithText("Analyze Message").performClick()

        assertTrue(urlClicked)
        assertTrue(messageClicked)
    }

    @Test
    fun scannerScreenDisplaysValidationErrorAndLoadingState() {
        var switchedToMessage = false
        composeRule.setContent {
            SentrixTheme {
                ScannerScreenContent(
                    uiState = ScanUiState(
                        targetType = ScanTargetType.URL,
                        inputText = "",
                        inputError = "Enter a URL to analyze.",
                        analysisStatus = AnalysisStatus.Analyzing
                    ),
                    onNavigateBack = {},
                    onSelectTargetType = {
                        if (it == ScanTargetType.MESSAGE) switchedToMessage = true
                    },
                    onInputChange = {},
                    onAnalyzeClick = {},
                    onClearClick = {},
                    onViewLastResult = {}
                )
            }
        }

        composeRule.onNodeWithText("Threat Scanner").assertIsDisplayed()
        composeRule.onNodeWithText("Enter a URL to analyze.").assertIsDisplayed()
        composeRule.onNodeWithText("Analyzing Locally...").assertIsDisplayed()
        assertEquals(false, switchedToMessage)
    }

    @Test
    fun scanResultScreenDisplaysResultAndRetrySaveWhenPersistenceFails() {
        var retryClicked = false
        composeRule.setContent {
            SentrixTheme {
                ScanResultScreenContent(
                    uiState = ScanUiState(
                        analysisStatus = AnalysisStatus.Completed(
                            scanKey = 1L,
                            result = sampleScanResult()
                        ),
                        persistenceStatus = PersistenceStatus.Failed("Could not save scan to local history.")
                    ),
                    onNavigateBack = {},
                    onRetrySave = { retryClicked = true },
                    onScanAnother = {},
                    onOpenSavedScan = {}
                )
            }
        }

        composeRule.onNodeWithText("High Risk").assertIsDisplayed()
        composeRule.onNodeWithText("60 / 100").assertIsDisplayed()
        composeRule.onNodeWithText("Could not save scan to local history.").assertIsDisplayed()
        composeRule.onNodeWithText("Retry Save").performClick()
        assertTrue(retryClicked)
    }

    @Test
    fun googleAttributionAppearsOnlyWhenGoogleSafeBrowsingIndicatorIsPresent() {
        val gsbResult = ScanResult(
            targetType = ScanTargetType.URL,
            analyzedAtEpochMillis = 1_765_000_000_000L,
            threatLevel = ThreatLevel.HIGH,
            confidence = 0.60,
            riskScore = 60,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING,
                        summary = "Destination matched a Google Safe Browsing v5 entry indicating suspected social engineering."
                    )
                )
            ),
            explanations = listOf("Detected suspected social engineering."),
            recommendations = listOf("Verify independently.")
        )

        composeRule.setContent {
            SentrixTheme {
                ScanResultScreenContent(
                    uiState = ScanUiState(
                        analysisStatus = AnalysisStatus.Completed(scanKey = 1L, result = gsbResult),
                        persistenceStatus = PersistenceStatus.Idle
                    ),
                    onNavigateBack = {},
                    onRetrySave = {},
                    onScanAnother = {},
                    onOpenSavedScan = {}
                )
            }
        }

        composeRule.onNodeWithText("Advisory provided by Google")
            .performScrollTo()
            .assertIsDisplayed()
        composeRule.onNodeWithText("Learn more about Social Engineering")
            .performScrollTo()
            .assertIsDisplayed()
    }

    @Test
    fun googleAttributionIsAbsentForPhishTankOnlyAndLocalScans() {
        val phishTankOnlyScan = SavedScan(
            id = 10L,
            result = ScanResult(
                targetType = ScanTargetType.URL,
                analyzedAtEpochMillis = 1_765_000_000_000L,
                threatLevel = ThreatLevel.HIGH,
                confidence = 0.55,
                riskScore = 60,
                indicators = ThreatIndicators(
                    listOf(
                        ThreatIndicator(
                            type = ThreatIndicatorType.REPORTED_PHISHING_URL,
                            summary = "Destination matched PhishTank reported phishing feed."
                        )
                    )
                ),
                explanations = listOf("Matched PhishTank local database."),
                recommendations = listOf("Do not open link.")
            )
        )

        composeRule.setContent {
            SentrixTheme {
                ScanDetailScreenContent(
                    detailState = ScanDetailLoadState.Loaded(phishTankOnlyScan),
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

        composeRule.onNodeWithText("Advisory provided by Google").assertDoesNotExist()
        composeRule.onNodeWithText("Safe Browsing Advisory").assertDoesNotExist()
    }

    @Test
    fun historyAndScanDetailScreensRenderFiltersAndAnnotationEditor() {
        val sampleScan = SavedScan(
            id = 1L,
            result = sampleScanResult(),
            annotation = ScanAnnotation(
                label = "Bank Alert",
                note = "Verified scam.",
                updatedAtEpochMillis = 100L
            )
        )
        var openedScanId = -1L

        composeRule.setContent {
            SentrixTheme {
                Column {
                    HistoryScreenContent(
                        uiState = HistoryUiState(
                            scans = listOf(sampleScan),
                            filteredScans = listOf(sampleScan),
                            isLoading = false
                        ),
                        onSelectFilter = {},
                        onOpenScanDetail = { openedScanId = it },
                        onDeleteScan = {},
                        onRequestClearAll = {},
                        onDismissClearAll = {},
                        onConfirmClearAll = {},
                        onClearError = {}
                    )
                }
            }
        }

        composeRule.onNodeWithText("Scan History").assertIsDisplayed()
        composeRule.onNodeWithText("Bank Alert").performClick()
        assertEquals(1L, openedScanId)
    }

    @Test
    fun scanDetailAnnotationEditorInvokesSave() {
        val sampleScan = SavedScan(id = 1L, result = sampleScanResult())
        var saveClicked = false

        composeRule.setContent {
            SentrixTheme {
                ScanDetailScreenContent(
                    detailState = ScanDetailLoadState.Loaded(sampleScan),
                    annotationEditor = AnnotationEditorState(
                        scanId = 1L,
                        label = "Phishing SMS",
                        note = "Blocked sender"
                    ),
                    errorMessage = null,
                    onNavigateBack = {},
                    onStartEditAnnotation = {},
                    onUpdateLabel = {},
                    onUpdateNote = {},
                    onSaveAnnotation = { saveClicked = true },
                    onDismissAnnotationEditor = {},
                    onDeleteAnnotation = {},
                    onDeleteScan = {},
                    onClearError = {}
                )
            }
        }

        composeRule.onNodeWithText("Edit Personal Note").assertIsDisplayed()
        composeRule.onNodeWithText("Save").performClick()
        assertTrue(saveClicked)
    }

    @Test
    fun settingsScreenDisplaysPrivacyArchitecture() {
        composeRule.setContent {
            SentrixTheme {
                SettingsScreenContent()
            }
        }

        composeRule.onNodeWithText("Settings & Privacy").assertIsDisplayed()
        composeRule.onNodeWithText("Deterministic Local Analysis").assertIsDisplayed()
        composeRule.onNodeWithText("Redacted History Persistence").assertIsDisplayed()
    }

    @Test
    fun settingsScreenDisplaysThreatIntelligenceSyncAndTriggersManualSync() {
        var manualSyncTriggered = false
        composeRule.setContent {
            SentrixTheme {
                SettingsScreenContent(
                    onManualSyncClick = { manualSyncTriggered = true }
                )
            }
        }

        composeRule.onNodeWithText("Local Threat Intelligence").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Wi-Fi & Mobile Data (12h)").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("Sync Threat Feeds").performScrollTo().performClick()
        assertTrue(manualSyncTriggered)
    }

    @Test
    fun settingsScreenDisplaysGoogleSafeBrowsingToggleAndDisclosures() {
        var toggledTo: Boolean? = null
        composeRule.setContent {
            SentrixTheme {
                SettingsScreenContent(
                    feedUiState = ThreatFeedUiState(
                        googleSafeBrowsing = GoogleSafeBrowsingUiState(
                            enabledByUser = false,
                            apiKeyConfigured = true,
                            serviceState = GoogleSafeBrowsingServiceState.DISABLED_BY_USER
                        )
                    ),
                    onGoogleSafeBrowsingToggle = { toggledTo = it }
                )
            }
        }

        composeRule.onNode(hasScrollAction())
            .performScrollToNode(hasText("Google Safe Browsing v5 (Opt-In)"))
        composeRule.onNodeWithText("Google Safe Browsing v5 (Opt-In)").assertIsDisplayed()

        composeRule.onNode(hasScrollAction())
            .performScrollToNode(hasContentDescription("Enable Google Safe Browsing v5"))
        composeRule.onNodeWithContentDescription("Enable Google Safe Browsing v5")
            .performClick()
        assertEquals(true, toggledTo)

        composeRule.onNode(hasScrollAction())
            .performScrollToNode(hasText("Sync Safe Browsing Lists"))
        composeRule.onNodeWithText("Sync Safe Browsing Lists").assertIsNotEnabled()

        composeRule.onNode(hasScrollAction())
            .performScrollToNode(hasText("Accuracy & Usage Disclosure"))
        composeRule.onNodeWithText("Accuracy & Usage Disclosure").assertIsDisplayed()
    }

    @Test
    fun threatLevelBadgesAndScoreCardRenderExpectedLabels() {
        composeRule.setContent {
            SentrixTheme {
                Column {
                    SecurityScoreCard(
                        title = "Local Threat Posture",
                        subtitle = "Latest local scan risk assessment",
                        scoreText = "25",
                        scoreCaption = "Risk",
                        totalSavedScans = 2,
                        elevatedFindingsCount = 1,
                        latestThreatLevel = ThreatLevel.LOW,
                        scoreProgress = 0.25f
                    )
                    ThreatLevelBadge(threatLevel = ThreatLevel.HIGH)
                }
            }
        }

        composeRule.onNodeWithText("Low Risk").assertIsDisplayed()
        composeRule.onNodeWithText("High Risk").assertIsDisplayed()
        composeRule.onNodeWithText("25").assertIsDisplayed()
    }

    @Test
    fun bottomNavigationBarInvokesSelectionCallback() {
        var selectedRoute = ""
        val items = listOf(
            BottomNavItem("home", "Home", R.drawable.ic_nav_home),
            BottomNavItem("history", "History", R.drawable.ic_nav_history),
            BottomNavItem("settings", "Settings", R.drawable.ic_nav_settings)
        )

        composeRule.setContent {
            SentrixTheme {
                BottomNavigationBar(
                    items = items,
                    currentRoute = "home",
                    onNavigate = { selectedRoute = it.route }
                )
            }
        }

        composeRule.onNodeWithText("History").performClick()
        assertEquals("history", selectedRoute)
    }

    @Test
    fun historyFilterRowIsAccessibleOnNarrowWidthAndUsesSingularIndicatorLabel() {
        val singleIndicatorScan = SavedScan(id = 2L, result = sampleScanResult())
        var selectedFilter: ThreatLevel? = null

        composeRule.setContent {
            SentrixTheme {
                Box(modifier = Modifier.width(300.dp)) {
                    HistoryScreenContent(
                        uiState = HistoryUiState(
                            scans = listOf(singleIndicatorScan),
                            filteredScans = listOf(singleIndicatorScan),
                            isLoading = false
                        ),
                        onSelectFilter = { selectedFilter = it },
                        onOpenScanDetail = {},
                        onDeleteScan = {},
                        onRequestClearAll = {},
                        onDismissClearAll = {},
                        onConfirmClearAll = {},
                        onClearError = {}
                    )
                }
            }
        }

        composeRule.onNodeWithText("All").assertIsDisplayed()
        composeRule.onNodeWithText("Unknown").performScrollTo().assertIsDisplayed().performClick()
        assertEquals(ThreatLevel.UNKNOWN, selectedFilter)
        composeRule.onNodeWithText("Risk 60/100 • 55% conf. • 1 indicator").assertIsDisplayed()
    }

    @Test
    fun scanDetailScreenDisplaysPersonalNoteHeadingOnOpen() {
        val sampleScan = SavedScan(id = 3L, result = sampleScanResult())

        composeRule.setContent {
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

        composeRule.onNodeWithText("Scan Details").assertIsDisplayed()
        composeRule.onNodeWithText("Personal Note").assertIsDisplayed()
    }

    private fun sampleScanResult(): ScanResult =
        ScanResult(
            targetType = ScanTargetType.MESSAGE,
            analyzedAtEpochMillis = 1_765_000_000_000L,
            threatLevel = ThreatLevel.HIGH,
            confidence = 0.55,
            riskScore = 60,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.OTP_REQUEST,
                        summary = "Message requests an OTP."
                    )
                )
            ),
            explanations = listOf("Detected actionable OTP request evidence."),
            recommendations = listOf("Never share OTP codes.")
        )
}
