package com.sentrix.app.intelligence

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.sentrix.app.MainActivity
import com.sentrix.app.analysis.ScanInput
import com.sentrix.app.analysis.ThreatAnalysisPipeline
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.intelligence.local.DatabaseInstallResult
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseStore
import com.sentrix.app.intelligence.local.LocalPhishingThreatProvider
import com.sentrix.app.intelligence.local.PhishingDatabaseHealth
import com.sentrix.app.intelligence.local.PhishingRecordBuilder
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingConfig
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingHashListName
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingRiceDecoder
import com.sentrix.app.intelligence.safebrowsing.GoogleSafeBrowsingStore
import com.sentrix.app.intelligence.safebrowsing.StoredHashList
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.PublicSuffixList
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class ThreatIntelligenceHiltTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    private lateinit var testDir: File
    private lateinit var gsbTestDir: File

    @After
    fun tearDown() {
        if (::testDir.isInitialized) {
            testDir.deleteRecursively()
        }
        if (::gsbTestDir.isInitialized) {
            gsbTestDir.deleteRecursively()
        }
    }

    @Test
    fun bundledPslAndLocalPhishingStoreWorkOnAndroidNoBackupStorage() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val psl = PublicSuffixList.default()
        assertTrue("Expected bundled Mozilla PSL packaged inside APK", psl.isBundledDatasetLoaded)
        assertTrue(psl.ruleCount > 5_000)

        testDir = File(context.noBackupFilesDir, "threat_intel_test")
        testDir.deleteRecursively()
        val store = LocalPhishingDatabaseStore(File(testDir, "phishing_intel.db"))
        assertEquals(PhishingDatabaseHealth.MISSING, store.status().health)

        val normalizer = UrlNormalizer(psl)
        val record = PhishingRecordBuilder.forExactUrl(
            urlText = "https://phish-device-check.co.in/login",
            sourceId = "android-test",
            recordedAtEpochMillis = 1_000L,
            urlNormalizer = normalizer
        )!!
        val install = store.installRecords(listOf(record), createdAtEpochMillis = 1_000L)
        assertTrue(install is DatabaseInstallResult.Installed)

        val provider = LocalPhishingThreatProvider(store, Dispatchers.IO)
        val urlScanner = UrlScanner(normalizer)
        val pipeline = ThreatAnalysisPipeline(
            urlScanner = urlScanner,
            messageScanner = MessageScanner(urlScanner),
            threatAnalyzer = ThreatAnalyzer(),
            intelligenceProviders = listOf(provider)
        )

        val matched = pipeline.analyze(
            input = ScanInput.Url("https://phish-device-check.co.in/login"),
            analyzedAtEpochMillis = 2_000L
        )
        assertEquals(ThreatLevel.HIGH, matched.threatLevel)
        assertEquals(60, matched.riskScore)
        assertTrue(
            matched.indicators.detected.any { it.type == ThreatIndicatorType.REPORTED_PHISHING_URL }
        )
    }

    @Test
    fun googleSafeBrowsingStorePersistsOptInAndHashListsInNoBackupStorage() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        gsbTestDir = File(context.noBackupFilesDir, "gsb_android_test")
        gsbTestDir.deleteRecursively()

        val config = GoogleSafeBrowsingConfig(apiKey = "test-device-key")
        val initialStore = GoogleSafeBrowsingStore(gsbTestDir, config)
        assertFalse(initialStore.currentStatus().enabledByUser)

        initialStore.setUserEnabled(true)
        val prefix = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        val checksum = GoogleSafeBrowsingRiceDecoder.computeListSha256Checksum(listOf(prefix))
        assertTrue(
            initialStore.saveHashList(
                StoredHashList(
                    listName = GoogleSafeBrowsingHashListName.SOCIAL_ENGINEERING_4B,
                    versionBytes = byteArrayOf(1),
                    sortedHashes = listOf(prefix),
                    sha256Checksum = checksum
                )
            )
        )

        val reloadedStore = GoogleSafeBrowsingStore(gsbTestDir, config)
        assertTrue(reloadedStore.currentStatus().enabledByUser)
        assertEquals(1, reloadedStore.currentStatus().threatListEntriesCount)
        assertTrue(
            reloadedStore.getHashList(GoogleSafeBrowsingHashListName.SOCIAL_ENGINEERING_4B)
                ?.contains(prefix) == true
        )
    }

    @Test
    fun mainActivityInitializesHiltScanPipelineWithLocalPhishingProvider() {
        composeRule.onNodeWithText("Sentrix").assertIsDisplayed()
        composeRule.onNodeWithText("Analyze URL").performClick()
        composeRule.onNodeWithText("Threat Scanner").assertIsDisplayed()
    }

    @Test
    fun mainActivityNavigatesToSettingsWithHiltFeedSyncViewModel() {
        composeRule.onNodeWithText("Settings").performClick()
        composeRule.onNodeWithText("Settings & Privacy").assertIsDisplayed()
        composeRule.onNode(hasScrollAction())
            .performScrollToNode(hasText("Google Safe Browsing v5 (Opt-In)"))
        composeRule.onNodeWithText("Google Safe Browsing v5 (Opt-In)").assertIsDisplayed()
    }
}
