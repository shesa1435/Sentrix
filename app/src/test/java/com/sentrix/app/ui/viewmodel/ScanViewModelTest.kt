package com.sentrix.app.ui.viewmodel

import com.sentrix.app.analysis.RiskClassifier
import com.sentrix.app.analysis.ThreatAnalyzer
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.SavedScan
import com.sentrix.app.data.ScanRepository
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.domain.usecase.AnalyzeMessageUseCase
import com.sentrix.app.domain.usecase.AnalyzeUrlUseCase
import com.sentrix.app.scanner.MessageScanner
import com.sentrix.app.scanner.UrlScanner
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ScanViewModelTest {
    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun blankInputSetsValidationErrorWithoutRunningAnalysisOrSaving() = runTest(testDispatcher) {
        val repository = RecordingScanRepository()
        val viewModel = createViewModel(repository = repository)

        viewModel.updateInputText("   ")
        viewModel.analyze()
        advanceUntilIdle()

        var state = viewModel.uiState.value
        assertEquals("Enter a URL to analyze.", state.inputError)
        assertEquals(AnalysisStatus.Idle, state.analysisStatus)
        assertEquals(PersistenceStatus.Idle, state.persistenceStatus)
        assertFalse(state.pendingResultNavigation)
        assertEquals(0, repository.saveCalls)

        viewModel.selectTargetType(ScanTargetType.MESSAGE)
        viewModel.updateInputText("\n\t ")
        viewModel.analyze()
        advanceUntilIdle()

        state = viewModel.uiState.value
        assertEquals("Enter a message to analyze.", state.inputError)
        assertEquals(AnalysisStatus.Idle, state.analysisStatus)
        assertEquals(PersistenceStatus.Idle, state.persistenceStatus)
        assertFalse(state.pendingResultNavigation)
        assertEquals(0, repository.saveCalls)
    }

    @Test
    fun completedScansAutomaticallyPersistAllThreatLevelsAndTriggerNavigation() =
        runTest(testDispatcher) {
            val repository = RecordingScanRepository()
            val viewModel = createViewModel(repository = repository)

            // 1. UNKNOWN URL
            viewModel.selectTargetType(ScanTargetType.URL)
            viewModel.updateInputText("https://example.com")
            viewModel.analyze()
            assertEquals(AnalysisStatus.Analyzing, viewModel.uiState.value.analysisStatus)
            advanceUntilIdle()

            assertTrue(viewModel.uiState.value.pendingResultNavigation)
            viewModel.consumeResultNavigation()
            assertFalse(viewModel.uiState.value.pendingResultNavigation)
            assertEquals(PersistenceStatus.Saved(1L), viewModel.uiState.value.persistenceStatus)
            assertEquals(ThreatLevel.UNKNOWN, repository.savedResults.last().threatLevel)

            // 2. LOW URL
            viewModel.updateInputText("https://bit.ly/example")
            viewModel.analyze()
            advanceUntilIdle()
            assertEquals(PersistenceStatus.Saved(2L), viewModel.uiState.value.persistenceStatus)
            assertEquals(ThreatLevel.LOW, repository.savedResults.last().threatLevel)

            // 3. MEDIUM URL
            viewModel.updateInputText("https://user@192.168.1.25/login")
            viewModel.analyze()
            advanceUntilIdle()
            assertEquals(PersistenceStatus.Saved(3L), viewModel.uiState.value.persistenceStatus)
            assertEquals(ThreatLevel.MEDIUM, repository.savedResults.last().threatLevel)

            // 4. HIGH MESSAGE
            viewModel.selectTargetType(ScanTargetType.MESSAGE)
            viewModel.updateInputText("Forward your OTP 123456 immediately.")
            viewModel.analyze()
            advanceUntilIdle()
            assertEquals(PersistenceStatus.Saved(4L), viewModel.uiState.value.persistenceStatus)
            assertEquals(ThreatLevel.HIGH, repository.savedResults.last().threatLevel)

            assertEquals(4, repository.saveCalls)
        }

    @Test
    fun failedAnalysisSetsErrorAndNeverPersists() = runTest(testDispatcher) {
        val repository = RecordingScanRepository()
        val viewModel = ScanViewModel(
            analyzeUrl = { throw IllegalStateException("Simulated analysis failure") },
            analyzeMessage = { throw IllegalStateException("Simulated analysis failure") },
            scanRepository = repository,
            analysisDispatcher = testDispatcher,
            ioDispatcher = testDispatcher
        )

        viewModel.updateInputText("https://example.com")
        viewModel.analyze()
        advanceUntilIdle()

        assertTrue(viewModel.uiState.value.analysisStatus is AnalysisStatus.Error)
        assertEquals(PersistenceStatus.Idle, viewModel.uiState.value.persistenceStatus)
        assertFalse(viewModel.uiState.value.pendingResultNavigation)
        assertEquals(0, repository.saveCalls)
    }

    @Test
    fun cancelledAnalysisResetsStateAndNeverPersists() = runTest(testDispatcher) {
        val gate = CompletableDeferred<Unit>()
        val repository = RecordingScanRepository()
        val realUrlUseCase = AnalyzeUrlUseCase(UrlScanner(), ThreatAnalyzer(RiskClassifier()))
        val viewModel = ScanViewModel(
            analyzeUrl = { input ->
                gate.await()
                realUrlUseCase(input)
            },
            analyzeMessage = { realUrlUseCase(it) },
            scanRepository = repository,
            analysisDispatcher = testDispatcher,
            ioDispatcher = testDispatcher
        )

        viewModel.updateInputText("https://bit.ly/example")
        viewModel.analyze()
        advanceUntilIdle()

        assertEquals(AnalysisStatus.Analyzing, viewModel.uiState.value.analysisStatus)

        viewModel.clearResult()
        gate.complete(Unit)
        advanceUntilIdle()

        assertEquals(AnalysisStatus.Idle, viewModel.uiState.value.analysisStatus)
        assertEquals(PersistenceStatus.Idle, viewModel.uiState.value.persistenceStatus)
        assertFalse(viewModel.uiState.value.pendingResultNavigation)
        assertEquals(0, repository.saveCalls)
    }

    @Test
    fun saveFailurePreservesResultAndRetryPersistsCachedResultWithoutRerunningAnalysis() =
        runTest(testDispatcher) {
            val repository = RecordingScanRepository(shouldFailNextSave = true)
            var analysisInvocations = 0
            val realUrlUseCase = AnalyzeUrlUseCase(UrlScanner(), ThreatAnalyzer(RiskClassifier()))
            val realMsgUseCase = AnalyzeMessageUseCase(MessageScanner(UrlScanner()), ThreatAnalyzer(RiskClassifier()))
            val viewModel = ScanViewModel(
                analyzeUrl = { input ->
                    analysisInvocations++
                    realUrlUseCase(input)
                },
                analyzeMessage = { input ->
                    analysisInvocations++
                    realMsgUseCase(input)
                },
                scanRepository = repository,
                analysisDispatcher = testDispatcher,
                ioDispatcher = testDispatcher
            )

            viewModel.updateInputText("https://192.168.1.25/login?password=secret")
            viewModel.analyze()
            advanceUntilIdle()

            assertEquals(1, analysisInvocations)
            val completedBeforeSave = viewModel.uiState.value.analysisStatus as AnalysisStatus.Completed
            assertTrue(
                completedBeforeSave.result.indicators.detected.any {
                    it.type == ThreatIndicatorType.IP_ADDRESS_URL
                }
            )
            assertTrue(viewModel.uiState.value.persistenceStatus is PersistenceStatus.Failed)
            assertEquals(1, repository.saveCalls)

            // Mutate current draft input & target type before retry to prove retrySave()
            // persists the cached ScanResult rather than re-analyzing the current input.
            viewModel.selectTargetType(ScanTargetType.MESSAGE)
            viewModel.updateInputText("Forward your OTP 123456 immediately.")

            repository.shouldFailNextSave = false
            viewModel.retrySave()
            advanceUntilIdle()

            assertEquals(PersistenceStatus.Saved(1L), viewModel.uiState.value.persistenceStatus)
            assertEquals(completedBeforeSave, viewModel.uiState.value.analysisStatus)
            assertEquals(2, repository.saveCalls)
            assertEquals(1, analysisInvocations)
            assertSame(completedBeforeSave.result, repository.savedResults.single())
            assertEquals(ScanTargetType.URL, repository.savedResults.single().targetType)
        }

    @Test
    fun retrySaveIsIgnoredWhenPersistenceStatusIsNotFailed() = runTest(testDispatcher) {
        val repository = RecordingScanRepository()
        val viewModel = createViewModel(repository = repository)

        viewModel.retrySave()
        advanceUntilIdle()
        assertEquals(0, repository.saveCalls)

        viewModel.updateInputText("https://bit.ly/example")
        viewModel.analyze()
        advanceUntilIdle()

        // Already Saved automatically; retrySave must not duplicate.
        assertEquals(PersistenceStatus.Saved(1L), viewModel.uiState.value.persistenceStatus)
        viewModel.retrySave()
        advanceUntilIdle()
        assertEquals(1, repository.saveCalls)
    }

    @Test
    fun duplicateAndConcurrentSaveAttemptsDoNotPersistMultipleTimes() = runTest(testDispatcher) {
        val gate = CompletableDeferred<Unit>()
        val repository = RecordingScanRepository(saveGate = gate)
        val viewModel = createViewModel(repository = repository)

        viewModel.updateInputText("https://bit.ly/private?token=secret")
        viewModel.analyze()
        // Advance until automatic save is waiting on gate.
        advanceUntilIdle()

        assertEquals(PersistenceStatus.Saving, viewModel.uiState.value.persistenceStatus)
        val extraSaveJob1 = launch { viewModel.saveCurrentScan() }
        val extraSaveJob2 = launch { viewModel.saveCurrentScan() }
        advanceUntilIdle()

        gate.complete(Unit)
        extraSaveJob1.join()
        extraSaveJob2.join()
        advanceUntilIdle()

        assertEquals(PersistenceStatus.Saved(1L), viewModel.uiState.value.persistenceStatus)
        assertEquals(1, repository.saveCalls)

        // Subsequent saveCurrentScan and retrySave after Saved must be ignored.
        viewModel.saveCurrentScan()
        viewModel.retrySave()
        advanceUntilIdle()
        assertEquals(1, repository.saveCalls)
    }

    @Test
    fun clearResultResetsAnalysisAndPersistenceStateWhilePreservingSavedRepository() =
        runTest(testDispatcher) {
            val repository = RecordingScanRepository()
            val viewModel = createViewModel(repository = repository)

            viewModel.updateInputText("https://bit.ly/example")
            viewModel.analyze()
            advanceUntilIdle()

            assertEquals(PersistenceStatus.Saved(1L), viewModel.uiState.value.persistenceStatus)

            viewModel.clearResult()
            advanceUntilIdle()

            assertNull(viewModel.uiState.value.inputError)
            assertEquals(AnalysisStatus.Idle, viewModel.uiState.value.analysisStatus)
            assertEquals(PersistenceStatus.Idle, viewModel.uiState.value.persistenceStatus)
            assertFalse(viewModel.uiState.value.pendingResultNavigation)
            assertEquals(1, repository.savedResults.size)
        }

    @Test
    fun persistedScanResultFromViewModelExcludesSensitiveInput() = runTest(testDispatcher) {
        val repository = RecordingScanRepository()
        val viewModel = createViewModel(repository = repository)
        val rawMessage =
            "Your account will be suspended. Send password hunter2, OTP 654321, UPI PIN 4321 at https://bit.ly/reset?token=xyz"

        viewModel.selectTargetType(ScanTargetType.MESSAGE)
        viewModel.updateInputText(rawMessage)
        viewModel.analyze()
        advanceUntilIdle()

        val saved = repository.savedResults.single()
        val persistedText = buildList {
            addAll(saved.explanations)
            addAll(saved.recommendations)
            addAll(saved.indicators.detected.map { it.summary })
        }.joinToString()

        listOf("hunter2", "654321", "4321", "bit.ly", "token=xyz", rawMessage).forEach { secret ->
            assertFalse(persistedText.contains(secret))
        }
        assertNull(viewModel.uiState.value.inputError)
    }

    private fun createViewModel(
        repository: RecordingScanRepository
    ): ScanViewModel {
        val urlScanner = UrlScanner()
        val messageScanner = MessageScanner(urlScanner)
        val analyzer = ThreatAnalyzer(RiskClassifier())
        return ScanViewModel(
            analyzeUrlUseCase = AnalyzeUrlUseCase(urlScanner, analyzer),
            analyzeMessageUseCase = AnalyzeMessageUseCase(messageScanner, analyzer),
            scanRepository = repository,
            analysisDispatcher = testDispatcher,
            ioDispatcher = testDispatcher
        )
    }

    private class RecordingScanRepository(
        var shouldFailNextSave: Boolean = false,
        var saveGate: CompletableDeferred<Unit>? = null
    ) : ScanRepository {
        private var nextId = 1L
        private val scans = MutableStateFlow<List<SavedScan>>(emptyList())
        var saveCalls: Int = 0
            private set
        val savedResults = mutableListOf<ScanResult>()

        override suspend fun save(result: ScanResult): Long {
            saveCalls++
            saveGate?.await()
            if (shouldFailNextSave) {
                throw IllegalStateException("Simulated disk error")
            }
            val id = nextId++
            savedResults.add(result)
            scans.value = listOf(SavedScan(id = id, result = result)) + scans.value
            return id
        }

        override fun observeSavedScans(): Flow<List<SavedScan>> = scans

        override fun observeSavedScan(id: Long): Flow<SavedScan?> =
            scans.map { list -> list.firstOrNull { it.id == id } }

        override suspend fun saveAnnotation(
            scanId: Long,
            label: String,
            note: String,
            updatedAtEpochMillis: Long
        ) = Unit

        override suspend fun deleteAnnotation(scanId: Long): Boolean = false

        override suspend fun deleteSavedScan(id: Long): Boolean = false

        override suspend fun clearSavedScans() = Unit
    }
}
