package com.sentrix.app.ui.viewmodel

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.SavedScan
import com.sentrix.app.data.ScanAnnotation
import com.sentrix.app.data.ScanRepository
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collect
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class HistoryViewModelTest {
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
    fun observesScansAndFiltersByThreatLevel() = runTest(testDispatcher) {
        val repository = FakeScanRepository()
        val lowId = repository.save(sampleResult(ThreatLevel.LOW, riskScore = 15, timestamp = 10L))
        val highId = repository.save(sampleResult(ThreatLevel.HIGH, riskScore = 60, timestamp = 20L))

        val viewModel = HistoryViewModel(repository, testDispatcher)
        val collectJob = backgroundScope.launch { viewModel.uiState.collect() }
        advanceUntilIdle()

        assertFalse(viewModel.uiState.value.isLoading)
        assertEquals(listOf(highId, lowId), viewModel.uiState.value.filteredScans.map { it.id })

        viewModel.setThreatLevelFilter(ThreatLevel.HIGH)
        advanceUntilIdle()
        assertEquals(listOf(highId), viewModel.uiState.value.filteredScans.map { it.id })

        viewModel.setThreatLevelFilter(null)
        advanceUntilIdle()
        assertEquals(listOf(highId, lowId), viewModel.uiState.value.filteredScans.map { it.id })

        collectJob.cancel()
    }

    @Test
    fun updatesAndDeletesOnlyPersonalAnnotationsWithoutMutatingAnalysis() = runTest(testDispatcher) {
        val repository = FakeScanRepository()
        val originalResult = sampleResult(ThreatLevel.HIGH, riskScore = 60, timestamp = 50L)
        val scanId = repository.save(originalResult)

        val viewModel = HistoryViewModel(repository, testDispatcher)
        val collectJob = backgroundScope.launch { viewModel.uiState.collect() }
        advanceUntilIdle()

        val initialScan = viewModel.uiState.value.scans.single()
        viewModel.startEditingAnnotation(initialScan)
        viewModel.updateAnnotationLabel("  Suspicious bank SMS  ")
        viewModel.updateAnnotationNote("  Reported and blocked.  ")
        viewModel.saveEditingAnnotation()
        advanceUntilIdle()

        assertNull(viewModel.uiState.value.annotationEditor)
        val updatedScan = viewModel.uiState.value.scans.single()
        assertEquals(originalResult, updatedScan.result)
        assertEquals("Suspicious bank SMS", updatedScan.annotation?.label)
        assertEquals("Reported and blocked.", updatedScan.annotation?.note)

        viewModel.deleteAnnotation(scanId)
        advanceUntilIdle()
        assertNull(viewModel.uiState.value.scans.single().annotation)
        assertEquals(originalResult, viewModel.uiState.value.scans.single().result)

        collectJob.cancel()
    }

    @Test
    fun deletesIndividualScanAndClearsAllHistory() = runTest(testDispatcher) {
        val repository = FakeScanRepository()
        val firstId = repository.save(sampleResult(ThreatLevel.LOW, riskScore = 15, timestamp = 10L))
        val secondId = repository.save(sampleResult(ThreatLevel.MEDIUM, riskScore = 35, timestamp = 20L))
        repository.saveAnnotation(firstId, "First", "Note 1", 100L)
        repository.saveAnnotation(secondId, "Second", "Note 2", 200L)

        val viewModel = HistoryViewModel(repository, testDispatcher)
        val collectJob = backgroundScope.launch { viewModel.uiState.collect() }
        advanceUntilIdle()

        viewModel.deleteScan(firstId)
        advanceUntilIdle()
        assertEquals(listOf(secondId), viewModel.uiState.value.scans.map { it.id })
        assertNull(repository.annotations[firstId])
        assertNotNull(repository.annotations[secondId])

        viewModel.requestClearAll()
        advanceUntilIdle()
        assertTrue(viewModel.uiState.value.isClearAllConfirmationVisible)

        viewModel.confirmClearAll()
        advanceUntilIdle()
        assertFalse(viewModel.uiState.value.isClearAllConfirmationVisible)
        assertTrue(viewModel.uiState.value.scans.isEmpty())
        assertTrue(repository.annotations.isEmpty())

        collectJob.cancel()
    }

    @Test
    fun annotationFailureSetsErrorWithoutCrashingOrMutatingScan() = runTest(testDispatcher) {
        val repository = FakeScanRepository(failAnnotationSave = true)
        val scanId = repository.save(sampleResult(ThreatLevel.LOW, riskScore = 15, timestamp = 10L))

        val viewModel = HistoryViewModel(repository, testDispatcher)
        val collectJob = backgroundScope.launch { viewModel.uiState.collect() }
        advanceUntilIdle()

        viewModel.saveAnnotation(scanId = scanId, label = "Label", note = "Note")
        advanceUntilIdle()

        assertEquals("Could not save personal annotation.", viewModel.uiState.value.errorMessage)
        viewModel.clearError()
        advanceUntilIdle()
        assertNull(viewModel.uiState.value.errorMessage)

        collectJob.cancel()
    }

    @Test
    fun editorDismissClearAllDismissObserveSingleScanAndLengthLimitsWork() = runTest(testDispatcher) {
        val repository = FakeScanRepository()
        val scanId = repository.save(sampleResult(ThreatLevel.MEDIUM, riskScore = 35, timestamp = 30L))

        val viewModel = HistoryViewModel(repository, testDispatcher)
        val collectJob = backgroundScope.launch { viewModel.uiState.collect() }
        var observedSingle: SavedScan? = null
        val singleJob = backgroundScope.launch {
            viewModel.observeSavedScan(scanId).collect { observedSingle = it }
        }
        advanceUntilIdle()

        assertEquals(scanId, observedSingle?.id)
        assertNull(observedSingle?.annotation)

        val scan = viewModel.uiState.value.scans.single()
        viewModel.startEditingAnnotation(scan)
        viewModel.updateAnnotationLabel("A".repeat(HistoryViewModel.MAX_LABEL_LENGTH + 20))
        viewModel.updateAnnotationNote("B".repeat(HistoryViewModel.MAX_NOTE_LENGTH + 50))
        advanceUntilIdle()

        val editor = viewModel.uiState.value.annotationEditor!!
        assertEquals(HistoryViewModel.MAX_LABEL_LENGTH, editor.label.length)
        assertEquals(HistoryViewModel.MAX_NOTE_LENGTH, editor.note.length)

        viewModel.dismissAnnotationEditor()
        advanceUntilIdle()
        assertNull(viewModel.uiState.value.annotationEditor)

        viewModel.requestClearAll()
        advanceUntilIdle()
        assertTrue(viewModel.uiState.value.isClearAllConfirmationVisible)

        viewModel.dismissClearAll()
        advanceUntilIdle()
        assertFalse(viewModel.uiState.value.isClearAllConfirmationVisible)
        assertEquals(1, viewModel.uiState.value.scans.size)

        singleJob.cancel()
        collectJob.cancel()
    }

    private fun sampleResult(
        threatLevel: ThreatLevel,
        riskScore: Int,
        timestamp: Long
    ): ScanResult =
        ScanResult(
            targetType = ScanTargetType.MESSAGE,
            analyzedAtEpochMillis = timestamp,
            threatLevel = threatLevel,
            confidence = 0.30,
            riskScore = riskScore,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.SHORTENED_URL,
                        summary = "Message contains a shortened URL.",
                        riskWeight = riskScore
                    )
                )
            ),
            explanations = listOf("Explanation."),
            recommendations = listOf("Recommendation.")
        )

    private class FakeScanRepository(
        private val failAnnotationSave: Boolean = false
    ) : ScanRepository {
        private var nextId = 1L
        private val scans = MutableStateFlow<List<SavedScan>>(emptyList())
        val annotations = mutableMapOf<Long, ScanAnnotation>()

        override suspend fun save(result: ScanResult): Long {
            val id = nextId++
            scans.value = (scans.value + SavedScan(id = id, result = result))
                .sortedWith(
                    compareByDescending<SavedScan> { it.result.analyzedAtEpochMillis }
                        .thenByDescending { it.id }
                )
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
        ) {
            if (failAnnotationSave) {
                throw IllegalStateException("Simulated annotation failure")
            }
            val normalizedLabel = label.trim()
            val normalizedNote = note.trim()
            if (normalizedLabel.isEmpty() && normalizedNote.isEmpty()) {
                annotations.remove(scanId)
                updateScanAnnotation(scanId, null)
            } else {
                val annotation = ScanAnnotation(normalizedLabel, normalizedNote, updatedAtEpochMillis)
                annotations[scanId] = annotation
                updateScanAnnotation(scanId, annotation)
            }
        }

        override suspend fun deleteAnnotation(scanId: Long): Boolean {
            val removed = annotations.remove(scanId) != null
            updateScanAnnotation(scanId, null)
            return removed
        }

        override suspend fun deleteSavedScan(id: Long): Boolean {
            val previousSize = scans.value.size
            scans.value = scans.value.filterNot { it.id == id }
            annotations.remove(id)
            return scans.value.size < previousSize
        }

        override suspend fun clearSavedScans() {
            scans.value = emptyList()
            annotations.clear()
        }

        private fun updateScanAnnotation(scanId: Long, annotation: ScanAnnotation?) {
            scans.value = scans.value.map { saved ->
                if (saved.id == scanId) saved.copy(annotation = annotation) else saved
            }
        }
    }
}
