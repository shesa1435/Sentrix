package com.sentrix.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.sentrix.app.data.SavedScan
import com.sentrix.app.data.ScanRepository
import com.sentrix.app.data.ThreatLevel
import com.sentrix.app.di.IoDispatcher
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

data class AnnotationEditorState(
    val scanId: Long,
    val label: String,
    val note: String,
    val isSaving: Boolean = false
)

data class HistoryUiState(
    val scans: List<SavedScan> = emptyList(),
    val filteredScans: List<SavedScan> = emptyList(),
    val selectedFilter: ThreatLevel? = null,
    val isLoading: Boolean = true,
    val isClearAllConfirmationVisible: Boolean = false,
    val annotationEditor: AnnotationEditorState? = null,
    val errorMessage: String? = null
)

/**
 * Observes locally saved scans with optional user-authored annotations and manages
 * personal label/note updates and history deletion. Scanner-generated analysis data
 * remains immutable.
 */
@HiltViewModel
class HistoryViewModel @Inject constructor(
    private val scanRepository: ScanRepository,
    @param:IoDispatcher private val ioDispatcher: CoroutineDispatcher
) : ViewModel() {
    private val controls = MutableStateFlow(HistoryControls())

    val uiState: StateFlow<HistoryUiState> = combine(
        scanRepository.observeSavedScans()
            .catch {
                controls.update { state ->
                    state.copy(errorMessage = "Could not load local scan history.")
                }
                emit(emptyList())
            },
        controls
    ) { scans, controlState ->
        val filtered = controlState.selectedFilter?.let { filter ->
            scans.filter { it.result.threatLevel == filter }
        } ?: scans

        HistoryUiState(
            scans = scans,
            filteredScans = filtered,
            selectedFilter = controlState.selectedFilter,
            isLoading = false,
            isClearAllConfirmationVisible = controlState.isClearAllConfirmationVisible,
            annotationEditor = controlState.annotationEditor,
            errorMessage = controlState.errorMessage
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000L),
        initialValue = HistoryUiState()
    )

    fun observeSavedScan(scanId: Long): Flow<SavedScan?> =
        scanRepository.observeSavedScan(scanId)

    fun setThreatLevelFilter(threatLevel: ThreatLevel?) {
        controls.update { it.copy(selectedFilter = threatLevel) }
    }

    fun startEditingAnnotation(scan: SavedScan) {
        controls.update {
            it.copy(
                annotationEditor = AnnotationEditorState(
                    scanId = scan.id,
                    label = scan.annotation?.label.orEmpty(),
                    note = scan.annotation?.note.orEmpty()
                ),
                errorMessage = null
            )
        }
    }

    fun updateAnnotationLabel(label: String) {
        controls.update { state ->
            val editor = state.annotationEditor ?: return@update state
            state.copy(
                annotationEditor = editor.copy(
                    label = label.take(MAX_LABEL_LENGTH)
                )
            )
        }
    }

    fun updateAnnotationNote(note: String) {
        controls.update { state ->
            val editor = state.annotationEditor ?: return@update state
            state.copy(
                annotationEditor = editor.copy(
                    note = note.take(MAX_NOTE_LENGTH)
                )
            )
        }
    }

    fun dismissAnnotationEditor() {
        controls.update { it.copy(annotationEditor = null) }
    }

    fun saveEditingAnnotation() {
        val editor = controls.value.annotationEditor ?: return
        if (editor.isSaving) return
        saveAnnotation(
            scanId = editor.scanId,
            label = editor.label,
            note = editor.note,
            closeEditorOnSuccess = true
        )
    }

    fun saveAnnotation(
        scanId: Long,
        label: String,
        note: String,
        closeEditorOnSuccess: Boolean = false
    ) {
        val normalizedLabel = label.trim().take(MAX_LABEL_LENGTH)
        val normalizedNote = note.trim().take(MAX_NOTE_LENGTH)

        controls.update { state ->
            val editor = state.annotationEditor?.takeIf { it.scanId == scanId }
            state.copy(
                annotationEditor = editor?.copy(isSaving = true),
                errorMessage = null
            )
        }

        viewModelScope.launch {
            try {
                withContext(ioDispatcher) {
                    scanRepository.saveAnnotation(
                        scanId = scanId,
                        label = normalizedLabel,
                        note = normalizedNote
                    )
                }
                controls.update { state ->
                    val updatedEditor = if (closeEditorOnSuccess && state.annotationEditor?.scanId == scanId) {
                        null
                    } else {
                        state.annotationEditor?.takeIf { it.scanId == scanId }?.copy(
                            label = normalizedLabel,
                            note = normalizedNote,
                            isSaving = false
                        ) ?: state.annotationEditor
                    }
                    state.copy(annotationEditor = updatedEditor)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                controls.update { state ->
                    state.copy(
                        annotationEditor = state.annotationEditor?.takeIf { it.scanId == scanId }
                            ?.copy(isSaving = false)
                            ?: state.annotationEditor,
                        errorMessage = "Could not save personal annotation."
                    )
                }
            }
        }
    }

    fun deleteAnnotation(scanId: Long) {
        controls.update { it.copy(errorMessage = null) }
        viewModelScope.launch {
            try {
                withContext(ioDispatcher) {
                    scanRepository.deleteAnnotation(scanId)
                }
                controls.update { state ->
                    val editor = state.annotationEditor?.takeIf { it.scanId != scanId }
                    state.copy(annotationEditor = editor)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                controls.update {
                    it.copy(errorMessage = "Could not remove personal annotation.")
                }
            }
        }
    }

    fun deleteScan(scanId: Long) {
        controls.update { it.copy(errorMessage = null) }
        viewModelScope.launch {
            try {
                val deleted = withContext(ioDispatcher) {
                    scanRepository.deleteSavedScan(scanId)
                }
                controls.update { state ->
                    val editor = state.annotationEditor?.takeIf { it.scanId != scanId }
                    state.copy(
                        annotationEditor = editor,
                        errorMessage = if (deleted) null else "Scan entry could not be deleted."
                    )
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                controls.update {
                    it.copy(errorMessage = "Could not delete saved scan.")
                }
            }
        }
    }

    fun requestClearAll() {
        controls.update {
            it.copy(
                isClearAllConfirmationVisible = true,
                errorMessage = null
            )
        }
    }

    fun dismissClearAll() {
        controls.update { it.copy(isClearAllConfirmationVisible = false) }
    }

    fun confirmClearAll() {
        controls.update {
            it.copy(
                isClearAllConfirmationVisible = false,
                errorMessage = null
            )
        }
        viewModelScope.launch {
            try {
                withContext(ioDispatcher) {
                    scanRepository.clearSavedScans()
                }
                controls.update { it.copy(annotationEditor = null) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                controls.update {
                    it.copy(errorMessage = "Could not clear scan history.")
                }
            }
        }
    }

    fun clearError() {
        controls.update { it.copy(errorMessage = null) }
    }

    private data class HistoryControls(
        val selectedFilter: ThreatLevel? = null,
        val isClearAllConfirmationVisible: Boolean = false,
        val annotationEditor: AnnotationEditorState? = null,
        val errorMessage: String? = null
    )

    companion object {
        const val MAX_LABEL_LENGTH = 60
        const val MAX_NOTE_LENGTH = 500
    }
}
