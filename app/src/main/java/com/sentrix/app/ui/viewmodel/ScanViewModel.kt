package com.sentrix.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.sentrix.app.data.ScanRepository
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.di.DefaultDispatcher
import com.sentrix.app.di.IoDispatcher
import com.sentrix.app.domain.usecase.AnalyzeMessageUseCase
import com.sentrix.app.domain.usecase.AnalyzeUrlUseCase
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import javax.inject.Inject

sealed interface AnalysisStatus {
    data object Idle : AnalysisStatus
    data object Analyzing : AnalysisStatus
    data class Completed(
        val scanKey: Long,
        val result: ScanResult
    ) : AnalysisStatus

    data class Error(val message: String) : AnalysisStatus
}

sealed interface PersistenceStatus {
    data object Idle : PersistenceStatus
    data object Saving : PersistenceStatus
    data class Saved(val scanId: Long) : PersistenceStatus
    data class Failed(val message: String) : PersistenceStatus
}

data class ScanUiState(
    val targetType: ScanTargetType = ScanTargetType.URL,
    val inputText: String = "",
    val inputError: String? = null,
    val analysisStatus: AnalysisStatus = AnalysisStatus.Idle,
    val persistenceStatus: PersistenceStatus = PersistenceStatus.Idle,
    val pendingResultNavigation: Boolean = false
)

/**
 * Coordinates local URL/message analysis and automatic persistence of the resulting
 * redacted [ScanResult].
 *
 * Analysis state and persistence state are tracked independently so a persistence failure
 * never erases a completed [ScanResult], and [retrySave] persists the cached result
 * without rerunning analysis. In-memory [saveMutex] and [PersistenceStatus.Saved] state
 * prevent duplicate saves within the active ViewModel instance, but cannot guarantee
 * durable exactly-once persistence across process death.
 */
@HiltViewModel
class ScanViewModel internal constructor(
    private val analyzeUrl: suspend (String) -> ScanResult,
    private val analyzeMessage: suspend (String) -> ScanResult,
    private val scanRepository: ScanRepository,
    private val analysisDispatcher: CoroutineDispatcher,
    private val ioDispatcher: CoroutineDispatcher
) : ViewModel() {

    @Inject
    constructor(
        analyzeUrlUseCase: AnalyzeUrlUseCase,
        analyzeMessageUseCase: AnalyzeMessageUseCase,
        scanRepository: ScanRepository,
        @DefaultDispatcher analysisDispatcher: CoroutineDispatcher,
        @IoDispatcher ioDispatcher: CoroutineDispatcher
    ) : this(
        analyzeUrl = { input -> analyzeUrlUseCase.analyze(input) },
        analyzeMessage = { input -> analyzeMessageUseCase.analyze(input) },
        scanRepository = scanRepository,
        analysisDispatcher = analysisDispatcher,
        ioDispatcher = ioDispatcher
    )

    private val _uiState = MutableStateFlow(ScanUiState())
    val uiState: StateFlow<ScanUiState> = _uiState.asStateFlow()

    private val saveMutex = Mutex()
    private var nextScanKey = 0L
    private var analysisJob: Job? = null
    private var saveJob: Job? = null

    fun selectTargetType(targetType: ScanTargetType) {
        if (_uiState.value.analysisStatus is AnalysisStatus.Analyzing) return
        _uiState.update { state ->
            state.copy(
                targetType = targetType,
                inputError = null
            )
        }
    }

    fun updateInputText(inputText: String) {
        _uiState.update { state ->
            state.copy(
                inputText = inputText,
                inputError = null
            )
        }
    }

    fun consumeResultNavigation() {
        _uiState.update { state ->
            if (state.pendingResultNavigation) {
                state.copy(pendingResultNavigation = false)
            } else {
                state
            }
        }
    }

    fun analyze() {
        val snapshot = _uiState.value
        if (snapshot.analysisStatus is AnalysisStatus.Analyzing) return

        val rawInput = snapshot.inputText
        if (rawInput.isBlank()) {
            val validationMessage = when (snapshot.targetType) {
                ScanTargetType.URL -> "Enter a URL to analyze."
                ScanTargetType.MESSAGE -> "Enter a message to analyze."
            }
            _uiState.update { it.copy(inputError = validationMessage) }
            return
        }

        analysisJob?.cancel()

        val targetType = snapshot.targetType
        _uiState.update {
            it.copy(
                inputError = null,
                analysisStatus = AnalysisStatus.Analyzing,
                persistenceStatus = PersistenceStatus.Idle,
                pendingResultNavigation = false
            )
        }

        analysisJob = viewModelScope.launch {
            try {
                val result = withContext(analysisDispatcher) {
                    when (targetType) {
                        ScanTargetType.URL -> analyzeUrl(rawInput)
                        ScanTargetType.MESSAGE -> analyzeMessage(rawInput)
                    }
                }
                val scanKey = ++nextScanKey
                _uiState.update {
                    it.copy(
                        analysisStatus = AnalysisStatus.Completed(
                            scanKey = scanKey,
                            result = result
                        ),
                        persistenceStatus = PersistenceStatus.Idle,
                        pendingResultNavigation = true
                    )
                }
                launchSave(allowRetryFromFailure = false)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Throwable) {
                _uiState.update {
                    it.copy(
                        analysisStatus = AnalysisStatus.Error(
                            "Local analysis could not be completed."
                        ),
                        persistenceStatus = PersistenceStatus.Idle,
                        pendingResultNavigation = false
                    )
                }
            }
        }
    }

    fun saveCurrentScan() {
        launchSave(allowRetryFromFailure = false)
    }

    fun retrySave() {
        val currentState = _uiState.value
        if (currentState.analysisStatus !is AnalysisStatus.Completed) return
        if (currentState.persistenceStatus !is PersistenceStatus.Failed) return
        launchSave(allowRetryFromFailure = true)
    }

    fun clearResult() {
        analysisJob?.cancel()
        _uiState.update { state ->
            state.copy(
                inputError = null,
                analysisStatus = AnalysisStatus.Idle,
                persistenceStatus = PersistenceStatus.Idle,
                pendingResultNavigation = false
            )
        }
    }

    private fun launchSave(allowRetryFromFailure: Boolean) {
        saveJob = viewModelScope.launch {
            saveMutex.withLock {
                val completed = (_uiState.value.analysisStatus as? AnalysisStatus.Completed)
                    ?: return@withLock
                when (_uiState.value.persistenceStatus) {
                    is PersistenceStatus.Saved -> return@withLock
                    PersistenceStatus.Saving -> return@withLock
                    is PersistenceStatus.Failed -> if (!allowRetryFromFailure) return@withLock
                    PersistenceStatus.Idle -> Unit
                }

                _uiState.update { state ->
                    if ((state.analysisStatus as? AnalysisStatus.Completed)?.scanKey == completed.scanKey) {
                        state.copy(persistenceStatus = PersistenceStatus.Saving)
                    } else {
                        state
                    }
                }

                try {
                    val savedId = withContext(ioDispatcher) {
                        scanRepository.save(completed.result)
                    }
                    _uiState.update { state ->
                        if ((state.analysisStatus as? AnalysisStatus.Completed)?.scanKey == completed.scanKey) {
                            state.copy(persistenceStatus = PersistenceStatus.Saved(savedId))
                        } else {
                            state
                        }
                    }
                } catch (cancelled: CancellationException) {
                    _uiState.update { state ->
                        if ((state.analysisStatus as? AnalysisStatus.Completed)?.scanKey == completed.scanKey &&
                            state.persistenceStatus is PersistenceStatus.Saving
                        ) {
                            state.copy(persistenceStatus = PersistenceStatus.Idle)
                        } else {
                            state
                        }
                    }
                    throw cancelled
                } catch (_: Throwable) {
                    _uiState.update { state ->
                        if ((state.analysisStatus as? AnalysisStatus.Completed)?.scanKey == completed.scanKey) {
                            state.copy(
                                persistenceStatus = PersistenceStatus.Failed(
                                    "Could not save scan to local history."
                                )
                            )
                        } else {
                            state
                        }
                    }
                }
            }
        }
    }
}
