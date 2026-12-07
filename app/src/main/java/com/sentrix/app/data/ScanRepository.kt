package com.sentrix.app.data

import kotlinx.coroutines.flow.Flow

/**
 * Contract for locally saved scan history and user-authored personal annotations.
 * Analysis use cases must remain decoupled from persistence.
 */
interface ScanRepository {
    suspend fun save(result: ScanResult): Long

    fun observeSavedScans(): Flow<List<SavedScan>>

    fun observeSavedScan(id: Long): Flow<SavedScan?>

    suspend fun saveAnnotation(
        scanId: Long,
        label: String,
        note: String,
        updatedAtEpochMillis: Long = System.currentTimeMillis()
    )

    suspend fun deleteAnnotation(scanId: Long): Boolean

    suspend fun deleteSavedScan(id: Long): Boolean

    suspend fun clearSavedScans()
}
