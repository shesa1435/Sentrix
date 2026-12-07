package com.sentrix.app.data

import com.sentrix.app.database.ScanAnnotationDao
import com.sentrix.app.database.ScanAnnotationEntity
import com.sentrix.app.database.ScanResultDao
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

/**
 * Room-backed implementation for local scan history and personal annotations.
 * Scanner-generated scan rows are never updated after insertion; only personal
 * annotations in [ScanAnnotationDao] may be created, updated, or removed.
 */
class RoomScanRepository(
    private val scanResultDao: ScanResultDao,
    private val scanAnnotationDao: ScanAnnotationDao? = null,
    private val mapper: ScanResultMapper = ScanResultMapper()
) : ScanRepository {
    constructor(
        scanResultDao: ScanResultDao,
        mapper: ScanResultMapper = ScanResultMapper()
    ) : this(
        scanResultDao = scanResultDao,
        scanAnnotationDao = null,
        mapper = mapper
    )

    override suspend fun save(result: ScanResult): Long =
        scanResultDao.insert(mapper.toEntity(result))

    override fun observeSavedScans(): Flow<List<SavedScan>> =
        scanResultDao.observeAllWithAnnotations().map { rows ->
            rows.mapNotNull(mapper::toSavedScan)
        }

    override fun observeSavedScan(id: Long): Flow<SavedScan?> =
        scanResultDao.observeByIdWithAnnotation(id).map { row ->
            row?.let(mapper::toSavedScan)
        }

    override suspend fun saveAnnotation(
        scanId: Long,
        label: String,
        note: String,
        updatedAtEpochMillis: Long
    ) {
        require(scanId >= 0L) { "Scan ID must be non-negative." }
        require(updatedAtEpochMillis >= 0L) { "Annotation update time must be non-negative." }
        val annotationDao = checkNotNull(scanAnnotationDao) {
            "ScanAnnotationDao is required to save annotations."
        }

        val normalizedLabel = label.trim()
        val normalizedNote = note.trim()
        if (normalizedLabel.isEmpty() && normalizedNote.isEmpty()) {
            annotationDao.deleteByScanId(scanId)
            return
        }

        annotationDao.upsert(
            ScanAnnotationEntity(
                scanId = scanId,
                label = normalizedLabel,
                note = normalizedNote,
                updatedAtEpochMillis = updatedAtEpochMillis
            )
        )
    }

    override suspend fun deleteAnnotation(scanId: Long): Boolean {
        val annotationDao = checkNotNull(scanAnnotationDao) {
            "ScanAnnotationDao is required to delete annotations."
        }
        return annotationDao.deleteByScanId(scanId) > 0
    }

    override suspend fun deleteSavedScan(id: Long): Boolean =
        scanResultDao.deleteById(id) > 0

    override suspend fun clearSavedScans() {
        scanResultDao.deleteAll()
    }
}
