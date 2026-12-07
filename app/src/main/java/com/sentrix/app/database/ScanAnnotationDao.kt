package com.sentrix.app.database

import androidx.room.Dao
import androidx.room.Query
import androidx.room.Upsert
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanAnnotationDao {
    @Upsert
    suspend fun upsert(annotation: ScanAnnotationEntity)

    @Query("SELECT * FROM scan_annotations WHERE scanId = :scanId")
    fun observeByScanId(scanId: Long): Flow<ScanAnnotationEntity?>

    @Query("SELECT * FROM scan_annotations ORDER BY updatedAtEpochMillis DESC, scanId DESC")
    fun observeAll(): Flow<List<ScanAnnotationEntity>>

    @Query("SELECT * FROM scan_annotations WHERE scanId = :scanId")
    suspend fun getByScanId(scanId: Long): ScanAnnotationEntity?

    @Query("DELETE FROM scan_annotations WHERE scanId = :scanId")
    suspend fun deleteByScanId(scanId: Long): Int
}
