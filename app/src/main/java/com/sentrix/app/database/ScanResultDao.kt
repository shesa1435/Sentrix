package com.sentrix.app.database

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface ScanResultDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(scan: ScanEntity): Long

    @Query(
        "SELECT * FROM scan_history " +
            "ORDER BY analyzedAtEpochMillis DESC, id DESC"
    )
    fun observeAll(): Flow<List<ScanEntity>>

    @Transaction
    @Query(
        "SELECT * FROM scan_history " +
            "ORDER BY analyzedAtEpochMillis DESC, id DESC"
    )
    fun observeAllWithAnnotations(): Flow<List<ScanWithAnnotation>>

    @Transaction
    @Query("SELECT * FROM scan_history WHERE id = :id")
    fun observeByIdWithAnnotation(id: Long): Flow<ScanWithAnnotation?>

    @Query("DELETE FROM scan_history WHERE id = :id")
    suspend fun deleteById(id: Long): Int

    @Query("DELETE FROM scan_history")
    suspend fun deleteAll(): Int
}
