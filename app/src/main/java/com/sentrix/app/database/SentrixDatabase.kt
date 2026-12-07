package com.sentrix.app.database

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [ScanEntity::class, ScanAnnotationEntity::class],
    version = 2,
    exportSchema = true
)
abstract class SentrixDatabase : RoomDatabase() {
    abstract fun scanResultDao(): ScanResultDao

    abstract fun scanAnnotationDao(): ScanAnnotationDao

    companion object {
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `scan_annotations` (
                        `scanId` INTEGER NOT NULL,
                        `label` TEXT NOT NULL,
                        `note` TEXT NOT NULL,
                        `updatedAtEpochMillis` INTEGER NOT NULL,
                        PRIMARY KEY(`scanId`),
                        FOREIGN KEY(`scanId`) REFERENCES `scan_history`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
            }
        }
    }
}
