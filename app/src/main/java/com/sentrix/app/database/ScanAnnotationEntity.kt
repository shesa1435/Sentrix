package com.sentrix.app.database

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.PrimaryKey

/**
 * User-editable personal label and note attached to a saved scan row.
 * At most one annotation may exist per [ScanEntity] and it is removed automatically
 * when the parent scan is deleted.
 */
@Entity(
    tableName = "scan_annotations",
    foreignKeys = [
        ForeignKey(
            entity = ScanEntity::class,
            parentColumns = ["id"],
            childColumns = ["scanId"],
            onDelete = ForeignKey.CASCADE
        )
    ]
)
data class ScanAnnotationEntity(
    @field:PrimaryKey
    val scanId: Long,
    val label: String,
    val note: String,
    val updatedAtEpochMillis: Long
)
