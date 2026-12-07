package com.sentrix.app.database

import androidx.room.Embedded
import androidx.room.Relation

/**
 * Room relation pairing a saved scan row with its optional user annotation.
 */
data class ScanWithAnnotation(
    @field:Embedded
    val scan: ScanEntity,
    @field:Relation(
        parentColumn = "id",
        entityColumn = "scanId"
    )
    val annotation: ScanAnnotationEntity?
)
