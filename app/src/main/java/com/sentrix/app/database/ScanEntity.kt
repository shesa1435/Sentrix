package com.sentrix.app.database

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_history")
data class ScanEntity(
    @field:PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val targetTypeName: String,
    val analyzedAtEpochMillis: Long,
    val threatLevelName: String,
    val confidence: Double,
    val riskScore: Int,
    val indicatorsPayload: String,
    val explanationsPayload: String,
    val recommendationsPayload: String
)
