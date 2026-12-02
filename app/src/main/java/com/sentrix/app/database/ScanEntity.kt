package com.sentrix.app.database

data class ScanEntity(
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
