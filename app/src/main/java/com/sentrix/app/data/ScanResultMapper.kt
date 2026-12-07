package com.sentrix.app.data

import com.sentrix.app.database.ScanAnnotationEntity
import com.sentrix.app.database.ScanEntity
import com.sentrix.app.database.ScanWithAnnotation

/**
 * Maps between domain results and Room rows. Invalid persisted records return null
 * so corrupted data cannot be presented as a valid scan result.
 */
class ScanResultMapper(
    private val payloadCodec: ScanPayloadCodec = ScanPayloadCodec()
) {
    fun toEntity(result: ScanResult): ScanEntity =
        ScanEntity(
            targetTypeName = result.targetType.name,
            analyzedAtEpochMillis = result.analyzedAtEpochMillis,
            threatLevelName = result.threatLevel.name,
            confidence = result.confidence,
            riskScore = result.riskScore,
            indicatorsPayload = payloadCodec.encodeIndicators(result.indicators),
            explanationsPayload = payloadCodec.encodeTextList(result.explanations),
            recommendationsPayload = payloadCodec.encodeTextList(result.recommendations)
        )

    fun toSavedScan(entity: ScanEntity): SavedScan? =
        toSavedScan(entity = entity, annotation = null)

    fun toSavedScan(scanWithAnnotation: ScanWithAnnotation): SavedScan? {
        val annotation = scanWithAnnotation.annotation?.let(::toAnnotation)
        return toSavedScan(entity = scanWithAnnotation.scan, annotation = annotation)
    }

    fun toAnnotation(entity: ScanAnnotationEntity): ScanAnnotation? {
        if (entity.label.isBlank() && entity.note.isBlank()) {
            return null
        }

        return runCatching {
            ScanAnnotation(
                label = entity.label,
                note = entity.note,
                updatedAtEpochMillis = entity.updatedAtEpochMillis
            )
        }.getOrNull()
    }

    private fun toSavedScan(
        entity: ScanEntity,
        annotation: ScanAnnotation?
    ): SavedScan? {
        val targetType = ScanTargetType.entries
            .firstOrNull { it.name == entity.targetTypeName }
            ?: return null
        val indicators = payloadCodec.decodeIndicators(entity.indicatorsPayload) ?: return null
        val explanations = payloadCodec.decodeTextList(entity.explanationsPayload) ?: return null
        val recommendations = payloadCodec.decodeTextList(entity.recommendationsPayload) ?: return null
        val threatLevel = ThreatLevel.entries
            .firstOrNull { it.name == entity.threatLevelName }
            ?: ThreatLevel.UNKNOWN

        return runCatching {
            SavedScan(
                id = entity.id,
                result = ScanResult(
                    targetType = targetType,
                    analyzedAtEpochMillis = entity.analyzedAtEpochMillis,
                    threatLevel = threatLevel,
                    confidence = entity.confidence,
                    riskScore = entity.riskScore,
                    indicators = indicators,
                    explanations = explanations,
                    recommendations = recommendations
                ),
                annotation = annotation
            )
        }.getOrNull()
    }
}
