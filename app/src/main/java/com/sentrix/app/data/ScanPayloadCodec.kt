package com.sentrix.app.data

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.analysis.ThreatIndicatorType
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Encodes only redacted scan-result data for local storage. Original scan input is
 * intentionally absent from every payload type.
 */
class ScanPayloadCodec(
    private val json: Json = Json {
        encodeDefaults = true
        ignoreUnknownKeys = false
    }
) {
    fun encodeIndicators(indicators: ThreatIndicators): String =
        json.encodeToString(
            IndicatorPayload(
                version = PAYLOAD_VERSION,
                indicators = indicators.detected.map { indicator ->
                    StoredIndicator(
                        typeName = indicator.type.name,
                        summary = indicator.summary,
                        riskWeight = indicator.riskWeight
                    )
                }
            )
        )

    fun decodeIndicators(payload: String): ThreatIndicators? {
        val decoded = decode<IndicatorPayload>(payload)
            ?.takeIf { it.version == PAYLOAD_VERSION }
            ?: return null

        val indicators = decoded.indicators.map { stored ->
            val recognizedType = ThreatIndicatorType.entries
                .firstOrNull { it.name == stored.typeName }

            when (recognizedType) {
                null -> ThreatIndicator(
                    type = ThreatIndicatorType.UNKNOWN,
                    summary = "Stored indicator type is not recognized.",
                    riskWeight = 0
                )

                ThreatIndicatorType.UNKNOWN -> {
                    if (stored.summary.isBlank() || stored.riskWeight != 0) {
                        return null
                    }

                    ThreatIndicator(
                        type = ThreatIndicatorType.UNKNOWN,
                        summary = stored.summary,
                        riskWeight = 0
                    )
                }

                else -> {
                    if (stored.summary.isBlank() || stored.riskWeight !in 0..100) {
                        return null
                    }

                    ThreatIndicator(
                        type = recognizedType,
                        summary = stored.summary,
                        riskWeight = stored.riskWeight
                    )
                }
            }
        }

        return ThreatIndicators(indicators)
    }

    fun encodeTextList(values: List<String>): String =
        json.encodeToString(
            TextListPayload(
                version = PAYLOAD_VERSION,
                values = values
            )
        )

    fun decodeTextList(payload: String): List<String>? {
        val decoded = decode<TextListPayload>(payload)
            ?.takeIf { it.version == PAYLOAD_VERSION }
            ?: return null

        return decoded.values.takeIf { values -> values.all { it.isNotBlank() } }
    }

    private inline fun <reified T> decode(payload: String): T? =
        runCatching { json.decodeFromString<T>(payload) }.getOrNull()

    @Serializable
    private data class IndicatorPayload(
        val version: Int,
        val indicators: List<StoredIndicator>
    )

    @Serializable
    private data class StoredIndicator(
        val typeName: String,
        val summary: String,
        val riskWeight: Int
    )

    @Serializable
    private data class TextListPayload(
        val version: Int,
        val values: List<String>
    )

    private companion object {
        const val PAYLOAD_VERSION = 1
    }
}
