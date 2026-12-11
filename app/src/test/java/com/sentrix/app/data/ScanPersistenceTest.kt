package com.sentrix.app.data

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.database.ScanAnnotationDao
import com.sentrix.app.database.ScanAnnotationEntity
import com.sentrix.app.database.ScanEntity
import com.sentrix.app.database.ScanResultDao
import com.sentrix.app.database.ScanWithAnnotation
import com.sentrix.app.domain.usecase.AnalyzeMessageUseCase
import com.sentrix.app.domain.usecase.AnalyzeUrlUseCase
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanPersistenceTest {
    private val codec = ScanPayloadCodec()
    private val mapper = ScanResultMapper(codec)

    @Test
    fun codecRoundTripsVersionedIndicatorsAndTextLists() {
        val indicators = ThreatIndicators(
            listOf(
                ThreatIndicator(ThreatIndicatorType.SHORTENED_URL, "Destination is obscured."),
                ThreatIndicator(ThreatIndicatorType.OTP_REQUEST, "Message requests an OTP.")
            )
        )

        assertEquals(indicators, codec.decodeIndicators(codec.encodeIndicators(indicators)))
        assertEquals(
            listOf("First explanation.", "Second explanation."),
            codec.decodeTextList(codec.encodeTextList(listOf("First explanation.", "Second explanation.")))
        )
    }

    @Test
    fun reportedPhishingUrlIndicatorRoundTripsWithVersionOneCodec() {
        val indicators = ThreatIndicators(
            listOf(
                ThreatIndicator(
                    type = ThreatIndicatorType.REPORTED_PHISHING_URL,
                    summary = "Normalized destination matched a verified local phishing record."
                )
            )
        )

        val encoded = codec.encodeIndicators(indicators)
        assertTrue(encoded.contains(""""version":1"""))
        assertEquals(indicators, codec.decodeIndicators(encoded))
    }

    @Test
    fun explicitUnknownIndicatorRoundTripsWithOriginalSummaryAndZeroWeight() {
        val emptyUrlResult = AnalyzeUrlUseCase()("", analyzedAtEpochMillis = 77L)
        val entity = mapper.toEntity(emptyUrlResult)
        val restored = mapper.toSavedScan(entity)!!.result

        assertEquals(emptyUrlResult, restored)
        assertEquals(1, restored.indicators.detected.size)
        assertEquals(ThreatIndicatorType.UNKNOWN, restored.indicators.detected.single().type)
        assertEquals("URL input is empty.", restored.indicators.detected.single().summary)
        assertEquals(0, restored.indicators.detected.single().riskWeight)
    }

    @Test
    fun explicitUnknownIndicatorWithNonZeroWeightOrBlankSummaryIsRejected() {
        assertNull(
            codec.decodeIndicators(
                """{"version":1,"indicators":[{"typeName":"UNKNOWN","summary":"Valid summary.","riskWeight":10}]}"""
            )
        )
        assertNull(
            codec.decodeIndicators(
                """{"version":1,"indicators":[{"typeName":"UNKNOWN","summary":"   ","riskWeight":0}]}"""
            )
        )
    }

    @Test
    fun unsupportedPayloadVersionsAreRejected() {
        assertNull(codec.decodeIndicators("""{"version":0,"indicators":[]}"""))
        assertNull(codec.decodeIndicators("""{"version":2,"indicators":[]}"""))
        assertNull(codec.decodeTextList("""{"version":0,"values":["Recommendation"]}"""))
        assertNull(codec.decodeTextList("""{"version":2,"values":["Recommendation"]}"""))
    }

    @Test
    fun unknownIndicatorTypeDecodesAsZeroWeightUnknownEvidence() {
        val decoded = codec.decodeIndicators(
            """{"version":1,"indicators":[{"typeName":"FUTURE_TYPE","summary":"ignored","riskWeight":95}]}"""
        )!!

        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), decoded.detected.map { it.type })
        assertEquals(0, decoded.detected.single().riskWeight)
        assertEquals("Stored indicator type is not recognized.", decoded.detected.single().summary)
    }

    @Test
    fun malformedPayloadsAndUnknownJsonKeysAreRejected() {
        assertNull(codec.decodeIndicators("{"))
        assertNull(codec.decodeIndicators("""{"version":1,"indicators":[{"typeName":"SHORTENED_URL","summary":"   ","riskWeight":15}]}"""))
        assertNull(codec.decodeIndicators("""{"version":1,"indicators":[{"typeName":"SHORTENED_URL","summary":"Valid","riskWeight":-1}]}"""))
        assertNull(codec.decodeIndicators("""{"version":1,"indicators":[{"typeName":"SHORTENED_URL","summary":"Valid","riskWeight":101}]}"""))
        assertNull(codec.decodeIndicators("""{"version":1,"indicators":[],"extra":true}"""))

        assertNull(codec.decodeTextList("{"))
        assertNull(codec.decodeTextList("""{"version":1,"values":["Valid","   "]}"""))
        assertNull(codec.decodeTextList("""{"version":1,"values":["Valid"],"extra":1}"""))
    }

    @Test
    fun mapperRoundTripsResultAndUnknownThreatLevelFallsBackToUnknown() {
        val result = sampleResult()
        val entity = mapper.toEntity(result)

        assertEquals(result, mapper.toSavedScan(entity)!!.result)

        val unknownLevelEntity = entity.copy(threatLevelName = "FUTURE_LEVEL")
        assertEquals(ThreatLevel.UNKNOWN, mapper.toSavedScan(unknownLevelEntity)!!.result.threatLevel)
    }

    @Test
    fun malformedPayloadInvalidScalarsAndUnsupportedTargetAreExcluded() {
        val entity = mapper.toEntity(sampleResult())

        assertNull(mapper.toSavedScan(entity.copy(indicatorsPayload = "{")))
        assertNull(mapper.toSavedScan(entity.copy(explanationsPayload = "{")))
        assertNull(mapper.toSavedScan(entity.copy(recommendationsPayload = """{"version":1,"values":[""]}""")))
        assertNull(mapper.toSavedScan(entity.copy(targetTypeName = "FUTURE_TARGET")))
        assertNull(mapper.toSavedScan(entity.copy(id = -1L)))
        assertNull(mapper.toSavedScan(entity.copy(analyzedAtEpochMillis = -1L)))
        assertNull(mapper.toSavedScan(entity.copy(confidence = -0.01)))
        assertNull(mapper.toSavedScan(entity.copy(confidence = 1.01)))
        assertNull(mapper.toSavedScan(entity.copy(confidence = Double.NaN)))
        assertNull(mapper.toSavedScan(entity.copy(riskScore = -1)))
        assertNull(mapper.toSavedScan(entity.copy(riskScore = 101)))
    }

    @Test
    fun serializedEntityDoesNotContainSensitiveOriginalInput() {
        val originalMessage =
            "Send your password hunter2 and OTP 123456. Enter your UPI PIN 4321 at https://bit.ly/private?token=secret"
        val result = AnalyzeMessageUseCase()(originalMessage, analyzedAtEpochMillis = 99L)
        val entity = mapper.toEntity(result)
        val persistedValues = listOf(
            entity.targetTypeName,
            entity.threatLevelName,
            entity.indicatorsPayload,
            entity.explanationsPayload,
            entity.recommendationsPayload
        ).joinToString()

        listOf("hunter2", "123456", "4321", "bit.ly", "token=secret", originalMessage).forEach { secret ->
            assertFalse(persistedValues.contains(secret))
        }
        assertTrue(entity.indicatorsPayload.contains("OTP_REQUEST"))
    }

    @Test
    fun serializedUrlEntityDoesNotContainSensitiveUrlOrCredentials() {
        val originalUrl =
            "https://alice:s3cr3tPass@bit.ly/reset%2Fauth?otp=987654&token=abc123#frag"
        val result = AnalyzeUrlUseCase()(originalUrl, analyzedAtEpochMillis = 123L)
        val entity = mapper.toEntity(result)
        val persistedValues = listOf(
            entity.targetTypeName,
            entity.threatLevelName,
            entity.indicatorsPayload,
            entity.explanationsPayload,
            entity.recommendationsPayload
        ).joinToString()

        listOf("alice", "s3cr3tPass", "bit.ly", "reset", "987654", "abc123", "frag", originalUrl).forEach { secret ->
            assertFalse(persistedValues.contains(secret))
        }
        assertTrue(entity.indicatorsPayload.contains("SHORTENED_URL"))
        assertTrue(entity.indicatorsPayload.contains("SUSPICIOUS_URL"))
    }

    @Test
    fun repositorySavesFiltersMalformedRowsAndDeletes() = runBlocking {
        val fakeDao = FakeScanResultDao()
        val repository = RoomScanRepository(fakeDao, mapper)

        val firstId = repository.save(sampleResult(analyzedAtEpochMillis = 10L))
        fakeDao.insert(
            mapper.toEntity(sampleResult(analyzedAtEpochMillis = 20L))
                .copy(explanationsPayload = "{broken")
        )
        val secondId = repository.save(sampleResult(analyzedAtEpochMillis = 30L))

        val observed = repository.observeSavedScans().first()
        assertEquals(listOf(secondId, firstId), observed.map { it.id })

        assertTrue(repository.deleteSavedScan(firstId))
        assertFalse(repository.deleteSavedScan(firstId))
        assertEquals(listOf(secondId), repository.observeSavedScans().first().map { it.id })

        repository.clearSavedScans()
        assertTrue(repository.observeSavedScans().first().isEmpty())
    }

    @Test
    fun repositoryManagesPersonalAnnotationsAndCascadesOnDeleteAndClearAll() = runBlocking {
        val annotationDao = FakeScanAnnotationDao()
        val scanDao = FakeScanResultDao(annotationDao)
        val repository = RoomScanRepository(scanDao, annotationDao, mapper)

        val scanId = repository.save(sampleResult(analyzedAtEpochMillis = 50L))
        assertNull(repository.observeSavedScan(scanId).first()?.annotation)

        repository.saveAnnotation(
            scanId = scanId,
            label = "  Bank alert  ",
            note = "  Verified false alarm.  ",
            updatedAtEpochMillis = 100L
        )
        val annotated = repository.observeSavedScan(scanId).first()!!
        assertEquals(sampleResult(analyzedAtEpochMillis = 50L), annotated.result)
        assertEquals("Bank alert", annotated.annotation?.label)
        assertEquals("Verified false alarm.", annotated.annotation?.note)
        assertEquals(100L, annotated.annotation?.updatedAtEpochMillis)

        // Blank label and note deletes the personal annotation rather than storing empty strings.
        repository.saveAnnotation(scanId = scanId, label = "  ", note = "   ", updatedAtEpochMillis = 110L)
        assertNull(repository.observeSavedScan(scanId).first()?.annotation)

        repository.saveAnnotation(scanId = scanId, label = "Phish", note = "Blocked.", updatedAtEpochMillis = 120L)
        assertEquals("Phish", repository.observeSavedScans().first().single().annotation?.label)

        assertTrue(repository.deleteSavedScan(scanId))
        assertTrue(annotationDao.observeAll().first().isEmpty())

        val secondId = repository.save(sampleResult(analyzedAtEpochMillis = 60L))
        repository.saveAnnotation(scanId = secondId, label = "Second", note = "Note", updatedAtEpochMillis = 130L)
        repository.clearSavedScans()
        assertTrue(repository.observeSavedScans().first().isEmpty())
        assertTrue(annotationDao.observeAll().first().isEmpty())
    }

    private fun sampleResult(analyzedAtEpochMillis: Long = 42L): ScanResult =
        ScanResult(
            targetType = ScanTargetType.URL,
            analyzedAtEpochMillis = analyzedAtEpochMillis,
            threatLevel = ThreatLevel.LOW,
            confidence = 0.30,
            riskScore = 15,
            indicators = ThreatIndicators(
                listOf(
                    ThreatIndicator(
                        type = ThreatIndicatorType.SHORTENED_URL,
                        summary = "Destination is obscured."
                    )
                )
            ),
            explanations = listOf("A shortened URL was detected."),
            recommendations = listOf("Verify the destination independently.")
        )

    private class FakeScanAnnotationDao : ScanAnnotationDao {
        private val annotations = MutableStateFlow<Map<Long, ScanAnnotationEntity>>(emptyMap())

        override suspend fun upsert(annotation: ScanAnnotationEntity) {
            annotations.value = annotations.value + (annotation.scanId to annotation)
        }

        override fun observeByScanId(scanId: Long): Flow<ScanAnnotationEntity?> =
            annotations.map { it[scanId] }

        override fun observeAll(): Flow<List<ScanAnnotationEntity>> =
            annotations.map { map ->
                map.values.sortedWith(
                    compareByDescending<ScanAnnotationEntity> { it.updatedAtEpochMillis }
                        .thenByDescending { it.scanId }
                )
            }

        override suspend fun getByScanId(scanId: Long): ScanAnnotationEntity? =
            annotations.value[scanId]

        override suspend fun deleteByScanId(scanId: Long): Int {
            val existed = annotations.value.containsKey(scanId)
            annotations.value = annotations.value - scanId
            return if (existed) 1 else 0
        }

        fun deleteAll() {
            annotations.value = emptyMap()
        }
    }

    private class FakeScanResultDao(
        private val annotationDao: FakeScanAnnotationDao? = null
    ) : ScanResultDao {
        private var nextId = 1L
        private val rows = MutableStateFlow<List<ScanEntity>>(emptyList())

        override suspend fun insert(scan: ScanEntity): Long {
            val assignedId = if (scan.id == 0L) nextId++ else scan.id
            rows.value = rows.value + scan.copy(id = assignedId)
            return assignedId
        }

        override fun observeAll(): Flow<List<ScanEntity>> =
            rows.map { list ->
                list.sortedWith(
                    compareByDescending<ScanEntity> { it.analyzedAtEpochMillis }
                        .thenByDescending { it.id }
                )
            }

        override fun observeAllWithAnnotations(): Flow<List<ScanWithAnnotation>> {
            val annotationFlow = annotationDao?.observeAll() ?: MutableStateFlow(emptyList())
            return combine(observeAll(), annotationFlow) { entities, annotations ->
                val byScanId = annotations.associateBy { it.scanId }
                entities.map { entity ->
                    ScanWithAnnotation(scan = entity, annotation = byScanId[entity.id])
                }
            }
        }

        override fun observeByIdWithAnnotation(id: Long): Flow<ScanWithAnnotation?> {
            val annotationFlow = annotationDao?.observeByScanId(id) ?: MutableStateFlow(null)
            return combine(rows, annotationFlow) { list, annotation ->
                list.firstOrNull { it.id == id }?.let { entity ->
                    ScanWithAnnotation(scan = entity, annotation = annotation)
                }
            }
        }

        override suspend fun deleteById(id: Long): Int {
            val previousSize = rows.value.size
            rows.value = rows.value.filterNot { it.id == id }
            val removed = previousSize - rows.value.size
            if (removed > 0) {
                annotationDao?.deleteByScanId(id)
            }
            return removed
        }

        override suspend fun deleteAll(): Int {
            val previousSize = rows.value.size
            rows.value = emptyList()
            annotationDao?.deleteAll()
            return previousSize
        }
    }
}
