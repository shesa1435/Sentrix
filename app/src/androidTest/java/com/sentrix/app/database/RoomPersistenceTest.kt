package com.sentrix.app.database

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.room.Room
import androidx.room.testing.MigrationTestHelper
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicators
import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.data.RoomScanRepository
import com.sentrix.app.data.SavedScan
import com.sentrix.app.data.ScanResult
import com.sentrix.app.data.ScanResultMapper
import com.sentrix.app.data.ScanTargetType
import com.sentrix.app.data.ThreatLevel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class RoomPersistenceTest {
    @get:Rule
    val migrationHelper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        SentrixDatabase::class.java
    )

    private lateinit var context: Context
    private lateinit var database: SentrixDatabase
    private lateinit var dao: ScanResultDao
    private lateinit var annotationDao: ScanAnnotationDao

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        database = Room.inMemoryDatabaseBuilder(context, SentrixDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        dao = database.scanResultDao()
        annotationDao = database.scanAnnotationDao()
    }

    @After
    fun tearDown() {
        database.close()
        context.deleteDatabase(MIGRATION_TEST_DB)
    }

    @Test
    fun daoInsertsObservesOrdersAndDeletesRows() = runTest {
        val olderId = dao.insert(entity(timestamp = 10L))
        val newerId = dao.insert(entity(timestamp = 20L))

        val ordered = dao.observeAll().first()
        assertEquals(listOf(newerId, olderId), ordered.map { it.id })

        assertEquals(1, dao.deleteById(newerId))
        assertEquals(listOf(olderId), dao.observeAll().first().map { it.id })

        assertEquals(1, dao.deleteAll())
        assertTrue(dao.observeAll().first().isEmpty())
    }

    @Test
    fun daoOrdersSameTimestampRowsByIdDescending() = runTest {
        val firstId = dao.insert(entity(timestamp = 50L))
        val secondId = dao.insert(entity(timestamp = 50L))
        val thirdId = dao.insert(entity(timestamp = 50L))

        val orderedIds = dao.observeAll().first().map { it.id }
        assertEquals(listOf(thirdId, secondId, firstId), orderedIds)
    }

    @Test
    fun repositorySavesObservesAndClearsExplicitlySavedResults() = runTest {
        val repository = RoomScanRepository(dao, ScanResultMapper())
        val savedId = repository.save(result(timestamp = 30L))

        val savedScans = repository.observeSavedScans().first()
        assertEquals(1, savedScans.size)
        assertEquals(savedId, savedScans.single().id)
        assertEquals(ThreatLevel.LOW, savedScans.single().result.threatLevel)
        assertEquals(30L, savedScans.single().result.analyzedAtEpochMillis)

        assertTrue(repository.deleteSavedScan(savedId))
        assertTrue(repository.observeSavedScans().first().isEmpty())
        assertFalse(repository.deleteSavedScan(savedId))

        repository.save(result(timestamp = 40L))
        repository.clearSavedScans()
        assertTrue(repository.observeSavedScans().first().isEmpty())
    }

    @Test
    fun repositoryObserveSavedScansEmitsUpdatesOnInsertsAndDeletions() = runTest {
        val repository = RoomScanRepository(dao, ScanResultMapper())
        val emissions = Channel<List<SavedScan>>(Channel.UNLIMITED)
        val collectJob = backgroundScope.launch {
            repository.observeSavedScans().collect { emissions.send(it) }
        }

        assertEquals(emptyList<Long>(), emissions.receive().map { it.id })

        val firstId = repository.save(result(timestamp = 10L))
        assertEquals(listOf(firstId), emissions.receive().map { it.id })

        val secondId = repository.save(result(timestamp = 20L))
        assertEquals(listOf(secondId, firstId), emissions.receive().map { it.id })

        assertTrue(repository.deleteSavedScan(firstId))
        assertEquals(listOf(secondId), emissions.receive().map { it.id })

        repository.clearSavedScans()
        assertEquals(emptyList<Long>(), emissions.receive().map { it.id })

        collectJob.cancel()
    }

    @Test
    fun repositoryExcludesCorruptedRowsWhilePreservingValidRows() = runTest {
        val mapper = ScanResultMapper()
        val repository = RoomScanRepository(dao, mapper)

        val firstValidId = repository.save(result(timestamp = 10L))
        dao.insert(entity(timestamp = 15L).copy(indicatorsPayload = "{corrupted"))
        dao.insert(entity(timestamp = 16L).copy(explanationsPayload = "{corrupted"))
        dao.insert(entity(timestamp = 17L).copy(targetTypeName = "UNKNOWN_TARGET"))
        val secondValidId = repository.save(result(timestamp = 20L))

        val observed = repository.observeSavedScans().first()
        assertEquals(listOf(secondValidId, firstValidId), observed.map { it.id })
    }

    @Test
    fun migration1To2PreservesExistingScansAndIds() = runTest {
        val mapper = ScanResultMapper()
        val olderEntity = mapper.toEntity(result(timestamp = 100L))
        val newerEntity = mapper.toEntity(result(timestamp = 200L))

        migrationHelper.createDatabase(MIGRATION_TEST_DB, 1).apply {
            insert(
                "scan_history",
                SQLiteDatabase.CONFLICT_ABORT,
                contentValuesFor(id = 10L, entity = olderEntity)
            )
            insert(
                "scan_history",
                SQLiteDatabase.CONFLICT_ABORT,
                contentValuesFor(id = 25L, entity = newerEntity)
            )
            close()
        }

        migrationHelper.runMigrationsAndValidate(
            MIGRATION_TEST_DB,
            2,
            true,
            SentrixDatabase.MIGRATION_1_2
        ).close()

        val migratedDb = Room.databaseBuilder(
            context,
            SentrixDatabase::class.java,
            MIGRATION_TEST_DB
        )
            .addMigrations(SentrixDatabase.MIGRATION_1_2)
            .allowMainThreadQueries()
            .build()

        try {
            val migratedScans = migratedDb.scanResultDao().observeAllWithAnnotations().first()
            assertEquals(listOf(25L, 10L), migratedScans.map { it.scan.id })
            assertNull(migratedScans[0].annotation)
            assertNull(migratedScans[1].annotation)
            assertEquals(
                result(timestamp = 200L),
                mapper.toSavedScan(migratedScans[0].scan)!!.result
            )
            assertEquals(
                result(timestamp = 100L),
                mapper.toSavedScan(migratedScans[1].scan)!!.result
            )

            migratedDb.scanAnnotationDao().upsert(
                ScanAnnotationEntity(
                    scanId = 10L,
                    label = "Migrated scan",
                    note = "Attached after v2 migration.",
                    updatedAtEpochMillis = 300L
                )
            )
            val updated = migratedDb.scanResultDao().observeByIdWithAnnotation(10L).first()!!
            assertEquals("Migrated scan", updated.annotation?.label)
        } finally {
            migratedDb.close()
        }
    }

    @Test
    fun annotationDaoCreatesUpdatesObservesAndDeletesAnnotation() = runTest {
        val scanId = dao.insert(entity(timestamp = 10L))
        assertNull(annotationDao.observeByScanId(scanId).first())

        val initial = ScanAnnotationEntity(
            scanId = scanId,
            label = "Suspicious SMS",
            note = "Received from unknown sender.",
            updatedAtEpochMillis = 100L
        )
        annotationDao.upsert(initial)

        assertEquals(initial, annotationDao.observeByScanId(scanId).first())
        val initialPair = dao.observeByIdWithAnnotation(scanId).first()!!
        assertEquals(initial, initialPair.annotation)

        val updated = initial.copy(
            label = "Confirmed Phishing",
            note = "Blocked number.",
            updatedAtEpochMillis = 200L
        )
        annotationDao.upsert(updated)

        assertEquals(updated, annotationDao.getByScanId(scanId))
        assertEquals(1, annotationDao.observeAll().first().size)
        assertEquals(updated, dao.observeAllWithAnnotations().first().single().annotation)

        assertEquals(1, annotationDao.deleteByScanId(scanId))
        assertNull(annotationDao.observeByScanId(scanId).first())
    }

    @Test
    fun deletingScanCascadesToAnnotation() = runTest {
        val firstScanId = dao.insert(entity(timestamp = 10L))
        val secondScanId = dao.insert(entity(timestamp = 20L))

        annotationDao.upsert(
            ScanAnnotationEntity(
                scanId = firstScanId,
                label = "First label",
                note = "First note",
                updatedAtEpochMillis = 100L
            )
        )
        annotationDao.upsert(
            ScanAnnotationEntity(
                scanId = secondScanId,
                label = "Second label",
                note = "Second note",
                updatedAtEpochMillis = 200L
            )
        )

        assertEquals(1, dao.deleteById(firstScanId))
        assertNull(annotationDao.getByScanId(firstScanId))
        assertEquals("Second label", annotationDao.getByScanId(secondScanId)?.label)
        assertEquals(listOf(secondScanId), dao.observeAll().first().map { it.id })
    }

    @Test
    fun clearAllRemovesBothScansAndAnnotations() = runTest {
        val firstScanId = dao.insert(entity(timestamp = 10L))
        val secondScanId = dao.insert(entity(timestamp = 20L))

        annotationDao.upsert(
            ScanAnnotationEntity(
                scanId = firstScanId,
                label = "Label 1",
                note = "Note 1",
                updatedAtEpochMillis = 100L
            )
        )
        annotationDao.upsert(
            ScanAnnotationEntity(
                scanId = secondScanId,
                label = "Label 2",
                note = "Note 2",
                updatedAtEpochMillis = 200L
            )
        )

        assertEquals(2, dao.deleteAll())
        assertTrue(dao.observeAll().first().isEmpty())
        assertTrue(annotationDao.observeAll().first().isEmpty())
    }

    @Test
    fun repositoryObservesScansWithAnnotationsUpdatesAndDeletes() = runTest {
        val repository = RoomScanRepository(dao, annotationDao, ScanResultMapper())
        val firstId = repository.save(result(timestamp = 10L))
        val secondId = repository.save(result(timestamp = 20L))

        repository.saveAnnotation(
            scanId = firstId,
            label = "  Known vendor  ",
            note = "  Verified internally.  ",
            updatedAtEpochMillis = 50L
        )
        val initialList = repository.observeSavedScans().first()
        assertEquals(listOf(secondId, firstId), initialList.map { it.id })
        assertNull(initialList[0].annotation)
        assertEquals("Known vendor", initialList[1].annotation?.label)

        repository.saveAnnotation(
            scanId = firstId,
            label = "False positive",
            note = "Updated note.",
            updatedAtEpochMillis = 60L
        )
        val singleObserved = repository.observeSavedScan(firstId).first()!!
        assertEquals("False positive", singleObserved.annotation?.label)
        assertEquals("Updated note.", singleObserved.annotation?.note)

        assertTrue(repository.deleteAnnotation(firstId))
        assertNull(repository.observeSavedScan(firstId).first()?.annotation)

        repository.saveAnnotation(
            scanId = secondId,
            label = "Scam",
            note = "Reported",
            updatedAtEpochMillis = 70L
        )
        assertTrue(repository.deleteSavedScan(secondId))
        assertNull(annotationDao.getByScanId(secondId))

        repository.clearSavedScans()
        assertTrue(repository.observeSavedScans().first().isEmpty())
        assertTrue(annotationDao.observeAll().first().isEmpty())
    }

    private fun contentValuesFor(id: Long, entity: ScanEntity): ContentValues =
        ContentValues().apply {
            put("id", id)
            put("targetTypeName", entity.targetTypeName)
            put("analyzedAtEpochMillis", entity.analyzedAtEpochMillis)
            put("threatLevelName", entity.threatLevelName)
            put("confidence", entity.confidence)
            put("riskScore", entity.riskScore)
            put("indicatorsPayload", entity.indicatorsPayload)
            put("explanationsPayload", entity.explanationsPayload)
            put("recommendationsPayload", entity.recommendationsPayload)
        }

    private fun entity(timestamp: Long): ScanEntity =
        ScanResultMapper().toEntity(result(timestamp))

    private fun result(timestamp: Long): ScanResult =
        ScanResult(
            targetType = ScanTargetType.URL,
            analyzedAtEpochMillis = timestamp,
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

    private companion object {
        const val MIGRATION_TEST_DB = "sentrix-migration-test.db"
    }
}
