package com.sentrix.app.intelligence.feed

import com.sentrix.app.intelligence.local.DatabaseReadResult
import com.sentrix.app.intelligence.local.LocalPhishingDatabaseCodec
import com.sentrix.app.intelligence.local.PhishingIndicatorRecord
import com.sentrix.app.intelligence.local.PhishingRecordValidator
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID

/**
 * Persists sanitized feed synchronization metadata and integrity-verified per-provider
 * SHA-256 snapshot caches (`SXDB` v1) inside `noBackupFilesDir/threat_intel/`.
 *
 * Raw URLs, credentials, API keys, and user scan contents are never written to sync metadata or cache files.
 */
class ThreatFeedSyncStatusStore(
    private val baseDirectory: File
) {
    private val ioLock = Any()
    private val metadataFile = File(baseDirectory, METADATA_FILE_NAME)
    private val providerCacheDir = File(baseDirectory, PROVIDER_CACHE_DIR_NAME)

    private val _metadata = MutableStateFlow(readMetadataFromDisk())
    val metadata: StateFlow<FeedSyncMetadata> = _metadata.asStateFlow()

    fun currentMetadata(): FeedSyncMetadata = _metadata.value

    fun saveMetadata(newMetadata: FeedSyncMetadata) {
        synchronized(ioLock) {
            baseDirectory.mkdirs()
            val payload = JSON.encodeToString(newMetadata.toDto())
            writeAtomically(metadataFile, payload.toByteArray(Charsets.UTF_8))
            _metadata.value = newMetadata
        }
    }

    fun saveProviderCache(
        provider: PhishingFeedProvider,
        records: List<PhishingIndicatorRecord>,
        createdAtEpochMillis: Long
    ): Boolean = synchronized(ioLock) {
        if (records.isEmpty()) return@synchronized false
        val encoded = runCatching {
            LocalPhishingDatabaseCodec.encode(
                records = records,
                createdAtEpochMillis = createdAtEpochMillis,
                feedSummary = provider.sourceId,
                nowEpochMillis = createdAtEpochMillis
            )
        }.getOrNull() ?: return@synchronized false

        providerCacheDir.mkdirs()
        val target = providerCacheFile(provider)
        val written = runCatching { writeAtomically(target, encoded) }.isSuccess
        if (!written) return@synchronized false

        LocalPhishingDatabaseCodec.readAndValidate(target) is DatabaseReadResult.Success
    }

    fun loadValidActiveProviderCache(
        provider: PhishingFeedProvider,
        nowEpochMillis: Long
    ): List<PhishingIndicatorRecord>? = synchronized(ioLock) {
        val cacheFile = providerCacheFile(provider)
        val readResult = LocalPhishingDatabaseCodec.readAndValidate(cacheFile)
        val success = readResult as? DatabaseReadResult.Success ?: return@synchronized null

        val activeRecords = success.records.filter { record ->
            record.sourceId == provider.sourceId &&
                PhishingRecordValidator.isCurrentlyActive(record, nowEpochMillis)
        }
        activeRecords.takeIf { it.isNotEmpty() }
    }

    fun clearProviderCache(provider: PhishingFeedProvider): Boolean = synchronized(ioLock) {
        val cacheFile = providerCacheFile(provider)
        if (cacheFile.exists()) cacheFile.delete() else false
    }

    private fun providerCacheFile(provider: PhishingFeedProvider): File =
        File(providerCacheDir, "${provider.sourceId}.sxdb")

    private fun readMetadataFromDisk(): FeedSyncMetadata = synchronized(ioLock) {
        if (!metadataFile.exists() || !metadataFile.isFile) {
            return@synchronized FeedSyncMetadata()
        }
        return@synchronized runCatching {
            val content = metadataFile.readText(Charsets.UTF_8)
            JSON.decodeFromString<FeedSyncMetadataDto>(content).toDomain()
        }.getOrElse { FeedSyncMetadata() }
    }

    private fun writeAtomically(targetFile: File, bytes: ByteArray) {
        targetFile.parentFile?.mkdirs()
        val stagingFile = File(
            targetFile.parentFile ?: baseDirectory,
            "${targetFile.name}.tmp.${UUID.randomUUID()}"
        )
        try {
            FileOutputStream(stagingFile).use { output ->
                output.write(bytes)
                output.flush()
                runCatching { output.fd.sync() }
            }
            try {
                Files.move(
                    stagingFile.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    stagingFile.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }
        } finally {
            runCatching { stagingFile.delete() }
        }
    }

    @Serializable
    private data class ProviderSyncSnapshotDto(
        val providerId: String,
        val status: String,
        val lastAttemptEpochMillis: Long? = null,
        val lastSuccessEpochMillis: Long? = null,
        val activeRecordCount: Int = 0,
        val eTag: String? = null,
        val lastError: String? = null
    )

    @Serializable
    private data class FeedSyncMetadataDto(
        val version: Int = 1,
        val overallStatus: String,
        val lastAttemptEpochMillis: Long? = null,
        val lastSuccessEpochMillis: Long? = null,
        val totalInstalledActiveRecords: Int = 0,
        val providers: Map<String, ProviderSyncSnapshotDto> = emptyMap(),
        val lastDiagnosticMessage: String? = null
    )

    private fun FeedSyncMetadata.toDto(): FeedSyncMetadataDto = FeedSyncMetadataDto(
        version = 1,
        overallStatus = overallStatus.name,
        lastAttemptEpochMillis = lastAttemptEpochMillis,
        lastSuccessEpochMillis = lastSuccessEpochMillis,
        totalInstalledActiveRecords = totalInstalledActiveRecords,
        providers = providers.mapValues { (_, snap) ->
            ProviderSyncSnapshotDto(
                providerId = snap.providerId,
                status = snap.status.name,
                lastAttemptEpochMillis = snap.lastAttemptEpochMillis,
                lastSuccessEpochMillis = snap.lastSuccessEpochMillis,
                activeRecordCount = snap.activeRecordCount,
                eTag = snap.eTag,
                lastError = snap.lastError
            )
        },
        lastDiagnosticMessage = lastDiagnosticMessage
    )

    private fun FeedSyncMetadataDto.toDomain(): FeedSyncMetadata {
        if (version != 1) return FeedSyncMetadata()
        val parsedOverall = runCatching { OverallFeedSyncStatus.valueOf(overallStatus) }
            .getOrDefault(OverallFeedSyncStatus.NEVER_SYNCED)
        val parsedProviders = providers.mapValues { (key, dto) ->
            val parsedStatus = runCatching { ProviderSyncStatus.valueOf(dto.status) }
                .getOrDefault(ProviderSyncStatus.NEVER_SYNCED)
            ProviderSyncSnapshot(
                providerId = dto.providerId.ifBlank { key },
                status = parsedStatus,
                lastAttemptEpochMillis = dto.lastAttemptEpochMillis,
                lastSuccessEpochMillis = dto.lastSuccessEpochMillis,
                activeRecordCount = dto.activeRecordCount.coerceAtLeast(0),
                eTag = dto.eTag,
                lastError = dto.lastError
            )
        }
        return FeedSyncMetadata(
            overallStatus = parsedOverall,
            lastAttemptEpochMillis = lastAttemptEpochMillis,
            lastSuccessEpochMillis = lastSuccessEpochMillis,
            totalInstalledActiveRecords = totalInstalledActiveRecords.coerceAtLeast(0),
            providers = parsedProviders,
            lastDiagnosticMessage = lastDiagnosticMessage
        )
    }

    private companion object {
        const val METADATA_FILE_NAME = "sync_metadata.json"
        const val PROVIDER_CACHE_DIR_NAME = "provider_cache"
        val JSON = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }
    }
}
