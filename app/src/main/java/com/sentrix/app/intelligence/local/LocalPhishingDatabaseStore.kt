package com.sentrix.app.intelligence.local

import com.sentrix.app.intelligence.ThreatLookupKeys
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.UUID

sealed interface DatabaseInstallResult {
    data class Installed(
        val metadata: PhishingDatabaseMetadata,
        val activeRecordCount: Int
    ) : DatabaseInstallResult

    data class Rejected(val reason: String) : DatabaseInstallResult

    data class Failed(val reason: String) : DatabaseInstallResult
}

sealed interface LocalDatabaseLookupOutcome {
    data class Ready(val matches: List<LocalPhishingMatch>) : LocalDatabaseLookupOutcome

    data class Unavailable(
        val health: PhishingDatabaseHealth,
        val reason: String
    ) : LocalDatabaseLookupOutcome
}

/**
 * Thread-safe manager for Sentrix's isolated local phishing-intelligence database (`phishing_intel.db`).
 *
 * Security and reliability guarantees:
 * - Completely separate from `sentrix.db` (Room scan history & annotations).
 * - Validates format, schema version, SHA-256 integrity digest, and every record before activation.
 * - Uses staging files in the same directory + atomic swap (`ATOMIC_MOVE`) + `.bak` rollback so
 *   an invalid, incomplete, or failing update never replaces or corrupts a working database.
 * - Handles missing, 0-byte, empty (`recordCount = 0`), and corrupted database files gracefully.
 */
class LocalPhishingDatabaseStore(
    private val databaseFile: File,
    private val clock: () -> Long = System::currentTimeMillis,
    private val swapHook: ((stagingFile: File, targetFile: File) -> Unit)? = null
) {
    private val stateLock = Any()

    @Volatile
    private var cachedState: LoadedState? = null

    fun status(): LocalPhishingDatabaseStatus {
        val state = ensureLoaded()
        return when (state) {
            is LoadedState.Ready -> {
                val now = clock()
                val activeCount = state.countActive(now)
                val health = if (state.metadata.recordCount == 0) {
                    PhishingDatabaseHealth.EMPTY
                } else {
                    PhishingDatabaseHealth.READY
                }
                LocalPhishingDatabaseStatus(
                    health = health,
                    metadata = state.metadata,
                    activeRecordCount = activeCount
                )
            }

            is LoadedState.Unavailable -> LocalPhishingDatabaseStatus(
                health = state.health,
                metadata = null,
                activeRecordCount = 0,
                diagnosticReason = state.reason
            )
        }
    }

    fun reload(): LocalPhishingDatabaseStatus {
        synchronized(stateLock) {
            cachedState = loadFromDisk()
        }
        return status()
    }

    fun lookup(
        keys: ThreatLookupKeys,
        nowEpochMillis: Long = clock()
    ): LocalDatabaseLookupOutcome {
        return when (val state = ensureLoaded()) {
            is LoadedState.Unavailable -> LocalDatabaseLookupOutcome.Unavailable(
                health = state.health,
                reason = state.reason
            )

            is LoadedState.Ready -> {
                val match = findBestMatch(state, keys, nowEpochMillis)
                LocalDatabaseLookupOutcome.Ready(matches = listOfNotNull(match))
            }
        }
    }

    fun installRecords(
        records: List<PhishingIndicatorRecord>,
        feedSummary: String = "local-snapshot",
        createdAtEpochMillis: Long = clock()
    ): DatabaseInstallResult {
        if (createdAtEpochMillis < 0L) {
            return DatabaseInstallResult.Rejected("Created timestamp must be non-negative.")
        }
        for ((index, record) in records.withIndex()) {
            val error = PhishingRecordValidator.validateStructure(record)
            if (error != null) {
                return DatabaseInstallResult.Rejected("Rejected invalid record at index $index: $error")
            }
        }

        val encodedBytes = try {
            LocalPhishingDatabaseCodec.encode(
                records = records,
                createdAtEpochMillis = createdAtEpochMillis,
                feedSummary = feedSummary,
                nowEpochMillis = clock()
            )
        } catch (throwable: Throwable) {
            return DatabaseInstallResult.Rejected(
                throwable.message ?: "Failed to encode phishing database snapshot."
            )
        }

        return synchronized(stateLock) {
            installValidatedBytes(encodedBytes)
        }
    }

    fun installFromFile(candidateFile: File): DatabaseInstallResult {
        val candidateValidation = LocalPhishingDatabaseCodec.readAndValidate(candidateFile)
        when (candidateValidation) {
            is DatabaseReadResult.Missing -> {
                return DatabaseInstallResult.Rejected("Candidate database file does not exist.")
            }

            is DatabaseReadResult.InvalidOrCorrupted -> {
                return DatabaseInstallResult.Rejected(candidateValidation.reason)
            }

            is DatabaseReadResult.Success -> Unit
        }

        val candidateBytes = try {
            candidateFile.readBytes()
        } catch (_: Throwable) {
            return DatabaseInstallResult.Rejected("Unable to read candidate database file.")
        }

        return synchronized(stateLock) {
            installValidatedBytes(candidateBytes)
        }
    }

    fun deleteDatabase(): Boolean = synchronized(stateLock) {
        val deleted = if (databaseFile.exists()) databaseFile.delete() else false
        cachedState = LoadedState.Unavailable(
            health = PhishingDatabaseHealth.MISSING,
            reason = "Local phishing database has not been installed."
        )
        deleted
    }

    private fun installValidatedBytes(bytes: ByteArray): DatabaseInstallResult {
        val parentDir = databaseFile.parentFile
        if (parentDir != null && !parentDir.exists() && !parentDir.mkdirs()) {
            return DatabaseInstallResult.Failed("Unable to create local phishing database directory.")
        }

        val stagingFile = File(
            parentDir ?: File("."),
            "${databaseFile.name}.staging.${UUID.randomUUID()}"
        )
        val backupFile = File(
            parentDir ?: File("."),
            "${databaseFile.name}.bak"
        )
        val hadExistingDb = databaseFile.exists()

        return try {
            FileOutputStream(stagingFile).use { output ->
                output.write(bytes)
                output.flush()
                runCatching { output.fd.sync() }
            }

            val verifiedStaging = LocalPhishingDatabaseCodec.readAndValidate(stagingFile)
            if (verifiedStaging !is DatabaseReadResult.Success) {
                val reason = (verifiedStaging as? DatabaseReadResult.InvalidOrCorrupted)?.reason
                    ?: "Staging database verification failed."
                return DatabaseInstallResult.Rejected(reason)
            }

            if (hadExistingDb) {
                Files.copy(
                    databaseFile.toPath(),
                    backupFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING
                )
            }

            swapHook?.invoke(stagingFile, databaseFile)
                ?: moveWithAtomicFallback(stagingFile.toPath(), databaseFile.toPath())

            val postSwap = LocalPhishingDatabaseCodec.readAndValidate(databaseFile)
            if (postSwap !is DatabaseReadResult.Success) {
                restoreFromBackup(hadExistingDb, backupFile)
                val reason = (postSwap as? DatabaseReadResult.InvalidOrCorrupted)?.reason
                    ?: "Installed database failed post-swap integrity check."
                return DatabaseInstallResult.Rejected(reason)
            }

            val readyState = buildReadyState(postSwap.metadata, postSwap.records, clock())
            cachedState = readyState
            DatabaseInstallResult.Installed(
                metadata = postSwap.metadata,
                activeRecordCount = readyState.countActive(clock())
            )
        } catch (throwable: Throwable) {
            restoreFromBackup(hadExistingDb, backupFile)
            DatabaseInstallResult.Failed(
                throwable.message ?: "Atomic database installation failed."
            )
        } finally {
            runCatching { stagingFile.delete() }
            runCatching { backupFile.delete() }
        }
    }

    private fun ensureLoaded(): LoadedState {
        cachedState?.let { return it }
        return synchronized(stateLock) {
            cachedState ?: loadFromDisk().also { cachedState = it }
        }
    }

    private fun loadFromDisk(): LoadedState =
        when (val readResult = LocalPhishingDatabaseCodec.readAndValidate(databaseFile)) {
            is DatabaseReadResult.Missing -> LoadedState.Unavailable(
                health = PhishingDatabaseHealth.MISSING,
                reason = "Local phishing database has not been installed."
            )

            is DatabaseReadResult.InvalidOrCorrupted -> LoadedState.Unavailable(
                health = PhishingDatabaseHealth.CORRUPTED,
                reason = readResult.reason
            )

            is DatabaseReadResult.Success -> buildReadyState(
                metadata = readResult.metadata,
                records = readResult.records,
                nowEpochMillis = clock()
            )
        }

    private fun buildReadyState(
        metadata: PhishingDatabaseMetadata,
        records: List<PhishingIndicatorRecord>,
        nowEpochMillis: Long
    ): LoadedState.Ready {
        val deduplicated = PhishingRecordValidator.deduplicate(records, nowEpochMillis)
        val exactUrlIndex = HashMap<String, PhishingIndicatorRecord>()
        val hostIndex = HashMap<String, PhishingIndicatorRecord>()
        val domainIndex = HashMap<String, PhishingIndicatorRecord>()

        for (record in deduplicated) {
            when (record.scope) {
                PhishingMatchScope.EXACT_URL -> exactUrlIndex[record.lookupKeySha256] = record
                PhishingMatchScope.HOSTNAME -> hostIndex[record.lookupKeySha256] = record
                PhishingMatchScope.REGISTRABLE_DOMAIN -> domainIndex[record.lookupKeySha256] = record
            }
        }

        return LoadedState.Ready(
            metadata = metadata,
            exactUrlIndex = exactUrlIndex,
            hostIndex = hostIndex,
            domainIndex = domainIndex
        )
    }

    private fun findBestMatch(
        state: LoadedState.Ready,
        keys: ThreatLookupKeys,
        nowEpochMillis: Long
    ): LocalPhishingMatch? {
        val exactMatch = state.exactUrlIndex[keys.urlSha256]
            ?.takeIf { PhishingRecordValidator.isCurrentlyActive(it, nowEpochMillis) }
        if (exactMatch != null) {
            return LocalPhishingMatch(scope = PhishingMatchScope.EXACT_URL, record = exactMatch)
        }

        val hostMatch = state.hostIndex[keys.hostSha256]
            ?.takeIf { PhishingRecordValidator.isCurrentlyActive(it, nowEpochMillis) }
        if (hostMatch != null) {
            return LocalPhishingMatch(scope = PhishingMatchScope.HOSTNAME, record = hostMatch)
        }

        val domainHash = keys.registrableDomainSha256 ?: return null
        val domainMatch = state.domainIndex[domainHash]
            ?.takeIf { PhishingRecordValidator.isCurrentlyActive(it, nowEpochMillis) }
        if (domainMatch != null) {
            return LocalPhishingMatch(
                scope = PhishingMatchScope.REGISTRABLE_DOMAIN,
                record = domainMatch
            )
        }

        return null
    }

    private fun moveWithAtomicFallback(source: Path, target: Path) {
        try {
            Files.move(
                source,
                target,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun restoreFromBackup(hadExistingDb: Boolean, backupFile: File) {
        if (hadExistingDb && backupFile.exists()) {
            runCatching {
                moveWithAtomicFallback(backupFile.toPath(), databaseFile.toPath())
            }
        } else if (!hadExistingDb && databaseFile.exists()) {
            runCatching { databaseFile.delete() }
        }
    }

    private sealed interface LoadedState {
        data class Ready(
            val metadata: PhishingDatabaseMetadata,
            val exactUrlIndex: Map<String, PhishingIndicatorRecord>,
            val hostIndex: Map<String, PhishingIndicatorRecord>,
            val domainIndex: Map<String, PhishingIndicatorRecord>
        ) : LoadedState {
            fun countActive(nowEpochMillis: Long): Int =
                exactUrlIndex.values.count { PhishingRecordValidator.isCurrentlyActive(it, nowEpochMillis) } +
                    hostIndex.values.count { PhishingRecordValidator.isCurrentlyActive(it, nowEpochMillis) } +
                    domainIndex.values.count { PhishingRecordValidator.isCurrentlyActive(it, nowEpochMillis) }
        }

        data class Unavailable(
            val health: PhishingDatabaseHealth,
            val reason: String
        ) : LoadedState
    }
}
