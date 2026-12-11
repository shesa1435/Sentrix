package com.sentrix.app.intelligence.safebrowsing

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.UUID

sealed interface PrefixCacheLookup {
    data object Miss : PrefixCacheLookup
    data class Hit(
        val fetchedAtEpochMillis: Long,
        val expiresAtEpochMillis: Long,
        val fullHashes: List<FullHashMatch>
    ) : PrefixCacheLookup
}

data class StoredHashList(
    val listName: GoogleSafeBrowsingHashListName,
    val versionBytes: ByteArray,
    val sortedHashes: List<ByteArray>,
    val sha256Checksum: ByteArray
) {
    fun contains(targetHash: ByteArray): Boolean {
        if (targetHash.size != listName.hashLengthBytes || sortedHashes.isEmpty()) {
            return false
        }
        var low = 0
        var high = sortedHashes.lastIndex
        while (low <= high) {
            val mid = (low + high) ushr 1
            val cmp = GoogleSafeBrowsingRiceDecoder.UNSIGNED_BYTE_ARRAY_COMPARATOR
                .compare(sortedHashes[mid], targetHash)
            when {
                cmp < 0 -> low = mid + 1
                cmp > 0 -> high = mid - 1
                else -> return true
            }
        }
        return false
    }
}

/**
 * Isolated persistent storage for Google Safe Browsing v5 Real-Time Mode inside
 * `noBackupFilesDir/google_safe_browsing/`.
 *
 * Isolation & privacy invariants:
 * - Completely separate from `sentrix.db` (Room) and `threat_intel/phishing_intel.db`.
 * - Never persists API keys, raw submitted URLs, canonical URLs, or user scan inputs.
 * - Enforces Google Safe Browsing v5 cache expiration and the 30-minute freshness limit
 *   for treating positive matches as unsafe.
 */
class GoogleSafeBrowsingStore(
    private val baseDirectory: File,
    private val config: GoogleSafeBrowsingConfig = GoogleSafeBrowsingConfig()
) {
    private val ioLock = Any()
    private val settingsFile = File(baseDirectory, SETTINGS_FILE_NAME)
    private val cacheFile = File(baseDirectory, CACHE_FILE_NAME)
    private val hashListsDir = File(baseDirectory, HASH_LISTS_DIR_NAME)

    private var cachedPrefixMap: MutableMap<String, CachedPrefixEntryDto> = readPrefixCacheFromDisk()
    private val loadedHashLists: MutableMap<GoogleSafeBrowsingHashListName, StoredHashList> =
        readAllHashListsFromDisk()

    private val _status = MutableStateFlow(readStatusFromDisk())
    val status: StateFlow<GoogleSafeBrowsingStatusSnapshot> = _status.asStateFlow()

    fun currentStatus(): GoogleSafeBrowsingStatusSnapshot = _status.value

    fun setUserEnabled(enabled: Boolean) {
        synchronized(ioLock) {
            val updated = _status.value.copy(
                enabledByUser = enabled,
                apiKeyConfigured = config.isApiKeyConfigured,
                lastErrorSummary = if (!enabled) null else _status.value.lastErrorSummary
            )
            persistStatusLocked(updated)
        }
    }

    fun recordLookupOutcome(
        outcome: GoogleSafeBrowsingLastCheckOutcome,
        checkedAtEpochMillis: Long,
        errorSummary: String? = null
    ) {
        synchronized(ioLock) {
            val updated = _status.value.copy(
                apiKeyConfigured = config.isApiKeyConfigured,
                lastLookupEpochMillis = checkedAtEpochMillis,
                lastCheckOutcome = outcome,
                lastErrorSummary = errorSummary
            )
            persistStatusLocked(updated)
        }
    }

    fun recordHashListSyncOutcome(
        syncedAtEpochMillis: Long,
        nextAllowedSyncEpochMillis: Long,
        errorSummary: String? = null
    ) {
        synchronized(ioLock) {
            val counts = computeListStatsLocked()
            val updated = _status.value.copy(
                apiKeyConfigured = config.isApiKeyConfigured,
                localHashListsSynced = counts.allRequiredListsPresent,
                globalCacheEntriesCount = counts.globalCacheEntries,
                threatListEntriesCount = counts.threatListEntries,
                lastHashListSyncEpochMillis = syncedAtEpochMillis,
                nextAllowedHashListSyncEpochMillis = nextAllowedSyncEpochMillis,
                lastErrorSummary = errorSummary
            )
            persistStatusLocked(updated)
        }
    }

    fun lookupPrefix(prefixHex: String, nowEpochMillis: Long): PrefixCacheLookup = synchronized(ioLock) {
        val entry = cachedPrefixMap[prefixHex] ?: return@synchronized PrefixCacheLookup.Miss
        if (nowEpochMillis > entry.expiresAtEpochMillis) {
            cachedPrefixMap.remove(prefixHex)
            persistPrefixCacheLocked()
            return@synchronized PrefixCacheLookup.Miss
        }
        if (entry.fullHashes.isNotEmpty() &&
            (nowEpochMillis - entry.fetchedAtEpochMillis) > GoogleSafeBrowsingConstants.MAX_UNSAFE_FRESHNESS_MILLIS
        ) {
            // Safe Browsing ToS freshness constraint: never treat stale (>30m) matches as unsafe.
            cachedPrefixMap.remove(prefixHex)
            persistPrefixCacheLocked()
            return@synchronized PrefixCacheLookup.Miss
        }
        PrefixCacheLookup.Hit(
            fetchedAtEpochMillis = entry.fetchedAtEpochMillis,
            expiresAtEpochMillis = entry.expiresAtEpochMillis,
            fullHashes = entry.fullHashes
        )
    }

    fun putPrefixSearchResult(
        queriedPrefixesHex: List<String>,
        result: SearchHashesResult,
        nowEpochMillis: Long
    ) {
        if (queriedPrefixesHex.isEmpty()) return
        synchronized(ioLock) {
            val boundedDuration = if (result.fullHashes.isEmpty()) {
                result.cacheDurationMillis.coerceIn(
                    0L,
                    GoogleSafeBrowsingConstants.MAX_CACHE_EXTENSION_EMPTY_MILLIS
                )
            } else {
                // Positive matches MUST NEVER be extended past server-provided cacheDuration.
                result.cacheDurationMillis.coerceAtLeast(0L)
            }
            val expiresAt = nowEpochMillis + boundedDuration

            queriedPrefixesHex.distinct().forEach { prefixHex ->
                val matchingForPrefix = result.fullHashes.filter { fullHash ->
                    fullHash.fullHashHex.startsWith(prefixHex, ignoreCase = true)
                }
                cachedPrefixMap[prefixHex] = CachedPrefixEntryDto(
                    fetchedAtEpochMillis = nowEpochMillis,
                    expiresAtEpochMillis = expiresAt,
                    fullHashes = matchingForPrefix
                )
            }
            pruneCacheLocked(nowEpochMillis)
            persistPrefixCacheLocked()
        }
    }

    fun clearPrefixCache() {
        synchronized(ioLock) {
            cachedPrefixMap.clear()
            if (cacheFile.exists()) {
                runCatching { cacheFile.delete() }
            }
        }
    }

    fun getHashList(listName: GoogleSafeBrowsingHashListName): StoredHashList? = synchronized(ioLock) {
        loadedHashLists[listName]
    }

    fun hasCompleteRealTimeHashLists(): Boolean = synchronized(ioLock) {
        GoogleSafeBrowsingHashListName.entries.all { loadedHashLists.containsKey(it) }
    }

    fun saveHashList(list: StoredHashList): Boolean = synchronized(ioLock) {
        val bytes = encodeBinaryHashList(list) ?: return@synchronized false
        hashListsDir.mkdirs()
        val file = hashListFile(list.listName)
        val written = runCatching { writeAtomically(file, bytes) }.isSuccess
        if (!written) return@synchronized false
        val verified = decodeBinaryHashList(file, list.listName) ?: return@synchronized false
        loadedHashLists[list.listName] = verified
        val counts = computeListStatsLocked()
        persistStatusLocked(
            _status.value.copy(
                apiKeyConfigured = config.isApiKeyConfigured,
                localHashListsSynced = counts.allRequiredListsPresent,
                globalCacheEntriesCount = counts.globalCacheEntries,
                threatListEntriesCount = counts.threatListEntries
            )
        )
        true
    }

    fun clearHashLists() {
        synchronized(ioLock) {
            loadedHashLists.clear()
            if (hashListsDir.exists()) {
                hashListsDir.deleteRecursively()
            }
            persistStatusLocked(
                _status.value.copy(
                    apiKeyConfigured = config.isApiKeyConfigured,
                    localHashListsSynced = false,
                    globalCacheEntriesCount = 0,
                    threatListEntriesCount = 0,
                    nextAllowedHashListSyncEpochMillis = 0L
                )
            )
        }
    }

    private fun pruneCacheLocked(nowEpochMillis: Long) {
        cachedPrefixMap.entries.removeIf { (_, entry) ->
            nowEpochMillis > entry.expiresAtEpochMillis ||
                (entry.fullHashes.isNotEmpty() &&
                    (nowEpochMillis - entry.fetchedAtEpochMillis) > GoogleSafeBrowsingConstants.MAX_UNSAFE_FRESHNESS_MILLIS)
        }
        if (cachedPrefixMap.size > MAX_PREFIX_CACHE_ENTRIES) {
            val overflow = cachedPrefixMap.size - MAX_PREFIX_CACHE_ENTRIES
            cachedPrefixMap.entries
                .sortedBy { it.value.fetchedAtEpochMillis }
                .take(overflow)
                .map { it.key }
                .forEach { cachedPrefixMap.remove(it) }
        }
    }

    private fun readStatusFromDisk(): GoogleSafeBrowsingStatusSnapshot {
        val counts = computeListStatsLocked()
        val persisted = if (settingsFile.exists() && settingsFile.isFile) {
            runCatching {
                JSON.decodeFromString<SettingsDto>(settingsFile.readText(Charsets.UTF_8))
            }.getOrNull()?.takeIf { it.version == 1 }
        } else {
            null
        }
        val outcome = persisted?.lastCheckOutcome
            ?.let { raw -> runCatching { GoogleSafeBrowsingLastCheckOutcome.valueOf(raw) }.getOrNull() }
            ?: GoogleSafeBrowsingLastCheckOutcome.NONE
        return GoogleSafeBrowsingStatusSnapshot(
            enabledByUser = persisted?.enabledByUser ?: false,
            apiKeyConfigured = config.isApiKeyConfigured,
            localHashListsSynced = counts.allRequiredListsPresent,
            globalCacheEntriesCount = counts.globalCacheEntries,
            threatListEntriesCount = counts.threatListEntries,
            lastHashListSyncEpochMillis = persisted?.lastHashListSyncEpochMillis,
            nextAllowedHashListSyncEpochMillis = persisted?.nextAllowedHashListSyncEpochMillis ?: 0L,
            lastLookupEpochMillis = persisted?.lastLookupEpochMillis,
            lastCheckOutcome = outcome,
            lastErrorSummary = persisted?.lastErrorSummary
        )
    }

    private fun persistStatusLocked(snapshot: GoogleSafeBrowsingStatusSnapshot) {
        baseDirectory.mkdirs()
        val dto = SettingsDto(
            version = 1,
            enabledByUser = snapshot.enabledByUser,
            lastHashListSyncEpochMillis = snapshot.lastHashListSyncEpochMillis,
            nextAllowedHashListSyncEpochMillis = snapshot.nextAllowedHashListSyncEpochMillis,
            lastLookupEpochMillis = snapshot.lastLookupEpochMillis,
            lastCheckOutcome = snapshot.lastCheckOutcome.name,
            lastErrorSummary = snapshot.lastErrorSummary
        )
        runCatching {
            writeAtomically(settingsFile, JSON.encodeToString(dto).toByteArray(Charsets.UTF_8))
        }
        _status.value = snapshot
    }

    private fun readPrefixCacheFromDisk(): MutableMap<String, CachedPrefixEntryDto> {
        if (!cacheFile.exists() || !cacheFile.isFile) return mutableMapOf()
        return runCatching {
            val dto = JSON.decodeFromString<PrefixCacheDto>(cacheFile.readText(Charsets.UTF_8))
            if (dto.version != 1) mutableMapOf() else dto.entries.toMutableMap()
        }.getOrElse { mutableMapOf() }
    }

    private fun persistPrefixCacheLocked() {
        baseDirectory.mkdirs()
        val dto = PrefixCacheDto(
            version = 1,
            entries = cachedPrefixMap.toMap()
        )
        runCatching {
            writeAtomically(cacheFile, JSON.encodeToString(dto).toByteArray(Charsets.UTF_8))
        }
    }

    private fun readAllHashListsFromDisk(): MutableMap<GoogleSafeBrowsingHashListName, StoredHashList> {
        val loaded = mutableMapOf<GoogleSafeBrowsingHashListName, StoredHashList>()
        if (!hashListsDir.exists() || !hashListsDir.isDirectory) return loaded
        GoogleSafeBrowsingHashListName.entries.forEach { listName ->
            val file = hashListFile(listName)
            decodeBinaryHashList(file, listName)?.let { loaded[listName] = it }
        }
        return loaded
    }

    private fun encodeBinaryHashList(list: StoredHashList): ByteArray? {
        val hashLen = list.listName.hashLengthBytes
        if (list.sortedHashes.any { it.size != hashLen }) return null
        if (list.sha256Checksum.size != SHA256_BYTES) return null
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            data.write(BINARY_MAGIC)
            data.writeInt(BINARY_VERSION)
            data.writeInt(hashLen)
            data.writeInt(list.versionBytes.size)
            data.write(list.versionBytes)
            data.writeInt(list.sortedHashes.size)
            data.write(list.sha256Checksum)
            list.sortedHashes.forEach { data.write(it) }
            data.flush()
        }
        return out.toByteArray()
    }

    private fun decodeBinaryHashList(
        file: File,
        expectedList: GoogleSafeBrowsingHashListName
    ): StoredHashList? {
        if (!file.exists() || !file.isFile) return null
        return runCatching {
            DataInputStream(FileInputStream(file).buffered()).use { data ->
                val magic = ByteArray(4)
                data.readFully(magic)
                if (!magic.contentEquals(BINARY_MAGIC)) return null
                val version = data.readInt()
                if (version != BINARY_VERSION) return null
                val hashLen = data.readInt()
                if (hashLen != expectedList.hashLengthBytes) return null
                val versionLen = data.readInt()
                if (versionLen !in 0..MAX_VERSION_BYTES) return null
                val versionBytes = ByteArray(versionLen)
                data.readFully(versionBytes)
                val count = data.readInt()
                if (count < 0 || count > MAX_LIST_ENTRIES) return null
                val storedChecksum = ByteArray(SHA256_BYTES)
                data.readFully(storedChecksum)

                val hashes = ArrayList<ByteArray>(count)
                val digest = MessageDigest.getInstance("SHA-256")
                repeat(count) {
                    val item = ByteArray(hashLen)
                    data.readFully(item)
                    digest.update(item)
                    hashes.add(item)
                }
                if (data.read() != -1) return null

                val actualChecksum = digest.digest()
                if (!actualChecksum.contentEquals(storedChecksum)) return null

                StoredHashList(
                    listName = expectedList,
                    versionBytes = versionBytes,
                    sortedHashes = hashes,
                    sha256Checksum = storedChecksum
                )
            }
        }.getOrNull()
    }

    private fun hashListFile(listName: GoogleSafeBrowsingHashListName): File =
        File(hashListsDir, "${listName.wireName}.glist")

    private data class ListStats(
        val allRequiredListsPresent: Boolean,
        val globalCacheEntries: Int,
        val threatListEntries: Int
    )

    private fun computeListStatsLocked(): ListStats {
        val allPresent = GoogleSafeBrowsingHashListName.entries.all { loadedHashLists.containsKey(it) }
        val gcCount = loadedHashLists[GoogleSafeBrowsingHashListName.GLOBAL_CACHE]?.sortedHashes?.size ?: 0
        val threatCount = GoogleSafeBrowsingHashListName.ALL_THREAT_LISTS.sumOf {
            loadedHashLists[it]?.sortedHashes?.size ?: 0
        }
        return ListStats(
            allRequiredListsPresent = allPresent,
            globalCacheEntries = gcCount,
            threatListEntries = threatCount
        )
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
    private data class SettingsDto(
        val version: Int = 1,
        val enabledByUser: Boolean = false,
        val lastHashListSyncEpochMillis: Long? = null,
        val nextAllowedHashListSyncEpochMillis: Long = 0L,
        val lastLookupEpochMillis: Long? = null,
        val lastCheckOutcome: String = GoogleSafeBrowsingLastCheckOutcome.NONE.name,
        val lastErrorSummary: String? = null
    )

    @Serializable
    private data class CachedPrefixEntryDto(
        val fetchedAtEpochMillis: Long,
        val expiresAtEpochMillis: Long,
        val fullHashes: List<FullHashMatch> = emptyList()
    )

    @Serializable
    private data class PrefixCacheDto(
        val version: Int = 1,
        val entries: Map<String, CachedPrefixEntryDto> = emptyMap()
    )

    private companion object {
        const val SETTINGS_FILE_NAME = "settings.json"
        const val CACHE_FILE_NAME = "prefix_cache.json"
        const val HASH_LISTS_DIR_NAME = "hash_lists"
        const val SHA256_BYTES = 32
        const val BINARY_VERSION = 1
        const val MAX_VERSION_BYTES = 4096
        const val MAX_LIST_ENTRIES = 2_000_000
        const val MAX_PREFIX_CACHE_ENTRIES = 512
        val BINARY_MAGIC = byteArrayOf('G'.code.toByte(), 'S'.code.toByte(), 'B'.code.toByte(), 'L'.code.toByte())
        val JSON = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }
    }
}
