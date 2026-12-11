package com.sentrix.app.intelligence.local

import com.sentrix.app.analysis.ThreatIndicatorType
import com.sentrix.app.scanner.UrlNormalizer
import com.sentrix.app.scanner.UrlParseResult
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer

class LocalPhishingDatabaseTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private val normalizer = UrlNormalizer()

    @Test
    fun missingDatabaseIsHandledGracefullyWithoutCrashing() {
        val dbFile = File(tempFolder.root, "missing/phishing_intel.db")
        val store = LocalPhishingDatabaseStore(dbFile)

        val status = store.status()
        assertEquals(PhishingDatabaseHealth.MISSING, status.health)
        assertEquals(0, status.activeRecordCount)

        val keys = validKeys("https://example.com/login")
        val outcome = store.lookup(keys)
        assertTrue(outcome is LocalDatabaseLookupOutcome.Unavailable)
        assertEquals(
            PhishingDatabaseHealth.MISSING,
            (outcome as LocalDatabaseLookupOutcome.Unavailable).health
        )
    }

    @Test
    fun validEmptyDatabaseLoadsCleanlyAndReturnsEmptyReadyOutcome() {
        val dbFile = tempFolder.newFile("empty_valid.db")
        dbFile.delete()
        val store = LocalPhishingDatabaseStore(dbFile, clock = { 1_000L })

        val installResult = store.installRecords(
            records = emptyList(),
            feedSummary = "empty-baseline",
            createdAtEpochMillis = 1_000L
        )
        assertTrue(installResult is DatabaseInstallResult.Installed)

        val status = store.status()
        assertEquals(PhishingDatabaseHealth.EMPTY, status.health)
        assertEquals(0, status.activeRecordCount)
        assertEquals("empty-baseline", status.metadata?.feedSummary)

        val reloadedStore = LocalPhishingDatabaseStore(dbFile, clock = { 1_000L })
        assertEquals(PhishingDatabaseHealth.EMPTY, reloadedStore.status().health)

        val lookup = reloadedStore.lookup(validKeys("https://example.com/"))
        assertTrue(lookup is LocalDatabaseLookupOutcome.Ready)
        assertTrue((lookup as LocalDatabaseLookupOutcome.Ready).matches.isEmpty())
    }

    @Test
    fun validDatabasePersistsReloadsAndMatchesExactUrlsAndHosts() {
        val dbFile = File(tempFolder.root, "phishing_intel.db")
        val now = 10_000L
        val store = LocalPhishingDatabaseStore(dbFile, clock = { now })

        val exactRecord = PhishingRecordBuilder.forExactUrl(
            urlText = "https://phish-portal.co.uk/verify?step=1",
            threatCategory = PhishingThreatCategory.CREDENTIAL_HARVESTING,
            sourceId = "curated-local",
            recordedAtEpochMillis = 9_000L,
            urlNormalizer = normalizer
        )!!
        val hostRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "dropper.bad-domain.co.in",
            threatCategory = PhishingThreatCategory.MALWARE_DISTRIBUTION,
            indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
            sourceId = "curated-local",
            recordedAtEpochMillis = 9_500L,
            urlNormalizer = normalizer
        )!!

        val install = store.installRecords(
            records = listOf(exactRecord, hostRecord),
            feedSummary = "test-snapshot-v1",
            createdAtEpochMillis = 9_800L
        )
        assertTrue(install is DatabaseInstallResult.Installed)
        assertEquals(2, (install as DatabaseInstallResult.Installed).activeRecordCount)

        // Fresh store instance reading directly from disk.
        val readerStore = LocalPhishingDatabaseStore(dbFile, clock = { now })
        val status = readerStore.status()
        assertEquals(PhishingDatabaseHealth.READY, status.health)
        assertEquals(2, status.activeRecordCount)

        // Exact normalized URL match (strips userInfo, default port :443, fragment, upper host).
        val exactOutcome = readerStore.lookup(
            validKeys("HTTPS://alice:pw@PHISH-PORTAL.CO.UK:443/verify?step=1#frag")
        ) as LocalDatabaseLookupOutcome.Ready
        assertEquals(1, exactOutcome.matches.size)
        assertEquals(PhishingMatchScope.EXACT_URL, exactOutcome.matches.single().scope)

        // Different path or query on same host must NOT match EXACT_URL.
        val diffPath = readerStore.lookup(
            validKeys("https://phish-portal.co.uk/about")
        ) as LocalDatabaseLookupOutcome.Ready
        assertTrue(diffPath.matches.isEmpty())

        val diffQuery = readerStore.lookup(
            validKeys("https://phish-portal.co.uk/verify?step=2")
        ) as LocalDatabaseLookupOutcome.Ready
        assertTrue(diffQuery.matches.isEmpty())

        // Exact host match succeeds on any path, but not parent or sibling domains.
        val hostMatch = readerStore.lookup(
            validKeys("https://dropper.bad-domain.co.in/payload.apk")
        ) as LocalDatabaseLookupOutcome.Ready
        assertEquals(PhishingMatchScope.HOSTNAME, hostMatch.matches.single().scope)

        val siblingHost = readerStore.lookup(
            validKeys("https://www.bad-domain.co.in/")
        ) as LocalDatabaseLookupOutcome.Ready
        assertTrue(siblingHost.matches.isEmpty())
    }

    @Test
    fun invalidDatabaseFormatsAndSchemaVersionsAreRejectedCleanly() {
        val badMagicFile = File(tempFolder.root, "bad_magic.db").apply {
            writeBytes("NOPE\u0000\u0000\u0000\u0001".toByteArray() + ByteArray(64))
        }
        assertTrue(
            LocalPhishingDatabaseCodec.readAndValidate(badMagicFile) is DatabaseReadResult.InvalidOrCorrupted
        )

        // Valid v1 payload with schemaVersion patched to 99.
        val validBytes = LocalPhishingDatabaseCodec.encode(
            records = emptyList(),
            createdAtEpochMillis = 100L,
            feedSummary = "valid"
        )
        val wrongVersionBytes = validBytes.copyOf().apply {
            val buf = ByteBuffer.wrap(this)
            buf.putInt(4, 99)
        }
        assertTrue(
            LocalPhishingDatabaseCodec.decodeAndValidate(wrongVersionBytes)
                is DatabaseReadResult.InvalidOrCorrupted
        )

        // Trailing extra byte after payload must fail integrity check.
        val trailingGarbage = validBytes + byteArrayOf(0x42)
        assertTrue(
            LocalPhishingDatabaseCodec.decodeAndValidate(trailingGarbage)
                is DatabaseReadResult.InvalidOrCorrupted
        )
    }

    @Test
    fun corruptedAndZeroByteDatabasesReturnUnavailableWithoutCrashing() {
        val emptyZeroByteFile = File(tempFolder.root, "zero.db").apply { writeBytes(ByteArray(0)) }
        val zeroStore = LocalPhishingDatabaseStore(emptyZeroByteFile)
        assertEquals(PhishingDatabaseHealth.CORRUPTED, zeroStore.status().health)
        assertTrue(zeroStore.lookup(validKeys("https://example.com")) is LocalDatabaseLookupOutcome.Unavailable)

        val validRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "evil.example",
            sourceId = "curated-local",
            recordedAtEpochMillis = 500L,
            urlNormalizer = normalizer
        )!!
        val validBytes = LocalPhishingDatabaseCodec.encode(listOf(validRecord), createdAtEpochMillis = 600L)

        // Flip a bit near the end of the payload (SHA-256 mismatch).
        val bitFlipped = validBytes.copyOf().apply {
            this[lastIndex] = (this[lastIndex].toInt() xor 0x01).toByte()
        }
        val corruptFile = File(tempFolder.root, "corrupt.db").apply { writeBytes(bitFlipped) }
        val corruptStore = LocalPhishingDatabaseStore(corruptFile)
        assertEquals(PhishingDatabaseHealth.CORRUPTED, corruptStore.status().health)
        val lookup = corruptStore.lookup(validKeys("https://evil.example/"))
        assertTrue(lookup is LocalDatabaseLookupOutcome.Unavailable)
        assertEquals(
            PhishingDatabaseHealth.CORRUPTED,
            (lookup as LocalDatabaseLookupOutcome.Unavailable).health
        )

        // Truncated file.
        val truncatedFile = File(tempFolder.root, "truncated.db").apply {
            writeBytes(validBytes.copyOfRange(0, validBytes.size / 2))
        }
        val truncatedStore = LocalPhishingDatabaseStore(truncatedFile)
        assertEquals(PhishingDatabaseHealth.CORRUPTED, truncatedStore.status().health)
    }

    @Test
    fun duplicateRecordsResolveDeterministicallyWithoutCorruptingIndex() {
        val dbFile = File(tempFolder.root, "dedup.db")
        val now = 20_000L
        val store = LocalPhishingDatabaseStore(dbFile, clock = { now })

        val olderRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "dup-phish.example",
            threatCategory = PhishingThreatCategory.PHISHING,
            sourceId = "feed-a",
            recordedAtEpochMillis = 1_000L,
            confidenceHint = 60,
            urlNormalizer = normalizer
        )!!
        val newerRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "DUP-PHISH.EXAMPLE.",
            threatCategory = PhishingThreatCategory.CREDENTIAL_HARVESTING,
            sourceId = "feed-b",
            recordedAtEpochMillis = 5_000L,
            confidenceHint = 90,
            urlNormalizer = normalizer
        )!!

        val install = store.installRecords(listOf(olderRecord, newerRecord), createdAtEpochMillis = now)
        assertTrue(install is DatabaseInstallResult.Installed)
        assertEquals(1, (install as DatabaseInstallResult.Installed).activeRecordCount)

        val result = store.lookup(validKeys("https://dup-phish.example/login"))
            as LocalDatabaseLookupOutcome.Ready
        assertEquals(1, result.matches.size)
        assertEquals("feed-b", result.matches.single().record.sourceId)
        assertEquals(
            PhishingThreatCategory.CREDENTIAL_HARVESTING,
            result.matches.single().record.threatCategory
        )
    }

    @Test
    fun invalidAndExpiredRecordsAreRejectedOrNeverReturnedAsMatches() {
        val dbFile = File(tempFolder.root, "validity.db")
        var currentTime = 1_000L
        val store = LocalPhishingDatabaseStore(dbFile, clock = { currentTime })

        // Structurally invalid records are rejected before write.
        val badHashRecord = PhishingIndicatorRecord(
            scope = PhishingMatchScope.HOSTNAME,
            lookupKeySha256 = "not-a-sha256",
            indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
            threatCategory = PhishingThreatCategory.PHISHING,
            sourceId = "curated-local",
            recordedAtEpochMillis = 500L
        )
        assertTrue(store.installRecords(listOf(badHashRecord)) is DatabaseInstallResult.Rejected)
        assertEquals(PhishingDatabaseHealth.MISSING, store.status().health)

        val unknownIndicatorRecord = PhishingIndicatorRecord(
            scope = PhishingMatchScope.HOSTNAME,
            lookupKeySha256 = "0".repeat(64),
            indicatorType = ThreatIndicatorType.UNKNOWN,
            threatCategory = PhishingThreatCategory.PHISHING,
            sourceId = "curated-local",
            recordedAtEpochMillis = 500L
        )
        assertTrue(store.installRecords(listOf(unknownIndicatorRecord)) is DatabaseInstallResult.Rejected)

        val rawUrlMetadataRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "bad-meta.example",
            sourceId = "curated-local",
            recordedAtEpochMillis = 500L,
            metadataNote = "Leaked https://secret.example/token",
            urlNormalizer = normalizer
        )!!
        assertTrue(store.installRecords(listOf(rawUrlMetadataRecord)) is DatabaseInstallResult.Rejected)

        // Revoked and expiring records:
        val revoked = PhishingRecordBuilder.forHostname(
            hostOrUrl = "revoked.example",
            sourceId = "curated-local",
            recordedAtEpochMillis = 500L,
            status = PhishingRecordStatus.REVOKED,
            urlNormalizer = normalizer
        )!!
        val expiring = PhishingRecordBuilder.forHostname(
            hostOrUrl = "expiring.example",
            sourceId = "curated-local",
            recordedAtEpochMillis = 500L,
            expiresAtEpochMillis = 2_000L,
            status = PhishingRecordStatus.ACTIVE,
            urlNormalizer = normalizer
        )!!

        val install = store.installRecords(listOf(revoked, expiring), createdAtEpochMillis = 1_000L)
        assertTrue(install is DatabaseInstallResult.Installed)
        assertEquals(1, (install as DatabaseInstallResult.Installed).activeRecordCount)

        // Revoked never matches.
        val revokedLookup = store.lookup(validKeys("https://revoked.example/"))
            as LocalDatabaseLookupOutcome.Ready
        assertTrue(revokedLookup.matches.isEmpty())

        // Expiring matches at t=1500, then stops matching once clock reaches t=2000.
        assertEquals(
            1,
            (store.lookup(validKeys("https://expiring.example/"), nowEpochMillis = 1_500L)
                as LocalDatabaseLookupOutcome.Ready).matches.size
        )
        currentTime = 2_000L
        assertEquals(
            0,
            (store.lookup(validKeys("https://expiring.example/"), nowEpochMillis = 2_000L)
                as LocalDatabaseLookupOutcome.Ready).matches.size
        )
        assertEquals(0, store.status().activeRecordCount)
    }

    @Test
    fun subdomainNonDefaultPortIdnPunycodeAndIpLiteralMatchingFollowStrictRules() {
        val dbFile = File(tempFolder.root, "matching_rules.db")
        val now = 10_000L
        val store = LocalPhishingDatabaseStore(dbFile, clock = { now })

        val exactPort8443 = PhishingRecordBuilder.forExactUrl(
            urlText = "https://port-target.example:8443/auth",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        val exactDefaultPort = PhishingRecordBuilder.forExactUrl(
            urlText = "https://default-port.example/auth",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        val punycodeHost = PhishingRecordBuilder.forHostname(
            hostOrUrl = "xn--exmple-4nf.com",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        val ipv4Host = PhishingRecordBuilder.forHostname(
            hostOrUrl = "192.0.2.50",
            indicatorType = ThreatIndicatorType.REPORTED_PHISHING_URL,
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        val ipv6Exact = PhishingRecordBuilder.forExactUrl(
            urlText = "http://[2001:DB8::1]/wallet",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        val domainSignal = PhishingRecordBuilder.forRegistrableDomain(
            domainOrUrl = "risky-infra.com.au",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        val multiTenantHost = PhishingRecordBuilder.forHostname(
            hostOrUrl = "phish-app.github.io",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!

        assertTrue(
            store.installRecords(
                listOf(
                    exactPort8443,
                    exactDefaultPort,
                    punycodeHost,
                    ipv4Host,
                    ipv6Exact,
                    domainSignal,
                    multiTenantHost
                ),
                createdAtEpochMillis = now
            ) is DatabaseInstallResult.Installed
        )

        // Non-default port exact URL match vs default port miss.
        assertEquals(
            PhishingMatchScope.EXACT_URL,
            (store.lookup(validKeys("https://port-target.example:8443/auth"))
                as LocalDatabaseLookupOutcome.Ready).matches.single().scope
        )
        assertTrue(
            (store.lookup(validKeys("https://port-target.example/auth"))
                as LocalDatabaseLookupOutcome.Ready).matches.isEmpty()
        )
        assertTrue(
            (store.lookup(validKeys("https://default-port.example:8443/auth"))
                as LocalDatabaseLookupOutcome.Ready).matches.isEmpty()
        )

        // IDN Unicode matches Punycode host.
        assertEquals(
            PhishingMatchScope.HOSTNAME,
            (store.lookup(validKeys("https://ex\u0430mple.com/login"))
                as LocalDatabaseLookupOutcome.Ready).matches.single().scope
        )

        // IPv4 and IPv6 literal matching.
        assertEquals(
            PhishingMatchScope.HOSTNAME,
            (store.lookup(validKeys("http://192.0.2.50:8080/pay"))
                as LocalDatabaseLookupOutcome.Ready).matches.single().scope
        )
        assertEquals(
            PhishingMatchScope.EXACT_URL,
            (store.lookup(validKeys("http://[2001:db8::1]:80/wallet"))
                as LocalDatabaseLookupOutcome.Ready).matches.single().scope
        )

        // Subdomains of registrable-domain entry get REGISTRABLE_DOMAIN scope only (never VERIFIED_MATCH).
        assertEquals(
            PhishingMatchScope.REGISTRABLE_DOMAIN,
            (store.lookup(validKeys("https://portal.risky-infra.com.au/home"))
                as LocalDatabaseLookupOutcome.Ready).matches.single().scope
        )

        // Subdomain of multi-tenant github.io host does not contaminate unrelated tenants.
        assertTrue(
            (store.lookup(validKeys("https://benign-project.github.io/"))
                as LocalDatabaseLookupOutcome.Ready).matches.isEmpty()
        )
        // Broad substring similarity must never match.
        assertTrue(
            (store.lookup(validKeys("https://not-risky-infra.com.au.safe.org/"))
                as LocalDatabaseLookupOutcome.Ready).matches.isEmpty()
        )
    }

    @Test
    fun atomicReplacementPreservesWorkingDatabaseOnInvalidCandidateOrSwapFailure() {
        val dbFile = File(tempFolder.root, "atomic.db")
        val now = 10_000L
        val store = LocalPhishingDatabaseStore(dbFile, clock = { now })

        val originalRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "original-phish.example",
            sourceId = "curated-local",
            recordedAtEpochMillis = now,
            urlNormalizer = normalizer
        )!!
        assertTrue(
            store.installRecords(listOf(originalRecord), feedSummary = "v1", createdAtEpochMillis = now)
                is DatabaseInstallResult.Installed
        )
        val originalBytes = dbFile.readBytes()

        // 1. Attempting to replace from a corrupted candidate file must reject and preserve v1.
        val corruptedCandidate = File(tempFolder.root, "bad_candidate.db").apply {
            writeBytes("CORRUPT_FILE_DATA".toByteArray())
        }
        val rejectedInstall = store.installFromFile(corruptedCandidate)
        assertTrue(rejectedInstall is DatabaseInstallResult.Rejected)
        assertTrue(dbFile.readBytes().contentEquals(originalBytes))
        assertEquals(
            1,
            (store.lookup(validKeys("https://original-phish.example/"))
                as LocalDatabaseLookupOutcome.Ready).matches.size
        )

        // 2. Simulated I/O failure mid-swap after overwriting target must roll back from backup.
        val rollbackStore = LocalPhishingDatabaseStore(
            databaseFile = dbFile,
            clock = { now },
            swapHook = { _, target ->
                target.writeBytes("PARTIAL_CORRUPT_WRITE".toByteArray())
                throw IOException("Simulated disk write failure during swap")
            }
        )
        // Warm cache in rollbackStore first.
        assertEquals("v1", rollbackStore.status().metadata?.feedSummary)

        val secondRecord = PhishingRecordBuilder.forHostname(
            hostOrUrl = "new-phish.example",
            sourceId = "curated-local",
            recordedAtEpochMillis = now + 100,
            urlNormalizer = normalizer
        )!!
        val failedSwap = rollbackStore.installRecords(
            records = listOf(secondRecord),
            feedSummary = "v2",
            createdAtEpochMillis = now + 100
        )
        assertTrue(failedSwap is DatabaseInstallResult.Failed)

        // Verify disk file was rolled back to exact original v1 bytes and in-memory state stays v1.
        assertTrue(dbFile.readBytes().contentEquals(originalBytes))
        assertEquals("v1", rollbackStore.status().metadata?.feedSummary)
        assertEquals(
            1,
            (rollbackStore.lookup(validKeys("https://original-phish.example/"))
                as LocalDatabaseLookupOutcome.Ready).matches.size
        )
        assertTrue(
            (rollbackStore.lookup(validKeys("https://new-phish.example/"))
                as LocalDatabaseLookupOutcome.Ready).matches.isEmpty()
        )

        // 3. Valid replacement succeeds atomically and leaves no staging or backup leftovers.
        val validReplacementFile = File(tempFolder.root, "valid_v2.db").apply {
            writeBytes(
                LocalPhishingDatabaseCodec.encode(
                    records = listOf(secondRecord),
                    createdAtEpochMillis = now + 200,
                    feedSummary = "v2"
                )
            )
        }
        val successInstall = store.installFromFile(validReplacementFile)
        assertTrue(successInstall is DatabaseInstallResult.Installed)
        assertEquals("v2", store.status().metadata?.feedSummary)
        assertTrue(
            (store.lookup(validKeys("https://original-phish.example/"))
                as LocalDatabaseLookupOutcome.Ready).matches.isEmpty()
        )
        assertEquals(
            1,
            (store.lookup(validKeys("https://new-phish.example/"))
                as LocalDatabaseLookupOutcome.Ready).matches.size
        )
        assertFalse(File(tempFolder.root, "atomic.db.bak").exists())
        val leftoverStaging = tempFolder.root.listFiles { file ->
            file.name.contains(".staging.")
        }.orEmpty()
        assertTrue(leftoverStaging.isEmpty())
    }

    private fun validKeys(url: String) =
        (normalizer.parseAndNormalize(url) as UrlParseResult.Valid).normalized.lookupKeys
}
