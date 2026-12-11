package com.sentrix.app.intelligence.safebrowsing

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class GoogleSafeBrowsingRiceDecoderTest {

    @Test
    fun decodesOfficialGoogleSafeBrowsing32BitVector() {
        // Official documentation example from Local.Database:
        // first_value = 0x1d32c508 (489866504), rice_parameter = 30, num_entries = 2
        // encoded_data = "t\0\322\227\033\355It\0" -> [0x1d32c508, 0x291bc542, 0xf7a502e5]
        val encodedBytes = byteArrayOf(
            't'.code.toByte(),
            0x00,
            0xD2.toByte(),
            0x97.toByte(),
            0x1B,
            0xED.toByte(),
            'I'.code.toByte(),
            't'.code.toByte(),
            0x00
        )
        val decoded = GoogleSafeBrowsingRiceDecoder.decode32BitUInts(
            RiceDeltaEncoded32(
                firstValue = 0x1D32C508L,
                riceParameter = 30,
                entriesCount = 2,
                encodedData = encodedBytes
            )
        )

        assertEquals(
            listOf(0x1D32C508L, 0x291BC542L, 0xF7A502E5L),
            decoded
        )

        val decodedBytes = GoogleSafeBrowsingRiceDecoder.decode32Bit(
            RiceDeltaEncoded32(
                firstValue = 0x1D32C508L,
                riceParameter = 30,
                entriesCount = 2,
                encodedData = encodedBytes
            )
        )
        assertArrayEquals(byteArrayOf(0x1D, 0x32, 0xC5.toByte(), 0x08), decodedBytes[0])
        assertArrayEquals(byteArrayOf(0x29, 0x1B, 0xC5.toByte(), 0x42), decodedBytes[1])
        assertArrayEquals(byteArrayOf(0xF7.toByte(), 0xA5.toByte(), 0x02, 0xE5.toByte()), decodedBytes[2])
    }

    @Test
    fun decodesSingleEntry256BitHashAndAppliesPartialUpdatesWithChecksum() {
        val decoded256 = GoogleSafeBrowsingRiceDecoder.decode256Bit(
            RiceDeltaEncoded256(
                firstValueParts = longArrayOf(0x0102030405060708L, 0L, 0L, 1L),
                riceParameter = 230,
                entriesCount = 0,
                encodedData = ByteArray(0)
            )
        )
        assertEquals(1, decoded256.size)
        assertEquals(32, decoded256.single().size)
        assertEquals(0x01.toByte(), decoded256.single()[0])
        assertEquals(0x01.toByte(), decoded256.single()[31])

        // Partial update: remove index 1 ("0x291bc542") and add 0x30000001
        val initial = listOf(
            byteArrayOf(0x1D, 0x32, 0xC5.toByte(), 0x08),
            byteArrayOf(0x29, 0x1B, 0xC5.toByte(), 0x42),
            byteArrayOf(0xF7.toByte(), 0xA5.toByte(), 0x02, 0xE5.toByte())
        )
        val expectedAfter = listOf(
            byteArrayOf(0x1D, 0x32, 0xC5.toByte(), 0x08),
            byteArrayOf(0x30, 0x00, 0x00, 0x01),
            byteArrayOf(0xF7.toByte(), 0xA5.toByte(), 0x02, 0xE5.toByte())
        )
        val expectedChecksum = GoogleSafeBrowsingRiceDecoder.computeListSha256Checksum(expectedAfter)

        val updated = GoogleSafeBrowsingRiceDecoder.applyHashListUpdate(
            existingSortedHashes = initial,
            hashLengthBytes = 4,
            update = ParsedHashListUpdate(
                name = "se-4b",
                versionBytes = byteArrayOf(1, 2),
                partialUpdate = true,
                compressedRemovals = RiceDeltaEncoded32(
                    firstValue = 1L,
                    riceParameter = 3,
                    entriesCount = 0,
                    encodedData = ByteArray(0)
                ),
                minimumWaitDurationMillis = 60_000L,
                sha256ChecksumBytes = expectedChecksum,
                additionsFourBytes = RiceDeltaEncoded32(
                    firstValue = 0x30000001L,
                    riceParameter = 4,
                    entriesCount = 0,
                    encodedData = ByteArray(0)
                ),
                additionsThirtyTwoBytes = null
            )
        )

        assertNotNull(updated)
        assertEquals(3, updated!!.size)
        for (i in expectedAfter.indices) {
            assertArrayEquals(expectedAfter[i], updated[i])
        }

        // Checksum mismatch MUST reject update cleanly.
        val badChecksum = expectedChecksum.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val rejected = GoogleSafeBrowsingRiceDecoder.applyHashListUpdate(
            existingSortedHashes = initial,
            hashLengthBytes = 4,
            update = ParsedHashListUpdate(
                name = "se-4b",
                versionBytes = byteArrayOf(1, 2),
                partialUpdate = true,
                compressedRemovals = null,
                minimumWaitDurationMillis = 60_000L,
                sha256ChecksumBytes = badChecksum,
                additionsFourBytes = RiceDeltaEncoded32(
                    firstValue = 0x30000001L,
                    riceParameter = 4,
                    entriesCount = 0,
                    encodedData = ByteArray(0)
                ),
                additionsThirtyTwoBytes = null
            )
        )
        assertNull(rejected)
    }
}
