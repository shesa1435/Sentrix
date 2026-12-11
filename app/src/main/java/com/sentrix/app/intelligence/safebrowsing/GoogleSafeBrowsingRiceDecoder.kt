package com.sentrix.app.intelligence.safebrowsing

import java.math.BigInteger
import java.security.MessageDigest

/**
 * Decodes Golomb-Rice delta-encoded 32-bit and 256-bit hash lists and applies
 * incremental removal/addition updates with SHA-256 checksum verification per
 * `https://developers.google.com/safe-browsing/reference/Local.Database`.
 */
object GoogleSafeBrowsingRiceDecoder {

    fun decode32Bit(encoded: RiceDeltaEncoded32): List<ByteArray> {
        val values = decode32BitUInts(encoded)
        return values.map { value ->
            byteArrayOf(
                ((value ushr 24) and 0xFFL).toByte(),
                ((value ushr 16) and 0xFFL).toByte(),
                ((value ushr 8) and 0xFFL).toByte(),
                (value and 0xFFL).toByte()
            )
        }
    }

    fun decode32BitUInts(encoded: RiceDeltaEncoded32): List<Long> {
        require(encoded.firstValue in 0L..0xFFFFFFFFL) { "32-bit firstValue out of range." }
        require(encoded.entriesCount >= 0) { "Negative entriesCount." }
        if (encoded.entriesCount > 0) {
            require(encoded.riceParameter in 3..30) {
                "Invalid 32-bit riceParameter: ${encoded.riceParameter}"
            }
        }

        val result = ArrayList<Long>(encoded.entriesCount + 1)
        var current = encoded.firstValue
        result.add(current)

        if (encoded.entriesCount == 0) {
            return result
        }

        val reader = LsbBitReader(encoded.encodedData)
        repeat(encoded.entriesCount) {
            val q = reader.readUnaryQuotient()
            val r = reader.readBitsLong(encoded.riceParameter)
            val delta = (q shl encoded.riceParameter) or r
            current += delta
            require(current in 0L..0xFFFFFFFFL) { "Decoded 32-bit value overflowed uint32." }
            result.add(current)
        }
        return result
    }

    fun decode256Bit(encoded: RiceDeltaEncoded256): List<ByteArray> {
        require(encoded.firstValueParts.size == 4) { "Expected 4 uint64 parts." }
        require(encoded.entriesCount >= 0) { "Negative entriesCount." }
        if (encoded.entriesCount > 0) {
            require(encoded.riceParameter in 227..254) {
                "Invalid 256-bit riceParameter: ${encoded.riceParameter}"
            }
        }

        var current = uint64PartsToBigInteger(encoded.firstValueParts)
        val result = ArrayList<ByteArray>(encoded.entriesCount + 1)
        result.add(bigIntegerTo32Bytes(current))

        if (encoded.entriesCount == 0) {
            return result
        }

        val reader = LsbBitReader(encoded.encodedData)
        repeat(encoded.entriesCount) {
            val q = reader.readUnaryQuotient()
            val r = reader.readBitsBigInteger(encoded.riceParameter)
            val delta = BigInteger.valueOf(q).shiftLeft(encoded.riceParameter).or(r)
            current = current.add(delta)
            require(current.bitLength() <= 256) { "Decoded 256-bit value overflowed uint256." }
            result.add(bigIntegerTo32Bytes(current))
        }
        return result
    }

    fun applyHashListUpdate(
        existingSortedHashes: List<ByteArray>,
        hashLengthBytes: Int,
        update: ParsedHashListUpdate
    ): List<ByteArray>? {
        val working: MutableList<ByteArray> = if (!update.partialUpdate) {
            mutableListOf()
        } else {
            existingSortedHashes.toMutableList()
        }

        if (update.partialUpdate && update.compressedRemovals != null) {
            val removalIndices = runCatching {
                decode32BitUInts(update.compressedRemovals)
            }.getOrNull() ?: return null

            if (removalIndices.any { it < 0 || it >= working.size }) {
                return null
            }
            val removalSet = removalIndices.map { it.toInt() }.toHashSet()
            val filtered = ArrayList<ByteArray>(working.size - removalSet.size)
            for (idx in working.indices) {
                if (idx !in removalSet) {
                    filtered.add(working[idx])
                }
            }
            working.clear()
            working.addAll(filtered)
        }

        val additions: List<ByteArray> = when (hashLengthBytes) {
            4 -> update.additionsFourBytes?.let { encoded ->
                runCatching { decode32Bit(encoded) }.getOrNull() ?: return null
            } ?: emptyList()

            32 -> update.additionsThirtyTwoBytes?.let { encoded ->
                runCatching { decode256Bit(encoded) }.getOrNull() ?: return null
            } ?: emptyList()

            else -> return null
        }

        if (additions.any { it.size != hashLengthBytes }) return null
        working.addAll(additions)

        working.sortWith(UNSIGNED_BYTE_ARRAY_COMPARATOR)

        val expectedChecksum = update.sha256ChecksumBytes
        if (expectedChecksum != null) {
            val actualChecksum = computeListSha256Checksum(working)
            if (!actualChecksum.contentEquals(expectedChecksum)) {
                return null
            }
        }

        return working
    }

    fun computeListSha256Checksum(sortedHashes: List<ByteArray>): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        sortedHashes.forEach { digest.update(it) }
        return digest.digest()
    }

    private fun uint64PartsToBigInteger(parts: LongArray): BigInteger {
        val bytes = ByteArray(32)
        for (partIndex in 0 until 4) {
            val value = parts[partIndex]
            val offset = partIndex * 8
            for (byteIndex in 0 until 8) {
                bytes[offset + byteIndex] = ((value ushr ((7 - byteIndex) * 8)) and 0xFFL).toByte()
            }
        }
        return BigInteger(1, bytes)
    }

    private fun bigIntegerTo32Bytes(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        if (raw.size <= 32) {
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
        } else {
            // BigInteger.toByteArray() may prepend a sign 0x00 byte for 256-bit values.
            System.arraycopy(raw, raw.size - 32, out, 0, 32)
        }
        return out
    }

    private class LsbBitReader(private val data: ByteArray) {
        private var bitOffset = 0
        private val totalBits = data.size * 8

        fun readUnaryQuotient(): Long {
            var q = 0L
            while (readBit() == 1) {
                q++
            }
            return q
        }

        fun readBitsLong(count: Int): Long {
            var value = 0L
            for (i in 0 until count) {
                if (readBit() == 1) {
                    value = value or (1L shl i)
                }
            }
            return value
        }

        fun readBitsBigInteger(count: Int): BigInteger {
            var value = BigInteger.ZERO
            for (i in 0 until count) {
                if (readBit() == 1) {
                    value = value.setBit(i)
                }
            }
            return value
        }

        private fun readBit(): Int {
            if (bitOffset >= totalBits) {
                throw IllegalArgumentException("Unexpected end of Golomb-Rice encoded bit stream.")
            }
            val byteIndex = bitOffset ushr 3
            val bitInByte = bitOffset and 7
            bitOffset++
            return (data[byteIndex].toInt() ushr bitInByte) and 1
        }
    }

    val UNSIGNED_BYTE_ARRAY_COMPARATOR = Comparator<ByteArray> { a, b ->
        val minLen = minOf(a.size, b.size)
        for (i in 0 until minLen) {
            val cmp = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (cmp != 0) return@Comparator cmp
        }
        a.size - b.size
    }
}
