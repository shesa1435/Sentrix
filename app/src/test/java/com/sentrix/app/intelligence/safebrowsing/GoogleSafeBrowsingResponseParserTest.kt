package com.sentrix.app.intelligence.safebrowsing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class GoogleSafeBrowsingResponseParserTest {

    @Test
    fun parsesSearchHashesResponseAndEnforcesForwardCompatibilityRules() {
        val fullHash = ByteArray(32) { index -> (index + 1).toByte() }
        val fullHashB64 = Base64.getEncoder().encodeToString(fullHash)
        val json = """
            {
              "fullHashes": [
                {
                  "fullHash": "$fullHashB64",
                  "fullHashDetails": [
                    {
                      "threatType": "SOCIAL_ENGINEERING",
                      "attributes": ["CANARY"]
                    },
                    {
                      "threatType": "MALWARE",
                      "attributes": ["CANARY", "UNKNOWN_FUTURE_ATTR"]
                    },
                    {
                      "threatType": "UNKNOWN_FUTURE_THREAT",
                      "attributes": []
                    },
                    {
                      "threatType": "THREAT_TYPE_UNSPECIFIED",
                      "attributes": ["FRAME_ONLY"]
                    }
                  ]
                }
              ],
              "cacheDuration": "300.5s"
            }
        """.trimIndent()

        val parsed = GoogleSafeBrowsingResponseParser.parseSearchHashesResponse(json)
        assertNotNull(parsed)
        assertEquals(300_500L, parsed!!.cacheDurationMillis)
        assertEquals(1, parsed.fullHashes.size)

        // Only the valid SOCIAL_ENGINEERING + CANARY detail remains;
        // MALWARE+UNKNOWN_FUTURE_ATTR and unknown/unspecified threatTypes are completely discarded.
        val details = parsed.fullHashes.single().details
        assertEquals(1, details.size)
        assertEquals(GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING, details.single().threatType)
        assertEquals(listOf(GoogleSafeBrowsingThreatAttribute.CANARY), details.single().attributes)
    }

    @Test
    fun parsesBatchGetHashListsResponseIncluding256BitAndDuration() {
        val checksum = ByteArray(32) { 0x5A }
        val checksumB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(checksum)
        val json = """
            {
              "hashLists": [
                {
                  "name": "gc-32b",
                  "version": "AQID",
                  "partialUpdate": false,
                  "minimumWaitDuration": "600s",
                  "sha256Checksum": "$checksumB64",
                  "additionsThirtyTwoBytes": {
                    "firstValueFirstPart": "18446744073709551615",
                    "firstValueSecondPart": "0",
                    "firstValueThirdPart": "0",
                    "firstValueFourthPart": "1",
                    "riceParameter": 230,
                    "entriesCount": 0,
                    "encodedData": ""
                  }
                },
                {
                  "name": "se-4b",
                  "version": "BAUG",
                  "partialUpdate": true,
                  "minimumWaitDuration": "300s",
                  "compressedRemovals": {
                    "firstValue": 0,
                    "riceParameter": 3,
                    "entriesCount": 0,
                    "encodedData": ""
                  },
                  "additionsFourBytes": {
                    "firstValue": 12345678,
                    "riceParameter": 4,
                    "entriesCount": 0,
                    "encodedData": ""
                  }
                }
              ]
            }
        """.trimIndent()

        val parsed = GoogleSafeBrowsingResponseParser.parseBatchGetHashListsResponse(json)
        assertNotNull(parsed)
        assertEquals(2, parsed!!.size)
        assertEquals("gc-32b", parsed[0].name)
        assertEquals(600_000L, parsed[0].minimumWaitDurationMillis)
        assertNotNull(parsed[0].additionsThirtyTwoBytes)
        assertEquals(-1L, parsed[0].additionsThirtyTwoBytes!!.firstValueParts[0])
        assertTrue(parsed[1].partialUpdate)
        assertNotNull(parsed[1].compressedRemovals)
        assertEquals(12345678L, parsed[1].additionsFourBytes?.firstValue)
    }

    @Test
    fun parsesProtobufDurationSafely() {
        assertEquals(60_000L, GoogleSafeBrowsingResponseParser.parseProtobufDurationMillis("60s"))
        assertEquals(500L, GoogleSafeBrowsingResponseParser.parseProtobufDurationMillis("0.5s"))
        assertEquals(1234L, GoogleSafeBrowsingResponseParser.parseProtobufDurationMillis("1.234567s"))
        assertNull(GoogleSafeBrowsingResponseParser.parseProtobufDurationMillis("-5s"))
        assertNull(GoogleSafeBrowsingResponseParser.parseProtobufDurationMillis("invalid"))
        assertNull(GoogleSafeBrowsingResponseParser.parseProtobufDurationMillis(null))
    }

    @Test
    fun parsesBinaryProtobufSearchHashesResponseWithForwardCompatibility() {
        val fullHash = ByteArray(32) { index -> (index + 1).toByte() }
        // Build FullHashDetail 1: SOCIAL_ENGINEERING(2), packed attributes [CANARY(1)]
        val validDetail = protoBytes(
            protoVarintField(1, 2L),
            protoBytesField(2, byteArrayOf(1))
        )
        // Build FullHashDetail 2: MALWARE(1), attributes [CANARY(1), UNKNOWN(99)] -> must be discarded
        val unknownAttrDetail = protoBytes(
            protoVarintField(1, 1L),
            protoBytesField(2, byteArrayOf(1, 99))
        )
        // Build FullHashDetail 3: UNKNOWN threatType(99) -> must be discarded
        val unknownThreatDetail = protoBytes(
            protoVarintField(1, 99L)
        )
        val fullHashMsg = protoBytes(
            protoBytesField(1, fullHash),
            protoBytesField(2, validDetail),
            protoBytesField(2, unknownAttrDetail),
            protoBytesField(2, unknownThreatDetail)
        )
        val durationMsg = protoBytes(
            protoVarintField(1, 300L),
            protoVarintField(2, 500_000_000L)
        )
        val responseBytes = protoBytes(
            protoBytesField(1, fullHashMsg),
            protoBytesField(2, durationMsg)
        )

        val parsed = GoogleSafeBrowsingResponseParser.parseSearchHashesResponse(
            bodyBytes = responseBytes,
            contentType = "application/x-protobuf"
        )
        assertNotNull(parsed)
        assertEquals(300_500L, parsed!!.cacheDurationMillis)
        assertEquals(1, parsed.fullHashes.size)
        val details = parsed.fullHashes.single().details
        assertEquals(1, details.size)
        assertEquals(GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING, details.single().threatType)
        assertEquals(listOf(GoogleSafeBrowsingThreatAttribute.CANARY), details.single().attributes)
    }

    @Test
    fun parsesBinaryProtobufBatchGetHashListsResponse() {
        val checksum = ByteArray(32) { 0x5A }
        val rice32 = protoBytes(
            protoVarintField(1, 12345678L),
            protoVarintField(2, 4L),
            protoVarintField(3, 0L),
            protoBytesField(4, ByteArray(0))
        )
        val rice256 = protoBytes(
            protoVarintField(1, -1L),
            protoFixed64Field(2, 0L),
            protoFixed64Field(3, 0L),
            protoFixed64Field(4, 1L),
            protoVarintField(5, 230L),
            protoVarintField(6, 0L),
            protoBytesField(7, ByteArray(0))
        )
        val gcList = protoBytes(
            protoBytesField(1, "gc-32b".toByteArray(Charsets.UTF_8)),
            protoBytesField(2, byteArrayOf(1, 2, 3)),
            protoVarintField(3, 0L),
            protoBytesField(6, protoBytes(protoVarintField(1, 600L))),
            protoBytesField(7, checksum),
            protoBytesField(11, rice256)
        )
        val seList = protoBytes(
            protoBytesField(1, "se-4b".toByteArray(Charsets.UTF_8)),
            protoBytesField(2, byteArrayOf(4, 5, 6)),
            protoVarintField(3, 1L),
            protoBytesField(4, rice32),
            protoBytesField(6, protoBytes(protoVarintField(1, 300L)))
        )
        val responseBytes = protoBytes(
            protoBytesField(1, gcList),
            protoBytesField(1, seList)
        )

        val parsed = GoogleSafeBrowsingResponseParser.parseBatchGetHashListsResponse(
            bodyBytes = responseBytes,
            contentType = "application/x-protobuf"
        )
        assertNotNull(parsed)
        assertEquals(2, parsed!!.size)
        assertEquals("gc-32b", parsed[0].name)
        assertEquals(600_000L, parsed[0].minimumWaitDurationMillis)
        assertEquals(-1L, parsed[0].additionsThirtyTwoBytes!!.firstValueParts[0])
        assertEquals(1L, parsed[0].additionsThirtyTwoBytes!!.firstValueParts[3])
        assertTrue(parsed[1].partialUpdate)
        assertEquals(12345678L, parsed[1].additionsFourBytes?.firstValue)
    }

    private fun protoBytes(vararg chunks: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        chunks.forEach { out.write(it) }
        return out.toByteArray()
    }

    private fun protoVarintField(fieldNumber: Int, value: Long): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        writeVarint(out, ((fieldNumber shl 3) or 0).toLong())
        writeVarint(out, value)
        return out.toByteArray()
    }

    private fun protoFixed64Field(fieldNumber: Int, value: Long): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        writeVarint(out, ((fieldNumber shl 3) or 1).toLong())
        for (i in 0 until 8) {
            out.write(((value ushr (i * 8)) and 0xFFL).toInt())
        }
        return out.toByteArray()
    }

    private fun protoBytesField(fieldNumber: Int, data: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        writeVarint(out, ((fieldNumber shl 3) or 2).toLong())
        writeVarint(out, data.size.toLong())
        out.write(data)
        return out.toByteArray()
    }

    private fun writeVarint(out: java.io.ByteArrayOutputStream, raw: Long) {
        var v = raw
        while (true) {
            if ((v and 0x7FL.inv()) == 0L) {
                out.write(v.toInt())
                return
            }
            out.write(((v.toInt() and 0x7F) or 0x80))
            v = v ushr 7
        }
    }
}
