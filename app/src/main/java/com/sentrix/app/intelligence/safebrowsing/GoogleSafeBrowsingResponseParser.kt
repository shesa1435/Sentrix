package com.sentrix.app.intelligence.safebrowsing

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.util.Base64

/**
 * Parses Google Safe Browsing v5 responses (`hashes:search` and `hashLists:batchGet`)
 * in both binary Protocol Buffers (`application/x-protobuf`, returned by the live v5 HTTP API)
 * and REST JSON representations while enforcing forward-compatibility rules:
 * any [FullHashDetail] with an unknown or unspecified `threatType` or ANY unknown
 * or unspecified `attribute` MUST be discarded completely.
 */
object GoogleSafeBrowsingResponseParser {

    private val json = Json {
        ignoreUnknownKeys = true
    }

    fun parseSearchHashesResponse(
        bodyBytes: ByteArray,
        contentType: String? = null
    ): SearchHashesResult? {
        if (shouldParseAsJson(bodyBytes, contentType)) {
            return parseSearchHashesResponse(String(bodyBytes, Charsets.UTF_8))
        }
        return parseSearchHashesResponseProtobuf(bodyBytes)
    }

    fun parseBatchGetHashListsResponse(
        bodyBytes: ByteArray,
        contentType: String? = null
    ): List<ParsedHashListUpdate>? {
        if (shouldParseAsJson(bodyBytes, contentType)) {
            return parseBatchGetHashListsResponse(String(bodyBytes, Charsets.UTF_8))
        }
        return parseBatchGetHashListsResponseProtobuf(bodyBytes)
    }

    fun parseSearchHashesResponse(body: String): SearchHashesResult? {
        val dto = runCatching { json.decodeFromString<SearchHashesResponseDto>(body) }
            .getOrNull() ?: return null

        val cacheDurationMillis = parseProtobufDurationMillis(dto.cacheDuration) ?: return null

        val parsedFullHashes = dto.fullHashes.mapNotNull { fullHashDto ->
            val rawFullHash = fullHashDto.fullHash ?: return@mapNotNull null
            val decodedBytes = decodeFlexibleBase64(rawFullHash) ?: return@mapNotNull null
            if (decodedBytes.size != FULL_HASH_BYTES) return@mapNotNull null

            val validDetails = fullHashDto.fullHashDetails.mapNotNull { detailDto ->
                val threatType = GoogleSafeBrowsingThreatType.fromWire(detailDto.threatType)
                if (!threatType.isActionable) {
                    return@mapNotNull null
                }
                val parsedAttributes = detailDto.attributes.map {
                    GoogleSafeBrowsingThreatAttribute.fromWire(it)
                }
                if (parsedAttributes.any { !it.isRecognized }) {
                    // Forward-compatibility requirement: discard the ENTIRE FullHashDetail.
                    return@mapNotNull null
                }
                FullHashDetail(
                    threatType = threatType,
                    attributes = parsedAttributes
                )
            }

            if (validDetails.isEmpty()) {
                return@mapNotNull null
            }

            FullHashMatch(
                fullHashHex = decodedBytes.toHexLower(),
                details = validDetails
            )
        }

        return SearchHashesResult(
            fullHashes = parsedFullHashes,
            cacheDurationMillis = cacheDurationMillis
        )
    }

    fun parseBatchGetHashListsResponse(body: String): List<ParsedHashListUpdate>? {
        val dto = runCatching { json.decodeFromString<BatchGetHashListsResponseDto>(body) }
            .getOrNull() ?: return null

        return dto.hashLists.map { item ->
            val name = item.name?.takeIf { it.isNotBlank() } ?: return null
            val versionBytes = item.version?.let(::decodeFlexibleBase64) ?: ByteArray(0)
            val waitDurationMillis = item.minimumWaitDuration
                ?.let(::parseProtobufDurationMillis)
                ?: 0L
            val checksumBytes = item.sha256Checksum?.let {
                decodeFlexibleBase64(it)?.takeIf { bytes -> bytes.size == FULL_HASH_BYTES } ?: return null
            }

            val removals = item.compressedRemovals?.let { parseRice32(it) ?: return null }
            val additions4 = item.additionsFourBytes?.let { parseRice32(it) ?: return null }
            val additions32 = item.additionsThirtyTwoBytes?.let { parseRice256(it) ?: return null }

            ParsedHashListUpdate(
                name = name,
                versionBytes = versionBytes,
                partialUpdate = item.partialUpdate,
                compressedRemovals = removals,
                minimumWaitDurationMillis = waitDurationMillis,
                sha256ChecksumBytes = checksumBytes,
                additionsFourBytes = additions4,
                additionsThirtyTwoBytes = additions32
            )
        }
    }

    fun parseSearchHashesResponseProtobuf(bytes: ByteArray): SearchHashesResult? = runCatching {
        val reader = ProtoReader(bytes)
        val parsedFullHashes = mutableListOf<FullHashMatch>()
        var cacheDurationMillis: Long? = null

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    parseFullHashProto(reader.readSlice())?.let { parsedFullHashes += it }
                }
                2 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    cacheDurationMillis = parseDurationProto(reader.readSlice())
                        ?: return null
                }
                else -> reader.skipField(wireType)
            }
        }

        SearchHashesResult(
            fullHashes = parsedFullHashes,
            cacheDurationMillis = cacheDurationMillis ?: 0L
        )
    }.getOrNull()

    fun parseBatchGetHashListsResponseProtobuf(bytes: ByteArray): List<ParsedHashListUpdate>? = runCatching {
        val reader = ProtoReader(bytes)
        val updates = mutableListOf<ParsedHashListUpdate>()

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    val parsed = parseHashListProto(reader.readSlice()) ?: return null
                    updates += parsed
                }
                else -> reader.skipField(wireType)
            }
        }

        updates
    }.getOrNull()

    private fun parseFullHashProto(reader: ProtoReader): FullHashMatch? {
        var fullHashBytes: ByteArray? = null
        val validDetails = mutableListOf<FullHashDetail>()

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    fullHashBytes = reader.readBytes()
                }
                2 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    parseFullHashDetailProto(reader.readSlice())?.let { validDetails += it }
                }
                else -> reader.skipField(wireType)
            }
        }

        val hash = fullHashBytes?.takeIf { it.size == FULL_HASH_BYTES } ?: return null
        if (validDetails.isEmpty()) return null
        return FullHashMatch(
            fullHashHex = hash.toHexLower(),
            details = validDetails
        )
    }

    private fun parseFullHashDetailProto(reader: ProtoReader): FullHashDetail? {
        var threatType = GoogleSafeBrowsingThreatType.THREAT_TYPE_UNSPECIFIED
        val attributes = mutableListOf<GoogleSafeBrowsingThreatAttribute>()

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_VARINT)
                    threatType = threatTypeFromProtoNumber(reader.readVarint())
                }
                2 -> {
                    when (wireType) {
                        WIRE_VARINT -> {
                            attributes += threatAttributeFromProtoNumber(reader.readVarint())
                        }
                        WIRE_LENGTH_DELIMITED -> {
                            val packed = reader.readSlice()
                            while (packed.hasRemaining()) {
                                attributes += threatAttributeFromProtoNumber(packed.readVarint())
                            }
                        }
                        else -> throw IllegalArgumentException("Unexpected wire type for attributes")
                    }
                }
                else -> reader.skipField(wireType)
            }
        }

        if (!threatType.isActionable || attributes.any { !it.isRecognized }) {
            return null
        }
        return FullHashDetail(
            threatType = threatType,
            attributes = attributes
        )
    }

    private fun parseHashListProto(reader: ProtoReader): ParsedHashListUpdate? {
        var name: String? = null
        var versionBytes = ByteArray(0)
        var partialUpdate = false
        var additions4: RiceDeltaEncoded32? = null
        var compressedRemovals: RiceDeltaEncoded32? = null
        var minimumWaitDurationMillis = 0L
        var sha256ChecksumBytes: ByteArray? = null
        var additions32: RiceDeltaEncoded256? = null

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    name = reader.readString()
                }
                2 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    versionBytes = reader.readBytes()
                }
                3 -> {
                    require(wireType == WIRE_VARINT)
                    partialUpdate = reader.readVarint() != 0L
                }
                4 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    additions4 = parseRice32Proto(reader.readSlice())
                }
                5 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    compressedRemovals = parseRice32Proto(reader.readSlice())
                }
                6 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    minimumWaitDurationMillis = parseDurationProto(reader.readSlice()) ?: return null
                }
                7 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    val checksum = reader.readBytes()
                    if (checksum.isNotEmpty()) {
                        if (checksum.size != FULL_HASH_BYTES) return null
                        sha256ChecksumBytes = checksum
                    }
                }
                11 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    additions32 = parseRice256Proto(reader.readSlice())
                }
                else -> reader.skipField(wireType)
            }
        }

        val validName = name?.takeIf { it.isNotBlank() } ?: return null
        return ParsedHashListUpdate(
            name = validName,
            versionBytes = versionBytes,
            partialUpdate = partialUpdate,
            compressedRemovals = compressedRemovals,
            minimumWaitDurationMillis = minimumWaitDurationMillis,
            sha256ChecksumBytes = sha256ChecksumBytes,
            additionsFourBytes = additions4,
            additionsThirtyTwoBytes = additions32
        )
    }

    private fun parseRice32Proto(reader: ProtoReader): RiceDeltaEncoded32 {
        var firstValue = 0L
        var riceParameter = 0
        var entriesCount = 0
        var encodedData = ByteArray(0)

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_VARINT)
                    firstValue = reader.readVarint() and 0xFFFFFFFFL
                }
                2 -> {
                    require(wireType == WIRE_VARINT)
                    riceParameter = reader.readVarint().toInt()
                }
                3 -> {
                    require(wireType == WIRE_VARINT)
                    entriesCount = reader.readVarint().toInt()
                }
                4 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    encodedData = reader.readBytes()
                }
                else -> reader.skipField(wireType)
            }
        }

        return RiceDeltaEncoded32(
            firstValue = firstValue,
            riceParameter = riceParameter,
            entriesCount = entriesCount,
            encodedData = encodedData
        )
    }

    private fun parseRice256Proto(reader: ProtoReader): RiceDeltaEncoded256 {
        var part1 = 0L
        var part2 = 0L
        var part3 = 0L
        var part4 = 0L
        var riceParameter = 0
        var entriesCount = 0
        var encodedData = ByteArray(0)

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_VARINT)
                    part1 = reader.readVarint()
                }
                2 -> {
                    require(wireType == WIRE_FIXED64)
                    part2 = reader.readFixed64LittleEndian()
                }
                3 -> {
                    require(wireType == WIRE_FIXED64)
                    part3 = reader.readFixed64LittleEndian()
                }
                4 -> {
                    require(wireType == WIRE_FIXED64)
                    part4 = reader.readFixed64LittleEndian()
                }
                5 -> {
                    require(wireType == WIRE_VARINT)
                    riceParameter = reader.readVarint().toInt()
                }
                6 -> {
                    require(wireType == WIRE_VARINT)
                    entriesCount = reader.readVarint().toInt()
                }
                7 -> {
                    require(wireType == WIRE_LENGTH_DELIMITED)
                    encodedData = reader.readBytes()
                }
                else -> reader.skipField(wireType)
            }
        }

        return RiceDeltaEncoded256(
            firstValueParts = longArrayOf(part1, part2, part3, part4),
            riceParameter = riceParameter,
            entriesCount = entriesCount,
            encodedData = encodedData
        )
    }

    private fun parseDurationProto(reader: ProtoReader): Long? {
        var seconds = 0L
        var nanos = 0L

        while (reader.hasRemaining()) {
            val tag = reader.readTag()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 -> {
                    require(wireType == WIRE_VARINT)
                    seconds = reader.readVarint()
                }
                2 -> {
                    require(wireType == WIRE_VARINT)
                    nanos = reader.readVarint()
                }
                else -> reader.skipField(wireType)
            }
        }

        if (seconds < 0L || nanos < 0L || nanos > 999_999_999L) return null
        if (seconds > Long.MAX_VALUE / 1000L - 1L) return Long.MAX_VALUE
        return seconds * 1000L + nanos / 1_000_000L
    }

    private fun threatTypeFromProtoNumber(value: Long): GoogleSafeBrowsingThreatType =
        when (value) {
            0L -> GoogleSafeBrowsingThreatType.THREAT_TYPE_UNSPECIFIED
            1L -> GoogleSafeBrowsingThreatType.MALWARE
            2L -> GoogleSafeBrowsingThreatType.SOCIAL_ENGINEERING
            3L -> GoogleSafeBrowsingThreatType.UNWANTED_SOFTWARE
            4L -> GoogleSafeBrowsingThreatType.POTENTIALLY_HARMFUL_APPLICATION
            else -> GoogleSafeBrowsingThreatType.UNKNOWN
        }

    private fun threatAttributeFromProtoNumber(value: Long): GoogleSafeBrowsingThreatAttribute =
        when (value) {
            0L -> GoogleSafeBrowsingThreatAttribute.THREAT_ATTRIBUTE_UNSPECIFIED
            1L -> GoogleSafeBrowsingThreatAttribute.CANARY
            2L -> GoogleSafeBrowsingThreatAttribute.FRAME_ONLY
            else -> GoogleSafeBrowsingThreatAttribute.UNKNOWN
        }

    private fun shouldParseAsJson(bodyBytes: ByteArray, contentType: String?): Boolean {
        if (contentType != null) {
            if (contentType.contains("json", ignoreCase = true)) return true
            if (contentType.contains("protobuf", ignoreCase = true) ||
                contentType.contains("octet-stream", ignoreCase = true)
            ) {
                return false
            }
        }
        val firstNonWhitespace = bodyBytes.firstOrNull { byte ->
            val ch = byte.toInt() and 0xFF
            ch != ' '.code && ch != '\t'.code && ch != '\r'.code && ch != '\n'.code
        }
        return firstNonWhitespace == '{'.code.toByte()
    }

    private class ProtoReader(
        private val buffer: ByteArray,
        private var pos: Int = 0,
        private val end: Int = buffer.size
    ) {
        fun hasRemaining(): Boolean = pos < end

        fun readTag(): Int {
            val raw = readVarint()
            require(raw in 1L..0xFFFFFFFFL) { "Invalid protobuf tag" }
            return raw.toInt()
        }

        fun readVarint(): Long {
            var result = 0L
            var shift = 0
            while (shift < 64) {
                require(pos < end) { "Truncated varint" }
                val b = buffer[pos++].toInt() and 0xFF
                result = result or ((b.toLong() and 0x7FL) shl shift)
                if ((b and 0x80) == 0) {
                    return result
                }
                shift += 7
            }
            throw IllegalArgumentException("Malformed varint")
        }

        fun readFixed64LittleEndian(): Long {
            require(pos + 8 <= end) { "Truncated fixed64" }
            var value = 0L
            for (i in 0 until 8) {
                value = value or ((buffer[pos++].toLong() and 0xFFL) shl (i * 8))
            }
            return value
        }

        fun readBytes(): ByteArray {
            val lengthLong = readVarint()
            require(lengthLong in 0L..(end - pos).toLong()) { "Invalid length-delimited field" }
            val length = lengthLong.toInt()
            val out = buffer.copyOfRange(pos, pos + length)
            pos += length
            return out
        }

        fun readString(): String = String(readBytes(), Charsets.UTF_8)

        fun readSlice(): ProtoReader {
            val lengthLong = readVarint()
            require(lengthLong in 0L..(end - pos).toLong()) { "Invalid embedded message length" }
            val length = lengthLong.toInt()
            val slice = ProtoReader(buffer, pos, pos + length)
            pos += length
            return slice
        }

        fun skipField(wireType: Int) {
            when (wireType) {
                WIRE_VARINT -> readVarint()
                WIRE_FIXED64 -> {
                    require(pos + 8 <= end) { "Truncated fixed64 skip" }
                    pos += 8
                }
                WIRE_LENGTH_DELIMITED -> {
                    val lengthLong = readVarint()
                    require(lengthLong in 0L..(end - pos).toLong()) { "Invalid skip length" }
                    pos += lengthLong.toInt()
                }
                WIRE_FIXED32 -> {
                    require(pos + 4 <= end) { "Truncated fixed32 skip" }
                    pos += 4
                }
                else -> throw IllegalArgumentException("Unsupported protobuf wire type: $wireType")
            }
        }
    }

    fun parseProtobufDurationMillis(raw: String?): Long? {
        val trimmed = raw?.trim()?.takeIf { it.endsWith("s") } ?: return null
        val numberPart = trimmed.dropLast(1)
        if (numberPart.isEmpty()) return null
        val dotIndex = numberPart.indexOf('.')
        return runCatching {
            if (dotIndex < 0) {
                val seconds = numberPart.toLong()
                if (seconds < 0L) return null
                seconds * 1000L
            } else {
                val secondsPart = numberPart.substring(0, dotIndex).ifEmpty { "0" }.toLong()
                val fracPart = numberPart.substring(dotIndex + 1)
                if (secondsPart < 0L || !fracPart.all(Char::isDigit)) return null
                val millisFraction = fracPart.padEnd(3, '0').take(3).toLong()
                secondsPart * 1000L + millisFraction
            }
        }.getOrNull()
    }

    fun decodeFlexibleBase64(value: String): ByteArray? {
        val trimmed = value.trim()
        if (trimmed.isEmpty()) return ByteArray(0)
        return runCatching { Base64.getDecoder().decode(trimmed) }.getOrNull()
            ?: runCatching { Base64.getUrlDecoder().decode(trimmed) }.getOrNull()
    }

    private fun parseRice32(dto: RiceDeltaEncoded32Dto): RiceDeltaEncoded32? {
        val encodedBytes = decodeFlexibleBase64(dto.encodedData.orEmpty()) ?: return null
        return RiceDeltaEncoded32(
            firstValue = dto.firstValue ?: 0L,
            riceParameter = dto.riceParameter ?: 0,
            entriesCount = dto.entriesCount ?: 0,
            encodedData = encodedBytes
        )
    }

    private fun parseRice256(dto: RiceDeltaEncoded256Dto): RiceDeltaEncoded256? {
        val encodedBytes = decodeFlexibleBase64(dto.encodedData.orEmpty()) ?: return null
        val p1 = parseUnsignedLong(dto.firstValueFirstPart) ?: return null
        val p2 = parseUnsignedLong(dto.firstValueSecondPart) ?: return null
        val p3 = parseUnsignedLong(dto.firstValueThirdPart) ?: return null
        val p4 = parseUnsignedLong(dto.firstValueFourthPart) ?: return null
        return RiceDeltaEncoded256(
            firstValueParts = longArrayOf(p1, p2, p3, p4),
            riceParameter = dto.riceParameter ?: 0,
            entriesCount = dto.entriesCount ?: 0,
            encodedData = encodedBytes
        )
    }

    private fun parseUnsignedLong(raw: String?): Long? {
        if (raw.isNullOrBlank()) return 0L
        return raw.trim().toULongOrNull()?.toLong()
    }

    @Serializable
    private data class SearchHashesResponseDto(
        val fullHashes: List<FullHashDto> = emptyList(),
        val cacheDuration: String? = null
    )

    @Serializable
    private data class FullHashDto(
        val fullHash: String? = null,
        val fullHashDetails: List<FullHashDetailDto> = emptyList()
    )

    @Serializable
    private data class FullHashDetailDto(
        val threatType: String? = null,
        val attributes: List<String> = emptyList()
    )

    @Serializable
    private data class BatchGetHashListsResponseDto(
        val hashLists: List<HashListDto> = emptyList()
    )

    @Serializable
    private data class HashListDto(
        val name: String? = null,
        val version: String? = null,
        val partialUpdate: Boolean = false,
        val compressedRemovals: RiceDeltaEncoded32Dto? = null,
        val minimumWaitDuration: String? = null,
        val sha256Checksum: String? = null,
        val additionsFourBytes: RiceDeltaEncoded32Dto? = null,
        val additionsThirtyTwoBytes: RiceDeltaEncoded256Dto? = null
    )

    @Serializable
    private data class RiceDeltaEncoded32Dto(
        val firstValue: Long? = null,
        val riceParameter: Int? = null,
        val entriesCount: Int? = null,
        val encodedData: String? = null
    )

    @Serializable
    private data class RiceDeltaEncoded256Dto(
        val firstValueFirstPart: String? = null,
        val firstValueSecondPart: String? = null,
        val firstValueThirdPart: String? = null,
        val firstValueFourthPart: String? = null,
        val riceParameter: Int? = null,
        val entriesCount: Int? = null,
        val encodedData: String? = null
    )

    private const val FULL_HASH_BYTES = 32
    private const val WIRE_VARINT = 0
    private const val WIRE_FIXED64 = 1
    private const val WIRE_LENGTH_DELIMITED = 2
    private const val WIRE_FIXED32 = 5
}
