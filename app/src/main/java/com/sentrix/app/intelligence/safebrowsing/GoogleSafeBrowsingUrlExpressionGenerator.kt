package com.sentrix.app.intelligence.safebrowsing

import com.sentrix.app.scanner.PublicSuffixList
import java.net.IDN
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale

data class GeneratedUrlHashes(
    val canonicalUrl: String,
    val expressions: List<String>,
    val expressionHashes: List<ByteArray>,
    val hashPrefixes: List<ByteArray>
) {
    val fullHashHexSet: Set<String> = expressionHashes.map { it.toHexLower() }.toSet()
    val uniquePrefixHexList: List<String> = hashPrefixes.map { it.toHexLower() }.distinct()
    val uniquePrefixBase64UrlList: List<String> = hashPrefixes
        .distinctBy { it.toHexLower() }
        .map { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
}

/**
 * Implements Google Safe Browsing v5 URL canonicalization, host-suffix / path-prefix
 * expression generation, SHA-256 hashing, and 4-byte prefix extraction per
 * `https://developers.google.com/safe-browsing/reference/URLs.and.Hashing`.
 */
class GoogleSafeBrowsingUrlExpressionGenerator(
    private val publicSuffixList: PublicSuffixList = PublicSuffixList.default()
) {
    fun generate(rawUrl: String): GeneratedUrlHashes? {
        val canonical = canonicalizeUrl(rawUrl) ?: return null
        val expressions = generateExpressions(
            canonicalHost = canonical.host,
            isIpLiteral = canonical.isIpLiteral,
            canonicalPath = canonical.path,
            canonicalQuery = canonical.query
        )
        if (expressions.isEmpty()) return null

        val digest = MessageDigest.getInstance("SHA-256")
        val fullHashes = expressions.map { expression ->
            digest.reset()
            digest.digest(expression.toByteArray(Charsets.UTF_8))
        }
        val prefixes = fullHashes
            .map { full -> full.copyOfRange(0, PREFIX_BYTES) }
            .distinctBy { it.toHexLower() }

        return GeneratedUrlHashes(
            canonicalUrl = canonical.fullCanonicalUrl,
            expressions = expressions,
            expressionHashes = fullHashes,
            hashPrefixes = prefixes
        )
    }

    internal fun canonicalizeUrl(rawUrl: String): CanonicalizedUrlComponents? {
        // Step 1: Remove literal tab (0x09), CR (0x0d), LF (0x0a) characters.
        val cleaned = buildString(rawUrl.length) {
            rawUrl.trim().forEach { ch ->
                if (ch != '\t' && ch != '\r' && ch != '\n') {
                    append(ch)
                }
            }
        }
        if (cleaned.isEmpty()) return null

        // Parse scheme://authority/path?query#fragment according to RFC 2396 boundaries.
        val schemeEnd = cleaned.indexOf("://")
        if (schemeEnd <= 0) return null
        val scheme = cleaned.substring(0, schemeEnd).lowercase(Locale.ROOT)
        if (scheme != "http" && scheme != "https") return null

        var remainder = cleaned.substring(schemeEnd + 3)

        // Step 2: Remove #fragment if present.
        val hashIndex = remainder.indexOf('#')
        if (hashIndex >= 0) {
            remainder = remainder.substring(0, hashIndex)
        }
        if (remainder.isEmpty()) return null

        val authorityEnd = remainder.indexOfFirst { it == '/' || it == '?' }
        val rawAuthority = if (authorityEnd >= 0) remainder.substring(0, authorityEnd) else remainder
        val rawPathAndQuery = if (authorityEnd >= 0) remainder.substring(authorityEnd) else "/"

        val atIndex = rawAuthority.lastIndexOf('@')
        val hostAndPort = if (atIndex >= 0) rawAuthority.substring(atIndex + 1) else rawAuthority
        val rawHost = extractHostFromHostPort(hostAndPort) ?: return null

        val unescapedHost = repeatedlyPercentUnescapeBytes(rawHost.toByteArray(Charsets.UTF_8))
        val hostString = String(unescapedHost, Charsets.UTF_8)
        val canonicalHostResult = canonicalizeHost(hostString) ?: return null

        val queryStart = rawPathAndQuery.indexOf('?')
        val rawPath = if (queryStart >= 0) {
            rawPathAndQuery.substring(0, queryStart).ifEmpty { "/" }
        } else {
            rawPathAndQuery.ifEmpty { "/" }
        }
        val rawQuery = if (queryStart >= 0) rawPathAndQuery.substring(queryStart + 1) else null

        // Step 3: Repeatedly percent-unescape path and query until no percent-escapes remain.
        val unescapedPathBytes = repeatedlyPercentUnescapeBytes(rawPath.toByteArray(Charsets.UTF_8))
        val canonicalPathBytes = canonicalizePathBytes(unescapedPathBytes)
        val escapedPath = percentEscapeBytes(canonicalPathBytes)

        val escapedQuery = rawQuery?.let { query ->
            val unescapedQueryBytes = repeatedlyPercentUnescapeBytes(query.toByteArray(Charsets.UTF_8))
            percentEscapeBytes(unescapedQueryBytes)
        }

        val escapedHost = if (canonicalHostResult.isIpLiteral) {
            canonicalHostResult.host
        } else {
            percentEscapeBytes(canonicalHostResult.host.toByteArray(Charsets.UTF_8))
        }

        val querySuffix = escapedQuery?.let { "?$it" }.orEmpty()
        val fullCanonicalUrl = "$scheme://$escapedHost$escapedPath$querySuffix"

        return CanonicalizedUrlComponents(
            scheme = scheme,
            host = escapedHost,
            isIpLiteral = canonicalHostResult.isIpLiteral,
            path = escapedPath,
            query = escapedQuery,
            fullCanonicalUrl = fullCanonicalUrl
        )
    }

    private fun extractHostFromHostPort(hostPort: String): String? {
        if (hostPort.isEmpty()) return null
        if (hostPort.startsWith("[")) {
            val closeIndex = hostPort.indexOf(']')
            if (closeIndex <= 1) return null
            val after = hostPort.substring(closeIndex + 1)
            if (after.isNotEmpty() && !after.startsWith(':')) return null
            return hostPort.substring(0, closeIndex + 1)
        }
        val colonIndex = hostPort.indexOf(':')
        val host = if (colonIndex >= 0) hostPort.substring(0, colonIndex) else hostPort
        return host.takeIf { it.isNotEmpty() }
    }

    private data class CanonicalHostResult(
        val host: String,
        val isIpLiteral: Boolean
    )

    private fun canonicalizeHost(rawHost: String): CanonicalHostResult? {
        val trimmed = rawHost.trim()
        if (trimmed.isEmpty()) return null

        if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            val inner = trimmed.substring(1, trimmed.length - 1)
            val normalizedIpv6 = normalizeIpv6(inner) ?: return null
            return CanonicalHostResult(
                host = normalizedIpv6.host.lowercase(Locale.ROOT),
                isIpLiteral = true
            )
        }

        // Convert IDN to ASCII Punycode before dot cleanup.
        val asciiHost = if (trimmed.any { it.code > 127 }) {
            runCatching { IDN.toASCII(trimmed, IDN.ALLOW_UNASSIGNED) }.getOrNull() ?: return null
        } else {
            trimmed
        }

        // 1. Remove all leading and trailing dots.
        // 2. Replace consecutive dots with a single dot.
        val collapsedDots = asciiHost
            .trim('.')
            .replace(MULTI_DOT_REGEX, ".")
            .lowercase(Locale.ROOT)
        if (collapsedDots.isEmpty()) return null

        // 3. Parse IPv4 (decimal, octal, hex, <4 components).
        parseFlexibleIpv4(collapsedDots)?.let { ipv4 ->
            return CanonicalHostResult(host = ipv4, isIpLiteral = true)
        }

        return CanonicalHostResult(host = collapsedDots, isIpLiteral = false)
    }

    private fun canonicalizePathBytes(unescapedPath: ByteArray): ByteArray {
        val latin1Path = String(unescapedPath, Charsets.ISO_8859_1)
        val prefixed = if (latin1Path.startsWith("/")) latin1Path else "/$latin1Path"
        val collapsedSlashes = prefixed.replace(MULTI_SLASH_REGEX, "/")

        val hadTrailingSlash = collapsedSlashes.endsWith("/")
        val segments = collapsedSlashes.split('/')
        val resolved = ArrayList<String>(segments.size)
        for (i in 1 until segments.size) {
            val segment = segments[i]
            when (segment) {
                "", "." -> Unit
                ".." -> if (resolved.isNotEmpty()) resolved.removeAt(resolved.lastIndex)
                else -> resolved.add(segment)
            }
        }

        val rebuilt = if (resolved.isEmpty()) {
            "/"
        } else {
            val joined = resolved.joinToString("/", prefix = "/")
            if (hadTrailingSlash) "$joined/" else joined
        }
        return rebuilt.toByteArray(Charsets.ISO_8859_1)
    }

    private fun repeatedlyPercentUnescapeBytes(input: ByteArray): ByteArray {
        var current = input
        repeat(MAX_UNESCAPE_ITERATIONS) {
            val next = unescapeOnce(current)
            if (next == null) {
                return current
            }
            current = next
        }
        return current
    }

    private fun unescapeOnce(input: ByteArray): ByteArray? {
        var changed = false
        val out = java.io.ByteArrayOutputStream(input.size)
        var i = 0
        while (i < input.size) {
            val b = input[i]
            if (b == '%'.code.toByte() && i + 2 < input.size) {
                val hi = hexDigit(input[i + 1])
                val lo = hexDigit(input[i + 2])
                if (hi >= 0 && lo >= 0) {
                    out.write((hi shl 4) or lo)
                    i += 3
                    changed = true
                    continue
                }
            }
            out.write(b.toInt() and 0xFF)
            i++
        }
        return if (changed) out.toByteArray() else null
    }

    private fun percentEscapeBytes(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size)
        for (b in bytes) {
            val unsigned = b.toInt() and 0xFF
            if (unsigned <= 32 || unsigned >= 127 || unsigned == '#'.code || unsigned == '%'.code) {
                sb.append('%')
                sb.append(UPPER_HEX[unsigned ushr 4])
                sb.append(UPPER_HEX[unsigned and 0x0F])
            } else {
                sb.append(unsigned.toChar())
            }
        }
        return sb.toString()
    }

    internal fun generateExpressions(
        canonicalHost: String,
        isIpLiteral: Boolean,
        canonicalPath: String,
        canonicalQuery: String?
    ): List<String> {
        val hostCandidates = buildHostSuffixes(canonicalHost, isIpLiteral)
        val pathCandidates = buildPathPrefixes(canonicalPath, canonicalQuery)

        val expressions = LinkedHashSet<String>(MAX_EXPRESSIONS)
        for (host in hostCandidates) {
            for (path in pathCandidates) {
                expressions.add("$host$path")
                if (expressions.size >= MAX_EXPRESSIONS) {
                    return expressions.toList()
                }
            }
        }
        return expressions.toList()
    }

    private fun buildHostSuffixes(canonicalHost: String, isIpLiteral: Boolean): List<String> {
        if (isIpLiteral) {
            return listOf(canonicalHost)
        }

        val suffixes = LinkedHashSet<String>(MAX_HOST_CANDIDATES)
        suffixes.add(canonicalHost)

        val labels = canonicalHost.split('.').filter { it.isNotEmpty() }
        if (labels.size <= 1) {
            return suffixes.toList()
        }

        val registrableDomain = publicSuffixList.extractDomainParts(canonicalHost).registrableDomain
        val baseLabelCount = registrableDomain
            ?.split('.')
            ?.size
            ?.takeIf { it in 1..labels.size }
            ?: 2.coerceAtMost(labels.size)

        // Start from eTLD+1 and add up to 3 leading components (4 entries), plus exact host (5 max).
        val maxLeadingComponents = 3
        for (extra in maxLeadingComponents downTo 0) {
            val targetLabelCount = baseLabelCount + extra
            if (targetLabelCount in baseLabelCount..labels.size) {
                val candidate = labels.takeLast(targetLabelCount).joinToString(".")
                suffixes.add(candidate)
                if (suffixes.size >= MAX_HOST_CANDIDATES) {
                    break
                }
            }
        }
        return suffixes.toList().take(MAX_HOST_CANDIDATES)
    }

    private fun buildPathPrefixes(canonicalPath: String, canonicalQuery: String?): List<String> {
        val prefixes = LinkedHashSet<String>(MAX_PATH_CANDIDATES)
        if (canonicalQuery != null) {
            prefixes.add("$canonicalPath?$canonicalQuery")
        }
        prefixes.add(canonicalPath)
        prefixes.add("/")

        // Up to four paths starting from '/' and successively appending up to 3 directory components.
        val lastSlash = canonicalPath.lastIndexOf('/')
        if (lastSlash > 0) {
            val directoryPart = canonicalPath.substring(1, lastSlash)
            val components = directoryPart.split('/').filter { it.isNotEmpty() }.take(MAX_DIR_PREFIXES)
            val current = StringBuilder("/")
            for (component in components) {
                current.append(component).append('/')
                prefixes.add(current.toString())
            }
        }
        return prefixes.toList().take(MAX_PATH_CANDIDATES)
    }

    private fun parseFlexibleIpv4(host: String): String? {
        val parts = host.split('.')
        if (parts.isEmpty() || parts.size > 4 || parts.any { it.isEmpty() }) return null
        val values = LongArray(parts.size)
        for (i in parts.indices) {
            val parsed = parseIpv4Part(parts[i]) ?: return null
            values[i] = parsed
        }
        val ipv4Long: Long = when (parts.size) {
            1 -> {
                if (values[0] > 0xFFFFFFFFL) return null
                values[0]
            }
            2 -> {
                if (values[0] > 0xFFL || values[1] > 0xFFFFFFL) return null
                (values[0] shl 24) or values[1]
            }
            3 -> {
                if (values[0] > 0xFFL || values[1] > 0xFFL || values[2] > 0xFFFFL) return null
                (values[0] shl 24) or (values[1] shl 16) or values[2]
            }
            4 -> {
                if (values.any { it > 0xFFL }) return null
                (values[0] shl 24) or (values[1] shl 16) or (values[2] shl 8) or values[3]
            }
            else -> return null
        }

        val b1 = (ipv4Long ushr 24) and 0xFFL
        val b2 = (ipv4Long ushr 16) and 0xFFL
        val b3 = (ipv4Long ushr 8) and 0xFFL
        val b4 = ipv4Long and 0xFFL
        return "$b1.$b2.$b3.$b4"
    }

    private fun parseIpv4Part(part: String): Long? {
        return when {
            part.startsWith("0x", ignoreCase = true) -> {
                val hex = part.substring(2)
                if (hex.isEmpty() || hex.length > 8 || !hex.all { it.isHexDigit() }) null
                else hex.toLongOrNull(16)
            }
            part.length > 1 && part.startsWith('0') -> {
                if (!part.all { it in '0'..'7' }) null
                else part.toLongOrNull(8)
            }
            else -> {
                if (!part.all(Char::isDigit)) null
                else part.toLongOrNull(10)
            }
        }?.takeIf { it >= 0L }
    }

    private data class NormalizedIpv6Result(
        val host: String
    )

    private fun normalizeIpv6(rawInner: String): NormalizedIpv6Result? {
        if (rawInner.isEmpty()) return null
        val groups = IntArray(8)
        val doubleColonParts = rawInner.split("::", limit = 3)
        if (doubleColonParts.size > 2) return null

        val leftGroups = mutableListOf<Int>()
        val rightGroups = mutableListOf<Int>()

        fun parseSegmentList(segmentText: String, target: MutableList<Int>, allowTrailingIpv4: Boolean): Boolean {
            if (segmentText.isEmpty()) return true
            val tokens = segmentText.split(':')
            for (index in tokens.indices) {
                val token = tokens[index]
                if (token.isEmpty()) return false
                if (token.contains('.')) {
                    if (!allowTrailingIpv4 || index != tokens.lastIndex) return false
                    val ipv4 = parseFlexibleIpv4(token) ?: return false
                    val octets = ipv4.split('.').map { it.toInt() }
                    target.add((octets[0] shl 8) or octets[1])
                    target.add((octets[2] shl 8) or octets[3])
                } else {
                    if (token.length > 4 || !token.all { it.isHexDigit() }) return false
                    target.add(token.toInt(16))
                }
            }
            return true
        }

        if (doubleColonParts.size == 1) {
            if (!parseSegmentList(doubleColonParts[0], leftGroups, allowTrailingIpv4 = true)) return null
            if (leftGroups.size != 8) return null
            for (i in 0 until 8) groups[i] = leftGroups[i]
        } else {
            if (!parseSegmentList(doubleColonParts[0], leftGroups, allowTrailingIpv4 = false)) return null
            if (!parseSegmentList(doubleColonParts[1], rightGroups, allowTrailingIpv4 = true)) return null
            val zeroCount = 8 - leftGroups.size - rightGroups.size
            if (zeroCount < 1) return null
            var idx = 0
            for (g in leftGroups) groups[idx++] = g
            repeat(zeroCount) { groups[idx++] = 0 }
            for (g in rightGroups) groups[idx++] = g
        }

        // Convert IPv4-mapped [::ffff:a.b.c.d] to a.b.c.d
        val isIpv4Mapped = groups[0] == 0 && groups[1] == 0 && groups[2] == 0 &&
            groups[3] == 0 && groups[4] == 0 && groups[5] == 0xFFFF
        if (isIpv4Mapped) {
            return NormalizedIpv6Result(hextetsToIpv4(groups[6], groups[7]))
        }

        // Convert NAT64 well-known prefix [64:ff9b::a.b.c.d] to a.b.c.d
        val isNat64 = groups[0] == 0x0064 && groups[1] == 0xFF9B &&
            groups[2] == 0 && groups[3] == 0 && groups[4] == 0 && groups[5] == 0
        if (isNat64) {
            return NormalizedIpv6Result(hextetsToIpv4(groups[6], groups[7]))
        }

        // RFC 5952 canonical compression: longest run of >=2 zeros.
        var bestStart = -1
        var bestLen = 0
        var runStart = -1
        var runLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (runStart == -1) runStart = i
                runLen++
                if (runLen > bestLen) {
                    bestStart = runStart
                    bestLen = runLen
                }
            } else {
                runStart = -1
                runLen = 0
            }
        }
        if (bestLen < 2) {
            bestStart = -1
            bestLen = 0
        }

        val sb = StringBuilder("[")
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
            } else {
                if (i > 0 && i != bestStart + bestLen) {
                    sb.append(':')
                }
                sb.append(groups[i].toString(16))
                i++
            }
        }
        sb.append(']')
        return NormalizedIpv6Result(sb.toString())
    }

    private fun hextetsToIpv4(hi: Int, lo: Int): String {
        val b1 = (hi ushr 8) and 0xFF
        val b2 = hi and 0xFF
        val b3 = (lo ushr 8) and 0xFF
        val b4 = lo and 0xFF
        return "$b1.$b2.$b3.$b4"
    }

    private fun hexDigit(b: Byte): Int = when (val c = b.toInt().toChar()) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }

    private fun Char.isHexDigit(): Boolean =
        this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

    internal data class CanonicalizedUrlComponents(
        val scheme: String,
        val host: String,
        val isIpLiteral: Boolean,
        val path: String,
        val query: String?,
        val fullCanonicalUrl: String
    )

    companion object {
        private const val PREFIX_BYTES = 4
        private const val MAX_UNESCAPE_ITERATIONS = 16
        private const val MAX_HOST_CANDIDATES = 5
        private const val MAX_PATH_CANDIDATES = 6
        private const val MAX_DIR_PREFIXES = 3
        private const val MAX_EXPRESSIONS = 30
        private val UPPER_HEX = "0123456789ABCDEF".toCharArray()
        private val MULTI_DOT_REGEX = Regex("\\.{2,}")
        private val MULTI_SLASH_REGEX = Regex("/{2,}")
    }
}

internal fun ByteArray.toHexLower(): String {
    val hexChars = "0123456789abcdef"
    return buildString(size * 2) {
        this@toHexLower.forEach { b ->
            val u = b.toInt() and 0xFF
            append(hexChars[u ushr 4])
            append(hexChars[u and 0x0F])
        }
    }
}

internal fun String.hexToByteArrayOrNull(): ByteArray? {
    if (length % 2 != 0) return null
    return ByteArray(length / 2) { i ->
        val hi = substring(i * 2, i * 2 + 1).toIntOrNull(16) ?: return null
        val lo = substring(i * 2 + 1, i * 2 + 2).toIntOrNull(16) ?: return null
        ((hi shl 4) or lo).toByte()
    }
}
