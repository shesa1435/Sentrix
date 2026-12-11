package com.sentrix.app.scanner

import com.sentrix.app.intelligence.ThreatLookupKeys
import java.net.IDN
import java.net.URI
import java.net.URISyntaxException
import java.security.MessageDigest
import java.util.Locale

enum class InvalidUrlReason {
    EMPTY,
    INVALID_FORMAT,
    MISSING_SCHEME,
    MISSING_HOST,
    INVALID_HOST,
    INVALID_PORT
}

data class DomainParts(
    val registrableDomain: String?,
    val subdomain: String?
)

/**
 * Deterministic, normalized URL representation separated from the original raw input.
 *
 * Canonicalization rules:
 * 1. Scheme is lowercased (`http` or `https`).
 * 2. User-info segments (`user:pass@`) are stripped so credentials/spoofing prefixes
 *    do not pollute lookup keys.
 * 3. Hostname is trimmed of trailing `.`, lowercased, and Unicode IDNs are converted
 *    to ASCII Punycode (`IDN.toASCII`).
 * 4. Default ports (`http:80`, `https:443`) are omitted from [canonicalUrl]; non-default
 *    ports (`1..65535`) are preserved.
 * 5. Empty paths normalize to `/`; non-empty raw paths and raw queries preserve encoding.
 * 6. Client-side `#fragment` values are omitted from [canonicalUrl].
 */
data class NormalizedUrl(
    val scheme: String,
    val normalizedHost: String,
    val registrableDomain: String?,
    val subdomain: String?,
    val effectivePort: Int,
    val explicitPort: Int?,
    val isNonDefaultPort: Boolean,
    val canonicalUrl: String,
    val lookupKeys: ThreatLookupKeys
)

data class UrlStructuralSignals(
    val hasUserInfo: Boolean,
    val isIpAddress: Boolean,
    val isUrlShortener: Boolean,
    val isInternationalizedOrPunycode: Boolean,
    val hasEncodedDelimiter: Boolean,
    val isNonDefaultPort: Boolean
)

sealed interface UrlParseResult {
    data class Valid(
        val normalized: NormalizedUrl,
        val signals: UrlStructuralSignals
    ) : UrlParseResult

    data class NonWebScheme(val scheme: String) : UrlParseResult

    data class Invalid(
        val reason: InvalidUrlReason,
        val diagnosticMessage: String
    ) : UrlParseResult
}

/**
 * Performs deterministic, local-only URL validation, normalization, domain extraction,
 * canonicalization, and structural signal extraction without network or DNS calls.
 */
class UrlNormalizer(
    private val publicSuffixList: PublicSuffixList = PublicSuffixList.default()
) {

    fun parseAndNormalize(urlText: String): UrlParseResult {
        val trimmed = urlText.trim()
        if (trimmed.isEmpty()) {
            return UrlParseResult.Invalid(
                reason = InvalidUrlReason.EMPTY,
                diagnosticMessage = "URL input is empty."
            )
        }

        if (trimmed.any { it.isWhitespace() || it.isISOControl() }) {
            return UrlParseResult.Invalid(
                reason = InvalidUrlReason.INVALID_FORMAT,
                diagnosticMessage = "URL format is invalid."
            )
        }

        val uri = try {
            URI(trimmed)
        } catch (_: URISyntaxException) {
            return UrlParseResult.Invalid(
                reason = InvalidUrlReason.INVALID_FORMAT,
                diagnosticMessage = "URL format is invalid."
            )
        }

        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme.isNullOrBlank()) {
            return UrlParseResult.Invalid(
                reason = InvalidUrlReason.MISSING_SCHEME,
                diagnosticMessage = "URL is missing a scheme."
            )
        }

        if (scheme !in WEB_SCHEMES) {
            return UrlParseResult.NonWebScheme(scheme = scheme)
        }

        val rawAuthority = uri.rawAuthority?.takeIf { it.isNotEmpty() }
            ?: return UrlParseResult.Invalid(
                reason = InvalidUrlReason.MISSING_HOST,
                diagnosticMessage = "URL is missing a valid hostname."
            )

        val authority = parseAuthority(rawAuthority)
        if (authority is AuthorityParseResult.Error) {
            return UrlParseResult.Invalid(
                reason = authority.reason,
                diagnosticMessage = authority.message
            )
        }
        val parsedAuthority = authority as AuthorityParseResult.Success

        val normalizedHost = normalizeHost(parsedAuthority.rawHost)
            ?: return UrlParseResult.Invalid(
                reason = InvalidUrlReason.INVALID_HOST,
                diagnosticMessage = "URL hostname is invalid."
            )

        val isIpLiteral = isIpAddress(normalizedHost)
        if (!isIpLiteral && !isValidDnsHostname(normalizedHost)) {
            return UrlParseResult.Invalid(
                reason = InvalidUrlReason.INVALID_HOST,
                diagnosticMessage = "URL hostname is invalid."
            )
        }

        val rawPort = parsedAuthority.port
        val defaultPort = defaultPortFor(scheme)
        val effectivePort = rawPort ?: defaultPort
        val explicitPort = rawPort?.takeIf { it != defaultPort }
        val isNonDefaultPort = explicitPort != null

        val domainParts = if (isIpLiteral) {
            DomainParts(registrableDomain = null, subdomain = null)
        } else {
            extractDomainParts(normalizedHost)
        }

        val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
        val portSegment = explicitPort?.let { ":$it" }.orEmpty()
        val querySegment = uri.rawQuery?.let { "?$it" }.orEmpty()
        val canonicalUrl = "$scheme://$normalizedHost$portSegment$path$querySegment"

        val lookupKeys = ThreatLookupKeys(
            canonicalUrl = canonicalUrl,
            normalizedHost = normalizedHost,
            registrableDomain = domainParts.registrableDomain,
            urlSha256 = sha256Hex(canonicalUrl),
            hostSha256 = sha256Hex(normalizedHost),
            registrableDomainSha256 = domainParts.registrableDomain?.let(::sha256Hex)
        )

        val isPunycodeOrIdn = !isIpLiteral && (
            containsPunycodeLabel(normalizedHost) ||
                parsedAuthority.rawHost.any { it.code > 127 }
            )

        val signals = UrlStructuralSignals(
            hasUserInfo = parsedAuthority.hasUserInfo,
            isIpAddress = isIpLiteral,
            isUrlShortener = !isIpLiteral && isUrlShortener(normalizedHost),
            isInternationalizedOrPunycode = isPunycodeOrIdn,
            hasEncodedDelimiter = containsEncodedDelimiter(uri),
            isNonDefaultPort = isNonDefaultPort
        )

        return UrlParseResult.Valid(
            normalized = NormalizedUrl(
                scheme = scheme,
                normalizedHost = normalizedHost,
                registrableDomain = domainParts.registrableDomain,
                subdomain = domainParts.subdomain,
                effectivePort = effectivePort,
                explicitPort = explicitPort,
                isNonDefaultPort = isNonDefaultPort,
                canonicalUrl = canonicalUrl,
                lookupKeys = lookupKeys
            ),
            signals = signals
        )
    }

    private sealed interface AuthorityParseResult {
        data class Success(
            val hasUserInfo: Boolean,
            val rawHost: String,
            val port: Int?
        ) : AuthorityParseResult

        data class Error(
            val reason: InvalidUrlReason,
            val message: String
        ) : AuthorityParseResult
    }

    private fun parseAuthority(rawAuthority: String): AuthorityParseResult {
        val atIndex = rawAuthority.lastIndexOf('@')
        val hasUserInfo = atIndex >= 0
        val hostPort = if (hasUserInfo) {
            rawAuthority.substring(atIndex + 1)
        } else {
            rawAuthority
        }

        if (hostPort.isEmpty()) {
            return AuthorityParseResult.Error(
                reason = InvalidUrlReason.MISSING_HOST,
                message = "URL is missing a valid hostname."
            )
        }

        val rawHost: String
        val portString: String?
        if (hostPort.startsWith("[")) {
            val closeBracket = hostPort.indexOf(']')
            if (closeBracket == -1) {
                return AuthorityParseResult.Error(
                    reason = InvalidUrlReason.INVALID_HOST,
                    message = "URL hostname is invalid."
                )
            }
            rawHost = hostPort.substring(0, closeBracket + 1)
            val remainder = hostPort.substring(closeBracket + 1)
            portString = when {
                remainder.isEmpty() -> null
                remainder.startsWith(":") -> remainder.substring(1)
                else -> return AuthorityParseResult.Error(
                    reason = InvalidUrlReason.INVALID_HOST,
                    message = "URL hostname is invalid."
                )
            }
        } else {
            val firstColon = hostPort.indexOf(':')
            val lastColon = hostPort.lastIndexOf(':')
            if (firstColon != lastColon) {
                return AuthorityParseResult.Error(
                    reason = InvalidUrlReason.INVALID_HOST,
                    message = "URL hostname is invalid."
                )
            }
            if (firstColon >= 0) {
                rawHost = hostPort.substring(0, firstColon)
                portString = hostPort.substring(firstColon + 1)
            } else {
                rawHost = hostPort
                portString = null
            }
        }

        if (rawHost.isEmpty()) {
            return AuthorityParseResult.Error(
                reason = InvalidUrlReason.MISSING_HOST,
                message = "URL is missing a valid hostname."
            )
        }

        val port = if (portString != null && portString.isNotEmpty()) {
            val parsedPort = portString.toIntOrNull()
            if (parsedPort == null || parsedPort !in 1..65535) {
                return AuthorityParseResult.Error(
                    reason = InvalidUrlReason.INVALID_PORT,
                    message = "URL specifies an invalid port."
                )
            }
            parsedPort
        } else {
            null
        }

        val hostWithoutRootDot = if (rawHost.endsWith('.')) rawHost.dropLast(1) else rawHost
        if (hostWithoutRootDot.isEmpty()) {
            return AuthorityParseResult.Error(
                reason = InvalidUrlReason.INVALID_HOST,
                message = "URL hostname is invalid."
            )
        }

        return AuthorityParseResult.Success(
            hasUserInfo = hasUserInfo,
            rawHost = hostWithoutRootDot,
            port = port
        )
    }

    private fun normalizeHost(rawHost: String): String? {
        val lowered = rawHost.lowercase(Locale.ROOT)
        if (lowered.startsWith("[") && lowered.endsWith("]")) {
            return lowered
        }
        if (lowered.any { it.code > 127 }) {
            return runCatching {
                IDN.toASCII(lowered, IDN.ALLOW_UNASSIGNED)
                    .let { ascii -> if (ascii.endsWith('.')) ascii.dropLast(1) else ascii }
                    .lowercase(Locale.ROOT)
                    .takeIf { it.isNotBlank() }
            }.getOrNull()
        }
        return lowered
    }

    private fun extractDomainParts(normalizedHost: String): DomainParts =
        publicSuffixList.extractDomainParts(normalizedHost)

    private fun isValidDnsHostname(host: String): Boolean {
        if (host.length > MAX_HOSTNAME_LENGTH) return false
        val labels = host.split('.')
        if (labels.isEmpty()) return false
        if (labels.all { it.all(Char::isDigit) }) return false

        return labels.all { label ->
            label.length in 1..MAX_LABEL_LENGTH &&
                label.matches(VALID_DNS_LABEL)
        }
    }

    private fun isUrlShortener(host: String): Boolean =
        URL_SHORTENER_DOMAINS.any { shortener ->
            host == shortener || host.endsWith(".$shortener")
        }

    private fun containsPunycodeLabel(host: String): Boolean =
        host.split('.').any { label -> label.startsWith(PUNYCODE_PREFIX) }

    private fun containsEncodedDelimiter(uri: URI): Boolean =
        listOfNotNull(uri.rawPath, uri.rawQuery, uri.rawFragment)
            .any { component -> ENCODED_DELIMITER.containsMatchIn(component) }

    private fun isIpAddress(host: String): Boolean {
        if (host.startsWith("[") && host.endsWith("]")) {
            val inner = host.removePrefix("[").removeSuffix("]")
            return isIpv6Literal(inner)
        }
        return isIpv4Address(host)
    }

    private fun isIpv4Address(host: String): Boolean {
        val parts = host.split('.')
        return parts.size == 4 && parts.all { part ->
            part.matches(IPV4_PART) && part.toIntOrNull() in 0..255
        }
    }

    private fun isIpv6Literal(host: String): Boolean =
        host.count { it == ':' } >= 2 && host.matches(IPV6_LITERAL)

    private fun defaultPortFor(scheme: String): Int = when (scheme) {
        "http" -> 80
        "https" -> 443
        else -> -1
    }

    private fun sha256Hex(value: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
        return buildString(digest.size * 2) {
            digest.forEach { byte ->
                val unsigned = byte.toInt() and 0xFF
                append(HEX_CHARS[unsigned ushr 4])
                append(HEX_CHARS[unsigned and 0x0F])
            }
        }
    }

    private companion object {
        const val MAX_HOSTNAME_LENGTH = 253
        const val MAX_LABEL_LENGTH = 63
        const val PUNYCODE_PREFIX = "xn--"
        val HEX_CHARS = "0123456789abcdef".toCharArray()

        val WEB_SCHEMES = setOf("http", "https")
        val VALID_DNS_LABEL = Regex("""[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?""")
        val ENCODED_DELIMITER = Regex("%(?:2f|5c|3f|23|40|25)", RegexOption.IGNORE_CASE)
        val IPV4_PART = Regex("""\d{1,3}""")
        val IPV6_LITERAL = Regex("""[0-9a-fA-F:.]+""")

        val URL_SHORTENER_DOMAINS = setOf(
            "bit.ly",
            "buff.ly",
            "cutt.ly",
            "is.gd",
            "lnkd.in",
            "ow.ly",
            "rb.gy",
            "rebrand.ly",
            "shorturl.at",
            "t.co",
            "tiny.one",
            "tinyurl.com"
        )
    }
}
