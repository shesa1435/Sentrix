package com.sentrix.app.scanner

import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.Reader
import java.net.IDN
import java.util.Locale

enum class PublicSuffixSection {
    ICANN,
    PRIVATE
}

/**
 * Offline Mozilla Public Suffix List (PSL) matcher implementing exact, wildcard (`*.`),
 * and exception (`!`) rules across both ICANN and Private domain sections.
 *
 * Bundled PSL source:
 * - Official Mozilla Public Suffix List (`https://publicsuffix.org/list/public_suffix_list.dat`)
 * - Bundled resource: `sentrix/public_suffix_list.dat` (MPL-2.0)
 * - Update considerations: Static offline bundle updated with app releases; Stage 6D does not
 *   perform network downloads or automatic PSL refreshes.
 *
 * Registrable-domain boundaries derived from PSL data are used only to scope lookup keys and
 * separate multi-tenant hosting suffixes; they must never be used as the sole basis to declare
 * a URL malicious or safe.
 */
class PublicSuffixList internal constructor(
    private val exactIcann: Set<String>,
    private val wildcardIcannParents: Set<String>,
    private val exceptionIcann: Set<String>,
    private val exactPrivate: Set<String>,
    private val wildcardPrivateParents: Set<String>,
    private val exceptionPrivate: Set<String>,
    val isBundledDatasetLoaded: Boolean,
    val sourceVersion: String? = null
) {
    val ruleCount: Int
        get() = exactIcann.size +
            wildcardIcannParents.size +
            exceptionIcann.size +
            exactPrivate.size +
            wildcardPrivateParents.size +
            exceptionPrivate.size

    fun extractDomainParts(
        normalizedHost: String,
        includePrivateDomains: Boolean = true
    ): DomainParts {
        val cleanHost = normalizedHost.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (cleanHost.isEmpty() || cleanHost.startsWith("[")) {
            return DomainParts(registrableDomain = null, subdomain = null)
        }

        val labels = cleanHost.split('.')
        if (labels.size <= 1 || labels.any { it.isEmpty() }) {
            return DomainParts(registrableDomain = null, subdomain = null)
        }

        val suffixLabelCount = findPublicSuffixLabelCount(
            labels = labels,
            includePrivateDomains = includePrivateDomains
        )
        if (suffixLabelCount >= labels.size) {
            return DomainParts(registrableDomain = null, subdomain = null)
        }

        val registrableLabelCount = suffixLabelCount + 1
        val registrableDomain = labels.takeLast(registrableLabelCount).joinToString(".")
        val subdomainCount = labels.size - registrableLabelCount
        val subdomain = if (subdomainCount > 0) {
            labels.take(subdomainCount).joinToString(".")
        } else {
            null
        }

        return DomainParts(
            registrableDomain = registrableDomain,
            subdomain = subdomain
        )
    }

    fun isPublicSuffix(
        normalizedHost: String,
        includePrivateDomains: Boolean = true
    ): Boolean {
        val cleanHost = normalizedHost.trim().trimEnd('.').lowercase(Locale.ROOT)
        if (cleanHost.isEmpty() || cleanHost.startsWith("[")) return false
        val labels = cleanHost.split('.')
        if (labels.size <= 1 || labels.any { it.isEmpty() }) return false
        return findPublicSuffixLabelCount(labels, includePrivateDomains) >= labels.size
    }

    private fun findPublicSuffixLabelCount(
        labels: List<String>,
        includePrivateDomains: Boolean
    ): Int {
        val totalLabels = labels.size

        // Check exception rules first (highest PSL precedence).
        for (startIndex in 0 until totalLabels) {
            val candidate = labels.subList(startIndex, totalLabels).joinToString(".")
            val isException = candidate in exceptionIcann ||
                (includePrivateDomains && candidate in exceptionPrivate)
            if (isException) {
                // Exception rule `!foo.bar` makes `bar` (1 label shorter) the public suffix.
                return (totalLabels - startIndex - 1).coerceAtLeast(1)
            }
        }

        // Check longest exact or wildcard match (smallest startIndex = most labels).
        for (startIndex in 0 until totalLabels) {
            val candidate = labels.subList(startIndex, totalLabels).joinToString(".")
            if (candidate in exactIcann || (includePrivateDomains && candidate in exactPrivate)) {
                return totalLabels - startIndex
            }
            if (startIndex + 1 < totalLabels) {
                val wildcardParent = labels.subList(startIndex + 1, totalLabels).joinToString(".")
                val isWildcard = wildcardParent in wildcardIcannParents ||
                    (includePrivateDomains && wildcardParent in wildcardPrivateParents)
                if (isWildcard) {
                    return totalLabels - startIndex
                }
            }
        }

        // Default implicit `*` rule when no explicit PSL rule matches.
        return 1
    }

    companion object {
        private const val BUNDLED_RESOURCE_PATH = "sentrix/public_suffix_list.dat"
        private const val BEGIN_PRIVATE_MARKER = "===BEGIN PRIVATE DOMAINS==="
        private const val END_PRIVATE_MARKER = "===END PRIVATE DOMAINS==="
        private const val BEGIN_ICANN_MARKER = "===BEGIN ICANN DOMAINS==="
        private const val END_ICANN_MARKER = "===END ICANN DOMAINS==="
        private const val VERSION_PREFIX = "// VERSION:"

        private val cachedDefault: PublicSuffixList by lazy {
            loadBundledOrFallback()
        }

        fun default(): PublicSuffixList = cachedDefault

        fun fromReader(
            reader: Reader,
            isBundledDatasetLoaded: Boolean = false
        ): PublicSuffixList {
            val exactIcann = HashSet<String>(4096)
            val wildcardIcann = HashSet<String>(128)
            val exceptionIcann = HashSet<String>(32)
            val exactPrivate = HashSet<String>(4096)
            val wildcardPrivate = HashSet<String>(128)
            val exceptionPrivate = HashSet<String>(32)

            var section = PublicSuffixSection.ICANN
            var version: String? = null

            BufferedReader(reader).use { buffered ->
                buffered.forEachLine { rawLine ->
                    val trimmed = rawLine.trim()
                    if (trimmed.isEmpty()) return@forEachLine

                    if (trimmed.startsWith("//")) {
                        when {
                            trimmed.contains(BEGIN_PRIVATE_MARKER) -> section = PublicSuffixSection.PRIVATE
                            trimmed.contains(END_PRIVATE_MARKER) -> section = PublicSuffixSection.ICANN
                            trimmed.contains(BEGIN_ICANN_MARKER) -> section = PublicSuffixSection.ICANN
                            trimmed.contains(END_ICANN_MARKER) -> Unit
                            trimmed.startsWith(VERSION_PREFIX) -> {
                                version = trimmed.removePrefix(VERSION_PREFIX).trim()
                                    .takeIf { it.isNotEmpty() }
                            }
                        }
                        return@forEachLine
                    }

                    val ruleToken = trimmed.split(Regex("\\s+"), limit = 2).firstOrNull()
                        ?.takeIf { it.isNotEmpty() }
                        ?: return@forEachLine

                    when {
                        ruleToken.startsWith("!") -> {
                            val normalized = normalizeRuleDomain(ruleToken.substring(1)) ?: return@forEachLine
                            if (section == PublicSuffixSection.ICANN) {
                                exceptionIcann += normalized
                            } else {
                                exceptionPrivate += normalized
                            }
                        }

                        ruleToken.startsWith("*.") -> {
                            val normalizedParent = normalizeRuleDomain(ruleToken.substring(2))
                                ?: return@forEachLine
                            if (section == PublicSuffixSection.ICANN) {
                                wildcardIcann += normalizedParent
                            } else {
                                wildcardPrivate += normalizedParent
                            }
                        }

                        ruleToken == "*" -> Unit

                        else -> {
                            val normalized = normalizeRuleDomain(ruleToken) ?: return@forEachLine
                            if (section == PublicSuffixSection.ICANN) {
                                exactIcann += normalized
                            } else {
                                exactPrivate += normalized
                            }
                        }
                    }
                }
            }

            return PublicSuffixList(
                exactIcann = exactIcann,
                wildcardIcannParents = wildcardIcann,
                exceptionIcann = exceptionIcann,
                exactPrivate = exactPrivate,
                wildcardPrivateParents = wildcardPrivate,
                exceptionPrivate = exceptionPrivate,
                isBundledDatasetLoaded = isBundledDatasetLoaded,
                sourceVersion = version
            )
        }

        private fun loadBundledOrFallback(): PublicSuffixList {
            val stream = PublicSuffixList::class.java.classLoader
                ?.getResourceAsStream(BUNDLED_RESOURCE_PATH)
            if (stream != null) {
                val parsed = runCatching {
                    stream.use { input ->
                        fromReader(
                            reader = InputStreamReader(input, Charsets.UTF_8),
                            isBundledDatasetLoaded = true
                        )
                    }
                }.getOrNull()
                if (parsed != null && parsed.ruleCount > 0) {
                    return parsed
                }
            }

            return PublicSuffixList(
                exactIcann = FALLBACK_ICANN_SUFFIXES,
                wildcardIcannParents = emptySet(),
                exceptionIcann = emptySet(),
                exactPrivate = FALLBACK_PRIVATE_SUFFIXES,
                wildcardPrivateParents = emptySet(),
                exceptionPrivate = emptySet(),
                isBundledDatasetLoaded = false,
                sourceVersion = "fallback-minimal"
            )
        }

        private fun normalizeRuleDomain(rawDomain: String): String? {
            val cleaned = rawDomain.trim().trimEnd('.').lowercase(Locale.ROOT)
            if (cleaned.isEmpty()) return null
            if (cleaned.all { it.code <= 127 }) return cleaned
            return runCatching {
                IDN.toASCII(cleaned, IDN.ALLOW_UNASSIGNED)
                    .trimEnd('.')
                    .lowercase(Locale.ROOT)
                    .takeIf { it.isNotEmpty() }
            }.getOrNull()
        }

        private val FALLBACK_ICANN_SUFFIXES = setOf(
            "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk",
            "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "gov.in", "edu.in",
            "com.au", "net.au", "org.au", "edu.au", "gov.au",
            "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
            "com.br", "net.br", "org.br",
            "com.sg", "org.sg", "edu.sg",
            "co.nz", "org.nz", "co.za", "com.mx", "com.tr", "com.cn", "com.hk", "com.tw"
        )

        private val FALLBACK_PRIVATE_SUFFIXES = setOf(
            "github.io", "pages.dev", "netlify.app", "vercel.app", "herokuapp.com",
            "appspot.com", "firebaseapp.com", "web.app", "blogspot.com", "wordpress.com",
            "duckdns.org", "workers.dev", "azurewebsites.net"
        )
    }
}
