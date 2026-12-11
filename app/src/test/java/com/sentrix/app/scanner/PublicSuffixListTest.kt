package com.sentrix.app.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.StringReader

class PublicSuffixListTest {

    @Test
    fun bundledMozillaPublicSuffixListLoadsAndParsesCleanly() {
        val psl = PublicSuffixList.default()

        assertTrue("Expected bundled Mozilla PSL resource to load", psl.isBundledDatasetLoaded)
        assertTrue("Expected full PSL rule set (> 5000 rules), got ${psl.ruleCount}", psl.ruleCount > 5_000)
        assertFalse(psl.sourceVersion.isNullOrBlank())
    }

    @Test
    fun extractsRegistrableDomainsForMultiLabelCountrySuffixes() {
        val psl = PublicSuffixList.default()

        assertEquals(
            DomainParts(registrableDomain = "portal.co.in", subdomain = null),
            psl.extractDomainParts("portal.co.in")
        )
        assertEquals(
            DomainParts(registrableDomain = "bank.co.uk", subdomain = "login.secure"),
            psl.extractDomainParts("login.secure.bank.co.uk")
        )
        assertEquals(
            DomainParts(registrableDomain = "example.com.au", subdomain = "sub"),
            psl.extractDomainParts("sub.example.com.au")
        )
        assertEquals(
            DomainParts(registrableDomain = "council.vic.gov.au", subdomain = "portal"),
            psl.extractDomainParts("portal.council.vic.gov.au")
        )
    }

    @Test
    fun treatsPublicSuffixesThemselvesAsHavingNoRegistrableDomain() {
        val psl = PublicSuffixList.default()

        listOf("co.uk", "co.in", "com.au", "vic.gov.au", "github.io").forEach { suffix ->
            assertTrue("Expected '$suffix' to be recognized as public suffix", psl.isPublicSuffix(suffix))
            assertEquals(
                DomainParts(registrableDomain = null, subdomain = null),
                psl.extractDomainParts(suffix)
            )
        }
    }

    @Test
    fun separatesMultiTenantPrivateHostingSubdomainsAtPublicSuffixBoundary() {
        val psl = PublicSuffixList.default()

        val evilTenant = psl.extractDomainParts("evil-login.github.io")
        val safeTenant = psl.extractDomainParts("docs.github.io")

        assertEquals(DomainParts("evil-login.github.io", null), evilTenant)
        assertEquals(DomainParts("docs.github.io", null), safeTenant)
        assertEquals(
            DomainParts("app-123.pages.dev", "staging"),
            psl.extractDomainParts("staging.app-123.pages.dev")
        )
    }

    @Test
    fun supportsWildcardAndExceptionRulesPerPslSpecification() {
        val customPsl = PublicSuffixList.fromReader(
            StringReader(
                """
                // ===BEGIN ICANN DOMAINS===
                *.ck
                !www.ck
                co.uk
                // ===END ICANN DOMAINS===
                """.trimIndent()
            )
        )

        assertEquals(
            DomainParts(registrableDomain = "site.sub.ck", subdomain = null),
            customPsl.extractDomainParts("site.sub.ck")
        )
        assertNull(customPsl.extractDomainParts("sub.ck").registrableDomain)

        // Exception `!www.ck` overrides `*.ck`, making `ck` the suffix and `www.ck` registrable.
        assertEquals(
            DomainParts(registrableDomain = "www.ck", subdomain = "portal"),
            customPsl.extractDomainParts("portal.www.ck")
        )
        assertFalse(customPsl.isPublicSuffix("www.ck"))
    }
}
