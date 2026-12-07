package com.sentrix.app.ui.navigation

import com.sentrix.app.data.ScanTargetType
import org.junit.Assert.assertEquals
import org.junit.Test

class SentrixNavigationTest {
    @Test
    fun bottomNavigationDestinationsMatchExpectedRoutesAndOrder() {
        val destinations = SentrixDestination.entries

        assertEquals(
            listOf(SentrixDestination.HOME, SentrixDestination.HISTORY, SentrixDestination.SETTINGS),
            destinations
        )
        assertEquals(
            listOf(SentrixRoutes.HOME, SentrixRoutes.HISTORY, SentrixRoutes.SETTINGS),
            destinations.map { it.route }
        )
        assertEquals(listOf("Home", "History", "Settings"), destinations.map { it.label })
        assertEquals(3, destinations.map { it.route }.distinct().size)
    }

    @Test
    fun scannerAndScanDetailRouteBuildersProduceExpectedPaths() {
        assertEquals("scanner/URL", SentrixRoutes.scanner(ScanTargetType.URL))
        assertEquals("scanner/MESSAGE", SentrixRoutes.scanner(ScanTargetType.MESSAGE))
        assertEquals("scan_detail/42", SentrixRoutes.scanDetail(42L))
        assertEquals("results", SentrixRoutes.RESULTS)
        assertEquals("scan_flow", SentrixRoutes.SCAN_FLOW)
    }
}
