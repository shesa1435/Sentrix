package com.sentrix.app.data

/**
 * A persisted scan result paired with its local database identifier and optional
 * user-authored annotation.
 */
data class SavedScan(
    val id: Long,
    val result: ScanResult,
    val annotation: ScanAnnotation? = null
) {
    init {
        require(id >= 0L) { "Saved scan ID must be non-negative." }
    }
}
