package com.sentrix.app.data

/**
 * User-editable personal metadata attached to a saved scan. This never modifies
 * scanner-generated threat levels, scores, or evidence summaries.
 */
data class ScanAnnotation(
    val label: String,
    val note: String,
    val updatedAtEpochMillis: Long
) {
    init {
        require(updatedAtEpochMillis >= 0L) { "Annotation update time must be non-negative." }
    }
}
