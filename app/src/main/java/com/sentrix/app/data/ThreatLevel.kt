package com.sentrix.app.data

/**
 * The severity assigned to a scan. UNKNOWN means there was not enough actionable
 * evidence to make a risk assessment; it is never a claim that content is safe.
 */
enum class ThreatLevel {
    UNKNOWN,
    LOW,
    MEDIUM,
    HIGH
}
