package com.sentrix.app.analysis

/**
 * Broad evidence groupings used to calculate confidence separately from risk severity.
 */
enum class EvidenceCategory {
    URL,
    SOCIAL_ENGINEERING,
    CREDENTIAL_REQUEST,
    PAYMENT,
    MALWARE,
    SENDER
}

/**
 * A deterministic set of evidence types that can be supplied by a future scanner.
 * Each type has a documented default risk weight; callers may raise or lower it
 * only when scanner-specific evidence justifies that adjustment.
 */
enum class ThreatIndicatorType(
    val category: EvidenceCategory,
    val defaultWeight: Int,
    val label: String
) {
    SUSPICIOUS_URL(EvidenceCategory.URL, 20, "suspicious URL"),
    LOOKALIKE_DOMAIN(EvidenceCategory.URL, 35, "lookalike domain"),
    IP_ADDRESS_URL(EvidenceCategory.URL, 25, "IP-address URL"),
    SHORTENED_URL(EvidenceCategory.URL, 15, "shortened URL"),
    URGENT_LANGUAGE(EvidenceCategory.SOCIAL_ENGINEERING, 15, "urgent language"),
    CREDENTIAL_REQUEST(EvidenceCategory.CREDENTIAL_REQUEST, 45, "credential request"),
    OTP_REQUEST(EvidenceCategory.CREDENTIAL_REQUEST, 60, "OTP request"),
    UPI_PIN_REQUEST(EvidenceCategory.PAYMENT, 70, "UPI PIN request"),
    PAYMENT_REQUEST(EvidenceCategory.PAYMENT, 30, "payment request"),
    MALWARE_DOWNLOAD_REQUEST(EvidenceCategory.MALWARE, 70, "download request"),
    SENDER_SPOOFING(EvidenceCategory.SENDER, 40, "sender spoofing"),
    REPORTED_PHISHING_URL(EvidenceCategory.URL, 60, "reported phishing URL"),
    GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING(
        EvidenceCategory.URL,
        60,
        "suspected social engineering (Google Safe Browsing)"
    ),
    GOOGLE_SAFE_BROWSING_MALWARE(
        EvidenceCategory.MALWARE,
        60,
        "suspected malware (Google Safe Browsing)"
    ),
    GOOGLE_SAFE_BROWSING_UNWANTED_SOFTWARE(
        EvidenceCategory.MALWARE,
        45,
        "suspected unwanted software (Google Safe Browsing)"
    ),
    GOOGLE_SAFE_BROWSING_PHA(
        EvidenceCategory.MALWARE,
        60,
        "suspected potentially harmful app (Google Safe Browsing)"
    ),
    UNKNOWN(EvidenceCategory.SOCIAL_ENGINEERING, 0, "unclassified evidence");

    val isGoogleSafeBrowsing: Boolean
        get() = this == GOOGLE_SAFE_BROWSING_SOCIAL_ENGINEERING ||
            this == GOOGLE_SAFE_BROWSING_MALWARE ||
            this == GOOGLE_SAFE_BROWSING_UNWANTED_SOFTWARE ||
            this == GOOGLE_SAFE_BROWSING_PHA
}

/**
 * One non-sensitive, explainable piece of detected evidence.
 *
 * [summary] must describe the signal without retaining passwords, OTPs, UPI PINs,
 * or the source message/URL itself.
 */
data class ThreatIndicator(
    val type: ThreatIndicatorType,
    val summary: String,
    val riskWeight: Int = type.defaultWeight
) {
    init {
        require(summary.isNotBlank()) { "Evidence summary must not be blank." }
        require(riskWeight in 0..100) { "Risk weight must be between 0 and 100." }
    }
}

/**
 * Evidence detected for a scan. Repeated evidence of the same type is retained for
 * explanation, but contributes only its highest weight to the aggregate score.
 */
data class ThreatIndicators(
    val detected: List<ThreatIndicator> = emptyList()
) {
    val actionable: List<ThreatIndicator>
        get() = detected.filter { it.riskWeight > 0 }

    val riskScore: Int
        get() = actionable
            .groupBy { it.type }
            .values
            .sumOf { sameType -> sameType.maxOf { it.riskWeight } }
            .coerceAtMost(MAX_RISK_SCORE)

    val uniqueActionableTypeCount: Int
        get() = actionable.map { it.type }.distinct().size

    val actionableCategoryCount: Int
        get() = actionable.map { it.type.category }.distinct().size

    val hasActionableEvidence: Boolean
        get() = actionable.isNotEmpty()

    companion object {
        const val MAX_RISK_SCORE = 100
    }
}
