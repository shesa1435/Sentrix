package com.sentrix.app.scanner

import com.sentrix.app.analysis.ThreatIndicator
import com.sentrix.app.analysis.ThreatIndicatorType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MessageScannerTest {
    private val scanner = MessageScanner()

    @Test
    fun emptyMessageProducesUnknownEvidence() {
        val evidence = scanner.scan("   ").detected

        assertEquals(listOf(ThreatIndicatorType.UNKNOWN), evidence.types())
        assertEquals("Message input is empty.", evidence.single().summary)
    }

    @Test
    fun ordinaryHarmlessMessageProducesNoIndicators() {
        val evidence = scanner.scan("Lunch is at 1 PM. See you there.").detected

        assertTrue(evidence.isEmpty())
    }

    @Test
    fun accountSuspensionThreatProducesUrgencyEvidence() {
        val evidence = scanner.scan(
            "Your account will be suspended today. Verify immediately to avoid losing access."
        ).detected

        assertEquals(listOf(ThreatIndicatorType.URGENT_LANGUAGE), evidence.types())
    }

    @Test
    fun passwordRequestProducesCredentialEvidence() {
        val evidence = scanner.scan("Please send your password to restore your account.").detected

        assertEquals(listOf(ThreatIndicatorType.CREDENTIAL_REQUEST), evidence.types())
    }

    @Test
    fun otpRequestProducesOtpEvidence() {
        val evidence = scanner.scan("Forward the OTP to complete the account verification.").detected

        assertEquals(listOf(ThreatIndicatorType.OTP_REQUEST), evidence.types())
    }

    @Test
    fun upiPinRequestToReceiveMoneyProducesUpiPinEvidence() {
        val evidence = scanner.scan("Enter your UPI PIN to receive the money.").detected

        assertEquals(listOf(ThreatIndicatorType.UPI_PIN_REQUEST), evidence.types())
    }

    @Test
    fun ordinaryUpiMentionProducesNoEvidence() {
        val evidence = scanner.scan("You can use UPI to pay at many stores.").detected

        assertTrue(evidence.isEmpty())
    }

    @Test
    fun unexpectedPaymentRequestProducesPaymentEvidence() {
        val evidence = scanner.scan("Pay a processing fee to reactivate your account.").detected

        assertEquals(listOf(ThreatIndicatorType.PAYMENT_REQUEST), evidence.types())
    }

    @Test
    fun fakeRewardPaymentRequestProducesPaymentEvidence() {
        val evidence = scanner.scan("Congratulations! To claim your reward, pay a processing fee.").detected

        assertEquals(listOf(ThreatIndicatorType.PAYMENT_REQUEST), evidence.types())
    }

    @Test
    fun unofficialApkInstallationRequestProducesMalwareEvidence() {
        val evidence = scanner.scan("Install this APK to receive your reward.").detected

        assertEquals(listOf(ThreatIndicatorType.MALWARE_DOWNLOAD_REQUEST), evidence.types())
    }

    @Test
    fun ordinaryUrlInsideMessageProducesNoEvidence() {
        val evidence = scanner.scan("Read the guide at https://example.com/guide.").detected

        assertTrue(evidence.isEmpty())
    }

    @Test
    fun shortenedUrlInsideMessageProducesUrlEvidence() {
        val evidence = scanner.scan("Read this offer: https://bit.ly/example").detected

        assertEquals(listOf(ThreatIndicatorType.SHORTENED_URL), evidence.types())
    }

    @Test
    fun multipleIndependentSignalsAreMergedOncePerType() {
        val evidence = scanner.scan(
            "Your account will be suspended today. Send your password and OTP immediately."
        ).detected

        assertEquals(
            listOf(
                ThreatIndicatorType.URGENT_LANGUAGE,
                ThreatIndicatorType.CREDENTIAL_REQUEST,
                ThreatIndicatorType.OTP_REQUEST
            ),
            evidence.types()
        )
    }

    @Test
    fun repeatedEvidencePatternsProduceOneIndicator() {
        val evidence = scanner.scan("Send your OTP now. Forward the OTP immediately.").detected

        assertEquals(listOf(ThreatIndicatorType.OTP_REQUEST), evidence.types())
    }

    @Test
    fun educationalCredentialWarningDoesNotProduceCredentialEvidence() {
        val evidence = scanner.scan("Security reminder: never share your password or OTP with anyone.").detected

        assertTrue(evidence.isEmpty())
    }

    @Test
    fun summariesDoNotExposeSensitiveInputOrUrls() {
        val message = "Send your password hunter2 and OTP 123456. Visit https://bit.ly/private?token=secret"
        val summaries = scanner.scan(message).detected.map { it.summary }

        assertEquals(
            listOf(
                ThreatIndicatorType.CREDENTIAL_REQUEST,
                ThreatIndicatorType.OTP_REQUEST,
                ThreatIndicatorType.SHORTENED_URL
            ),
            scanner.scan(message).detected.types()
        )
        summaries.forEach { summary ->
            assertFalse(summary.contains("hunter2"))
            assertFalse(summary.contains("123456"))
            assertFalse(summary.contains("bit.ly"))
            assertFalse(summary.contains("token=secret"))
        }
    }

    private fun List<ThreatIndicator>.types(): List<ThreatIndicatorType> = map { it.type }
}
