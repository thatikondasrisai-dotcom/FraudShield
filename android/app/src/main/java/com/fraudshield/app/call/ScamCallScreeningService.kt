package com.fraudshield.app.call

import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.CallScreeningService.CallResponse
import com.fraudshield.app.util.AlertNotifier
import com.fraudshield.app.util.KnownScamNumbers
import com.fraudshield.app.util.Prefs

/**
 * Runs at ring time, before the user answers. Android gives this service a
 * very short window to respond (a few seconds) — this is why the verdict
 * here is a fast local lookup (KnownScamNumbers), NOT an LLM call. An LLM
 * round-trip is too slow to block/flag a call before it stops ringing.
 *
 * Live in-call audio transcription (Whisper -> classifier -> in-call banner,
 * as described in the original plan) is a separate, heavier feature not
 * included in this scaffold — it needs a foreground service capturing call
 * audio via CallRedirectionService/telecom APIs, which has its own privacy
 * review requirements on Play Store beyond call screening. Build and test
 * that as its own follow-up phase once basic call screening works.
 */
class ScamCallScreeningService : CallScreeningService() {

    override fun onScreenCall(callDetails: Call.Details) {
        val number = callDetails.handle?.schemeSpecificPart

        // Cross-channel correlation (project plan Section 8.6): an OTP that
        // arrived moments ago, followed by any call — regardless of what the
        // caller ID shows, since displayed identity is spoofable (Section 4)
        // — is a distinct, elevated-risk signal fired independently of the
        // known-scam-number lookup below.
        if (Prefs.hasRecentOtpEvent(applicationContext)) {
            AlertNotifier.showOtpFollowedByCallWarning(applicationContext)
        }

        val response = if (number != null && KnownScamNumbers.isKnownScam(applicationContext, number)) {
            AlertNotifier.showScamAlert(
                applicationContext,
                com.fraudshield.app.ClassificationResult(
                    riskScore = 90,
                    riskLevel = "high",
                    category = "other_suspicious",
                    redFlags = listOf("Number matches known scam pattern"),
                    explanation = "This number has been flagged as a likely scam or spam caller.",
                    recommendedAction = "Consider not answering, or answer cautiously and never share OTP/bank details."
                ),
                sourcePackage = "call:$number"
            )

            CallResponse.Builder()
                .setDisallowCall(false) // flag, don't auto-block — avoid false-positive lockouts
                .setRejectCall(false)
                .setSkipNotification(false)
                .build()
        } else {
            CallResponse.Builder()
                .setDisallowCall(false)
                .setRejectCall(false)
                .build()
        }

        respondToCall(callDetails, response)
    }
}
