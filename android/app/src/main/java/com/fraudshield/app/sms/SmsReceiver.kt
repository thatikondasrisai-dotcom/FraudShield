package com.fraudshield.app.sms

import android.content.BroadcastReceiver
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import com.fraudshield.app.ClassifierClient
import com.fraudshield.app.util.AlertNotifier
import com.fraudshield.app.util.ClassificationCache
import com.fraudshield.app.util.PreFilter
import com.fraudshield.app.util.Prefs
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Fires on SMS_DELIVER — this broadcast ONLY reaches this receiver when
 * Fraud Shield is set as the default SMS app (Android routes delivery to the
 * default handler only, per the Play Store default-handler requirement).
 *
 * Being the default SMS app means Fraud Shield is now responsible for
 * actually storing the message so the user can see it — that's what
 * writeToSmsProvider does. SmsThreadListActivity + SmsConversationActivity
 * are what make those stored messages visible/readable to the user.
 *
 * IMPORTANT: BroadcastReceiver.onReceive() runs on the main thread and the
 * receiver (and its process) is only guaranteed to stay alive for a short
 * window after onReceive() returns — a bare coroutine launch here would risk
 * getting killed mid-classification before a slow local-LLM response comes
 * back. goAsync() extends that window a bit; it does NOT make it unlimited
 * (Android still enforces a hard timeout, roughly ~10s). If Ollama inference
 * regularly takes longer than that on your hardware, some background SMS
 * scans may still get cut off — moving this to WorkManager or a foreground
 * service would be the robust fix, not done here to keep this scaffold simple.
 */
class SmsReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val isDeliver = intent.action == Telephony.Sms.Intents.SMS_DELIVER_ACTION
        val isReceived = intent.action == "android.provider.Telephony.SMS_RECEIVED"

        if (!isDeliver && !isReceived) return

        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isNullOrEmpty()) return

        val sender = messages[0].originatingAddress ?: "Unknown"
        val fullBody = messages.joinToString("") { it.messageBody ?: "" }

        // Only persist the message when we ARE the default SMS app (SMS_DELIVER).
        // On SMS_RECEIVED the real default app already writes it — writing again
        // would create a duplicate in the user's SMS inbox.
        if (isDeliver) {
            writeToSmsProvider(context, sender, fullBody)
        }

        scanForScam(context, sender, fullBody)
    }

    private fun writeToSmsProvider(context: Context, sender: String, body: String) {
        val values = ContentValues().apply {
            put(Telephony.Sms.ADDRESS, sender)
            put(Telephony.Sms.BODY, body)
            put(Telephony.Sms.DATE, System.currentTimeMillis())
            put(Telephony.Sms.READ, 0)
            put(Telephony.Sms.TYPE, Telephony.Sms.MESSAGE_TYPE_INBOX)
        }
        try {
            context.contentResolver.insert(Telephony.Sms.Inbox.CONTENT_URI, values)
        } catch (e: Exception) {
            android.util.Log.e("SmsReceiver", "Failed to store SMS: ${e.message}")
        }
    }

    private fun scanForScam(context: Context, sender: String, body: String) {
        if (!Prefs.isListenerEnabled(context)) return
        if (body.isBlank()) return

        // Cross-channel correlation (Section 8.6): remember that an OTP just
        // arrived so ScamCallScreeningService can warn if a call follows it.
        if (Prefs.looksLikeOtp(body)) {
            Prefs.recordOtpEvent(context)
        }

        val verdict = PreFilter.evaluate(body)
        if (verdict == PreFilter.Verdict.LIKELY_SAFE) return

        // Obvious pattern (e.g. call-forwarding USSD code) — alert immediately
        // rather than waiting on an LLM round-trip that may be slow or, if
        // Ollama is down, may never come back at all. Still run the full
        // classification in the background below so history/cache get the
        // richer LLM explanation for next time.
        if (verdict == PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
            AlertNotifier.showInstantPreFilterAlert(context, "sms:$sender", PreFilter.isForwardingPattern(body))
        }

        // Same forwarded scam text often lands via SMS from many different
        // numbers — check the cache before spending a real classification call.
        ClassificationCache.get(context, body)?.let { cached ->
            if (cached.riskLevel in setOf("medium", "high", "critical") && verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                AlertNotifier.showScamAlert(context, cached, "sms:$sender")
            }
            return
        }

        // goAsync() tells the OS "give me a bit more time before you're free
        // to kill this process" — required because the classification call
        // below is a real network round-trip, not instant work.
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                // Enforce an 8-second timeout so stalled network/LLM calls complete or cancel
                // before Android's ~10s goAsync threshold forces process termination.
                val outcome = withTimeoutOrNull(8000L) {
                    val client = ClassifierClient(Prefs.getBackendUrl(context), Prefs.getApiKey(context), Prefs.getAiProvider(context))
                    val result = client.classify(body, inputType = "sms")
                    ClassificationCache.put(context, body, result)
                    if (result.riskLevel in setOf("medium", "high", "critical") && verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                        AlertNotifier.showScamAlert(context, result, "sms:$sender")
                    }
                    result
                }
                if (outcome == null) {
                    android.util.Log.w("SmsReceiver", "SMS classification timed out after 8000ms")
                }
            } catch (e: Exception) {
                android.util.Log.w("SmsReceiver", "Classification failed: ${e.message}")
            } finally {
                pendingResult.finish()
            }
        }
    }
}
