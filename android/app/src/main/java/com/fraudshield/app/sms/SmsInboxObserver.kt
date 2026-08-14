package com.fraudshield.app.sms

import android.content.Context
import android.database.ContentObserver
import android.os.Handler
import android.provider.Telephony
import android.util.Log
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
 * Watches content://sms/inbox directly via Android's ContentObserver API.
 *
 * WHY THIS EXISTS:
 * ScamNotificationListener only fires when the SMS app posts a notification to
 * the status bar. If the user has notifications silenced, DND enabled, or is
 * on an OEM ROM that suppresses SMS notifications, that path is completely blind.
 *
 * This observer reads straight from the SMS content provider — the same database
 * every SMS app on Android stores messages into — so it catches ALL incoming SMS
 * regardless of whether any notification ever appears.
 *
 * REQUIRES: READ_SMS permission (runtime grant).
 *
 * HOW IT TRACKS "NEW" MESSAGES:
 * We record the highest SMS _ID we've seen. Any row with an _ID larger than that
 * is definitively new. The last-seen ID is persisted in SharedPreferences so a
 * service restart (e.g. after reboot) doesn't re-scan the entire inbox history.
 */
class SmsInboxObserver(
    handler: Handler,
    private val context: Context,
    private val scope: CoroutineScope
) : ContentObserver(handler) {

    companion object {
        private const val TAG = "SmsInboxObserver"
        private const val PREF_LAST_SMS_ID = "last_observed_sms_id"
    }

    override fun onChange(selfChange: Boolean) {
        super.onChange(selfChange)
        Log.d(TAG, "📬 SMS inbox changed — checking for new messages")
        checkForNewMessages()
    }

    private fun checkForNewMessages() {
        val lastId = getLastSeenId()

        val projection = arrayOf(
            Telephony.Sms._ID,
            Telephony.Sms.ADDRESS,
            Telephony.Sms.BODY,
            Telephony.Sms.DATE,
            Telephony.Sms.TYPE
        )

        // Only fetch inbox rows (type=1) with an ID greater than the last one we processed
        val selection = "${Telephony.Sms.TYPE} = ${Telephony.Sms.MESSAGE_TYPE_INBOX}" +
            if (lastId > 0L) " AND ${Telephony.Sms._ID} > $lastId" else ""

        try {
            context.contentResolver.query(
                Telephony.Sms.Inbox.CONTENT_URI,
                projection,
                selection,
                null,
                "${Telephony.Sms.DATE} ASC"
            )?.use { cursor ->
                val idIdx    = cursor.getColumnIndexOrThrow(Telephony.Sms._ID)
                val addrIdx  = cursor.getColumnIndexOrThrow(Telephony.Sms.ADDRESS)
                val bodyIdx  = cursor.getColumnIndexOrThrow(Telephony.Sms.BODY)

                var maxIdSeen = lastId

                while (cursor.moveToNext()) {
                    val id     = cursor.getLong(idIdx)
                    val sender = cursor.getString(addrIdx) ?: "Unknown"
                    val body   = cursor.getString(bodyIdx) ?: ""

                    Log.d(TAG, "📩 New SMS id=$id from=$sender body=${body.take(40)}…")

                    if (id > maxIdSeen) maxIdSeen = id

                    if (body.isNotBlank()) {
                        scanMessage(sender, body)
                    }
                }

                // Persist the new high-water mark so restarts don't re-process old messages
                if (maxIdSeen > lastId) {
                    saveLastSeenId(maxIdSeen)
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Failed to query SMS inbox: ${e.message}")
        }
    }

    private fun scanMessage(sender: String, body: String) {
        if (!Prefs.isListenerEnabled(context)) return

        // OTP correlation: remember a fresh OTP arrived so call screener can warn
        if (Prefs.looksLikeOtp(body)) {
            Prefs.recordOtpEvent(context)
        }

        val verdict = PreFilter.evaluate(body)

        // Completely benign — no need to spend a network call
        if (verdict == PreFilter.Verdict.LIKELY_SAFE) {
            Log.d(TAG, "✅ PreFilter: LIKELY_SAFE — skipping LLM")
            return
        }

        // Obvious pattern (e.g. call-forwarding USSD) — alert immediately
        if (verdict == PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
            AlertNotifier.showInstantPreFilterAlert(
                context, "sms:$sender", PreFilter.isForwardingPattern(body)
            )
        }

        // Cache hit: same forwarded scam text was already classified
        ClassificationCache.get(context, body)?.let { cached ->
            if (cached.riskLevel in setOf("medium", "high", "critical") &&
                verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                AlertNotifier.showScamAlert(context, cached, "sms:$sender")
            }
            return
        }

        // Full LLM classification
        scope.launch {
            try {
                val result = withTimeoutOrNull(10_000L) {
                    val client = ClassifierClient(
                        Prefs.getBackendUrl(context),
                        Prefs.getApiKey(context),
                        Prefs.getAiProvider(context)
                    )
                    client.classify(body, inputType = "sms")
                }
                if (result == null) {
                    Log.w(TAG, "Classification timed out for SMS from $sender")
                    return@launch
                }
                ClassificationCache.put(context, body, result)
                if (result.riskLevel in setOf("medium", "high", "critical") &&
                    verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                    AlertNotifier.showScamAlert(context, result, "sms:$sender")
                }
            } catch (e: Exception) {
                Log.w(TAG, "Classification failed: ${e.message}")
            }
        }
    }

    // ── Persistence helpers ────────────────────────────────────────────────────

    private fun getLastSeenId(): Long =
        context.getSharedPreferences("sms_observer", Context.MODE_PRIVATE)
            .getLong(PREF_LAST_SMS_ID, 0L)

    private fun saveLastSeenId(id: Long) =
        context.getSharedPreferences("sms_observer", Context.MODE_PRIVATE)
            .edit().putLong(PREF_LAST_SMS_ID, id).apply()
}
