package com.fraudshield.app.util

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Color
import androidx.core.app.NotificationCompat
import com.fraudshield.app.ClassificationResult
import com.fraudshield.app.MainActivity
import com.fraudshield.app.R
import com.fraudshield.app.categoryLabel
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

object AlertNotifier {

    private const val CHANNEL_ID = "fraud_shield_alerts"
    private const val CHANNEL_NAME = "Scam Alerts"

    // Fixed request codes for PendingIntents (not notification IDs — see showScamAlert,
    // which intentionally uses a distinct, time-derived notification ID per alert so that
    // multiple different scam alerts stack in the shade instead of overwriting each other).
    private const val NOTIFICATION_ID_SCAM_ALERT = 1001
    private const val NOTIFICATION_ID_OTP_WARNING = 1002

    /**
     * Cross-pipeline deduplication guard.
     *
     * The same incoming SMS can be detected by up to three independent paths:
     *   1. SmsReceiver      (broadcast receiver — SMS_DELIVER / SMS_RECEIVED)
     *   2. SmsInboxObserver (ContentObserver — fires when SmsReceiver writes the row)
     *   3. ScamNotificationListener (notification listener — intercepts the SMS app's alert)
     *
     * Each path independently calls showScamAlert(), so without this guard the user
     * would receive 2–3 duplicate notifications for every single scam message.
     *
     * Strategy: keep an in-memory map of SHA-256(body) → timestamp. If the same
     * body hash arrives again within ALERT_DEDUP_WINDOW_MS we silently drop it.
     * The map is pruned opportunistically to stay small over long service lifetimes.
     */
    private const val ALERT_DEDUP_WINDOW_MS = 30_000L // 30 seconds

    // ConcurrentHashMap instead of mutableMapOf: this singleton is accessed from
    // multiple IO-dispatcher coroutines simultaneously (SmsReceiver, SmsInboxObserver,
    // ScamNotificationListener). A plain HashMap/mutableMapOf is NOT thread-safe and
    // would throw ConcurrentModificationException or silently corrupt entries.
    private val recentAlerts = ConcurrentHashMap<String, Long>()

    private fun isDuplicate(bodyKey: String): Boolean {
        val now = System.currentTimeMillis()
        val last = recentAlerts[bodyKey]
        if (last != null && now - last < ALERT_DEDUP_WINDOW_MS) return true
        recentAlerts[bodyKey] = now
        // Prune stale entries so the map doesn't grow unbounded
        if (recentAlerts.size > 100) {
            recentAlerts.entries.removeIf { now - it.value > ALERT_DEDUP_WINDOW_MS }
        }
        return false
    }

    private fun bodyHash(text: String): String {
        val bytes = MessageDigest.getInstance("SHA-256")
            .digest(text.trim().lowercase().toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun ensureChannel(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            val channel = NotificationChannel(
                CHANNEL_ID, CHANNEL_NAME, NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Warnings about potential scam or fraud messages"
                enableLights(true)
                lightColor = Color.RED
                enableVibration(true)
            }
            manager.createNotificationChannel(channel)
        }
    }

    fun showScamAlert(context: Context, result: ClassificationResult, sourcePackage: String) {
        // Dedup: if this exact message body was already alerted within the window, drop it.
        // This prevents 2–3 duplicate notifications from the parallel scanning pipelines
        // (SmsReceiver, SmsInboxObserver, ScamNotificationListener) all firing for the same SMS.
        val dedupKey = bodyHash(result.explanation + result.category)
        if (isDuplicate(dedupKey)) {
            android.util.Log.d("AlertNotifier", "Duplicate alert suppressed (cross-pipeline dedup)")
            return
        }

        ensureChannel(context)

        val appLabel = friendlySourceName(sourcePackage)
        val urgencyPrefix = if (result.riskLevel == "critical") "⚠️ CRITICAL: " else "⚠️ "

        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            NOTIFICATION_ID_SCAM_ALERT,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("$urgencyPrefix${categoryLabel(result.category)} detected")
            .setContentText("From $appLabel · ${result.explanation}")
            .setStyle(NotificationCompat.BigTextStyle().bigText(result.explanation))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val notificationId = (System.currentTimeMillis() % 100000).toInt() + 1000
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(notificationId, notification)
    }

    /**
     * Fired directly from the on-device pre-filter for HIGH_CONFIDENCE_SCAM
     * verdicts, so an obvious pattern (e.g. a call-forwarding USSD code) warns
     * the user immediately instead of waiting on an LLM round-trip that may be
     * slow or, if Ollama is unreachable, may never return at all.
     */
    fun showInstantPreFilterAlert(context: Context, sourcePackage: String, isForwardingPattern: Boolean) {
        // Dedup at the pre-filter level: the same pattern SMS can trigger this from
        // both SmsReceiver AND SmsInboxObserver within milliseconds of each other.
        // Key on isForwardingPattern only (not sourcePackage) because sourcePackage
        // differs across pipelines (e.g. "sms:+91XXX" vs the SMS app's package name),
        // which would make the cross-pipeline dedup never actually fire.
        val dedupKey = bodyHash("prefilter:$isForwardingPattern")
        if (isDuplicate(dedupKey)) {
            android.util.Log.d("AlertNotifier", "Duplicate pre-filter alert suppressed")
            return
        }

        val result = if (isForwardingPattern) {
            ClassificationResult(
                riskScore = 95,
                riskLevel = "critical",
                category = "call_forwarding_scam",
                redFlags = listOf("Asks you to dial a call-forwarding code"),
                explanation = "This message asks you to dial a code that silently forwards your calls " +
                    "to someone else \u2014 including real bank verification calls. Legitimate services " +
                    "never ask you to do this.",
                recommendedAction = "Do not dial the code. If you already did, dial ##002# to cancel all forwarding, then contact your bank."
            )
        } else {
            ClassificationResult(
                riskScore = 85,
                riskLevel = "high",
                category = "other_suspicious",
                redFlags = listOf("Matches a well-known scam pattern"),
                explanation = "This message matches patterns commonly used in scams. A fuller check is running in the background.",
                recommendedAction = "Don't click links, share OTPs, or send money until you've verified this independently."
            )
        }
        showScamAlert(context, result, sourcePackage)
    }

    /**
     * Cross-channel correlation (project plan Section 8.6): an OTP that just
     * arrived, followed moments later by an incoming call, is a distinct risk
     * signal on its own \u2014 regardless of what the caller ID displays, since
     * displayed identity is spoofable. Fires before or as the call rings.
     */
    fun showOtpFollowedByCallWarning(context: Context) {
        ensureChannel(context)

        val openIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context, NOTIFICATION_ID_OTP_WARNING, openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val text = "You received an OTP moments ago. If this call asks you to read it out or " +
            "share it, hang up \u2014 banks never request OTPs by phone."

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("\u26A0\uFE0F Incoming call right after an OTP")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID_OTP_WARNING, notification)
    }

    private fun friendlySourceName(packageName: String): String = when {
        packageName == "com.whatsapp" || packageName == "com.whatsapp.w4b" -> "WhatsApp"
        packageName == "com.google.android.gm" -> "Gmail"
        packageName in setOf("com.google.android.apps.messaging", "com.android.mms", "com.samsung.android.messaging") -> "Messages"
        packageName.startsWith("sms:") -> "a text message"
        packageName.startsWith("call:") -> "a phone call"
        else -> "an app"
    }
}
