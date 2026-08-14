package com.fraudshield.app.listener

import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import com.fraudshield.app.ClassificationResult
import com.fraudshield.app.ClassifierClient
import com.fraudshield.app.util.AlertNotifier
import com.fraudshield.app.util.ClassificationCache
import com.fraudshield.app.util.PreFilter
import com.fraudshield.app.util.Prefs
import com.fraudshield.app.util.ScanHistory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Reads notification text from WhatsApp/SMS/Gmail as it's posted, runs the
 * cheap on-device pre-filter, and only escalates ambiguous/high-risk content
 * to the LLM classifier. Requires the user to manually grant Notification
 * Access in system settings (Settings > Apps > Special access > Notification access).
 *
 * Scope notes:
 * - SupervisorJob: if one classification coroutine throws an unhandled exception,
 *   only that coroutine is cancelled — siblings keep running. Without SupervisorJob
 *   a single failure would silently kill all pending classifications.
 * - Cancelled in onListenerDisconnected(): Android can destroy and recreate this
 *   service (user revokes access, process restart). Without cancellation, old
 *   coroutines keep running against a dead service context, leaking resources.
 */
class ScamNotificationListener : NotificationListenerService() {

    private val job = SupervisorJob()
    private val scope = CoroutineScope(Dispatchers.IO + job)

    // Dedup: ignore rapid OS notification redraws within 30s, but allow
    // repeat messages sent later to trigger a new alert.
    private val recentlySeen = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val DEDUP_WINDOW_MS = 30_000L

    override fun onNotificationPosted(sbn: StatusBarNotification) {
        super.onNotificationPosted(sbn)

        if (!Prefs.isListenerEnabled(applicationContext)) return

        val pkg = sbn.packageName
        val category = sbn.notification.category // e.g. "msg", "email", or null

        // Log every incoming notification package so we can diagnose missing OEMs
        android.util.Log.d("ScamListener", "📩 onNotificationPosted pkg=$pkg category=$category")

        // Whenever Gmail posts any notification, trigger an instant inbox scan immediately
        if (pkg == "com.google.android.gm" && Prefs.isListenerEnabled(applicationContext)) {
            scope.launch {
                try {
                    pollGmailNow()
                } catch (e: Exception) {
                    android.util.Log.w("ScamListener", "Instant Gmail notification trigger failed: ${e.message}")
                }
            }
        }

        val isMonitored = pkg in Prefs.MONITORED_PACKAGES

        // Broad SMS/messaging category check — many OEM apps (Xiaomi MIUI, Vivo BBK,
        // Realme, Oppo) post SMS notifications with null or non-standard categories.
        // We accept:
        //   • "msg" / "email" — standard Android Notification.CATEGORY_MESSAGE / EMAIL
        //   • null category from a monitored package (e.g. Samsung Messages sometimes
        //     posts group-summary updates without setting a category)
        //   • Any unmonitored package whose category IS "msg" — catches new OEM apps
        //     we haven't explicitly listed yet.
        val isSmsLikeCategory = category == "msg" || category == "email" ||
            category == "reminder" || category == null

        if (!isMonitored && !isSmsLikeCategory) {
            android.util.Log.d("ScamListener", "⏭ Skipping pkg=$pkg (not monitored, category=$category)")
            return
        }

        val extras = sbn.notification.extras
        val title = extras.getCharSequence("android.title")?.toString().orEmpty()
        val text = extras.getCharSequence("android.text")?.toString().orEmpty()
        val bigText = extras.getCharSequence("android.bigText")?.toString().orEmpty()
        val subText = extras.getCharSequence("android.subText")?.toString().orEmpty()
        val summaryText = extras.getCharSequence("android.summaryText")?.toString().orEmpty()
        val textLines = extras.getCharSequenceArray("android.textLines")
            ?.joinToString(" ") { it.toString() }.orEmpty()

        val fullText = listOf(title, subText, summaryText, text, bigText, textLines)
            .filter { it.isNotBlank() }
            .distinct()
            .joinToString(": ")

        android.util.Log.d("ScamListener", "📝 fullText=$fullText")

        // Skip empty or trivially short notifications (ticker/group summary noise)
        if (fullText.length <= 5) return

        // Dedup: many OEMs/apps repost the identical notification within a short window
        // (status bar redraws, summary updates) — without this, each redraw re-triggers
        // a full classification call and can re-fire a duplicate alert for the same message.
        val dedupKey = "$pkg:${fullText.hashCode()}"
        val now = System.currentTimeMillis()
        val lastSeen = recentlySeen[dedupKey]
        if (lastSeen != null && now - lastSeen < DEDUP_WINDOW_MS) {
            android.util.Log.d("ScamListener", "⏭ Deduped repeat notification (pkg=$pkg)")
            return
        }
        recentlySeen[dedupKey] = now
        // Opportunistically prune old entries so this map doesn't grow unbounded
        // over a long-running service lifetime.
        if (recentlySeen.size > 200) {
            recentlySeen.entries.removeIf { now - it.value > DEDUP_WINDOW_MS }
        }

        processNotificationText(fullText, pkg)
    }

    override fun onListenerConnected() {
        super.onListenerConnected()
        android.util.Log.d("ScamListener", "Connected — starting silent background Gmail poller")
        startGmailFastPoller()
    }

    override fun onListenerDisconnected() {
        super.onListenerDisconnected()
        job.cancelChildren()
    }

    override fun onDestroy() {
        super.onDestroy()
        job.cancelChildren()
    }

    private fun startGmailFastPoller() {
        scope.launch {
            while (isActive) {
                try {
                    if (Prefs.isListenerEnabled(applicationContext) &&
                        com.fraudshield.app.gmail.GmailAuthManager.isSignedIn(applicationContext)) {
                        pollGmailNow()
                    }
                } catch (e: Exception) {
                    android.util.Log.w("ScamListener", "Gmail fast poll error: ${e.message}")
                }
                delay(15_000L) // Poll every 15 seconds for instant email auto-detection
            }
        }
    }

    private suspend fun pollGmailNow() {
        val prefs = applicationContext.getSharedPreferences("gmail_poller", MODE_PRIVATE)
        val lastPollMs = prefs.getLong("gmail_last_poll_ms", 0L)

        // Use fetchRecentMessagesWithRefresh — auto-handles 401/403 by refreshing token
        val allMessages = com.fraudshield.app.gmail.GmailClient.fetchRecentMessagesWithRefresh(
            applicationContext, limit = 10
        ) ?: run {
            android.util.Log.w("ScamListener", "Gmail fetch returned null — token expired or API disabled")
            return
        }

        // Filter to only messages newer than our last poll
        val sinceMs = if (lastPollMs == 0L) {
            System.currentTimeMillis() - java.util.concurrent.TimeUnit.HOURS.toMillis(24)
        } else {
            lastPollMs
        }

        val newMessages = allMessages.filter { it.internalDate > sinceMs }

        if (newMessages.isNotEmpty()) {
            android.util.Log.d("ScamListener", "Poller found ${newMessages.size} new Gmail messages")
            prefs.edit().putLong("gmail_last_poll_ms", System.currentTimeMillis()).apply()
            newMessages.forEach { msg ->
                val textToScan = buildString {
                    if (msg.subject.isNotBlank()) append(msg.subject).append(". ")
                    if (msg.snippet.isNotBlank()) append(msg.snippet)
                }.trim()
                if (textToScan.isNotBlank()) {
                    scanEmail(textToScan, msg.from)
                }
            }
        } else {
            prefs.edit().putLong("gmail_last_poll_ms", System.currentTimeMillis()).apply()
        }
    }

    private suspend fun scanEmail(text: String, from: String) {
        val verdict = PreFilter.evaluate(text)
        if (verdict == PreFilter.Verdict.LIKELY_SAFE) return

        if (verdict == PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
            val highRiskResult = ClassificationResult(
                riskScore = 95,
                riskLevel = "critical",
                category = "other_suspicious",
                redFlags = listOf("High confidence scam pattern matched"),
                explanation = "This email matches known scam patterns.",
                recommendedAction = "Do not reply, click links, or send money."
            )
            ScanHistory.add(applicationContext, text, highRiskResult)
            AlertNotifier.showInstantPreFilterAlert(
                applicationContext, "com.google.android.gm", PreFilter.isForwardingPattern(text)
            )
        }

        ClassificationCache.get(applicationContext, text)?.let { cached ->
            ScanHistory.add(applicationContext, text, cached)
            if (cached.riskLevel in setOf("medium", "high", "critical") &&
                verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                AlertNotifier.showScamAlert(applicationContext, cached, "com.google.android.gm")
            }
            return
        }

        try {
            val client = ClassifierClient(
                Prefs.getBackendUrl(applicationContext),
                Prefs.getApiKey(applicationContext),
                Prefs.getAiProvider(applicationContext)
            )
            val result = client.classify(text, inputType = "email")
            ClassificationCache.put(applicationContext, text, result)
            ScanHistory.add(applicationContext, text, result)

            if (result.riskLevel in setOf("medium", "high", "critical") &&
                verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                AlertNotifier.showScamAlert(applicationContext, result, "com.google.android.gm")
            }
        } catch (e: Exception) {
            android.util.Log.w("ScamListener", "Classification failed for email from $from: ${e.message}")
        }
    }

    private fun processNotificationText(text: String, sourcePackage: String) {
        if (Prefs.looksLikeOtp(text)) {
            Prefs.recordOtpEvent(applicationContext)
        }

        val verdict = PreFilter.evaluate(text)
        if (verdict == PreFilter.Verdict.LIKELY_SAFE) return // skip API call entirely

        if (verdict == PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
            val highRiskResult = ClassificationResult(
                riskScore = 95,
                riskLevel = "critical",
                category = "other_suspicious",
                redFlags = listOf("High confidence scam pattern matched"),
                explanation = "This message matches known scam patterns.",
                recommendedAction = "Do not reply, click links, or send money."
            )
            ScanHistory.add(applicationContext, text, highRiskResult)
            AlertNotifier.showInstantPreFilterAlert(applicationContext, sourcePackage, PreFilter.isForwardingPattern(text))
        }

        // Common forwarded scam/misinformation text repeats verbatim across
        // many messages — check the local cache before spending an LLM call.
        ClassificationCache.get(applicationContext, text)?.let { cached ->
            ScanHistory.add(applicationContext, text, cached)
            if (cached.riskLevel in setOf("medium", "high", "critical") && verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                AlertNotifier.showScamAlert(applicationContext, cached, sourcePackage)
            }
            return
        }

        scope.launch {
            try {
                val backendUrl = Prefs.getBackendUrl(applicationContext)
                val client = ClassifierClient(backendUrl, Prefs.getApiKey(applicationContext), Prefs.getAiProvider(applicationContext))
                val result = client.classify(text, inputType = "notification")
                ClassificationCache.put(applicationContext, text, result)

                ScanHistory.add(applicationContext, text, result)

                // Only alert the user for medium+ risk to avoid notification fatigue
                if (result.riskLevel in setOf("medium", "high", "critical") && verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                    AlertNotifier.showScamAlert(applicationContext, result, sourcePackage)
                }
            } catch (e: Exception) {
                android.util.Log.w("ScamListener", "Classification failed: ${e.message}")
            }
        }
    }
}
