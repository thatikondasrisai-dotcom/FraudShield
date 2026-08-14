package com.fraudshield.app.gmail

import android.content.Context
import android.util.Log
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.fraudshield.app.ClassifierClient
import com.fraudshield.app.util.AlertNotifier
import com.fraudshield.app.util.ClassificationCache
import com.fraudshield.app.util.PreFilter
import com.fraudshield.app.util.Prefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * WorkManager periodic worker that polls Gmail for new emails and scans them.
 *
 * WHY WORKMANAGER:
 * Unlike a foreground service (which we use for SMS), email polling doesn't need
 * to be instant — a 15-minute check interval is acceptable for email threats.
 * WorkManager is the correct Android API for deferred, periodic background work:
 *   - Survives app restarts and reboots automatically (no BootReceiver needed)
 *   - Respects battery saver / Doze mode correctly
 *   - Requires a network connection (CONNECTED constraint) before running
 *
 * POLL INTERVAL:
 * 15 minutes is the minimum WorkManager allows for periodic work. This means
 * a scam email could sit in the inbox up to 15 minutes before being flagged —
 * acceptable for email, unlike SMS where seconds matter.
 *
 * LAST-POLL TIMESTAMP:
 * We persist the timestamp of the last successful poll in SharedPreferences.
 * Each run only fetches emails newer than this timestamp, so we never
 * re-scan the same email twice.
 */
class GmailScanWorker(
    private val context: Context,
    params: WorkerParameters
) : CoroutineWorker(context, params) {

    companion object {
        private const val TAG = "GmailScanWorker"
        private const val WORK_NAME = "gmail_scan_periodic"
        private const val PREF_LAST_POLL_MS = "gmail_last_poll_ms"

        /**
         * Schedules (or re-schedules) the periodic polling worker.
         * Safe to call multiple times — KEEP_EXISTING means it won't restart
         * a worker that is already enqueued, so calling this from MainActivity
         * on every launch is harmless.
         */
        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()

            val request = PeriodicWorkRequestBuilder<GmailScanWorker>(
                repeatInterval = 15,
                repeatIntervalTimeUnit = TimeUnit.MINUTES
            )
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,   // don't reset if already scheduled
                request
            )

            Log.d(TAG, "Gmail scan worker scheduled (15-min interval)")
        }

        /**
         * Triggers an immediate one-time scan execution without waiting for
         * the 15-minute periodic timer.
         */
        fun runNow(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()

            val request = OneTimeWorkRequestBuilder<GmailScanWorker>()
                .setConstraints(constraints)
                .build()

            WorkManager.getInstance(context).enqueue(request)
            Log.d(TAG, "Gmail one-time scan worker triggered immediately")
        }

        /** Cancels the periodic worker (called when user signs out of Google). */
        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
            Log.d(TAG, "Gmail scan worker cancelled")
        }
    }

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        if (!Prefs.isListenerEnabled(context)) {
            Log.d(TAG, "Listener disabled — skipping Gmail scan")
            return@withContext Result.success()
        }

        if (!GmailAuthManager.isSignedIn(context)) {
            Log.d(TAG, "No Gmail account signed in — skipping")
            return@withContext Result.success()
        }

        val token = GmailAuthManager.getAccessToken(context)
        if (token == null) {
            Log.w(TAG, "Could not obtain Gmail access token — retrying next interval")
            return@withContext Result.retry()
        }

        val lastPollMs = getLastPollMs()
        // On first run, look back 24 hours so we capture emails received earlier today
        val sinceMs = if (lastPollMs == 0L) {
            System.currentTimeMillis() - TimeUnit.HOURS.toMillis(24)
        } else {
            lastPollMs
        }

        return@withContext try {
            val messages = GmailClient.fetchNewMessages(token, sinceMs)
            Log.d(TAG, "Fetched ${messages.size} new Gmail messages since ${java.util.Date(sinceMs)}")

            messages.forEach { msg ->
                // Build scannable text from subject + snippet
                val textToScan = buildString {
                    if (msg.subject.isNotBlank()) append(msg.subject).append(". ")
                    if (msg.snippet.isNotBlank()) append(msg.snippet)
                }.trim()

                if (textToScan.isNotBlank()) {
                    scanEmail(textToScan, msg.from)
                }
            }

            saveLastPollMs(System.currentTimeMillis())
            Result.success()

        } catch (e: Exception) {
            Log.e(TAG, "Gmail scan failed: ${e.message}")
            Result.retry()
        }
    }

    private suspend fun scanEmail(text: String, from: String) {
        val verdict = PreFilter.evaluate(text)

        if (verdict == PreFilter.Verdict.LIKELY_SAFE) return

        if (verdict == PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
            val highRiskResult = com.fraudshield.app.ClassificationResult(
                riskScore = 95,
                riskLevel = "critical",
                category = "other_suspicious",
                redFlags = listOf("High confidence scam pattern matched"),
                explanation = "This message matches known scam patterns.",
                recommendedAction = "Do not reply, click links, or send money."
            )
            com.fraudshield.app.util.ScanHistory.add(context, text, highRiskResult)
            AlertNotifier.showInstantPreFilterAlert(
                context, "com.google.android.gm", PreFilter.isForwardingPattern(text)
            )
        }

        // Cache hit — skip LLM call
        ClassificationCache.get(context, text)?.let { cached ->
            com.fraudshield.app.util.ScanHistory.add(context, text, cached)
            if (cached.riskLevel in setOf("medium", "high", "critical") &&
                verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                AlertNotifier.showScamAlert(context, cached, "com.google.android.gm")
            }
            return
        }

        try {
            val client = ClassifierClient(
                Prefs.getBackendUrl(context),
                Prefs.getApiKey(context),
                Prefs.getAiProvider(context)
            )
            val result = client.classify(text, inputType = "email")
            ClassificationCache.put(context, text, result)
            com.fraudshield.app.util.ScanHistory.add(context, text, result)

            if (result.riskLevel in setOf("medium", "high", "critical") &&
                verdict != PreFilter.Verdict.HIGH_CONFIDENCE_SCAM) {
                AlertNotifier.showScamAlert(context, result, "com.google.android.gm")
            }
        } catch (e: Exception) {
            Log.w(TAG, "Classification failed for email from $from: ${e.message}")
        }
    }

    private fun getLastPollMs(): Long =
        context.getSharedPreferences("gmail_poller", Context.MODE_PRIVATE)
            .getLong(PREF_LAST_POLL_MS, 0L)

    private fun saveLastPollMs(ms: Long) =
        context.getSharedPreferences("gmail_poller", Context.MODE_PRIVATE)
            .edit().putLong(PREF_LAST_POLL_MS, ms).apply()
}
