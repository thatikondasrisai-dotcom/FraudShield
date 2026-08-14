package com.fraudshield.app.sms

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Telephony
import android.util.Log
import androidx.core.app.NotificationCompat
import com.fraudshield.app.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.launch

/**
 * Foreground service that keeps SmsInboxObserver alive in the background.
 *
 * WHY FOREGROUND:
 * Android aggressively kills background services on modern versions (8+).
 * A foreground service with a persistent (but minimal) notification is the
 * only reliable way to keep the ContentObserver registered continuously so
 * it can catch SMS that arrive when the screen is off, the app is closed, or
 * when DND/battery-saver has suppressed all SMS notifications.
 *
 * The foreground notification is kept as quiet as possible (IMPORTANCE_MIN)
 * so it doesn't intrude on the user's notification shade unnecessarily.
 *
 * LIFECYCLE:
 *  - Started from MainActivity.onStart() and from BootReceiver after reboot.
 *  - Uses START_STICKY so the OS restarts it automatically if killed.
 *  - Cleans up the ContentObserver and coroutine scope in onDestroy().
 */
class SmsScanService : Service() {

    companion object {
        private const val TAG = "SmsScanService"
        private const val FOREGROUND_CHANNEL_ID = "sms_scan_service"
        private const val FOREGROUND_NOTIF_ID   = 9001
    }

    private val job   = SupervisorJob()
    private val scope = CoroutineScope(Dispatchers.IO + job)

    private lateinit var handler: Handler
    private lateinit var observer: SmsInboxObserver

    override fun onCreate() {
        super.onCreate()
        Log.d(TAG, "SmsScanService created")

        handler  = Handler(Looper.getMainLooper())
        observer = SmsInboxObserver(handler, applicationContext, scope)

        startForeground(FOREGROUND_NOTIF_ID, buildForegroundNotification())

        // Register on the top-level SMS URI so we get change events for any
        // sub-URI (inbox, sent, drafts). The observer itself only queries
        // the inbox rows — registering at the root just means we get woken
        // up when ANY sms table changes, which is fine; the query in the
        // observer ignores non-inbox rows via the TYPE filter.
        contentResolver.registerContentObserver(
            Telephony.Sms.CONTENT_URI,
            /* notifyForDescendants = */ true,
            observer
        )

        Log.d(TAG, "ContentObserver registered on ${Telephony.Sms.CONTENT_URI}")
        // NOTE: Gmail polling is intentionally NOT started here.
        // ScamNotificationListener runs its own Gmail poller every 15 seconds, which is
        // already faster. Having both run independently against the same gmail_last_poll_ms
        // SharedPreferences watermark caused them to fight over state and double-scan emails.
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // START_STICKY: if the OS kills us, restart with a null intent
        return START_STICKY
    }

    override fun onDestroy() {
        super.onDestroy()
        contentResolver.unregisterContentObserver(observer)
        job.cancelChildren()
        Log.d(TAG, "SmsScanService destroyed, observer unregistered")
    }

    // Services are not bound — return null
    override fun onBind(intent: Intent?): IBinder? = null

    // ── Foreground notification ─────────────────────────────────────────────────────────

    private fun buildForegroundNotification(): Notification {
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager

        if (manager.getNotificationChannel(FOREGROUND_CHANNEL_ID) == null) {
            // IMPORTANCE_MIN = no sound, no pop-up, no vibration, no badge.
            // Collapsed below regular notifications in the shade; user can still
            // long-press to disable if they want but it won't bother them normally.
            val channel = NotificationChannel(
                FOREGROUND_CHANNEL_ID,
                "Fraud Shield (Background)",
                NotificationManager.IMPORTANCE_MIN
            ).apply {
                description = "Silent indicator that Fraud Shield is scanning for scams in the background"
                setShowBadge(false)
                setSound(null, null)      // no sound
                enableVibration(false)    // no vibration
                enableLights(false)       // no blink
            }
            manager.createNotificationChannel(channel)
        }

        val builder = NotificationCompat.Builder(this, FOREGROUND_CHANNEL_ID)
            .setContentTitle("Fraud Shield")
            .setContentText("Running in background")
            .setSmallIcon(R.drawable.ic_shield_check)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_MIN)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setSilent(true)    // suppress sound/vibration even if channel settings change

        // On Android 12+ (API 31+), defer showing the notification for up to 10 seconds.
        // If the service is short-lived the notification never appears at all.
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
            builder.setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_DEFERRED)
        }

        return builder.build()
    }
}
