package com.fraudshield.app.sms

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.provider.Telephony

/**
 * Handles ACTION_RESPOND_VIA_MESSAGE — the "quick reply" flow triggered from
 * the lock screen or when declining a call with a text response elsewhere on
 * the device.
 *
 * This exists mainly to satisfy Android's requirements for SMS-default-role
 * eligibility (see AndroidManifest.xml comment) — Android checks for exactly
 * this component when deciding whether an app can be offered as a default
 * SMS app candidate. It does perform a real send using the shared
 * SmsRepository, but has no UI of its own (the system provides the quick-
 * reply UI and just delivers the chosen text + recipient here).
 */
class RespondViaMessageService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val data = intent?.data
        val message = intent?.getStringExtra(Intent.EXTRA_TEXT)

        if (data != null && !message.isNullOrBlank()) {
            val recipient = data.schemeSpecificPart
            if (!recipient.isNullOrBlank()) {
                // Fire-and-forget send; this service has no lifecycle to hang
                // a coroutine scope off of reliably, so use the same SmsManager
                // path directly rather than the suspend repository function.
                try {
                    val smsManager = SmsRepository.getCompatSmsManager(applicationContext)
                    val parts = smsManager.divideMessage(message)
                    smsManager.sendMultipartTextMessage(recipient, null, parts, null, null)
                } catch (e: Exception) {
                    android.util.Log.e("RespondViaMessage", "Quick-reply send failed: ${e.message}")
                }
            }
        }

        stopSelf(startId)
        return START_NOT_STICKY
    }
}
