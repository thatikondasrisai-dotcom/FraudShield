package com.fraudshield.app.sms

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Handles incoming MMS (WAP push) delivery. Exists to satisfy Android's
 * requirements for SMS-default-role eligibility (see AndroidManifest.xml
 * comment) — without a receiver for this action, the app isn't offered as a
 * default-SMS-app candidate at all.
 *
 * NOT a real MMS implementation: this scaffold doesn't decode/store MMS
 * content (attachments, group messaging) — see README "known rough edges."
 * It just acknowledges receipt so the system doesn't consider delivery
 * failed. Building real MMS support is a separate, substantial piece of
 * work beyond this 3-day scope.
 */
class MmsWapPushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        android.util.Log.i(
            "MmsWapPushReceiver",
            "MMS received but not processed — MMS support isn't implemented in this build."
        )
    }
}
