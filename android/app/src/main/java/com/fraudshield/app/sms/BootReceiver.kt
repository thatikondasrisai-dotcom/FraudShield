package com.fraudshield.app.sms

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import com.fraudshield.app.util.Prefs

/**
 * Restarts SmsScanService after the device reboots.
 *
 * Without this, the foreground service dies on reboot and the SMS inbox
 * observer stops working until the user manually opens the app again.
 * Requires RECEIVE_BOOT_COMPLETED permission (declared in AndroidManifest).
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED &&
            intent.action != "android.intent.action.QUICKBOOT_POWERON") return

        Log.d("BootReceiver", "Device booted — starting FraudShield background protection service")
        val serviceIntent = Intent(context, SmsScanService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.startForegroundService(serviceIntent)
        } else {
            context.startService(serviceIntent)
        }
    }
}
