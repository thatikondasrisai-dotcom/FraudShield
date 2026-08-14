package com.fraudshield.app.security

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.provider.Settings
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Reads real, publicly-documented Android APIs for device security signals.
 * Deliberately does NOT claim to check things there's no reliable public API
 * for on a non-rooted phone — e.g. Google Play Protect scan status has no
 * supported API for third-party apps to query, so it's not included here
 * rather than faked.
 */
object SecurityPostureChecker {

    enum class Status { GOOD, WARNING, INFO }

    data class Check(
        val title: String,
        val status: Status,
        val detail: String
    )

    fun runChecks(context: Context): List<Check> {
        val checks = mutableListOf<Check>()

        checks.add(checkScreenLock(context))
        checks.add(checkSecurityPatchAge())
        checks.add(checkDeveloperOptions(context))
        checks.add(checkUsbDebugging(context))
        checks.add(checkNotificationAccess(context))
        checks.add(checkCallScreeningRole(context))
        checks.add(checkApiKeyPosture(context))

        return checks
    }

    private fun checkNotificationAccess(context: Context): Check {
        val enabledListeners = android.provider.Settings.Secure.getString(
            context.contentResolver, "enabled_notification_listeners"
        ) ?: ""
        val isGranted = enabledListeners.contains(context.packageName)
        return if (isGranted) {
            Check("Real-time Notification Protection", Status.GOOD, "Active — watching incoming WhatsApp, Gmail & SMS notifications for scam patterns.")
        } else {
            Check("Real-time Notification Protection", Status.WARNING, "Disabled — grant Notification Access in Settings to enable automatic scam warnings.")
        }
    }

    private fun checkCallScreeningRole(context: Context): Check {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return Check("Incoming Call Screening", Status.INFO, "Call screening requires Android 10 or newer.")
        }
        val roleManager = context.getSystemService(android.app.role.RoleManager::class.java)
        val isDefault = roleManager?.isRoleHeld(android.app.role.RoleManager.ROLE_CALL_SCREENING) == true
        return if (isDefault) {
            Check("Incoming Call Screening", Status.GOOD, "Active — pre-screening incoming calls against community scam-number DB.")
        } else {
            Check("Incoming Call Screening", Status.WARNING, "Not set as default caller ID app — enable in Settings for call screening.")
        }
    }

    private fun checkApiKeyPosture(context: Context): Check {
        val hasKey = com.fraudshield.app.util.Prefs.getApiKey(context).isNotBlank()
        return if (hasKey) {
            Check("API Authentication & Storage", Status.GOOD, "Backend API key is set and stored using EncryptedSharedPreferences (AES-256-GCM).")
        } else {
            Check("API Authentication & Storage", Status.INFO, "No custom backend API key set — running in dev/unauthenticated mode.")
        }
    }

    private fun checkScreenLock(context: Context): Check {
        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isSecure = keyguardManager?.isDeviceSecure ?: false
        return if (isSecure) {
            Check("Screen lock", Status.GOOD, "A PIN, pattern, password, or biometric is set.")
        } else {
            Check(
                "Screen lock", Status.WARNING,
                "No screen lock is set. Anyone with physical access to your phone can open it directly."
            )
        }
    }

    private fun checkSecurityPatchAge(): Check {
        val patchString = Build.VERSION.SECURITY_PATCH
        if (patchString.isNullOrBlank()) {
            return Check("Security patch", Status.INFO, "Patch date not available on this device.")
        }

        return try {
            val format = SimpleDateFormat("yyyy-MM-dd", Locale.US)
            val patchDate = format.parse(patchString) ?: return Check(
                "Security patch", Status.INFO, "Patch date format not recognized: $patchString"
            )
            val ageMillis = System.currentTimeMillis() - patchDate.time
            val ageMonths = TimeUnit.MILLISECONDS.toDays(ageMillis) / 30

            when {
                ageMonths <= 3 -> Check(
                    "Security patch", Status.GOOD,
                    "Your security patch is from $patchString — reasonably current."
                )
                ageMonths <= 8 -> Check(
                    "Security patch", Status.WARNING,
                    "Your security patch is from $patchString (about $ageMonths months old). Check for a system update."
                )
                else -> Check(
                    "Security patch", Status.WARNING,
                    "Your security patch is from $patchString (over $ageMonths months old). This device may be missing important security fixes — check for a system update."
                )
            }
        } catch (e: Exception) {
            Check("Security patch", Status.INFO, "Could not parse patch date: $patchString")
        }
    }

    private fun checkDeveloperOptions(context: Context): Check {
        val enabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (e: Exception) {
            false
        }
        return if (enabled) {
            Check(
                "Developer options", Status.WARNING,
                "Developer options are enabled. Turn these off if you're not actively using them — they expose extra device controls."
            )
        } else {
            Check("Developer options", Status.GOOD, "Developer options are off.")
        }
    }

    private fun checkUsbDebugging(context: Context): Check {
        val enabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (e: Exception) {
            false
        }
        return if (enabled) {
            Check(
                "USB debugging", Status.WARNING,
                "USB debugging is on. This lets a connected computer control the device at a low level — turn it off unless you're actively developing."
            )
        } else {
            Check("USB debugging", Status.GOOD, "USB debugging is off.")
        }
    }
}
