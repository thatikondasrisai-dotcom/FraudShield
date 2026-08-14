package com.fraudshield.app.util

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

object Prefs {
    private const val PREFS_NAME = "fraud_shield_prefs"
    private const val KEY_BACKEND_URL = "backend_url"
    private const val KEY_LISTENER_ENABLED = "listener_enabled"
    private const val KEY_LAST_OTP_TIMESTAMP = "last_otp_timestamp"
    private const val KEY_API_KEY = "api_key"
    private const val KEY_AI_PROVIDER = "ai_provider"

    // How long an OTP stays "recent" for the purpose of the OTP-then-call
    // correlation (project plan Section 8.6). A couple of minutes covers the
    // real scam pattern (call arrives seconds to ~1-2 min after the OTP)
    // without flagging unrelated calls that happen to land later in the day.
    private const val OTP_CORRELATION_WINDOW_MS = 2 * 60 * 1000L

    // How long to wait before re-syncing the shared scam-number list from
    // the backend. Named here (not buried in KnownScamNumbers) so it's easy
    // to find and tune without hunting through the sync logic.
    const val SCAM_NUMBER_SYNC_THROTTLE_MS = 30 * 60 * 1000L

    @Volatile
    private var cachedPrefs: SharedPreferences? = null

    private fun prefs(context: Context): SharedPreferences {
        return cachedPrefs ?: synchronized(this) {
            cachedPrefs ?: try {
                val masterKey = MasterKey.Builder(context.applicationContext)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build()
                EncryptedSharedPreferences.create(
                    context.applicationContext,
                    PREFS_NAME,
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                ).also { cachedPrefs = it }
            } catch (e: Exception) {
                // Fallback to standard SharedPreferences if master key generation fails on legacy ROMs
                android.util.Log.w("Prefs", "EncryptedSharedPreferences unavailable, falling back to unencrypted storage: ${e.message}")
                context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).also { cachedPrefs = it }
            }
        }
    }

    fun getBackendUrl(context: Context): String =
        prefs(context).getString(KEY_BACKEND_URL, "http://10.0.2.2:3000") ?: "http://10.0.2.2:3000"

    fun setBackendUrl(context: Context, url: String) {
        prefs(context).edit().putString(KEY_BACKEND_URL, url).apply()
    }

    fun isListenerEnabled(context: Context): Boolean =
        prefs(context).getBoolean(KEY_LISTENER_ENABLED, true)

    fun setListenerEnabled(context: Context, enabled: Boolean) {
        prefs(context).edit().putBoolean(KEY_LISTENER_ENABLED, enabled).apply()
    }

    /**
     * The X-Api-Key shared secret that the backend requires on all authenticated
     * endpoints. Must match API_SECRET_KEY in the backend's .env.
     * Empty string means no key is configured (dev mode — backend must also have
     * no key set, or set to the placeholder value).
     */
    fun getApiKey(context: Context): String =
        prefs(context).getString(KEY_API_KEY, "") ?: ""

    fun setApiKey(context: Context, key: String) {
        prefs(context).edit().putString(KEY_API_KEY, key).apply()
    }

    fun getAiProvider(context: Context): String =
        prefs(context).getString(KEY_AI_PROVIDER, "gemini") ?: "gemini"

    fun setAiProvider(context: Context, provider: String) {
        prefs(context).edit().putString(KEY_AI_PROVIDER, provider).apply()
    }

    /** Call when an incoming SMS looks like an OTP message. */
    fun recordOtpEvent(context: Context) {
        prefs(context).edit().putLong(KEY_LAST_OTP_TIMESTAMP, System.currentTimeMillis()).apply()
    }

    /** True if an OTP was recorded within the correlation window, right now. */
    fun hasRecentOtpEvent(context: Context): Boolean {
        val last = prefs(context).getLong(KEY_LAST_OTP_TIMESTAMP, 0L)
        if (last == 0L) return false
        return (System.currentTimeMillis() - last) <= OTP_CORRELATION_WINDOW_MS
    }

    /** Packages Fraud Shield actively watches. WhatsApp, Gmail, and default Messages apps across all OEMs. */
    val MONITORED_PACKAGES = setOf(
        // WhatsApp
        "com.whatsapp",
        "com.whatsapp.w4b",
        // Gmail
        "com.google.android.gm",
        // Google Messages (Pixel / stock Android)
        "com.google.android.apps.messaging",
        // Generic Android Messages (AOSP fallback — used on many budget devices)
        "com.android.messaging",
        // AOSP MMS
        "com.android.mms",
        // Samsung Messages
        "com.samsung.android.messaging",
        // Vivo / iQOO (BBKOS)
        "com.bbk.message",
        "com.vivo.message",
        // Oppo / ColorOS
        "com.oppo.messages",
        "com.coloros.mms",
        // Realme (ColorOS-based)
        "com.realme.mms",
        // OnePlus (OxygenOS)
        "com.oneplus.mms",
        // Xiaomi / Redmi (MIUI / HyperOS)
        "com.android.mms.ui",
        "com.miui.sms",
        "com.xiaomi.mipush.sdk",
        // Motorola
        "com.motorola.messaging",
        // Itel / Tecno / Infinix (MediaTek-based, very common in India)
        "com.mediatek.messaging",
        // Nokia (HMD)
        "com.nokia.messages",
        // Honor
        "com.hihonor.mms",
        // Lava
        "com.lava.messages"
    )

    // Simple heuristic for "does this look like an OTP message" — deliberately
    // narrow (numeric code + otp-ish keyword) so we don't record an OTP event
    // for every random message containing the word "code".
    private val otpPattern = Regex("""\b\d{4,8}\b""")
    private val otpKeywords = listOf("otp", "one time password", "verification code", "login code")

    fun looksLikeOtp(text: String): Boolean {
        val lower = text.lowercase()
        return otpKeywords.any { lower.contains(it) } && otpPattern.containsMatchIn(text)
    }
}
