package com.fraudshield.app.util

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * Local lookup for known scam/spam numbers, backed by SharedPreferences.
 * Two sources feed it:
 *  1. Numbers reported ON THIS DEVICE (reportScamNumber) — flagged instantly,
 *     always checked first since it needs no network round-trip.
 *  2. A periodically-synced cache of numbers reported by OTHER devices via
 *     the backend's Learning Loop endpoints (syncFromBackend) — this is what
 *     makes call screening proactive instead of only protecting you after
 *     you've personally already been targeted once.
 *
 * isKnownScam() itself must stay a fast, synchronous, local check —
 * CallScreeningService has only a few seconds to respond before the OS
 * times it out, ruling out any network call from that specific path. The
 * sync happens separately, ahead of time (see syncFromBackend), and just
 * refreshes the local cache that isKnownScam() reads from.
 */
object KnownScamNumbers {

    private const val PREFS_NAME = "fraud_shield_scam_numbers"
    private const val KEY_LOCAL_REPORTS = "reported_numbers"
    private const val KEY_SYNCED_NUMBERS = "synced_numbers"
    private const val KEY_LAST_SYNC = "last_sync_millis"

    // How long to wait between backend syncs — defined as a named constant in
    // Prefs so it's easy to find and tune in one place rather than being a
    // magic number buried in this file.
    private val MIN_SYNC_INTERVAL_MILLIS get() = Prefs.SCAM_NUMBER_SYNC_THROTTLE_MS

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    /**
     * Returns EncryptedSharedPreferences for scam number storage.
     * Falls back to plain SharedPreferences (with a warning) if encryption
     * setup fails (e.g. corrupted Android Keystore).
     */
    @Volatile
    private var cachedPrefs: SharedPreferences? = null

    private fun getPrefs(context: Context): SharedPreferences {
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
                android.util.Log.e("KnownScamNumbers",
                    "EncryptedSharedPreferences unavailable — falling back to plain prefs. " +
                    "Phone numbers of flagged scammers are NOT encrypted at rest. " +
                    "Cause: ${e.message}")
                context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).also { cachedPrefs = it }
            }
        }
    }

    private fun normalize(number: String): String =
        number.filter { it.isDigit() }.takeLast(10)

    fun isKnownScam(context: Context, number: String): Boolean {
        val normalized = normalize(number)
        if (normalized.isEmpty()) return false
        return getLocalReports(context).contains(normalized) ||
            getSyncedNumbers(context).contains(normalized)
    }

    fun reportScamNumber(context: Context, number: String) {
        val normalized = normalize(number)
        if (normalized.isEmpty()) return

        val prefs = getPrefs(context)
        val current = prefs.getStringSet(KEY_LOCAL_REPORTS, emptySet())?.toMutableSet() ?: mutableSetOf()
        current.add(normalized)
        prefs.edit().putStringSet(KEY_LOCAL_REPORTS, current).apply()

        // Best-effort: also tell the shared backend so other devices benefit.
        // Fire-and-forget on a background thread — a failed/offline report
        // shouldn't block the local flag, which already took effect above.
        reportToBackendAsync(context, normalized)
    }

    fun removeReportedNumber(context: Context, number: String) {
        val normalized = normalize(number)
        val prefs = getPrefs(context)
        val current = prefs.getStringSet(KEY_LOCAL_REPORTS, emptySet())?.toMutableSet() ?: mutableSetOf()
        current.remove(normalized)
        prefs.edit().putStringSet(KEY_LOCAL_REPORTS, current).apply()
    }

    /**
     * Fetches the shared reported-number list from the backend and caches it
     * locally. Safe to call often — it no-ops if the last sync was recent, and
     * fails silently if the backend is unreachable (e.g. laptop asleep, no
     * network), leaving the previous cache in place rather than clearing it.
     *
     * The backend now paginates at 500 numbers per page (LOW-3 fix). We fetch
     * all pages sequentially and merge them before saving, so the full community
     * DB is available to isKnownScam() locally without any memory spikes.
     */
    suspend fun syncFromBackend(context: Context, forceSync: Boolean = false) = withContext(Dispatchers.IO) {
        val prefs = getPrefs(context)
        val lastSync = prefs.getLong(KEY_LAST_SYNC, 0L)
        if (!forceSync && System.currentTimeMillis() - lastSync < MIN_SYNC_INTERVAL_MILLIS) return@withContext

        try {
            val backendUrl = Prefs.getBackendUrl(context).trimEnd('/')
            val apiKey = Prefs.getApiKey(context)
            val numbers = mutableSetOf<String>()
            var page = 0
            var hasMore = true

            // Paginate through all pages (backend caps at 500/page)
            while (hasMore) {
                val requestBuilder = Request.Builder()
                    .url("$backendUrl/scam-numbers?minReports=2&page=$page")
                    .get()
                if (apiKey.isNotBlank()) requestBuilder.addHeader("X-Api-Key", apiKey)

                val response = httpClient.newCall(requestBuilder.build()).execute()
                if (!response.isSuccessful) { response.close(); break }

                val body = response.body?.string().also { response.close() } ?: break
                val json = JSONObject(body)
                val numbersArray = json.optJSONArray("numbers") ?: break

                for (i in 0 until numbersArray.length()) {
                    val entry = numbersArray.optJSONObject(i) ?: continue
                    val num = entry.optString("number")
                    if (num.isNotBlank()) numbers.add(num)
                }

                hasMore = json.optBoolean("hasMore", false)
                page++

                // Safety cap: never fetch more than 20 pages (10,000 numbers)
                // to prevent infinite loops if backend misbehaves
                if (page > 20) break
            }

            if (numbers.isNotEmpty()) {
                prefs.edit()
                    .putStringSet(KEY_SYNCED_NUMBERS, numbers)
                    .putLong(KEY_LAST_SYNC, System.currentTimeMillis())
                    .apply()
            }
        } catch (e: Exception) {
            android.util.Log.w("KnownScamNumbers", "Sync failed (will retry later): ${e.message}")
        }
    }

    private fun reportToBackendAsync(context: Context, normalizedNumber: String) {
        kotlinx.coroutines.CoroutineScope(Dispatchers.IO).launch {
            try {
                val backendUrl = Prefs.getBackendUrl(context).trimEnd('/')
                val apiKey = Prefs.getApiKey(context)
                val bodyJson = JSONObject().apply { put("number", normalizedNumber) }
                val requestBuilder = Request.Builder()
                    .url("$backendUrl/report-number")
                    .post(bodyJson.toString().toRequestBody("application/json".toMediaType()))
                if (apiKey.isNotBlank()) requestBuilder.addHeader("X-Api-Key", apiKey)
                httpClient.newCall(requestBuilder.build()).execute().close()
            } catch (e: Exception) {
                android.util.Log.w("KnownScamNumbers", "Backend report failed (stays local): ${e.message}")
            }
        }
    }

    private fun getLocalReports(context: Context): Set<String> {
        return getPrefs(context).getStringSet(KEY_LOCAL_REPORTS, emptySet()) ?: emptySet()
    }

    private fun getSyncedNumbers(context: Context): Set<String> {
        return getPrefs(context).getStringSet(KEY_SYNCED_NUMBERS, emptySet()) ?: emptySet()
    }
}
