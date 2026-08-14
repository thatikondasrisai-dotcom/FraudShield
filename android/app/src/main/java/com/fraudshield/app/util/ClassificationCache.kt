package com.fraudshield.app.util

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.fraudshield.app.ClassificationResult
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Caches classification results by a hash of the message text, so the same
 * forwarded chain-message (extremely common with scam/misinformation
 * content — the same text gets shared to dozens of people) doesn't hit the
 * LLM every single time it's seen. Backed by SharedPreferences, capped at a
 * fixed number of entries with a TTL so stale results eventually expire (in
 * case the classifier prompt improves later and old cached verdicts should
 * be allowed to refresh).
 */
object ClassificationCache {

    private const val PREFS_NAME = "fraud_shield_classification_cache"
    private const val KEY_ENTRIES = "entries"
    private const val MAX_ENTRIES = 200
    private const val TTL_MILLIS = 7 * 24 * 60 * 60 * 1000L // 7 days

    fun get(context: Context, text: String): ClassificationResult? {
        val hash = hashOf(text)
        val entries = loadEntries(context)
        val entry = entries.optJSONObject(hash) ?: return null

        val cachedAt = entry.optLong("cachedAt", 0L)
        if (System.currentTimeMillis() - cachedAt > TTL_MILLIS) return null // expired

        return try {
            ClassificationResult.fromJson(entry.getJSONObject("result"))
        } catch (e: Exception) {
            null
        }
    }

    fun put(context: Context, text: String, result: ClassificationResult) {
        val hash = hashOf(text)
        val entries = loadEntries(context)

        val resultJson = JSONObject().apply {
            put("risk_score", result.riskScore)
            put("risk_level", result.riskLevel)
            put("category", result.category)
            put("red_flags", org.json.JSONArray(result.redFlags))
            put("explanation", result.explanation)
            put("recommended_action", result.recommendedAction)
        }

        entries.put(hash, JSONObject().apply {
            put("cachedAt", System.currentTimeMillis())
            put("result", resultJson)
        })

        trimToMaxSize(entries)
        saveEntries(context, entries)
    }

    private fun hashOf(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val bytes = digest.digest(text.trim().lowercase().toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun loadEntries(context: Context): JSONObject {
        val prefs = openPrefs(context)
        val raw = prefs.getString(KEY_ENTRIES, null) ?: return JSONObject()
        return try {
            JSONObject(raw)
        } catch (e: Exception) {
            JSONObject()
        }
    }

    private fun saveEntries(context: Context, entries: JSONObject) {
        openPrefs(context).edit().putString(KEY_ENTRIES, entries.toString()).apply()
    }

    /**
     * EncryptedSharedPreferences — classification cache stores fragments of
     * potentially sensitive incoming message text in the cached explanations.
     * AES-256-SIV (key encryption) + AES-256-GCM (value encryption) at rest.
     */
    @Volatile
    private var cachedPrefs: SharedPreferences? = null

    private fun openPrefs(context: Context): SharedPreferences {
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
                // Fallback to standard SharedPreferences on legacy ROMs
                context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).also { cachedPrefs = it }
            }
        }
    }

    /** Drops the oldest entries once the cache exceeds MAX_ENTRIES, oldest-first. */
    private fun trimToMaxSize(entries: JSONObject) {
        if (entries.length() <= MAX_ENTRIES) return

        val keysWithAge = mutableListOf<Pair<String, Long>>()
        val iterator = entries.keys()
        while (iterator.hasNext()) {
            val key = iterator.next()
            val cachedAt = entries.optJSONObject(key)?.optLong("cachedAt", 0L) ?: 0L
            keysWithAge.add(key to cachedAt)
        }
        keysWithAge.sortBy { it.second }

        val excess = entries.length() - MAX_ENTRIES
        for (i in 0 until excess) {
            entries.remove(keysWithAge[i].first)
        }
    }
}
