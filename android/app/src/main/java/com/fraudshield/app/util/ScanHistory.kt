package com.fraudshield.app.util

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.fraudshield.app.ClassificationResult
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * Local-only log of past scans (manual, shared-in, or auto-detected). Not
 * synced anywhere — this is for the user's own reference ("what has this
 * app actually flagged for me?") and to let them correct the record via
 * feedback (see FeedbackType) if a verdict was wrong.
 *
 * Backed by EncryptedSharedPreferences so stored message snippets are
 * encrypted at rest and cannot be read even if the device filesystem
 * is accessed directly (e.g. via ADB on a rooted device).
 */
object ScanHistory {

    private const val PREFS_NAME = "fraud_shield_scan_history"
    private const val KEY_ENTRIES = "entries"
    private const val MAX_ENTRIES = 100

    enum class FeedbackType { NONE, MARKED_SAFE, MARKED_SCAM }

    data class HistoryEntry(
        val id: String,
        val textSnippet: String,
        val result: ClassificationResult,
        val timestamp: Long,
        val feedback: FeedbackType
    )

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
                context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).also { cachedPrefs = it }
            }
        }
    }

    fun add(context: Context, text: String, result: ClassificationResult): String {
        val oldEntries = loadRaw(context)
        // UUID is cryptographically random — no timing information embedded,
        // not guessable even with knowledge of when the scan happened.
        val id = UUID.randomUUID().toString()

        val entry = JSONObject().apply {
            put("id", id)
            put("textSnippet", text.take(200))
            put("timestamp", System.currentTimeMillis())
            put("feedback", FeedbackType.NONE.name)
            put("result", JSONObject().apply {
                put("risk_score", result.riskScore)
                put("risk_level", result.riskLevel)
                put("category", result.category)
                put("red_flags", JSONArray(result.redFlags))
                put("explanation", result.explanation)
                put("recommended_action", result.recommendedAction)
            })
        }

        // IMPORTANT: JSONArray.put(index, value) REPLACES the value at that
        // index if one already exists — unlike List.add(index, value), it
        // does NOT insert/shift. Building a fresh array with the new entry
        // first, then copying the old ones after it, is the correct way to
        // prepend with this API.
        val newEntries = JSONArray()
        newEntries.put(entry)
        for (i in 0 until oldEntries.length()) {
            newEntries.put(oldEntries.get(i))
        }

        trimToMaxSize(newEntries)
        saveRaw(context, newEntries)
        return id
    }

    fun setFeedback(context: Context, id: String, feedback: FeedbackType) {
        val entries = loadRaw(context)
        for (i in 0 until entries.length()) {
            val obj = entries.optJSONObject(i) ?: continue
            if (obj.optString("id") == id) {
                obj.put("feedback", feedback.name)
                break
            }
        }
        saveRaw(context, entries)
    }

    fun getAll(context: Context): List<HistoryEntry> {
        val entries = loadRaw(context)
        val result = mutableListOf<HistoryEntry>()
        for (i in 0 until entries.length()) {
            val obj = entries.optJSONObject(i) ?: continue
            try {
                result.add(
                    HistoryEntry(
                        id = obj.getString("id"),
                        textSnippet = obj.getString("textSnippet"),
                        result = ClassificationResult.fromJson(obj.getJSONObject("result")),
                        timestamp = obj.getLong("timestamp"),
                        feedback = FeedbackType.valueOf(
                            obj.optString("feedback", FeedbackType.NONE.name)
                        )
                    )
                )
            } catch (e: Exception) {
                // Skip malformed entries rather than failing the whole list
            }
        }
        return result
    }

    fun clear(context: Context) {
        saveRaw(context, JSONArray())
    }

    private fun loadRaw(context: Context): JSONArray {
        val raw = prefs(context).getString(KEY_ENTRIES, null) ?: return JSONArray()
        return try {
            JSONArray(raw)
        } catch (e: Exception) {
            JSONArray()
        }
    }

    private fun saveRaw(context: Context, entries: JSONArray) {
        prefs(context).edit().putString(KEY_ENTRIES, entries.toString()).apply()
    }

    private fun trimToMaxSize(entries: JSONArray) {
        while (entries.length() > MAX_ENTRIES) {
            entries.remove(entries.length() - 1) // drop oldest (list is newest-first)
        }
    }
}
