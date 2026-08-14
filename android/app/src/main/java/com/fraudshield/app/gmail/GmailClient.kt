package com.fraudshield.app.gmail

import android.content.Context
import android.util.Log
import com.google.gson.Gson
import com.google.gson.JsonObject
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

/**
 * Lightweight Gmail REST client using only OkHttp + Gson.
 *
 * On 401/403 errors, throws [GmailAuthException] so callers can
 * invalidate the cached token and prompt the user to re-sign-in.
 */
object GmailClient {

    private const val TAG = "GmailClient"
    private const val BASE = "https://gmail.googleapis.com/gmail/v1/users/me"

    private val http = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    private val gson = Gson()

    data class GmailMessage(
        val id: String,
        val subject: String,
        val from: String,
        val snippet: String,
        val internalDate: Long  // epoch ms
    )

    /** Thrown when Gmail returns 401 or 403 — caller should invalidate token. */
    class GmailAuthException(message: String) : Exception(message)

    /**
     * Fetches the [limit] most recent inbox messages from Gmail directly.
     * Throws [GmailAuthException] on 401/403 so callers can refresh the token.
     */
    fun fetchRecentMessages(
        accessToken: String,
        limit: Int = 10
    ): List<GmailMessage> {
        val listUrl = "$BASE/messages?maxResults=$limit"
        val ids = fetchMessageIds(accessToken, listUrl)
        Log.d(TAG, "Fetched ${ids.size} recent message IDs from Gmail")

        return ids.mapNotNull { id ->
            try {
                fetchMessageDetail(accessToken, id)
            } catch (e: GmailAuthException) {
                throw e  // propagate auth errors upward
            } catch (e: Exception) {
                Log.w(TAG, "Skipping message $id: ${e.message}")
                null
            }
        }
    }

    /**
     * Returns all inbox messages received after [afterEpochMs].
     */
    fun fetchNewMessages(
        accessToken: String,
        afterEpochMs: Long,
        maxResults: Int = 20
    ): List<GmailMessage> {
        val recent = fetchRecentMessages(accessToken, maxResults)
        return recent.filter { it.internalDate > afterEpochMs }
    }

    /**
     * Fetches recent messages using a fresh token (auto-refreshes on 401/403).
     * Returns null if auth completely fails.
     */
    fun fetchRecentMessagesWithRefresh(
        context: Context,
        limit: Int = 10
    ): List<GmailMessage>? {
        val token = GmailAuthManager.getAccessToken(context) ?: return null
        return try {
            fetchRecentMessages(token, limit)
        } catch (e: GmailAuthException) {
            Log.w(TAG, "Got auth error, invalidating token and retrying: ${e.message}")
            GmailAuthManager.invalidateCachedToken(context)
            val freshToken = GmailAuthManager.getAccessToken(context) ?: return null
            try {
                fetchRecentMessages(freshToken, limit)
            } catch (e2: GmailAuthException) {
                Log.e(TAG, "Still getting auth error after token refresh: ${e2.message}")
                null
            }
        }
    }

    private fun fetchMessageIds(token: String, url: String): List<String> {
        val response = get(token, url)
        val obj = gson.fromJson(response, JsonObject::class.java)
        val messages = obj.getAsJsonArray("messages") ?: return emptyList()
        return messages.map { it.asJsonObject.get("id").asString }
    }

    private fun fetchMessageDetail(token: String, id: String): GmailMessage {
        val url = "$BASE/messages/$id?format=metadata" +
            "&metadataHeaders=Subject&metadataHeaders=From"
        val response = get(token, url)
        val obj = gson.fromJson(response, JsonObject::class.java)

        val headers = obj.getAsJsonObject("payload")
            ?.getAsJsonArray("headers") ?: throw Exception("No headers")

        var subject = ""
        var from = ""
        headers.forEach { el ->
            val h = el.asJsonObject
            when (h.get("name").asString.lowercase()) {
                "subject" -> subject = h.get("value").asString
                "from"    -> from    = h.get("value").asString
            }
        }

        val snippet      = obj.get("snippet")?.asString ?: ""
        val internalDate = obj.get("internalDate")?.asLong ?: System.currentTimeMillis()

        return GmailMessage(
            id           = id,
            subject      = subject,
            from         = from,
            snippet      = snippet,
            internalDate = internalDate
        )
    }

    private fun get(token: String, url: String): String {
        val request = Request.Builder()
            .url(url)
            .addHeader("Authorization", "Bearer $token")
            .build()

        http.newCall(request).execute().use { response ->
            if (response.code == 401 || response.code == 403) {
                val body = response.body?.string()?.take(300) ?: ""
                throw GmailAuthException("Gmail API auth error ${response.code}: $body")
            }
            if (!response.isSuccessful) {
                throw Exception("Gmail API error ${response.code}: ${response.body?.string()?.take(200)}")
            }
            return response.body?.string() ?: throw Exception("Empty Gmail API response")
        }
    }

    private fun encode(s: String) = java.net.URLEncoder.encode(s, "UTF-8")
}

