package com.fraudshield.app.chat

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * @param baseUrl  Backend root URL, e.g. "http://10.0.2.2:3000"
 * @param apiKey   Value to send as the X-Api-Key header. Empty means no header
 *                 (matches dev backends with no auth configured).
 */
class ChatClient(
    private val baseUrl: String,
    private val apiKey: String = "",
    private val provider: String = ""
) {

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    suspend fun sendMessage(history: List<ChatMessage>, deviceContext: JSONObject? = null): String = withContext(Dispatchers.IO) {
        val messagesArray = JSONArray()
        for (msg in history) {
            messagesArray.put(JSONObject().apply {
                put("role", msg.role)
                put("content", msg.content)
            })
        }
        val bodyJson = JSONObject().apply {
            put("messages", messagesArray)
            if (deviceContext != null) {
                put("deviceContext", deviceContext)
            }
        }

        val requestBuilder = Request.Builder()
            .url("${baseUrl.trimEnd('/')}/chat")
            .post(bodyJson.toString().toRequestBody(jsonMediaType))
        if (apiKey.isNotBlank()) requestBuilder.addHeader("X-Api-Key", apiKey)
        if (provider.isNotBlank()) requestBuilder.addHeader("X-AI-Provider", provider)
        val request = requestBuilder.build()

        sharedHttpClient.newCall(request).execute().use { response ->
            val bodyStr = response.body?.string()
                ?: throw ChatException("Empty response from server")

            if (!response.isSuccessful) {
                val err = try {
                    JSONObject(bodyStr).optString("error", "Server error (${response.code})")
                } catch (e: Exception) {
                    "Server error (${response.code})"
                }
                throw ChatException(err)
            }

            JSONObject(bodyStr).optString("reply", "").ifBlank {
                throw ChatException("Empty reply from server")
            }
        }
    }

    companion object {
        private val sharedHttpClient: OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()
    }
}

class ChatException(message: String) : Exception(message)

