package com.fraudshield.app

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * @param baseUrl   Backend root URL, e.g. "http://10.0.2.2:3000"
 * @param apiKey    Value to send as the X-Api-Key header. Empty string means
 *                  no header is sent (matches dev backends with no auth configured).
 */
class ClassifierClient(
    private val baseUrl: String,
    private val apiKey: String = "",
    private val provider: String = ""
) {

    private val jsonMediaType = "application/json; charset=utf-8".toMediaType()

    suspend fun classify(text: String, inputType: String = "message"): ClassificationResult =
        withContext(Dispatchers.IO) {
            val bodyJson = JSONObject().apply {
                put("text", text)
                put("inputType", inputType)
            }

            val requestBuilder = Request.Builder()
                .url("${baseUrl.trimEnd('/')}/classify")
                .post(bodyJson.toString().toRequestBody(jsonMediaType))
            if (apiKey.isNotBlank()) requestBuilder.addHeader("X-Api-Key", apiKey)
            if (provider.isNotBlank()) requestBuilder.addHeader("X-AI-Provider", provider)
            val request = requestBuilder.build()

            sharedHttpClient.newCall(request).execute().use { response ->
                val bodyStr = response.body?.string()
                    ?: throw ClassifierException("Empty response from server")

                if (!response.isSuccessful) {
                    val err = try {
                        JSONObject(bodyStr).optString("error", "Server error (${response.code})")
                    } catch (e: Exception) {
                        "Server error (${response.code})"
                    }
                    throw ClassifierException(err)
                }

                ClassificationResult.fromJson(JSONObject(bodyStr))
            }
        }

    companion object {
        /**
         * Single shared OkHttpClient for all classification calls.
         *
         * WHY SHARED:
         * OkHttp is designed to be used as a singleton. Each instance maintains its own
         * connection pool and thread pool. Creating a new instance per message scan means
         * every call pays a full TCP + TLS handshake cost, and the pools are never reused.
         *
         * OkHttpClient is fully thread-safe — sharing one instance across coroutines running
         * on Dispatchers.IO is the pattern recommended by the OkHttp team.
         */
        private val sharedHttpClient: OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS) // local LLM inference can be slow
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()
    }
}

class ClassifierException(message: String) : Exception(message)
