package com.fraudshield.app.chat

data class ChatMessage(
    val role: String, // "user" or "assistant"
    val content: String
)
