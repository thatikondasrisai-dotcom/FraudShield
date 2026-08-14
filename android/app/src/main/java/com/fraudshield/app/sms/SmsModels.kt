package com.fraudshield.app.sms

data class SmsThread(
    val threadId: Long,
    val address: String,
    val displayName: String,
    val snippet: String,
    val date: Long,
    // Reflects only the most recent message's read state — NOT a count of unread
    // messages in the thread (computing a true count would need a per-thread
    // aggregate query, not currently done).
    val isUnread: Boolean
)

data class SmsMessage(
    val id: Long,
    val address: String,
    val body: String,
    val date: Long,
    val isOutgoing: Boolean,
    val isRead: Boolean
)
