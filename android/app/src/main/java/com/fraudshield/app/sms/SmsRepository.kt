package com.fraudshield.app.sms

import android.content.Context
import android.provider.Telephony
import com.fraudshield.app.util.ContactsHelper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Reads SMS data via Android's standard content provider (Telephony.*).
 * These queries work for ANY app once it holds READ_SMS — being the default
 * SMS app is only required for RECEIVING/SENDING, not reading existing
 * messages. This lets the thread list work immediately after permission
 * grant, without waiting on the default-handler role change.
 */
object SmsRepository {

    suspend fun getThreads(context: Context): List<SmsThread> = withContext(Dispatchers.IO) {
        val threads = mutableListOf<SmsThread>()

        // Telephony.Sms.CONTENT_URI, sorted by date desc, gives us the most
        // recent message per thread if we dedupe by thread_id as we walk it.
        val projection = arrayOf(
            Telephony.Sms.THREAD_ID,
            Telephony.Sms.ADDRESS,
            Telephony.Sms.BODY,
            Telephony.Sms.DATE,
            Telephony.Sms.READ
        )

        val seenThreadIds = mutableSetOf<Long>()

        context.contentResolver.query(
            Telephony.Sms.CONTENT_URI,
            projection,
            null,
            null,
            "${Telephony.Sms.DATE} DESC"
        )?.use { cursor ->
            val threadIdIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.THREAD_ID)
            val addressIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.ADDRESS)
            val bodyIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.BODY)
            val dateIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.DATE)
            val readIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.READ)

            while (cursor.moveToNext()) {
                val threadId = cursor.getLong(threadIdIdx)
                if (threadId in seenThreadIds) continue // already have the latest message for this thread
                seenThreadIds.add(threadId)

                val address = cursor.getString(addressIdx) ?: "Unknown"
                val body = cursor.getString(bodyIdx) ?: ""
                val date = cursor.getLong(dateIdx)
                val isRead = cursor.getInt(readIdx) == 1

                threads.add(
                    SmsThread(
                        threadId = threadId,
                        address = address,
                        displayName = ContactsHelper.lookupName(context, address) ?: address,
                        snippet = body.take(80),
                        date = date,
                        isUnread = !isRead
                    )
                )
            }
        }

        threads
    }

    suspend fun getMessagesForThread(context: Context, threadId: Long): List<SmsMessage> =
        withContext(Dispatchers.IO) {
            val messages = mutableListOf<SmsMessage>()

            val projection = arrayOf(
                Telephony.Sms._ID,
                Telephony.Sms.ADDRESS,
                Telephony.Sms.BODY,
                Telephony.Sms.DATE,
                Telephony.Sms.TYPE,
                Telephony.Sms.READ
            )

            context.contentResolver.query(
                Telephony.Sms.CONTENT_URI,
                projection,
                "${Telephony.Sms.THREAD_ID} = ?",
                arrayOf(threadId.toString()),
                "${Telephony.Sms.DATE} ASC"
            )?.use { cursor ->
                val idIdx = cursor.getColumnIndexOrThrow(Telephony.Sms._ID)
                val addressIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.ADDRESS)
                val bodyIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.BODY)
                val dateIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.DATE)
                val typeIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.TYPE)
                val readIdx = cursor.getColumnIndexOrThrow(Telephony.Sms.READ)

                while (cursor.moveToNext()) {
                    val type = cursor.getInt(typeIdx)
                    messages.add(
                        SmsMessage(
                            id = cursor.getLong(idIdx),
                            address = cursor.getString(addressIdx) ?: "",
                            body = cursor.getString(bodyIdx) ?: "",
                            date = cursor.getLong(dateIdx),
                            isOutgoing = type == Telephony.Sms.MESSAGE_TYPE_SENT,
                            isRead = cursor.getInt(readIdx) == 1
                        )
                    )
                }
            }

            messages
        }

    suspend fun sendMessage(context: Context, address: String, body: String) = withContext(Dispatchers.IO) {
        // Validate address: strip to digits and leading '+', reject anything that looks like
        // a USSD code (contains '*' or '#') or is too short to be a real phone number.
        val normalised = address.filter { it.isDigit() || it == '+' }
        require(!address.contains('*') && !address.contains('#')) {
            "Refusing to send SMS to USSD-style address: $address"
        }
        require(normalised.length >= 7) {
            "Invalid phone number (too short after normalisation): $address"
        }

        val smsManager = getCompatSmsManager(context)
        val parts = smsManager.divideMessage(body)
        smsManager.sendMultipartTextMessage(address, null, parts, null, null)

        // Mirror into the provider immediately so it shows in the thread right
        // away, rather than waiting for the OS to reflect the sent message.
        val values = android.content.ContentValues().apply {
            put(Telephony.Sms.ADDRESS, address)
            put(Telephony.Sms.BODY, body)
            put(Telephony.Sms.DATE, System.currentTimeMillis())
            put(Telephony.Sms.READ, 1)
            put(Telephony.Sms.TYPE, Telephony.Sms.MESSAGE_TYPE_SENT)
        }
        context.contentResolver.insert(Telephony.Sms.CONTENT_URI, values)
    }

    /**
     * Context.getSystemService(SmsManager::class.java) only works on API 31+.
     * minSdk here is 26, so we must fall back to the deprecated static
     * SmsManager.getDefault() on older versions — it still works fine, just
     * flagged deprecated in favor of the context-aware version.
     */
    fun getCompatSmsManager(context: Context): android.telephony.SmsManager {
        return if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
            context.getSystemService(android.telephony.SmsManager::class.java)
        } else {
            @Suppress("DEPRECATION")
            android.telephony.SmsManager.getDefault()
        }
    }
}
