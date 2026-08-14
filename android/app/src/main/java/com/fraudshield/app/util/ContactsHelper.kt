package com.fraudshield.app.util

import android.content.Context
import android.provider.ContactsContract

/**
 * Resolves a phone number to a saved contact's display name, so the SMS
 * thread list shows "Mom" instead of a raw number. Requires READ_CONTACTS —
 * gracefully falls back to the raw number if permission isn't granted or no
 * match is found, rather than failing the whole thread list.
 */
object ContactsHelper {

    private val cache = mutableMapOf<String, String?>()

    fun lookupName(context: Context, phoneNumber: String): String? {
        if (phoneNumber.isBlank()) return null
        // containsKey, not a null-check on the value: a cached "no contact
        // found" result is stored as null, and `cache[x]?.let{}` would never
        // fire for that null, silently defeating the cache for every number
        // that ISN'T in contacts — exactly the numbers most worth caching,
        // since that's most scam numbers.
        if (cache.containsKey(phoneNumber)) return cache[phoneNumber]
        if (!hasContactsPermission(context)) return null

        val uri = android.net.Uri.withAppendedPath(
            ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
            android.net.Uri.encode(phoneNumber)
        )
        val projection = arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME)

        var name: String? = null
        try {
            context.contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(ContactsContract.PhoneLookup.DISPLAY_NAME)
                    if (nameIdx >= 0) name = cursor.getString(nameIdx)
                }
            }
        } catch (e: Exception) {
            android.util.Log.w("ContactsHelper", "Lookup failed: ${e.message}")
        }

        cache[phoneNumber] = name
        return name
    }

    private fun hasContactsPermission(context: Context): Boolean {
        return androidx.core.content.ContextCompat.checkSelfPermission(
            context, android.Manifest.permission.READ_CONTACTS
        ) == android.content.pm.PackageManager.PERMISSION_GRANTED
    }

    fun clearCache() {
        cache.clear()
    }
}
