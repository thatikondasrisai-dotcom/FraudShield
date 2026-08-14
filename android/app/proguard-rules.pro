# Fraud Shield ProGuard Rules
# Applied for release builds (isMinifyEnabled = true in build.gradle.kts).

# ─── OkHttp ───────────────────────────────────────────────────────────────────
-dontwarn okhttp3.**
-dontwarn okio.**
-keep class okhttp3.** { *; }
-keep interface okhttp3.** { *; }

# ─── Kotlin Coroutines ────────────────────────────────────────────────────────
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-keepclassmembernames class kotlinx.** {
    volatile <fields>;
}

# ─── Android Security / EncryptedSharedPreferences ───────────────────────────
-keep class androidx.security.crypto.** { *; }

# ─── JSON / Reflection / Gson ──────────────────────────────────────────────────
-keep class com.google.gson.** { *; }
-keep class com.fraudshield.app.ClassificationResult { *; }
-keep class com.fraudshield.app.gmail.GmailClient$** { *; }

# ─── Google Play Services / Auth ──────────────────────────────────────────────
-keep class com.google.android.gms.auth.** { *; }
-dontwarn com.google.android.gms.auth.**

# ─── Kotlin ───────────────────────────────────────────────────────────────────
-keep class kotlin.Metadata { *; }
-dontwarn kotlin.**
