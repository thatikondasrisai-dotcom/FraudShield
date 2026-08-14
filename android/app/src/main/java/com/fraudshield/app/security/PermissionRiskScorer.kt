package com.fraudshield.app.security

/**
 * Local, offline heuristic for scoring how suspicious a permission set looks.
 * Deliberately NOT an LLM call — this runs against potentially 100+ installed
 * apps at once, so it needs to be instant. This is pattern-matching against
 * known malware/spyware vectors, not a definitive verdict — always present
 * results as "worth a look," not "confirmed malicious."
 */
object PermissionRiskScorer {

    // Permissions that are meaningfully sensitive on their own.
    private val sensitivePermissions = mapOf(
        "android.permission.READ_SMS" to 15,
        "android.permission.RECEIVE_SMS" to 12,
        "android.permission.SEND_SMS" to 15,
        "android.permission.READ_CONTACTS" to 8,
        "android.permission.WRITE_CONTACTS" to 8,
        "android.permission.ACCESS_FINE_LOCATION" to 8,
        "android.permission.ACCESS_BACKGROUND_LOCATION" to 15,
        "android.permission.CAMERA" to 8,
        "android.permission.RECORD_AUDIO" to 10,
        "android.permission.READ_CALL_LOG" to 12,
        "android.permission.PROCESS_OUTGOING_CALLS" to 12,
        "android.permission.READ_PHONE_STATE" to 6,
        "android.permission.MANAGE_EXTERNAL_STORAGE" to 12,
        // These three are the classic Android malware/spyware vectors —
        // legitimate apps rarely need them, and they show up disproportionately
        // in overlay attacks, keylogging, and auto-install chains.
        "android.permission.SYSTEM_ALERT_WINDOW" to 20,
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to 25,
        "android.permission.REQUEST_INSTALL_PACKAGES" to 18,
    )

    data class RiskAssessment(
        val score: Int, // 0-100, uncapped internally then clamped
        val level: String, // "low" | "medium" | "high"
        val flags: List<String>,
        val sensitivePermissionCount: Int
    )

    fun assess(
        permissions: List<String>,
        isSystemApp: Boolean,
        isSideloaded: Boolean
    ): RiskAssessment {
        val flags = mutableListOf<String>()
        var score = 0
        var sensitiveCount = 0

        for (perm in permissions) {
            val weight = sensitivePermissions[perm]
            if (weight != null) {
                score += weight
                sensitiveCount++
            }
        }

        if (sensitiveCount >= 4) {
            flags.add("Requests $sensitiveCount sensitive permissions")
        }

        val hasOverlay = permissions.contains("android.permission.SYSTEM_ALERT_WINDOW")
        val hasAccessibility = permissions.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")
        val hasInstallPackages = permissions.contains("android.permission.REQUEST_INSTALL_PACKAGES")

        if (hasOverlay) flags.add("Can draw over other apps (overlay attacks, fake login screens)")
        if (hasAccessibility) flags.add("Requests Accessibility Service access (can read screen content, common spyware vector)")
        if (hasInstallPackages) flags.add("Can install other apps without the Play Store")

        val hasSmsAccess = permissions.any { it.contains("SMS") }
        val hasContacts = permissions.any { it.contains("CONTACTS") }
        val hasCamera = permissions.contains("android.permission.CAMERA")
        if (hasSmsAccess && hasContacts && hasCamera) {
            flags.add("Combination of SMS + Contacts + Camera access — verify this matches what the app actually does")
        }

        // Classic Android Banking Trojan Signature (Anatsa / Teabot / Hydra pattern):
        // Accessibility Service (reads screen/interacts) + System Alert Window (fake overlay logins) + SMS access (steals 2FA OTPs).
        if (hasAccessibility && hasOverlay && hasSmsAccess) {
            score += 35
            flags.add(0, "⚠️ CRITICAL TROJAN PATTERN: Requests Accessibility + Overlay + SMS access — classic banking trojan signature used to steal OTPs & draw fake login screens!")
        }

        // System apps get real permissions for legitimate reasons — heavily
        // discount their score rather than flagging half the OS as risky.
        if (isSystemApp) {
            score = (score * 0.2).toInt()
        }

        // A sideloaded app (not from Play Store) with a meaningfully risky
        // permission set is a materially different risk than the same
        // permissions on a Play-Store-installed app.
        if (isSideloaded && !isSystemApp && score >= 20) {
            score += 15
            flags.add(0, "Installed outside the Play Store")
        }

        score = score.coerceIn(0, 100)

        val level = when {
            score >= 50 -> "high"
            score >= 25 -> "medium"
            else -> "low"
        }

        return RiskAssessment(score, level, flags, sensitiveCount)
    }
}
