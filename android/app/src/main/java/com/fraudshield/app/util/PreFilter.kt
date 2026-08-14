package com.fraudshield.app.util

/**
 * Lightweight offline pre-filter. Runs on every captured notification before
 * deciding whether it's worth an API call to the classifier. Keeps things fast
 * and avoids hammering your local Ollama instance with every WhatsApp message.
 *
 * This is intentionally simple pattern matching — NOT a replacement for the
 * LLM classifier, just a fast gate. Two outcomes:
 *  - HIGH_CONFIDENCE_SCAM: obvious enough to alert immediately without waiting on the LLM
 *  - NEEDS_LLM: ambiguous, send to backend
 *  - LIKELY_SAFE: no signal at all, skip the API call entirely (e.g. "See you at 5")
 */
object PreFilter {

    private val highRiskKeywords = listOf(
        "otp", "cvv", "kyc update", "kyc expire", "block your account",
        "digital arrest", "cbi", "customs department", "trai action",
        "your account will be suspended", "click here to verify",
        "guaranteed return", "double your money", "processing fee",
        "won a lottery", "claim your prize", "aadhaar suspended",
        "pan card block", "electricity bill due today", "immediate action required",
        "rto", "challan", "traffic fine", ".apk", "install apk", "download apk", "parivahan",
        "police", "cop", "inspector", "court", "summons", "fine", "penalty",
        "new number", "changed number", "send money urgently", "parcel pending", "delivery failed",
        "courier address", "task job", "telegram job", "work from home", "anydesk", "teamviewer", "screen share",
        // Utility / electricity scam patterns
        "electricity bill", "electricity connection", "power will be disconnected",
        "power disconnected", "power cut", "bill unpaid", "unpaid bill",
        "electricity department", "call officer", "call now to avoid",
        "electricity payment", "due amount", "outstanding amount",
        // Direct money request patterns
        "send me", "send money", "transfer money", "send rupees", "send rs",
        "send 1000", "send 500", "send 2000", "need money urgently", "lend me"
    )

    private val mildSignalKeywords = listOf(
        "urgent", "verify", "limited time", "act now", "congratulations",
        "loan approved", "investment opportunity", "work from home",
        "earn from home", "click link", "bit.ly", "tinyurl",
        "sbi", "bank", "tax", "pay", "amount", "money", "transfer", "account",
        "rupees", "rs", "inr", "upi", "card", "fund", "cash", "number", "dial",
        "friend", "parcel", "delivery", "gift", "voucher", "job", "salary", "bonus"
    )

    private val phoneOrUrlPattern = Regex("""(\+?\d[\d\s-]{7,}\d)|(https?://[^\s]+)""")

    // Call-forwarding / USSD scam pattern (see project plan Section 8.7):
    // a message instructing the reader to dial a code like *401# or *21*
    // silently forwards their calls — including a real bank OTP call — to
    // the scammer. Legitimate services essentially never ask a customer to
    // dial a forwarding code, so this is a strong, low-ambiguity signal on
    // its own; treated as high-confidence without needing the LLM.
    //
    // The pattern is deliberately loose on whitespace (e.g. "* 401 #") since
    // scammers sometimes add spaces between digits to evade simple regex filters.
    private val ussdCodePattern = Regex("""\*[\d\s*]+#""")
    private val forwardingKeywords = listOf(
        "call forwarding", "call diversion", "activate forwarding",
        "dial *21", "dial *401", "forward your calls", "network upgrade dial"
    )

    enum class Verdict { HIGH_CONFIDENCE_SCAM, NEEDS_LLM, LIKELY_SAFE }

    /** Lets callers building an instant alert distinguish the call-forwarding
     *  pattern (specific, actionable copy) from other high-confidence hits. */
    fun isForwardingPattern(text: String): Boolean {
        val lower = text.lowercase()
        return ussdCodePattern.containsMatchIn(text) || forwardingKeywords.any { lower.contains(it) }
    }

    fun evaluate(text: String): Verdict {
        val lower = text.lowercase()

        if (ussdCodePattern.containsMatchIn(text) || forwardingKeywords.any { lower.contains(it) }) {
            return Verdict.HIGH_CONFIDENCE_SCAM
        }

        val highHits = highRiskKeywords.count { lower.contains(it) }
        if (highHits >= 2) return Verdict.HIGH_CONFIDENCE_SCAM

        val mildHits = mildSignalKeywords.count { lower.contains(it) }
        val hasPhoneOrUrl = phoneOrUrlPattern.containsMatchIn(text)
        val anyHighHit = highHits >= 1

        return if (anyHighHit || mildHits >= 1 || hasPhoneOrUrl) {
            Verdict.NEEDS_LLM
        } else {
            Verdict.LIKELY_SAFE
        }
    }
}
