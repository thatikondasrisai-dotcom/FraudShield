package com.fraudshield.app

import org.json.JSONObject

data class ClassificationResult(
    val riskScore: Int,
    val riskLevel: String,
    val category: String,
    val redFlags: List<String>,
    val explanation: String,
    val recommendedAction: String
) {
    companion object {
        fun fromJson(json: JSONObject): ClassificationResult {
            val flagsArray = json.optJSONArray("red_flags")
            val flags = mutableListOf<String>()
            if (flagsArray != null) {
                for (i in 0 until flagsArray.length()) {
                    flags.add(flagsArray.getString(i))
                }
            }
            return ClassificationResult(
                riskScore = json.optInt("risk_score", 0),
                riskLevel = json.optString("risk_level", "safe"),
                category = json.optString("category", "other_suspicious"),
                redFlags = flags,
                explanation = json.optString("explanation", ""),
                recommendedAction = json.optString("recommended_action", "")
            )
        }
    }
}

fun categoryLabel(category: String): String = when (category) {
    "digital_arrest" -> "Digital Arrest Scam"
    "phishing_otp" -> "Phishing / OTP Fraud"
    "fake_job" -> "Fake Job Offer"
    "investment_scam" -> "Investment Scam"
    "loan_scam" -> "Loan Scam"
    "lottery_prize" -> "Lottery / Prize Scam"
    "romance_impersonation" -> "Impersonation Scam"
    "misinformation" -> "Misinformation"
    "malicious_link" -> "Malicious Link"
    "call_forwarding_scam" -> "Call-Forwarding Scam"
    "safe" -> "Safe"
    else -> "Suspicious"
}
