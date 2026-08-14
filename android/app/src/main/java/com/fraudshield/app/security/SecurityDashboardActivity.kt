package com.fraudshield.app.security

import android.os.Bundle
import android.view.LayoutInflater
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.fraudshield.app.R
import com.fraudshield.app.databinding.ActivitySecurityDashboardBinding

class SecurityDashboardActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySecurityDashboardBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySecurityDashboardBinding.inflate(layoutInflater)
        setContentView(binding.root)
        renderChecks()
    }

    override fun onResume() {
        super.onResume()
        // Re-run on resume — e.g. the user might come back here right after
        // toggling their screen lock in system settings.
        binding.checksContainer.removeAllViews()
        renderChecks()
    }

    private fun renderChecks() {
        val checks = SecurityPostureChecker.runChecks(this)
        val inflater = LayoutInflater.from(this)

        for (check in checks) {
            val cardView = inflater.inflate(R.layout.item_security_check, binding.checksContainer, false)

            val dot = cardView.findViewById<android.view.View>(R.id.checkStatusDot)
            val title = cardView.findViewById<TextView>(R.id.checkTitle)
            val detail = cardView.findViewById<TextView>(R.id.checkDetail)

            title.text = check.title
            detail.text = check.detail

            val dotColor = when (check.status) {
                SecurityPostureChecker.Status.GOOD -> R.color.risk_safe
                SecurityPostureChecker.Status.WARNING -> R.color.risk_high
                SecurityPostureChecker.Status.INFO -> R.color.risk_low
            }
            // .mutate() avoids the classic shared-ConstantState tinting bug —
            // see the same fix applied in HistoryAdapter for why this matters
            // whenever multiple views share one drawable resource.
            dot.background.mutate().setTint(getColor(dotColor))

            binding.checksContainer.addView(cardView)
        }
    }
}
