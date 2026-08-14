package com.fraudshield.app.security

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import com.fraudshield.app.chat.ChatActivity
import com.fraudshield.app.databinding.ActivitySecurityHubBinding

class SecurityHubActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySecurityHubBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySecurityHubBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.postureCard.setOnClickListener {
            startActivity(Intent(this, SecurityDashboardActivity::class.java))
        }
        binding.appAuditCard.setOnClickListener {
            startActivity(Intent(this, AppAuditActivity::class.java))
        }
        binding.apkScanCard.setOnClickListener {
            startActivity(Intent(this, ApkScanActivity::class.java))
        }
        binding.chatCard.setOnClickListener {
            startActivity(Intent(this, ChatActivity::class.java))
        }
    }
}
