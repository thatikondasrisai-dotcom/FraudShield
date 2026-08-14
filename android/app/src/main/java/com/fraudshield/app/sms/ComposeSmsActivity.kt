package com.fraudshield.app.sms

import android.app.Activity
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.fraudshield.app.databinding.ActivityComposeSmsBinding
import kotlinx.coroutines.launch

/**
 * SMS compose screen. Handles the smsto: intent that Android sends when the
 * user taps a phone number / "send SMS" elsewhere on the device, and also
 * opened directly from the thread list's compose button.
 *
 * Paired with SmsThreadListActivity + SmsConversationActivity, this now
 * covers the core SMS functionality (view threads, read, reply, compose new)
 * needed for default-handler eligibility — not a full-featured messaging
 * app (no MMS/attachments, no contacts integration/display names), but
 * enough that incoming texts are no longer invisible to the user.
 */
class ComposeSmsActivity : AppCompatActivity() {

    private lateinit var binding: ActivityComposeSmsBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityComposeSmsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val number = intent?.data?.schemeSpecificPart
        if (!number.isNullOrBlank()) {
            binding.recipientField.setText(number)
        }

        binding.sendButton.setOnClickListener { sendSms() }
    }

    private fun sendSms() {
        val recipient = binding.recipientField.text?.toString()?.trim().orEmpty()
        val body = binding.messageField.text?.toString()?.trim().orEmpty()

        if (recipient.isEmpty() || body.isEmpty()) {
            Toast.makeText(this, "Enter a recipient and message", Toast.LENGTH_SHORT).show()
            return
        }

        lifecycleScope.launch {
            try {
                SmsRepository.sendMessage(this@ComposeSmsActivity, recipient, body)
                Toast.makeText(this@ComposeSmsActivity, "Sent", Toast.LENGTH_SHORT).show()
                setResult(Activity.RESULT_OK)
                finish()
            } catch (e: Exception) {
                Toast.makeText(this@ComposeSmsActivity, "Failed to send: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }
}
