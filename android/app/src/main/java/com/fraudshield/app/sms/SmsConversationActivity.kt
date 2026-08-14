package com.fraudshield.app.sms

import android.Manifest
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.fraudshield.app.databinding.ActivitySmsConversationBinding
import com.fraudshield.app.util.ContactsHelper
import kotlinx.coroutines.launch

class SmsConversationActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_THREAD_ID = "extra_thread_id"
        const val EXTRA_ADDRESS = "extra_address"
    }

    private lateinit var binding: ActivitySmsConversationBinding
    private var adapter: SmsMessageAdapter? = null
    private var threadId: Long = -1
    private var address: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySmsConversationBinding.inflate(layoutInflater)
        setContentView(binding.root)

        threadId = intent.getLongExtra(EXTRA_THREAD_ID, -1)
        address = intent.getStringExtra(EXTRA_ADDRESS) ?: ""

        if (threadId == -1L) {
            Toast.makeText(this, "Couldn't open this conversation", Toast.LENGTH_SHORT).show()
            finish()
            return // adapter stays null; onResume() is guarded against this in loadMessages()
        }

        binding.conversationTitle.text = resolveDisplayName(address)

        adapter = SmsMessageAdapter(emptyList())
        binding.messageRecyclerView.layoutManager = LinearLayoutManager(this).apply {
            stackFromEnd = true // newest messages at the bottom, like any messaging app
        }
        binding.messageRecyclerView.adapter = adapter

        binding.sendReplyButton.setOnClickListener { sendReply() }

        loadMessages()
    }

    private fun loadMessages() {
        val currentAdapter = adapter ?: return // guards against onResume firing after finish()
        lifecycleScope.launch {
            val messages = SmsRepository.getMessagesForThread(this@SmsConversationActivity, threadId)
            currentAdapter.updateData(messages)
            if (messages.isNotEmpty()) {
                binding.messageRecyclerView.scrollToPosition(messages.size - 1)
            }
        }
    }

    private fun sendReply() {
        val body = binding.replyInput.text?.toString()?.trim().orEmpty()
        if (body.isEmpty()) return

        binding.sendReplyButton.isEnabled = false

        lifecycleScope.launch {
            try {
                SmsRepository.sendMessage(this@SmsConversationActivity, address, body)
                binding.replyInput.setText("")
                loadMessages()
            } catch (e: Exception) {
                Toast.makeText(
                    this@SmsConversationActivity,
                    "Failed to send: ${e.message}",
                    Toast.LENGTH_LONG
                ).show()
            } finally {
                binding.sendReplyButton.isEnabled = true
            }
        }
    }

    private fun resolveDisplayName(number: String): String {
        val hasPermission = ContextCompat.checkSelfPermission(
            this, Manifest.permission.READ_CONTACTS
        ) == android.content.pm.PackageManager.PERMISSION_GRANTED
        if (!hasPermission) return number
        return ContactsHelper.lookupName(this, number) ?: number
    }

    override fun onResume() {
        super.onResume()
        loadMessages() // pick up any new incoming message received while this screen wasn't open
    }
}
