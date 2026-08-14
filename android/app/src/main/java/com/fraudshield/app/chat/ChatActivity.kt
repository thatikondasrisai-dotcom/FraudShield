package com.fraudshield.app.chat

import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.fraudshield.app.databinding.ActivityChatBinding
import com.fraudshield.app.security.SecurityPostureChecker
import com.fraudshield.app.util.Prefs
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

class ChatActivity : AppCompatActivity() {

    private lateinit var binding: ActivityChatBinding
    private lateinit var adapter: ChatAdapter
    private val conversation = mutableListOf<ChatMessage>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityChatBinding.inflate(layoutInflater)
        setContentView(binding.root)

        // Warm welcome greeting from the AI assistant
        conversation.add(
            ChatMessage(
                "assistant",
                "👋 Hi there! I'm your FraudShield AI Advisor.\n\nI can help you analyze suspicious messages, verify links, understand risky app permissions, or take emergency action if targeted by a scam. What would you like help with today?"
            )
        )

        adapter = ChatAdapter(conversation)
        binding.chatRecyclerView.layoutManager = LinearLayoutManager(this).apply {
            stackFromEnd = true
        }
        binding.chatRecyclerView.adapter = adapter

        updateModelButtonText()

        binding.btnSelectModel.setOnClickListener {
            val models = arrayOf("⚡ Gemini (Cloud)", "🦙 Ollama (Local LLM)", "🤖 Claude (Anthropic)")
            val providerKeys = arrayOf("gemini", "ollama", "claude")
            val currentProvider = Prefs.getAiProvider(this)
            val selectedIndex = providerKeys.indexOf(currentProvider).coerceAtLeast(0)

            androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Select AI Model for Chat")
                .setSingleChoiceItems(models, selectedIndex) { dialog, which ->
                    val chosen = providerKeys[which]
                    Prefs.setAiProvider(this, chosen)
                    updateModelButtonText()
                    Toast.makeText(this, "Switched chat AI model to ${models[which]}", Toast.LENGTH_SHORT).show()
                    dialog.dismiss()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        binding.chatSendButton.setOnClickListener { sendMessage() }

        binding.btnClearChat.setOnClickListener {
            androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Clear Security Chat")
                .setMessage("Are you sure you want to clear your conversation history?")
                .setPositiveButton("Clear") { _, _ ->
                    conversation.clear()
                    conversation.add(
                        ChatMessage(
                            "assistant",
                            "👋 Hi there! I'm your FraudShield AI Advisor.\n\nI can help you analyze suspicious messages, verify links, understand risky app permissions, or take emergency action if targeted by a scam. What would you like help with today?"
                        )
                    )
                    refreshList()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        // Wire up quick suggestion prompt chips
        binding.chipScamLink.setOnClickListener { sendQuickPrompt("I clicked a suspicious link. What should I do right now?") }
        binding.chipOtpCall.setOnClickListener { sendQuickPrompt("I got an urgent phone call asking for an OTP verification code. Is it safe?") }
        binding.chipMoneyScam.setOnClickListener { sendQuickPrompt("I think I lost money to a online scammer. What emergency steps should I take?") }
        binding.chipPermissions.setOnClickListener { sendQuickPrompt("How do I know if an Android app permission like Accessibility or SMS is safe?") }
    }

    private fun updateModelButtonText() {
        val provider = Prefs.getAiProvider(this)
        binding.btnSelectModel.text = when (provider) {
            "ollama" -> "🦙 Ollama"
            "claude" -> "🤖 Claude"
            else -> "⚡ Gemini"
        }
    }

    private fun sendQuickPrompt(promptText: String) {
        binding.chatInput.setText(promptText)
        sendMessage()
    }

    private fun sendMessage() {
        val text = binding.chatInput.text?.toString()?.trim().orEmpty()
        if (text.isEmpty()) return

        conversation.add(ChatMessage("user", text))
        refreshList()
        binding.chatInput.setText("")
        setSending(true)

        lifecycleScope.launch {
            try {
                // Build live device security context — run on Default dispatcher to avoid
                // blocking the main thread with system-settings I/O.
                val checks = withContext(Dispatchers.Default) {
                    SecurityPostureChecker.runChecks(this@ChatActivity)
                }
                val deviceContextJson = JSONObject().apply {
                    val checksArray = JSONArray()
                    checks.forEach { check ->
                        checksArray.put(JSONObject().apply {
                            put("title", check.title)
                            put("status", check.status.name)
                            put("detail", check.detail)
                        })
                    }
                    put("postureChecks", checksArray)
                    put("listenerEnabled", Prefs.isListenerEnabled(this@ChatActivity))
                }

                val currentProvider = Prefs.getAiProvider(this@ChatActivity)
                val client = ChatClient(
                    Prefs.getBackendUrl(this@ChatActivity),
                    Prefs.getApiKey(this@ChatActivity),
                    currentProvider
                )
                val reply = client.sendMessage(conversation.takeLast(20), deviceContextJson)
                conversation.add(ChatMessage("assistant", reply))
                refreshList()
            } catch (e: Exception) {
                Toast.makeText(
                    this@ChatActivity,
                    e.message ?: "Couldn't reach the security advisor.",
                    Toast.LENGTH_LONG
                ).show()
                // Roll back the user's message so a failed send doesn't leave
                // a one-sided conversation the user can't tell failed.
                if (conversation.isNotEmpty() && conversation.last().role == "user") {
                    conversation.removeAt(conversation.size - 1)
                    refreshList()
                }
            } finally {
                setSending(false)
            }
        }
    }

    private fun refreshList() {
        adapter.updateData(conversation.toList())
        if (conversation.isNotEmpty()) {
            binding.chatRecyclerView.scrollToPosition(conversation.size - 1)
        }
    }

    private fun setSending(sending: Boolean) {
        binding.chatLoadingSpinner.visibility = if (sending) View.VISIBLE else View.GONE
        binding.chatSendButton.isEnabled = !sending
    }
}
