package com.fraudshield.app.sms

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.fraudshield.app.databinding.ActivitySmsThreadListBinding
import kotlinx.coroutines.launch

/**
 * Entry point for the SMS feature. Shows all threads, most recent first.
 * This is what makes it safe to set Fraud Shield as the default SMS app —
 * without this screen, incoming texts would still be captured and stored
 * (SmsReceiver already does that), but invisible to the user.
 */
class SmsThreadListActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySmsThreadListBinding
    private lateinit var adapter: SmsThreadAdapter

    private val requestSmsPermission =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
            val smsGranted = results[Manifest.permission.READ_SMS] == true
            // READ_CONTACTS is nice-to-have (shows names instead of numbers) —
            // don't block the thread list on it if the user declines just that one.
            if (smsGranted) loadThreads() else showPermissionNeeded()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySmsThreadListBinding.inflate(layoutInflater)
        setContentView(binding.root)

        adapter = SmsThreadAdapter(emptyList()) { thread -> openThread(thread) }
        binding.threadRecyclerView.layoutManager = LinearLayoutManager(this)
        binding.threadRecyclerView.adapter = adapter

        binding.composeFab.setOnClickListener {
            startActivity(Intent(this, ComposeSmsActivity::class.java))
        }

        ensureReadSmsPermission()
    }

    override fun onResume() {
        super.onResume()
        if (hasReadSmsPermission()) loadThreads()
    }

    private fun hasReadSmsPermission(): Boolean =
        ContextCompat.checkSelfPermission(this, Manifest.permission.READ_SMS) ==
            PackageManager.PERMISSION_GRANTED

    private fun ensureReadSmsPermission() {
        if (hasReadSmsPermission()) {
            loadThreads()
        } else {
            requestSmsPermission.launch(
                arrayOf(Manifest.permission.READ_SMS, Manifest.permission.READ_CONTACTS)
            )
        }
    }

    private fun showPermissionNeeded() {
        binding.emptyStateText.text = "SMS permission is needed to show your messages"
        binding.emptyStateText.visibility = View.VISIBLE
    }

    private fun loadThreads() {
        lifecycleScope.launch {
            val threads = SmsRepository.getThreads(this@SmsThreadListActivity)
            adapter.updateData(threads)
            binding.emptyStateText.visibility = if (threads.isEmpty()) View.VISIBLE else View.GONE
            if (threads.isEmpty()) binding.emptyStateText.text = "No messages yet"
        }
    }

    private fun openThread(thread: SmsThread) {
        val intent = Intent(this, SmsConversationActivity::class.java).apply {
            putExtra(SmsConversationActivity.EXTRA_THREAD_ID, thread.threadId)
            putExtra(SmsConversationActivity.EXTRA_ADDRESS, thread.address)
        }
        startActivity(intent)
    }
}
