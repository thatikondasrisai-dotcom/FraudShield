package com.fraudshield.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.fraudshield.app.chat.ChatActivity
import com.fraudshield.app.databinding.ActivityMainBinding
import com.fraudshield.app.gmail.GmailAuthManager
import com.fraudshield.app.gmail.GmailScanWorker
import com.fraudshield.app.security.SecurityHubActivity
import com.fraudshield.app.sms.SmsScanService
import com.fraudshield.app.sms.SmsThreadListActivity
import com.fraudshield.app.ui.HistoryActivity
import com.fraudshield.app.ui.SettingsActivity
import com.fraudshield.app.util.ClassificationCache
import com.fraudshield.app.util.KnownScamNumbers
import com.fraudshield.app.util.Prefs
import com.fraudshield.app.util.ScanHistory
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var lastHistoryId: String? = null

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* no-op either way */ }

    private val smsPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
            // SMS_RECEIVED broadcast receiver is active automatically once granted; also
            // start the inbox-observer service now rather than waiting for the next app open.
            if (results[Manifest.permission.READ_SMS] == true && hasSmsPermission()) {
                startSmsScanService()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        requestNotificationPermissionIfNeeded()
        requestSmsPermissionsIfNeeded()

        binding.scanButton.setOnClickListener { runScan() }
        binding.newScanButton.setOnClickListener { showInputSection() }
        binding.reportButton.setOnClickListener { openCybercrimePortal() }
        binding.helplineButton.setOnClickListener { dialHelpline() }
        binding.settingsLink.setOnClickListener {
            startActivity(Intent(this, SettingsActivity::class.java))
        }
        binding.messagesLink.setOnClickListener {
            startActivity(Intent(this, SmsThreadListActivity::class.java))
        }
        binding.historyLink.setOnClickListener {
            startActivity(Intent(this, HistoryActivity::class.java))
        }
        binding.securityLink.setOnClickListener {
            startActivity(Intent(this, SecurityHubActivity::class.java))
        }
        binding.chatLink.setOnClickListener {
            startActivity(Intent(this, ChatActivity::class.java))
        }
        binding.markSafeButton.setOnClickListener { submitFeedback(ScanHistory.FeedbackType.MARKED_SAFE) }
        binding.markScamButton.setOnClickListener { submitFeedback(ScanHistory.FeedbackType.MARKED_SCAM) }

        binding.backendUrlInput.setText(Prefs.getBackendUrl(this))
        handleIncomingShareIntent(intent)

        // Refresh the shared scam-number cache on app open — cheap no-op if
        // synced recently (see MIN_SYNC_INTERVAL_MILLIS), and this is what
        // keeps call screening's local lookup current without needing a
        // network call from inside the time-boxed screening callback itself.
        lifecycleScope.launch {
            KnownScamNumbers.syncFromBackend(this@MainActivity)
        }

        // Start (or keep alive) the foreground SMS-inbox-observer service. This is the
        // fallback path that catches scam SMS even when the default messaging app
        // suppresses its notification (common on some OEM ROMs / DND) — ScamNotificationListener
        // alone can't see those. Previously this called stopSmsScanService() here, which
        // killed the service every time the app was opened; since BootReceiver only starts
        // it once right after reboot, and users open the app shortly after rebooting in
        // practice, that left this protection effectively always off. IMPORTANCE_MIN keeps
        // the required persistent notification unobtrusive (no sound, collapsed by default).
        if (hasSmsPermission()) {
            startSmsScanService()
        }

        // Schedule periodic Gmail polling if connected
        if (GmailAuthManager.isSignedIn(this)) {
            GmailScanWorker.schedule(this)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingShareIntent(intent)
    }

    /** Handles text shared into the app from WhatsApp, SMS, Gmail, etc. (Phase 1 share-to-scan) */
    private fun handleIncomingShareIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
            if (!sharedText.isNullOrBlank()) {
                binding.messageInput.setText(sharedText)
                showInputSection()
                runScan()
            }
        }
    }

    private fun runScan() {
        val text = binding.messageInput.text?.toString()?.trim().orEmpty()
        val backendUrl = binding.backendUrlInput.text?.toString()?.trim().orEmpty()

        binding.errorText.visibility = View.GONE

        if (text.isEmpty()) {
            showError("Paste a message first, or share text into the app.")
            return
        }
        if (backendUrl.isEmpty()) {
            showError("Enter your backend URL (e.g. http://10.0.2.2:3000 in the emulator).")
            return
        }

        Prefs.setBackendUrl(this, backendUrl)
        setLoading(true)

        lifecycleScope.launch {
            // Check the local cache first — identical forwarded scam text is
            // extremely common, no need to re-run the LLM on the same content.
            val cached = ClassificationCache.get(this@MainActivity, text)
            if (cached != null) {
                lastHistoryId = ScanHistory.add(this@MainActivity, text, cached)
                setLoading(false)
                showResult(cached)
                return@launch
            }

            try {
                val client = ClassifierClient(backendUrl, Prefs.getApiKey(this@MainActivity), Prefs.getAiProvider(this@MainActivity))
                val result = client.classify(text)
                ClassificationCache.put(this@MainActivity, text, result)
                lastHistoryId = ScanHistory.add(this@MainActivity, text, result)
                setLoading(false)
                showResult(result)
            } catch (e: Exception) {
                setLoading(false)
                showError(e.message ?: "Something went wrong reaching the backend.")
            }
        }
    }

    private fun submitFeedback(feedback: ScanHistory.FeedbackType) {
        val id = lastHistoryId ?: return
        ScanHistory.setFeedback(this, id, feedback)
        binding.markSafeButton.visibility = View.GONE
        binding.markScamButton.visibility = View.GONE
        binding.feedbackConfirmText.visibility = View.VISIBLE
        binding.feedbackConfirmText.text = if (feedback == ScanHistory.FeedbackType.MARKED_SAFE) {
            "Thanks — marked as safe."
        } else {
            "Thanks — marked as a scam."
        }
    }

    private fun setLoading(loading: Boolean) {
        binding.loadingSpinner.visibility = if (loading) View.VISIBLE else View.GONE
        binding.scanButton.isEnabled = !loading
        binding.scanButton.text = if (loading) getString(R.string.scanning) else getString(R.string.scan_button)
    }

    private fun showError(message: String) {
        binding.errorText.text = message
        binding.errorText.visibility = View.VISIBLE
    }

    private fun showResult(result: ClassificationResult) {
        binding.inputSection.visibility = View.GONE
        binding.resultSection.visibility = View.VISIBLE

        val (bgColor, label) = when (result.riskLevel) {
            "critical" -> R.color.risk_critical to "CRITICAL RISK"
            "high" -> R.color.risk_high to "HIGH RISK"
            "medium" -> R.color.risk_medium to "MEDIUM RISK"
            "low" -> R.color.risk_low to "LOW RISK"
            else -> R.color.risk_safe to "LOOKS SAFE"
        }

        binding.riskCard.setCardBackgroundColor(getColor(bgColor))
        binding.riskLevelText.text = label
        binding.riskScoreText.text = "Risk score: ${result.riskScore}/100"
        binding.categoryText.text = "Category: ${categoryLabel(result.category)}"
        binding.explanationText.text = result.explanation.ifBlank { "No explanation provided." }

        binding.redFlagsText.text = if (result.redFlags.isEmpty()) {
            "None detected."
        } else {
            result.redFlags.joinToString("\n") { "• $it" }
        }

        binding.actionText.text = result.recommendedAction.ifBlank { "No specific action needed." }

        // Hide report/helpline buttons for genuinely safe results to avoid alarm fatigue
        val isConcerning = result.riskLevel in setOf("medium", "high", "critical")
        binding.reportButton.visibility = if (isConcerning) View.VISIBLE else View.GONE
        binding.helplineButton.visibility = if (isConcerning) View.VISIBLE else View.GONE

        // Reset feedback controls for the new result
        binding.markSafeButton.visibility = View.VISIBLE
        binding.markScamButton.visibility = View.VISIBLE
        binding.feedbackConfirmText.visibility = View.GONE
    }

    private fun showInputSection() {
        binding.resultSection.visibility = View.GONE
        binding.inputSection.visibility = View.VISIBLE
        binding.errorText.visibility = View.GONE
        lastHistoryId = null
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun requestSmsPermissionsIfNeeded() {
        val permsNeeded = arrayOf(
            Manifest.permission.READ_SMS,
            Manifest.permission.RECEIVE_SMS
        ).filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }.toTypedArray()

        if (permsNeeded.isNotEmpty()) {
            smsPermissionLauncher.launch(permsNeeded)
        }
    }

    private fun hasSmsPermission(): Boolean =
        ContextCompat.checkSelfPermission(
            this, Manifest.permission.READ_SMS
        ) == PackageManager.PERMISSION_GRANTED

    private fun startSmsScanService() {
        val intent = Intent(this, SmsScanService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun openCybercrimePortal() {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://cybercrime.gov.in"))
        startActivity(intent)
    }

    private fun dialHelpline() {
        val intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:1930"))
        startActivity(intent)
    }
}
