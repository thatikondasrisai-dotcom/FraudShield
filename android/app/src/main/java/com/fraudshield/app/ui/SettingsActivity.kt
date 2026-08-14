package com.fraudshield.app.ui

import android.app.role.RoleManager
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.provider.Telephony
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.fraudshield.app.ClassifierClient
import com.fraudshield.app.databinding.ActivitySettingsBinding
import com.fraudshield.app.gmail.GmailAuthManager
import com.fraudshield.app.gmail.GmailClient
import com.fraudshield.app.gmail.GmailScanWorker
import com.fraudshield.app.util.AlertNotifier
import com.fraudshield.app.util.KnownScamNumbers
import com.fraudshield.app.util.PreFilter
import com.fraudshield.app.util.Prefs
import com.fraudshield.app.util.ScanHistory
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.google.android.gms.common.api.ApiException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import android.util.Log

class SettingsActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySettingsBinding

    // Launcher for the Google Sign-In intent
    private val googleSignInLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val task = GoogleSignIn.getSignedInAccountFromIntent(result.data)
            try {
                val account = task.getResult(ApiException::class.java)
                // Sign-in succeeded — start the Gmail polling worker and trigger an immediate scan
                GmailScanWorker.schedule(this)
                GmailScanWorker.runNow(this)
                Toast.makeText(
                    this,
                    "Gmail connected: ${account.email}. Scanning inbox now...",
                    Toast.LENGTH_SHORT
                ).show()
            } catch (e: ApiException) {
                Toast.makeText(
                    this,
                    "Google sign-in failed (code ${e.statusCode}). " +
                        "Make sure you have a google-services.json configured.",
                    Toast.LENGTH_LONG
                ).show()
            }
            refreshGmailStatus()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySettingsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.backendUrlField.setText(Prefs.getBackendUrl(this))
        binding.apiKeyField.setText(Prefs.getApiKey(this))
        binding.monitorSwitch.isChecked = Prefs.isListenerEnabled(this)

        binding.saveButton.setOnClickListener {
            val url = binding.backendUrlField.text?.toString()?.trim().orEmpty()
            if (url.isNotEmpty()) Prefs.setBackendUrl(this, url)
            val key = binding.apiKeyField.text?.toString()?.trim().orEmpty()
            Prefs.setApiKey(this, key)
            Prefs.setListenerEnabled(this, binding.monitorSwitch.isChecked)
            finish()
        }

        binding.defaultSmsButton.setOnClickListener { requestDefaultSmsRole() }
        binding.defaultCallScreeningButton.setOnClickListener { requestCallScreeningRole() }
        binding.reportNumberButton.setOnClickListener { reportNumber() }

        binding.grantAccessButton.setOnClickListener {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        }

        binding.gmailSignInButton.setOnClickListener { handleGmailButtonClick() }
        binding.btnScanGmailNow.setOnClickListener {
            if (GmailAuthManager.isSignedIn(this)) {
                Toast.makeText(this, "Connecting to Gmail API...", Toast.LENGTH_SHORT).show()
                lifecycleScope.launch(Dispatchers.IO) {
                    try {
                        val token = GmailAuthManager.getAccessToken(this@SettingsActivity)
                        if (token == null) {
                            withContext(Dispatchers.Main) {
                                Toast.makeText(this@SettingsActivity, "Could not get Gmail token. Try disconnecting & reconnecting Gmail.", Toast.LENGTH_LONG).show()
                            }
                            return@launch
                        }

                        val messages = GmailClient.fetchRecentMessages(token, limit = 10)
                        withContext(Dispatchers.Main) {
                            Toast.makeText(this@SettingsActivity, "Found ${messages.size} inbox email(s). Analyzing...", Toast.LENGTH_SHORT).show()
                        }

                        var scamCount = 0
                        messages.forEach { msg ->
                            val textToScan = buildString {
                                if (msg.subject.isNotBlank()) append(msg.subject).append(". ")
                                if (msg.snippet.isNotBlank()) append(msg.snippet)
                            }.trim()

                            if (textToScan.isNotBlank()) {
                                val verdict = PreFilter.evaluate(textToScan)
                                if (verdict != PreFilter.Verdict.LIKELY_SAFE) {
                                    try {
                                        val client = ClassifierClient(
                                            Prefs.getBackendUrl(this@SettingsActivity),
                                            Prefs.getApiKey(this@SettingsActivity),
                                            Prefs.getAiProvider(this@SettingsActivity)
                                        )
                                        val result = client.classify(textToScan, inputType = "email")
                                        ScanHistory.add(this@SettingsActivity, textToScan, result)
                                        if (result.riskLevel in setOf("medium", "high", "critical")) {
                                            scamCount++
                                            AlertNotifier.showScamAlert(this@SettingsActivity, result, "com.google.android.gm")
                                        }
                                    } catch (e: Exception) {
                                        Log.w("SettingsActivity", "Email classification failed: ${e.message}")
                                    }
                                }
                            }
                        }

                        withContext(Dispatchers.Main) {
                            if (scamCount > 0) {
                                Toast.makeText(this@SettingsActivity, "🚨 Flagged $scamCount scam email(s)! Warning posted.", Toast.LENGTH_LONG).show()
                            } else {
                                Toast.makeText(this@SettingsActivity, "✓ Scanned ${messages.size} emails — no scam emails detected.", Toast.LENGTH_LONG).show()
                            }
                        }
                    } catch (e: Exception) {
                        withContext(Dispatchers.Main) {
                            Toast.makeText(this@SettingsActivity, "Gmail scan error: ${e.message}", Toast.LENGTH_LONG).show()
                        }
                    }
                }
            }
        }

        refreshStatusText()
        refreshGmailStatus()
    }

    override fun onResume() {
        super.onResume()
        refreshStatusText()
        refreshGmailStatus()
    }

    // ── Gmail ─────────────────────────────────────────────────────────────────

    private fun handleGmailButtonClick() {
        if (GmailAuthManager.isSignedIn(this)) {
            // Already connected → sign out
            GmailAuthManager.signOut(this) {
                GmailScanWorker.cancel(this)
                runOnUiThread { refreshGmailStatus() }
                Toast.makeText(this, "Gmail disconnected", Toast.LENGTH_SHORT).show()
            }
        } else {
            // Not connected → launch Google Sign-In
            val signInClient = GoogleSignIn.getClient(this, GmailAuthManager.buildSignInOptions(this))
            googleSignInLauncher.launch(signInClient.signInIntent)
        }
    }

    private fun refreshGmailStatus() {
        val isConnected = GmailAuthManager.isSignedIn(this)
        if (isConnected) {
            val email = GmailAuthManager.getSignedInEmail(this) ?: "your account"
            binding.gmailStatusText.text =
                "✓ Connected as $email — scanning every 15 minutes"
            binding.gmailSignInButton.text = "Disconnect Gmail"
            binding.btnScanGmailNow.visibility = android.view.View.VISIBLE
        } else {
            binding.gmailStatusText.text =
                "Not connected — sign in to scan Gmail for scams every 15 minutes, without needing notifications."
            binding.gmailSignInButton.text = "Connect Gmail Account"
            binding.btnScanGmailNow.visibility = android.view.View.GONE
        }
    }

    // ── Status display ────────────────────────────────────────────────────────

    private fun refreshStatusText() {
        val notifStatus = if (isNotificationAccessGranted()) {
            "Notification access: granted ✓"
        } else {
            "Notification access: not granted — tap below to enable auto-detection"
        }
        val smsStatus = if (isDefaultSmsApp()) {
            "Default SMS app: yes ✓"
        } else {
            "Default SMS app: no"
        }
        val callScreeningStatus = if (isDefaultCallScreeningApp()) {
            "Default caller ID/spam app: yes ✓"
        } else {
            "Default caller ID/spam app: no"
        }
        binding.statusText.text = "$notifStatus\n$smsStatus\n$callScreeningStatus"
    }

    // ── Role helpers ──────────────────────────────────────────────────────────

    private fun isDefaultCallScreeningApp(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        val roleManager = getSystemService(RoleManager::class.java)
        return roleManager.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING) &&
            roleManager.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)
    }

    private fun requestCallScreeningRole() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            binding.statusText.text = "Call screening requires Android 10 or newer on this device."
            return
        }
        if (isDefaultCallScreeningApp()) { refreshStatusText(); return }
        val roleManager = getSystemService(RoleManager::class.java)
        if (roleManager.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) {
            startActivity(roleManager.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING))
        }
    }

    private fun isDefaultSmsApp(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val roleManager = getSystemService(RoleManager::class.java)
            roleManager.isRoleAvailable(RoleManager.ROLE_SMS) && roleManager.isRoleHeld(RoleManager.ROLE_SMS)
        } else {
            @Suppress("DEPRECATION")
            Telephony.Sms.getDefaultSmsPackage(this) == packageName
        }
    }

    private fun requestDefaultSmsRole() {
        if (isDefaultSmsApp()) { refreshStatusText(); return }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val roleManager = getSystemService(RoleManager::class.java)
            if (roleManager.isRoleAvailable(RoleManager.ROLE_SMS)) {
                startActivity(roleManager.createRequestRoleIntent(RoleManager.ROLE_SMS))
            }
        } else {
            @Suppress("DEPRECATION")
            val intent = Intent(Telephony.Sms.Intents.ACTION_CHANGE_DEFAULT).apply {
                putExtra(Telephony.Sms.Intents.EXTRA_PACKAGE_NAME, packageName)
            }
            startActivity(intent)
        }
    }

    private fun reportNumber() {
        val number = binding.reportNumberField.text?.toString()?.trim().orEmpty()
        if (number.isEmpty()) {
            Toast.makeText(this, "Enter a phone number first", Toast.LENGTH_SHORT).show()
            return
        }
        KnownScamNumbers.reportScamNumber(this, number)
        binding.reportNumberField.setText("")
        Toast.makeText(this, "Flagged — future calls from this number will be marked", Toast.LENGTH_SHORT).show()
    }

    private fun isNotificationAccessGranted(): Boolean {
        val enabledListeners = Settings.Secure.getString(
            contentResolver, "enabled_notification_listeners"
        ) ?: return false
        return enabledListeners.contains(packageName)
    }
}
