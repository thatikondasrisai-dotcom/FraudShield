package com.fraudshield.app.security

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.fraudshield.app.R
import com.fraudshield.app.databinding.ActivityApkScanBinding
import kotlinx.coroutines.launch
import java.io.File

class ApkScanActivity : AppCompatActivity() {

    private lateinit var binding: ActivityApkScanBinding
    private var lastScannedLocalPath: String? = null

    private val pickApkLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) analyzeApk(uri)
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityApkScanBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.pickApkButton.setOnClickListener {
            pickApkLauncher.launch(arrayOf("application/vnd.android.package-archive"))
        }
        binding.scanAnotherButton.setOnClickListener { showPickerSection() }
        binding.proceedInstallButton.setOnClickListener { proceedToInstall() }

        handleIncomingApkIntent(intent)
    }

    /** If Fraud Shield was chosen as the handler for opening an APK file directly. */
    private fun handleIncomingApkIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW && intent.type == "application/vnd.android.package-archive") {
            intent.data?.let { analyzeApk(it) }
        }
    }

    private fun analyzeApk(uri: Uri) {
        binding.errorText.visibility = View.GONE
        binding.loadingSpinner.visibility = View.VISIBLE
        binding.pickApkButton.isEnabled = false

        lifecycleScope.launch {
            val info = ApkScanner.analyze(this@ApkScanActivity, uri)
            // Always clean up the temp copy — APK files can be sensitive
            // (sideloaded banking apps, MDM profiles) and should not accumulate in cache.
            info?.localFilePath?.let { File(it).delete() }

            binding.loadingSpinner.visibility = View.GONE
            binding.pickApkButton.isEnabled = true

            if (info == null) {
                showError("Couldn't read this file — make sure it's a valid APK.")
                return@launch
            }

            showResult(info)
        }
    }

    private fun showResult(info: ApkScanner.ApkInfo) {
        binding.pickerSection.visibility = View.GONE
        binding.resultSection.visibility = View.VISIBLE
        lastScannedLocalPath = info.localFilePath

        val assessment = info.riskAssessment
        val bgColor = when (assessment.level) {
            "high" -> R.color.risk_high
            "medium" -> R.color.risk_medium
            else -> R.color.risk_safe
        }
        binding.riskCard.setCardBackgroundColor(getColor(bgColor))

        binding.apkLabel.text = info.appLabel
        binding.apkPackageName.text = "${info.packageName}${info.versionName?.let { " · v$it" } ?: ""}"
        binding.apkRiskLevel.text = "Risk score: ${assessment.score}/100 (${assessment.level})"

        binding.apkFlagsText.text = if (assessment.flags.isEmpty()) {
            "No notable permission flags — but this only checks what the app declares, not its actual code."
        } else {
            assessment.flags.joinToString("\n") { "• $it" }
        }
    }

    private fun showPickerSection() {
        binding.resultSection.visibility = View.GONE
        binding.pickerSection.visibility = View.VISIBLE
        binding.errorText.visibility = View.GONE
        lastScannedLocalPath = null
    }

    private fun showError(message: String) {
        binding.errorText.text = message
        binding.errorText.visibility = View.VISIBLE
    }

    private fun proceedToInstall() {
        val localPath = lastScannedLocalPath
        if (localPath == null) {
            showError("Couldn't find the scanned file — please pick it again.")
            return
        }
        val apkFile = File(localPath)
        if (!apkFile.exists()) {
            showError("Couldn't find the scanned file — please pick it again.")
            return
        }

        val contentUri = FileProvider.getUriForFile(
            this, "$packageName.fileprovider", apkFile
        )

        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(contentUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

        try {
            startActivity(installIntent)
        } catch (e: Exception) {
            showError("Couldn't open the installer: ${e.message}")
        }
    }
}
