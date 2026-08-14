package com.fraudshield.app.security

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.View
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.fraudshield.app.databinding.ActivityAppAuditBinding
import kotlinx.coroutines.launch

class AppAuditActivity : AppCompatActivity() {

    private lateinit var binding: ActivityAppAuditBinding
    private lateinit var adapter: AppAuditAdapter

    private val requestQueryPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) runScan() else showEmpty("Permission needed to list installed apps")
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityAppAuditBinding.inflate(layoutInflater)
        setContentView(binding.root)

        adapter = AppAuditAdapter(emptyList())
        binding.appRecyclerView.layoutManager = LinearLayoutManager(this)
        binding.appRecyclerView.adapter = adapter

        ensurePermissionAndScan()
    }

    private fun ensurePermissionAndScan() {
        // QUERY_ALL_PACKAGES is a normal-protection-level permission on most
        // Android versions (granted at install time from the manifest
        // declaration, not a runtime prompt) — but request it defensively
        // in case a given OS/OEM build treats it differently, rather than
        // assuming manifest declaration alone is always sufficient.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            runScan() // permission doesn't exist before Android 11
            return
        }
        val granted = ContextCompat.checkSelfPermission(
            this, Manifest.permission.QUERY_ALL_PACKAGES
        ) == PackageManager.PERMISSION_GRANTED
        if (granted) runScan() else requestQueryPermission.launch(Manifest.permission.QUERY_ALL_PACKAGES)
    }

    private fun runScan() {
        binding.loadingSpinner.visibility = View.VISIBLE
        binding.emptyStateText.visibility = View.GONE

        lifecycleScope.launch {
            val results = AppAuditor.scanInstalledApps(this@AppAuditActivity)
            binding.loadingSpinner.visibility = View.GONE
            adapter.updateData(results)
            if (results.isEmpty()) showEmpty("No apps found")
        }
    }

    private fun showEmpty(message: String) {
        binding.emptyStateText.text = message
        binding.emptyStateText.visibility = View.VISIBLE
    }
}
