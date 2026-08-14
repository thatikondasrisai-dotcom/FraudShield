package com.fraudshield.app.ui

import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import com.fraudshield.app.databinding.ActivityScanHistoryBinding
import com.fraudshield.app.util.ScanHistory

class HistoryActivity : AppCompatActivity() {

    private lateinit var binding: ActivityScanHistoryBinding
    private lateinit var adapter: HistoryAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityScanHistoryBinding.inflate(layoutInflater)
        setContentView(binding.root)

        adapter = HistoryAdapter(emptyList())
        binding.historyRecyclerView.layoutManager = LinearLayoutManager(this)
        binding.historyRecyclerView.adapter = adapter

        binding.btnClearHistory.setOnClickListener {
            if (ScanHistory.getAll(this).isEmpty()) return@setOnClickListener

            androidx.appcompat.app.AlertDialog.Builder(this)
                .setTitle("Clear Scan History")
                .setMessage("Are you sure you want to clear all scan history? This action cannot be undone.")
                .setPositiveButton("Clear") { _, _ ->
                    ScanHistory.clear(this)
                    refreshHistory()
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
    }

    private fun refreshHistory() {
        val entries = ScanHistory.getAll(this)
        adapter.updateData(entries)
        binding.emptyStateText.visibility = if (entries.isEmpty()) View.VISIBLE else View.GONE
        binding.btnClearHistory.visibility = if (entries.isEmpty()) View.GONE else View.VISIBLE
    }

    override fun onResume() {
        super.onResume()
        refreshHistory()
    }
}
