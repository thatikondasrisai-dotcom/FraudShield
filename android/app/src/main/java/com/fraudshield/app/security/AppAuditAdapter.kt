package com.fraudshield.app.security

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.fraudshield.app.R

class AppAuditAdapter(
    private var entries: List<AppAuditor.AppRiskEntry>
) : RecyclerView.Adapter<AppAuditAdapter.AppViewHolder>() {

    class AppViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val dot: View = view.findViewById(R.id.appRiskDot)
        val label: TextView = view.findViewById(R.id.appLabel)
        val score: TextView = view.findViewById(R.id.appRiskScore)
        val packageName: TextView = view.findViewById(R.id.appPackageName)
        val flags: TextView = view.findViewById(R.id.appFlags)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): AppViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_app_risk, parent, false)
        return AppViewHolder(view)
    }

    override fun onBindViewHolder(holder: AppViewHolder, position: Int) {
        val entry = entries[position]
        val assessment = entry.riskAssessment

        holder.label.text = entry.appLabel
        holder.packageName.text = entry.packageName
        holder.score.text = "Risk: ${assessment.score}"

        holder.flags.text = if (assessment.flags.isEmpty()) {
            "No notable permission flags"
        } else {
            assessment.flags.joinToString("\n") { "• $it" }
        }

        val dotColor = when (assessment.level) {
            "high" -> R.color.risk_high
            "medium" -> R.color.risk_medium
            else -> R.color.risk_safe
        }
        holder.dot.background.mutate().setTint(holder.itemView.context.getColor(dotColor))
    }

    override fun getItemCount() = entries.size

    fun updateData(newEntries: List<AppAuditor.AppRiskEntry>) {
        entries = newEntries
        notifyDataSetChanged()
    }
}
