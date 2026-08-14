package com.fraudshield.app.ui

import android.text.format.DateUtils
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.fraudshield.app.R
import com.fraudshield.app.categoryLabel
import com.fraudshield.app.util.ScanHistory

class HistoryAdapter(
    private var entries: List<ScanHistory.HistoryEntry>
) : RecyclerView.Adapter<HistoryAdapter.HistoryViewHolder>() {

    class HistoryViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val riskDot: View = view.findViewById(R.id.riskDot)
        val category: TextView = view.findViewById(R.id.historyCategory)
        val date: TextView = view.findViewById(R.id.historyDate)
        val snippet: TextView = view.findViewById(R.id.historySnippet)
        val feedback: TextView = view.findViewById(R.id.historyFeedback)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): HistoryViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_scan_history, parent, false)
        return HistoryViewHolder(view)
    }

    override fun onBindViewHolder(holder: HistoryViewHolder, position: Int) {
        val entry = entries[position]
        val result = entry.result

        holder.category.text = categoryLabel(result.category)
        holder.date.text = DateUtils.getRelativeTimeSpanString(
            entry.timestamp, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS
        )
        holder.snippet.text = entry.textSnippet

        val dotColor = when (result.riskLevel) {
            "critical" -> R.color.risk_critical
            "high" -> R.color.risk_high
            "medium" -> R.color.risk_medium
            "low" -> R.color.risk_low
            else -> R.color.risk_safe
        }
        // .mutate() is required here: Views inflated from the same drawable
        // resource (@drawable/dot_shape, used by every row in this list)
        // share a single Drawable.ConstantState by default. Calling
        // setTint() without mutating first would recolor every row's dot to
        // match whichever one was bound most recently, not each row's own
        // risk level — a classic, easy-to-miss Android gotcha.
        holder.riskDot.background.mutate().setTint(holder.itemView.context.getColor(dotColor))

        when (entry.feedback) {
            ScanHistory.FeedbackType.MARKED_SAFE -> {
                holder.feedback.visibility = View.VISIBLE
                holder.feedback.text = "You marked this: Safe"
            }
            ScanHistory.FeedbackType.MARKED_SCAM -> {
                holder.feedback.visibility = View.VISIBLE
                holder.feedback.text = "You marked this: Scam"
            }
            ScanHistory.FeedbackType.NONE -> {
                holder.feedback.visibility = View.GONE
            }
        }
    }

    override fun getItemCount() = entries.size

    fun updateData(newEntries: List<ScanHistory.HistoryEntry>) {
        entries = newEntries
        notifyDataSetChanged()
    }
}
