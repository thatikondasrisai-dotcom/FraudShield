package com.fraudshield.app.sms

import android.text.format.DateUtils
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.fraudshield.app.R

class SmsThreadAdapter(
    private var threads: List<SmsThread>,
    private val onClick: (SmsThread) -> Unit
) : RecyclerView.Adapter<SmsThreadAdapter.ThreadViewHolder>() {

    class ThreadViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val nameText: TextView = view.findViewById(R.id.threadName)
        val snippetText: TextView = view.findViewById(R.id.threadSnippet)
        val dateText: TextView = view.findViewById(R.id.threadDate)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ThreadViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_sms_thread, parent, false)
        return ThreadViewHolder(view)
    }

    override fun onBindViewHolder(holder: ThreadViewHolder, position: Int) {
        val thread = threads[position]
        holder.nameText.text = thread.displayName
        holder.snippetText.text = thread.snippet
        holder.dateText.text = DateUtils.getRelativeTimeSpanString(
            thread.date, System.currentTimeMillis(), DateUtils.MINUTE_IN_MILLIS
        )
        holder.itemView.setOnClickListener { onClick(thread) }
    }

    override fun getItemCount() = threads.size

    fun updateData(newThreads: List<SmsThread>) {
        threads = newThreads
        notifyDataSetChanged()
    }
}
