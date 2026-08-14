package com.fraudshield.app.sms

import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.fraudshield.app.R

class SmsMessageAdapter(
    private var messages: List<SmsMessage>
) : RecyclerView.Adapter<SmsMessageAdapter.MessageViewHolder>() {

    class MessageViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val container: LinearLayout = view as LinearLayout
        val bubble: TextView = view.findViewById(R.id.messageBubble)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): MessageViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_sms_message, parent, false)
        return MessageViewHolder(view)
    }

    override fun onBindViewHolder(holder: MessageViewHolder, position: Int) {
        val message = messages[position]
        holder.bubble.text = message.body

        if (message.isOutgoing) {
            holder.bubble.setBackgroundResource(R.drawable.bubble_outgoing)
            holder.bubble.setTextColor(0xFFFFFFFF.toInt())
            holder.container.gravity = Gravity.END
        } else {
            holder.bubble.setBackgroundResource(R.drawable.bubble_incoming)
            holder.bubble.setTextColor(0xFF1A1A1A.toInt())
            holder.container.gravity = Gravity.START
        }
    }

    override fun getItemCount() = messages.size

    fun updateData(newMessages: List<SmsMessage>) {
        messages = newMessages
        notifyDataSetChanged()
    }
}
