package com.fraudshield.app.chat

import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.fraudshield.app.R

class ChatAdapter(
    private var messages: List<ChatMessage>
) : RecyclerView.Adapter<ChatAdapter.MessageViewHolder>() {

    class MessageViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val container: LinearLayout = view as LinearLayout
        val bubble: TextView = view.findViewById(R.id.chatBubble)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): MessageViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_chat_message, parent, false)
        return MessageViewHolder(view)
    }

    override fun onBindViewHolder(holder: MessageViewHolder, position: Int) {
        val message = messages[position]
        holder.bubble.text = message.content

        if (message.role == "user") {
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

    fun updateData(newMessages: List<ChatMessage>) {
        messages = newMessages
        notifyDataSetChanged()
    }
}
