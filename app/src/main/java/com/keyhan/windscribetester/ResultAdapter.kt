package com.keyhan.windscribetester

import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView

class ResultAdapter : RecyclerView.Adapter<ResultAdapter.ViewHolder>() {

    private var items: List<ProbeResult> = emptyList()

    fun submitList(newItems: List<ProbeResult>) {
        items = newItems
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_server_result, parent, false)
        return ViewHolder(view)
    }

    override fun getItemCount(): Int = items.size

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val result = items[position]
        val ctx = holder.itemView.context

        holder.tvRank.text = "#${position + 1}"
        holder.tvServerName.text = if (result.nodeTotal > 1) {
            "${result.target.name} (#${result.nodeIndex}/${result.nodeTotal})"
        } else {
            result.target.name
        }
        holder.tvRegion.text = result.target.region
        holder.tvHostIp.text = if (result.dnsIp != null) {
            "${result.target.hostname}  ->  ${result.dnsIp}"
        } else {
            "${result.target.hostname}  (no DNS)"
        }

        val tls443Label = formatTlsLabel(result.tls443Status, result.tls443Ms, result.openPorts[443])
        holder.tvTcp443.text = "TLS 443: $tls443Label"

        if (result.openPorts.containsKey(8443) || result.tls8443Ms != null) {
            val tls8443Label = formatTlsLabel(result.tls8443Status, result.tls8443Ms, result.openPorts[8443])
            holder.tvTls443.text = "TLS 8443: $tls8443Label"
        } else {
            val tcp443Str = result.openPorts[443]?.let { "${it} ms" } ?: "closed"
            holder.tvTls443.text = "TCP 443: $tcp443Str"
        }

        holder.tvOtherPorts.text = if (result.openPorts.isEmpty()) {
            "No open TCP/TLS ports"
        } else {
            "Open: " + result.openPorts.entries.joinToString(", ") { (port, ms) -> "$port(${ms}ms)" }
        }
        holder.tvRecommendation.text = "Try: ${result.recommendation}"

        val badgeText: String
        val badgeTextColor: Int
        val badgeBgColor: Int

        when {
            result.hasTlsOpen -> {
                badgeText = result.bestMs?.let { "${it} ms" } ?: "OPEN"
                badgeTextColor = ContextCompat.getColor(ctx, R.color.status_ok)
                badgeBgColor = ContextCompat.getColor(ctx, R.color.status_ok_bg)
            }
            result.isReachable -> {
                badgeText = result.bestMs?.let { "${it} ms" } ?: "PARTIAL"
                badgeTextColor = ContextCompat.getColor(ctx, R.color.status_warn)
                badgeBgColor = ContextCompat.getColor(ctx, R.color.status_warn_bg)
            }
            else -> {
                badgeText = "FAIL"
                badgeTextColor = ContextCompat.getColor(ctx, R.color.status_fail)
                badgeBgColor = ContextCompat.getColor(ctx, R.color.status_fail_bg)
            }
        }

        holder.tvStatusBadge.text = badgeText
        holder.tvStatusBadge.setTextColor(badgeTextColor)
        val bg = GradientDrawable().apply {
            cornerRadius = 16f
            setColor(badgeBgColor)
        }
        holder.tvStatusBadge.background = bg
        holder.tvRecommendation.setTextColor(badgeTextColor)
    }

    private fun formatTlsLabel(status: TlsStatus, tlsMs: Long?, tcpMs: Long?): String {
        return when (status) {
            TlsStatus.OK -> tlsMs?.let { "${it} ms" } ?: "OK"
            TlsStatus.TLS_RESP -> "TLS resp"
            TlsStatus.TIMEOUT -> "timeout"
            TlsStatus.BLOCKED -> if (tcpMs != null) "DPI/blocked" else "closed"
        }
    }

    class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val tvRank: TextView = view.findViewById(R.id.tvRank)
        val tvServerName: TextView = view.findViewById(R.id.tvServerName)
        val tvRegion: TextView = view.findViewById(R.id.tvRegion)
        val tvStatusBadge: TextView = view.findViewById(R.id.tvStatusBadge)
        val tvHostIp: TextView = view.findViewById(R.id.tvHostIp)
        val tvTcp443: TextView = view.findViewById(R.id.tvTcp443)
        val tvTls443: TextView = view.findViewById(R.id.tvTls443)
        val tvOtherPorts: TextView = view.findViewById(R.id.tvOtherPorts)
        val tvRecommendation: TextView = view.findViewById(R.id.tvRecommendation)
    }
}
