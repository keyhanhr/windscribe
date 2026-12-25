package com.keyhan.windscribetester

import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView

class ResultAdapter : RecyclerView.Adapter<ResultAdapter.ViewHolder>() {

    private var items: List<DatacenterResult> = emptyList()

    fun submitList(newItems: List<DatacenterResult>) {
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
        holder.tvDatacenterName.text = result.target.displayName
        holder.tvRegion.text = "${result.target.region}  •  ${result.node.hostname}"

        holder.tvIkev2Line.text = if (result.ikev2Ms != null) {
            "IKEv2    : 500 (${result.ikev2Ms} ms)"
        } else {
            "IKEv2    : closed"
        }

        holder.tvStealthLine.text = if (result.stealthPorts.isNotEmpty()) {
            "Stealth  : " + result.stealthPorts.entries.joinToString(", ") { (p, ms) -> "$p(${ms}ms)" }
        } else {
            "Stealth  : none"
        }

        holder.tvWstunnelLine.text = if (result.wstunnelMs != null) {
            "WStunnel : 443 (${result.wstunnelMs} ms)"
        } else {
            "WStunnel : closed"
        }

        holder.tvTcpLine.text = if (result.tcpPorts.isNotEmpty()) {
            "TCP      : " + result.tcpPorts.entries.joinToString(", ") { (p, ms) -> "$p(${ms}ms)" }
        } else {
            "TCP      : none"
        }

        val okColor = ContextCompat.getColor(ctx, R.color.status_ok)
        val okBg = ContextCompat.getColor(ctx, R.color.status_ok_bg)
        val warnColor = ContextCompat.getColor(ctx, R.color.status_warn)
        val warnBg = ContextCompat.getColor(ctx, R.color.status_warn_bg)
        val failColor = ContextCompat.getColor(ctx, R.color.status_fail)
        val failBg = ContextCompat.getColor(ctx, R.color.status_fail_bg)
        val mutedColor = ContextCompat.getColor(ctx, R.color.text_muted)

        holder.tvIkev2Line.setTextColor(if (result.ikev2Ms != null) okColor else mutedColor)
        holder.tvStealthLine.setTextColor(if (result.stealthPorts.isNotEmpty()) okColor else mutedColor)
        holder.tvWstunnelLine.setTextColor(if (result.wstunnelMs != null) okColor else mutedColor)
        holder.tvTcpLine.setTextColor(if (result.tcpPorts.isNotEmpty()) warnColor else mutedColor)

        val best = result.bestHit
        val isVerifiedProto = best != null && best.protocol != "TCP"
        val badgeText: String
        val badgeColor: Int
        val badgeBg: Int

        when {
            best != null && isVerifiedProto -> {
                badgeText = "${best.rttMs} ms"
                badgeColor = okColor
                badgeBg = okBg
                holder.tvBestHit.text = "OPEN: ${best.formatShort()}"
            }
            best != null -> {
                badgeText = "${best.rttMs} ms"
                badgeColor = warnColor
                badgeBg = warnBg
                holder.tvBestHit.text = "OPEN: ${best.formatShort()}"
            }
            else -> {
                badgeText = "FAIL"
                badgeColor = failColor
                badgeBg = failBg
                holder.tvBestHit.text = "Closed / Blocked"
            }
        }

        holder.tvStatusBadge.text = badgeText
        holder.tvStatusBadge.setTextColor(badgeColor)
        holder.tvStatusBadge.background = GradientDrawable().apply {
            cornerRadius = 16f
            setColor(badgeBg)
        }
        holder.tvBestHit.setTextColor(badgeColor)
    }

    class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val tvRank: TextView = view.findViewById(R.id.tvRank)
        val tvDatacenterName: TextView = view.findViewById(R.id.tvDatacenterName)
        val tvRegion: TextView = view.findViewById(R.id.tvRegion)
        val tvStatusBadge: TextView = view.findViewById(R.id.tvStatusBadge)
        val tvIkev2Line: TextView = view.findViewById(R.id.tvIkev2Line)
        val tvStealthLine: TextView = view.findViewById(R.id.tvStealthLine)
        val tvWstunnelLine: TextView = view.findViewById(R.id.tvWstunnelLine)
        val tvTcpLine: TextView = view.findViewById(R.id.tvTcpLine)
        val tvBestHit: TextView = view.findViewById(R.id.tvBestHit)
    }
}
