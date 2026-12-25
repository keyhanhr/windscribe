package com.keyhan.windscribetester

import android.content.Context
import org.json.JSONArray

val CORE_STEALTH_PORTS = listOf(443, 8443, 587, 80)
val ALL_STEALTH_PORTS = listOf(443, 8443, 587, 80, 8080, 21, 22, 123, 143, 3306, 54783)

val CORE_TCP_PORTS = listOf(443, 1194, 587, 80)
val ALL_TCP_PORTS = listOf(443, 1194, 587, 80, 8080, 21, 22, 123, 143, 3306, 54783)

data class DatacenterNode(
    val hostname: String,
    val ip: String,   // IKEv2 (UDP 500)
    val ip2: String,  // OpenVPN TCP
    val ip3: String   // Stealth & WStunnel (TLS)
)

data class DatacenterTarget(
    val region: String,
    val city: String,
    val nick: String,
    val usaPriority: Int = 99,
    val isMyPlan: Boolean = false,
    val nodes: List<DatacenterNode>
) {
    val displayName: String
        get() = if (nick.isNotBlank() && !nick.equals(city, ignoreCase = true)) {
            "$city - $nick"
        } else {
            city
        }

    val isUsa: Boolean
        get() = usaPriority in 1..3
}

data class ProtocolPortHit(
    val protocol: String,
    val port: Int,
    val rttMs: Long
) {
    fun formatShort(): String = "$protocol : $port (${rttMs} ms)"
}

data class DatacenterResult(
    val target: DatacenterTarget,
    val node: DatacenterNode,
    val ikev2Ms: Long? = null,
    val stealthPorts: Map<Int, Long> = emptyMap(),
    val wstunnelMs: Long? = null,
    val tcpPorts: Map<Int, Long> = emptyMap(),
    val bestHit: ProtocolPortHit? = null,
    val isReachable: Boolean = false
)

object DatacenterRepository {
    private const val ASSET_FILE = "windscribe_datacenters.json"

    fun loadFromAssets(context: Context): List<DatacenterTarget> {
        val raw = context.assets.open(ASSET_FILE).bufferedReader(Charsets.UTF_8).use { it.readText() }
        val arr = JSONArray(raw)
        val result = ArrayList<DatacenterTarget>(arr.length())

        for (i in 0 until arr.length()) {
            val obj = arr.getJSONObject(i)
            val nodesArr = obj.optJSONArray("nodes") ?: continue
            val nodes = ArrayList<DatacenterNode>(nodesArr.length())
            for (j in 0 until nodesArr.length()) {
                val n = nodesArr.getJSONObject(j)
                val hostname = n.optString("hostname")
                val ip = n.optString("ip")
                val ip2 = n.optString("ip2")
                val ip3 = n.optString("ip3")
                if (hostname.isNotEmpty() && ip.isNotEmpty() && ip2.isNotEmpty() && ip3.isNotEmpty()) {
                    nodes.add(DatacenterNode(hostname, ip, ip2, ip3))
                }
            }
            if (nodes.isEmpty()) continue

            result.add(
                DatacenterTarget(
                    region = obj.optString("region"),
                    city = obj.optString("city"),
                    nick = obj.optString("nick"),
                    usaPriority = obj.optInt("usaPriority", 99),
                    isMyPlan = obj.optBoolean("isMyPlan", false),
                    nodes = nodes
                )
            )
        }

        return result
    }
}
