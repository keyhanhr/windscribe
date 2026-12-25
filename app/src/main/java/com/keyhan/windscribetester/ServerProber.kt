package com.keyhan.windscribetester

import android.os.SystemClock
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object ServerProber {
    private const val TCP_443_TIMEOUT_MS = 2500
    private const val TLS_443_TIMEOUT_MS = 3000
    private const val FALLBACK_TCP_TIMEOUT_MS = 2000

    /**
     * Resolves all IPv4 addresses for each region hostname.
     * [maxIpsPerHost] == 0 means keep ALL resolved IPs.
     */
    suspend fun expandTargets(
        targets: List<ServerTarget>,
        maxIpsPerHost: Int
    ): Pair<List<ExpandedTarget>, List<ProbeResult>> = withContext(Dispatchers.IO) {
        val semaphore = Semaphore(12)
        val expandedList = mutableListOf<ExpandedTarget>()
        val failedDns = mutableListOf<ProbeResult>()

        val resolved = coroutineScope {
            targets.map { target ->
                async {
                    semaphore.withPermit {
                        try {
                            val ips = InetAddress.getAllByName(target.hostname)
                                .filterIsInstance<Inet4Address>()
                                .mapNotNull { it.hostAddress }
                                .distinct()
                                .sorted()
                            if (ips.isEmpty()) {
                                target to emptyList<String>()
                            } else {
                                target to ips
                            }
                        } catch (_: UnknownHostException) {
                            target to null
                        } catch (_: Exception) {
                            target to null
                        }
                    }
                }
            }.awaitAll()
        }

        for ((target, ips) in resolved) {
            if (ips == null || ips.isEmpty()) {
                failedDns.add(
                    ProbeResult(
                        target = target,
                        dnsIp = null,
                        tls443Status = TlsStatus.BLOCKED,
                        recommendation = if (ips == null) {
                            "DNS Failed (try DoH or VPN DNS)"
                        } else {
                            "No IPv4 Records Found"
                        },
                        isReachable = false
                    )
                )
                continue
            }

            val chosen = if (maxIpsPerHost > 0) ips.take(maxIpsPerHost) else ips
            val total = chosen.size
            chosen.forEachIndexed { idx, ip ->
                expandedList.add(
                    ExpandedTarget(
                        target = target,
                        resolvedIp = ip,
                        nodeIndex = idx + 1,
                        nodeTotal = total
                    )
                )
            }
        }

        expandedList to failedDns
    }

    suspend fun probeExpandedTarget(expanded: ExpandedTarget): ProbeResult = withContext(Dispatchers.IO) {
        val target = expanded.target
        val ip = expanded.resolvedIp

        val tcp443Ms = probeTcp(ip, 443, TCP_443_TIMEOUT_MS)
        val (tlsStatus, tlsMs) = if (tcp443Ms != null) {
            probeTls(ip, target.hostname, 443, TLS_443_TIMEOUT_MS)
        } else {
            TlsStatus.BLOCKED to null
        }
        val tcp80Ms = probeTcp(ip, 80, FALLBACK_TCP_TIMEOUT_MS)
        val tcp1194Ms = probeTcp(ip, 1194, FALLBACK_TCP_TIMEOUT_MS)
        val tcp8443Ms = probeTcp(ip, 8443, FALLBACK_TCP_TIMEOUT_MS)

        val candidates = listOfNotNull(tlsMs, tcp443Ms, tcp8443Ms, tcp80Ms, tcp1194Ms)
        val bestMs = when {
            tlsMs != null && (tlsStatus == TlsStatus.OK || tlsStatus == TlsStatus.TLS_RESP) -> tlsMs
            tcp443Ms != null -> tcp443Ms
            else -> candidates.minOrNull()
        }

        val isReachable = bestMs != null
        val recommendations = mutableListOf<String>()
        when {
            tlsStatus == TlsStatus.OK || tlsStatus == TlsStatus.TLS_RESP -> {
                recommendations.add("Stealth:443 / WStunnel:443 / TCP:443")
            }
            tcp443Ms != null -> {
                recommendations.add("TCP:443 (TLS DPI possible)")
            }
        }
        if (tcp8443Ms != null) {
            recommendations.add("Stealth:8443")
        }
        if (tcp80Ms != null) {
            recommendations.add("TCP:80 / Stealth:80")
        }
        if (tcp1194Ms != null) {
            recommendations.add("TCP:1194")
        }

        val recommendationText = if (recommendations.isEmpty()) {
            "Blocked / Unreachable"
        } else {
            recommendations.joinToString("  |  ")
        }

        ProbeResult(
            target = target,
            dnsIp = ip,
            nodeIndex = expanded.nodeIndex,
            nodeTotal = expanded.nodeTotal,
            tcp443Ms = tcp443Ms,
            tls443Ms = tlsMs,
            tls443Status = tlsStatus,
            tcp80Ms = tcp80Ms,
            tcp1194Ms = tcp1194Ms,
            tcp8443Ms = tcp8443Ms,
            bestMs = bestMs,
            recommendation = recommendationText,
            isReachable = isReachable
        )
    }

    private fun probeTcp(ip: String, port: Int, timeoutMs: Int): Long? {
        val socket = Socket()
        return try {
            val start = SystemClock.elapsedRealtime()
            socket.connect(InetSocketAddress(ip, port), timeoutMs)
            SystemClock.elapsedRealtime() - start
        } catch (_: IOException) {
            null
        } catch (_: Exception) {
            null
        } finally {
            try {
                socket.close()
            } catch (_: IOException) {
            }
        }
    }

    private fun probeTls(ip: String, hostname: String, port: Int, timeoutMs: Int): Pair<TlsStatus, Long?> {
        var plainSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            val start = SystemClock.elapsedRealtime()
            plainSocket = Socket()
            plainSocket.connect(InetSocketAddress(ip, port), timeoutMs)
            plainSocket.soTimeout = timeoutMs

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(plainSocket, hostname, port, true) as SSLSocket
            sslSocket.soTimeout = timeoutMs
            sslSocket.startHandshake()

            val elapsed = SystemClock.elapsedRealtime() - start
            TlsStatus.OK to elapsed
        } catch (_: SocketTimeoutException) {
            TlsStatus.TIMEOUT to null
        } catch (e: SSLHandshakeException) {
            val msg = (e.message ?: "").lowercase()
            if (msg.contains("reset") || msg.contains("closed") || msg.contains("terminated")) {
                TlsStatus.BLOCKED to null
            } else {
                // Server responded with a TLS alert / certificate mismatch — path is open.
                TlsStatus.TLS_RESP to null
            }
        } catch (_: SSLException) {
            TlsStatus.BLOCKED to null
        } catch (_: IOException) {
            TlsStatus.BLOCKED to null
        } catch (_: Exception) {
            TlsStatus.TIMEOUT to null
        } finally {
            try {
                sslSocket?.close()
            } catch (_: IOException) {
            }
            try {
                plainSocket?.close()
            } catch (_: IOException) {
            }
        }
    }
}
